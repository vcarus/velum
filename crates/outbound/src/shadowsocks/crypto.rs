//! Shadowsocks AEAD and SS-2022 cryptographic primitives built solely on `aws-lc-rs`, `blake3`,
//! `md-5`, and pure-Rust `HChaCha20` (V001).

use std::io;
use std::time::SystemTime;

use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm as AeadAlgorithm, CHACHA20_POLY1305, LessSafeKey,
    Nonce, UnboundKey,
};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt};
use md5::{Digest as _, Md5};
use zeroize::{Zeroize as _, Zeroizing};

use crate::ShadowsocksCipher;

/// AEAD authentication tag length in bytes across all supported Shadowsocks ciphers.
pub const TAG_LEN: usize = 16;

/// AEAD nonce length in bytes for AES-GCM and ChaCha20-Poly1305.
pub const NONCE_LEN: usize = 12;

/// XChaCha20-Poly1305 extended nonce length in bytes for `2022-blake3-chacha20-poly1305` UDP.
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Maximum permitted wall-clock skew in seconds for SS-2022 TCP and UDP timestamps (SIP022).
pub const SS2022_MAX_TIMESTAMP_SKEW_SECS: u64 = 30;

/// BLAKE3 KDF context for SS-2022 session subkeys (TCP and AES-2022 UDP).
const SS2022_SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

/// BLAKE3 KDF context for SS-2022 TCP Extensible Identity Header subkeys.
const SS2022_IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

/// HKDF-SHA1 info label for classical Shadowsocks AEAD session subkeys (SIP004).
const CLASSICAL_HKDF_INFO: &[u8] = b"ss-subkey";

/// Pure-Rust HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha section 2.2) enabling
/// XChaCha20-Poly1305 over `aws-lc-rs` `CHACHA20_POLY1305` with zero extra cipher crates (V001).
#[must_use]
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    #[inline]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }

    let read_u32 =
        |slice: &[u8]| -> u32 { u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) };

    let mut state = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        read_u32(&key[0..4]),
        read_u32(&key[4..8]),
        read_u32(&key[8..12]),
        read_u32(&key[12..16]),
        read_u32(&key[16..20]),
        read_u32(&key[20..24]),
        read_u32(&key[24..28]),
        read_u32(&key[28..32]),
        read_u32(&nonce[0..4]),
        read_u32(&nonce[4..8]),
        read_u32(&nonce[8..12]),
        read_u32(&nonce[12..16]),
    ];

    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }

    let mut out = [0u8; 32];
    for (idx, word) in state[0..4].iter().chain(state[12..16].iter()).enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    state.zeroize();
    out
}

/// Classical OpenSSL `EVP_BytesToKey` (MD5, no salt) key derivation for legacy AEAD Shadowsocks.
#[must_use]
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    let mut derived = Zeroizing::new(Vec::with_capacity(key_len + 16));
    let mut prev: Option<[u8; 16]> = None;
    while derived.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(last) = prev.as_ref() {
            hasher.update(last);
        }
        hasher.update(password);
        let mut digest: [u8; 16] = hasher.finalize().into();
        derived.extend_from_slice(&digest);
        if let Some(old) = prev.as_mut() {
            old.zeroize();
        }
        prev = Some(digest);
        digest.zeroize();
    }
    if let Some(old) = prev.as_mut() {
        old.zeroize();
    }
    derived.truncate(key_len);
    derived
}

struct RawHkdfLen(usize);

impl KeyType for RawHkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derives a classical AEAD session subkey using HKDF-SHA1 with salt and info `b"ss-subkey"`.
pub fn derive_classical_subkey(
    master_key: &[u8],
    salt: &[u8],
    key_len: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let prk = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(master_key);
    let okm = prk
        .expand(&[CLASSICAL_HKDF_INFO], RawHkdfLen(key_len))
        .map_err(|_| io::Error::other("HKDF-SHA1 expand failed"))?;
    let mut out = Zeroizing::new(vec![0u8; key_len]);
    okm.fill(&mut out)
        .map_err(|_| io::Error::other("HKDF-SHA1 output fill failed"))?;
    Ok(out)
}

/// Derives a Shadowsocks-2022 session subkey via `blake3::derive_key` over `psk || context_bytes`.
#[must_use]
pub fn derive_2022_session_subkey(
    psk: &[u8],
    salt_or_session_id: &[u8],
    key_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut material = Zeroizing::new(Vec::with_capacity(psk.len() + salt_or_session_id.len()));
    material.extend_from_slice(psk);
    material.extend_from_slice(salt_or_session_id);
    let derived = Zeroizing::new(blake3::derive_key(SS2022_SESSION_SUBKEY_CONTEXT, &material));
    Zeroizing::new(derived[..key_len].to_vec())
}

/// Derives a Shadowsocks-2022 TCP Extensible Identity Header subkey via `blake3::derive_key`.
#[must_use]
pub fn derive_2022_identity_subkey(ipsk: &[u8], salt: &[u8], key_len: usize) -> Zeroizing<Vec<u8>> {
    let mut material = Zeroizing::new(Vec::with_capacity(ipsk.len() + salt.len()));
    material.extend_from_slice(ipsk);
    material.extend_from_slice(salt);
    let derived = Zeroizing::new(blake3::derive_key(
        SS2022_IDENTITY_SUBKEY_CONTEXT,
        &material,
    ));
    Zeroizing::new(derived[..key_len].to_vec())
}

/// Computes the 16-byte BLAKE3 identity hash prefix used inside SS-2022 EIH blocks.
#[must_use]
pub fn blake3_identity_hash(psk: &[u8]) -> [u8; 16] {
    let hash = blake3::hash(psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

/// Encrypts a single 16-byte block in place with AES-128-ECB or AES-256-ECB via `aws-lc-rs`.
pub fn aes_ecb_encrypt_block(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let alg = match key.len() {
        16 => &AES_128,
        32 => &AES_256,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("AES-ECB key length must be 16 or 32, got {other}"),
            ));
        }
    };
    let unbound = UnboundCipherKey::new(alg, key)
        .map_err(|_| io::Error::other("invalid AES-ECB key material"))?;
    let encrypting =
        EncryptingKey::ecb(unbound).map_err(|_| io::Error::other("failed to init AES-ECB key"))?;
    encrypting
        .encrypt(block)
        .map_err(|_| io::Error::other("AES-ECB block encryption failed"))?;
    Ok(())
}

/// Decrypts a single 16-byte block in place with AES-128-ECB or AES-256-ECB via `aws-lc-rs`.
pub fn aes_ecb_decrypt_block(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    let alg = match key.len() {
        16 => &AES_128,
        32 => &AES_256,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("AES-ECB key length must be 16 or 32, got {other}"),
            ));
        }
    };
    let unbound = UnboundCipherKey::new(alg, key)
        .map_err(|_| io::Error::other("invalid AES-ECB key material"))?;
    let decrypting =
        DecryptingKey::ecb(unbound).map_err(|_| io::Error::other("failed to init AES-ECB key"))?;
    decrypting
        .decrypt(block, DecryptionContext::None)
        .map_err(|_| io::Error::other("AES-ECB block decryption failed"))?;
    Ok(())
}

/// Maps a [`ShadowsocksCipher`] to its `aws-lc-rs` AEAD algorithm.
#[must_use]
pub fn aead_algorithm(cipher: ShadowsocksCipher) -> &'static AeadAlgorithm {
    match cipher {
        ShadowsocksCipher::Aes128Gcm | ShadowsocksCipher::Blake3_2022Aes128Gcm => &AES_128_GCM,
        ShadowsocksCipher::Aes256Gcm | ShadowsocksCipher::Blake3_2022Aes256Gcm => &AES_256_GCM,
        ShadowsocksCipher::ChaCha20IetfPoly1305
        | ShadowsocksCipher::Blake3_2022ChaCha20Poly1305 => &CHACHA20_POLY1305,
    }
}

/// Constructs an `aws-lc-rs` [`LessSafeKey`] for `cipher` and raw `key` bytes.
pub fn build_aead_key(cipher: ShadowsocksCipher, key: &[u8]) -> io::Result<LessSafeKey> {
    let unbound = UnboundKey::new(aead_algorithm(cipher), key)
        .map_err(|_| io::Error::other("invalid AEAD key length"))?;
    Ok(LessSafeKey::new(unbound))
}

/// Seals `plaintext` with `key` and `nonce` using empty AAD, appending ciphertext and 16-byte tag
/// to `dst`.
pub fn seal_append(
    key: &LessSafeKey,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
    dst: &mut Vec<u8>,
) -> io::Result<()> {
    let start = dst.len();
    dst.extend_from_slice(plaintext);
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut dst[start..],
        )
        .map_err(|_| io::Error::other("AEAD encryption failed"))?;
    dst.extend_from_slice(tag.as_ref());
    Ok(())
}

/// Opens ciphertext plus trailing 16-byte tag in place, returning the decrypted plaintext length.
pub fn open_in_place(
    key: &LessSafeKey,
    nonce: [u8; NONCE_LEN],
    in_out: &mut [u8],
) -> io::Result<usize> {
    if in_out.len() < TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "AEAD ciphertext shorter than 16-byte tag",
        ));
    }
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), in_out)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD authentication failed"))?;
    Ok(plain.len())
}

/// Increments a 96-bit little-endian Shadowsocks AEAD stream nonce by 1, returning `false`
/// without wrapping if the nonce has reached `[0xff; NONCE_LEN]` so a `(key, nonce)` pair is never
/// reused (V001).
pub fn increment_le_nonce(nonce: &mut [u8; NONCE_LEN]) -> bool {
    if nonce.iter().all(|&b| b == u8::MAX) {
        return false;
    }
    for byte in nonce.iter_mut() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
    true
}

/// Fills `buf` with cryptographically secure random bytes from `aws-lc-rs`.
pub fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    aws_lc_rs::rand::fill(buf).map_err(|_| io::Error::other("CSPRNG fill failed"))
}

/// Generates a random non-zero `u64` session identifier.
pub fn random_nonzero_u64() -> io::Result<u64> {
    let mut raw = [0u8; 8];
    loop {
        fill_random(&mut raw)?;
        let val = u64::from_be_bytes(raw);
        if val != 0 {
            return Ok(val);
        }
    }
}

/// Generates random SS-2022 padding length in `1..=900` bytes (SIP022 mandates non-zero padding
/// whenever the first TCP chunk carries no application payload).
pub fn random_ss2022_padding_len() -> io::Result<usize> {
    let mut raw = [0u8; 2];
    fill_random(&mut raw)?;
    Ok(1 + (usize::from(u16::from_be_bytes(raw)) % 900))
}

/// Returns the current UNIX wall-clock timestamp in whole seconds.
#[must_use]
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Validates that `remote_ts` is within [`SS2022_MAX_TIMESTAMP_SKEW_SECS`] (`±30 s`) of `now_ts`.
#[must_use]
pub const fn timestamp_within_window(remote_ts: u64, now_ts: u64) -> bool {
    now_ts.abs_diff(remote_ts) <= SS2022_MAX_TIMESTAMP_SKEW_SECS
}

/// Constant-time byte-slice equality check for request-salt echo verification.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        NONCE_LEN, SS2022_MAX_TIMESTAMP_SKEW_SECS, increment_le_nonce, timestamp_within_window,
    };

    fn decode_le_nonce(nonce: &[u8; NONCE_LEN]) -> u128 {
        u128::from(nonce[0])
            | (u128::from(nonce[1]) << 8)
            | (u128::from(nonce[2]) << 16)
            | (u128::from(nonce[3]) << 24)
            | (u128::from(nonce[4]) << 32)
            | (u128::from(nonce[5]) << 40)
            | (u128::from(nonce[6]) << 48)
            | (u128::from(nonce[7]) << 56)
            | (u128::from(nonce[8]) << 64)
            | (u128::from(nonce[9]) << 72)
            | (u128::from(nonce[10]) << 80)
            | (u128::from(nonce[11]) << 88)
    }

    // Proves 96-bit little-endian stream nonce increment advances by exactly 1 for all non-max
    // values and refuses to wrap at `2^96 - 1` so `(key, nonce)` is never reused (V001, volto D169).
    #[kani::proof]
    #[kani::unwind(14)]
    fn proof_increment_le_nonce_monotonic_and_saturation() {
        let mut nonce: [u8; NONCE_LEN] = kani::any();
        let before = decode_le_nonce(&nonce);
        let advanced = increment_le_nonce(&mut nonce);
        let after = decode_le_nonce(&nonce);
        let max_nonce: u128 = (1u128 << 96) - 1;
        if before == max_nonce {
            assert!(!advanced);
            assert!(after == before);
        } else {
            assert!(advanced);
            assert!(after == before + 1);
        }
    }

    // Proves SS-2022 timestamp skew checking is symmetric, reflexive, and overflow-free across all
    // 2^128 `(remote_ts, now_ts)` pairs including `0` and `u64::MAX` (V001, volto D169).
    #[kani::proof]
    fn proof_timestamp_within_window_symmetry_and_no_overflow() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let ab = timestamp_within_window(a, b);
        let ba = timestamp_within_window(b, a);
        assert!(ab == ba);
        assert!(timestamp_within_window(a, a));
        assert!(ab == (a.abs_diff(b) <= SS2022_MAX_TIMESTAMP_SKEW_SECS));
        assert!(timestamp_within_window(0, SS2022_MAX_TIMESTAMP_SKEW_SECS));
        assert!(!timestamp_within_window(
            0,
            SS2022_MAX_TIMESTAMP_SKEW_SECS + 1
        ));
        assert!(timestamp_within_window(
            u64::MAX,
            u64::MAX - SS2022_MAX_TIMESTAMP_SKEW_SECS
        ));
        assert!(!timestamp_within_window(
            u64::MAX,
            u64::MAX - SS2022_MAX_TIMESTAMP_SKEW_SECS - 1
        ));
    }
}
