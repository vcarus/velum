//! Multi-datagram QUIC v1 (RFC 9001) and QUIC v2 (RFC 9369) Initial SNI sniffer (V001).

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::hkdf;
use velum_core_types::DomainSource;

use crate::{MAX_QUIC_INITIAL_DATAGRAMS, MAX_SNIFF_BYTES, SniffVerdict, tls};

const QUIC_VERSION_1: u32 = 0x0000_0001;
const QUIC_VERSION_2: u32 = 0x6b33_43cf;

/// RFC 9001 Section 5.2 QUIC v1 initial salt.
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 3.2 QUIC v2 initial salt.
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const QUIC_MAX_CID_LEN: usize = 20;
const QUIC_AEAD_TAG_LEN: usize = 16;
const QUIC_HP_SAMPLE_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuicVersion {
    V1,
    V2,
}

impl QuicVersion {
    fn from_wire(version: u32) -> Option<Self> {
        match version {
            QUIC_VERSION_1 => Some(Self::V1),
            QUIC_VERSION_2 => Some(Self::V2),
            _ => None,
        }
    }

    const fn initial_long_type(self) -> u8 {
        match self {
            // RFC 9000 Section 17.2.2: v1 Initial packet type is 0b00.
            Self::V1 => 0b00,
            // RFC 9369 Section 3.2: v2 Initial packet type is 0b01.
            Self::V2 => 0b01,
        }
    }

    const fn retry_long_type(self) -> u8 {
        match self {
            Self::V1 => 0b11,
            Self::V2 => 0b00,
        }
    }

    const fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::V1 => &QUIC_V1_INITIAL_SALT,
            Self::V2 => &QUIC_V2_INITIAL_SALT,
        }
    }

    const fn key_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic key",
            Self::V2 => b"quicv2 key",
        }
    }

    const fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic iv",
            Self::V2 => b"quicv2 iv",
        }
    }

    const fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V1 => b"quic hp",
            Self::V2 => b"quicv2 hp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitialKeyMaterial {
    pub(crate) key: [u8; 16],
    pub(crate) iv: [u8; 12],
    pub(crate) hp: [u8; 16],
}

struct ExactLen(usize);

impl hkdf::KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derives QUIC client Initial AEAD key, IV, and header protection key per RFC 9001 / RFC 9369.
pub(crate) fn derive_client_initial_keys(
    version: QuicVersion,
    dcid: &[u8],
) -> Option<InitialKeyMaterial> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, version.initial_salt());
    let initial_prk = salt.extract(dcid);

    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"client in", &mut client_secret)?;

    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, version.key_label(), &mut key)?;
    hkdf_expand_label(&client_prk, version.iv_label(), &mut iv)?;
    hkdf_expand_label(&client_prk, version.hp_label(), &mut hp)?;

    Some(InitialKeyMaterial { key, iv, hp })
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let out_len = u16::try_from(out.len()).ok()?;
    let full_label_len = u8::try_from(6usize.checked_add(label.len())?).ok()?;
    let len_bytes = out_len.to_be_bytes();
    let prefix = [len_bytes[0], len_bytes[1], full_label_len];
    let info: [&[u8]; 4] = [&prefix, b"tls13 ", label, &[0u8]];
    prk.expand(&info, ExactLen(out.len())).ok()?.fill(out).ok()
}

struct BoundInitialState {
    version: QuicVersion,
    dcid: Vec<u8>,
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: EncryptingKey,
    largest_pn: Option<u64>,
}

impl BoundInitialState {
    fn from_dcid(version: QuicVersion, dcid: &[u8]) -> Option<Self> {
        let material = derive_client_initial_keys(version, dcid)?;
        let unbound_aead = UnboundKey::new(&AES_128_GCM, &material.key).ok()?;
        let aead = LessSafeKey::new(unbound_aead);
        let unbound_hp = UnboundCipherKey::new(&AES_128, &material.hp).ok()?;
        let hp = EncryptingKey::ecb(unbound_hp).ok()?;
        Some(Self {
            version,
            dcid: dcid.to_vec(),
            aead,
            iv: material.iv,
            hp,
            largest_pn: None,
        })
    }

    fn header_mask(&self, sample: &[u8]) -> Option<[u8; QUIC_HP_SAMPLE_LEN]> {
        if sample.len() != QUIC_HP_SAMPLE_LEN {
            return None;
        }
        let mut block = [0u8; QUIC_HP_SAMPLE_LEN];
        block.copy_from_slice(sample);
        self.hp.encrypt(&mut block).ok()?;
        Some(block)
    }
}

/// Bounded 16 KiB stream reassembler supporting out-of-order and overlapping QUIC `CRYPTO` frames.
#[derive(Debug, Default)]
struct CryptoReassembler {
    buf: Vec<u8>,
    ranges: Vec<(usize, usize)>,
}

impl CryptoReassembler {
    fn insert(&mut self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        if start >= MAX_SNIFF_BYTES {
            return;
        }
        let end = start.saturating_add(data.len()).min(MAX_SNIFF_BYTES);
        let copy_len = end - start;
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        self.buf[start..end].copy_from_slice(&data[..copy_len]);
        self.insert_range(start, end);
    }

    fn insert_range(&mut self, start: usize, end: usize) {
        self.ranges.push((start, end));
        self.ranges.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.ranges.len());
        for (s, e) in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
                continue;
            }
            merged.push((s, e));
        }
        self.ranges = merged;
    }

    fn contiguous_prefix(&self) -> &[u8] {
        match self.ranges.first() {
            Some(&(0, end)) => &self.buf[..end],
            _ => &[],
        }
    }
}

/// Stateful per-flow QUIC v1 and QUIC v2 Initial SNI sniffer bounded to
/// [`MAX_QUIC_INITIAL_DATAGRAMS`] datagrams and [`MAX_SNIFF_BYTES`] of `CRYPTO` data (V001).
pub struct QuicInitialSniffer {
    bound: Option<BoundInitialState>,
    crypto: CryptoReassembler,
    datagrams_seen: usize,
    terminal: Option<SniffVerdict>,
}

impl Default for QuicInitialSniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicInitialSniffer {
    /// Creates an empty QUIC Initial sniffer for a new UDP flow.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bound: None,
            crypto: CryptoReassembler::default(),
            datagrams_seen: 0,
            terminal: None,
        }
    }

    /// Returns the number of UDP datagrams fed into this sniffer so far.
    #[must_use]
    pub const fn datagrams_seen(&self) -> usize {
        self.datagrams_seen
    }

    /// Returns the number of contiguous reassembled `CRYPTO` bytes available starting at offset 0.
    #[must_use]
    pub fn contiguous_crypto_bytes(&self) -> usize {
        self.crypto.contiguous_prefix().len()
    }

    /// Feeds one UDP datagram into the sniffer and returns the updated [`SniffVerdict`].
    ///
    /// Supports coalesced QUIC packets inside a single datagram, out-of-order and overlapping
    /// `CRYPTO` frames across up to [`MAX_QUIC_INITIAL_DATAGRAMS`] datagrams, and both QUIC v1
    /// (`0x0000_0001`) and QUIC v2 (`0x6b33_43cf`).
    pub fn feed(&mut self, datagram: &[u8]) -> SniffVerdict {
        if let Some(verdict) = &self.terminal {
            return verdict.clone();
        }
        if self.datagrams_seen >= MAX_QUIC_INITIAL_DATAGRAMS {
            self.terminal = Some(SniffVerdict::NoMatch);
            return SniffVerdict::NoMatch;
        }
        self.datagrams_seen += 1;

        let decrypted_any = self.process_datagram(datagram);

        // Reject non-QUIC UDP flows immediately on the first datagram so DNS/STUN do not stall.
        if self.bound.is_none() && !decrypted_any {
            self.terminal = Some(SniffVerdict::NoMatch);
            return SniffVerdict::NoMatch;
        }

        let contig = self.crypto.contiguous_prefix();
        if !contig.is_empty() {
            match tls::parse_client_hello_sni(contig, DomainSource::SniffQuicSni) {
                verdict @ SniffVerdict::Matched { .. } => {
                    self.terminal = Some(verdict.clone());
                    return verdict;
                }
                SniffVerdict::NoMatch => {
                    self.terminal = Some(SniffVerdict::NoMatch);
                    return SniffVerdict::NoMatch;
                }
                SniffVerdict::NeedMore => {}
            }
        }

        if self.datagrams_seen >= MAX_QUIC_INITIAL_DATAGRAMS || contig.len() >= MAX_SNIFF_BYTES {
            self.terminal = Some(SniffVerdict::NoMatch);
            return SniffVerdict::NoMatch;
        }

        SniffVerdict::NeedMore
    }

    fn process_datagram(&mut self, datagram: &[u8]) -> bool {
        let mut offset = 0usize;
        let mut decrypted_any = false;

        while offset < datagram.len() {
            let slice = &datagram[offset..];
            let Some(first_byte) = slice.first().copied() else {
                break;
            };
            // Only QUIC long-header packets with the fixed bit set carry a length and can coalesce.
            if (first_byte & 0x80) == 0 || (first_byte & 0x40) == 0 || slice.len() < 7 {
                break;
            }
            let version_raw = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
            let Some(version) = QuicVersion::from_wire(version_raw) else {
                break;
            };

            let mut pos = 5usize;
            let dcid_len = usize::from(slice[pos]);
            pos += 1;
            if dcid_len > QUIC_MAX_CID_LEN || pos + dcid_len >= slice.len() {
                break;
            }
            let dcid = &slice[pos..pos + dcid_len];
            pos += dcid_len;

            let scid_len = usize::from(slice[pos]);
            pos += 1;
            if scid_len > QUIC_MAX_CID_LEN || pos + scid_len > slice.len() {
                break;
            }
            pos += scid_len;

            let pkt_type = (first_byte & 0x30) >> 4;
            if pkt_type == version.retry_long_type() {
                // Retry packets carry no length field and terminate coalescing.
                break;
            }

            if pkt_type != version.initial_long_type() {
                // Skip coalesced 0-RTT or Handshake packets to inspect any trailing Initial packet.
                let Some((payload_len_u64, consumed)) = decode_varint(&slice[pos..]) else {
                    break;
                };
                pos += consumed;
                let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                    break;
                };
                let Some(next) = pos.checked_add(payload_len) else {
                    break;
                };
                if next > slice.len() {
                    break;
                }
                offset += next;
                continue;
            }

            // Initial packet: variable-length token followed by variable-length payload length.
            let Some((token_len_u64, consumed)) = decode_varint(&slice[pos..]) else {
                break;
            };
            pos += consumed;
            let Ok(token_len) = usize::try_from(token_len_u64) else {
                break;
            };
            let Some(after_token) = pos.checked_add(token_len) else {
                break;
            };
            if after_token > slice.len() {
                break;
            }
            pos = after_token;

            let Some((payload_len_u64, consumed)) = decode_varint(&slice[pos..]) else {
                break;
            };
            pos += consumed;
            let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                break;
            };
            let pn_offset = pos;
            let Some(pkt_end) = pn_offset.checked_add(payload_len) else {
                break;
            };
            if pkt_end > slice.len() {
                break;
            }

            if self.try_decrypt_initial_packet(version, dcid, &slice[..pkt_end], pn_offset) {
                decrypted_any = true;
            }
            offset += pkt_end;
        }

        decrypted_any
    }

    fn try_decrypt_initial_packet(
        &mut self,
        version: QuicVersion,
        dcid: &[u8],
        packet: &[u8],
        pn_offset: usize,
    ) -> bool {
        let payload_len = packet.len().saturating_sub(pn_offset);
        // Header protection sampling starts at pn_offset + 4 and requires 16 contiguous bytes.
        if payload_len < 4 + QUIC_HP_SAMPLE_LEN {
            return false;
        }

        let mut candidate_state = None;
        let state = if let Some(bound) = self.bound.as_ref() {
            if bound.version != version || bound.dcid.as_slice() != dcid {
                return false;
            }
            bound
        } else {
            let Some(derived) = BoundInitialState::from_dcid(version, dcid) else {
                return false;
            };
            candidate_state.insert(derived)
        };

        let sample = &packet[pn_offset + 4..pn_offset + 4 + QUIC_HP_SAMPLE_LEN];
        let Some(mask) = state.header_mask(sample) else {
            return false;
        };

        let unmasked_first = packet[0] ^ (mask[0] & 0x0f);
        let pn_len = usize::from(unmasked_first & 0x03) + 1;
        if payload_len < pn_len + QUIC_AEAD_TAG_LEN {
            return false;
        }

        let mut unmasked_header = Vec::with_capacity(pn_offset + pn_len);
        unmasked_header.push(unmasked_first);
        unmasked_header.extend_from_slice(&packet[1..pn_offset]);
        let mut truncated_pn = 0u64;
        for i in 0..pn_len {
            let b = packet[pn_offset + i] ^ mask[1 + i];
            unmasked_header.push(b);
            truncated_pn = (truncated_pn << 8) | u64::from(b);
        }

        let pn = decode_packet_number(state.largest_pn, truncated_pn, pn_len);
        let nonce = make_nonce(&state.iv, pn);
        let mut ciphertext = packet[pn_offset + pn_len..].to_vec();
        let Ok(plaintext) =
            state
                .aead
                .open_in_place(nonce, Aad::from(&unmasked_header), &mut ciphertext)
        else {
            return false;
        };

        // Commit DCID binding only after AEAD authentication succeeds to resist spoofed datagrams.
        if let Some(mut bound) = candidate_state {
            bound.largest_pn = Some(pn);
            self.bound = Some(bound);
        } else if let Some(bound) = self.bound.as_mut() {
            bound.largest_pn = Some(bound.largest_pn.map_or(pn, |prev| prev.max(pn)));
        }

        extract_crypto_frames(plaintext, &mut self.crypto);
        true
    }
}

/// Convenience helper for single-datagram QUIC v1 or QUIC v2 Initial SNI sniffing.
#[must_use]
pub fn sniff_quic_initial(datagram: &[u8]) -> SniffVerdict {
    let mut sniffer = QuicInitialSniffer::new();
    sniffer.feed(datagram)
}

pub(crate) fn make_nonce(iv: &[u8; 12], pn: u64) -> Nonce {
    let mut nonce = *iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }
    Nonce::assume_unique_for_key(nonce)
}

/// Decodes a QUIC variable-length integer per RFC 9000 Section 16.
pub(crate) fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << usize::from(first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Reconstructs a full QUIC packet number per RFC 9000 Appendix A.3.
fn decode_packet_number(largest_pn: Option<u64>, truncated_pn: u64, pn_len: usize) -> u64 {
    let Some(largest) = largest_pn else {
        return truncated_pn;
    };
    let expected = largest.saturating_add(1);
    let pn_nbits = u32::try_from(pn_len.clamp(1, 4) * 8).unwrap_or(32);
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate = (expected & !pn_mask) | (truncated_pn & pn_mask);
    // Use checked/saturating half-window bounds so extreme `largest_pn` values near `u64::MAX`
    // never panic under overflow checks (V001, volto D169).
    if candidate
        .checked_add(pn_hwin)
        .is_some_and(|sum| sum <= expected)
        && candidate < (1u64 << 62) - pn_win
    {
        candidate + pn_win
    } else if candidate > expected.saturating_add(pn_hwin) && candidate >= pn_win {
        candidate - pn_win
    } else {
        candidate
    }
}

fn extract_crypto_frames(plaintext: &[u8], reassembler: &mut CryptoReassembler) {
    let mut pos = 0usize;
    while pos < plaintext.len() {
        let frame_type = plaintext[pos];
        pos += 1;
        match frame_type {
            // PADDING (0x00) and PING (0x01) carry no body.
            0x00 | 0x01 => {}
            // ACK (0x02) and ACK with ECN counts (0x03).
            0x02 | 0x03 => {
                let Some((_, c1)) = decode_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += c1;
                let Some((_, c2)) = decode_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += c2;
                let Some((range_count, c3)) = decode_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += c3;
                let Some((_, c4)) = decode_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += c4;
                // Bound loop iterations to remaining bytes to prevent crafted ACK CPU spins.
                let Ok(ranges) = usize::try_from(range_count) else {
                    break;
                };
                if ranges > (plaintext.len() - pos) / 2 {
                    break;
                }
                let mut ok = true;
                for _ in 0..ranges {
                    let Some((_, cg)) = decode_varint(&plaintext[pos..]) else {
                        ok = false;
                        break;
                    };
                    pos += cg;
                    let Some((_, cl)) = decode_varint(&plaintext[pos..]) else {
                        ok = false;
                        break;
                    };
                    pos += cl;
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let Some((_, ce)) = decode_varint(&plaintext[pos..]) else {
                            ok = false;
                            break;
                        };
                        pos += ce;
                    }
                    if !ok {
                        break;
                    }
                }
            }
            // CRYPTO (0x06): offset varint, length varint, payload bytes.
            0x06 => {
                let Some((crypto_offset, c1)) = decode_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += c1;
                let Some((crypto_len_u64, c2)) = decode_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += c2;
                let Ok(crypto_len) = usize::try_from(crypto_len_u64) else {
                    break;
                };
                let Some(end) = pos.checked_add(crypto_len) else {
                    break;
                };
                if end > plaintext.len() {
                    break;
                }
                reassembler.insert(crypto_offset, &plaintext[pos..end]);
                pos = end;
            }
            // Unknown or unexpected Initial frame type; stop safely without losing prior chunks.
            _ => break,
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{decode_packet_number, decode_varint};

    // Proves RFC 9000 Section 16 varint decoding totality, exact length classification, and 62-bit
    // value bound over all 2^64 byte patterns and prefix lengths 0..=8 (V001, volto D169).
    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_quic_decode_varint_totality_and_bounds() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 8);

        let expected_ok = len > 0 && len >= (1usize << usize::from(raw[0] >> 6));
        match decode_varint(&raw[..len]) {
            Some((val, used)) => {
                assert!(expected_ok);
                assert!(used == 1 || used == 2 || used == 4 || used == 8);
                assert!(used == (1usize << usize::from(raw[0] >> 6)));
                assert!(used <= len);
                assert!(val <= (1u64 << 62) - 1);
            }
            None => {
                assert!(!expected_ok);
            }
        }
    }

    // Proves RFC 9000 Appendix A.3 packet number reconstruction is exact for every packet number
    // inside the half-window `(expected - pn_hwin, expected + pn_hwin]` across all 1..=4 byte
    // wire widths (V001, volto D169).
    #[kani::proof]
    fn proof_quic_decode_packet_number_rfc9000_half_window() {
        let largest: u64 = kani::any();
        let pn_len: usize = kani::any();
        let true_pn: u64 = kani::any();
        kani::assume(largest <= (1u64 << 62) - 2);
        kani::assume((1..=4).contains(&pn_len));
        kani::assume(true_pn <= (1u64 << 62) - 1);

        let expected = largest + 1;
        let pn_win = 1u64 << (pn_len * 8);
        let pn_hwin = pn_win / 2;
        kani::assume(true_pn + pn_hwin > expected && expected + pn_hwin >= true_pn);

        let truncated = true_pn & (pn_win - 1);
        let decoded = decode_packet_number(Some(largest), truncated, pn_len);
        assert!(decoded == true_pn);
    }

    // Proves `decode_packet_number` never overflows or panics for arbitrary 64-bit `largest_pn`,
    // `truncated_pn`, and `pn_len`, while preserving the low `pn_len` wire bits (V001, volto D169).
    #[kani::proof]
    fn proof_quic_decode_packet_number_totality_and_no_overflow() {
        let has_largest: bool = kani::any();
        let largest: u64 = kani::any();
        let truncated_pn: u64 = kani::any();
        let pn_len: usize = kani::any();

        let largest_opt = if has_largest { Some(largest) } else { None };
        let decoded = decode_packet_number(largest_opt, truncated_pn, pn_len);
        if has_largest {
            let clamped = pn_len.clamp(1, 4);
            let pn_mask = (1u64 << (clamped * 8)) - 1;
            assert!((decoded & pn_mask) == (truncated_pn & pn_mask));
        } else {
            assert!(decoded == truncated_pn);
        }
    }
}
