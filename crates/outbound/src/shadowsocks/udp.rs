//! Shadowsocks classical AEAD and SS-2022 UDP relay with EIH, pure-Rust XChaCha20-Poly1305, and
//! a 64-packet sliding anti-replay window per server session (V001).

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::aead::LessSafeKey;
use velum_core_types::{BoxFuture, DialError, PacketBuf, ProxyDatagram, TargetAddr};
use zeroize::Zeroizing;

use super::addr::{decode_target_addr, encode_target_addr, encoded_addr_len};
use super::crypto::{
    NONCE_LEN, TAG_LEN, XCHACHA_NONCE_LEN, aes_ecb_decrypt_block, aes_ecb_encrypt_block,
    blake3_identity_hash, build_aead_key, constant_time_eq, derive_2022_session_subkey,
    derive_classical_subkey, fill_random, hchacha20, open_in_place, random_nonzero_u64,
    random_ss2022_padding_len, seal_append, timestamp_within_window, unix_timestamp_secs,
};
use crate::ShadowsocksCipher;

/// SS-2022 UDP client request packet type (`0x00`).
const SS2022_UDP_CLIENT_TYPE: u8 = 0x00;

/// SS-2022 UDP server response packet type (`0x01`).
const SS2022_UDP_SERVER_TYPE: u8 = 0x01;

/// Maximum concurrent server session replay windows tracked per UDP association to handle clean
/// server session rollovers without dropping briefly reordered tail packets.
pub const MAX_TRACKED_SERVER_SESSIONS: usize = 4;

/// Number of recent outbound classical AEAD UDP salts retained to block active UDP reflection
/// attacks (V001).
const RECENT_CLASSICAL_SALT_SLOTS: usize = 64;

/// Maximum salt length across classical AEAD Shadowsocks ciphers (32 bytes).
const MAX_CLASSICAL_SALT_LEN: usize = 32;

/// Fixed 64-slot ring buffer storing recent outbound classical AEAD UDP salts.
struct RecentSaltRing {
    slots: [[u8; MAX_CLASSICAL_SALT_LEN]; RECENT_CLASSICAL_SALT_SLOTS],
    lens: [u8; RECENT_CLASSICAL_SALT_SLOTS],
    next: usize,
}

impl RecentSaltRing {
    const fn new() -> Self {
        Self {
            slots: [[0u8; MAX_CLASSICAL_SALT_LEN]; RECENT_CLASSICAL_SALT_SLOTS],
            lens: [0u8; RECENT_CLASSICAL_SALT_SLOTS],
            next: 0,
        }
    }

    fn record(&mut self, salt: &[u8]) {
        let len = salt.len().min(MAX_CLASSICAL_SALT_LEN);
        self.slots[self.next][..len].copy_from_slice(&salt[..len]);
        self.lens[self.next] = u8::try_from(len).unwrap_or(0);
        self.next = (self.next + 1) % RECENT_CLASSICAL_SALT_SLOTS;
    }

    fn contains(&self, salt: &[u8]) -> bool {
        for (slot, &slot_len) in self.slots.iter().zip(self.lens.iter()) {
            let len = usize::from(slot_len);
            if len != 0 && len == salt.len() && constant_time_eq(&slot[..len], salt) {
                return true;
            }
        }
        false
    }
}

/// 64-packet sliding anti-replay window tracking received `packet_id` values for one SS-2022
/// server session (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntiReplayWindow {
    initialized: bool,
    max_packet_id: u64,
    /// Bit `0` corresponds to `max_packet_id`, bit `k` to `max_packet_id - k` (`0 <= k < 64`).
    bitmap: u64,
}

impl Default for AntiReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl AntiReplayWindow {
    /// Creates an empty sliding window accepting the first packet of any sequence number.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initialized: false,
            max_packet_id: 0,
            bitmap: 0,
        }
    }

    /// Checks and records `packet_id`, returning `true` if the packet is fresh and `false` if it
    /// is a duplicate or older than the 64-packet sliding window.
    pub fn check_and_insert(&mut self, packet_id: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_packet_id = packet_id;
            self.bitmap = 1;
            return true;
        }

        if packet_id > self.max_packet_id {
            let shift = packet_id - self.max_packet_id;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_packet_id = packet_id;
            return true;
        }

        let diff = self.max_packet_id - packet_id;
        if diff >= 64 {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }

    /// Returns the highest accepted `packet_id` if any packet has been recorded.
    #[must_use]
    pub const fn max_packet_id(&self) -> Option<u64> {
        if self.initialized {
            Some(self.max_packet_id)
        } else {
            None
        }
    }
}

struct ServerSessionEntry {
    server_session_id: u64,
    window: AntiReplayWindow,
    aes_key: Option<Arc<LessSafeKey>>,
}

/// Bounded LRU-ordered set of per-`server_session_id` anti-replay windows and cached AES-2022
/// session keys supporting smooth server session rollover.
pub struct SessionReplayTracker {
    entries: VecDeque<ServerSessionEntry>,
}

impl Default for SessionReplayTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionReplayTracker {
    /// Creates an empty session replay tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_TRACKED_SERVER_SESSIONS),
        }
    }

    /// Checks and records `(server_session_id, packet_id)`, optionally caching its authenticated
    /// AES-2022 session key, and rotating out the oldest session when more than
    /// [`MAX_TRACKED_SERVER_SESSIONS`] distinct sessions are seen.
    fn check_and_insert_with_key(
        &mut self,
        server_session_id: u64,
        packet_id: u64,
        aes_key: Option<Arc<LessSafeKey>>,
    ) -> bool {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|entry| entry.server_session_id == server_session_id)
        {
            let mut entry = self.entries.remove(pos).expect("valid index");
            let accepted = entry.window.check_and_insert(packet_id);
            if accepted && entry.aes_key.is_none() {
                entry.aes_key = aes_key;
            }
            self.entries.push_back(entry);
            return accepted;
        }

        if self.entries.len() >= MAX_TRACKED_SERVER_SESSIONS {
            self.entries.pop_front();
        }
        let mut window = AntiReplayWindow::new();
        let accepted = window.check_and_insert(packet_id);
        self.entries.push_back(ServerSessionEntry {
            server_session_id,
            window,
            aes_key,
        });
        accepted
    }

    /// Checks and records `(server_session_id, packet_id)`, rotating out the oldest session when
    /// more than [`MAX_TRACKED_SERVER_SESSIONS`] distinct sessions are seen.
    pub fn check_and_insert(&mut self, server_session_id: u64, packet_id: u64) -> bool {
        self.check_and_insert_with_key(server_session_id, packet_id, None)
    }

    #[cfg(test)]
    pub(crate) fn reset_for_test(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    pub(crate) fn tracked_snapshot_for_test(
        &self,
    ) -> (
        usize,
        [(u64, AntiReplayWindow); MAX_TRACKED_SERVER_SESSIONS],
    ) {
        let mut out = std::array::from_fn(|_| (0u64, AntiReplayWindow::new()));
        let len = self.entries.len();
        for (idx, entry) in self.entries.iter().enumerate() {
            out[idx] = (entry.server_session_id, entry.window.clone());
        }
        (len, out)
    }

    /// Returns a cached AES-2022 AEAD key for `server_session_id`, deriving one without inserting
    /// into the replay table until authentication succeeds.
    fn get_or_derive_aes_key(
        &self,
        cipher: ShadowsocksCipher,
        user_key: &[u8],
        server_session_id: u64,
    ) -> io::Result<Arc<LessSafeKey>> {
        if let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.server_session_id == server_session_id)
            && let Some(key) = &entry.aes_key
        {
            return Ok(key.clone());
        }
        let subkey = derive_2022_session_subkey(
            user_key,
            &server_session_id.to_be_bytes(),
            cipher.key_len(),
        );
        Ok(Arc::new(build_aead_key(cipher, &subkey)?))
    }
}

/// Full-cone Shadowsocks classical AEAD / SS-2022 UDP association implementing [`ProxyDatagram`].
pub struct ShadowsocksUdpDatagram {
    cipher: ShadowsocksCipher,
    user_key: Zeroizing<Vec<u8>>,
    identity_keys: Vec<Zeroizing<Vec<u8>>>,
    aes_client_key: Option<LessSafeKey>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    replay: Mutex<SessionReplayTracker>,
    recent_classical_salts: Mutex<RecentSaltRing>,
    server_target: TargetAddr,
    outer: Box<dyn ProxyDatagram>,
    mtu_overhead: u16,
}

impl ShadowsocksUdpDatagram {
    /// Wraps an outer [`ProxyDatagram`] targeting `server_target` into a Shadowsocks UDP
    /// association.
    pub fn new(
        cipher: ShadowsocksCipher,
        user_key: Zeroizing<Vec<u8>>,
        identity_keys: Vec<Zeroizing<Vec<u8>>>,
        server_target: TargetAddr,
        outer: Box<dyn ProxyDatagram>,
    ) -> Result<Self, DialError> {
        let client_session_id =
            random_nonzero_u64().map_err(|err| DialError::PreConnect(err.to_string()))?;
        let aes_client_key = match cipher {
            ShadowsocksCipher::Blake3_2022Aes128Gcm | ShadowsocksCipher::Blake3_2022Aes256Gcm => {
                let subkey = derive_2022_session_subkey(
                    &user_key,
                    &client_session_id.to_be_bytes(),
                    cipher.key_len(),
                );
                Some(
                    build_aead_key(cipher, &subkey)
                        .map_err(|err| DialError::PreConnect(err.to_string()))?,
                )
            }
            _ => None,
        };

        let own = super::udp_mtu_overhead(cipher, identity_keys.len());
        let mtu_overhead = own.saturating_add(outer.mtu_overhead());

        Ok(Self {
            cipher,
            user_key,
            identity_keys,
            aes_client_key,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
            replay: Mutex::new(SessionReplayTracker::new()),
            recent_classical_salts: Mutex::new(RecentSaltRing::new()),
            server_target,
            outer,
            mtu_overhead,
        })
    }

    /// Encrypts one outbound UDP payload for `target` into wire bytes ready for `self.outer`.
    fn encrypt_outbound(&self, target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, DialError> {
        match self.cipher {
            ShadowsocksCipher::Aes128Gcm
            | ShadowsocksCipher::Aes256Gcm
            | ShadowsocksCipher::ChaCha20IetfPoly1305 => self.encrypt_classical(target, payload),
            ShadowsocksCipher::Blake3_2022Aes128Gcm | ShadowsocksCipher::Blake3_2022Aes256Gcm => {
                self.encrypt_ss2022_aes(target, payload)
            }
            ShadowsocksCipher::Blake3_2022ChaCha20Poly1305 => {
                self.encrypt_ss2022_chacha(target, payload)
            }
        }
    }

    /// Allocates the next monotonic SS-2022 UDP packet ID, failing closed before `u64::MAX` can
    /// wrap so `(session_id, packet_id)` nonces are never reused (V001).
    fn allocate_packet_id(&self) -> Result<u64, DialError> {
        self.next_packet_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                if cur == u64::MAX { None } else { Some(cur + 1) }
            })
            .map_err(|_| {
                DialError::PostConnect(io::Error::other("SS-2022 UDP packet_id space exhausted"))
            })
    }

    fn encrypt_classical(&self, target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, DialError> {
        let salt_len = self.cipher.salt_len();
        let mut salt = vec![0u8; salt_len];
        fill_random(&mut salt).map_err(DialError::PostConnect)?;
        {
            let mut ring = self
                .recent_classical_salts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ring.record(&salt);
        }
        let subkey = derive_classical_subkey(&self.user_key, &salt, self.cipher.key_len())
            .map_err(DialError::PostConnect)?;
        let key = build_aead_key(self.cipher, &subkey).map_err(DialError::PostConnect)?;

        let addr_len = encoded_addr_len(target)?;
        let mut plain = Vec::with_capacity(addr_len + payload.len());
        encode_target_addr(target, &mut plain)?;
        plain.extend_from_slice(payload);

        let mut wire = Vec::with_capacity(salt_len + plain.len() + TAG_LEN);
        wire.extend_from_slice(&salt);
        seal_append(&key, [0u8; NONCE_LEN], &plain, &mut wire).map_err(DialError::PostConnect)?;
        Ok(wire)
    }

    fn encrypt_ss2022_aes(
        &self,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialError> {
        let packet_id = self.allocate_packet_id()?;
        let mut header_plain = [0u8; 16];
        header_plain[..8].copy_from_slice(&self.client_session_id.to_be_bytes());
        header_plain[8..16].copy_from_slice(&packet_id.to_be_bytes());

        // SIP022 AES-2022 UDP uses the trailing 12 bytes of plaintext [session_id || packet_id]
        // (last 4 bytes of session_id + 8 bytes of packet_id) as the AES-GCM nonce.
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&header_plain[4..16]);

        let addr_len = encoded_addr_len(target)?;
        let padding_len = if payload.is_empty() {
            random_ss2022_padding_len().map_err(DialError::PostConnect)?
        } else {
            0
        };
        let padding_u16 = u16::try_from(padding_len)
            .map_err(|_| DialError::PostConnect(io::Error::other("padding overflow")))?;

        let mut body_plain = Vec::with_capacity(1 + 8 + 2 + padding_len + addr_len + payload.len());
        body_plain.push(SS2022_UDP_CLIENT_TYPE);
        body_plain.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        body_plain.extend_from_slice(&padding_u16.to_be_bytes());
        if padding_len > 0 {
            let start = body_plain.len();
            body_plain.resize(start + padding_len, 0);
            fill_random(&mut body_plain[start..]).map_err(DialError::PostConnect)?;
        }
        encode_target_addr(target, &mut body_plain)?;
        body_plain.extend_from_slice(payload);

        let eih_len = self.identity_keys.len() * 16;
        let mut wire = Vec::with_capacity(16 + eih_len + body_plain.len() + TAG_LEN);

        // Encrypt the separate 16-byte header under iPSK_0 (or user_key when EIH is absent).
        let first_key = self
            .identity_keys
            .first()
            .map_or(self.user_key.as_slice(), |k| k.as_slice());
        let mut header_enc = header_plain;
        aes_ecb_encrypt_block(first_key, &mut header_enc).map_err(DialError::PostConnect)?;
        wire.extend_from_slice(&header_enc);

        // SIP022 UDP EIH: AES_ECB(iPSK_i, blake3(next_PSK)[0..16] XOR header_plain).
        for (idx, ipsk) in self.identity_keys.iter().enumerate() {
            let next_psk = self
                .identity_keys
                .get(idx + 1)
                .map_or(self.user_key.as_slice(), |k| k.as_slice());
            let mut block = blake3_identity_hash(next_psk);
            for (dst, src) in block.iter_mut().zip(header_plain.iter()) {
                *dst ^= *src;
            }
            aes_ecb_encrypt_block(ipsk, &mut block).map_err(DialError::PostConnect)?;
            wire.extend_from_slice(&block);
        }

        let key = self
            .aes_client_key
            .as_ref()
            .ok_or_else(|| DialError::PostConnect(io::Error::other("missing AES-2022 UDP key")))?;
        seal_append(key, nonce, &body_plain, &mut wire).map_err(DialError::PostConnect)?;
        Ok(wire)
    }

    fn encrypt_ss2022_chacha(
        &self,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialError> {
        let packet_id = self.allocate_packet_id()?;
        let mut xnonce = [0u8; XCHACHA_NONCE_LEN];
        fill_random(&mut xnonce).map_err(DialError::PostConnect)?;

        let psk: &[u8; 32] =
            self.user_key.as_slice().try_into().map_err(|_| {
                DialError::PostConnect(io::Error::other("ChaCha20-2022 key != 32B"))
            })?;
        let h_nonce: &[u8; 16] = xnonce[..16]
            .try_into()
            .expect("slice length matches 16 bytes");
        let subkey = Zeroizing::new(hchacha20(psk, h_nonce));
        let mut chacha_nonce = [0u8; NONCE_LEN];
        chacha_nonce[4..12].copy_from_slice(&xnonce[16..24]);

        let addr_len = encoded_addr_len(target)?;
        let padding_len = if payload.is_empty() {
            random_ss2022_padding_len().map_err(DialError::PostConnect)?
        } else {
            0
        };
        let padding_u16 = u16::try_from(padding_len)
            .map_err(|_| DialError::PostConnect(io::Error::other("padding overflow")))?;

        let mut plain =
            Vec::with_capacity(8 + 8 + 1 + 8 + 2 + padding_len + addr_len + payload.len());
        plain.extend_from_slice(&self.client_session_id.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.push(SS2022_UDP_CLIENT_TYPE);
        plain.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        plain.extend_from_slice(&padding_u16.to_be_bytes());
        if padding_len > 0 {
            let start = plain.len();
            plain.resize(start + padding_len, 0);
            fill_random(&mut plain[start..]).map_err(DialError::PostConnect)?;
        }
        encode_target_addr(target, &mut plain)?;
        plain.extend_from_slice(payload);

        let key = build_aead_key(self.cipher, &*subkey).map_err(DialError::PostConnect)?;
        let mut wire = Vec::with_capacity(XCHACHA_NONCE_LEN + plain.len() + TAG_LEN);
        wire.extend_from_slice(&xnonce);
        seal_append(&key, chacha_nonce, &plain, &mut wire).map_err(DialError::PostConnect)?;
        Ok(wire)
    }

    /// Decrypts and validates one inbound UDP wire datagram from the Shadowsocks server.
    fn decrypt_inbound(&self, wire: &mut [u8]) -> io::Result<(TargetAddr, PacketBuf)> {
        match self.cipher {
            ShadowsocksCipher::Aes128Gcm
            | ShadowsocksCipher::Aes256Gcm
            | ShadowsocksCipher::ChaCha20IetfPoly1305 => self.decrypt_classical(wire),
            ShadowsocksCipher::Blake3_2022Aes128Gcm | ShadowsocksCipher::Blake3_2022Aes256Gcm => {
                self.decrypt_ss2022_aes(wire)
            }
            ShadowsocksCipher::Blake3_2022ChaCha20Poly1305 => self.decrypt_ss2022_chacha(wire),
        }
    }

    fn decrypt_classical(&self, wire: &mut [u8]) -> io::Result<(TargetAddr, PacketBuf)> {
        let salt_len = self.cipher.salt_len();
        if wire.len() < salt_len + TAG_LEN + 7 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "classical Shadowsocks UDP packet too short",
            ));
        }
        let (salt, body) = wire.split_at_mut(salt_len);
        // Reject any inbound classical UDP datagram echoing one of our recent outbound salts to
        // block active UDP reflection attacks (V001).
        let reflected = {
            let ring = self
                .recent_classical_salts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ring.contains(salt)
        };
        if reflected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "classical Shadowsocks UDP response salt reflects recent outbound salt",
            ));
        }
        let subkey = derive_classical_subkey(&self.user_key, salt, self.cipher.key_len())?;
        let key = build_aead_key(self.cipher, &subkey)?;
        let plain_len = open_in_place(&key, [0u8; NONCE_LEN], body)?;
        let plain = &body[..plain_len];
        let (addr, addr_len) = decode_target_addr(plain)?;
        Ok((addr, PacketBuf::from_payload(&plain[addr_len..])))
    }

    fn decrypt_ss2022_aes(&self, wire: &mut [u8]) -> io::Result<(TargetAddr, PacketBuf)> {
        // Minimum: 16B separate header + 1B type + 8B ts + 8B client_sid + 2B pad_len + 16B tag.
        if wire.len() < 16 + 1 + 8 + 8 + 2 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 AES UDP response too short",
            ));
        }
        let (hdr_slice, body) = wire.split_at_mut(16);
        let mut header: [u8; 16] = hdr_slice
            .try_into()
            .expect("split_at_mut(16) returns 16 bytes");
        aes_ecb_decrypt_block(&self.user_key, &mut header)?;

        let server_session_id = u64::from_be_bytes([
            header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
        ]);
        let packet_id = u64::from_be_bytes([
            header[8], header[9], header[10], header[11], header[12], header[13], header[14],
            header[15],
        ]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&header[4..16]);

        let key = {
            let tracker = self
                .replay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tracker.get_or_derive_aes_key(self.cipher, &self.user_key, server_session_id)?
        };
        let plain_len = open_in_place(&key, nonce, body)?;
        self.parse_ss2022_response_body(server_session_id, packet_id, &body[..plain_len], Some(key))
    }

    fn decrypt_ss2022_chacha(&self, wire: &mut [u8]) -> io::Result<(TargetAddr, PacketBuf)> {
        // Minimum: 24B xnonce + 8B server_sid + 8B pkt_id + 1B type + 8B ts + 8B client_sid + 2B
        // pad_len + 16B tag.
        if wire.len() < XCHACHA_NONCE_LEN + 16 + 1 + 8 + 8 + 2 + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 ChaCha20 UDP response too short",
            ));
        }
        let (xnonce, body) = wire.split_at_mut(XCHACHA_NONCE_LEN);
        let psk: &[u8; 32] = self
            .user_key
            .as_slice()
            .try_into()
            .map_err(|_| io::Error::other("ChaCha20-2022 key != 32B"))?;
        let h_nonce: &[u8; 16] = xnonce[..16].try_into().expect("xnonce slice is 24 bytes");
        let subkey = Zeroizing::new(hchacha20(psk, h_nonce));
        let mut chacha_nonce = [0u8; NONCE_LEN];
        chacha_nonce[4..12].copy_from_slice(&xnonce[16..24]);

        let key = build_aead_key(self.cipher, &*subkey)?;
        let plain_len = open_in_place(&key, chacha_nonce, body)?;
        let plain = &body[..plain_len];
        if plain.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 ChaCha20 UDP response missing session header",
            ));
        }
        let server_session_id = u64::from_be_bytes([
            plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
        ]);
        let packet_id = u64::from_be_bytes([
            plain[8], plain[9], plain[10], plain[11], plain[12], plain[13], plain[14], plain[15],
        ]);
        self.parse_ss2022_response_body(server_session_id, packet_id, &plain[16..], None)
    }

    /// Validates an authenticated SS-2022 UDP response body (`type == 1`, `±30 s` timestamp,
    /// non-reflected `server_session_id`, matching `client_session_id`, and 64-packet sliding
    /// anti-replay window) and extracts `(source_addr, payload)`.
    fn parse_ss2022_response_body(
        &self,
        server_session_id: u64,
        packet_id: u64,
        body: &[u8],
        aes_key: Option<Arc<LessSafeKey>>,
    ) -> io::Result<(TargetAddr, PacketBuf)> {
        // Reject self-reflected UDP datagrams carrying our own client session ID before touching
        // the anti-replay table (V001).
        if server_session_id == self.client_session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 UDP response server_session_id reflects client_session_id",
            ));
        }
        if body.len() < 1 + 8 + 8 + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 UDP response body truncated",
            ));
        }
        if body[0] != SS2022_UDP_SERVER_TYPE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected SS-2022 UDP response type {:#x}", body[0]),
            ));
        }
        let remote_ts = u64::from_be_bytes([
            body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
        ]);
        let now_ts = unix_timestamp_secs();
        if !timestamp_within_window(remote_ts, now_ts) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SS-2022 UDP response timestamp {remote_ts} outside ±30 s of {now_ts}"),
            ));
        }
        let resp_client_sid = u64::from_be_bytes([
            body[9], body[10], body[11], body[12], body[13], body[14], body[15], body[16],
        ]);
        if resp_client_sid != self.client_session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 UDP response client_session_id mismatch",
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let addr_offset = 19usize.saturating_add(pad_len);
        if addr_offset >= body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 UDP response padding exceeds body length",
            ));
        }
        let (addr, addr_len) = decode_target_addr(&body[addr_offset..])?;

        // Check anti-replay only after AEAD authentication, timestamp, and session validation so
        // forged or misdirected datagrams cannot advance or pollute the sliding window.
        let fresh = {
            let mut tracker = self
                .replay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tracker.check_and_insert_with_key(server_session_id, packet_id, aes_key)
        };
        if !fresh {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SS-2022 UDP replayed or stale packet rejected",
            ));
        }

        let payload_start = addr_offset + addr_len;
        Ok((addr, PacketBuf::from_payload(&body[payload_start..])))
    }

    #[cfg(test)]
    pub(crate) const fn client_session_id_for_test(&self) -> u64 {
        self.client_session_id
    }

    #[cfg(test)]
    pub(crate) fn encrypt_outbound_for_test(
        &self,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialError> {
        self.encrypt_outbound(target, payload)
    }

    #[cfg(test)]
    pub(crate) fn set_next_packet_id_for_test(&self, val: u64) {
        self.next_packet_id.store(val, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn decrypt_inbound_for_test(
        &self,
        wire: &mut [u8],
    ) -> io::Result<(TargetAddr, PacketBuf)> {
        self.decrypt_inbound(wire)
    }
}

impl ProxyDatagram for ShadowsocksUdpDatagram {
    fn mtu_overhead(&self) -> u16 {
        self.mtu_overhead
    }

    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        Box::pin(async move {
            let wire = self.encrypt_outbound(target, payload.payload())?;
            self.outer
                .send(&self.server_target, PacketBuf::from_payload(&wire))
                .await
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            loop {
                let (_src, mut packet) = self.outer.recv().await?;
                match self.decrypt_inbound(packet.payload_mut()) {
                    Ok(decoded) => return Ok(decoded),
                    Err(err) => {
                        // Drop malformed, unauthenticated, skewed, or replayed UDP datagrams and
                        // continue receiving so one spoofed packet cannot tear down the session.
                        tracing::debug!(
                            server = %self.server_target,
                            %err,
                            "dropped invalid or replayed Shadowsocks UDP datagram"
                        );
                    }
                }
            }
        })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::AntiReplayWindow;

    // Proves 64-packet sliding anti-replay window invariants across three arbitrary 64-bit packet
    // IDs: immediate duplicate rejection, monotonic `max_packet_id`, in-window out-of-order
    // acceptance, and stale rejection beyond 64 packets (V001, volto D169).
    #[kani::proof]
    fn proof_anti_replay_window_sliding_invariants() {
        let p0: u64 = kani::any();
        let p1: u64 = kani::any();
        let p2: u64 = kani::any();

        let mut w = AntiReplayWindow::new();
        assert!(w.max_packet_id().is_none());

        assert!(w.check_and_insert(p0));
        assert!(matches!(w.max_packet_id(), Some(m) if m == p0));
        assert!(!w.check_and_insert(p0));

        let ok1 = w.check_and_insert(p1);
        if p1 > p0 {
            assert!(ok1);
            assert!(matches!(w.max_packet_id(), Some(m) if m == p1));
            assert!(!w.check_and_insert(p1));
            assert!(!w.check_and_insert(p0));
        } else if p1 == p0 {
            assert!(!ok1);
            assert!(matches!(w.max_packet_id(), Some(m) if m == p0));
        } else if p0 - p1 < 64 {
            assert!(ok1);
            assert!(matches!(w.max_packet_id(), Some(m) if m == p0));
            assert!(!w.check_and_insert(p1));
            assert!(!w.check_and_insert(p0));
        } else {
            assert!(!ok1);
            assert!(matches!(w.max_packet_id(), Some(m) if m == p0));
        }

        let max_before_p2 = if p1 > p0 { p1 } else { p0 };
        let ok2 = w.check_and_insert(p2);
        if p2 > max_before_p2 {
            assert!(ok2);
            assert!(matches!(w.max_packet_id(), Some(m) if m == p2));
            assert!(!w.check_and_insert(p2));
            assert!(!w.check_and_insert(p0));
            if ok1 {
                assert!(!w.check_and_insert(p1));
            }
        } else {
            assert!(matches!(w.max_packet_id(), Some(m) if m == max_before_p2));
            let seen_before = p2 == p0 || (ok1 && p2 == p1);
            let in_window = max_before_p2 - p2 < 64;
            assert!(ok2 == (in_window && !seen_before));
            assert!(!w.check_and_insert(p2));
        }
    }
}
