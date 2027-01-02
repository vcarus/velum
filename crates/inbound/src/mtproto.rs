//! Local Telegram MTProto inbound supporting `Standard`, `PaddedDd` (`dd`), and `FakeTlsEe` (`ee`)
//! secrets with `obfuscated2` AES-256-CTR transcoding on `aws-lc-rs`, Fake-TLS handshake and
//! replay protection, and configurable Telegram DC endpoint resolution (V001).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::cipher::{
    AES_256, DecryptionContext, EncryptionContext, StreamingDecryptingKey, StreamingEncryptingKey,
    UnboundCipherKey,
};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rand as aws_rand;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use velum_core_types::{InboundSource, TargetAddr};
use zeroize::Zeroize;

use crate::pipeline::{InboundRouter, is_peer_allowed, wait_flag};

/// Fixed 16-byte MTProto secret key length.
pub const MTPROTO_KEY_LEN: usize = 16;

/// Fixed 64-byte `obfuscated2` initialization header length.
pub const OBFUSCATED2_INIT_LEN: usize = 64;

/// Maximum TLS ClientHello record payload length accepted during `ee` Fake-TLS handshakes.
pub const MAX_FAKE_TLS_RECORD_LEN: usize = 4096;

/// Default Fake-TLS timestamp clock skew tolerance in seconds (`+-600 s`).
pub const DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS: u64 = 600;

/// Maximum recent `ClientHello.random` values retained in the Fake-TLS anti-replay cache.
pub const FAKE_TLS_REPLAY_CACHE_CAPACITY: usize = 512;

/// Maximum plaintext bytes wrapped into a single outbound TLS 1.3 `ApplicationData` record.
const MAX_TLS_WRITE_CHUNK: usize = 16 * 1024;

/// Maximum incoming TLS record payload accepted by [`FakeTlsRecordStream`] (RFC 8446).
const MAX_TLS_READ_RECORD: usize = 16 * 1024 + 256;

/// Relay buffer size per direction for MTProto AES-256-CTR transcoding.
const MTPROTO_RELAY_BUF_BYTES: usize = 16 * 1024;

/// Allowed `obfuscated2` abridged protocol tag (`0xef, 0xef, 0xef, 0xef`).
pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];

/// Allowed `obfuscated2` intermediate protocol tag (`0xee, 0xee, 0xee, 0xee`).
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];

/// Allowed `obfuscated2` padded intermediate protocol tag (`0xdd, 0xdd, 0xdd, 0xdd`).
pub const PROTO_TAG_PADDED_INTERMEDIATE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

/// Telegram MTProto secret authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MtProtoSecretMode {
    /// Raw 16-byte secret (`Standard`).
    Standard,
    /// Padded intermediate mode (`0xdd` prefix + 16-byte key, enforces `0xdddddddd` tag).
    PaddedDd,
    /// Fake-TLS mode (`0xee` prefix + 16-byte key + cover domain).
    FakeTlsEe,
}

/// Validated Telegram MTProto inbound secret supporting `Standard`, `PaddedDd`, and `FakeTlsEe`.
#[derive(Clone, PartialEq, Eq)]
pub struct MtProtoInboundSecret {
    mode: MtProtoSecretMode,
    key: [u8; MTPROTO_KEY_LEN],
    cover_domain: Option<String>,
}

impl fmt::Debug for MtProtoInboundSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtProtoInboundSecret")
            .field("mode", &self.mode)
            .field("cover_domain", &self.cover_domain)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for MtProtoInboundSecret {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl MtProtoInboundSecret {
    /// Constructs a `Standard` 16-byte MTProto secret.
    #[must_use]
    pub const fn standard(key: [u8; MTPROTO_KEY_LEN]) -> Self {
        Self {
            mode: MtProtoSecretMode::Standard,
            key,
            cover_domain: None,
        }
    }

    /// Constructs a `PaddedDd` (`dd`) 16-byte MTProto secret.
    #[must_use]
    pub const fn padded_dd(key: [u8; MTPROTO_KEY_LEN]) -> Self {
        Self {
            mode: MtProtoSecretMode::PaddedDd,
            key,
            cover_domain: None,
        }
    }

    /// Constructs a `FakeTlsEe` (`ee`) secret with a 16-byte key and ASCII cover domain.
    pub fn fake_tls_ee(
        key: [u8; MTPROTO_KEY_LEN],
        cover_domain: impl Into<String>,
    ) -> Result<Self, MtProtoError> {
        let domain = cover_domain.into().trim().to_ascii_lowercase();
        // TDLib `ProxySecret::MAX_DOMAIN_LENGTH` caps `ee` cover domains at 182 bytes.
        if domain.is_empty() || domain.len() > 182 || !domain.is_ascii() || !domain.contains('.') {
            return Err(MtProtoError::InvalidSecret(
                "ee cover domain must be a valid ASCII hostname (1..=182 bytes)".to_owned(),
            ));
        }
        Ok(Self {
            mode: MtProtoSecretMode::FakeTlsEe,
            key,
            cover_domain: Some(domain),
        })
    }

    /// Parses a hex or base64/base64url encoded Telegram MTProto secret string.
    pub fn parse(input: &str) -> Result<Self, MtProtoError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(MtProtoError::InvalidSecret(
                "mtproto secret must not be empty".to_owned(),
            ));
        }
        let bytes = if trimmed.len() >= MTPROTO_KEY_LEN * 2
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            decode_hex(trimmed)?
        } else {
            URL_SAFE_NO_PAD
                .decode(trimmed)
                .or_else(|_| URL_SAFE.decode(trimmed))
                .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
                .or_else(|_| STANDARD.decode(trimmed))
                .map_err(|_| {
                    MtProtoError::InvalidSecret(
                        "secret is neither valid hex nor valid base64/base64url".to_owned(),
                    )
                })?
        };
        Self::from_raw_bytes(&bytes)
    }

    /// Decodes a raw wire secret byte slice (16 bytes, `0xdd` + 16, or `0xee` + 16 + domain).
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, MtProtoError> {
        if bytes.len() == MTPROTO_KEY_LEN {
            let mut key = [0u8; MTPROTO_KEY_LEN];
            key.copy_from_slice(bytes);
            return Ok(Self::standard(key));
        }
        if bytes.len() == 1 + MTPROTO_KEY_LEN && bytes[0] == 0xdd {
            let mut key = [0u8; MTPROTO_KEY_LEN];
            key.copy_from_slice(&bytes[1..1 + MTPROTO_KEY_LEN]);
            return Ok(Self::padded_dd(key));
        }
        if bytes.len() > 1 + MTPROTO_KEY_LEN && bytes[0] == 0xee {
            let mut key = [0u8; MTPROTO_KEY_LEN];
            key.copy_from_slice(&bytes[1..1 + MTPROTO_KEY_LEN]);
            let domain = std::str::from_utf8(&bytes[1 + MTPROTO_KEY_LEN..]).map_err(|_| {
                MtProtoError::InvalidSecret("ee cover domain is not valid UTF-8".to_owned())
            })?;
            return Self::fake_tls_ee(key, domain);
        }
        Err(MtProtoError::InvalidSecret(format!(
            "unexpected secret length {} or prefix",
            bytes.len()
        )))
    }

    /// Returns the secret mode (`Standard`, `PaddedDd`, or `FakeTlsEe`).
    #[must_use]
    pub const fn mode(&self) -> MtProtoSecretMode {
        self.mode
    }

    /// Returns the 16-byte secret key material.
    #[must_use]
    pub const fn key(&self) -> &[u8; MTPROTO_KEY_LEN] {
        &self.key
    }

    /// Returns the Fake-TLS cover domain when [`Self::mode`] is [`MtProtoSecretMode::FakeTlsEe`].
    #[must_use]
    pub fn cover_domain(&self) -> Option<&str> {
        self.cover_domain.as_deref()
    }
}

/// Official Telegram production (`1..=5`) and test (`10001..=10005`) DC IPv4/IPv6 endpoints on
/// port 443, shared between [`DcEndpointMap::official`] and formal verification (V001).
const OFFICIAL_DC_TABLE: [(u16, [u8; 4], [u16; 8]); 10] = [
    (
        1,
        [149, 154, 175, 53],
        [0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a],
    ),
    (
        2,
        [149, 154, 167, 51],
        [0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a],
    ),
    (
        3,
        [149, 154, 175, 100],
        [0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a],
    ),
    (
        4,
        [149, 154, 167, 91],
        [0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a],
    ),
    (
        5,
        [91, 108, 56, 130],
        [0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a],
    ),
    (
        10_001,
        [149, 154, 175, 10],
        [0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000e],
    ),
    (
        10_002,
        [149, 154, 167, 40],
        [0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000e],
    ),
    (
        10_003,
        [149, 154, 175, 117],
        [0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000e],
    ),
    (
        10_004,
        [149, 154, 167, 40],
        [0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000e],
    ),
    (
        10_005,
        [91, 108, 56, 130],
        [0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000e],
    ),
];

/// Telegram datacenter IPv4/IPv6 endpoint table with deterministic override support (V001).
#[derive(Debug, Clone, Default)]
pub struct DcEndpointMap {
    entries: HashMap<u16, (Option<SocketAddr>, Option<SocketAddr>)>,
}

impl DcEndpointMap {
    /// Constructs an empty [`DcEndpointMap`] suitable for explicit loopback test overrides.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Constructs Telegram's official production DC `1..=5` and test DC `10001..=10005` endpoint
    /// table using structured `Ipv4Addr::new` / `Ipv6Addr::new` addresses (V001).
    #[must_use]
    pub fn official() -> Self {
        let mut map = Self::empty();
        for &(dc_abs, v4, v6) in &OFFICIAL_DC_TABLE {
            map.insert_dc(
                dc_abs,
                Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(v4[0], v4[1], v4[2], v4[3])),
                    443,
                )),
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::new(
                        v6[0], v6[1], v6[2], v6[3], v6[4], v6[5], v6[6], v6[7],
                    )),
                    443,
                )),
            );
        }
        map
    }

    /// Registers or overrides endpoints for absolute datacenter identifier `dc_abs` (for example
    /// `1..=5` or `10001..=10005`).
    pub fn insert_dc(&mut self, dc_abs: u16, ipv4: Option<SocketAddr>, ipv6: Option<SocketAddr>) {
        self.entries.insert(dc_abs, (ipv4, ipv6));
    }

    /// Builder-style override for absolute datacenter identifier `dc_abs`.
    #[must_use]
    pub fn with_override(
        mut self,
        dc_abs: u16,
        ipv4: Option<SocketAddr>,
        ipv6: Option<SocketAddr>,
    ) -> Self {
        self.insert_dc(dc_abs, ipv4, ipv6);
        self
    }

    /// Resolves signed `dc_id` (`±1..=5` or `±10001..=10005`) to an endpoint, preferring IPv6 when
    /// `prefer_ipv6` is `true` and falling back to the alternate address family if present.
    #[must_use]
    pub fn resolve(&self, dc_id: i16, prefer_ipv6: bool) -> Option<SocketAddr> {
        let abs = normalize_dc_id(dc_id)?;
        let (v4, v6) = self.entries.get(&abs)?;
        if prefer_ipv6 {
            (*v6).or(*v4)
        } else {
            (*v4).or(*v6)
        }
    }
}

/// Maps a signed MTProto `dc_id` to its non-zero absolute datacenter identifier without panicking
/// or overflowing on `i16::MIN` (V001, volto D169).
#[must_use]
pub(crate) const fn normalize_dc_id(dc_id: i16) -> Option<u16> {
    if dc_id == 0 {
        None
    } else {
        Some(dc_id.unsigned_abs())
    }
}

/// Maps a signed Telegram `dc_id` to its zero-based index in the 10-entry official DC endpoint
/// table (`±1..=5` -> `0..=4`, `±10001..=10005` -> `5..=9`), safely handling `i16::MIN` (V001,
/// volto D169).
#[cfg(any(test, kani))]
#[must_use]
pub(crate) const fn official_dc_slot(dc_id: i16) -> Option<usize> {
    let Some(abs) = normalize_dc_id(dc_id) else {
        return None;
    };
    match abs {
        1 => Some(0),
        2 => Some(1),
        3 => Some(2),
        4 => Some(3),
        5 => Some(4),
        10_001 => Some(5),
        10_002 => Some(6),
        10_003 => Some(7),
        10_004 => Some(8),
        10_005 => Some(9),
        _ => None,
    }
}

/// Returns `true` when `client_ts` falls within `clock_window_secs` of `now_unix_secs` without
/// integer underflow or overflow across all `u32`/`u64` timestamps (V001, volto D169).
#[must_use]
pub(crate) fn fake_tls_timestamp_in_window(
    client_ts: u32,
    now_unix_secs: u64,
    clock_window_secs: u64,
) -> bool {
    u64::from(client_ts).abs_diff(now_unix_secs) <= clock_window_secs
}

/// Returns `true` when `protocol_tag` is permitted for `mode`, comparing scalar 32-bit values
/// without slice `memcmp` (V001, volto D169).
#[must_use]
pub(crate) const fn is_protocol_tag_allowed(
    mode: MtProtoSecretMode,
    protocol_tag: [u8; 4],
) -> bool {
    let tag = u32::from_be_bytes(protocol_tag);
    let abridged = u32::from_be_bytes(PROTO_TAG_ABRIDGED);
    let intermediate = u32::from_be_bytes(PROTO_TAG_INTERMEDIATE);
    let padded = u32::from_be_bytes(PROTO_TAG_PADDED_INTERMEDIATE);
    match mode {
        MtProtoSecretMode::PaddedDd | MtProtoSecretMode::FakeTlsEe => tag == padded,
        MtProtoSecretMode::Standard => tag == abridged || tag == intermediate || tag == padded,
    }
}

/// Configuration for the local Telegram MTProto inbound listener.
#[derive(Debug, Clone)]
pub struct MtProtoConfig {
    /// Authenticated MTProto secret (`Standard`, `PaddedDd`, or `FakeTlsEe`).
    pub secret: MtProtoInboundSecret,
    /// Telegram DC IPv4/IPv6 endpoint table (defaults to [`DcEndpointMap::official`]).
    pub dc_map: DcEndpointMap,
    /// Prefer IPv6 DC endpoints when available (`[General]` `ipv6`).
    pub prefer_ipv6: bool,
    /// Allow non-loopback LAN clients (`[General]` `allow-wifi-access`).
    pub allow_wifi_access: bool,
    /// Allowed clock skew window in seconds for `ee` Fake-TLS timestamps (default `600 s`).
    pub clock_window_secs: u64,
}

impl MtProtoConfig {
    /// Creates a new [`MtProtoConfig`] using official Telegram DC endpoints and safe defaults.
    #[must_use]
    pub fn new(secret: MtProtoInboundSecret) -> Self {
        Self {
            secret,
            dc_map: DcEndpointMap::official(),
            prefer_ipv6: false,
            allow_wifi_access: false,
            clock_window_secs: DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
        }
    }
}

/// Errors produced during MTProto secret parsing, Fake-TLS verification, or `obfuscated2` decode.
#[derive(Debug)]
pub enum MtProtoError {
    /// Secret configuration is malformed.
    InvalidSecret(String),
    /// Fake-TLS `ClientHello` record is malformed or exceeds bounds.
    MalformedFakeTls(String),
    /// Fake-TLS SNI does not match the configured `ee` cover domain.
    CoverDomainMismatch,
    /// Fake-TLS HMAC-SHA256 authentication failed.
    InvalidFakeTlsAuth,
    /// Fake-TLS timestamp fell outside the allowed clock window.
    TimestampOutOfWindow {
        /// Decoded client timestamp in Unix seconds.
        client_ts: u32,
        /// Local server clock in Unix seconds.
        server_ts: u64,
    },
    /// Fake-TLS `ClientHello.random` was replayed.
    ReplayedClientHello,
    /// Decrypted `obfuscated2` protocol tag is unsupported or disallowed by the secret mode.
    UnsupportedProtocolTag([u8; 4]),
    /// Decoded signed `dc_id` was zero or absent from [`DcEndpointMap`].
    UnknownDc(i16),
    /// Cryptographic primitive failure from `aws-lc-rs`.
    Crypto(&'static str),
    /// Underlying stream I/O error.
    Io(io::Error),
}

impl fmt::Display for MtProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecret(msg) => write!(f, "invalid MTProto secret: {msg}"),
            Self::MalformedFakeTls(msg) => write!(f, "malformed Fake-TLS ClientHello: {msg}"),
            Self::CoverDomainMismatch => f.write_str("Fake-TLS SNI does not match cover domain"),
            Self::InvalidFakeTlsAuth => f.write_str("Fake-TLS HMAC authentication failed"),
            Self::TimestampOutOfWindow {
                client_ts,
                server_ts,
            } => write!(
                f,
                "Fake-TLS timestamp {client_ts} outside clock window around {server_ts}"
            ),
            Self::ReplayedClientHello => f.write_str("replayed Fake-TLS ClientHello detected"),
            Self::UnsupportedProtocolTag(tag) => {
                write!(f, "unsupported obfuscated2 protocol tag {tag:02x?}")
            }
            Self::UnknownDc(dc) => write!(f, "unknown Telegram datacenter id {dc}"),
            Self::Crypto(op) => write!(f, "MTProto crypto error in {op}"),
            Self::Io(err) => write!(f, "MTProto I/O error: {err}"),
        }
    }
}

impl std::error::Error for MtProtoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for MtProtoError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

struct ReplayCacheInner {
    order: VecDeque<[u8; 32]>,
    seen: HashSet<[u8; 32]>,
    capacity: usize,
}

/// Bounded thread-safe replay cache storing recent Fake-TLS `ClientHello.random` values (V001).
pub struct ReplayCache {
    inner: Mutex<ReplayCacheInner>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_capacity(FAKE_TLS_REPLAY_CACHE_CAPACITY)
    }
}

impl ReplayCache {
    /// Creates a [`ReplayCache`] retaining at most `capacity` distinct 32-byte random values.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(ReplayCacheInner {
                order: VecDeque::with_capacity(cap),
                seen: HashSet::with_capacity(cap),
                capacity: cap,
            }),
        }
    }

    /// Checks whether `client_random` was already seen; if unseen, records it (evicting the oldest
    /// entry when full) and returns `true`. Returns `false` on replay.
    pub fn check_and_insert(&self, client_random: [u8; 32]) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.seen.contains(&client_random) {
            return false;
        }
        if guard.order.len() >= guard.capacity
            && let Some(oldest) = guard.order.pop_front()
        {
            guard.seen.remove(&oldest);
        }
        guard.order.push_back(client_random);
        guard.seen.insert(client_random);
        true
    }
}

/// Verified Fake-TLS ClientHello metadata used to synthesize the TLS 1.3 ServerHello response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFakeTlsHello {
    /// 32-byte `ClientHello.random` extracted from record bytes `11..43`.
    pub client_random: [u8; 32],
    /// Echoed legacy session ID (`0..=32` bytes).
    pub session_id: Vec<u8>,
    /// Client's first non-GREASE TLS 1.3 cipher suite (`0x1301`, `0x1302`, or `0x1303`), echoed
    /// in the synthesized `ServerHello`.
    pub cipher_suite: [u8; 2],
    /// Verified Unix timestamp decoded from `hmac[28..32] ^ client_random[28..32]`.
    pub timestamp: u32,
}

/// Validates a raw Fake-TLS `ClientHello` record (`0x16 0x03 0x01 ...`) against `secret`, clock
/// window, cover-domain SNI, HMAC-SHA256 digest, and the bounded anti-replay cache (V001).
pub fn verify_fake_tls_client_hello(
    record: &[u8],
    secret: &MtProtoInboundSecret,
    now_unix_secs: u64,
    clock_window_secs: u64,
    replay_cache: &ReplayCache,
) -> Result<VerifiedFakeTlsHello, MtProtoError> {
    let expected_domain = secret.cover_domain().ok_or_else(|| {
        MtProtoError::InvalidSecret("secret is not in ee Fake-TLS mode".to_owned())
    })?;

    // Minimum size: 5-byte record hdr + 4-byte hs hdr + 2-byte version + 32-byte random + 1-byte sid len.
    if record.len() < 44 {
        return Err(MtProtoError::MalformedFakeTls(
            "record shorter than minimum ClientHello".to_owned(),
        ));
    }
    if record[0] != 0x16 || record[1] != 0x03 || record[2] != 0x01 {
        return Err(MtProtoError::MalformedFakeTls(
            "unexpected TLS record header (expected 0x16 0x03 0x01)".to_owned(),
        ));
    }
    let rec_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if rec_len > MAX_FAKE_TLS_RECORD_LEN || rec_len + 5 != record.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "TLS record length mismatch or exceeds 4096 bytes".to_owned(),
        ));
    }

    if record[5] != 0x01 {
        return Err(MtProtoError::MalformedFakeTls(
            "handshake type is not ClientHello (0x01)".to_owned(),
        ));
    }
    let hs_len =
        (usize::from(record[6]) << 16) | (usize::from(record[7]) << 8) | usize::from(record[8]);
    if hs_len + 4 != rec_len {
        return Err(MtProtoError::MalformedFakeTls(
            "ClientHello handshake length does not match record payload".to_owned(),
        ));
    }

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&record[11..43]);

    let ParsedClientHelloFields {
        session_id,
        cipher_suite,
        sni,
    } = parse_client_hello_sid_cipher_and_sni(&record[43..])?;
    match sni {
        Some(host) if host.eq_ignore_ascii_case(expected_domain) => {}
        _ => return Err(MtProtoError::CoverDomainMismatch),
    }

    // Compute HMAC-SHA256(secret_16, client_hello_with_zeroed_random) across the full TLS record.
    let mut zeroed = record.to_vec();
    zeroed[11..43].fill(0);
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, secret.key());
    let tag = hmac::sign(&mac_key, &zeroed);
    let mac_bytes = tag.as_ref();

    // Constant-time comparison of the leading 28 HMAC bytes against `client_random[0..28]`.
    let mut diff = 0u8;
    for i in 0..28 {
        diff |= mac_bytes[i] ^ client_random[i];
    }
    if diff != 0 {
        return Err(MtProtoError::InvalidFakeTlsAuth);
    }

    // Record the authenticated random before validating the timestamp window so a future-skewed
    // authenticated ClientHello cannot be replayed once the server clock catches up (V001).
    if !replay_cache.check_and_insert(client_random) {
        return Err(MtProtoError::ReplayedClientHello);
    }

    let ts_bytes = [
        mac_bytes[28] ^ client_random[28],
        mac_bytes[29] ^ client_random[29],
        mac_bytes[30] ^ client_random[30],
        mac_bytes[31] ^ client_random[31],
    ];
    let client_ts = u32::from_le_bytes(ts_bytes);
    if !fake_tls_timestamp_in_window(client_ts, now_unix_secs, clock_window_secs) {
        return Err(MtProtoError::TimestampOutOfWindow {
            client_ts,
            server_ts: now_unix_secs,
        });
    }

    Ok(VerifiedFakeTlsHello {
        client_random,
        session_id,
        cipher_suite,
        timestamp: client_ts,
    })
}

/// Synthesizes a valid TLS 1.3 Fake-TLS `ClientHello` record authenticated with `secret`,
/// `cover_domain`, and `timestamp`, returning `(record_bytes, client_random)` (V001).
pub fn build_fake_tls_client_hello(
    secret: &MtProtoInboundSecret,
    cover_domain: &str,
    timestamp: u32,
    session_id: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), MtProtoError> {
    let name_bytes = cover_domain.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
        MtProtoError::MalformedFakeTls("cover domain length exceeds u16".to_owned())
    })?;
    let list_len = name_len.checked_add(3).ok_or_else(|| {
        MtProtoError::MalformedFakeTls("SNI server_name_list overflow".to_owned())
    })?;
    let ext_len = list_len
        .checked_add(2)
        .ok_or_else(|| MtProtoError::MalformedFakeTls("SNI extension overflow".to_owned()))?;

    let mut sni_ext = Vec::with_capacity(usize::from(ext_len) + 4);
    sni_ext.extend_from_slice(&[0x00, 0x00]);
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&name_len.to_be_bytes());
    sni_ext.extend_from_slice(name_bytes);

    let sid_len = u8::try_from(session_id.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("session_id exceeds 255 bytes".to_owned()))?;
    let exts_len = u16::try_from(sni_ext.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("extensions length overflow".to_owned()))?;

    let mut body = Vec::with_capacity(2 + 32 + 1 + session_id.len() + 6 + 2 + sni_ext.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(sid_len);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let hs_len = u32::try_from(body.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("ClientHello length overflow".to_owned()))?;
    let rec_len = u16::try_from(4 + body.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("ClientHello record overflow".to_owned()))?;

    let mut record = Vec::with_capacity(5 + 4 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.push(0x01);
    record.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    record.extend_from_slice(&body);

    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, secret.key());
    let tag = hmac::sign(&mac_key, &record);
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(tag.as_ref());
    let ts_le = timestamp.to_le_bytes();
    for i in 0..4 {
        client_random[28 + i] ^= ts_le[i];
    }
    record[11..43].copy_from_slice(&client_random);
    Ok((record, client_random))
}

/// Generates a client-side secret-derived 64-byte `obfuscated2` initialization header and paired
/// AES-256-CTR ciphers (encryptor advanced past the 64-byte init header, decryptor at offset 0).
pub fn build_obfuscated2_client_init(
    secret: &MtProtoInboundSecret,
    protocol_tag: [u8; 4],
    dc_id: i16,
) -> Result<Obfuscated2OutboundSession, MtProtoError> {
    let mut init = [0u8; OBFUSCATED2_INIT_LEN];
    loop {
        aws_rand::fill(&mut init).map_err(|_| MtProtoError::Crypto("rand::fill client init"))?;
        if !is_forbidden_obfuscated2_prefix(&init) {
            break;
        }
    }
    init[56..60].copy_from_slice(&protocol_tag);
    init[60..62].copy_from_slice(&dc_id.to_le_bytes());
    init[62..64].copy_from_slice(&[0x00, 0x00]);

    let mut enc_in = [0u8; 32 + MTPROTO_KEY_LEN];
    enc_in[..32].copy_from_slice(&init[8..40]);
    enc_in[32..].copy_from_slice(secret.key());
    let mut enc_key = sha256_bytes(&enc_in);
    enc_in.zeroize();
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&init[40..56]);

    let mut rev48 = [0u8; 48];
    rev48.copy_from_slice(&init[8..56]);
    rev48.reverse();
    let mut dec_in = [0u8; 32 + MTPROTO_KEY_LEN];
    dec_in[..32].copy_from_slice(&rev48[..32]);
    dec_in[32..].copy_from_slice(secret.key());
    let mut dec_key = sha256_bytes(&dec_in);
    dec_in.zeroize();
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&rev48[32..48]);
    rev48.zeroize();

    let enc_res = Aes256CtrEncryptor::new(enc_key, enc_iv);
    enc_key.zeroize();
    let dec_res = Aes256CtrDecryptor::new(dec_key, dec_iv);
    dec_key.zeroize();
    let mut encryptor = enc_res?;
    let decryptor = dec_res?;

    let mut encrypted = init;
    encryptor.apply_in_place(&mut encrypted)?;
    init[56..64].copy_from_slice(&encrypted[56..64]);

    Ok(Obfuscated2OutboundSession {
        init_header: init,
        encryptor,
        decryptor,
    })
}

/// Synthesizes a valid TLS 1.3 Fake-TLS server flight (`ServerHello` + `ChangeCipherSpec` +
/// `ApplicationData`) with `ServerHello.random` stamped to
/// `HMAC-SHA256(secret_16, client_random || full_response_with_zeroed_server_random)` (V001).
pub fn build_fake_tls_server_response(
    secret: &MtProtoInboundSecret,
    hello: &VerifiedFakeTlsHello,
) -> Result<Vec<u8>, MtProtoError> {
    let mut x25519_pub = [0u8; 32];
    aws_rand::fill(&mut x25519_pub).map_err(|_| MtProtoError::Crypto("rand::fill x25519"))?;

    let mut fake_app_payload = vec![0u8; 1024];
    aws_rand::fill(&mut fake_app_payload)
        .map_err(|_| MtProtoError::Crypto("rand::fill app_data"))?;

    // Build ServerHello extensions: supported_versions (0x002b -> 0x0304) and X25519 key_share (0x0033).
    let mut extensions = Vec::with_capacity(46);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    extensions.extend_from_slice(&x25519_pub);

    let sid_len = u8::try_from(hello.session_id.len()).map_err(|_| {
        MtProtoError::MalformedFakeTls("session_id longer than 255 bytes".to_owned())
    })?;
    let ext_len = u16::try_from(extensions.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("extensions overflow".to_owned()))?;

    let mut sh_body =
        Vec::with_capacity(2 + 32 + 1 + hello.session_id.len() + 3 + 2 + extensions.len());
    sh_body.extend_from_slice(&[0x03, 0x03]); // Legacy TLS 1.2 version field.
    sh_body.extend_from_slice(&[0u8; 32]); // Placeholder ServerHello.random at response[11..43].
    sh_body.push(sid_len);
    sh_body.extend_from_slice(&hello.session_id);
    sh_body.extend_from_slice(&hello.cipher_suite);
    sh_body.push(0x00); // No compression.
    sh_body.extend_from_slice(&ext_len.to_be_bytes());
    sh_body.extend_from_slice(&extensions);

    let hs_len = u32::try_from(sh_body.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("ServerHello overflow".to_owned()))?;
    let sh_rec_len = u16::try_from(4 + sh_body.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("ServerHello record overflow".to_owned()))?;
    let app_rec_len = u16::try_from(fake_app_payload.len())
        .map_err(|_| MtProtoError::MalformedFakeTls("AppData record overflow".to_owned()))?;

    let mut response = Vec::with_capacity(5 + 4 + sh_body.len() + 6 + 5 + fake_app_payload.len());
    // Record 1: ServerHello (`0x16 0x03 0x03`).
    response.extend_from_slice(&[0x16, 0x03, 0x03]);
    response.extend_from_slice(&sh_rec_len.to_be_bytes());
    response.push(0x02); // ServerHello handshake type.
    response.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    response.extend_from_slice(&sh_body);

    // Record 2: ChangeCipherSpec (`0x14 0x03 0x03 0x00 0x01 0x01`).
    response.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // Record 3: ApplicationData (`0x17 0x03 0x03 ...`).
    response.extend_from_slice(&[0x17, 0x03, 0x03]);
    response.extend_from_slice(&app_rec_len.to_be_bytes());
    response.extend_from_slice(&fake_app_payload);

    // Stamp `ServerHello.random` = HMAC-SHA256(secret_16, client_random || response_with_zero_random).
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, secret.key());
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(&hello.client_random);
    ctx.update(&response);
    let tag = ctx.sign();
    response[11..43].copy_from_slice(tag.as_ref());

    Ok(response)
}

/// Decoded client `obfuscated2` session containing validated protocol tag, signed `dc_id`, and
/// live AES-256-CTR stream ciphers for client->proxy decryption and proxy->client encryption.
pub struct Obfuscated2ClientSession {
    /// Validated 4-byte MTProto transport tag (`0xefefefef`, `0xeeeeeeee`, or `0xdddddddd`).
    pub protocol_tag: [u8; 4],
    /// Signed datacenter identifier extracted from decrypted bytes `60..62`.
    pub dc_id: i16,
    /// Client->proxy AES-256-CTR decryptor advanced past the 64-byte init header.
    pub decryptor: Aes256CtrDecryptor,
    /// Proxy->client AES-256-CTR encryptor starting at counter 0.
    pub encryptor: Aes256CtrEncryptor,
}

/// Decodes and authenticates a 64-byte client `obfuscated2` init frame against `secret` (V001).
pub fn decode_obfuscated2_init(
    init: &[u8; OBFUSCATED2_INIT_LEN],
    secret: &MtProtoInboundSecret,
) -> Result<Obfuscated2ClientSession, MtProtoError> {
    let mut dec_key_input = [0u8; 32 + MTPROTO_KEY_LEN];
    dec_key_input[..32].copy_from_slice(&init[8..40]);
    dec_key_input[32..].copy_from_slice(secret.key());
    let mut dec_key = sha256_bytes(&dec_key_input);
    dec_key_input.zeroize();
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&init[40..56]);

    let mut rev48 = [0u8; 48];
    rev48.copy_from_slice(&init[8..56]);
    rev48.reverse();
    let mut enc_key_input = [0u8; 32 + MTPROTO_KEY_LEN];
    enc_key_input[..32].copy_from_slice(&rev48[..32]);
    enc_key_input[32..].copy_from_slice(secret.key());
    let mut enc_key = sha256_bytes(&enc_key_input);
    enc_key_input.zeroize();
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&rev48[32..48]);
    rev48.zeroize();

    let dec_res = Aes256CtrDecryptor::new(dec_key, dec_iv);
    dec_key.zeroize();
    let enc_res = Aes256CtrEncryptor::new(enc_key, enc_iv);
    enc_key.zeroize();
    let mut decryptor = dec_res?;
    let encryptor = enc_res?;

    // Decrypting all 64 init bytes advances the client->proxy CTR keystream to offset 64.
    let mut decrypted = *init;
    decryptor.apply_in_place(&mut decrypted)?;

    let protocol_tag = [decrypted[56], decrypted[57], decrypted[58], decrypted[59]];
    if !is_protocol_tag_allowed(secret.mode(), protocol_tag) {
        return Err(MtProtoError::UnsupportedProtocolTag(protocol_tag));
    }

    let dc_id = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    if dc_id == 0 {
        return Err(MtProtoError::UnknownDc(0));
    }

    Ok(Obfuscated2ClientSession {
        protocol_tag,
        dc_id,
        decryptor,
        encryptor,
    })
}

/// Fresh un-secreted outbound `obfuscated2` initialization header and paired AES-256-CTR ciphers
/// for talking to a Telegram datacenter.
pub struct Obfuscated2OutboundSession {
    /// 64-byte wire header to send as `early` bytes to the Telegram datacenter.
    pub init_header: [u8; OBFUSCATED2_INIT_LEN],
    /// Proxy->DC AES-256-CTR encryptor advanced past the 64-byte outbound init header.
    pub encryptor: Aes256CtrEncryptor,
    /// DC->proxy AES-256-CTR decryptor starting at counter 0.
    pub decryptor: Aes256CtrDecryptor,
}

/// Generates a fresh un-secreted 64-byte outbound `obfuscated2` init header carrying `protocol_tag`
/// and `dc_id` while avoiding forbidden HTTP/TLS/protocol prefixes (V001).
pub fn build_obfuscated2_outbound_init(
    protocol_tag: [u8; 4],
    dc_id: i16,
) -> Result<Obfuscated2OutboundSession, MtProtoError> {
    let mut init = [0u8; OBFUSCATED2_INIT_LEN];
    loop {
        aws_rand::fill(&mut init).map_err(|_| MtProtoError::Crypto("rand::fill obfuscated2"))?;
        if !is_forbidden_obfuscated2_prefix(&init) {
            break;
        }
    }

    init[56..60].copy_from_slice(&protocol_tag);
    init[60..62].copy_from_slice(&dc_id.to_le_bytes());
    init[62..64].copy_from_slice(&[0x00, 0x00]);

    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&init[8..40]);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&init[40..56]);

    let mut rev48 = [0u8; 48];
    rev48.copy_from_slice(&init[8..56]);
    rev48.reverse();
    let mut dec_key = [0u8; 32];
    dec_key.copy_from_slice(&rev48[..32]);
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&rev48[32..48]);
    rev48.zeroize();

    let enc_res = Aes256CtrEncryptor::new(enc_key, enc_iv);
    enc_key.zeroize();
    let dec_res = Aes256CtrDecryptor::new(dec_key, dec_iv);
    dec_key.zeroize();
    let mut encryptor = enc_res?;
    let decryptor = dec_res?;

    // Encrypt all 64 bytes to advance the outbound CTR stream to offset 64, then write only the
    // encrypted trailing 8-byte trailer (`56..64`) back into the plaintext key/IV header.
    let mut encrypted = init;
    encryptor.apply_in_place(&mut encrypted)?;
    init[56..64].copy_from_slice(&encrypted[56..64]);

    Ok(Obfuscated2OutboundSession {
        init_header: init,
        encryptor,
        decryptor,
    })
}

/// Safe `aws-lc-rs` AES-256-CTR streaming encryptor wrapper (`StreamingEncryptingKey::less_safe_ctr`).
pub struct Aes256CtrEncryptor {
    inner: StreamingEncryptingKey,
    scratch: Vec<u8>,
}

impl Drop for Aes256CtrEncryptor {
    fn drop(&mut self) {
        self.scratch.zeroize();
    }
}

impl Aes256CtrEncryptor {
    /// Creates a new AES-256-CTR streaming encryptor from a 32-byte key and 16-byte initial IV.
    pub fn new(key: [u8; 32], iv: [u8; 16]) -> Result<Self, MtProtoError> {
        let unbound = UnboundCipherKey::new(&AES_256, &key)
            .map_err(|_| MtProtoError::Crypto("UnboundCipherKey AES_256"))?;
        let ctx = EncryptionContext::Iv128(FixedLength::from(iv));
        let inner = StreamingEncryptingKey::less_safe_ctr(unbound, ctx)
            .map_err(|_| MtProtoError::Crypto("StreamingEncryptingKey::less_safe_ctr"))?;
        Ok(Self {
            inner,
            scratch: Vec::new(),
        })
    }

    /// Encrypts `data` in place, advancing the CTR keystream by `data.len()` bytes.
    pub fn apply_in_place(&mut self, data: &mut [u8]) -> Result<(), MtProtoError> {
        if data.is_empty() {
            return Ok(());
        }
        // `aws-lc-rs` streaming update requires `output.len() >= input.len() + block_len`.
        let needed = data.len().saturating_add(16);
        if self.scratch.len() < needed {
            self.scratch.resize(needed, 0);
        }
        let update = self
            .inner
            .update(data, &mut self.scratch[..needed])
            .map_err(|_| MtProtoError::Crypto("StreamingEncryptingKey::update"))?;
        let written = update.written();
        if written.len() != data.len() {
            return Err(MtProtoError::Crypto("CTR encrypt length mismatch"));
        }
        data.copy_from_slice(written);
        Ok(())
    }
}

/// Safe `aws-lc-rs` AES-256-CTR streaming decryptor wrapper (`StreamingDecryptingKey::ctr`).
pub struct Aes256CtrDecryptor {
    inner: StreamingDecryptingKey,
    scratch: Vec<u8>,
}

impl Drop for Aes256CtrDecryptor {
    fn drop(&mut self) {
        self.scratch.zeroize();
    }
}

impl Aes256CtrDecryptor {
    /// Creates a new AES-256-CTR streaming decryptor from a 32-byte key and 16-byte initial IV.
    pub fn new(key: [u8; 32], iv: [u8; 16]) -> Result<Self, MtProtoError> {
        let unbound = UnboundCipherKey::new(&AES_256, &key)
            .map_err(|_| MtProtoError::Crypto("UnboundCipherKey AES_256"))?;
        let ctx = DecryptionContext::Iv128(FixedLength::from(iv));
        let inner = StreamingDecryptingKey::ctr(unbound, ctx)
            .map_err(|_| MtProtoError::Crypto("StreamingDecryptingKey::ctr"))?;
        Ok(Self {
            inner,
            scratch: Vec::new(),
        })
    }

    /// Decrypts `data` in place, advancing the CTR keystream by `data.len()` bytes.
    pub fn apply_in_place(&mut self, data: &mut [u8]) -> Result<(), MtProtoError> {
        if data.is_empty() {
            return Ok(());
        }
        let needed = data.len().saturating_add(16);
        if self.scratch.len() < needed {
            self.scratch.resize(needed, 0);
        }
        let update = self
            .inner
            .update(data, &mut self.scratch[..needed])
            .map_err(|_| MtProtoError::Crypto("StreamingDecryptingKey::update"))?;
        let written = update.written();
        if written.len() != data.len() {
            return Err(MtProtoError::Crypto("CTR decrypt length mismatch"));
        }
        data.copy_from_slice(written);
        Ok(())
    }
}

enum TlsReadState {
    Header {
        buf: [u8; 5],
        filled: usize,
    },
    Payload {
        record_type: u8,
        payload_len: usize,
        filled: usize,
    },
}

/// Async stream wrapper transparently framing Telegram Fake-TLS `0x17 0x03 0x03` `ApplicationData`
/// records and stripping at most one leading `0x14` `ChangeCipherSpec` record (V001).
pub struct FakeTlsRecordStream<S> {
    inner: S,
    read_state: TlsReadState,
    /// Persistent receive scratch buffer reused across Fake-TLS records so steady-state reads
    /// avoid per-record heap allocations (V001).
    rx_scratch: Vec<u8>,
    read_len: usize,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    seen_app_data: bool,
    pre_app_ccs_count: u8,
}

impl<S> FakeTlsRecordStream<S> {
    /// Wraps an inner transport stream after the Fake-TLS ClientHello/ServerHello exchange.
    #[must_use]
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_state: TlsReadState::Header {
                buf: [0u8; 5],
                filled: 0,
            },
            rx_scratch: Vec::new(),
            read_len: 0,
            read_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            seen_app_data: false,
            pre_app_ccs_count: 0,
        }
    }

    /// Consumes the wrapper and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            let n =
                match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "inner stream closed while flushing Fake-TLS record",
                        )));
                    }
                    Poll::Ready(Ok(n)) => n,
                };
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FakeTlsRecordStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_len {
                let avail = this.read_len - this.read_pos;
                let to_copy = avail.min(out.remaining());
                out.put_slice(&this.rx_scratch[this.read_pos..this.read_pos + to_copy]);
                this.read_pos += to_copy;
                if this.read_pos == this.read_len {
                    this.read_len = 0;
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                TlsReadState::Header { buf, filled } => {
                    let mut rbuf = ReadBuf::new(&mut buf[*filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if *filled == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF inside Fake-TLS record header",
                                )));
                            }
                            *filled += n;
                            if *filled == 5 {
                                let record_type = buf[0];
                                let ver_ok = buf[1] == 0x03 && (buf[2] == 0x03 || buf[2] == 0x01);
                                let payload_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                                if !ver_ok || payload_len > MAX_TLS_READ_RECORD {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "invalid Fake-TLS record version or length",
                                    )));
                                }
                                match record_type {
                                    0x14 => {
                                        if this.seen_app_data || this.pre_app_ccs_count >= 1 {
                                            return Poll::Ready(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "unexpected Fake-TLS ChangeCipherSpec record",
                                            )));
                                        }
                                        this.pre_app_ccs_count =
                                            this.pre_app_ccs_count.saturating_add(1);
                                    }
                                    0x17 => {
                                        if payload_len == 0 {
                                            return Poll::Ready(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "empty Fake-TLS ApplicationData record",
                                            )));
                                        }
                                        this.seen_app_data = true;
                                    }
                                    _ => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!(
                                                "unexpected Fake-TLS record type 0x{record_type:02x}"
                                            ),
                                        )));
                                    }
                                }
                                this.rx_scratch.clear();
                                this.rx_scratch.resize(payload_len, 0);
                                this.read_state = TlsReadState::Payload {
                                    record_type,
                                    payload_len,
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                TlsReadState::Payload {
                    record_type,
                    payload_len,
                    filled,
                } => {
                    let remaining = *payload_len - *filled;
                    if remaining > 0 {
                        let mut rbuf = ReadBuf::new(&mut this.rx_scratch[*filled..*payload_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rbuf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF inside Fake-TLS record payload",
                                    )));
                                }
                                *filled += n;
                                if *filled < *payload_len {
                                    continue;
                                }
                            }
                        }
                    }

                    let finished_type = *record_type;
                    let finished_len = *payload_len;
                    this.read_state = TlsReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                    // Transparently drop ChangeCipherSpec (0x14) records and surface ApplicationData (0x17).
                    if finished_type == 0x17 && finished_len > 0 {
                        this.read_len = finished_len;
                        this.read_pos = 0;
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FakeTlsRecordStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_TLS_WRITE_CHUNK);
        let len_u16 = u16::try_from(chunk_len).unwrap_or(u16::MAX);
        this.write_buf.clear();
        this.write_buf.reserve(5 + chunk_len);
        this.write_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
        this.write_buf.extend_from_slice(&len_u16.to_be_bytes());
        this.write_buf.extend_from_slice(&buf[..chunk_len]);
        this.write_pos = 0;

        // Best-effort immediate write; propagate inner write errors immediately while leaving
        // `Poll::Pending` bytes buffered for the next `poll_write` or `poll_flush` (V001).
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Runs the local Telegram MTProto listener accept loop until `shutdown_rx` becomes `true`,
/// bounding concurrent client sessions to [`crate::MAX_INBOUND_CONCURRENT_CONNS`] (`volto D112`).
pub async fn serve_mtproto_listener(
    listener: TcpListener,
    router: Arc<InboundRouter>,
    config: Arc<MtProtoConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    let replay_cache = Arc::new(ReplayCache::default());
    let permits = Arc::new(Semaphore::new(crate::MAX_INBOUND_CONCURRENT_CONNS));

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer_addr) = accepted?;
                if !is_peer_allowed(peer_addr, config.allow_wifi_access) {
                    tracing::warn!(%peer_addr, %local_addr, "rejected non-loopback MTProto client");
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(%peer_addr, %local_addr, "MTProto concurrency limit reached; dropping client");
                    drop(stream);
                    continue;
                };
                let router = Arc::clone(&router);
                let config = Arc::clone(&config);
                let replay_cache = Arc::clone(&replay_cache);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_mtproto_stream(
                        stream,
                        peer_addr,
                        local_addr,
                        router,
                        config,
                        replay_cache,
                    )
                    .await
                    {
                        tracing::debug!(%peer_addr, error = %err, "MTProto session ended");
                    }
                });
            }
            () = wait_flag(&mut shutdown_rx) => {
                return Ok(());
            }
        }
    }
}

/// Serves a single accepted Telegram MTProto [`TcpStream`].
pub async fn handle_mtproto_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
    config: Arc<MtProtoConfig>,
    replay_cache: Arc<ReplayCache>,
) -> Result<(), MtProtoError> {
    let _ = stream.set_nodelay(true);
    handle_mtproto_io(stream, peer_addr, local_addr, router, config, replay_cache).await
}

/// Serves a single Telegram MTProto session over any bidirectional async stream.
pub async fn handle_mtproto_io<S>(
    stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
    config: Arc<MtProtoConfig>,
    replay_cache: Arc<ReplayCache>,
) -> Result<(), MtProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    handle_mtproto_io_with_timeout(
        stream,
        peer_addr,
        local_addr,
        router,
        config,
        replay_cache,
        crate::DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
}

pub(crate) async fn handle_mtproto_io_with_timeout<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
    config: Arc<MtProtoConfig>,
    replay_cache: Arc<ReplayCache>,
    handshake_timeout: std::time::Duration,
) -> Result<(), MtProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    match config.secret.mode() {
        MtProtoSecretMode::FakeTlsEe => {
            let record = tokio::time::timeout(
                handshake_timeout,
                read_fake_tls_client_hello_record(&mut stream),
            )
            .await
            .map_err(|_| {
                MtProtoError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MTProto Fake-TLS ClientHello timed out",
                ))
            })??;
            let now_secs = now_unix_secs();
            let verified = verify_fake_tls_client_hello(
                &record,
                &config.secret,
                now_secs,
                config.clock_window_secs,
                &replay_cache,
            )?;
            let server_flight = build_fake_tls_server_response(&config.secret, &verified)?;
            stream.write_all(&server_flight).await?;
            stream.flush().await?;

            let wrapped = FakeTlsRecordStream::new(stream);
            run_obfuscated2_relay(
                wrapped,
                peer_addr,
                local_addr,
                router,
                config,
                handshake_timeout,
            )
            .await
        }
        MtProtoSecretMode::Standard | MtProtoSecretMode::PaddedDd => {
            run_obfuscated2_relay(
                stream,
                peer_addr,
                local_addr,
                router,
                config,
                handshake_timeout,
            )
            .await
        }
    }
}

async fn run_obfuscated2_relay<S>(
    mut client_stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
    config: Arc<MtProtoConfig>,
    handshake_timeout: std::time::Duration,
) -> Result<(), MtProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut init = [0u8; OBFUSCATED2_INIT_LEN];
    tokio::time::timeout(handshake_timeout, client_stream.read_exact(&mut init))
        .await
        .map_err(|_| {
            MtProtoError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "MTProto obfuscated2 init timed out",
            ))
        })??;

    let client_session = decode_obfuscated2_init(&init, &config.secret)?;
    let dc_addr = config
        .dc_map
        .resolve(client_session.dc_id, config.prefer_ipv6)
        .ok_or(MtProtoError::UnknownDc(client_session.dc_id))?;

    let outbound_session =
        build_obfuscated2_outbound_init(client_session.protocol_tag, client_session.dc_id)?;

    let established = router
        .dial_tcp(
            InboundSource::MtProto {
                dc: client_session.dc_id,
            },
            Some(local_addr.port()),
            Some(peer_addr),
            Some(local_addr),
            TargetAddr::from_socket_addr(dc_addr),
            None,
            Bytes::copy_from_slice(&outbound_session.init_header),
        )
        .await
        .map_err(|err| MtProtoError::Io(io::Error::other(err.to_string())))?;

    let mut client_dec = client_session.decryptor;
    let mut client_enc = client_session.encryptor;
    let mut out_enc = outbound_session.encryptor;
    let mut out_dec = outbound_session.decryptor;

    let (mut client_r, mut client_w) = tokio::io::split(client_stream);
    let (mut out_r, mut out_w) = tokio::io::split(established.stream);
    let handle = established.handle;
    let mut cancel_rx = established.cancel_rx;
    let mut shutdown_rx = router.subscribe_shutdown();

    let (c2o_done_tx, mut c2o_done_rx) = watch::channel(false);
    let (o2c_done_tx, mut o2c_done_rx) = watch::channel(false);
    let half_close_timeout = crate::pipeline::HALF_CLOSE_IDLE_TIMEOUT;

    let c2o = async {
        let mut buf = vec![0u8; MTPROTO_RELAY_BUF_BYTES];
        loop {
            let n = if *o2c_done_rx.borrow() {
                match tokio::time::timeout(half_close_timeout, client_r.read(&mut buf)).await {
                    Ok(res) => res?,
                    Err(_) => {
                        let _ = out_w.shutdown().await;
                        let _ = c2o_done_tx.send(true);
                        return Ok::<(), MtProtoError>(());
                    }
                }
            } else {
                let read_fut = client_r.read(&mut buf);
                tokio::pin!(read_fut);
                tokio::select! {
                    res = &mut read_fut => res?,
                    () = wait_flag(&mut o2c_done_rx) => {
                        // Outbound reached clean EOF while client read was pending; bound the
                        // remaining read with `HALF_CLOSE_IDLE_TIMEOUT` so a dead `CLOSE_WAIT`
                        // peer cannot pin `FlowHandle` forever (V001).
                        match tokio::time::timeout(half_close_timeout, &mut read_fut).await {
                            Ok(res) => res?,
                            Err(_) => {
                                let _ = out_w.shutdown().await;
                                let _ = c2o_done_tx.send(true);
                                return Ok::<(), MtProtoError>(());
                            }
                        }
                    }
                }
            };
            if n == 0 {
                let _ = out_w.shutdown().await;
                let _ = c2o_done_tx.send(true);
                return Ok::<(), MtProtoError>(());
            }
            client_dec.apply_in_place(&mut buf[..n])?;
            out_enc.apply_in_place(&mut buf[..n])?;
            out_w.write_all(&buf[..n]).await?;
            out_w.flush().await?;
            handle.add_tx(u64::try_from(n).unwrap_or(u64::MAX));
        }
    };

    let o2c = async {
        let mut buf = vec![0u8; MTPROTO_RELAY_BUF_BYTES];
        loop {
            let n = if *c2o_done_rx.borrow() {
                match tokio::time::timeout(half_close_timeout, out_r.read(&mut buf)).await {
                    Ok(res) => res?,
                    Err(_) => {
                        let _ = client_w.shutdown().await;
                        let _ = o2c_done_tx.send(true);
                        return Ok::<(), MtProtoError>(());
                    }
                }
            } else {
                let read_fut = out_r.read(&mut buf);
                tokio::pin!(read_fut);
                tokio::select! {
                    res = &mut read_fut => res?,
                    () = wait_flag(&mut c2o_done_rx) => {
                        // Client reached clean EOF while outbound read was pending; bound the
                        // remaining read with `HALF_CLOSE_IDLE_TIMEOUT` so a dead `CLOSE_WAIT`
                        // peer cannot pin `FlowHandle` forever (V001).
                        match tokio::time::timeout(half_close_timeout, &mut read_fut).await {
                            Ok(res) => res?,
                            Err(_) => {
                                let _ = client_w.shutdown().await;
                                let _ = o2c_done_tx.send(true);
                                return Ok::<(), MtProtoError>(());
                            }
                        }
                    }
                }
            };
            if n == 0 {
                let _ = client_w.shutdown().await;
                let _ = o2c_done_tx.send(true);
                return Ok::<(), MtProtoError>(());
            }
            out_dec.apply_in_place(&mut buf[..n])?;
            client_enc.apply_in_place(&mut buf[..n])?;
            client_w.write_all(&buf[..n]).await?;
            client_w.flush().await?;
            handle.add_rx(u64::try_from(n).unwrap_or(u64::MAX));
        }
    };

    // Short-circuit immediately when either direction errors so the opposite idle reader cannot
    // pin `FlowHandle` as a zombie active flow (V001).
    let relay = async { tokio::try_join!(c2o, o2c).map(|((), ())| ()) };

    tokio::select! {
        res = relay => res,
        () = wait_flag(&mut cancel_rx) => Ok(()),
        () = wait_flag(&mut shutdown_rx) => Ok(()),
    }
}

async fn read_fake_tls_client_hello_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, MtProtoError> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x16 || hdr[1] != 0x03 || hdr[2] != 0x01 {
        return Err(MtProtoError::MalformedFakeTls(
            "unexpected Fake-TLS ClientHello header".to_owned(),
        ));
    }
    let body_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    if !(39..=MAX_FAKE_TLS_RECORD_LEN).contains(&body_len) {
        return Err(MtProtoError::MalformedFakeTls(format!(
            "Fake-TLS ClientHello record length {body_len} out of bounds"
        )));
    }
    let mut full = vec![0u8; 5 + body_len];
    full[..5].copy_from_slice(&hdr);
    stream.read_exact(&mut full[5..]).await?;
    Ok(full)
}

struct ParsedClientHelloFields {
    session_id: Vec<u8>,
    cipher_suite: [u8; 2],
    sni: Option<String>,
}

fn parse_client_hello_sid_cipher_and_sni(
    rest: &[u8],
) -> Result<ParsedClientHelloFields, MtProtoError> {
    let mut pos = 0usize;
    let sid_len =
        usize::from(*rest.get(pos).ok_or_else(|| {
            MtProtoError::MalformedFakeTls("missing session_id length".to_owned())
        })?);
    pos += 1;
    if sid_len > 32 || pos + sid_len > rest.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "session_id length out of bounds".to_owned(),
        ));
    }
    let session_id = rest[pos..pos + sid_len].to_vec();
    pos += sid_len;

    // Cipher suites vector (2-byte length + bytes): select the first non-GREASE TLS 1.3 suite
    // (`0x1301`, `0x1302`, or `0x1303`), defaulting to `0x1301`.
    if pos + 2 > rest.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "missing cipher_suites length".to_owned(),
        ));
    }
    let cs_len = usize::from(u16::from_be_bytes([rest[pos], rest[pos + 1]]));
    pos += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || pos + cs_len > rest.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "invalid cipher_suites length".to_owned(),
        ));
    }
    let mut cipher_suite = [0x13, 0x01];
    for &cs in rest[pos..pos + cs_len].as_chunks::<2>().0 {
        if cs[0] == cs[1] && (cs[0] & 0x0f) == 0x0a {
            continue;
        }
        if matches!(cs, [0x13, 0x01] | [0x13, 0x02] | [0x13, 0x03]) {
            cipher_suite = cs;
            break;
        }
    }
    pos += cs_len;

    // Compression methods vector (1-byte length + bytes).
    let comp_len = usize::from(*rest.get(pos).ok_or_else(|| {
        MtProtoError::MalformedFakeTls("missing compression_methods length".to_owned())
    })?);
    pos += 1;
    if comp_len == 0 || pos + comp_len > rest.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "invalid compression_methods length".to_owned(),
        ));
    }
    pos += comp_len;

    if pos == rest.len() {
        return Ok(ParsedClientHelloFields {
            session_id,
            cipher_suite,
            sni: None,
        });
    }
    if pos + 2 > rest.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "truncated extensions length".to_owned(),
        ));
    }
    let ext_total = usize::from(u16::from_be_bytes([rest[pos], rest[pos + 1]]));
    pos += 2;
    if pos + ext_total > rest.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "extensions length exceeds ClientHello".to_owned(),
        ));
    }
    let ext_end = pos + ext_total;
    let mut sni = None;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([rest[pos], rest[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([rest[pos + 2], rest[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            return Err(MtProtoError::MalformedFakeTls(
                "extension length exceeds extensions block".to_owned(),
            ));
        }
        if ext_type == 0x0000 {
            sni = parse_sni_extension(&rest[pos..pos + ext_len])?;
        }
        pos += ext_len;
    }

    Ok(ParsedClientHelloFields {
        session_id,
        cipher_suite,
        sni,
    })
}

fn parse_sni_extension(ext: &[u8]) -> Result<Option<String>, MtProtoError> {
    if ext.len() < 2 {
        return Err(MtProtoError::MalformedFakeTls(
            "truncated SNI extension".to_owned(),
        ));
    }
    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    if 2 + list_len > ext.len() {
        return Err(MtProtoError::MalformedFakeTls(
            "SNI server_name_list exceeds extension".to_owned(),
        ));
    }
    let mut pos = 2usize;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = usize::from(u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]));
        pos += 3;
        if pos + name_len > end {
            return Err(MtProtoError::MalformedFakeTls(
                "SNI host_name exceeds server_name_list".to_owned(),
            ));
        }
        if name_type == 0x00 {
            let host = std::str::from_utf8(&ext[pos..pos + name_len]).map_err(|_| {
                MtProtoError::MalformedFakeTls("SNI host_name is not UTF-8".to_owned())
            })?;
            return Ok(Some(host.to_owned()));
        }
        pos += name_len;
    }
    Ok(None)
}

pub(crate) fn is_forbidden_obfuscated2_prefix(init: &[u8; OBFUSCATED2_INIT_LEN]) -> bool {
    // Reject single-byte abridged tag `0xef` and any TLS Handshake record prefix (`0x16 0x03`).
    if init[0] == 0xef || (init[0] == 0x16 && init[1] == 0x03) {
        return true;
    }
    let p0 = [init[0], init[1], init[2], init[3]];
    if matches!(
        &p0,
        b"HEAD" | b"POST" | b"GET " | b"OPTI" | [0xdd, 0xdd, 0xdd, 0xdd] | [0xee, 0xee, 0xee, 0xee]
    ) {
        return true;
    }
    u32::from_be_bytes([init[4], init[5], init[6], init[7]]) == 0
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>, MtProtoError> {
    let bytes = s.as_bytes();
    let (chunks, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(MtProtoError::InvalidSecret(
            "hex secret must have even length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi, lo] in chunks {
        out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, MtProtoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MtProtoError::InvalidSecret(
            "invalid hex character in secret".to_owned(),
        )),
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves that signed Telegram `dc_id` normalization and official DC slot mapping never panic
    /// or overflow across all `2^16` `i16` bit patterns including `i16::MIN` (V001, volto D169).
    #[kani::proof]
    fn proof_mtproto_dc_id_mapping_total_and_i16_min_safe() {
        let raw_dc: i16 = kani::any();

        match normalize_dc_id(raw_dc) {
            None => assert!(raw_dc == 0),
            Some(abs) => {
                assert!(raw_dc != 0);
                assert!(abs >= 1);
                assert!(abs <= 32_768);
                if raw_dc == i16::MIN {
                    assert!(abs == 32_768);
                } else {
                    let negated = -raw_dc;
                    assert!(matches!(normalize_dc_id(negated), Some(other) if other == abs));
                }
            }
        }

        let in_official = (1..=5).contains(&raw_dc)
            || (-5..=-1).contains(&raw_dc)
            || (10_001..=10_005).contains(&raw_dc)
            || (-10_005..=-10_001).contains(&raw_dc);
        match official_dc_slot(raw_dc) {
            Some(slot) => {
                assert!(in_official);
                assert!(slot < OFFICIAL_DC_TABLE.len());
                assert!(OFFICIAL_DC_TABLE[slot].0 == raw_dc.unsigned_abs());
                let mirrored = official_dc_slot(-raw_dc);
                assert!(matches!(mirrored, Some(s) if s == slot));
            }
            None => {
                assert!(!in_official);
            }
        }
    }

    /// Proves Fake-TLS timestamp clock-window validation never overflows across all `u32`/`u64`
    /// timestamps and `obfuscated2` protocol tag validation enforces exact secret-mode isolation
    /// (V001, volto D169).
    #[kani::proof]
    fn proof_mtproto_fake_tls_timestamp_window_and_protocol_tag() {
        let client_ts: u32 = kani::any();
        let now_unix_secs: u64 = kani::any();
        let clock_window_secs: u64 = kani::any();

        let client_u64 = u64::from(client_ts);
        let expected_in_window = if client_u64 <= now_unix_secs {
            now_unix_secs - client_u64 <= clock_window_secs
        } else {
            client_u64 - now_unix_secs <= clock_window_secs
        };
        let actual = fake_tls_timestamp_in_window(client_ts, now_unix_secs, clock_window_secs);
        assert!(actual == expected_in_window);

        if clock_window_secs == 0 {
            assert!(actual == (client_u64 == now_unix_secs));
        }
        if clock_window_secs == u64::MAX {
            assert!(actual);
        }

        let tag: [u8; 4] = kani::any();
        let tag_u32 = u32::from_be_bytes(tag);
        let is_abridged = tag_u32 == 0xefef_efef;
        let is_intermediate = tag_u32 == 0xeeee_eeee;
        let is_padded = tag_u32 == 0xdddd_dddd;

        assert!(
            is_protocol_tag_allowed(MtProtoSecretMode::Standard, tag)
                == (is_abridged || is_intermediate || is_padded)
        );
        assert!(is_protocol_tag_allowed(MtProtoSecretMode::PaddedDd, tag) == is_padded);
        assert!(is_protocol_tag_allowed(MtProtoSecretMode::FakeTlsEe, tag) == is_padded);
    }
}
