#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Outbound proxy transports: direct physical-interface dialer, fail-closed `REJECT`, unified
//! in-process `bauta` and `masque` backed by [`volto::client::InProcessClient`], Shadowsocks AEAD
//! and SS-2022 on `aws-lc-rs`, and DAG `underlying-proxy` validation and chaining (V001).

pub mod chain;
pub mod direct;
pub mod masque;
pub mod shadowsocks;
pub mod stun;

#[cfg(test)]
mod tests;

use std::fmt;

pub use chain::{
    ChainError, ChainPlan, ChainProtocol, ChainWarning, ETHERNET_IPV4_UDP_CEILING,
    OutboundRegistry, PlannedProxy, ProxyChainSpec, QUIC_MIN_INITIAL_PAYLOAD,
    validate_and_plan_chains,
};
pub use direct::{
    DEFAULT_DIRECT_CONNECT_TIMEOUT, DestinationInterfaceResolver, DirectOutbound,
    InterfaceIndexProvider, RejectOutbound, ip_allowed_by_pref, order_ips_by_pref,
};
pub use masque::{
    BAUTA_FEC_TRAILER_OVERHEAD, BautaConfig, BautaOutbound, ChainDatagramTransport,
    MasqueCarrierConfig, MasqueConfig, MasqueOutbound, QUIC_H3_UDP_OVERHEAD, VelumRouteResolver,
    build_pinned_tls, build_webpki_quinn_config, map_tcp_connect_error, map_udp_open_error,
    parse_obfuscation_key, parse_sha256_fingerprint,
};
pub use shadowsocks::{ShadowsocksConfig, ShadowsocksOutbound, udp_mtu_overhead};
pub use stun::{
    STUN_MAGIC_COOKIE, StunBindingResponse, StunChangeRequest, StunNatClass, StunParseError,
    StunProbeOutcome, build_stun_binding_request, classify_stun_nat, parse_stun_binding_response,
    probe_stun_nat,
};
pub use volto::client::{
    DatagramPoller, DatagramTransport, FecSettings, InProcessClient, InProcessDatapath,
    InProcessReload, TcpConnectError,
};
pub use volto::config::ObfuscationKey;
pub use volto::tls::MlDsaAlgorithm;

/// IP address family preference for dialing a direct target or unchained proxy server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum IpVersionPref {
    /// Allow both IPv4 and IPv6 preserving resolver order (`dual`).
    #[default]
    Dual,
    /// Restrict dialing to IPv4 addresses (`v4-only`).
    V4Only,
    /// Restrict dialing to IPv6 addresses (`v6-only`).
    V6Only,
    /// Try IPv4 candidates before IPv6 (`prefer-v4`).
    PreferV4,
    /// Try IPv6 candidates before IPv4 (`prefer-v6`).
    PreferV6,
}

/// Supported Shadowsocks classical AEAD and Shadowsocks-2022 ciphers backed solely by `aws-lc-rs`,
/// `blake3`, `md-5`, and pure-Rust `HChaCha20` (V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShadowsocksCipher {
    /// Classical AEAD `aes-128-gcm` (16-byte key and salt).
    Aes128Gcm,
    /// Classical AEAD `aes-256-gcm` (32-byte key and salt).
    Aes256Gcm,
    /// Classical AEAD `chacha20-ietf-poly1305` (32-byte key and salt).
    ChaCha20IetfPoly1305,
    /// SS-2022 `2022-blake3-aes-128-gcm` (16-byte Base64 PSK and salt, EIH supported).
    Blake3_2022Aes128Gcm,
    /// SS-2022 `2022-blake3-aes-256-gcm` (32-byte Base64 PSK and salt, EIH supported).
    Blake3_2022Aes256Gcm,
    /// SS-2022 `2022-blake3-chacha20-poly1305` (32-byte Base64 PSK and salt).
    Blake3_2022ChaCha20Poly1305,
}

impl ShadowsocksCipher {
    /// Returns the raw symmetric key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3_2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20IetfPoly1305
            | Self::Blake3_2022Aes256Gcm
            | Self::Blake3_2022ChaCha20Poly1305 => 32,
        }
    }

    /// Returns the per-stream TCP salt length in bytes.
    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }

    /// Returns `true` for Shadowsocks-2022 ciphers (`2022-blake3-*`).
    #[must_use]
    pub const fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3_2022Aes128Gcm
                | Self::Blake3_2022Aes256Gcm
                | Self::Blake3_2022ChaCha20Poly1305
        )
    }

    /// Returns `true` for AES-2022 ciphers that support Extensible Identity Headers (EIH).
    #[must_use]
    pub const fn supports_eih(self) -> bool {
        matches!(
            self,
            Self::Blake3_2022Aes128Gcm | Self::Blake3_2022Aes256Gcm
        )
    }

    /// Returns the canonical lowercase cipher identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3_2022Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Blake3_2022Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Blake3_2022ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }
}

/// Configuration, initialization, or reload failure returned by `velum-outbound`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundError {
    /// Invalid outbound configuration parameter.
    Config(String),
    /// Invalid SHA-256 certificate fingerprint string.
    InvalidFingerprint(String),
    /// Invalid Base64 encoding for PSK, ECH config, or obfuscation key.
    InvalidBase64(String),
    /// Decoded key length did not match the cipher's requirement.
    InvalidKeyLength {
        /// Required key length in bytes.
        expected: usize,
        /// Actual decoded length in bytes.
        actual: usize,
    },
    /// EIH keys were configured on a cipher other than `2022-blake3-aes-128-gcm` or
    /// `2022-blake3-aes-256-gcm`.
    UnsupportedEihCipher,
    /// `volto` `InProcessClient` or WebPKI QUIC TLS initialization or reload error.
    Masque(String),
    /// A startup-only parameter changed and requires reconstructing the outbound instead of
    /// calling `reload` in place.
    RestartRequired(String),
    /// Proxy chaining DAG validation error.
    Chain(ChainError),
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "outbound configuration error: {msg}"),
            Self::InvalidFingerprint(msg) => write!(f, "invalid SHA-256 fingerprint: {msg}"),
            Self::InvalidBase64(msg) => write!(f, "invalid base64 value: {msg}"),
            Self::InvalidKeyLength { expected, actual } => {
                write!(
                    f,
                    "invalid key length: expected {expected} bytes, got {actual}"
                )
            }
            Self::UnsupportedEihCipher => f.write_str(
                "Extensible Identity Headers (EIH) are only supported on 2022-blake3-aes-128-gcm \
                 and 2022-blake3-aes-256-gcm",
            ),
            Self::Masque(msg) => write!(f, "MASQUE/bauta error: {msg}"),
            Self::RestartRequired(msg) => write!(f, "outbound restart required: {msg}"),
            Self::Chain(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for OutboundError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Chain(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ChainError> for OutboundError {
    fn from(value: ChainError) -> Self {
        Self::Chain(value)
    }
}
