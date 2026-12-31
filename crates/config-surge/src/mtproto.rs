//! Telegram MTProto proxy secret parsing, validation, Fake-TLS `ee` construction, and `tg://proxy`
//! deep-link generation (V001).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::ConfigError;

/// Fixed 16-byte MTProto secret key length.
const MTPROTO_KEY_LEN: usize = 16;

/// Maximum cover-domain length accepted by TDLib `ProxySecret::MAX_DOMAIN_LENGTH` (182 bytes).
const MAX_COVER_DOMAIN_LEN: usize = 182;

/// Prefix byte selecting padded intermediate `obfuscated2` framing.
const PADDED_DD_PREFIX: u8 = 0xdd;

/// Prefix byte selecting Fake-TLS ClientHello obfuscation with an embedded cover domain.
const FAKE_TLS_EE_PREFIX: u8 = 0xee;

/// Variant of a Telegram MTProto proxy secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MtProtoSecretMode {
    /// Standard 16-byte raw secret (`32` hex characters).
    Standard,
    /// Padded intermediate secret (`dd` prefix + 16-byte key, `34` hex characters).
    PaddedDd,
    /// Fake-TLS secret (`ee` prefix + 16-byte key + hex-encoded cover domain).
    FakeTlsEe,
}

/// Validated Telegram MTProto secret whose raw bytes are zeroized on drop and redacted in `Debug`
/// output (V001).
#[derive(Clone, PartialEq, Eq)]
pub struct MtProtoSecret {
    /// Full wire secret bytes (16 bytes for standard, 17 for `dd`, `17 + domain.len()` for `ee`).
    raw: Zeroizing<Vec<u8>>,
    /// Decoded mode determined from the prefix and length.
    mode: MtProtoSecretMode,
}

impl MtProtoSecret {
    /// Parses a Telegram MTProto secret encoded as hex or base64/base64url.
    ///
    /// Supports 16-byte standard secrets, `dd`-prefixed 17-byte padded secrets, and `ee`-prefixed
    /// Fake-TLS secrets carrying an ASCII cover domain.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::new("mtproto-secret must not be empty"));
        }

        // Standard, dd, and ee hex strings are always even-length and at least 32 characters; a
        // base64url ee secret starts with '7' followed by 'g'..'v' so checking hex first has no
        // ambiguity with valid base64url inputs.
        if trimmed.len() >= MTPROTO_KEY_LEN * 2
            && trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let bytes = decode_hex(trimmed)?;
            return Self::from_raw_bytes(bytes);
        }

        let bytes = decode_base64_any(trimmed).ok_or_else(|| {
            ConfigError::new(
                "mtproto-secret is neither valid hex (32+ even hex chars) nor valid base64/base64url",
            )
        })?;
        Self::from_raw_bytes(bytes)
    }

    /// Constructs a Fake-TLS `ee` secret from a 16-byte key and a cover domain hostname.
    pub fn from_ee_parts(key_16: [u8; 16], cover_domain: &str) -> Result<Self, ConfigError> {
        let domain = cover_domain.trim();
        validate_cover_domain(domain)?;
        let mut raw = Vec::with_capacity(1 + MTPROTO_KEY_LEN + domain.len());
        raw.push(FAKE_TLS_EE_PREFIX);
        raw.extend_from_slice(&key_16);
        raw.extend_from_slice(domain.as_bytes());
        Ok(Self {
            raw: Zeroizing::new(raw),
            mode: MtProtoSecretMode::FakeTlsEe,
        })
    }

    /// Returns the secret mode (`Standard`, `PaddedDd`, or `FakeTlsEe`).
    #[must_use]
    pub fn mode(&self) -> MtProtoSecretMode {
        self.mode
    }

    /// Returns the 16-byte secret key material.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        match self.mode {
            MtProtoSecretMode::Standard => &self.raw[..MTPROTO_KEY_LEN],
            MtProtoSecretMode::PaddedDd | MtProtoSecretMode::FakeTlsEe => {
                &self.raw[1..1 + MTPROTO_KEY_LEN]
            }
        }
    }

    /// Returns the embedded Fake-TLS cover domain when [`Self::mode`] is
    /// [`MtProtoSecretMode::FakeTlsEe`].
    #[must_use]
    pub fn cover_domain(&self) -> Option<&str> {
        if self.mode != MtProtoSecretMode::FakeTlsEe {
            return None;
        }
        std::str::from_utf8(&self.raw[1 + MTPROTO_KEY_LEN..]).ok()
    }

    /// Returns the full raw secret byte slice (including any `dd` or `ee` prefix and cover domain).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Encodes the full secret as a lowercase hexadecimal string inside [`Zeroizing`].
    #[must_use]
    pub fn to_hex(&self) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(self.raw.len() * 2);
        for &byte in self.raw.iter() {
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0f);
            out.push(char::from(HEX[hi]));
            out.push(char::from(HEX[lo]));
        }
        Zeroizing::new(out)
    }

    /// Encodes the full secret as unpadded URL-safe base64 inside [`Zeroizing`].
    #[must_use]
    pub fn to_base64url(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.raw.as_slice()))
    }

    fn from_raw_bytes(bytes: Vec<u8>) -> Result<Self, ConfigError> {
        let raw = Zeroizing::new(bytes);
        if raw.len() == MTPROTO_KEY_LEN {
            return Ok(Self {
                raw,
                mode: MtProtoSecretMode::Standard,
            });
        }
        if raw.len() == 1 + MTPROTO_KEY_LEN && raw[0] == PADDED_DD_PREFIX {
            return Ok(Self {
                raw,
                mode: MtProtoSecretMode::PaddedDd,
            });
        }
        if raw.len() > 1 + MTPROTO_KEY_LEN && raw[0] == FAKE_TLS_EE_PREFIX {
            let domain = std::str::from_utf8(&raw[1 + MTPROTO_KEY_LEN..]).map_err(|_| {
                ConfigError::new("mtproto-secret ee cover domain must be valid ASCII/UTF-8")
            })?;
            validate_cover_domain(domain)?;
            return Ok(Self {
                raw,
                mode: MtProtoSecretMode::FakeTlsEe,
            });
        }
        Err(ConfigError::new(format!(
            "invalid mtproto-secret length {} or prefix (expected 16 bytes, dd + 16 bytes, or ee + 16 bytes + domain)",
            raw.len()
        )))
    }
}

impl fmt::Debug for MtProtoSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtProtoSecret")
            .field("mode", &self.mode)
            .field("cover_domain", &self.cover_domain())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Serialize for MtProtoSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let hex = self.to_hex();
        serializer.serialize_str(&hex)
    }
}

impl<'de> Deserialize<'de> for MtProtoSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Zeroizing::new(String::deserialize(deserializer)?);
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Formats `tg://proxy?server=...&port=...&secret=...` deep links for a local Telegram MTProto
/// inbound, adding a LAN link when `allow_wifi` is enabled and a distinct `lan_ip` is provided.
#[must_use]
pub fn tg_proxy_links(
    listen: SocketAddr,
    secret: &MtProtoSecret,
    lan_ip: Option<IpAddr>,
    allow_wifi: bool,
) -> Vec<String> {
    let hex = secret.to_hex();
    let port = listen.port();
    let primary_ip = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };

    let mut links = Vec::with_capacity(2);
    links.push(format_tg_proxy_link(primary_ip, port, &hex));

    if allow_wifi
        && let Some(lan) = lan_ip
        && !lan.is_unspecified()
        && lan != primary_ip
    {
        links.push(format_tg_proxy_link(lan, port, &hex));
    }

    links
}

fn format_tg_proxy_link(ip: IpAddr, port: u16, hex_secret: &str) -> String {
    format!("tg://proxy?server={ip}&port={port}&secret={hex_secret}")
}

fn decode_hex(s: &str) -> Result<Vec<u8>, ConfigError> {
    let bytes = s.as_bytes();
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(ConfigError::new("hex mtproto-secret must have even length"));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_byte, lo_byte] in chunks {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ConfigError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ConfigError::new("invalid hex character in mtproto-secret")),
    }
}

fn decode_base64_any(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .ok()
}

fn validate_cover_domain(domain: &str) -> Result<(), ConfigError> {
    if domain.is_empty() || domain.len() > MAX_COVER_DOMAIN_LEN {
        return Err(ConfigError::new(
            "mtproto-secret ee cover domain must be 1..=182 bytes",
        ));
    }
    if !domain.is_ascii() {
        return Err(ConfigError::new(
            "mtproto-secret ee cover domain must be ASCII",
        ));
    }
    let mut label_count = 0usize;
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ConfigError::new(
                "mtproto-secret ee cover domain contains an empty or overlong label",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ConfigError::new(
                "mtproto-secret ee cover domain label must not start or end with '-'",
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ConfigError::new(
                "mtproto-secret ee cover domain contains an invalid hostname character",
            ));
        }
        label_count += 1;
    }
    if label_count < 2 {
        return Err(ConfigError::new(
            "mtproto-secret ee cover domain must include at least one dot (for example example.com)",
        ));
    }
    Ok(())
}
