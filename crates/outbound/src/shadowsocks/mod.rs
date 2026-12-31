//! Shadowsocks classical AEAD and SS-2022 TCP + UDP outbound built on `aws-lc-rs`, `blake3`,
//! `md-5`, and pure-Rust `HChaCha20` (V001).

pub mod addr;
pub mod crypto;
pub mod tcp;
pub mod udp;

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use velum_core_types::{
    BoxFuture, DialError, OutboundDialer, ProxyDatagram, ProxyStream, TargetAddr, TargetHost,
};
use zeroize::Zeroizing;

use self::addr::MAX_IP_ADDR_WIRE_LEN;
use self::crypto::{TAG_LEN, XCHACHA_NONCE_LEN, evp_bytes_to_key};
use self::tcp::establish_shadowsocks_tcp;
use self::udp::ShadowsocksUdpDatagram;
use crate::{OutboundError, ShadowsocksCipher};

/// Configuration for [`ShadowsocksOutbound`].
#[derive(Clone)]
pub struct ShadowsocksConfig {
    /// Policy name for telemetry and routing diagnostics.
    pub name: String,
    /// Server IP literal or hostname.
    pub host: TargetHost,
    /// Server TCP/UDP port.
    pub port: u16,
    /// Classical AEAD or SS-2022 cipher selection.
    pub cipher: ShadowsocksCipher,
    /// Password (for classical AEAD) or Base64 PSK (or colon-separated `iPSK:uPSK` for SS-2022).
    pub password: Zeroizing<String>,
    /// Whether UDP relay is enabled (`false` rejects UDP dials with HTTP `403`, V001).
    pub udp_relay: bool,
    /// Optional explicit SS-2022 Extensible Identity Header Base64 iPSK list (AES-2022 only).
    pub eih: Vec<Zeroizing<String>>,
    /// Underlying transport carrier (a [`crate::DirectOutbound`] for unchained proxies, or an
    /// outer [`OutboundDialer`] when `underlying-proxy` is configured).
    pub carrier: Arc<dyn OutboundDialer>,
}

impl fmt::Debug for ShadowsocksConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksConfig")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("cipher", &self.cipher)
            .field("password", &"[REDACTED]")
            .field("udp_relay", &self.udp_relay)
            .field("eih", &format_args!("[REDACTED; len={}]", self.eih.len()))
            .field("carrier", &self.carrier.name())
            .finish()
    }
}

/// Computes the per-packet Shadowsocks UDP encapsulation overhead in bytes (assuming an IPv6
/// 19-byte encoded target address) for PMTU and chain overhead accounting (V001).
#[must_use]
pub fn udp_mtu_overhead(cipher: ShadowsocksCipher, eih_count: usize) -> u16 {
    let bytes = match cipher {
        ShadowsocksCipher::Aes128Gcm
        | ShadowsocksCipher::Aes256Gcm
        | ShadowsocksCipher::ChaCha20IetfPoly1305 => {
            cipher.salt_len() + MAX_IP_ADDR_WIRE_LEN + TAG_LEN
        }
        ShadowsocksCipher::Blake3_2022Aes128Gcm | ShadowsocksCipher::Blake3_2022Aes256Gcm => {
            // 16B separate header + 16B per EIH + 1B type + 8B timestamp + 2B padding_len +
            // 19B IPv6 addr + 16B tag; saturate the outer addition so huge `eih_count` never
            // overflows `usize` (V001, volto D169).
            eih_count
                .saturating_mul(16)
                .saturating_add(16 + 1 + 8 + 2 + MAX_IP_ADDR_WIRE_LEN + TAG_LEN)
        }
        ShadowsocksCipher::Blake3_2022ChaCha20Poly1305 => {
            // 24B xnonce + 16B session/packet + 1B type + 8B timestamp + 2B padding_len +
            // 19B IPv6 addr + 16B tag.
            XCHACHA_NONCE_LEN + 16 + 1 + 8 + 2 + MAX_IP_ADDR_WIRE_LEN + TAG_LEN
        }
    };
    u16::try_from(bytes).unwrap_or(u16::MAX)
}

struct ParsedKeys {
    user_key: Zeroizing<Vec<u8>>,
    identity_keys: Vec<Zeroizing<Vec<u8>>>,
}

/// Parses and validates Shadowsocks master key and optional SS-2022 identity keys.
fn parse_keys(
    cipher: ShadowsocksCipher,
    password: &str,
    explicit_eih: &[Zeroizing<String>],
) -> Result<ParsedKeys, OutboundError> {
    if !cipher.is_2022() {
        if !explicit_eih.is_empty() {
            return Err(OutboundError::UnsupportedEihCipher);
        }
        return Ok(ParsedKeys {
            user_key: evp_bytes_to_key(password.as_bytes(), cipher.key_len()),
            identity_keys: Vec::new(),
        });
    }

    let expected_len = cipher.key_len();
    let decode_psk = |b64: &str| -> Result<Zeroizing<Vec<u8>>, OutboundError> {
        let decoded = Zeroizing::new(
            BASE64_STANDARD
                .decode(b64.trim())
                .map_err(|err| OutboundError::InvalidBase64(err.to_string()))?,
        );
        if decoded.len() != expected_len {
            return Err(OutboundError::InvalidKeyLength {
                expected: expected_len,
                actual: decoded.len(),
            });
        }
        Ok(decoded)
    };

    let mut identity_keys = Vec::new();
    for raw in explicit_eih {
        identity_keys.push(decode_psk(raw.as_str())?);
    }

    // Also accept SIP022 colon-separated `iPSK1:iPSK2:uPSK` format in `password`.
    let parts: Vec<&str> = password.split(':').collect();
    let user_b64 = parts
        .last()
        .copied()
        .ok_or_else(|| OutboundError::Config("empty SS-2022 password".into()))?;
    for ipsk_b64 in &parts[..parts.len().saturating_sub(1)] {
        identity_keys.push(decode_psk(ipsk_b64)?);
    }
    let user_key = decode_psk(user_b64)?;

    if !identity_keys.is_empty() && !cipher.supports_eih() {
        return Err(OutboundError::UnsupportedEihCipher);
    }

    Ok(ParsedKeys {
        user_key,
        identity_keys,
    })
}

/// Shadowsocks AEAD and SS-2022 outbound supporting direct and chained TCP + UDP relay (V001).
pub struct ShadowsocksOutbound {
    name: String,
    server_target: TargetAddr,
    cipher: ShadowsocksCipher,
    user_key: Zeroizing<Vec<u8>>,
    identity_keys: Vec<Zeroizing<Vec<u8>>>,
    udp_relay: bool,
    carrier: Arc<dyn OutboundDialer>,
}

impl fmt::Debug for ShadowsocksOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksOutbound")
            .field("name", &self.name)
            .field("server_target", &self.server_target)
            .field("cipher", &self.cipher)
            .field("udp_relay", &self.udp_relay)
            .field("eih_count", &self.identity_keys.len())
            .field("carrier", &self.carrier.name())
            .finish()
    }
}

impl ShadowsocksOutbound {
    /// Validates `config`, derives keys, and constructs a [`ShadowsocksOutbound`].
    pub fn new(config: ShadowsocksConfig) -> Result<Self, OutboundError> {
        if config.port == 0 {
            return Err(OutboundError::Config(
                "Shadowsocks server port must be in 1..=65535".into(),
            ));
        }
        let ParsedKeys {
            user_key,
            identity_keys,
        } = parse_keys(config.cipher, config.password.as_str(), &config.eih)?;
        Ok(Self {
            name: config.name,
            server_target: TargetAddr::new(config.host, config.port),
            cipher: config.cipher,
            user_key,
            identity_keys,
            udp_relay: config.udp_relay,
            carrier: config.carrier,
        })
    }

    /// Returns the selected Shadowsocks cipher.
    #[must_use]
    pub const fn cipher(&self) -> ShadowsocksCipher {
        self.cipher
    }

    /// Returns whether UDP relay is enabled on this outbound.
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    /// Returns the number of configured SS-2022 EIH identity keys.
    #[must_use]
    pub fn eih_count(&self) -> usize {
        self.identity_keys.len()
    }

    /// Returns this hop's own per-packet UDP encapsulation overhead in bytes (excluding any outer
    /// carrier).
    #[must_use]
    pub fn own_udp_mtu_overhead(&self) -> u16 {
        udp_mtu_overhead(self.cipher, self.identity_keys.len())
    }
}

impl OutboundDialer for ShadowsocksOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let transport = self.carrier.dial_tcp(&self.server_target, &[]).await?;
            establish_shadowsocks_tcp(
                transport,
                self.cipher,
                self.user_key.clone(),
                &self.identity_keys,
                target,
                early,
            )
            .await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            if !self.udp_relay {
                return Err(DialError::Refused(403));
            }
            let outer = self.carrier.dial_udp(&self.server_target).await?;
            let datagram = ShadowsocksUdpDatagram::new(
                self.cipher,
                self.user_key.clone(),
                self.identity_keys.clone(),
                self.server_target.clone(),
                outer,
            )?;
            let boxed: Box<dyn ProxyDatagram> = Box::new(datagram);
            Ok(boxed)
        })
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::udp_mtu_overhead;
    use crate::ShadowsocksCipher;

    // Proves per-packet Shadowsocks UDP MTU overhead never overflows `usize`, stays at least the
    // 51-byte classical AEAD floor, and is monotonically non-decreasing in EIH count across all
    // six ciphers (V001, volto D169).
    #[kani::proof]
    fn proof_udp_mtu_overhead_totality_and_monotonicity() {
        let cipher_idx: u8 = kani::any();
        kani::assume(cipher_idx < 6);
        let cipher = match cipher_idx {
            0 => ShadowsocksCipher::Aes128Gcm,
            1 => ShadowsocksCipher::Aes256Gcm,
            2 => ShadowsocksCipher::ChaCha20IetfPoly1305,
            3 => ShadowsocksCipher::Blake3_2022Aes128Gcm,
            4 => ShadowsocksCipher::Blake3_2022Aes256Gcm,
            _ => ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
        };
        let eih_a: usize = kani::any();
        let eih_b: usize = kani::any();
        kani::assume(eih_a <= eih_b);

        let oa = udp_mtu_overhead(cipher, eih_a);
        let ob = udp_mtu_overhead(cipher, eih_b);
        assert!(oa >= 51);
        assert!(ob >= 51);
        assert!(oa <= ob);
    }
}
