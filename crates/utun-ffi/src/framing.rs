//! Zero-copy 4-byte BSD/Apple `utun` address-family prefix encoding and decoding (V001).

use velum_core_types::PacketBuf;

use crate::UtunError;

/// Length in bytes of the big-endian 32-bit `AF_INET`/`AF_INET6` header carried on Apple `utun`.
pub const UTUN_HEADER_LEN: usize = 4;

/// Minimum valid IPv4 header length in bytes (RFC 791).
pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// Minimum valid IPv6 header length in bytes (RFC 8200).
pub const IPV6_MIN_HEADER_LEN: usize = 40;

/// Wire `AF_INET` address-family value shared across BSD, Darwin, and Linux.
pub const AF_INET_FAMILY: u32 = 2;

/// Apple Darwin `AF_INET6` address-family value carried by macOS `utun` frames.
pub const DARWIN_AF_INET6_FAMILY: u32 = 30;

/// Linux `AF_INET6` address-family value accepted on decode for cross-platform test fixtures.
pub const LINUX_AF_INET6_FAMILY: u32 = 10;

/// L3 Internet Protocol address family carried inside a `utun` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpFamily {
    /// IPv4 packet (`AF_INET`).
    Ipv4,
    /// IPv6 packet (`AF_INET6`).
    Ipv6,
}

impl IpFamily {
    /// Returns the host-platform 32-bit `AF_INET` or `AF_INET6` wire family tag written into the
    /// 4-byte big-endian `utun` prefix.
    #[must_use]
    pub fn wire_family(self) -> u32 {
        match self {
            Self::Ipv4 => platform_af_inet(),
            Self::Ipv6 => platform_af_inet6(),
        }
    }

    /// Returns the big-endian 4-byte `utun` header for this address family.
    #[must_use]
    pub fn to_utun_header(self) -> [u8; UTUN_HEADER_LEN] {
        self.wire_family().to_be_bytes()
    }
}

fn platform_af_inet() -> u32 {
    u32::try_from(libc::AF_INET).unwrap_or(AF_INET_FAMILY)
}

fn platform_af_inet6() -> u32 {
    u32::try_from(libc::AF_INET6).unwrap_or(DARWIN_AF_INET6_FAMILY)
}

fn decode_family_header(header_family: u32) -> Result<IpFamily, UtunError> {
    if header_family == platform_af_inet() || header_family == AF_INET_FAMILY {
        Ok(IpFamily::Ipv4)
    } else if header_family == platform_af_inet6()
        || header_family == DARWIN_AF_INET6_FAMILY
        || header_family == LINUX_AF_INET6_FAMILY
    {
        // Accept both Darwin (30) and Linux (10) AF_INET6 tags on decode so cross-platform test
        // fixtures work identically on macOS and Linux; the IPv6 version nibble is still verified.
        Ok(IpFamily::Ipv6)
    } else {
        Err(UtunError::UnsupportedFamily(header_family))
    }
}

/// Validates and strips the 4-byte big-endian `AF_INET`/`AF_INET6` `utun` prefix in place without
/// copying, verifying both minimum L3 header length and IP version nibble consistency (V001).
///
/// On error, `pkt` is left unmodified.
pub fn strip_utun_header(pkt: &mut PacketBuf) -> Result<IpFamily, UtunError> {
    let payload = pkt.payload();
    if payload.len() < UTUN_HEADER_LEN {
        return Err(UtunError::ShortFrame(payload.len()));
    }

    let header_family = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let family = decode_family_header(header_family)?;

    // Require at least one L3 byte before inspecting the IP version nibble so 4-byte header-only
    // frames report `ShortFrame(4)` rather than panicking on index 4.
    if payload.len() == UTUN_HEADER_LEN {
        return Err(UtunError::ShortFrame(payload.len()));
    }

    let ip_version = payload[UTUN_HEADER_LEN] >> 4;
    let (expected_version, min_total_len) = match family {
        IpFamily::Ipv4 => (4u8, UTUN_HEADER_LEN + IPV4_MIN_HEADER_LEN),
        IpFamily::Ipv6 => (6u8, UTUN_HEADER_LEN + IPV6_MIN_HEADER_LEN),
    };

    if ip_version != expected_version {
        return Err(UtunError::VersionMismatch {
            header_family,
            ip_version,
        });
    }

    if payload.len() < min_total_len {
        return Err(UtunError::ShortFrame(payload.len()));
    }

    pkt.trim_front(UTUN_HEADER_LEN);
    Ok(family)
}

/// Inspects an L3 IP packet slice without mutating or copying it, validating the IP version nibble
/// (`4` or `6`) and minimum IPv4/IPv6 header length (V001).
pub fn classify_l3_packet(l3_payload: &[u8]) -> Result<IpFamily, UtunError> {
    if l3_payload.is_empty() {
        return Err(UtunError::ShortFrame(0));
    }

    let ip_version = l3_payload[0] >> 4;
    match ip_version {
        4 => {
            if l3_payload.len() < IPV4_MIN_HEADER_LEN {
                return Err(UtunError::ShortFrame(l3_payload.len()));
            }
            Ok(IpFamily::Ipv4)
        }
        6 => {
            if l3_payload.len() < IPV6_MIN_HEADER_LEN {
                return Err(UtunError::ShortFrame(l3_payload.len()));
            }
            Ok(IpFamily::Ipv6)
        }
        other => Err(UtunError::UnsupportedFamily(u32::from(other))),
    }
}

/// Inspects the L3 IP version nibble, validates minimum IPv4/IPv6 header length, and prepends the
/// 4-byte big-endian `AF_INET`/`AF_INET6` `utun` tag into [`PacketBuf`]'s reserved headroom in
/// place with zero allocation (V001).
///
/// On error, `pkt` is left unmodified.
pub fn prepend_utun_header(pkt: &mut PacketBuf) -> Result<IpFamily, UtunError> {
    let family = classify_l3_packet(pkt.payload())?;
    let header = family.to_utun_header();
    pkt.prepend(&header);
    Ok(family)
}
