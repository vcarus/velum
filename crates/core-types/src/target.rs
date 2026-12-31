//! Canonicalized proxy target host and address types with IPv4-mapped IPv6 and RFC 6052 NAT64
//! extraction (V001).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

/// RFC 6052 Well-Known Prefix `64:ff9b::/96` upper 96 bits (`[0x0064, 0xff9b, 0, 0, 0, 0]`).
const NAT64_WKP_PREFIX: [u16; 6] = [0x0064, 0xff9b, 0, 0, 0, 0];

/// Destination host for a proxied TCP or UDP flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetHost {
    /// Canonical IP address (IPv4-mapped IPv6 `::ffff:a.b.c.d` is normalized to `IpAddr::V4`).
    Ip(IpAddr),
    /// Unresolved domain name.
    Domain(Arc<str>),
}

impl TargetHost {
    /// Constructs a canonical [`TargetHost::Ip`], normalizing IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`) into [`IpAddr::V4`] so IPv4 rules never miss dual-stack sockets (V001).
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        Self::Ip(canonicalize_ip(ip))
    }

    /// Constructs a [`TargetHost::Domain`].
    #[must_use]
    pub fn from_domain(domain: impl Into<Arc<str>>) -> Self {
        Self::Domain(domain.into())
    }

    /// Returns the canonical IP address if this host is an IP literal.
    #[must_use]
    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }

    /// Extracts the embedded IPv4 address if this host is an IPv6 address inside the RFC 6052
    /// Well-Known NAT64 prefix `64:ff9b::/96` (V001).
    #[must_use]
    pub fn extract_nat64_ipv4(&self) -> Option<Ipv4Addr> {
        let Self::Ip(IpAddr::V6(v6)) = self else {
            return None;
        };
        extract_nat64_wkp_ipv4(*v6)
    }
}

/// Canonicalized destination host and port pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetAddr {
    /// Destination host (canonical IP or domain).
    pub host: TargetHost,
    /// Destination TCP or UDP port.
    pub port: u16,
}

impl TargetAddr {
    /// Constructs a [`TargetAddr`], normalizing any IPv4-mapped IPv6 literal inside `host`.
    #[must_use]
    pub fn new(host: TargetHost, port: u16) -> Self {
        let host = match host {
            TargetHost::Ip(ip) => TargetHost::from_ip(ip),
            domain @ TargetHost::Domain(_) => domain,
        };
        Self { host, port }
    }

    /// Constructs a [`TargetAddr`] from a [`SocketAddr`], normalizing IPv4-mapped IPv6 addresses.
    #[must_use]
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: TargetHost::from_ip(addr.ip()),
            port: addr.port(),
        }
    }

    /// Constructs a [`TargetAddr`] from a domain name and port.
    #[must_use]
    pub fn from_domain(domain: impl Into<Arc<str>>, port: u16) -> Self {
        Self {
            host: TargetHost::from_domain(domain),
            port,
        }
    }

    /// Extracts the embedded IPv4 address if `self.host` lies in RFC 6052 `64:ff9b::/96`.
    #[must_use]
    pub fn extract_nat64_ipv4(&self) -> Option<Ipv4Addr> {
        self.host.extract_nat64_ipv4()
    }

    /// Formats this target as an authority string (`host:port` or `[ipv6]:port`).
    #[must_use]
    pub fn authority(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            TargetHost::Ip(IpAddr::V4(v4)) => write!(f, "{v4}:{}", self.port),
            TargetHost::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]:{}", self.port),
            TargetHost::Domain(name) => write!(f, "{name}:{}", self.port),
        }
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn extract_nat64_wkp_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let segs = v6.segments();
    if segs[..6] != NAT64_WKP_PREFIX {
        return None;
    }
    let ipv4_bits = (u32::from(segs[6]) << 16) | u32::from(segs[7]);
    Some(Ipv4Addr::from(ipv4_bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_mapped_ipv6_is_canonicalized_to_ipv4() {
        let mapped: Ipv6Addr = "::ffff:192.0.2.44".parse().expect("valid mapped IPv6");
        let addr = TargetAddr::new(TargetHost::Ip(IpAddr::V6(mapped)), 443);
        assert_eq!(
            addr.host,
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44)))
        );
        assert_eq!(addr.authority(), "192.0.2.44:443");
    }

    #[test]
    fn nat64_wkp_extracts_embedded_ipv4() {
        let nat64: Ipv6Addr = "64:ff9b::c612:0007".parse().expect("valid NAT64 IPv6");
        let addr = TargetAddr::from_socket_addr(SocketAddr::new(IpAddr::V6(nat64), 443));
        assert_eq!(
            addr.extract_nat64_ipv4(),
            Some(Ipv4Addr::new(198, 18, 0, 7))
        );
        assert_eq!(addr.authority(), "[64:ff9b::c612:7]:443");

        let regular: Ipv6Addr = "2001:db8::1".parse().expect("valid documentation IPv6");
        let non_nat64 = TargetAddr::from_socket_addr(SocketAddr::new(IpAddr::V6(regular), 80));
        assert_eq!(non_nat64.extract_nat64_ipv4(), None);
        assert_eq!(non_nat64.authority(), "[2001:db8::1]:80");
    }

    #[test]
    fn domain_authority_formats_without_brackets() {
        let addr = TargetAddr::from_domain("example.com", 8443);
        assert_eq!(addr.authority(), "example.com:8443");
        assert_eq!(addr.extract_nat64_ipv4(), None);
    }
}
