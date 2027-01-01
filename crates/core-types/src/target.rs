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

/// Iterative two-pointer ASCII case-insensitive domain glob matcher (`*` matches 0+ bytes, `?`
/// matches 1 byte) shared across `DOMAIN-WILDCARD`, `always-real-ip`, and `[Host]` matching with
/// zero allocations and zero backtracking blowup (V001).
#[must_use]
pub fn domain_matches_wildcard(domain: &str, pattern: &str) -> bool {
    wildcard_bytes_match(domain.trim().as_bytes(), pattern.trim().as_bytes())
}

const fn trim_trailing_ascii_dots(mut bytes: &[u8]) -> &[u8] {
    while let [rest @ .., b'.'] = bytes {
        bytes = rest;
    }
    bytes
}

#[must_use]
pub(crate) fn wildcard_bytes_match(domain: &[u8], pattern: &[u8]) -> bool {
    let s = trim_trailing_ascii_dots(domain);
    let p = trim_trailing_ascii_dots(pattern);
    let mut si = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&s[si])) {
            si += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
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
    // Compare each prefix word directly to avoid slice `memcmp` under Kani (volto D169).
    if segs[0] != NAT64_WKP_PREFIX[0]
        || segs[1] != NAT64_WKP_PREFIX[1]
        || segs[2] != NAT64_WKP_PREFIX[2]
        || segs[3] != NAT64_WKP_PREFIX[3]
        || segs[4] != NAT64_WKP_PREFIX[4]
        || segs[5] != NAT64_WKP_PREFIX[5]
    {
        return None;
    }
    let ipv4_bits = (u32::from(segs[6]) << 16) | u32::from(segs[7]);
    Some(Ipv4Addr::from(ipv4_bits))
}

#[cfg(kani)]
mod kani_proofs {
    use std::net::{IpAddr, Ipv6Addr};

    use super::{TargetHost, domain_matches_wildcard};

    // Proves IPv4-mapped IPv6 canonicalization, idempotence, and RFC 6052 Well-Known Prefix
    // extraction across all 2^128 IPv6 bit patterns without heap allocation or `fmt::Debug`
    // monomorphization (V001, volto D169).
    #[kani::proof]
    fn proof_target_ipv4_mapped_and_nat64_canonicalization() {
        let octets: [u8; 16] = kani::any();
        let v6 = Ipv6Addr::from(octets);
        let host = TargetHost::from_ip(IpAddr::V6(v6));

        let is_mapped = octets[0] == 0
            && octets[1] == 0
            && octets[2] == 0
            && octets[3] == 0
            && octets[4] == 0
            && octets[5] == 0
            && octets[6] == 0
            && octets[7] == 0
            && octets[8] == 0
            && octets[9] == 0
            && octets[10] == 0xff
            && octets[11] == 0xff;

        match &host {
            TargetHost::Ip(IpAddr::V4(v4)) => {
                assert!(is_mapped);
                let out = v4.octets();
                assert!(
                    out[0] == octets[12]
                        && out[1] == octets[13]
                        && out[2] == octets[14]
                        && out[3] == octets[15]
                );
                let again = TargetHost::from_ip(IpAddr::V4(*v4));
                match again {
                    TargetHost::Ip(IpAddr::V4(v4_again)) => {
                        let out2 = v4_again.octets();
                        assert!(
                            out2[0] == out[0]
                                && out2[1] == out[1]
                                && out2[2] == out[2]
                                && out2[3] == out[3]
                        );
                    }
                    TargetHost::Ip(IpAddr::V6(_)) | TargetHost::Domain(_) => {
                        panic!("canonicalized IPv4 must remain IPv4");
                    }
                }
            }
            TargetHost::Ip(IpAddr::V6(v6_out)) => {
                assert!(!is_mapped);
                let out = v6_out.octets();
                assert!(
                    out[0] == octets[0]
                        && out[1] == octets[1]
                        && out[2] == octets[2]
                        && out[3] == octets[3]
                        && out[4] == octets[4]
                        && out[5] == octets[5]
                        && out[6] == octets[6]
                        && out[7] == octets[7]
                        && out[8] == octets[8]
                        && out[9] == octets[9]
                        && out[10] == octets[10]
                        && out[11] == octets[11]
                        && out[12] == octets[12]
                        && out[13] == octets[13]
                        && out[14] == octets[14]
                        && out[15] == octets[15]
                );
                let again = TargetHost::from_ip(IpAddr::V6(*v6_out));
                match again {
                    TargetHost::Ip(IpAddr::V6(v6_again)) => {
                        let out2 = v6_again.octets();
                        assert!(
                            out2[0] == out[0]
                                && out2[1] == out[1]
                                && out2[2] == out[2]
                                && out2[3] == out[3]
                                && out2[4] == out[4]
                                && out2[5] == out[5]
                                && out2[6] == out[6]
                                && out2[7] == out[7]
                                && out2[8] == out[8]
                                && out2[9] == out[9]
                                && out2[10] == out[10]
                                && out2[11] == out[11]
                                && out2[12] == out[12]
                                && out2[13] == out[13]
                                && out2[14] == out[14]
                                && out2[15] == out[15]
                        );
                    }
                    TargetHost::Ip(IpAddr::V4(_)) | TargetHost::Domain(_) => {
                        panic!("non-mapped IPv6 must remain IPv6");
                    }
                }
            }
            TargetHost::Domain(_) => {
                panic!("TargetHost::from_ip must never return Domain");
            }
        }

        let is_nat64 = octets[0] == 0x00
            && octets[1] == 0x64
            && octets[2] == 0xff
            && octets[3] == 0x9b
            && octets[4] == 0
            && octets[5] == 0
            && octets[6] == 0
            && octets[7] == 0
            && octets[8] == 0
            && octets[9] == 0
            && octets[10] == 0
            && octets[11] == 0;
        match host.extract_nat64_ipv4() {
            Some(nat_v4) => {
                assert!(is_nat64);
                let out = nat_v4.octets();
                assert!(
                    out[0] == octets[12]
                        && out[1] == octets[13]
                        && out[2] == octets[14]
                        && out[3] == octets[15]
                );
            }
            None => {
                assert!(!is_nat64);
            }
        }
    }

    // Proves the iterative two-pointer glob kernel `wildcard_bytes_match` equals a 2D dynamic
    // programming reference matcher across all symbolic ASCII byte slices (`d_len <= 4`,
    // `p_len <= 4`) drawn from `{a, A, b, .}` and `{a, A, b, ., *, ?}` without invoking Unicode
    // whitespace tables or UTF-8 validation loops under CBMC (V001, volto D169).
    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_domain_matches_wildcard_equivalence() {
        const DOM_ALPHA: [u8; 4] = [b'a', b'A', b'b', b'.'];
        const PAT_ALPHA: [u8; 6] = [b'a', b'A', b'b', b'.', b'*', b'?'];

        let d_len: usize = kani::any();
        let p_len: usize = kani::any();
        kani::assume(d_len <= 4 && p_len <= 4);

        let mut d_buf = [b'a'; 4];
        let mut p_buf = [b'a'; 4];
        let mut i = 0usize;
        while i < d_len {
            let pick: usize = kani::any();
            kani::assume(pick < DOM_ALPHA.len());
            d_buf[i] = DOM_ALPHA[pick];
            i += 1;
        }
        let mut j = 0usize;
        while j < p_len {
            let pick: usize = kani::any();
            kani::assume(pick < PAT_ALPHA.len());
            p_buf[j] = PAT_ALPHA[pick];
            j += 1;
        }

        // Reference 2D DP glob matcher over trailing-dot-trimmed, ASCII-lowercased bytes.
        let mut sn = d_len;
        while sn > 0 && d_buf[sn - 1] == b'.' {
            sn -= 1;
        }
        let mut pn = p_len;
        while pn > 0 && p_buf[pn - 1] == b'.' {
            pn -= 1;
        }

        let mut s_low = [0u8; 4];
        let mut k = 0usize;
        while k < sn {
            s_low[k] = d_buf[k].to_ascii_lowercase();
            k += 1;
        }
        let mut p_low = [0u8; 4];
        let mut m = 0usize;
        while m < pn {
            p_low[m] = p_buf[m].to_ascii_lowercase();
            m += 1;
        }

        let mut dp = [[false; 5]; 5];
        dp[0][0] = true;
        let mut pj = 1usize;
        while pj <= pn {
            if p_low[pj - 1] == b'*' {
                dp[0][pj] = dp[0][pj - 1];
            }
            pj += 1;
        }
        let mut si = 1usize;
        while si <= sn {
            let mut pj2 = 1usize;
            while pj2 <= pn {
                if p_low[pj2 - 1] == b'*' {
                    dp[si][pj2] = dp[si][pj2 - 1] || dp[si - 1][pj2];
                } else if p_low[pj2 - 1] == b'?' || p_low[pj2 - 1] == s_low[si - 1] {
                    dp[si][pj2] = dp[si - 1][pj2 - 1];
                }
                pj2 += 1;
            }
            si += 1;
        }

        let actual = super::wildcard_bytes_match(&d_buf[..d_len], &p_buf[..p_len]);
        assert!(actual == dp[sn][pn]);
    }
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

    #[test]
    fn wildcard_matcher_handles_prefix_infix_suffix_and_trailing_dots() {
        assert!(domain_matches_wildcard("stun.l.google.com.", "stun.*"));
        assert!(domain_matches_wildcard("STUN.CLOUDFLARE.COM", "stun.*"));
        assert!(!domain_matches_wildcard("stun", "stun.*"));
        assert!(domain_matches_wildcard(
            "xbox.ipv6.microsoft.com",
            "xbox.*.microsoft.com"
        ));
        assert!(domain_matches_wildcard(
            "srv-a.example.org",
            "srv-?.example.org"
        ));
        assert!(!domain_matches_wildcard(
            "srv-ab.example.org",
            "srv-?.example.org"
        ));
    }
}
