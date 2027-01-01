//! Core rule actions, decision attribution, CIDR prefixes, port ranges, and protocol predicates.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use velum_core_types::{DomainSource, InboundSource, SessionMeta, TargetHost, TransportProtocol};

/// Policy action chosen by evaluating a compiled rule snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleAction {
    /// Send traffic directly out the primary physical interface.
    Direct,
    /// Terminate the flow immediately (TCP `RST` or ICMP unreachable).
    Reject,
    /// Route traffic through the named proxy or policy group.
    Policy(String),
}

impl RuleAction {
    /// Parses a Surge policy target name (`DIRECT`, `REJECT`, `REJECT-TINYGIF`, or a custom name).
    #[must_use]
    pub fn from_policy_name(name: &str) -> Self {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("DIRECT") {
            Self::Direct
        } else if trimmed.eq_ignore_ascii_case("REJECT")
            || trimmed.eq_ignore_ascii_case("REJECT-TINYGIF")
            || trimmed.eq_ignore_ascii_case("REJECT-DROP")
            || trimmed.eq_ignore_ascii_case("REJECT-NO-DROP")
        {
            Self::Reject
        } else {
            Self::Policy(trimmed.to_owned())
        }
    }
}

impl fmt::Display for RuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("DIRECT"),
            Self::Reject => f.write_str("REJECT"),
            Self::Policy(name) => f.write_str(name),
        }
    }
}

/// Source attribution and timing metadata for a matched rule decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAttribution {
    /// Zero-based index of the matched top-level rule inside the compiled snapshot.
    pub rule_index: usize,
    /// One-based line number of the top-level rule in the configuration profile.
    pub source_line: u32,
    /// Human-readable summary of the matched rule (or matched sub-rule inside a `RULE-SET`).
    #[serde(with = "arc_str_serde")]
    pub rule_summary: Arc<str>,
    /// Name or URL identifier of the remote `RULE-SET` when matched through a rule-set.
    #[serde(with = "opt_arc_str_serde")]
    pub rule_set_name: Option<Arc<str>>,
    /// One-based line number inside the matched `RULE-SET` payload, if applicable.
    pub rule_set_line: Option<u32>,
    /// Wall-clock evaluation duration in microseconds.
    pub eval_micros: u64,
}

/// Complete routing verdict returned by the two-phase rule engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDecision {
    /// Chosen outbound policy or terminal action.
    pub action: RuleAction,
    /// Attribution of the exact rule and optional `RULE-SET` line that produced `action`.
    pub attribution: RuleAttribution,
    /// Resolved IP address that matched an IP/GeoIP/ASN rule (or first Tier-2 resolved IP).
    pub resolved_ip: Option<IpAddr>,
}

/// Non-fatal warning recorded while compiling rules or skipping unsupported `RULE-SET` lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileWarning {
    /// One-based line number where the warning occurred.
    pub line: u32,
    /// Optional `RULE-SET` name if the warning originated from an external rule-set.
    #[serde(with = "opt_arc_str_serde")]
    pub source: Option<Arc<str>>,
    /// Human-readable warning detail.
    pub message: String,
}

/// Syntax or semantic error returned when parsing a malformed rule expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleParseError {
    /// One-based line number of the failing rule.
    pub line: u32,
    /// Error explanation.
    pub message: String,
}

impl RuleParseError {
    /// Creates a new [`RuleParseError`] for `line`.
    #[must_use]
    pub fn new(line: u32, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for RuleParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for RuleParseError {}

/// Canonical IPv4 or IPv6 CIDR prefix supporting IPv4-mapped IPv6 and RFC 6052 NAT64 matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidrNet {
    /// IPv4 network prefix (`0..=32`).
    V4 {
        /// Masked IPv4 network bits in host byte order.
        network: u32,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`0..=128`).
    V6 {
        /// Masked IPv6 network bits in host byte order.
        network: u128,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpCidrNet {
    /// Constructs an IPv4 CIDR prefix, masking off host bits beyond `prefix_len`.
    #[must_use]
    pub fn v4(addr: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = ipv4_mask(prefix_len);
        Some(Self::V4 {
            network: u32::from(addr) & mask,
            prefix_len,
        })
    }

    /// Constructs an IPv6 CIDR prefix, canonicalizing `::ffff:0:0/96..=128` prefixes to IPv4.
    #[must_use]
    pub fn v6(addr: Ipv6Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        // Canonicalize IPv4-mapped IPv6 prefixes (::ffff:a.b.c.d/96..=128) to match TargetAddr.
        if prefix_len >= 96
            && let Some(mapped_v4) = addr.to_ipv4_mapped()
        {
            return Self::v4(mapped_v4, prefix_len - 96);
        }
        let mask = ipv6_mask(prefix_len);
        Some(Self::V6 {
            network: u128::from(addr) & mask,
            prefix_len,
        })
    }

    /// Parses an IPv4 or IPv6 CIDR string (or bare IP literal treated as `/32` or `/128`).
    pub fn parse(input: &str) -> Result<Self, RuleParseError> {
        let trimmed = input.trim();
        let (addr_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| RuleParseError::new(0, format!("invalid IP address '{addr_str}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p.parse::<u8>().map_err(|_| {
                        RuleParseError::new(0, format!("invalid IPv4 prefix length '{p}'"))
                    })?,
                    None => 32,
                };
                Self::v4(v4, prefix_len).ok_or_else(|| {
                    RuleParseError::new(0, format!("IPv4 prefix length out of range: {prefix_len}"))
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p.parse::<u8>().map_err(|_| {
                        RuleParseError::new(0, format!("invalid IPv6 prefix length '{p}'"))
                    })?,
                    None => 128,
                };
                Self::v6(v6, prefix_len).ok_or_else(|| {
                    RuleParseError::new(0, format!("IPv6 prefix length out of range: {prefix_len}"))
                })
            }
        }
    }

    /// Returns `true` when `ip` falls inside this prefix.
    ///
    /// Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 and checks RFC 6052 NAT64
    /// (`64:ff9b::/96`) embedded IPv4 addresses against IPv4 prefixes so NAT64 traffic matches
    /// IPv4 CIDR rules seamlessly (V001).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let host = TargetHost::from_ip(ip);
        let canonical = host.as_ip().unwrap_or(ip);
        match (self, canonical) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(*prefix_len)) == *network,
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(_),
            ) => host
                .extract_nat64_ipv4()
                .is_some_and(|v4| (u32::from(v4) & ipv4_mask(*prefix_len)) == *network),
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(*prefix_len)) == *network,
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

impl FromStr for IpCidrNet {
    type Err = RuleParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpCidrNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

impl Serialize for IpCidrNet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for IpCidrNet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// Inclusive TCP/UDP port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortRange {
    /// First port included in the range.
    pub start: u16,
    /// Last port included in the range (`end >= start`).
    pub end: u16,
}

impl PortRange {
    /// Returns `true` when `port` is within `[self.start, self.end]`.
    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

/// Port matcher supporting single ports, ranges (`start-end` / `start..=end`), and lists.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortSpec {
    ranges: Vec<PortRange>,
}

impl PortSpec {
    /// Creates a [`PortSpec`] matching a single port.
    #[must_use]
    pub fn single(port: u16) -> Self {
        Self {
            ranges: vec![PortRange {
                start: port,
                end: port,
            }],
        }
    }

    /// Creates a [`PortSpec`] matching an inclusive port range (`start <= end`).
    #[must_use]
    pub fn range(start: u16, end: u16) -> Option<Self> {
        if start > end {
            return None;
        }
        Some(Self {
            ranges: vec![PortRange { start, end }],
        })
    }

    /// Parses a Surge port expression such as `"443"`, `"8000-8080"`, or `"80,443,8000-8080"`.
    pub fn parse(input: &str) -> Result<Self, RuleParseError> {
        let mut ranges = Vec::new();
        for part in input.split([',', ';']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pair = trimmed
                .split_once("..=")
                .or_else(|| trimmed.split_once('-'));
            if let Some((start_s, end_s)) = pair {
                let start = start_s.trim().parse::<u16>().map_err(|_| {
                    RuleParseError::new(0, format!("invalid start port '{start_s}'"))
                })?;
                let end = end_s
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| RuleParseError::new(0, format!("invalid end port '{end_s}'")))?;
                if start > end {
                    return Err(RuleParseError::new(
                        0,
                        format!("port range start {start} exceeds end {end}"),
                    ));
                }
                ranges.push(PortRange { start, end });
            } else {
                let port = trimmed
                    .parse::<u16>()
                    .map_err(|_| RuleParseError::new(0, format!("invalid port '{trimmed}'")))?;
                ranges.push(PortRange {
                    start: port,
                    end: port,
                });
            }
        }
        if ranges.is_empty() {
            return Err(RuleParseError::new(0, "empty port specification"));
        }
        Ok(Self { ranges })
    }

    /// Returns `true` if `port` matches any range in this specification.
    #[must_use]
    pub fn matches(&self, port: u16) -> bool {
        self.ranges.iter().any(|r| r.contains(port))
    }

    /// Returns the underlying inclusive port ranges.
    #[must_use]
    pub fn ranges(&self) -> &[PortRange] {
        &self.ranges
    }
}

/// Application or transport protocol matched by Surge `PROTOCOL` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolPredicate {
    /// Layer-4 TCP transport.
    Tcp,
    /// Layer-4 UDP transport.
    Udp,
    /// Plain HTTP/1.x traffic (detected via `SniffHttpHost` or non-TLS HTTP proxy inbound).
    Http,
    /// TLS-over-TCP traffic (detected via `SniffTlsSni`).
    Https,
    /// QUIC traffic (UDP detected via `SniffQuicSni` or UDP targeting port 443).
    Quic,
    /// Local Telegram MTProto proxy inbound (`InboundSource::MtProto`).
    MtProto,
    /// Local SOCKS5 proxy inbound (`InboundSource::Socks5`).
    Socks5,
}

impl ProtocolPredicate {
    /// Parses a Surge `PROTOCOL` rule operand case-insensitively.
    pub fn parse(input: &str) -> Result<Self, RuleParseError> {
        match input.trim().to_ascii_uppercase().as_str() {
            "TCP" => Ok(Self::Tcp),
            "UDP" => Ok(Self::Udp),
            "HTTP" => Ok(Self::Http),
            "HTTPS" => Ok(Self::Https),
            "QUIC" => Ok(Self::Quic),
            "MTPROTO" => Ok(Self::MtProto),
            "SOCKS5" | "SOCKS" => Ok(Self::Socks5),
            other => Err(RuleParseError::new(
                0,
                format!("unsupported PROTOCOL value '{other}'"),
            )),
        }
    }

    /// Evaluates this predicate against `meta`.
    #[must_use]
    pub fn matches(self, meta: &SessionMeta) -> bool {
        match self {
            Self::Tcp => meta.protocol == TransportProtocol::Tcp,
            Self::Udp => meta.protocol == TransportProtocol::Udp,
            Self::Http => {
                meta.protocol == TransportProtocol::Tcp
                    && (meta.domain_source == Some(DomainSource::SniffHttpHost)
                        || (meta.inbound == InboundSource::Http
                            && meta.domain_source != Some(DomainSource::SniffTlsSni)))
            }
            Self::Https => {
                meta.protocol == TransportProtocol::Tcp
                    && meta.domain_source == Some(DomainSource::SniffTlsSni)
            }
            Self::Quic => {
                meta.protocol == TransportProtocol::Udp
                    && (meta.domain_source == Some(DomainSource::SniffQuicSni)
                        || meta.target.port == 443)
            }
            Self::MtProto => matches!(meta.inbound, InboundSource::MtProto { .. }),
            Self::Socks5 => meta.inbound == InboundSource::Socks5,
        }
    }
}

mod arc_str_serde {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(val: &Arc<str>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<str>, D::Error> {
        String::deserialize(d).map(Arc::<str>::from)
    }
}

mod opt_arc_str_serde {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        val: &Option<Arc<str>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(inner) => s.serialize_some(inner.as_ref()),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Arc<str>>, D::Error> {
        Option::<String>::deserialize(d).map(|opt| opt.map(Arc::<str>::from))
    }
}
