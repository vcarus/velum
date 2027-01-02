//! Compiled Surge rule conditions, logical combinators, and three-valued evaluation (V001).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use velum_core_types::{SessionMeta, TargetHost};

use crate::trie::trim_domain;
use crate::{
    DomainSetMatcher, GeoAsnLookup, IpCidrNet, PortSpec, ProtocolPredicate, RuleAction,
    RuleSetAccelerator,
};

/// Predicate evaluated by a rule or logical combinator.
#[derive(Debug, Clone)]
pub enum Condition {
    /// Exact lowercase domain match (`DOMAIN`).
    Domain(String),
    /// Label-boundary lowercase domain suffix match (`DOMAIN-SUFFIX`).
    DomainSuffix(String),
    /// Substring lowercase domain match (`DOMAIN-KEYWORD`).
    DomainKeyword(String),
    /// Linear-time case-insensitive glob domain match (`DOMAIN-WILDCARD`).
    DomainWildcard(String),
    /// Compiled `DOMAIN-SET` backed by a compact slab-indexed hash matcher.
    DomainSet {
        /// Identifier or URL of the domain set.
        name: Arc<str>,
        /// Compact slab-backed matcher of exact and suffix domain entries.
        matcher: Arc<DomainSetMatcher>,
    },
    /// Destination IPv4 or IPv6 CIDR prefix (`IP-CIDR` / `IP-CIDR6`).
    IpCidr {
        /// Canonical CIDR prefix.
        net: IpCidrNet,
        /// When `true`, skip evaluating on unresolved domain targets instead of triggering DNS.
        no_resolve: bool,
    },
    /// Source client IPv4 or IPv6 CIDR prefix (`SRC-IP`).
    SrcIpCidr(IpCidrNet),
    /// Destination country ISO code (`GEOIP`), including `LAN` for private/local ranges.
    GeoIp {
        /// Uppercase ISO 3166-1 alpha-2 country code (or `"LAN"`).
        country_code: String,
        /// When `true`, skip evaluating on unresolved domain targets instead of triggering DNS.
        no_resolve: bool,
    },
    /// Destination Autonomous System Number (`IP-ASN`).
    IpAsn {
        /// 32-bit Autonomous System Number.
        asn: u32,
        /// When `true`, skip evaluating on unresolved domain targets instead of triggering DNS.
        no_resolve: bool,
    },
    /// Owning process name or executable path matched case-insensitively (`PROCESS-NAME`).
    ProcessName(String),
    /// Local inbound listener port (`IN-PORT`).
    InPort(PortSpec),
    /// Destination port (`DEST-PORT`).
    DestPort(PortSpec),
    /// Transport or sniffed application protocol (`PROTOCOL`).
    Protocol(ProtocolPredicate),
    /// Short-circuit logical conjunction (`AND`).
    And(Vec<Condition>),
    /// Short-circuit logical disjunction (`OR`).
    Or(Vec<Condition>),
    /// Logical negation (`NOT`).
    Not(Box<Condition>),
}

/// Single compiled entry inside a `RULE-SET` payload.
#[derive(Debug, Clone)]
pub struct RuleSetEntry {
    /// Compiled condition for this line.
    pub condition: Condition,
    /// One-based line number inside the `RULE-SET` file.
    pub source_line: u32,
    /// Human-readable summary of this rule-set line.
    pub summary: Arc<str>,
}

/// Top-level compiled rule variant inside a [`crate::RouterSnapshot`].
#[derive(Debug, Clone)]
pub enum CompiledRuleKind {
    /// Standard predicate or logical combinator rule.
    Match(Condition),
    /// External or inline `RULE-SET` inheriting the parent rule's action and optional `no-resolve`.
    RuleSet {
        /// Name or URL of the rule set.
        name: Arc<str>,
        /// Ordered compiled entries preserving exact source lines.
        rules: Vec<RuleSetEntry>,
        /// When `true`, overrides all IP/GeoIP/ASN entries inside the rule set to `no-resolve`.
        force_no_resolve: bool,
        /// Precompiled domain-trie and disjoint CIDR-interval accelerator for `rules`.
        accelerator: Arc<RuleSetAccelerator>,
    },
    /// Catch-all `FINAL` rule, optionally fast-tracking Tier-2 DNS transport failures.
    Final {
        /// Surge `dns-failed` modifier: immediately take `FINAL` when Tier-2 DNS transport fails.
        dns_failed: bool,
    },
}

impl CompiledRuleKind {
    /// Builds a [`CompiledRuleKind::RuleSet`] together with its order-preserving
    /// [`RuleSetAccelerator`] (V005).
    #[must_use]
    pub fn rule_set(
        name: impl Into<Arc<str>>,
        rules: Vec<RuleSetEntry>,
        force_no_resolve: bool,
    ) -> Self {
        let accelerator = Arc::new(RuleSetAccelerator::compile(&rules));
        Self::RuleSet {
            name: name.into(),
            rules,
            force_no_resolve,
            accelerator,
        }
    }
}

/// One compiled top-level rule in Surge top-to-bottom evaluation order.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    /// Zero-based index inside the snapshot's rule slice.
    pub index: usize,
    /// One-based line number in the profile `[Rule]` section.
    pub source_line: u32,
    /// Human-readable summary string for Activity Inspector attribution.
    pub summary: Arc<str>,
    /// Rule condition, rule-set, or `FINAL` marker.
    pub kind: CompiledRuleKind,
    /// Outbound policy or terminal action when matched.
    pub action: RuleAction,
    /// Enables DNS-time `REJECT` evaluation (`pre-matching`) without IP resolution.
    pub pre_matching: bool,
}

/// Three-valued condition evaluation outcome supporting zero-leak Tier-2 DNS pauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CondEval {
    /// Predicate matched, optionally recording the specific IP address that matched.
    Matched(Option<IpAddr>),
    /// Predicate did not match.
    NotMatched,
    /// Predicate requires resolving the target domain on Tier-2 DNS before deciding.
    NeedsDns,
}

/// Evaluation context carrying known metadata and optional resolved destination IPs.
pub(crate) struct EvalCtx<'a> {
    pub(crate) meta: &'a SessionMeta,
    pub(crate) inbound_port: Option<u16>,
    /// Known destination IPs: `Some(&[ip])` for IP targets, `Some(resolved)` in Phase 2, or
    /// `None` in Phase 1 while the target is still an unresolved domain.
    pub(crate) resolved_ips: Option<&'a [IpAddr]>,
    pub(crate) geo_asn: &'a dyn GeoAsnLookup,
    pub(crate) force_no_resolve: bool,
}

impl Condition {
    /// Marks all IP/GeoIP/ASN leaf conditions inside `self` as `no_resolve = true`.
    #[must_use]
    pub fn with_no_resolve(self) -> Self {
        match self {
            Self::IpCidr { net, .. } => Self::IpCidr {
                net,
                no_resolve: true,
            },
            Self::GeoIp { country_code, .. } => Self::GeoIp {
                country_code,
                no_resolve: true,
            },
            Self::IpAsn { asn, .. } => Self::IpAsn {
                asn,
                no_resolve: true,
            },
            Self::And(items) => Self::And(items.into_iter().map(Self::with_no_resolve).collect()),
            Self::Or(items) => Self::Or(items.into_iter().map(Self::with_no_resolve).collect()),
            Self::Not(inner) => Self::Not(Box::new(inner.with_no_resolve())),
            other => other,
        }
    }

    /// Evaluates this condition strictly using only `domain` (for DNS-time `pre-matching`).
    ///
    /// Returns `None` if this condition depends on non-domain attributes (IP, port, process, etc.).
    pub(crate) fn eval_domain_only(&self, domain: &str) -> Option<bool> {
        match self {
            Self::Domain(expected) => Some(domain_eq(domain, expected)),
            Self::DomainSuffix(suffix) => Some(domain_has_suffix(domain, suffix)),
            Self::DomainKeyword(kw) => Some(domain_contains_ci(domain, kw)),
            Self::DomainWildcard(pat) => Some(domain_matches_wildcard(domain, pat)),
            Self::DomainSet { matcher, .. } => Some(matcher.contains(domain)),
            Self::And(items) => {
                let mut result = true;
                for item in items {
                    match item.eval_domain_only(domain) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => result = false,
                    }
                }
                if result { Some(true) } else { None }
            }
            Self::Or(items) => {
                let mut saw_unknown = false;
                for item in items {
                    match item.eval_domain_only(domain) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => saw_unknown = true,
                    }
                }
                if saw_unknown { None } else { Some(false) }
            }
            Self::Not(inner) => inner.eval_domain_only(domain).map(|v| !v),
            Self::IpCidr { .. }
            | Self::SrcIpCidr(_)
            | Self::GeoIp { .. }
            | Self::IpAsn { .. }
            | Self::ProcessName(_)
            | Self::InPort(_)
            | Self::DestPort(_)
            | Self::Protocol(_) => None,
        }
    }

    /// Evaluates this condition against `ctx`, returning `CondEval::NeedsDns` only when an
    /// unresolved domain hits a non-`no-resolve` IP/GeoIP/ASN leaf.
    pub(crate) fn eval(&self, ctx: &EvalCtx<'_>) -> CondEval {
        let domain = match &ctx.meta.target.host {
            TargetHost::Domain(name) => Some(name.as_ref()),
            TargetHost::Ip(_) => None,
        };

        match self {
            Self::Domain(expected) => match domain {
                Some(d) if domain_eq(d, expected) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::DomainSuffix(suffix) => match domain {
                Some(d) if domain_has_suffix(d, suffix) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::DomainKeyword(kw) => match domain {
                Some(d) if domain_contains_ci(d, kw) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::DomainWildcard(pat) => match domain {
                Some(d) if domain_matches_wildcard(d, pat) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::DomainSet { matcher, .. } => match domain {
                Some(d) if matcher.contains(d) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::IpCidr { net, no_resolve } => {
                eval_ip_predicate(ctx, *no_resolve || ctx.force_no_resolve, |ip| {
                    net.contains(ip)
                })
            }
            Self::SrcIpCidr(net) => match ctx.meta.src_addr {
                Some(src) if net.contains(src.ip()) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::GeoIp {
                country_code,
                no_resolve,
            } => eval_ip_predicate(ctx, *no_resolve || ctx.force_no_resolve, |ip| {
                geoip_matches(country_code, ip, ctx.geo_asn)
            }),
            Self::IpAsn { asn, no_resolve } => {
                eval_ip_predicate(ctx, *no_resolve || ctx.force_no_resolve, |ip| {
                    ctx.geo_asn.lookup_asn(ip) == Some(*asn)
                })
            }
            Self::ProcessName(pattern) => match ctx.meta.process_name.as_deref() {
                Some(actual) if process_name_matches(pattern, actual) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::InPort(spec) => match ctx.inbound_port {
                Some(port) if spec.matches(port) => CondEval::Matched(None),
                _ => CondEval::NotMatched,
            },
            Self::DestPort(spec) => {
                if spec.matches(ctx.meta.target.port) {
                    CondEval::Matched(None)
                } else {
                    CondEval::NotMatched
                }
            }
            Self::Protocol(pred) => {
                if pred.matches(ctx.meta) {
                    CondEval::Matched(None)
                } else {
                    CondEval::NotMatched
                }
            }
            Self::And(items) => {
                let mut matched_ip = None;
                let mut needs_dns = false;
                for item in items {
                    match item.eval(ctx) {
                        CondEval::NotMatched => return CondEval::NotMatched,
                        CondEval::NeedsDns => needs_dns = true,
                        CondEval::Matched(ip) => {
                            if matched_ip.is_none() {
                                matched_ip = ip;
                            }
                        }
                    }
                }
                if needs_dns {
                    CondEval::NeedsDns
                } else {
                    CondEval::Matched(matched_ip)
                }
            }
            Self::Or(items) => {
                let mut needs_dns = false;
                for item in items {
                    match item.eval(ctx) {
                        CondEval::Matched(ip) => return CondEval::Matched(ip),
                        CondEval::NeedsDns => needs_dns = true,
                        CondEval::NotMatched => {}
                    }
                }
                if needs_dns {
                    CondEval::NeedsDns
                } else {
                    CondEval::NotMatched
                }
            }
            Self::Not(inner) => match inner.eval(ctx) {
                CondEval::Matched(_) => CondEval::NotMatched,
                CondEval::NotMatched => CondEval::Matched(None),
                CondEval::NeedsDns => CondEval::NeedsDns,
            },
        }
    }
}

fn eval_ip_predicate<F: Fn(IpAddr) -> bool>(
    ctx: &EvalCtx<'_>,
    no_resolve: bool,
    predicate: F,
) -> CondEval {
    match ctx.resolved_ips {
        Some(ips) => {
            for &ip in ips {
                if predicate(ip) {
                    return CondEval::Matched(Some(ip));
                }
            }
            CondEval::NotMatched
        }
        None => {
            if no_resolve {
                CondEval::NotMatched
            } else {
                CondEval::NeedsDns
            }
        }
    }
}

fn geoip_matches(expected_upper: &str, ip: IpAddr, geo_asn: &dyn GeoAsnLookup) -> bool {
    if expected_upper == "LAN" && is_lan_ip(ip) {
        return true;
    }
    let expected = expected_upper.as_bytes();
    if expected.len() == 2 {
        return geo_asn.lookup_country_code(ip).is_some_and(|code| {
            code[0].eq_ignore_ascii_case(&expected[0]) && code[1].eq_ignore_ascii_case(&expected[1])
        });
    }
    geo_asn
        .lookup_country(ip)
        .is_some_and(|code| code.eq_ignore_ascii_case(expected_upper))
}

fn is_lan_ip(ip: IpAddr) -> bool {
    let host = TargetHost::from_ip(ip);
    let canonical = host.as_ip().unwrap_or(ip);
    match canonical {
        IpAddr::V4(v4) => is_lan_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(embedded) = host.extract_nat64_ipv4() {
                return is_lan_v4(embedded);
            }
            is_lan_v6(v6)
        }
    }
}

fn is_lan_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || (a == 100 && (64..=127).contains(&b))
}

fn is_lan_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

pub(crate) fn domain_eq(actual: &str, expected_lower: &str) -> bool {
    trim_domain(actual).eq_ignore_ascii_case(expected_lower)
}

pub(crate) fn domain_has_suffix(actual: &str, suffix_lower: &str) -> bool {
    let clean = trim_domain(actual);
    if clean.len() < suffix_lower.len() {
        return false;
    }
    let split = clean.len() - suffix_lower.len();
    if !clean[split..].eq_ignore_ascii_case(suffix_lower) {
        return false;
    }
    split == 0 || clean.as_bytes()[split - 1] == b'.'
}

pub(crate) fn domain_contains_ci(actual: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let hay = trim_domain(actual).as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len())
        .any(|win| win.eq_ignore_ascii_case(needle))
}

pub(crate) use velum_core_types::domain_matches_wildcard;

fn process_name_matches(pattern: &str, actual: &str) -> bool {
    if actual.eq_ignore_ascii_case(pattern) {
        return true;
    }
    let actual_base = actual.rsplit(['/', '\\']).next().unwrap_or(actual);
    let pattern_base = pattern.rsplit(['/', '\\']).next().unwrap_or(pattern);
    // When pattern is a basename (contains no path separator), match against actual's basename.
    if !pattern.contains(['/', '\\']) {
        return actual_base.eq_ignore_ascii_case(pattern_base);
    }
    false
}
