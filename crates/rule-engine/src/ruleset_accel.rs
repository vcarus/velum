//! Order-preserving `RULE-SET` domain-trie and disjoint CIDR-interval accelerator guaranteeing
//! bit-for-bit identical Surge top-to-bottom evaluation semantics (V005).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::IpAddr;

use velum_core_types::TargetHost;

use crate::rule::{CondEval, EvalCtx};
use crate::{Condition, DomainTrie, IpCidrNet, RuleSetEntry};

/// Half-open upper coordinate bound for IPv6 (`u128`) intervals without overflow at `u128::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bound128 {
    /// Finite IPv6 coordinate in `0..=u128::MAX`.
    Val(u128),
    /// Exclusive upper sentinel representing `2^128`.
    End,
}

impl Bound128 {
    const fn next_after(end_inclusive: u128) -> Self {
        match end_inclusive.checked_add(1) {
            Some(next) => Self::Val(next),
            None => Self::End,
        }
    }

    const fn prev_inclusive(self) -> u128 {
        match self {
            Self::Val(v) => v - 1,
            Self::End => u128::MAX,
        }
    }
}

/// Result of evaluating a compiled `RULE-SET` through [`RuleSetAccelerator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleSetEval {
    /// Earliest matching entry inside `RuleSet::rules` and the optional IP that matched it.
    Matched {
        entry_idx: usize,
        matched_ip: Option<IpAddr>,
    },
    /// Earliest non-`no-resolve` IP/GeoIP/ASN predicate reached before any match on an unresolved
    /// domain.
    NeedsDns,
    /// No entry matched.
    NotMatched,
}

/// Compiled order-preserving index accelerating `RULE-SET` `DOMAIN`, `DOMAIN-SUFFIX`, and
/// `IP-CIDR`/`IP-CIDR6` matching while preserving exact Surge top-to-bottom precedence (V005).
#[derive(Debug, Clone)]
pub struct RuleSetAccelerator {
    domain_trie: DomainTrie,
    /// Sorted disjoint inclusive IPv4 intervals `(start, end_inclusive, min_entry_idx)`.
    ipv4_intervals: Vec<(u32, u32, u32)>,
    /// Sorted disjoint inclusive IPv6 intervals `(start, end_inclusive, min_entry_idx)`.
    ipv6_intervals: Vec<(u128, u128, u32)>,
    /// Earliest entry index that unconditionally returns `CondEval::NeedsDns` on an unresolved
    /// domain when `force_no_resolve` is `false`.
    first_resolving_idx: Option<u32>,
    /// Ascending entry indices not indexed by `domain_trie` or CIDR interval tables.
    non_indexed: Vec<u32>,
    /// Whether any entry in this rule-set is an `IP-CIDR`, `GEOIP`, or `IP-ASN` predicate.
    has_ip_or_geo_entry: bool,
}

impl RuleSetAccelerator {
    /// Compiles an order-preserving accelerator over `rules` in `O(D + K log K)` time, where `D`
    /// is total domain bytes and `K` is the number of CIDR entries.
    #[must_use]
    pub fn compile(rules: &[RuleSetEntry]) -> Self {
        let mut domain_trie = DomainTrie::new();
        let mut v4_raw: Vec<(u32, u32, u32)> = Vec::new();
        let mut v6_raw: Vec<(u128, u128, u32)> = Vec::new();
        let mut first_resolving_idx: Option<u32> = None;
        let mut non_indexed: Vec<u32> = Vec::new();
        let mut has_ip_or_geo_entry = false;

        for (idx, entry) in rules.iter().enumerate() {
            if matches!(
                entry.condition,
                Condition::IpCidr { .. } | Condition::GeoIp { .. } | Condition::IpAsn { .. }
            ) {
                has_ip_or_geo_entry = true;
            }
            let Ok(rank) = u32::try_from(idx) else {
                continue;
            };
            if rank == u32::MAX {
                continue;
            }

            match &entry.condition {
                Condition::Domain(d) => {
                    if !domain_trie.insert_exact(d, rank) {
                        non_indexed.push(rank);
                    }
                }
                Condition::DomainSuffix(s) => {
                    if !domain_trie.insert_suffix(s, rank) {
                        non_indexed.push(rank);
                    }
                }
                Condition::IpCidr { net, no_resolve } => {
                    if !*no_resolve && first_resolving_idx.is_none() {
                        first_resolving_idx = Some(rank);
                    }
                    match *net {
                        IpCidrNet::V4 {
                            network,
                            prefix_len,
                        } => {
                            let host_mask = ipv4_host_mask(prefix_len);
                            let start = network & !host_mask;
                            let end_incl = start | host_mask;
                            v4_raw.push((start, end_incl, rank));
                        }
                        IpCidrNet::V6 {
                            network,
                            prefix_len,
                        } => {
                            let host_mask = ipv6_host_mask(prefix_len);
                            let start = network & !host_mask;
                            let end_incl = start | host_mask;
                            v6_raw.push((start, end_incl, rank));
                        }
                    }
                }
                Condition::GeoIp { no_resolve, .. } | Condition::IpAsn { no_resolve, .. } => {
                    if !*no_resolve && first_resolving_idx.is_none() {
                        first_resolving_idx = Some(rank);
                    }
                    non_indexed.push(rank);
                }
                _ => {
                    non_indexed.push(rank);
                }
            }
        }

        domain_trie.shrink_to_fit();
        let mut ipv4_intervals = build_disjoint_v4_intervals(v4_raw);
        let mut ipv6_intervals = build_disjoint_v6_intervals(v6_raw);
        ipv4_intervals.shrink_to_fit();
        ipv6_intervals.shrink_to_fit();
        non_indexed.shrink_to_fit();

        Self {
            domain_trie,
            ipv4_intervals,
            ipv6_intervals,
            first_resolving_idx,
            non_indexed,
            has_ip_or_geo_entry,
        }
    }

    /// Returns the number of disjoint IPv4 elementary intervals stored in this accelerator.
    #[must_use]
    pub fn ipv4_interval_count(&self) -> usize {
        self.ipv4_intervals.len()
    }

    /// Returns the number of disjoint IPv6 elementary intervals stored in this accelerator.
    #[must_use]
    pub fn ipv6_interval_count(&self) -> usize {
        self.ipv6_intervals.len()
    }

    /// Returns `true` when this rule-set contains at least one IP, GeoIP, or ASN entry.
    #[must_use]
    pub const fn has_ip_or_geo_entry(&self) -> bool {
        self.has_ip_or_geo_entry
    }

    /// Looks up the earliest matching CIDR entry index for `ip`, handling IPv4-mapped IPv6
    /// (`::ffff:0:0/96`) and RFC 6052 NAT64 (`64:ff9b::/96`) identically to [`IpCidrNet::contains`].
    #[must_use]
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<u32> {
        let host = TargetHost::from_ip(ip);
        let canonical = host.as_ip().unwrap_or(ip);
        match canonical {
            IpAddr::V4(v4) => self.lookup_v4(u32::from(v4)),
            IpAddr::V6(v6) => {
                let v6_hit = self.lookup_v6(u128::from(v6));
                let nat64_hit = host
                    .extract_nat64_ipv4()
                    .and_then(|v4| self.lookup_v4(u32::from(v4)));
                min_opt_u32(v6_hit, nat64_hit)
            }
        }
    }

    fn lookup_v4(&self, ip: u32) -> Option<u32> {
        self.ipv4_intervals
            .binary_search_by(|&(start, end, _)| {
                if ip < start {
                    Ordering::Greater
                } else if ip > end {
                    Ordering::Less
                } else {
                    Ordering::Equal
                }
            })
            .ok()
            .map(|pos| self.ipv4_intervals[pos].2)
    }

    fn lookup_v6(&self, ip: u128) -> Option<u32> {
        self.ipv6_intervals
            .binary_search_by(|&(start, end, _)| {
                if ip < start {
                    Ordering::Greater
                } else if ip > end {
                    Ordering::Less
                } else {
                    Ordering::Equal
                }
            })
            .ok()
            .map(|pos| self.ipv6_intervals[pos].2)
    }

    /// Evaluates `rules` for DNS-time `pre-matching` using only `domain`, returning the earliest
    /// matching entry index if any.
    #[must_use]
    pub(crate) fn eval_domain_only(&self, rules: &[RuleSetEntry], domain: &str) -> Option<usize> {
        let dom_hit = self.domain_trie.lookup(domain);
        let limit = dom_hit.unwrap_or(u32::MAX);

        for &idx_u32 in &self.non_indexed {
            if idx_u32 >= limit {
                break;
            }
            if let Ok(idx) = usize::try_from(idx_u32)
                && rules[idx].condition.eval_domain_only(domain) == Some(true)
            {
                return Some(idx);
            }
        }

        dom_hit.and_then(|d| usize::try_from(d).ok())
    }

    /// Evaluates `rules` against `ctx` with exact top-to-bottom Surge semantics, matching a linear
    /// scan over `0..rules.len()` for both Phase 1 (`resolved_ips == None`) and Phase 2 / IP
    /// targets (`resolved_ips == Some(ips)`).
    #[must_use]
    pub(crate) fn eval(&self, rules: &[RuleSetEntry], ctx: &EvalCtx<'_>) -> RuleSetEval {
        let dom_hit = match &ctx.meta.target.host {
            TargetHost::Domain(domain) => self.domain_trie.lookup(domain),
            TargetHost::Ip(_) => None,
        };

        let Some(ips) = ctx.resolved_ips else {
            let dns_bound = if ctx.force_no_resolve {
                None
            } else {
                self.first_resolving_idx
            };
            let limit = min_opt_u32(dom_hit, dns_bound).unwrap_or(u32::MAX);

            for &idx_u32 in &self.non_indexed {
                if idx_u32 >= limit {
                    break;
                }
                if let Ok(idx) = usize::try_from(idx_u32) {
                    match rules[idx].condition.eval(ctx) {
                        CondEval::Matched(ip) => {
                            return RuleSetEval::Matched {
                                entry_idx: idx,
                                matched_ip: ip,
                            };
                        }
                        CondEval::NeedsDns => return RuleSetEval::NeedsDns,
                        CondEval::NotMatched => {}
                    }
                }
            }

            return match (dom_hit, dns_bound) {
                (Some(d), Some(r)) if r < d => RuleSetEval::NeedsDns,
                (Some(d), _) => RuleSetEval::Matched {
                    entry_idx: usize::try_from(d).unwrap_or(0),
                    matched_ip: None,
                },
                (None, Some(_)) => RuleSetEval::NeedsDns,
                (None, None) => RuleSetEval::NotMatched,
            };
        };

        // Strict `<` ensures that if multiple IPs in `ips` hit the same earliest CIDR entry index,
        // the first IP in `ips` is preserved identically to `eval_ip_predicate`'s linear scan.
        let mut ip_hit: Option<(u32, IpAddr)> = None;
        for &ip in ips {
            if let Some(idx) = self.lookup_ip(ip)
                && ip_hit.is_none_or(|(best_idx, _)| idx < best_idx)
            {
                ip_hit = Some((idx, ip));
            }
        }

        let best_indexed: Option<(u32, Option<IpAddr>)> = match (dom_hit, ip_hit) {
            (Some(d), Some((i, ip))) => {
                if d < i {
                    Some((d, None))
                } else {
                    Some((i, Some(ip)))
                }
            }
            (Some(d), None) => Some((d, None)),
            (None, Some((i, ip))) => Some((i, Some(ip))),
            (None, None) => None,
        };
        let limit = best_indexed.map_or(u32::MAX, |(idx, _)| idx);

        for &idx_u32 in &self.non_indexed {
            if idx_u32 >= limit {
                break;
            }
            if let Ok(idx) = usize::try_from(idx_u32)
                && let CondEval::Matched(ip) = rules[idx].condition.eval(ctx)
            {
                return RuleSetEval::Matched {
                    entry_idx: idx,
                    matched_ip: ip,
                };
            }
        }

        match best_indexed {
            Some((idx, ip)) => RuleSetEval::Matched {
                entry_idx: usize::try_from(idx).unwrap_or(0),
                matched_ip: ip,
            },
            None => RuleSetEval::NotMatched,
        }
    }
}

const fn ipv4_host_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        u32::MAX
    } else if prefix_len >= 32 {
        0
    } else {
        u32::MAX >> prefix_len
    }
}

const fn ipv6_host_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        u128::MAX
    } else if prefix_len >= 128 {
        0
    } else {
        u128::MAX >> prefix_len
    }
}

const fn min_opt_u32(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if x < y {
                Some(x)
            } else {
                Some(y)
            }
        }
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Builds coalesced disjoint elementary IPv4 intervals via an `O(K log K)` sweep line over
/// half-open `u64` coordinates `[start, end + 1)` so `u32::MAX` endpoints never overflow.
fn build_disjoint_v4_intervals(raw: Vec<(u32, u32, u32)>) -> Vec<(u32, u32, u32)> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut events: Vec<(u64, bool, u32)> = Vec::with_capacity(raw.len() * 2);
    for (start, end_incl, rank) in raw {
        events.push((u64::from(start), true, rank));
        events.push((u64::from(end_incl) + 1, false, rank));
    }
    events.sort_unstable_by_key(|&(coord, _, _)| coord);

    let mut active: BTreeSet<u32> = BTreeSet::new();
    let mut intervals: Vec<(u32, u32, u32)> = Vec::new();
    let mut prev_coord: Option<u64> = None;

    let mut i = 0usize;
    while i < events.len() {
        let coord = events[i].0;
        if let Some(prev) = prev_coord
            && prev < coord
            && let Some(&winner) = active.first()
        {
            let seg_start = u32::try_from(prev).unwrap_or(0);
            let seg_end = u32::try_from(coord - 1).unwrap_or(u32::MAX);
            if let Some(last) = intervals.last_mut()
                && last.2 == winner
                && last.1.checked_add(1) == Some(seg_start)
            {
                last.1 = seg_end;
            } else {
                intervals.push((seg_start, seg_end, winner));
            }
        }
        while i < events.len() && events[i].0 == coord {
            let (_, is_add, rank) = events[i];
            if is_add {
                active.insert(rank);
            } else {
                active.remove(&rank);
            }
            i += 1;
        }
        prev_coord = Some(coord);
    }

    intervals
}

/// Builds coalesced disjoint elementary IPv6 intervals via an `O(K log K)` sweep line over
/// [`Bound128`] half-open coordinates so `::/0` and `u128::MAX` endpoints never overflow.
fn build_disjoint_v6_intervals(raw: Vec<(u128, u128, u32)>) -> Vec<(u128, u128, u32)> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut events: Vec<(Bound128, bool, u32)> = Vec::with_capacity(raw.len() * 2);
    for (start, end_incl, rank) in raw {
        events.push((Bound128::Val(start), true, rank));
        events.push((Bound128::next_after(end_incl), false, rank));
    }
    events.sort_unstable_by_key(|&(coord, _, _)| coord);

    let mut active: BTreeSet<u32> = BTreeSet::new();
    let mut intervals: Vec<(u128, u128, u32)> = Vec::new();
    let mut prev_coord: Option<Bound128> = None;

    let mut i = 0usize;
    while i < events.len() {
        let coord = events[i].0;
        if let Some(Bound128::Val(seg_start)) = prev_coord
            && Bound128::Val(seg_start) < coord
            && let Some(&winner) = active.first()
        {
            let seg_end = coord.prev_inclusive();
            if let Some(last) = intervals.last_mut()
                && last.2 == winner
                && last.1.checked_add(1) == Some(seg_start)
            {
                last.1 = seg_end;
            } else {
                intervals.push((seg_start, seg_end, winner));
            }
        }
        while i < events.len() && events[i].0 == coord {
            let (_, is_add, rank) = events[i];
            if is_add {
                active.insert(rank);
            } else {
                active.remove(&rank);
            }
            i += 1;
        }
        prev_coord = Some(coord);
    }

    intervals
}
