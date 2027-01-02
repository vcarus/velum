//! Unified inbound routing pipeline: address canonicalization, Fake-IP reverse lookup, bounded
//! TCP/QUIC sniffing, two-phase rule evaluation, `block-quic` / UDP fallback enforcement, dial
//! orchestration, and cancellable bidirectional relaying (V001).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use velum_core_types::{
    BoxFuture, DialError, DnsResolveError, DnsResolver, DnsTier, DomainSource, InboundSource,
    OutboundDialer, ProxyDatagram, ProxyStream, SessionMeta, TargetAddr, TargetHost,
    TransportProtocol,
};
use velum_dns_fakeip::is_fake_ip;
use velum_rule_engine::{RouterEngine, RuleAction, RuleDecision};
use velum_sniff::{
    DEFAULT_SNIFF_TIMEOUT, QuicInitialSniffer, SniffVerdict, sniff_tcp_bytes, sniff_tcp_stream,
};

use crate::tracker::{FlowHandle, FlowInit, FlowTracker};

/// Initial stack buffer size per direction in bidirectional TCP relays (`2 KiB`), avoiding heap
/// allocations on idle or short-lived connections (V001).
const TCP_RELAY_STACK_BUF_BYTES: usize = 2 * 1024;

/// Promoted heap buffer size per direction for sustained bulk TCP transfers (`64 KiB`, V001).
const TCP_RELAY_LARGE_BUF_BYTES: usize = 64 * 1024;

/// Cumulative bytes transferred on a half-duplex direction before a full stack read promotes that
/// direction to [`TCP_RELAY_LARGE_BUF_BYTES`] (`8 KiB`, V001).
const TCP_RELAY_PROMOTE_THRESHOLD_BYTES: usize = 8 * 1024;

/// Per-read idle timeout applied to the surviving half of a TCP relay after the opposite direction
/// has closed cleanly, preventing unresponsive `CLOSE_WAIT` peers from pinning active flows (V001).
pub(crate) const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum host entries retained inside [`AdaptiveQuicDetector`].
const ADAPTIVE_QUIC_MAX_ENTRIES: usize = 1024;

/// TTL of cached adaptive QUIC decisions before a host is re-probed (`10 min`, in nanoseconds).
pub(crate) const ADAPTIVE_QUIC_TTL_NS: u64 = 600_000_000_000;

/// Initial TCP-fallback observation window before adaptive mode permits QUIC (`1 s`, Surge 6.13.1).
pub(crate) const ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS: u64 = 1_000_000_000;

/// Window after permitting QUIC during which a TCP connection still switches the host to blocked.
pub(crate) const ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS: u64 = 2_000_000_000;

/// Maximum age of an unanswered initial QUIC block before resetting the 1-second probe window.
pub(crate) const ADAPTIVE_QUIC_PROBE_EXPIRY_NS: u64 = 15_000_000_000;

/// QUIC UDP/443 blocking policy enforced by [`InboundRouter`] (`[General]` `block-quic`, Surge
/// 6.13.1 parity, V001).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BlockQuicMode {
    /// Allow QUIC UDP/443 traffic across all policies (`always-allow` / `off`).
    #[default]
    Off,
    /// Defer to each proxy's `block-quic` setting (`per-policy`, defaulting to `Adaptive`).
    PerPolicy,
    /// Block QUIC initially on proxied flows and allow if no TCP fallback occurs within 1 second
    /// (`adaptive`).
    Adaptive,
    /// Block QUIC UDP/443 traffic matching proxied policies while allowing `DIRECT`
    /// (`all-proxy` / `on`).
    On,
    /// Block QUIC UDP/443 traffic across all policies including `DIRECT` (`all`).
    All,
}

/// Pure per-host state of [`AdaptiveQuicDetector`] using monotonic nanosecond timestamps so both
/// production tracking and Tier-1/Tier-2 formal verification execute one transition kernel (V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AdaptiveQuicPhase {
    /// No active decision recorded for this host.
    Empty,
    /// Initial QUIC packet was blocked at `first_blocked_ns`; waiting to observe TCP fallback.
    Probing { first_blocked_ns: u64 },
    /// Host confirmed TCP fallback or pre-seeded on HTTPS/443 under `Adaptive` mode.
    Blocked { updated_ns: u64 },
    /// Host retried QUIC in `[1 s, 15 s]` without TCP fallback; allowed until TTL expiry.
    Allowed { since_ns: u64, updated_ns: u64 },
}

impl AdaptiveQuicPhase {
    const fn last_activity_ns(self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::Probing { first_blocked_ns } => first_blocked_ns,
            Self::Blocked { updated_ns } | Self::Allowed { updated_ns, .. } => updated_ns,
        }
    }
}

/// Pure transition kernel for an outbound proxied QUIC Initial packet at monotonic `now_ns`,
/// returning `(next_phase, should_block)` (V001).
#[must_use]
pub(crate) const fn step_adaptive_quic_packet(
    state: AdaptiveQuicPhase,
    now_ns: u64,
) -> (AdaptiveQuicPhase, bool) {
    match state {
        AdaptiveQuicPhase::Blocked { updated_ns }
            if now_ns.saturating_sub(updated_ns) < ADAPTIVE_QUIC_TTL_NS =>
        {
            (state, true)
        }
        AdaptiveQuicPhase::Allowed {
            since_ns,
            updated_ns,
        } if now_ns.saturating_sub(updated_ns) < ADAPTIVE_QUIC_TTL_NS => (
            AdaptiveQuicPhase::Allowed {
                since_ns,
                updated_ns: now_ns,
            },
            false,
        ),
        AdaptiveQuicPhase::Probing { first_blocked_ns } => {
            let elapsed = now_ns.saturating_sub(first_blocked_ns);
            if elapsed < ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS {
                return (state, true);
            }
            if elapsed <= ADAPTIVE_QUIC_PROBE_EXPIRY_NS {
                return (
                    AdaptiveQuicPhase::Allowed {
                        since_ns: now_ns,
                        updated_ns: now_ns,
                    },
                    false,
                );
            }
            (
                AdaptiveQuicPhase::Probing {
                    first_blocked_ns: now_ns,
                },
                true,
            )
        }
        _ => (
            AdaptiveQuicPhase::Probing {
                first_blocked_ns: now_ns,
            },
            true,
        ),
    }
}

/// Pure transition kernel for an observed proxied TCP connection at monotonic `now_ns`, scoped by
/// destination port and effective [`BlockQuicMode`] (V001).
#[must_use]
pub(crate) const fn step_adaptive_quic_tcp(
    state: AdaptiveQuicPhase,
    dst_port: u16,
    effective_mode: BlockQuicMode,
    now_ns: u64,
) -> AdaptiveQuicPhase {
    match state {
        AdaptiveQuicPhase::Allowed {
            since_ns,
            updated_ns,
        } if now_ns.saturating_sub(updated_ns) < ADAPTIVE_QUIC_TTL_NS
            && now_ns.saturating_sub(since_ns) > ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS =>
        {
            state
        }
        AdaptiveQuicPhase::Probing { .. } | AdaptiveQuicPhase::Allowed { .. } => {
            // Active TCP fallback observed for a host currently probing or within the 2s
            // post-allow window: transition to `Blocked`.
            AdaptiveQuicPhase::Blocked { updated_ns: now_ns }
        }
        AdaptiveQuicPhase::Blocked { updated_ns }
            if now_ns.saturating_sub(updated_ns) < ADAPTIVE_QUIC_TTL_NS =>
        {
            if dst_port == 443 && matches!(effective_mode, BlockQuicMode::Adaptive) {
                AdaptiveQuicPhase::Blocked { updated_ns: now_ns }
            } else {
                state
            }
        }
        _ => {
            if dst_port == 443 && matches!(effective_mode, BlockQuicMode::Adaptive) {
                AdaptiveQuicPhase::Blocked { updated_ns: now_ns }
            } else {
                state
            }
        }
    }
}

#[derive(Debug, Default)]
struct AdaptiveQuicTable {
    epoch: Option<Instant>,
    domain_entries: HashMap<String, AdaptiveQuicPhase>,
    ip_entries: HashMap<IpAddr, AdaptiveQuicPhase>,
}

impl AdaptiveQuicTable {
    fn timestamp_ns(&mut self, now: Instant) -> u64 {
        let epoch = *self.epoch.get_or_insert(now);
        u64::try_from(now.saturating_duration_since(epoch).as_nanos()).unwrap_or(u64::MAX)
    }

    fn total_len(&self) -> usize {
        self.domain_entries.len() + self.ip_entries.len()
    }

    fn enforce_cap(&mut self, now_ns: u64) {
        if self.total_len() < ADAPTIVE_QUIC_MAX_ENTRIES {
            return;
        }
        self.domain_entries
            .retain(|_, st| now_ns.saturating_sub(st.last_activity_ns()) < ADAPTIVE_QUIC_TTL_NS);
        self.ip_entries
            .retain(|_, st| now_ns.saturating_sub(st.last_activity_ns()) < ADAPTIVE_QUIC_TTL_NS);
        if self.total_len() < ADAPTIVE_QUIC_MAX_ENTRIES {
            return;
        }
        let oldest_domain = self
            .domain_entries
            .iter()
            .min_by_key(|(_, st)| st.last_activity_ns())
            .map(|(k, st)| (k.clone(), st.last_activity_ns()));
        let oldest_ip = self
            .ip_entries
            .iter()
            .min_by_key(|(_, st)| st.last_activity_ns())
            .map(|(&k, st)| (k, st.last_activity_ns()));
        match (oldest_domain, oldest_ip) {
            (Some((dk, dt)), Some((ik, it))) => {
                if dt <= it {
                    self.domain_entries.remove(&dk);
                } else {
                    self.ip_entries.remove(&ik);
                }
            }
            (Some((dk, _)), None) => {
                self.domain_entries.remove(&dk);
            }
            (None, Some((ik, _))) => {
                self.ip_entries.remove(&ik);
            }
            (None, None) => {}
        }
    }

    fn record_tcp_domain(
        &mut self,
        domain_lower: &str,
        dst_port: u16,
        effective_mode: BlockQuicMode,
        now: Instant,
    ) {
        let now_ns = self.timestamp_ns(now);
        let prev = self
            .domain_entries
            .get(domain_lower)
            .copied()
            .unwrap_or(AdaptiveQuicPhase::Empty);
        let next = step_adaptive_quic_tcp(prev, dst_port, effective_mode, now_ns);
        if next == prev || next == AdaptiveQuicPhase::Empty {
            return;
        }
        if let Some(slot) = self.domain_entries.get_mut(domain_lower) {
            *slot = next;
            return;
        }
        self.enforce_cap(now_ns);
        self.domain_entries.insert(domain_lower.to_owned(), next);
    }

    fn record_tcp_ip(
        &mut self,
        ip: IpAddr,
        dst_port: u16,
        effective_mode: BlockQuicMode,
        now: Instant,
    ) {
        let now_ns = self.timestamp_ns(now);
        let prev = self
            .ip_entries
            .get(&ip)
            .copied()
            .unwrap_or(AdaptiveQuicPhase::Empty);
        let next = step_adaptive_quic_tcp(prev, dst_port, effective_mode, now_ns);
        if next == prev || next == AdaptiveQuicPhase::Empty {
            return;
        }
        if let Some(slot) = self.ip_entries.get_mut(&ip) {
            *slot = next;
            return;
        }
        self.enforce_cap(now_ns);
        self.ip_entries.insert(ip, next);
    }

    fn should_block_quic_domain(&mut self, domain_lower: &str, now: Instant) -> bool {
        let now_ns = self.timestamp_ns(now);
        let prev = self
            .domain_entries
            .get(domain_lower)
            .copied()
            .unwrap_or(AdaptiveQuicPhase::Empty);
        let (next, blocked) = step_adaptive_quic_packet(prev, now_ns);
        if next != prev {
            if let Some(slot) = self.domain_entries.get_mut(domain_lower) {
                *slot = next;
            } else {
                self.enforce_cap(now_ns);
                self.domain_entries.insert(domain_lower.to_owned(), next);
            }
        }
        blocked
    }

    fn should_block_quic_ip(&mut self, ip: IpAddr, now: Instant) -> bool {
        let now_ns = self.timestamp_ns(now);
        let prev = self
            .ip_entries
            .get(&ip)
            .copied()
            .unwrap_or(AdaptiveQuicPhase::Empty);
        let (next, blocked) = step_adaptive_quic_packet(prev, now_ns);
        if next != prev {
            if let Some(slot) = self.ip_entries.get_mut(&ip) {
                *slot = next;
            } else {
                self.enforce_cap(now_ns);
                self.ip_entries.insert(ip, next);
            }
        }
        blocked
    }
}

/// Surge 6.13.1 `SGQUICAdaptiveBlockDetector` equivalent: blocks the initial proxied QUIC packet
/// to a host and allows subsequent QUIC retries if the client does not fall back to TCP within
/// `1 second` (bounded to `1024` entries with `10 min` TTL, V001).
#[derive(Debug, Default)]
pub struct AdaptiveQuicDetector {
    table: Mutex<AdaptiveQuicTable>,
}

impl AdaptiveQuicDetector {
    /// Creates an empty [`AdaptiveQuicDetector`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a TCP connection to `host_key` at the current timestamp.
    pub fn record_tcp(&self, host_key: &str) {
        self.record_tcp_at(host_key, Instant::now());
    }

    /// Records a TCP connection to `host_key` at explicit timestamp `now`.
    pub fn record_tcp_at(&self, host_key: &str, now: Instant) {
        self.record_tcp_scoped_at(host_key, 443, BlockQuicMode::Adaptive, now);
    }

    /// Records a proxied TCP connection to `host_key` scoped by destination port and effective
    /// `block-quic` mode at the current timestamp.
    pub fn record_tcp_scoped(&self, host_key: &str, dst_port: u16, effective_mode: BlockQuicMode) {
        self.record_tcp_scoped_at(host_key, dst_port, effective_mode, Instant::now());
    }

    /// Records a proxied TCP connection to `host_key` at `now`, always transitioning an active
    /// `Probing` or post-allow grace-window entry to `Blocked` while only pre-seeding a new
    /// `Blocked` entry for HTTPS (`443`) flows under `Adaptive` mode.
    pub fn record_tcp_scoped_at(
        &self,
        host_key: &str,
        dst_port: u16,
        effective_mode: BlockQuicMode,
        now: Instant,
    ) {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Ok(ip) = host_key.parse::<IpAddr>() {
            table.record_tcp_ip(ip, dst_port, effective_mode, now);
        } else {
            let norm = normalize_host_cow(host_key);
            table.record_tcp_domain(&norm, dst_port, effective_mode, now);
        }
    }

    /// Records a proxied TCP connection to `host` without allocating a temporary key string on
    /// lookups or updates (V001).
    pub fn record_tcp_target(
        &self,
        host: &TargetHost,
        dst_port: u16,
        effective_mode: BlockQuicMode,
    ) {
        let now = Instant::now();
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match host {
            TargetHost::Ip(ip) => table.record_tcp_ip(*ip, dst_port, effective_mode, now),
            TargetHost::Domain(name) => {
                let norm = normalize_host_cow(name);
                table.record_tcp_domain(&norm, dst_port, effective_mode, now);
            }
        }
    }

    /// Evaluates whether a proxied QUIC Initial packet to `host_key` should be blocked right now.
    #[must_use]
    pub fn should_block_quic(&self, host_key: &str) -> bool {
        self.should_block_quic_at(host_key, Instant::now())
    }

    /// Evaluates whether a proxied QUIC Initial packet to `host_key` should be blocked at `now`.
    #[must_use]
    pub fn should_block_quic_at(&self, host_key: &str, now: Instant) -> bool {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Ok(ip) = host_key.parse::<IpAddr>() {
            table.should_block_quic_ip(ip, now)
        } else {
            let norm = normalize_host_cow(host_key);
            table.should_block_quic_domain(&norm, now)
        }
    }

    /// Evaluates whether a proxied QUIC Initial packet to `host` should be blocked without
    /// allocating a temporary key string on lookups or updates (V001).
    #[must_use]
    pub fn should_block_quic_target(&self, host: &TargetHost) -> bool {
        let now = Instant::now();
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match host {
            TargetHost::Ip(ip) => table.should_block_quic_ip(*ip, now),
            TargetHost::Domain(name) => {
                let norm = normalize_host_cow(name);
                table.should_block_quic_domain(&norm, now)
            }
        }
    }
}

/// Optional platform callback resolving a local socket pair to `(pid, process_name, process_path)`.
pub type ProcessLookupFn = Arc<
    dyn Fn(TransportProtocol, SocketAddr, SocketAddr) -> Option<(u32, Arc<str>, Arc<str>)>
        + Send
        + Sync,
>;

/// Outbound resolver mapping a compiled [`RuleAction`] to a concrete dialer, policy chain labels,
/// and UDP relay capability (V001).
pub trait PolicyLookup: Send + Sync {
    /// Resolves `action` into `(dialer, chain_labels, supports_udp)`.
    ///
    /// Returns `None` for [`RuleAction::Reject`] or when a referenced policy name does not exist.
    fn resolve(&self, action: &RuleAction) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)>;
}

/// Runtime policy toggles controlling [`InboundRouter`] sniffing, QUIC blocking, simple hostname
/// exclusion, and UDP fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterConfig {
    /// QUIC UDP/443 blocking behaviour.
    pub block_quic: BlockQuicMode,
    /// Whether UDP flows targeting a policy with `supports_udp == false` are rejected (`true`,
    /// mandatory V001 default) instead of falling back to `DIRECT` (`false`).
    pub udp_unsupported_reject: bool,
    /// Bounded first-flight TCP stream sniffing timeout (`100 ms` default, V001).
    pub sniff_timeout: Duration,
    /// Enable bounded TLS/HTTP/QUIC sniffing on real-IP flows that lack a domain.
    pub enable_sniff: bool,
    /// Route single-label hostnames (`!host.contains('.')`) `DIRECT` when no explicit rule matches
    /// (`exclude-simple-hostnames`).
    pub exclude_simple_hostnames: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            block_quic: BlockQuicMode::Off,
            udp_unsupported_reject: true,
            sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
            enable_sniff: true,
            exclude_simple_hostnames: false,
        }
    }
}

/// Static `[Host]` mapping target applied to proxied domain targets when
/// `use-local-host-item-for-proxy = true` (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHostTarget {
    /// Rewrite the destination domain to the first usable IP address (honoring `ipv6`).
    Ips(Vec<IpAddr>),
    /// Rewrite the destination domain to an aliased hostname (followed up to 8 hops).
    Alias(String),
}

/// Ordered `[Host]` overrides applied to proxied `TargetHost::Domain` targets when
/// `use-local-host-item-for-proxy = true` (V001).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalHostOverrides {
    /// Exact or wildcard (`*.example.com`, `.example.com`, `+.example.com`) `[Host]` mappings.
    pub entries: Vec<(String, ProxyHostTarget)>,
    /// Whether IPv6 entries in [`ProxyHostTarget::Ips`] may be selected.
    pub ipv6: bool,
}

/// Normalizes a hostname by trimming whitespace and trailing dots and lowercasing ASCII without
/// allocating when already normalized.
fn normalize_host_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// Pre-normalized `[Host]` match pattern compiled once at configuration load time so per-flow
/// matching performs zero string lowercasing or `format!` allocations (V001).
#[derive(Debug, Clone)]
enum CompiledHostPattern {
    Any,
    Exact(String),
    Suffix(String),
    Wildcard(String),
    SuffixWildcard { exact_pat: String, sub_pat: String },
}

impl CompiledHostPattern {
    fn compile(pattern: &str) -> Option<Self> {
        let trimmed = pattern.trim();
        if trimmed == "*" {
            return Some(Self::Any);
        }
        let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        if let Some(suffix) = norm.strip_prefix("+.").or_else(|| norm.strip_prefix('.')) {
            if suffix.contains(['*', '?']) {
                Some(Self::SuffixWildcard {
                    exact_pat: suffix.to_owned(),
                    sub_pat: format!("*.{suffix}"),
                })
            } else {
                Some(Self::Suffix(suffix.to_owned()))
            }
        } else if norm.contains(['*', '?']) {
            Some(Self::Wildcard(norm))
        } else {
            Some(Self::Exact(norm))
        }
    }

    fn matches(&self, domain_lower: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(exact) => domain_lower == exact,
            Self::Suffix(suffix) => {
                domain_lower == suffix
                    || (domain_lower.len() > suffix.len()
                        && domain_lower.ends_with(suffix.as_str())
                        && domain_lower.as_bytes()[domain_lower.len() - suffix.len() - 1] == b'.')
            }
            Self::Wildcard(pat) => velum_core_types::domain_matches_wildcard(domain_lower, pat),
            Self::SuffixWildcard { exact_pat, sub_pat } => {
                velum_core_types::domain_matches_wildcard(domain_lower, exact_pat)
                    || velum_core_types::domain_matches_wildcard(domain_lower, sub_pat)
            }
        }
    }
}

/// Pre-normalized `[Host]` overrides compiled once on [`InboundRouter`] attach/reload so hot-path
/// flow routing performs zero per-entry pattern allocations (V001).
#[derive(Debug, Clone)]
struct CompiledLocalHostOverrides {
    entries: Vec<(CompiledHostPattern, ProxyHostTarget)>,
    ipv6: bool,
}

impl CompiledLocalHostOverrides {
    fn from_overrides(raw: &LocalHostOverrides) -> Self {
        let mut entries = Vec::with_capacity(raw.entries.len());
        for (pattern, target) in &raw.entries {
            let Some(compiled_pat) = CompiledHostPattern::compile(pattern) else {
                continue;
            };
            let normalized_target = match target {
                ProxyHostTarget::Ips(ips) => ProxyHostTarget::Ips(ips.clone()),
                ProxyHostTarget::Alias(alias) => {
                    ProxyHostTarget::Alias(alias.trim().trim_end_matches('.').to_ascii_lowercase())
                }
            };
            entries.push((compiled_pat, normalized_target));
        }
        Self {
            entries,
            ipv6: raw.ipv6,
        }
    }

    fn find_match(&self, domain_lower: &str) -> Option<&ProxyHostTarget> {
        for (pattern, target) in &self.entries {
            if pattern.matches(domain_lower) {
                return Some(target);
            }
        }
        None
    }

    fn rewrite_target(&self, target: &TargetAddr) -> TargetAddr {
        let TargetHost::Domain(orig) = &target.host else {
            return target.clone();
        };
        let mut current = normalize_host_cow(orig);
        let mut visited: Option<Vec<String>> = None;
        let mut rewritten = false;

        for _ in 0..8 {
            let Some(found) = self.find_match(&current) else {
                break;
            };
            match found {
                ProxyHostTarget::Ips(ips) => {
                    if let Some(ip) = ips.iter().copied().find(|ip| self.ipv6 || ip.is_ipv4()) {
                        return TargetAddr::new(TargetHost::from_ip(ip), target.port);
                    }
                    break;
                }
                ProxyHostTarget::Alias(next) => {
                    if next.is_empty() {
                        break;
                    }
                    let seen = visited.get_or_insert_with(|| vec![current.as_ref().to_owned()]);
                    if seen.iter().any(|s| s == next) {
                        break;
                    }
                    seen.push(next.clone());
                    current = Cow::Borrowed(next.as_str());
                    rewritten = true;
                }
            }
        }

        if rewritten {
            TargetAddr::from_domain(current.into_owned(), target.port)
        } else {
            target.clone()
        }
    }
}

impl LocalHostOverrides {
    /// Rewrites `target` if its host is a domain matching a configured `[Host]` IP or alias entry,
    /// following up to 8 alias hops safely without cycles.
    #[must_use]
    pub fn rewrite_target(&self, target: &TargetAddr) -> TargetAddr {
        CompiledLocalHostOverrides::from_overrides(self).rewrite_target(target)
    }
}

/// Routing or dial error returned by [`InboundRouter`].
#[derive(Debug)]
pub enum RouteError {
    /// Flow was rejected by a `REJECT` rule, `block-quic`, or unsupported UDP policy policy.
    Rejected(String),
    /// Matched policy name was missing from [`PolicyLookup`].
    PolicyNotFound(String),
    /// Outbound dialer failed while establishing the tunnel.
    Dial(DialError),
    /// Underlying I/O error while reading from or writing to the client stream.
    Io(io::Error),
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(reason) => write!(f, "flow rejected: {reason}"),
            Self::PolicyNotFound(name) => write!(f, "policy '{name}' not found"),
            Self::Dial(err) => write!(f, "outbound dial failed: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for RouteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dial(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Rejected(_) | Self::PolicyNotFound(_) => None,
        }
    }
}

impl From<io::Error> for RouteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<DialError> for RouteError {
    fn from(err: DialError) -> Self {
        Self::Dial(err)
    }
}

/// Established outbound TCP tunnel paired with its live [`FlowHandle`] and cancellation watch.
pub struct EstablishedTcpFlow {
    /// Connected outbound stream ready for bidirectional relaying.
    pub stream: Box<dyn ProxyStream>,
    /// Live flow accounting guard (moves flow to closed history on drop).
    pub handle: FlowHandle,
    /// Per-flow cancellation receiver triggered by `kill_flow` or `drain_policy`.
    pub cancel_rx: watch::Receiver<bool>,
    /// Matched routing decision and attribution.
    pub decision: RuleDecision,
    /// Resolved outbound policy chain labels.
    pub chain: Vec<String>,
}

/// Established outbound UDP relay paired with its live [`FlowHandle`] and cancellation watch.
pub struct EstablishedUdpFlow {
    /// Connected outbound datagram relay.
    pub datagram: Box<dyn ProxyDatagram>,
    /// Canonicalized (and possibly Fake-IP/sniff upgraded) target address for `datagram.send`.
    pub target: TargetAddr,
    /// Live flow accounting guard (moves flow to closed history on drop).
    pub handle: FlowHandle,
    /// Per-flow cancellation receiver triggered by `kill_flow` or `drain_policy`.
    pub cancel_rx: watch::Receiver<bool>,
    /// Matched routing decision and attribution.
    pub decision: RuleDecision,
    /// Resolved outbound policy chain labels.
    pub chain: Vec<String>,
}

/// Atomically swapped dynamic routing configuration shared across all live listeners so hot
/// reloads take effect immediately without rebinding sockets or wiping `AdaptiveQuicDetector`.
#[derive(Debug, Clone)]
struct DynamicRouterConfig {
    config: RouterConfig,
    local_host_overrides: Option<Arc<CompiledLocalHostOverrides>>,
    per_policy_block_quic: Arc<HashMap<String, BlockQuicMode>>,
    direct_policy_names: Arc<HashSet<String>>,
}

/// Shared inbound router unifying HTTP, SOCKS5, Telegram MTProto, and TUN traffic (V001).
pub struct InboundRouter {
    rules: Arc<RouterEngine>,
    dns: Arc<dyn DnsResolver>,
    policies: Arc<dyn PolicyLookup>,
    tracker: Arc<FlowTracker>,
    process_lookup: Option<ProcessLookupFn>,
    dynamic: ArcSwap<DynamicRouterConfig>,
    adaptive_quic: Arc<AdaptiveQuicDetector>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl InboundRouter {
    /// Constructs a new [`InboundRouter`] with the given rule engine, two-tier DNS resolver,
    /// outbound policy resolver, live flow tracker, optional process resolver, and configuration.
    #[must_use]
    pub fn new(
        rules: Arc<RouterEngine>,
        dns: Arc<dyn DnsResolver>,
        policies: Arc<dyn PolicyLookup>,
        tracker: Arc<FlowTracker>,
        process_lookup: Option<ProcessLookupFn>,
        config: RouterConfig,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self::with_shutdown(
            rules,
            dns,
            policies,
            tracker,
            process_lookup,
            config,
            shutdown_tx,
        )
    }

    /// Constructs a new [`InboundRouter`] attached to an externally owned daemon-wide
    /// `shutdown_tx` watch channel so hot-rebuilt routers share one shutdown signal (V001).
    #[must_use]
    pub fn with_shutdown(
        rules: Arc<RouterEngine>,
        dns: Arc<dyn DnsResolver>,
        policies: Arc<dyn PolicyLookup>,
        tracker: Arc<FlowTracker>,
        process_lookup: Option<ProcessLookupFn>,
        config: RouterConfig,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        let shutdown_rx = shutdown_tx.subscribe();
        let dynamic = DynamicRouterConfig {
            config,
            local_host_overrides: None,
            per_policy_block_quic: Arc::new(HashMap::new()),
            direct_policy_names: Arc::new(HashSet::new()),
        };
        Self {
            rules,
            dns,
            policies,
            tracker,
            process_lookup,
            dynamic: ArcSwap::from_pointee(dynamic),
            adaptive_quic: Arc::new(AdaptiveQuicDetector::new()),
            shutdown_tx,
            shutdown_rx,
        }
    }

    /// Attaches per-proxy `block-quic` overrides consulted when `config.block_quic == PerPolicy`.
    #[must_use]
    pub fn with_per_policy_block_quic(
        self,
        overrides: Arc<HashMap<String, BlockQuicMode>>,
    ) -> Self {
        let mut next = (**self.dynamic.load()).clone();
        next.per_policy_block_quic = overrides;
        self.dynamic.store(Arc::new(next));
        self
    }

    /// Attaches `[Proxy]` alias names that resolve to built-in `DIRECT` so terminal-hop `is_direct`
    /// treats them identically to `DIRECT`.
    #[must_use]
    pub fn with_direct_policy_names(self, names: Arc<HashSet<String>>) -> Self {
        let mut next = (**self.dynamic.load()).clone();
        next.direct_policy_names = names;
        self.dynamic.store(Arc::new(next));
        self
    }

    /// Atomically updates dynamic routing settings on this long-lived [`InboundRouter`] so live
    /// HTTP, SOCKS5, MTProto, and `utun` listeners observe changes immediately without resetting
    /// [`AdaptiveQuicDetector`] (V001).
    pub fn update_dynamic_config(
        &self,
        config: RouterConfig,
        local_host_overrides: Option<Arc<LocalHostOverrides>>,
        per_policy_block_quic: Arc<HashMap<String, BlockQuicMode>>,
        direct_policy_names: Arc<HashSet<String>>,
    ) {
        let compiled_overrides = local_host_overrides
            .as_deref()
            .map(CompiledLocalHostOverrides::from_overrides)
            .map(Arc::new);
        self.dynamic.store(Arc::new(DynamicRouterConfig {
            config,
            local_host_overrides: compiled_overrides,
            per_policy_block_quic,
            direct_policy_names,
        }));
    }

    /// Returns a reference to the shared [`AdaptiveQuicDetector`].
    #[must_use]
    pub fn adaptive_quic(&self) -> &AdaptiveQuicDetector {
        &self.adaptive_quic
    }

    /// Attaches `[Host]` overrides applied to non-`DIRECT` domain dials when
    /// `use-local-host-item-for-proxy = true`.
    #[must_use]
    pub fn with_local_host_overrides(self, overrides: Option<Arc<LocalHostOverrides>>) -> Self {
        let mut next = (**self.dynamic.load()).clone();
        next.local_host_overrides = overrides
            .as_deref()
            .map(CompiledLocalHostOverrides::from_overrides)
            .map(Arc::new);
        self.dynamic.store(Arc::new(next));
        self
    }

    /// Returns the shared [`FlowTracker`] tracking all active and recently closed flows.
    #[must_use]
    pub fn tracker(&self) -> &Arc<FlowTracker> {
        &self.tracker
    }

    /// Returns the active [`RouterConfig`].
    #[must_use]
    pub fn config(&self) -> RouterConfig {
        self.dynamic.load().config
    }

    /// Returns a clone of the daemon-wide shutdown receiver.
    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    /// Signals daemon shutdown to all active relays and listeners spawned with this router.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.tracker.kill_all();
    }

    /// Canonicalizes `target` (`::ffff:` to IPv4) and reverse-maps Fake-IPs (`198.18.0.0/15`,
    /// `fd00:198:18::/48`, or NAT64 `64:ff9b::/96` embedded Fake-IPs) back to their original
    /// domain via [`DnsResolver::lookup_fake_ip`] (V001).
    #[must_use]
    pub fn canonicalize_target(
        &self,
        target: TargetAddr,
        initial_source: Option<DomainSource>,
    ) -> (TargetAddr, Option<DomainSource>) {
        let canonical = TargetAddr::new(target.host, target.port);
        let Some(ip) = canonical.host.as_ip() else {
            return (canonical, initial_source);
        };

        if is_fake_ip(ip)
            && let Some(domain) = self.dns.lookup_fake_ip(ip)
        {
            return (
                TargetAddr::from_domain(domain, canonical.port),
                Some(DomainSource::FakeIp),
            );
        }

        // Extract RFC 6052 Well-Known Prefix `64:ff9b::/96` IPv4 address so NAT64-synthesized
        // Fake-IPs also recover their original domain before rule evaluation (V001).
        if let Some(embedded_v4) = canonical.extract_nat64_ipv4() {
            let embedded_ip = IpAddr::V4(embedded_v4);
            if is_fake_ip(embedded_ip)
                && let Some(domain) = self.dns.lookup_fake_ip(embedded_ip)
            {
                return (
                    TargetAddr::from_domain(domain, canonical.port),
                    Some(DomainSource::FakeIp),
                );
            }
        }

        (canonical, initial_source)
    }

    /// Routes and dials a TCP flow using already-buffered `early` bytes (for HTTP, SOCKS5, and
    /// MTProto inbounds).
    #[allow(clippy::too_many_arguments)]
    pub async fn dial_tcp(
        &self,
        inbound: InboundSource,
        inbound_port: Option<u16>,
        src_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        target: TargetAddr,
        domain_source: Option<DomainSource>,
        early: Bytes,
    ) -> Result<EstablishedTcpFlow, RouteError> {
        let dyn_cfg = self.dynamic.load();
        let (mut resolved_target, mut resolved_source) =
            self.canonicalize_target(target, domain_source);

        // On real-IP flows with buffered first-flight bytes, recover TLS SNI or HTTP Host before
        // evaluating domain rules without consuming or altering the early payload.
        if dyn_cfg.config.enable_sniff
            && resolved_target.host.as_ip().is_some()
            && !early.is_empty()
            && let SniffVerdict::Matched { domain, source } = sniff_tcp_bytes(&early)
        {
            resolved_target = TargetAddr::from_domain(domain, resolved_target.port);
            resolved_source = Some(source);
        }

        // Never allow an unmapped Fake-IP (or NAT64-embedded Fake-IP) to reach DIRECT or a remote
        // proxy after reverse-lookup and sniffing both failed (V001).
        if is_unresolved_fake_ip(&resolved_target) {
            return Err(RouteError::Rejected(
                "stale unmapped Fake-IP target; client must re-query DNS".to_owned(),
            ));
        }

        let (process_pid, process_name, process_path) =
            self.lookup_process(TransportProtocol::Tcp, src_addr, local_addr);

        let meta = SessionMeta {
            protocol: TransportProtocol::Tcp,
            inbound,
            target: resolved_target.clone(),
            domain_source: resolved_source,
            src_addr,
            process_name: process_name.clone(),
            process_pid,
        };

        let timed_dns = TimedDnsResolver::new(self.dns.as_ref());
        let mut decision = self.rules.evaluate(&meta, inbound_port, &timed_dns).await;
        let dns_resolve_ms = timed_dns.elapsed_ms();

        if dyn_cfg.config.exclude_simple_hostnames
            && is_simple_hostname_target(&meta.target.host)
            && is_final_fallback_decision(&decision)
        {
            decision.action = RuleAction::Direct;
        }

        if matches!(decision.action, RuleAction::Reject) {
            self.tracker.record_rejected(build_flow_init(
                &meta,
                process_path,
                &decision,
                vec!["REJECT".to_owned()],
                None,
                false,
            ));
            return Err(RouteError::Rejected(
                decision.attribution.rule_summary.to_string(),
            ));
        }

        let (dialer, chain, _supports_udp) = self
            .policies
            .resolve(&decision.action)
            .ok_or_else(|| RouteError::PolicyNotFound(decision.action.to_string()))?;

        let is_direct = matches!(decision.action, RuleAction::Direct)
            || is_direct_chain(&chain, &dyn_cfg.direct_policy_names);
        // Record proxied TCP activity for `AdaptiveQuicDetector` so adaptive QUIC blocking detects
        // TCP fallback within 1 second without churning state on `DIRECT` or non-443 traffic.
        if !is_direct {
            let effective_mode = effective_block_quic_mode(&dyn_cfg, &chain);
            self.adaptive_quic.record_tcp_target(
                &meta.target.host,
                meta.target.port,
                effective_mode,
            );
        }

        let dial_target = if !is_direct && let Some(overrides) = &dyn_cfg.local_host_overrides {
            overrides.rewrite_target(&meta.target)
        } else {
            meta.target.clone()
        };
        let dial_started = Instant::now();
        let stream = dialer.dial_tcp(&dial_target, &early).await?;
        let handshake_ms = u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (handle, cancel_rx) = self.tracker.register_flow(build_flow_init(
            &meta,
            process_path,
            &decision,
            chain.clone(),
            Some(handshake_ms),
            is_direct,
        ));
        if let Some(ip) = decision.resolved_ip.or_else(|| dial_target.host.as_ip()) {
            handle.set_dst_ip(ip);
        }
        if let Some(ms) = dns_resolve_ms {
            handle.set_dns_resolve_ms(ms);
        }
        if !early.is_empty() {
            handle.add_tx(u64::try_from(early.len()).unwrap_or(u64::MAX));
        }

        Ok(EstablishedTcpFlow {
            stream,
            handle,
            cancel_rx,
            decision,
            chain,
        })
    }

    /// Routes and opens a UDP flow, inspecting `first_datagram` with [`QuicInitialSniffer`] on
    /// real-IP targets without a domain, enforcing `block-quic`, and enforcing
    /// `udp-policy-not-supported-behaviour` (`REJECT` by default per V001).
    #[allow(clippy::too_many_arguments)]
    pub async fn open_udp_flow(
        &self,
        inbound: InboundSource,
        inbound_port: Option<u16>,
        src_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        target: TargetAddr,
        domain_source: Option<DomainSource>,
        first_datagram: Option<&[u8]>,
    ) -> Result<EstablishedUdpFlow, RouteError> {
        let dyn_cfg = self.dynamic.load();
        let (mut resolved_target, mut resolved_source) =
            self.canonicalize_target(target, domain_source);

        // Inspect first UDP datagram for QUIC v1/v2 Initial SNI whenever destination is a real IP.
        if dyn_cfg.config.enable_sniff
            && resolved_target.host.as_ip().is_some()
            && let Some(dgram) = first_datagram
        {
            let mut sniffer = QuicInitialSniffer::new();
            if let SniffVerdict::Matched { domain, source } = sniffer.feed(dgram) {
                resolved_target = TargetAddr::from_domain(domain, resolved_target.port);
                resolved_source = Some(source);
            }
        }

        // Never allow an unmapped Fake-IP (or NAT64-embedded Fake-IP) to reach DIRECT or a remote
        // proxy after reverse-lookup and QUIC Initial sniffing both failed (V001).
        if is_unresolved_fake_ip(&resolved_target) {
            return Err(RouteError::Rejected(
                "stale unmapped Fake-IP target; client must re-query DNS".to_owned(),
            ));
        }

        let (process_pid, process_name, process_path) =
            self.lookup_process(TransportProtocol::Udp, src_addr, local_addr);

        let meta = SessionMeta {
            protocol: TransportProtocol::Udp,
            inbound,
            target: resolved_target.clone(),
            domain_source: resolved_source,
            src_addr,
            process_name: process_name.clone(),
            process_pid,
        };

        let timed_dns = TimedDnsResolver::new(self.dns.as_ref());
        let mut decision = self.rules.evaluate(&meta, inbound_port, &timed_dns).await;
        let dns_resolve_ms = timed_dns.elapsed_ms();

        if dyn_cfg.config.exclude_simple_hostnames
            && is_simple_hostname_target(&meta.target.host)
            && is_final_fallback_decision(&decision)
        {
            decision.action = RuleAction::Direct;
        }

        let is_quic =
            meta.domain_source == Some(DomainSource::SniffQuicSni) || meta.target.port == 443;

        if matches!(decision.action, RuleAction::Reject) {
            self.tracker.record_rejected(build_flow_init(
                &meta,
                process_path,
                &decision,
                vec!["REJECT".to_owned()],
                None,
                false,
            ));
            return Err(RouteError::Rejected(
                decision.attribution.rule_summary.to_string(),
            ));
        }

        let (mut dialer, mut chain, supports_udp) = self
            .policies
            .resolve(&decision.action)
            .ok_or_else(|| RouteError::PolicyNotFound(decision.action.to_string()))?;

        let is_direct_resolved = matches!(decision.action, RuleAction::Direct)
            || is_direct_chain(&chain, &dyn_cfg.direct_policy_names);

        if is_quic {
            let effective_mode = effective_block_quic_mode(&dyn_cfg, &chain);
            let blocked = match effective_mode {
                BlockQuicMode::Off => false,
                BlockQuicMode::On => !is_direct_resolved,
                BlockQuicMode::All => true,
                BlockQuicMode::Adaptive | BlockQuicMode::PerPolicy => {
                    if is_direct_resolved {
                        false
                    } else {
                        self.adaptive_quic
                            .should_block_quic_target(&meta.target.host)
                    }
                }
            };
            if blocked {
                self.tracker.record_rejected(build_flow_init(
                    &meta,
                    process_path,
                    &decision,
                    vec!["BLOCK-QUIC".to_owned()],
                    None,
                    false,
                ));
                return Err(RouteError::Rejected(
                    "blocked by block-quic policy".to_owned(),
                ));
            }
        }
        let mut effective_direct = is_direct_resolved;

        if !supports_udp {
            if dyn_cfg.config.udp_unsupported_reject {
                // Default V001 invariant: never silently fall back to DIRECT when a proxy lacks
                // UDP support, because silent fallback leaks UDP outside the tunnel.
                self.tracker.record_rejected(build_flow_init(
                    &meta,
                    process_path,
                    &decision,
                    vec!["REJECT-UDP-UNSUPPORTED".to_owned()],
                    None,
                    false,
                ));
                return Err(RouteError::Rejected(format!(
                    "policy '{}' does not support UDP",
                    decision.action
                )));
            }
            let (direct_dialer, direct_chain, _) = self
                .policies
                .resolve(&RuleAction::Direct)
                .ok_or_else(|| RouteError::PolicyNotFound("DIRECT".to_owned()))?;
            dialer = direct_dialer;
            chain = direct_chain;
            effective_direct = true;
        }

        let dial_target =
            if !effective_direct && let Some(overrides) = &dyn_cfg.local_host_overrides {
                overrides.rewrite_target(&meta.target)
            } else {
                meta.target.clone()
            };
        let dial_started = Instant::now();
        let datagram = dialer.dial_udp(&dial_target).await?;
        let handshake_ms = u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (handle, cancel_rx) = self.tracker.register_flow(build_flow_init(
            &meta,
            process_path,
            &decision,
            chain.clone(),
            Some(handshake_ms),
            effective_direct,
        ));
        if let Some(ip) = decision.resolved_ip.or_else(|| dial_target.host.as_ip()) {
            handle.set_dst_ip(ip);
        }
        if let Some(ms) = dns_resolve_ms {
            handle.set_dns_resolve_ms(ms);
        }

        Ok(EstablishedUdpFlow {
            datagram,
            target: dial_target,
            handle,
            cancel_rx,
            decision,
            chain,
        })
    }

    /// Relays bytes bidirectionally between `client` and an established outbound TCP flow,
    /// accounting TX/RX bytes in [`FlowTracker`] and aborting immediately on `kill_flow`,
    /// `drain_policy`, or daemon shutdown.
    pub async fn relay_tcp<S>(&self, client: S, established: EstablishedTcpFlow) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let EstablishedTcpFlow {
            stream: outbound,
            handle,
            cancel_rx,
            ..
        } = established;
        let shutdown_rx = self.shutdown_rx.clone();
        relay_bidirectional(client, outbound, &handle, cancel_rx, shutdown_rx).await
    }

    /// Entry point for Milestone 2 `netstack-utun` virtual TCP flows (V001).
    ///
    /// Reverse-maps Fake-IPs, runs bounded `16 KiB` / `100 ms` TCP stream sniffing on real-IP
    /// targets while preserving all early bytes, dials the matched outbound, and relays until
    /// close or cancellation.
    pub async fn dispatch_tun_tcp<S>(
        &self,
        mut stream: S,
        src_addr: SocketAddr,
        target: TargetAddr,
    ) -> Result<(), RouteError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        // Capture the original L3/L4 destination before Fake-IP reverse-mapping replaces it with a
        // domain so macOS `pcblist_n` can resolve the local owning process on `utun` TCP flows.
        let orig_dst = target
            .host
            .as_ip()
            .map(|ip| SocketAddr::new(ip, target.port));
        let (mut resolved_target, mut resolved_source) = self.canonicalize_target(target, None);
        let mut early = Bytes::new();

        let dyn_cfg = self.dynamic.load();
        if dyn_cfg.config.enable_sniff && resolved_target.host.as_ip().is_some() {
            let (sniffed, buffered) =
                sniff_tcp_stream(&mut stream, dyn_cfg.config.sniff_timeout).await?;
            early = buffered;
            if let Some((domain, source)) = sniffed {
                resolved_target = TargetAddr::from_domain(domain, resolved_target.port);
                resolved_source = Some(source);
            }
        }

        let established = self
            .dial_tcp(
                InboundSource::Tun,
                None,
                Some(src_addr),
                orig_dst,
                resolved_target,
                resolved_source,
                early,
            )
            .await?;

        self.relay_tcp(stream, established).await?;
        Ok(())
    }

    /// Entry point for Milestone 2 `netstack-utun` virtual UDP flows (V001).
    ///
    /// Performs Fake-IP reverse lookup, QUIC Initial SNI sniffing on `first_datagram`,
    /// `block-quic` enforcement, two-phase rule evaluation, and `udp-policy-not-supported-behaviour`
    /// enforcement before returning the established UDP relay.
    pub async fn dispatch_tun_udp(
        &self,
        src_addr: SocketAddr,
        target: TargetAddr,
        first_datagram: &[u8],
    ) -> Result<EstablishedUdpFlow, RouteError> {
        // Capture the original L3/L4 destination before Fake-IP reverse-mapping replaces it with
        // a domain so macOS `pcblist_n` can resolve the owning process on `utun` UDP flows.
        let orig_dst = target
            .host
            .as_ip()
            .map(|ip| SocketAddr::new(ip, target.port));
        self.open_udp_flow(
            InboundSource::Tun,
            None,
            Some(src_addr),
            orig_dst,
            target,
            None,
            Some(first_datagram),
        )
        .await
    }

    fn lookup_process(
        &self,
        protocol: TransportProtocol,
        src_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
    ) -> (Option<u32>, Option<Arc<str>>, Option<Arc<str>>) {
        let (Some(lookup), Some(src), Some(dst)) = (&self.process_lookup, src_addr, local_addr)
        else {
            return (None, None, None);
        };
        match lookup(protocol, src, dst) {
            Some((pid, name, path)) => (Some(pid), Some(name), Some(path)),
            None => (None, None, None),
        }
    }
}

/// Checks whether a peer socket address is permitted by `allow_wifi_access`.
///
/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) before checking loopback so
/// dual-stack listeners accept local IPv4 clients while rejecting non-loopback peers when
/// `allow_wifi_access == false`.
#[must_use]
pub fn is_peer_allowed(peer_addr: SocketAddr, allow_wifi_access: bool) -> bool {
    if allow_wifi_access {
        return true;
    }
    let canonical = match TargetHost::from_ip(peer_addr.ip()) {
        TargetHost::Ip(ip) => ip,
        TargetHost::Domain(_) => peer_addr.ip(),
    };
    canonical.is_loopback()
}

/// Copies bytes bidirectionally between `client` and `outbound` with atomic byte accounting,
/// immediate error short-circuiting, bounded half-close idle timeout (`60 s`), and instant
/// cancellation on `cancel_rx` or `shutdown_rx` (V001).
pub async fn relay_bidirectional<C, O>(
    client: C,
    outbound: O,
    handle: &FlowHandle,
    cancel_rx: watch::Receiver<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    O: AsyncRead + AsyncWrite + Unpin + Send,
{
    relay_bidirectional_with_half_close_timeout(
        client,
        outbound,
        handle,
        cancel_rx,
        shutdown_rx,
        HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await
}

pub(crate) async fn relay_bidirectional_with_half_close_timeout<C, O>(
    client: C,
    outbound: O,
    handle: &FlowHandle,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    half_close_timeout: Duration,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    O: AsyncRead + AsyncWrite + Unpin + Send,
{
    if *cancel_rx.borrow() || *shutdown_rx.borrow() {
        return Ok(());
    }

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut outbound_r, mut outbound_w) = tokio::io::split(outbound);
    let (c2o_done_tx, mut c2o_done_rx) = watch::channel(false);
    let (o2c_done_tx, mut o2c_done_rx) = watch::channel(false);

    let c2o = async {
        let res = copy_tcp_half(
            &mut client_r,
            &mut outbound_w,
            handle,
            true,
            &mut o2c_done_rx,
            half_close_timeout,
        )
        .await;
        if res.is_ok() {
            let _ = c2o_done_tx.send(true);
        }
        res
    };

    let o2c = async {
        let res = copy_tcp_half(
            &mut outbound_r,
            &mut client_w,
            handle,
            false,
            &mut c2o_done_rx,
            half_close_timeout,
        )
        .await;
        if res.is_ok() {
            let _ = o2c_done_tx.send(true);
        }
        res
    };

    // Short-circuit immediately when either direction errors so the opposite idle reader cannot
    // pin `FlowHandle` as a zombie active flow (V001).
    let relay = async { tokio::try_join!(c2o, o2c).map(|((), ())| ()) };

    tokio::select! {
        res = relay => res,
        () = wait_flag(&mut cancel_rx) => {
            tracing::debug!(flow_id = handle.flow_id(), "relay cancelled by flow kill/drain");
            Ok(())
        }
        () = wait_flag(&mut shutdown_rx) => {
            tracing::debug!(flow_id = handle.flow_id(), "relay cancelled by daemon shutdown");
            Ok(())
        }
    }
}

async fn copy_tcp_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    handle: &FlowHandle,
    is_tx: bool,
    peer_closed_rx: &mut watch::Receiver<bool>,
    half_close_timeout: Duration,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // Start with a 2 KiB stack buffer so idle or short connections incur zero heap buffer cost,
    // promoting lazily to 64 KiB once sustained bulk streaming is observed (V001).
    let mut stack_buf = [0u8; TCP_RELAY_STACK_BUF_BYTES];
    let mut heap_buf: Option<Box<[u8]>> = None;
    let mut moved: usize = 0;
    loop {
        let buf: &mut [u8] = match heap_buf.as_deref_mut() {
            Some(large) => large,
            None => &mut stack_buf,
        };
        let n = if *peer_closed_rx.borrow() {
            match tokio::time::timeout(half_close_timeout, reader.read(buf)).await {
                Ok(res) => res?,
                Err(_) => {
                    let _ = writer.shutdown().await;
                    return Ok(());
                }
            }
        } else {
            let read_fut = reader.read(buf);
            tokio::pin!(read_fut);
            tokio::select! {
                res = &mut read_fut => res?,
                () = wait_flag(peer_closed_rx) => {
                    // Opposite direction reached clean EOF while this read was pending; bound the
                    // remaining read with `half_close_timeout` so an idle `CLOSE_WAIT` peer closes
                    // cleanly while active half-open streaming keeps resetting the timer (V001).
                    match tokio::time::timeout(half_close_timeout, &mut read_fut).await {
                        Ok(res) => res?,
                        Err(_) => {
                            let _ = writer.shutdown().await;
                            return Ok(());
                        }
                    }
                }
            }
        };
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        if is_tx {
            handle.add_tx(n_u64);
        } else {
            handle.add_rx(n_u64);
        }
        moved = moved.saturating_add(n);
        if heap_buf.is_none()
            && n == TCP_RELAY_STACK_BUF_BYTES
            && moved >= TCP_RELAY_PROMOTE_THRESHOLD_BYTES
        {
            heap_buf = Some(vec![0u8; TCP_RELAY_LARGE_BUF_BYTES].into_boxed_slice());
        }
    }
}

/// Waits until a `watch::Receiver<bool>` observes `true` or the sender is dropped.
pub(crate) async fn wait_flag(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

/// Returns `true` when `target` is still a raw Fake-IP (`198.18.0.0/15`, `fd00:198:18::/48`) or
/// an RFC 6052 NAT64-synthesized Fake-IPv4 (`64:ff9b::/96`) that failed reverse lookup and sniff.
fn is_unresolved_fake_ip(target: &TargetAddr) -> bool {
    if let Some(ip) = target.host.as_ip()
        && is_fake_ip(ip)
    {
        return true;
    }
    if let Some(embedded_v4) = target.extract_nat64_ipv4()
        && is_fake_ip(IpAddr::V4(embedded_v4))
    {
        return true;
    }
    false
}

fn is_direct_chain(chain: &[String], direct_policy_names: &HashSet<String>) -> bool {
    chain.last().is_some_and(|leaf| {
        leaf.eq_ignore_ascii_case("DIRECT") || direct_policy_names.contains(leaf)
    })
}

fn effective_block_quic_mode(dyn_cfg: &DynamicRouterConfig, chain: &[String]) -> BlockQuicMode {
    if dyn_cfg.config.block_quic != BlockQuicMode::PerPolicy {
        return dyn_cfg.config.block_quic;
    }
    // Under `per-policy`, inspect the resolved proxy chain for an explicit `[Proxy]` `block-quic`
    // override, defaulting to `Adaptive` (Surge 6.13.1 parity).
    for hop in chain {
        if let Some(&mode) = dyn_cfg.per_policy_block_quic.get(hop) {
            return mode;
        }
    }
    BlockQuicMode::Adaptive
}

fn is_simple_hostname_target(host: &TargetHost) -> bool {
    match host {
        TargetHost::Domain(name) => {
            let trimmed = name.trim().trim_end_matches('.');
            !trimmed.is_empty() && !trimmed.contains('.')
        }
        TargetHost::Ip(_) => false,
    }
}

fn is_final_fallback_decision(decision: &RuleDecision) -> bool {
    let summary = decision.attribution.rule_summary.trim_start();
    summary.starts_with("IMPLICIT-FINAL")
        || summary
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case("FINAL"))
}

/// Lightweight per-evaluation [`DnsResolver`] wrapper recording Phase-2 DNS resolution duration
/// in milliseconds when rule evaluation triggers an upstream lookup (V009).
struct TimedDnsResolver<'a> {
    inner: &'a dyn DnsResolver,
    elapsed_ms: AtomicU64,
}

impl<'a> TimedDnsResolver<'a> {
    const UNSET: u64 = u64::MAX;

    fn new(inner: &'a dyn DnsResolver) -> Self {
        Self {
            inner,
            elapsed_ms: AtomicU64::new(Self::UNSET),
        }
    }

    fn elapsed_ms(&self) -> Option<u64> {
        let raw = self.elapsed_ms.load(Ordering::Relaxed);
        (raw != Self::UNSET).then_some(raw)
    }
}

impl DnsResolver for TimedDnsResolver<'_> {
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>> {
        Box::pin(async move {
            let started = Instant::now();
            let res = self.inner.resolve_ips(domain, tier).await;
            let ms = u64::try_from(started.elapsed().as_millis())
                .unwrap_or(u64::MAX - 1)
                .min(u64::MAX - 1);
            self.elapsed_ms.store(ms, Ordering::Relaxed);
            res
        })
    }

    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.inner.lookup_fake_ip(ip)
    }
}

fn build_flow_init(
    meta: &SessionMeta,
    process_path: Option<Arc<str>>,
    decision: &RuleDecision,
    outbound_chain: Vec<String>,
    handshake_ms: Option<u64>,
    is_direct: bool,
) -> FlowInit {
    FlowInit {
        protocol: meta.protocol,
        inbound: meta.inbound,
        src_addr: meta.src_addr,
        process_pid: meta.process_pid,
        process_name: meta.process_name.clone(),
        process_path,
        target: meta.target.clone(),
        domain_source: meta.domain_source,
        rule_action: decision.action.to_string(),
        rule_summary: Arc::clone(&decision.attribution.rule_summary),
        rule_index: decision.attribution.rule_index,
        rule_line: decision.attribution.source_line,
        rule_set_name: decision.attribution.rule_set_name.clone(),
        rule_set_line: decision.attribution.rule_set_line,
        eval_micros: decision.attribution.eval_micros,
        outbound_chain,
        handshake_ms,
        is_direct,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS, ADAPTIVE_QUIC_PROBE_EXPIRY_NS,
        ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS, ADAPTIVE_QUIC_TTL_NS, AdaptiveQuicPhase,
        BlockQuicMode, step_adaptive_quic_packet, step_adaptive_quic_tcp,
    };

    // Proves all four Surge 6.13.1 `AdaptiveQuicDetector` safety and TTL invariants across every
    // monotonic nanosecond triple `t0 <= t1 <= t2` without heap allocation or `fmt::Debug`
    // monomorphization (V001, volto D169).
    #[kani::proof]
    fn proof_adaptive_quic_state_transitions() {
        let t0: u64 = kani::any();
        let t1: u64 = kani::any();
        let t2: u64 = kani::any();
        kani::assume(t0 <= t1 && t1 <= t2);

        let dst_port: u16 = kani::any();
        let mode_idx: u8 = kani::any();
        let mode = match mode_idx & 3 {
            0 => BlockQuicMode::Off,
            1 => BlockQuicMode::Adaptive,
            2 => BlockQuicMode::On,
            _ => BlockQuicMode::All,
        };

        // 1. Initial (`Empty`) and TTL-expired (`>= 600 s`) QUIC packets always block and enter
        //    `Probing` anchored at the packet timestamp.
        let (p_init, b_init) = step_adaptive_quic_packet(AdaptiveQuicPhase::Empty, t0);
        assert!(b_init);
        assert!(matches!(
            p_init,
            AdaptiveQuicPhase::Probing { first_blocked_ns } if first_blocked_ns == t0
        ));

        if t1 - t0 >= ADAPTIVE_QUIC_TTL_NS {
            let (p_exp_b, b_exp_b) =
                step_adaptive_quic_packet(AdaptiveQuicPhase::Blocked { updated_ns: t0 }, t1);
            assert!(b_exp_b);
            assert!(matches!(
                p_exp_b,
                AdaptiveQuicPhase::Probing { first_blocked_ns } if first_blocked_ns == t1
            ));

            let (p_exp_a, b_exp_a) = step_adaptive_quic_packet(
                AdaptiveQuicPhase::Allowed {
                    since_ns: t0,
                    updated_ns: t0,
                },
                t1,
            );
            assert!(b_exp_a);
            assert!(matches!(
                p_exp_a,
                AdaptiveQuicPhase::Probing { first_blocked_ns } if first_blocked_ns == t1
            ));
        }

        // 2. From `Probing(t0)`: retry in `< 1 s` stays blocked; retry in `[1 s, 15 s]` without
        //    TCP transitions to `Allowed` and permits QUIC.
        let (p_retry, b_retry) = step_adaptive_quic_packet(p_init, t1);
        let d01 = t1 - t0;
        if d01 < ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS {
            assert!(b_retry);
            assert!(matches!(
                p_retry,
                AdaptiveQuicPhase::Probing { first_blocked_ns } if first_blocked_ns == t0
            ));
        } else if d01 <= ADAPTIVE_QUIC_PROBE_EXPIRY_NS {
            assert!(!b_retry);
            assert!(matches!(
                p_retry,
                AdaptiveQuicPhase::Allowed { since_ns, updated_ns }
                    if since_ns == t1 && updated_ns == t1
            ));
        } else {
            assert!(b_retry);
            assert!(matches!(
                p_retry,
                AdaptiveQuicPhase::Probing { first_blocked_ns } if first_blocked_ns == t1
            ));
        }

        // 3. Proxied TCP during `Probing` or within `<= 2 s` of `Allowed.since` transitions to
        //    `Blocked` so any subsequent QUIC within `< 600 s` blocks.
        let after_probe_tcp = step_adaptive_quic_tcp(p_init, dst_port, mode, t1);
        assert!(matches!(
            after_probe_tcp,
            AdaptiveQuicPhase::Blocked { updated_ns } if updated_ns == t1
        ));
        if t2 - t1 < ADAPTIVE_QUIC_TTL_NS {
            let (_, b_after) = step_adaptive_quic_packet(after_probe_tcp, t2);
            assert!(b_after);
        }

        let allowed_t0 = AdaptiveQuicPhase::Allowed {
            since_ns: t0,
            updated_ns: t0,
        };
        let after_allow_tcp = step_adaptive_quic_tcp(allowed_t0, dst_port, mode, t1);
        if d01 <= ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS {
            assert!(matches!(
                after_allow_tcp,
                AdaptiveQuicPhase::Blocked { updated_ns } if updated_ns == t1
            ));
            if t2 - t1 < ADAPTIVE_QUIC_TTL_NS {
                let (_, b_after) = step_adaptive_quic_packet(after_allow_tcp, t2);
                assert!(b_after);
            }
        } else if d01 < ADAPTIVE_QUIC_TTL_NS {
            // 4. Proxied TCP at `> 2 s` after `Allowed.since` (and `< 600 s` TTL) preserves
            //    `Allowed`.
            assert!(matches!(
                after_allow_tcp,
                AdaptiveQuicPhase::Allowed { since_ns, updated_ns }
                    if since_ns == t0 && updated_ns == t0
            ));
            if t2 - t0 < ADAPTIVE_QUIC_TTL_NS {
                let (_, b_after) = step_adaptive_quic_packet(after_allow_tcp, t2);
                assert!(!b_after);
            }
        }
    }
}
