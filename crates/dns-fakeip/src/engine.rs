//! Airtight two-tier DNS router, Fake-IP responder, canary suppressor, and port-53 UDP/TCP
//! server helpers (V001).

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;
use tracing::{debug, trace, warn};
use velum_core_types::{BoxFuture, DnsResolveError, DnsResolver, DnsTier};

use crate::doq::{DnsUpstream, MAX_DNS_MESSAGE_BYTES};
use crate::pool::{DEFAULT_FAKE_IP_CAPACITY, FAKE_IP_TTL, FakeIpPool};
use crate::wire::{
    CLASS_IN, DnsMessage, DnsRdata, DnsRecord, DnsWireError, RecordType, ResponseCode,
    normalize_domain_name,
};

/// TTL advertised on static `[Host]` mappings.
const STATIC_HOST_TTL: u32 = 60;

/// Maximum `[Host]` alias (`CNAME`) chain hops followed before terminating to avoid alias cycles.
const MAX_HOST_ALIAS_HOPS: usize = 8;

/// Maximum UDP DNS payload buffer size accepted on the local port-53 listener (EDNS0-capable).
const UDP_RECV_BUF_SIZE: usize = 4096;

/// Idle timeout per local port-53 TCP client connection.
const TCP_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent in-flight UDP queries or TCP connections served per port-53 listener.
pub const MAX_CONCURRENT_DNS_SERVE: usize = 256;

/// Maximum cached upstream IP resolutions retained across tiers in [`DnsEngine`].
const MAX_UPSTREAM_CACHE_ENTRIES: usize = 2048;

/// Lower bound on cached positive upstream DNS TTLs (`10 s`).
const MIN_UPSTREAM_CACHE_TTL: Duration = Duration::from_secs(10);

/// Upper bound on cached positive upstream DNS TTLs (`1 h`).
const MAX_UPSTREAM_CACHE_TTL: Duration = Duration::from_secs(3600);

/// TTL for cached negative (`NXDOMAIN` or empty `NOERROR`) upstream responses (`10 s`).
const NEGATIVE_UPSTREAM_CACHE_TTL: Duration = Duration::from_secs(10);

/// Tier-partitioned cache key so `DirectTier1` and `RuleTier2` never share entries (V001).
#[derive(Debug, Clone)]
struct UpstreamCacheKey {
    tier: DnsTier,
    domain: String,
    qtype: RecordType,
}

trait UpstreamCacheKeyLike {
    fn key_parts(&self) -> (DnsTier, &str, RecordType);
}

impl UpstreamCacheKeyLike for UpstreamCacheKey {
    fn key_parts(&self) -> (DnsTier, &str, RecordType) {
        (self.tier, self.domain.as_str(), self.qtype)
    }
}

struct UpstreamCacheKeyRef<'a> {
    tier: DnsTier,
    domain: &'a str,
    qtype: RecordType,
}

impl UpstreamCacheKeyLike for UpstreamCacheKeyRef<'_> {
    fn key_parts(&self) -> (DnsTier, &str, RecordType) {
        (self.tier, self.domain, self.qtype)
    }
}

impl PartialEq for UpstreamCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for UpstreamCacheKey {}

impl Hash for UpstreamCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl PartialEq for dyn UpstreamCacheKeyLike + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn UpstreamCacheKeyLike + '_ {}

impl Hash for dyn UpstreamCacheKeyLike + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

impl<'a> Borrow<dyn UpstreamCacheKeyLike + 'a> for UpstreamCacheKey {
    fn borrow(&self) -> &(dyn UpstreamCacheKeyLike + 'a) {
        self
    }
}

#[derive(Debug, Clone)]
struct UpstreamCacheEntry {
    ips: Vec<IpAddr>,
    server: String,
    expires_at: Instant,
    last_used_seq: u64,
}

#[derive(Debug, Default)]
struct UpstreamDnsCache {
    entries: HashMap<UpstreamCacheKey, UpstreamCacheEntry>,
    seq: u64,
}

impl UpstreamDnsCache {
    fn get(
        &mut self,
        tier: DnsTier,
        domain: &str,
        qtype: RecordType,
        now: Instant,
    ) -> Option<Vec<IpAddr>> {
        let lookup = UpstreamCacheKeyRef {
            tier,
            domain,
            qtype,
        };
        let lookup_key: &dyn UpstreamCacheKeyLike = &lookup;
        let expired = self
            .entries
            .get(lookup_key)
            .is_some_and(|entry| entry.expires_at <= now);
        if expired {
            self.entries.remove(lookup_key);
            return None;
        }
        let entry = self.entries.get_mut(lookup_key)?;
        self.seq = self.seq.saturating_add(1);
        entry.last_used_seq = self.seq;
        Some(entry.ips.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        tier: DnsTier,
        domain: String,
        qtype: RecordType,
        ips: Vec<IpAddr>,
        server: String,
        ttl: Duration,
        now: Instant,
    ) {
        let key = UpstreamCacheKey {
            tier,
            domain,
            qtype,
        };
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_UPSTREAM_CACHE_ENTRIES {
            self.entries.retain(|_, entry| entry.expires_at > now);
            if self.entries.len() >= MAX_UPSTREAM_CACHE_ENTRIES
                && let Some(lru_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            }
        }
        self.seq = self.seq.saturating_add(1);
        self.entries.insert(
            key,
            UpstreamCacheEntry {
                ips,
                server,
                expires_at: now + ttl,
                last_used_seq: self.seq,
            },
        );
    }

    fn clear(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear();
        count
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    fn snapshot(&mut self, now: Instant) -> Vec<CachedUpstreamRecord> {
        self.prune_expired(now);
        let mut items: Vec<(u64, CachedUpstreamRecord)> = self
            .entries
            .iter()
            .filter(|(_, v)| !v.ips.is_empty())
            .map(|(k, v)| {
                let ttl_secs = v.expires_at.saturating_duration_since(now).as_secs();
                (
                    v.last_used_seq,
                    CachedUpstreamRecord {
                        tier: k.tier,
                        domain: k.domain.clone(),
                        qtype: k.qtype,
                        ips: v.ips.clone(),
                        server: v.server.clone(),
                        ttl_secs,
                    },
                )
            })
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.0));
        items.into_iter().map(|(_, rec)| rec).collect()
    }
}

/// Snapshot of a live upstream DNS TTL cache entry for Dashboard inspection (V011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedUpstreamRecord {
    /// Resolver tier (`DirectTier1` vs `RuleTier2`).
    pub tier: DnsTier,
    /// Normalized domain name.
    pub domain: String,
    /// DNS record type (`A` or `AAAA`).
    pub qtype: RecordType,
    /// Cached resolved IP addresses.
    pub ips: Vec<IpAddr>,
    /// Answering upstream server label (for example `"quic://dns.example"` or `"192.0.2.53:53"`).
    pub server: String,
    /// Remaining positive TTL in whole seconds.
    pub ttl_secs: u64,
}

/// DNS meta-QTYPE codes intercepted locally to prevent Fake-IP or suppression bypasses.
const QTYPE_IXFR: u16 = 251;
const QTYPE_AXFR: u16 = 252;
const QTYPE_ANY: u16 = 255;

/// Hook invoked before Fake-IP allocation to reject `pre-matching` `REJECT` domains with `REFUSED`.
pub type PreMatchRejectFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Rich `[Host]` rule target evaluated before Fake-IP synthesis inside [`DnsEngine`] (V001).
#[derive(Clone)]
pub enum HostRuleTarget {
    /// Static IPv4/IPv6 addresses returned directly without touching upstream resolvers.
    Ips(Vec<IpAddr>),
    /// Hostname alias (`CNAME`) followed up to 8 hops (cycle-safe) and resolved to real IPs.
    Alias(String),
    /// Dedicated upstream resolver (`server:<dns>` or `server:system`) bypassing Fake-IP.
    Upstream(Arc<dyn DnsUpstream>),
}

impl std::fmt::Debug for HostRuleTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ips(ips) => f.debug_tuple("Ips").field(ips).finish(),
            Self::Alias(target) => f.debug_tuple("Alias").field(target).finish(),
            Self::Upstream(_) => f.write_str("Upstream(..)"),
        }
    }
}

/// Static configuration for [`DnsEngine`].
#[derive(Clone)]
pub struct DnsEngineConfig {
    /// Enables upstream IPv6 `AAAA` resolution in [`DnsResolver::resolve_ips`]. Defaults to
    /// `false` independently of [`Self::ipv6_vif`].
    pub ipv6: bool,
    /// Enables IPv6 Fake-IP (`fd00:198:18::/48`) and port-53 `AAAA` answers. Defaults to `false`
    /// so `AAAA` queries answer instant `NOERROR` empty `NODATA` when IPv6 VIF is off.
    pub ipv6_vif: bool,
    /// Suppresses RFC 9462 DDR (`_dns.resolver.arpa`, `*.resolver.arpa`), Firefox DoH canary
    /// (`use-application-dns.net`), and Apple Private Relay canaries (`mask.icloud.com`,
    /// `mask-h2.icloud.com`) with `NXDOMAIN`. Defaults to `true`.
    pub suppress_canaries: bool,
    /// Bypasses Fake-IP synthesis for single-label hostnames without dots
    /// (`exclude-simple-hostnames`).
    pub exclude_simple_hostnames: bool,
    /// Maximum domains retained in the shared Fake-IP LRU pool (default `65,536`).
    pub fake_ip_capacity: usize,
    /// Exact or wildcard (`*.apple.com`) domains bypassing Fake-IP and resolving real IPs via
    /// Tier-1 domestic/direct DNS.
    pub always_real_ip: Vec<String>,
    /// Static `[Host]` IP mappings (exact or wildcard `*.example.com` -> IPv4/IPv6 addresses).
    pub hosts: Vec<(String, Vec<IpAddr>)>,
    /// Rich `[Host]` rules supporting static IPs, hostname aliases, and dedicated DNS upstreams.
    pub host_rules: Vec<(String, HostRuleTarget)>,
    /// Optional `pre-matching` hook returning `true` for domains that must immediately answer
    /// `REFUSED` (`RCODE = 5`) at DNS query time.
    pub pre_match_reject: Option<PreMatchRejectFn>,
    /// Tier-1 domestic/direct upstream (`DirectTier1`), strictly limited to `DIRECT`,
    /// `always-real-ip`, and unchained proxy bootstrap.
    pub tier1_upstream: Option<Arc<dyn DnsUpstream>>,
    /// Tier-2 proxied upstream (`RuleTier2`), used for non-`no-resolve` IP/GeoIP/ASN rules and
    /// non-`A`/`AAAA` queries on Fake-IP domains.
    pub tier2_upstream: Option<Arc<dyn DnsUpstream>>,
}

impl Default for DnsEngineConfig {
    fn default() -> Self {
        Self {
            ipv6: false,
            ipv6_vif: false,
            suppress_canaries: true,
            exclude_simple_hostnames: false,
            fake_ip_capacity: DEFAULT_FAKE_IP_CAPACITY,
            always_real_ip: Vec::new(),
            hosts: Vec::new(),
            host_rules: Vec::new(),
            pre_match_reject: None,
            tier1_upstream: None,
            tier2_upstream: None,
        }
    }
}

impl std::fmt::Debug for DnsEngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEngineConfig")
            .field("ipv6", &self.ipv6)
            .field("ipv6_vif", &self.ipv6_vif)
            .field("suppress_canaries", &self.suppress_canaries)
            .field("exclude_simple_hostnames", &self.exclude_simple_hostnames)
            .field("fake_ip_capacity", &self.fake_ip_capacity)
            .field("always_real_ip", &self.always_real_ip)
            .field("hosts_len", &self.hosts.len())
            .field("host_rules_len", &self.host_rules.len())
            .field("has_pre_match_reject", &self.pre_match_reject.is_some())
            .field("has_tier1", &self.tier1_upstream.is_some())
            .field("has_tier2", &self.tier2_upstream.is_some())
            .finish()
    }
}

#[derive(Debug, Default)]
struct PatternMatcher {
    exact: HashMap<String, usize>,
    wildcards: Vec<(String, usize)>,
    globs: Vec<(String, usize)>,
    match_all: Option<usize>,
}

impl PatternMatcher {
    fn insert(&mut self, raw_pattern: &str, value_idx: usize) {
        let trimmed = raw_pattern.trim();
        if trimmed == "*" {
            self.match_all.get_or_insert(value_idx);
            return;
        }
        let norm = normalize_domain_name(trimmed);
        if norm.is_empty() {
            return;
        }
        // "+.suffix" and ".suffix" match both the apex "suffix" and any subdomain "*.suffix".
        if let Some(suffix) = norm.strip_prefix("+.").or_else(|| norm.strip_prefix('.')) {
            if !suffix.is_empty() {
                if suffix.contains(['*', '?']) {
                    self.globs.push((suffix.to_owned(), value_idx));
                    self.globs.push((format!("*.{suffix}"), value_idx));
                } else {
                    self.exact.entry(suffix.to_owned()).or_insert(value_idx);
                    self.wildcards.push((format!(".{suffix}"), value_idx));
                }
            }
        } else if let Some(suffix) = norm.strip_prefix("*.") {
            if !suffix.is_empty() {
                if suffix.contains(['*', '?']) {
                    self.globs.push((norm, value_idx));
                } else {
                    self.wildcards.push((format!(".{suffix}"), value_idx));
                }
            }
        } else if norm.contains(['*', '?']) {
            self.globs.push((norm, value_idx));
        } else {
            self.exact.entry(norm).or_insert(value_idx);
        }
    }

    fn find(&self, normalized_domain: &str) -> Option<usize> {
        if let Some(&idx) = self.exact.get(normalized_domain) {
            return Some(idx);
        }
        let mut best_wild: Option<usize> = None;
        let mut consider = |idx: usize| {
            best_wild = Some(match best_wild {
                Some(cur) => cur.min(idx),
                None => idx,
            });
        };
        for (dot_suffix, idx) in &self.wildcards {
            if normalized_domain.ends_with(dot_suffix.as_str()) {
                consider(*idx);
            }
        }
        for (glob, idx) in &self.globs {
            if velum_core_types::domain_matches_wildcard(normalized_domain, glob) {
                consider(*idx);
            }
        }
        best_wild.or(self.match_all)
    }
}

#[derive(Debug, Clone)]
enum SingleFlightState {
    Pending,
    Ready(Result<Vec<IpAddr>, ClonedResolveError>),
    LeaderCancelled,
}

#[derive(Debug, Clone)]
enum ClonedResolveError {
    Empty,
    Disabled,
    Transport(String),
}

impl ClonedResolveError {
    fn from_ref(err: &DnsResolveError) -> Self {
        match err {
            DnsResolveError::Empty => Self::Empty,
            DnsResolveError::Disabled => Self::Disabled,
            DnsResolveError::Transport(msg) => Self::Transport(msg.clone()),
        }
    }

    fn into_err(self) -> DnsResolveError {
        match self {
            Self::Empty => DnsResolveError::Empty,
            Self::Disabled => DnsResolveError::Disabled,
            Self::Transport(msg) => DnsResolveError::Transport(msg),
        }
    }
}

/// Airtight two-tier DNS router implementing [`DnsResolver`] and local port-53 Fake-IP query
/// handling with zero Tier-1 leakage (V001).
pub struct DnsEngine {
    ipv6: bool,
    ipv6_vif: bool,
    suppress_canaries: bool,
    exclude_simple_hostnames: bool,
    pool: FakeIpPool,
    always_real_ip: PatternMatcher,
    host_matcher: PatternMatcher,
    host_targets: Vec<HostRuleTarget>,
    pre_match_reject: Option<PreMatchRejectFn>,
    tier1_upstream: Option<Arc<dyn DnsUpstream>>,
    tier2_upstream: Option<Arc<dyn DnsUpstream>>,
    upstream_cache: Mutex<UpstreamDnsCache>,
    in_flight: Mutex<HashMap<UpstreamCacheKey, watch::Receiver<SingleFlightState>>>,
}

impl std::fmt::Debug for DnsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEngine")
            .field("ipv6", &self.ipv6)
            .field("ipv6_vif", &self.ipv6_vif)
            .field("suppress_canaries", &self.suppress_canaries)
            .field("exclude_simple_hostnames", &self.exclude_simple_hostnames)
            .field("pool", &self.pool)
            .field("has_tier1", &self.tier1_upstream.is_some())
            .field("has_tier2", &self.tier2_upstream.is_some())
            .finish_non_exhaustive()
    }
}

impl DnsEngine {
    /// Builds a new [`DnsEngine`] from `config`.
    #[must_use]
    pub fn new(config: DnsEngineConfig) -> Self {
        let pool = FakeIpPool::new(config.fake_ip_capacity);
        let mut always_real_ip = PatternMatcher::default();
        for (idx, pattern) in config.always_real_ip.iter().enumerate() {
            always_real_ip.insert(pattern, idx);
        }
        let mut host_matcher = PatternMatcher::default();
        let mut host_targets = Vec::with_capacity(config.host_rules.len() + config.hosts.len());
        // Insert rich `[Host]` rules first so explicit profile `[Host]` mappings take precedence
        // over plain `/etc/hosts` entries supplied via `config.hosts`.
        for (pattern, target) in config.host_rules {
            let idx = host_targets.len();
            host_targets.push(target);
            host_matcher.insert(&pattern, idx);
        }
        for (pattern, ips) in config.hosts {
            let idx = host_targets.len();
            host_targets.push(HostRuleTarget::Ips(ips));
            host_matcher.insert(&pattern, idx);
        }
        Self {
            ipv6: config.ipv6,
            ipv6_vif: config.ipv6_vif,
            suppress_canaries: config.suppress_canaries,
            exclude_simple_hostnames: config.exclude_simple_hostnames,
            pool,
            always_real_ip,
            host_matcher,
            host_targets,
            pre_match_reject: config.pre_match_reject,
            tier1_upstream: config.tier1_upstream,
            tier2_upstream: config.tier2_upstream,
            upstream_cache: Mutex::new(UpstreamDnsCache::default()),
            in_flight: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a reference to the shared dual-stack [`FakeIpPool`].
    #[must_use]
    pub const fn pool(&self) -> &FakeIpPool {
        &self.pool
    }

    /// Returns the current number of cached upstream DNS entries retained across tiers (V009).
    #[must_use]
    pub fn upstream_cache_len(&self) -> usize {
        self.upstream_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Clears ephemeral DNS state (all Fake-IP pool mappings and cached upstream IP responses),
    /// returning the total number of cleared Fake-IP and upstream TTL cache entries.
    pub fn flush_ephemeral_state(&self) -> usize {
        let pool_cleared = self.pool.clear();
        let cache_cleared = self
            .upstream_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        pool_cleared.saturating_add(cache_cleared)
    }

    /// Returns a most-recently-used snapshot of unexpired upstream DNS cache records (V011).
    pub fn snapshot_upstream_cache(&self) -> Vec<CachedUpstreamRecord> {
        self.upstream_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(Instant::now())
    }

    /// Notifies every configured upstream DNS transport (Tier-1, Tier-2, and per-`[Host]` custom
    /// upstreams) that the host network path changed and prunes expired upstream TTL cache entries
    /// (V005).
    ///
    /// Fake-IP pool mappings and still-valid positive upstream TTL cache entries are intentionally
    /// preserved across network transitions so active applications holding allocated
    /// `198.18.0.0/15` or `fd00:198:18::/48` addresses keep their domain reverse-mappings across
    /// Wi-Fi, Ethernet, or hotspot roaming.
    pub async fn notify_network_changed(&self) {
        let mut upstreams: Vec<Arc<dyn DnsUpstream>> = Vec::new();
        let mut push_unique = |upstream: &Arc<dyn DnsUpstream>| {
            let ptr = Arc::as_ptr(upstream).cast::<()>();
            if !upstreams
                .iter()
                .any(|seen| std::ptr::addr_eq(Arc::as_ptr(seen).cast::<()>(), ptr))
            {
                upstreams.push(Arc::clone(upstream));
            }
        };
        if let Some(t1) = &self.tier1_upstream {
            push_unique(t1);
        }
        if let Some(t2) = &self.tier2_upstream {
            push_unique(t2);
        }
        for target in &self.host_targets {
            if let HostRuleTarget::Upstream(upstream) = target {
                push_unique(upstream);
            }
        }
        for upstream in upstreams {
            upstream.notify_network_changed().await;
        }
        self.upstream_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prune_expired(Instant::now());
    }

    /// Returns whether upstream IPv6 `AAAA` resolution is enabled on [`DnsResolver::resolve_ips`].
    #[must_use]
    pub const fn ipv6(&self) -> bool {
        self.ipv6
    }

    /// Returns whether IPv6 VIF mode is enabled on this DNS engine.
    #[must_use]
    pub const fn ipv6_vif(&self) -> bool {
        self.ipv6_vif
    }

    /// Processes one raw RFC 1035 DNS query packet and returns the encoded RFC 1035 wire response,
    /// enforcing every Section 3.1 / 3.2 zero-leak rule (V001).
    pub async fn handle_dns_query(&self, packet: &[u8]) -> Result<Vec<u8>, DnsWireError> {
        let query = DnsMessage::parse(packet)?;
        // Drop spoofed QR=1 responses silently to prevent reflection loops and Fake-IP pollution.
        if query.header.qr {
            return Err(DnsWireError::UnexpectedResponse);
        }
        if query.header.opcode != 0 {
            return DnsMessage::build_response_for(&query, ResponseCode::NotImp, Vec::new())
                .encode();
        }
        if query.questions.len() != 1 {
            return DnsMessage::build_response_for(&query, ResponseCode::FormErr, Vec::new())
                .encode();
        }
        let question = &query.questions[0];
        if question.qclass != CLASS_IN {
            return DnsMessage::build_response_for(&query, ResponseCode::NotImp, Vec::new())
                .encode();
        }

        let domain = normalize_domain_name(&question.name);
        let qtype = question.qtype;
        trace!(domain = %domain, ?qtype, id = query.header.id, "handling local DNS query");

        // 1. Suppress DDR, Firefox TRR, and Apple Private Relay canaries with NXDOMAIN.
        if self.suppress_canaries && is_canary_domain(&domain) {
            debug!(domain = %domain, "suppressed DNS canary with NXDOMAIN");
            return DnsMessage::build_response_for(&query, ResponseCode::NxDomain, Vec::new())
                .encode();
        }

        // 2. Enforce pre-matching REJECT rules with REFUSED before touching any upstream.
        if let Some(hook) = &self.pre_match_reject
            && hook(&domain)
        {
            debug!(domain = %domain, "rejected pre-matching domain with REFUSED");
            return DnsMessage::build_response_for(&query, ResponseCode::Refused, Vec::new())
                .encode();
        }

        // Intercept zone-transfer meta-QTYPEs before host or upstream handling.
        if matches!(qtype, RecordType::Other(QTYPE_AXFR | QTYPE_IXFR)) {
            return DnsMessage::build_response_for(&query, ResponseCode::NotImp, Vec::new())
                .encode();
        }

        // 3. Static `[Host]` and `/etc/hosts` entries (`Ips`, cycle-safe `Alias` up to 8 hops,
        //    or dedicated `Upstream`) bypass Fake-IP while still suppressing HTTPS/SVCB/ANY.
        if self.host_matcher.find(&domain).is_some() {
            return self
                .answer_host_rule(&query, packet, &question.name, &domain, qtype)
                .await;
        }

        // 4. Always synthesize instant NOERROR NODATA for HTTPS (65), SVCB (64), and ANY (255),
        //    including always-real-ip domains, blocking ipv4hint/ipv6hint, h3, and ANY bypasses.
        if matches!(
            qtype,
            RecordType::Https | RecordType::Svcb | RecordType::Other(QTYPE_ANY)
        ) {
            return DnsMessage::build_response_for(&query, ResponseCode::NoError, Vec::new())
                .encode();
        }

        // 5. always-real-ip domains (and single-label hostnames when exclude-simple-hostnames is
        //    enabled) resolve via Tier-1 direct DNS (with AAAA -> NODATA when ipv6_vif is false).
        let bypass_simple = self.exclude_simple_hostnames && !domain.contains('.');
        if bypass_simple || self.always_real_ip.find(&domain).is_some() {
            if qtype == RecordType::Aaaa && !self.ipv6_vif {
                return DnsMessage::build_response_for(&query, ResponseCode::NoError, Vec::new())
                    .encode();
            }
            return self
                .forward_to_upstream(&query, packet, self.tier1_upstream.as_deref(), true, false)
                .await;
        }

        // 6. Fake-IP domains: synthesize A (and AAAA when ipv6_vif is enabled) from one shared
        //    slot; forward non-A/AAAA QTYPEs exclusively via Tier-2 (never Tier-1!) and strip any
        //    real A/AAAA glue records from upstream responses.
        match qtype {
            RecordType::A => {
                let pair = self.pool.allocate(&domain);
                let answer = DnsRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    rclass: CLASS_IN,
                    ttl: FAKE_IP_TTL,
                    rdata: DnsRdata::A(pair.v4),
                };
                DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![answer]).encode()
            }
            RecordType::Aaaa => {
                if !self.ipv6_vif {
                    return DnsMessage::build_response_for(
                        &query,
                        ResponseCode::NoError,
                        Vec::new(),
                    )
                    .encode();
                }
                let pair = self.pool.allocate(&domain);
                let answer = DnsRecord {
                    name: question.name.clone(),
                    rtype: RecordType::Aaaa,
                    rclass: CLASS_IN,
                    ttl: FAKE_IP_TTL,
                    rdata: DnsRdata::Aaaa(pair.v6),
                };
                DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![answer]).encode()
            }
            _ => {
                // Non-A/AAAA queries on Fake-IP domains must NEVER leak to Tier-1 domestic DoQ.
                // Forward only via Tier-2 when configured, or return instant NOERROR NODATA.
                self.forward_to_upstream(
                    &query,
                    packet,
                    self.tier2_upstream.as_deref(),
                    false,
                    true,
                )
                .await
            }
        }
    }

    async fn answer_host_rule(
        &self,
        query: &DnsMessage,
        raw_packet: &[u8],
        orig_qname: &str,
        initial_domain: &str,
        qtype: RecordType,
    ) -> Result<Vec<u8>, DnsWireError> {
        if matches!(
            qtype,
            RecordType::Https | RecordType::Svcb | RecordType::Other(QTYPE_ANY)
        ) {
            return DnsMessage::build_response_for(query, ResponseCode::NoError, Vec::new())
                .encode();
        }

        let mut current = initial_domain.to_owned();
        let mut current_owner = orig_qname.to_owned();
        let mut visited: Vec<String> = vec![current.clone()];
        let mut cnames: Vec<DnsRecord> = Vec::new();

        for _ in 0..=MAX_HOST_ALIAS_HOPS {
            let Some(host_idx) = self.host_matcher.find(&current) else {
                // Reached the end of an alias chain with no further `[Host]` rule: enforce canary
                // suppression, `pre-matching` REJECT, and Fake-IP isolation so foreign alias
                // targets never leak to Tier-1 domestic DNS (V001).
                if self.suppress_canaries && is_canary_domain(&current) {
                    debug!(domain = %current, "suppressed aliased DNS canary with NXDOMAIN");
                    return DnsMessage::build_response_for(
                        query,
                        ResponseCode::NxDomain,
                        Vec::new(),
                    )
                    .encode();
                }
                if let Some(hook) = &self.pre_match_reject
                    && hook(&current)
                {
                    debug!(domain = %current, "rejected aliased pre-matching domain with REFUSED");
                    return DnsMessage::build_response_for(
                        query,
                        ResponseCode::Refused,
                        Vec::new(),
                    )
                    .encode();
                }
                let bypass_fake_ip = (self.exclude_simple_hostnames && !current.contains('.'))
                    || self.always_real_ip.find(&current).is_some();
                if bypass_fake_ip {
                    return self
                        .answer_aliased_via_upstream(
                            query,
                            &current,
                            qtype,
                            self.tier1_upstream.as_deref(),
                            cnames,
                            false,
                        )
                        .await;
                }
                return match qtype {
                    RecordType::A => {
                        let pair = self.pool.allocate(&current);
                        let mut answers = cnames;
                        answers.push(DnsRecord {
                            name: current_owner.clone(),
                            rtype: RecordType::A,
                            rclass: CLASS_IN,
                            ttl: FAKE_IP_TTL,
                            rdata: DnsRdata::A(pair.v4),
                        });
                        DnsMessage::build_response_for(query, ResponseCode::NoError, answers)
                            .encode()
                    }
                    RecordType::Aaaa => {
                        if !self.ipv6_vif {
                            return DnsMessage::build_response_for(
                                query,
                                ResponseCode::NoError,
                                cnames,
                            )
                            .encode();
                        }
                        let pair = self.pool.allocate(&current);
                        let mut answers = cnames;
                        answers.push(DnsRecord {
                            name: current_owner.clone(),
                            rtype: RecordType::Aaaa,
                            rclass: CLASS_IN,
                            ttl: FAKE_IP_TTL,
                            rdata: DnsRdata::Aaaa(pair.v6),
                        });
                        DnsMessage::build_response_for(query, ResponseCode::NoError, answers)
                            .encode()
                    }
                    _ => {
                        // Non-A/AAAA queries on aliased Fake-IP targets must never leak to Tier-1.
                        if self.tier2_upstream.is_none() {
                            return DnsMessage::build_response_for(
                                query,
                                ResponseCode::NoError,
                                cnames,
                            )
                            .encode();
                        }
                        self.answer_aliased_via_upstream(
                            query,
                            &current,
                            qtype,
                            self.tier2_upstream.as_deref(),
                            cnames,
                            true,
                        )
                        .await
                    }
                };
            };
            match &self.host_targets[host_idx] {
                HostRuleTarget::Ips(ips) => {
                    let mut answers = cnames;
                    answers.extend(self.build_static_ip_records(&current_owner, qtype, ips));
                    return DnsMessage::build_response_for(query, ResponseCode::NoError, answers)
                        .encode();
                }
                HostRuleTarget::Upstream(upstream) => {
                    if qtype == RecordType::Aaaa && !self.ipv6_vif {
                        return DnsMessage::build_response_for(
                            query,
                            ResponseCode::NoError,
                            cnames,
                        )
                        .encode();
                    }
                    if cnames.is_empty() {
                        return self
                            .forward_to_upstream(
                                query,
                                raw_packet,
                                Some(upstream.as_ref()),
                                true,
                                false,
                            )
                            .await;
                    }
                    return self
                        .answer_aliased_via_upstream(
                            query,
                            &current,
                            qtype,
                            Some(upstream.as_ref()),
                            cnames,
                            false,
                        )
                        .await;
                }
                HostRuleTarget::Alias(target_raw) => {
                    let next = normalize_domain_name(target_raw);
                    if next.is_empty()
                        || cnames.len() >= MAX_HOST_ALIAS_HOPS
                        || visited.iter().any(|seen| seen == &next)
                    {
                        return DnsMessage::build_response_for(
                            query,
                            ResponseCode::ServFail,
                            Vec::new(),
                        )
                        .encode();
                    }
                    cnames.push(DnsRecord {
                        name: current_owner.clone(),
                        rtype: RecordType::Cname,
                        rclass: CLASS_IN,
                        ttl: STATIC_HOST_TTL,
                        rdata: DnsRdata::Cname(next.clone()),
                    });
                    if qtype == RecordType::Cname {
                        return DnsMessage::build_response_for(
                            query,
                            ResponseCode::NoError,
                            cnames,
                        )
                        .encode();
                    }
                    visited.push(next.clone());
                    current_owner = next.clone();
                    current = next;
                }
            }
        }

        DnsMessage::build_response_for(query, ResponseCode::ServFail, Vec::new()).encode()
    }

    async fn answer_aliased_via_upstream(
        &self,
        orig_query: &DnsMessage,
        target_domain: &str,
        qtype: RecordType,
        upstream: Option<&dyn DnsUpstream>,
        mut cnames: Vec<DnsRecord>,
        strip_ip_records: bool,
    ) -> Result<Vec<u8>, DnsWireError> {
        if qtype == RecordType::Aaaa && !self.ipv6_vif {
            return DnsMessage::build_response_for(orig_query, ResponseCode::NoError, cnames)
                .encode();
        }
        let Some(upstream) = upstream else {
            return DnsMessage::build_response_for(orig_query, ResponseCode::ServFail, Vec::new())
                .encode();
        };
        let sub_query = DnsMessage::build_query(orig_query.header.id, target_domain, qtype)?;
        let sub_wire = sub_query.encode()?;
        match upstream.exchange_with_server(&sub_wire).await {
            Ok((resp_wire, server)) => {
                let mut parsed = DnsMessage::parse(&resp_wire)?;
                if !parsed.header.qr {
                    return DnsMessage::build_response_for(
                        orig_query,
                        ResponseCode::ServFail,
                        Vec::new(),
                    )
                    .encode();
                }
                sanitize_upstream_records(&mut parsed, self.ipv6_vif, strip_ip_records);
                if !strip_ip_records {
                    self.record_port53_upstream_cache(target_domain, qtype, &parsed, server);
                }
                cnames.extend(parsed.answers);
                DnsMessage::build_response_for(orig_query, parsed.header.rcode, cnames).encode()
            }
            Err(err) => {
                warn!(error = %err, target = %target_domain, "aliased upstream DNS exchange failed");
                DnsMessage::build_response_for(orig_query, ResponseCode::ServFail, Vec::new())
                    .encode()
            }
        }
    }

    fn build_static_ip_records(
        &self,
        owner: &str,
        qtype: RecordType,
        ips: &[IpAddr],
    ) -> Vec<DnsRecord> {
        match qtype {
            RecordType::A => ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(DnsRecord {
                        name: owner.to_owned(),
                        rtype: RecordType::A,
                        rclass: CLASS_IN,
                        ttl: STATIC_HOST_TTL,
                        rdata: DnsRdata::A(*v4),
                    }),
                    IpAddr::V6(_) => None,
                })
                .collect(),
            RecordType::Aaaa if self.ipv6_vif => ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V6(v6) => Some(DnsRecord {
                        name: owner.to_owned(),
                        rtype: RecordType::Aaaa,
                        rclass: CLASS_IN,
                        ttl: STATIC_HOST_TTL,
                        rdata: DnsRdata::Aaaa(*v6),
                    }),
                    IpAddr::V4(_) => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn record_port53_upstream_cache(
        &self,
        domain: &str,
        qtype: RecordType,
        parsed: &DnsMessage,
        server: String,
    ) {
        if !matches!(qtype, RecordType::A | RecordType::Aaaa)
            || parsed.header.rcode != ResponseCode::NoError
        {
            return;
        }
        let mut ips = Vec::new();
        let mut min_ttl_secs: Option<u32> = None;
        for rr in &parsed.answers {
            if rr.rclass != CLASS_IN {
                continue;
            }
            let ip = match (qtype, &rr.rdata) {
                (RecordType::A, DnsRdata::A(v4)) => Some(IpAddr::V4(*v4)),
                (RecordType::Aaaa, DnsRdata::Aaaa(v6)) => Some(IpAddr::V6(*v6)),
                _ => None,
            };
            if let Some(addr) = ip {
                ips.push(addr);
                min_ttl_secs = Some(min_ttl_secs.map_or(rr.ttl, |cur| cur.min(rr.ttl)));
            }
        }
        if ips.is_empty() {
            return;
        }
        let norm_domain = normalize_domain_name(domain);
        if norm_domain.is_empty() {
            return;
        }
        let ttl = Duration::from_secs(u64::from(min_ttl_secs.unwrap_or(60)))
            .clamp(MIN_UPSTREAM_CACHE_TTL, MAX_UPSTREAM_CACHE_TTL);
        self.upstream_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                DnsTier::DirectTier1,
                norm_domain,
                qtype,
                ips,
                server,
                ttl,
                Instant::now(),
            );
    }

    async fn forward_to_upstream(
        &self,
        query: &DnsMessage,
        raw_packet: &[u8],
        upstream: Option<&dyn DnsUpstream>,
        servfail_when_unconfigured: bool,
        strip_ip_records: bool,
    ) -> Result<Vec<u8>, DnsWireError> {
        let Some(upstream) = upstream else {
            let rcode = if servfail_when_unconfigured {
                ResponseCode::ServFail
            } else {
                ResponseCode::NoError
            };
            return DnsMessage::build_response_for(query, rcode, Vec::new()).encode();
        };
        match upstream.exchange_with_server(raw_packet).await {
            Ok((resp, server)) => {
                let mut parsed = DnsMessage::parse(&resp)?;
                if !parsed.header.qr {
                    warn!("upstream returned DNS query (QR=0) instead of response");
                    return DnsMessage::build_response_for(
                        query,
                        ResponseCode::ServFail,
                        Vec::new(),
                    )
                    .encode();
                }
                // Strip HTTPS/SVCB unconditionally, AAAA when ipv6_vif is false, and all A/AAAA
                // glue records on Fake-IP non-A/AAAA queries so real IPs never leak to clients.
                sanitize_upstream_records(&mut parsed, self.ipv6_vif, strip_ip_records);
                if !strip_ip_records && let Some(question) = query.questions.first() {
                    self.record_port53_upstream_cache(
                        &question.name,
                        question.qtype,
                        &parsed,
                        server,
                    );
                }
                parsed.header.id = query.header.id;
                parsed.encode()
            }
            Err(err) => {
                warn!(error = %err, "upstream DNS exchange failed");
                DnsMessage::build_response_for(query, ResponseCode::ServFail, Vec::new()).encode()
            }
        }
    }

    async fn query_ips_with_ttl(
        upstream: &dyn DnsUpstream,
        domain: &str,
        qtype: RecordType,
    ) -> Result<(Vec<IpAddr>, Duration, String), DnsResolveError> {
        let query = DnsMessage::build_query(0, domain, qtype)
            .map_err(|err| DnsResolveError::Transport(err.to_string()))?;
        let wire = query
            .encode()
            .map_err(|err| DnsResolveError::Transport(err.to_string()))?;
        let (resp_wire, server) = upstream.exchange_with_server(&wire).await?;
        let resp = DnsMessage::parse(&resp_wire)
            .map_err(|err| DnsResolveError::Transport(err.to_string()))?;
        if resp.header.rcode == ResponseCode::NxDomain {
            return Ok((Vec::new(), NEGATIVE_UPSTREAM_CACHE_TTL, server));
        }
        if resp.header.rcode != ResponseCode::NoError {
            return Err(DnsResolveError::Transport(format!(
                "upstream returned RCODE {:?}",
                resp.header.rcode
            )));
        }

        let mut ips = Vec::new();
        let mut min_ttl_secs: Option<u32> = None;
        for rr in &resp.answers {
            if rr.rclass != CLASS_IN {
                continue;
            }
            let ip = match rr.rdata {
                DnsRdata::A(v4) => Some(IpAddr::V4(v4)),
                DnsRdata::Aaaa(v6) => Some(IpAddr::V6(v6)),
                _ => None,
            };
            if let Some(addr) = ip {
                ips.push(addr);
                min_ttl_secs = Some(min_ttl_secs.map_or(rr.ttl, |cur| cur.min(rr.ttl)));
            }
        }
        if ips.is_empty() {
            return Ok((Vec::new(), NEGATIVE_UPSTREAM_CACHE_TTL, server));
        }
        let ttl = Duration::from_secs(u64::from(min_ttl_secs.unwrap_or(60)))
            .clamp(MIN_UPSTREAM_CACHE_TTL, MAX_UPSTREAM_CACHE_TTL);
        Ok((ips, ttl, server))
    }

    async fn resolve_qtype_cached(
        &self,
        tier: DnsTier,
        upstream: &dyn DnsUpstream,
        domain: &str,
        qtype: RecordType,
        use_cache: bool,
    ) -> Result<Vec<IpAddr>, DnsResolveError> {
        if !use_cache {
            let (ips, _ttl, _server) = Self::query_ips_with_ttl(upstream, domain, qtype).await?;
            return Ok(ips);
        }

        // Drop guard guarantees in-flight waiters are always woken even if the leader task is
        // cancelled or panics before completing the upstream query.
        struct SingleFlightGuard<'a> {
            in_flight: &'a Mutex<HashMap<UpstreamCacheKey, watch::Receiver<SingleFlightState>>>,
            key: UpstreamCacheKey,
            tx: Option<watch::Sender<SingleFlightState>>,
        }

        impl SingleFlightGuard<'_> {
            fn complete(mut self, outcome: Result<Vec<IpAddr>, ClonedResolveError>) {
                self.in_flight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&self.key);
                if let Some(tx) = self.tx.take() {
                    let _ = tx.send(SingleFlightState::Ready(outcome));
                }
            }
        }

        impl Drop for SingleFlightGuard<'_> {
            fn drop(&mut self) {
                if let Some(tx) = self.tx.take() {
                    self.in_flight
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&self.key);
                    let _ = tx.send(SingleFlightState::LeaderCancelled);
                }
            }
        }

        loop {
            if let Some(ips) = self
                .upstream_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(tier, domain, qtype, Instant::now())
            {
                return Ok(ips);
            }

            let wait_or_lead = {
                let mut in_flight = self
                    .in_flight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let lookup = UpstreamCacheKeyRef {
                    tier,
                    domain,
                    qtype,
                };
                let lookup_key: &dyn UpstreamCacheKeyLike = &lookup;
                if let Some(rx) = in_flight.get(lookup_key) {
                    Err(rx.clone())
                } else {
                    // Re-check cache under `in_flight` lock so a leader that just finished and
                    // populated the cache before removing its in-flight entry is never missed.
                    if let Some(ips) = self
                        .upstream_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(tier, domain, qtype, Instant::now())
                    {
                        return Ok(ips);
                    }
                    let key = UpstreamCacheKey {
                        tier,
                        domain: domain.to_owned(),
                        qtype,
                    };
                    let (tx, rx) = watch::channel(SingleFlightState::Pending);
                    in_flight.insert(key.clone(), rx);
                    Ok(SingleFlightGuard {
                        in_flight: &self.in_flight,
                        key,
                        tx: Some(tx),
                    })
                }
            };

            match wait_or_lead {
                Err(mut rx) => {
                    let _ = rx
                        .wait_for(|state| !matches!(state, SingleFlightState::Pending))
                        .await;
                    let final_state = rx.borrow().clone();
                    match final_state {
                        SingleFlightState::Ready(Ok(ips)) => return Ok(ips),
                        SingleFlightState::Ready(Err(err)) => return Err(err.into_err()),
                        SingleFlightState::LeaderCancelled | SingleFlightState::Pending => {}
                    }
                }
                Ok(guard) => match Self::query_ips_with_ttl(upstream, domain, qtype).await {
                    Ok((ips, ttl, server)) => {
                        self.upstream_cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(
                                tier,
                                domain.to_owned(),
                                qtype,
                                ips.clone(),
                                server,
                                ttl,
                                Instant::now(),
                            );
                        guard.complete(Ok(ips.clone()));
                        return Ok(ips);
                    }
                    Err(err) => {
                        guard.complete(Err(ClonedResolveError::from_ref(&err)));
                        return Err(err);
                    }
                },
            }
        }
    }
}

impl DnsResolver for DnsEngine {
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>> {
        Box::pin(async move {
            let normalized = normalize_domain_name(domain);
            if normalized.is_empty() {
                return Err(DnsResolveError::Empty);
            }

            let mut query_domain = normalized;
            let mut override_upstream: Option<Arc<dyn DnsUpstream>> = None;

            if tier == DnsTier::DirectTier1 && self.host_matcher.find(&query_domain).is_some() {
                let mut visited = vec![query_domain.clone()];
                for _ in 0..=MAX_HOST_ALIAS_HOPS {
                    let Some(host_idx) = self.host_matcher.find(&query_domain) else {
                        break;
                    };
                    match &self.host_targets[host_idx] {
                        HostRuleTarget::Ips(ips) => {
                            let filtered: Vec<IpAddr> = ips
                                .iter()
                                .copied()
                                .filter(|ip| self.ipv6 || ip.is_ipv4())
                                .collect();
                            return if filtered.is_empty() {
                                Err(DnsResolveError::Empty)
                            } else {
                                Ok(filtered)
                            };
                        }
                        HostRuleTarget::Upstream(up) => {
                            override_upstream = Some(Arc::clone(up));
                            break;
                        }
                        HostRuleTarget::Alias(target_raw) => {
                            let next = normalize_domain_name(target_raw);
                            if next.is_empty()
                                || visited.len() > MAX_HOST_ALIAS_HOPS
                                || visited.iter().any(|seen| seen == &next)
                            {
                                return Err(DnsResolveError::Transport(
                                    "cyclic or overly deep [Host] alias chain".into(),
                                ));
                            }
                            visited.push(next.clone());
                            query_domain = next;
                        }
                    }
                }
            }

            // Tier separation is absolute: RuleTier2 never falls back to DirectTier1 (V001).
            let upstream: &dyn DnsUpstream = if let Some(ref up) = override_upstream {
                up.as_ref()
            } else {
                match tier {
                    DnsTier::DirectTier1 => self.tier1_upstream.as_deref(),
                    DnsTier::RuleTier2 => self.tier2_upstream.as_deref(),
                }
                .ok_or(DnsResolveError::Disabled)?
            };

            let use_cache = override_upstream.is_none();
            if !self.ipv6 {
                let ips = self
                    .resolve_qtype_cached(tier, upstream, &query_domain, RecordType::A, use_cache)
                    .await?;
                return if ips.is_empty() {
                    Err(DnsResolveError::Empty)
                } else {
                    Ok(ips)
                };
            }

            let (v4_res, v6_res) = tokio::join!(
                self.resolve_qtype_cached(tier, upstream, &query_domain, RecordType::A, use_cache),
                self.resolve_qtype_cached(
                    tier,
                    upstream,
                    &query_domain,
                    RecordType::Aaaa,
                    use_cache
                ),
            );
            let mut ips = Vec::new();
            let mut first_err: Option<DnsResolveError> = None;
            match v4_res {
                Ok(mut v4s) => ips.append(&mut v4s),
                Err(err) => first_err = Some(err),
            }
            match v6_res {
                Ok(mut v6s) => ips.append(&mut v6s),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            if !ips.is_empty() {
                Ok(ips)
            } else if let Some(err) = first_err {
                Err(err)
            } else {
                Err(DnsResolveError::Empty)
            }
        })
    }

    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.pool.lookup_ip(ip)
    }
}

/// Returns `true` for RFC 9462 DDR (`_dns.resolver.arpa`, `*.resolver.arpa`), Firefox DoH canary
/// (`use-application-dns.net`), and Apple Private Relay canaries (`mask.icloud.com`,
/// `mask-h2.icloud.com`) (V001).
#[must_use]
pub fn is_canary_domain(normalized_domain: &str) -> bool {
    normalized_domain == "resolver.arpa"
        || normalized_domain.ends_with(".resolver.arpa")
        || normalized_domain == "use-application-dns.net"
        || normalized_domain.ends_with(".use-application-dns.net")
        || normalized_domain == "mask.icloud.com"
        || normalized_domain == "mask-h2.icloud.com"
}

fn sanitize_upstream_records(msg: &mut DnsMessage, ipv6_vif: bool, strip_ip_records: bool) {
    let keep = |rr: &DnsRecord| -> bool {
        match rr.rtype {
            RecordType::Https | RecordType::Svcb => false,
            RecordType::Aaaa if !ipv6_vif || strip_ip_records => false,
            RecordType::A if strip_ip_records => false,
            _ => true,
        }
    };
    msg.answers.retain(keep);
    msg.authorities.retain(keep);
    msg.additionals.retain(keep);
}

/// Serves DNS queries over a UDP socket until `shutdown` transitions to `true`, bounding in-flight
/// tasks to [`MAX_CONCURRENT_DNS_SERVE`].
pub async fn serve_udp_socket(
    engine: Arc<DnsEngine>,
    socket: Arc<UdpSocket>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_SERVE));
    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let (len, peer) = recv?;
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    debug!(%peer, "dropped UDP DNS query: concurrency ceiling reached");
                    continue;
                };
                let query_bytes = buf[..len].to_vec();
                let engine = engine.clone();
                let socket = socket.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match engine.handle_dns_query(&query_bytes).await {
                        Ok(resp) => {
                            if let Err(err) = socket.send_to(&resp, peer).await {
                                debug!(%peer, error = %err, "failed to send UDP DNS response");
                            }
                        }
                        Err(err) => {
                            debug!(%peer, error = %err, "dropped malformed or non-query UDP DNS packet");
                        }
                    }
                });
            }
        }
    }
}

/// Serves RFC 1035 Section 4.2.2 length-prefixed DNS queries over a TCP listener until `shutdown`
/// transitions to `true`, bounding concurrent client handlers to [`MAX_CONCURRENT_DNS_SERVE`].
pub async fn serve_tcp_listener(
    engine: Arc<DnsEngine>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_SERVE));
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let permit = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            acquired = semaphore.clone().acquire_owned() => {
                match acquired {
                    Ok(permit) => permit,
                    Err(_) => return Ok(()),
                }
            }
        };
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted?;
                let engine = engine.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_tcp_dns_conn(engine, stream).await {
                        debug!(%peer, error = %err, "TCP DNS connection ended");
                    }
                });
            }
        }
    }
}

async fn handle_tcp_dns_conn(engine: Arc<DnsEngine>, mut stream: TcpStream) -> io::Result<()> {
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_CLIENT_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(err)) => return Err(err),
            Err(_) => return Ok(()),
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 || msg_len > MAX_DNS_MESSAGE_BYTES {
            return Ok(());
        }
        let mut query_buf = vec![0u8; msg_len];
        timeout(TCP_CLIENT_IDLE_TIMEOUT, stream.read_exact(&mut query_buf))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "TCP DNS query read timed out")
            })??;

        let resp = match engine.handle_dns_query(&query_buf).await {
            Ok(resp) => resp,
            Err(_) => return Ok(()),
        };
        let Ok(resp_len) = u16::try_from(resp.len()) else {
            return Ok(());
        };
        stream.write_all(&resp_len.to_be_bytes()).await?;
        stream.write_all(&resp).await?;
        stream.flush().await?;
    }
}
