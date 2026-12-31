//! Airtight two-tier DNS router, Fake-IP responder, canary suppressor, and port-53 UDP/TCP
//! server helpers (V001).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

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

/// Maximum UDP DNS payload buffer size accepted on the local port-53 listener (EDNS0-capable).
const UDP_RECV_BUF_SIZE: usize = 4096;

/// Idle timeout per local port-53 TCP client connection.
const TCP_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent in-flight UDP queries or TCP connections served per port-53 listener.
pub const MAX_CONCURRENT_DNS_SERVE: usize = 256;

/// DNS meta-QTYPE codes intercepted locally to prevent Fake-IP or suppression bypasses.
const QTYPE_IXFR: u16 = 251;
const QTYPE_AXFR: u16 = 252;
const QTYPE_ANY: u16 = 255;

/// Hook invoked before Fake-IP allocation to reject `pre-matching` `REJECT` domains with `REFUSED`.
pub type PreMatchRejectFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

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
    /// Maximum domains retained in the shared Fake-IP LRU pool (default `65,536`).
    pub fake_ip_capacity: usize,
    /// Exact or wildcard (`*.apple.com`) domains bypassing Fake-IP and resolving real IPs via
    /// Tier-1 domestic/direct DNS.
    pub always_real_ip: Vec<String>,
    /// Static `[Host]` mappings (exact or wildcard `*.example.com` -> IPv4/IPv6 addresses).
    pub hosts: Vec<(String, Vec<IpAddr>)>,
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
            fake_ip_capacity: DEFAULT_FAKE_IP_CAPACITY,
            always_real_ip: Vec::new(),
            hosts: Vec::new(),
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
            .field("fake_ip_capacity", &self.fake_ip_capacity)
            .field("always_real_ip", &self.always_real_ip)
            .field("hosts_len", &self.hosts.len())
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
                self.exact.entry(suffix.to_owned()).or_insert(value_idx);
                self.wildcards.push((format!(".{suffix}"), value_idx));
            }
        } else if let Some(suffix) = norm.strip_prefix("*.") {
            if !suffix.is_empty() {
                self.wildcards.push((format!(".{suffix}"), value_idx));
            }
        } else {
            self.exact.insert(norm, value_idx);
        }
    }

    fn find(&self, normalized_domain: &str) -> Option<usize> {
        if let Some(&idx) = self.exact.get(normalized_domain) {
            return Some(idx);
        }
        for (dot_suffix, idx) in &self.wildcards {
            if normalized_domain.ends_with(dot_suffix.as_str()) {
                return Some(*idx);
            }
        }
        self.match_all
    }
}

/// Airtight two-tier DNS router implementing [`DnsResolver`] and local port-53 Fake-IP query
/// handling with zero Tier-1 leakage (V001).
pub struct DnsEngine {
    ipv6: bool,
    ipv6_vif: bool,
    suppress_canaries: bool,
    pool: FakeIpPool,
    always_real_ip: PatternMatcher,
    host_matcher: PatternMatcher,
    host_values: Vec<Vec<IpAddr>>,
    pre_match_reject: Option<PreMatchRejectFn>,
    tier1_upstream: Option<Arc<dyn DnsUpstream>>,
    tier2_upstream: Option<Arc<dyn DnsUpstream>>,
}

impl std::fmt::Debug for DnsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsEngine")
            .field("ipv6", &self.ipv6)
            .field("ipv6_vif", &self.ipv6_vif)
            .field("suppress_canaries", &self.suppress_canaries)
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
        let mut host_values = Vec::with_capacity(config.hosts.len());
        for (pattern, ips) in config.hosts {
            let idx = host_values.len();
            host_values.push(ips);
            host_matcher.insert(&pattern, idx);
        }
        Self {
            ipv6: config.ipv6,
            ipv6_vif: config.ipv6_vif,
            suppress_canaries: config.suppress_canaries,
            pool,
            always_real_ip,
            host_matcher,
            host_values,
            pre_match_reject: config.pre_match_reject,
            tier1_upstream: config.tier1_upstream,
            tier2_upstream: config.tier2_upstream,
        }
    }

    /// Returns a reference to the shared dual-stack [`FakeIpPool`].
    #[must_use]
    pub const fn pool(&self) -> &FakeIpPool {
        &self.pool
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

        // 3. Static [Host] entries answer A/AAAA directly (honoring ipv6_vif) and synthesize
        //    NODATA for HTTPS/SVCB/ANY or unsupported QTYPEs without leaking to upstream DNS.
        if let Some(host_idx) = self.host_matcher.find(&domain) {
            return self.answer_static_host(
                &query,
                &question.name,
                qtype,
                &self.host_values[host_idx],
            );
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

        // 5. always-real-ip domains resolve via Tier-1 direct DNS (with AAAA -> NODATA when
        //    ipv6_vif is false).
        if self.always_real_ip.find(&domain).is_some() {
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

    fn answer_static_host(
        &self,
        query: &DnsMessage,
        qname: &str,
        qtype: RecordType,
        ips: &[IpAddr],
    ) -> Result<Vec<u8>, DnsWireError> {
        let answers = match qtype {
            RecordType::A => ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(DnsRecord {
                        name: qname.to_owned(),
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
                        name: qname.to_owned(),
                        rtype: RecordType::Aaaa,
                        rclass: CLASS_IN,
                        ttl: STATIC_HOST_TTL,
                        rdata: DnsRdata::Aaaa(*v6),
                    }),
                    IpAddr::V4(_) => None,
                })
                .collect(),
            // HTTPS, SVCB, AAAA (with ipv6_vif = false), and other QTYPEs return NOERROR NODATA.
            _ => Vec::new(),
        };
        DnsMessage::build_response_for(query, ResponseCode::NoError, answers).encode()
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
        match upstream.exchange(raw_packet).await {
            Ok(resp) => {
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
                parsed.header.id = query.header.id;
                parsed.encode()
            }
            Err(err) => {
                warn!(error = %err, "upstream DNS exchange failed");
                DnsMessage::build_response_for(query, ResponseCode::ServFail, Vec::new()).encode()
            }
        }
    }

    async fn query_ips_on_upstream(
        upstream: &dyn DnsUpstream,
        domain: &str,
        qtype: RecordType,
    ) -> Result<Vec<IpAddr>, DnsResolveError> {
        let query = DnsMessage::build_query(0, domain, qtype)
            .map_err(|err| DnsResolveError::Transport(err.to_string()))?;
        let wire = query
            .encode()
            .map_err(|err| DnsResolveError::Transport(err.to_string()))?;
        let resp_wire = upstream.exchange(&wire).await?;
        let resp = DnsMessage::parse(&resp_wire)
            .map_err(|err| DnsResolveError::Transport(err.to_string()))?;
        if resp.header.rcode == ResponseCode::NxDomain {
            return Ok(Vec::new());
        }
        if resp.header.rcode != ResponseCode::NoError {
            return Err(DnsResolveError::Transport(format!(
                "upstream returned RCODE {:?}",
                resp.header.rcode
            )));
        }
        Ok(resp.extract_ips())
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

            if tier == DnsTier::DirectTier1
                && let Some(host_idx) = self.host_matcher.find(&normalized)
            {
                let ips: Vec<IpAddr> = self.host_values[host_idx]
                    .iter()
                    .copied()
                    .filter(|ip| self.ipv6 || ip.is_ipv4())
                    .collect();
                return if ips.is_empty() {
                    Err(DnsResolveError::Empty)
                } else {
                    Ok(ips)
                };
            }

            // Tier separation is absolute: RuleTier2 never falls back to DirectTier1 (V001).
            let upstream = match tier {
                DnsTier::DirectTier1 => self.tier1_upstream.as_deref(),
                DnsTier::RuleTier2 => self.tier2_upstream.as_deref(),
            }
            .ok_or(DnsResolveError::Disabled)?;

            if !self.ipv6 {
                let ips = Self::query_ips_on_upstream(upstream, &normalized, RecordType::A).await?;
                return if ips.is_empty() {
                    Err(DnsResolveError::Empty)
                } else {
                    Ok(ips)
                };
            }

            let (v4_res, v6_res) = tokio::join!(
                Self::query_ips_on_upstream(upstream, &normalized, RecordType::A),
                Self::query_ips_on_upstream(upstream, &normalized, RecordType::Aaaa),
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
