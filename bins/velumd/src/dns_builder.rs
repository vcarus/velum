//! Two-tier DNS upstream assembly (`dns-server` plain UDP/TCP + `encrypted-dns-server` direct
//! DoQ + `rule-dns-server` proxied DoQ/UDP), lock-free swappable [`DnsResolver`], and side-by-side
//! diagnostic `ProbeDns` runner (V001).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, warn};
use velum_config_surge::{GeneralConfig, HostEntry, HostValue};
use velum_control::DnsProbeResult;
use velum_core_types::{
    BoxFuture, DnsResolveError, DnsResolver, DnsTier, OutboundDialer, PacketBuf, TargetAddr,
    TargetHost,
};
use velum_dns_fakeip::{
    DEFAULT_DNS_TIMEOUT, DnsEngine, DnsEngineConfig, DnsMessage, DnsUpstream, DnsUpstreamError,
    DoqClient, PlainDnsUpstream, PreMatchRejectFn, RecordType, ResponseCode, TcpSocketBinder,
    UdpSocketBinder, is_fake_ip, rewrite_packet_id,
};
use velum_outbound::InterfaceIndexProvider;

/// Default port for RFC 9250 DNS over QUIC (`quic://`).
const DEFAULT_DOQ_PORT: u16 = 853;

/// Default port for plain UDP/TCP DNS.
const DEFAULT_PLAIN_DNS_PORT: u16 = 53;

/// Lock-free swappable [`DnsResolver`] handle shared by `DirectOutbound`, `VelumRouteResolver`,
/// and `InboundRouter` so hot reloads swap the underlying [`DnsEngine`] without rebuilding
/// unchanged dialers (V001).
pub struct SwappableDnsResolver {
    inner: ArcSwap<DnsEngine>,
}

impl SwappableDnsResolver {
    /// Wraps an initial [`DnsEngine`].
    #[must_use]
    pub fn new(engine: Arc<DnsEngine>) -> Self {
        Self {
            inner: ArcSwap::from(engine),
        }
    }

    /// Loads a cloned `Arc` to the active [`DnsEngine`].
    #[must_use]
    pub fn load(&self) -> Arc<DnsEngine> {
        self.inner.load_full()
    }

    /// Atomically replaces the active [`DnsEngine`].
    pub fn swap(&self, next: Arc<DnsEngine>) {
        self.inner.store(next);
    }
}

impl DnsResolver for SwappableDnsResolver {
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>> {
        let engine = self.load();
        Box::pin(async move { engine.resolve_ips(domain, tier).await })
    }

    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.load().lookup_fake_ip(ip)
    }
}

/// Ordered failover chain of [`DnsUpstream`] transports trying each upstream until one succeeds.
struct FallbackDnsUpstream {
    upstreams: Vec<Arc<dyn DnsUpstream>>,
}

impl FallbackDnsUpstream {
    fn from_vec(mut upstreams: Vec<Arc<dyn DnsUpstream>>) -> Option<Arc<dyn DnsUpstream>> {
        if upstreams.is_empty() {
            None
        } else if upstreams.len() == 1 {
            Some(upstreams.remove(0))
        } else {
            Some(Arc::new(Self { upstreams }))
        }
    }
}

impl DnsUpstream for FallbackDnsUpstream {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async move {
            let mut last_err = DnsUpstreamError::Config("no DNS upstreams configured".into());
            for upstream in &self.upstreams {
                match upstream.exchange(wire_query).await {
                    Ok(resp) => return Ok(resp),
                    Err(err) => {
                        debug!(error = %err, "DNS upstream attempt failed; trying fallback");
                        last_err = err;
                    }
                }
            }
            Err(last_err)
        })
    }
}

/// Lazy-bootstrapped direct DoQ upstream resolving a hostname DoQ server via plain bootstrap
/// `dns-server` on first use so offline daemon startup never stalls (V001).
struct BootstrappedDoqUpstream {
    host: String,
    port: u16,
    bootstrap: Option<Arc<dyn DnsUpstream>>,
    ipv6: bool,
    iface_provider: InterfaceIndexProvider,
    client: AsyncMutex<Option<Arc<DoqClient>>>,
}

impl BootstrappedDoqUpstream {
    fn new(
        host: String,
        port: u16,
        bootstrap: Option<Arc<dyn DnsUpstream>>,
        ipv6: bool,
        iface_provider: InterfaceIndexProvider,
    ) -> Self {
        Self {
            host,
            port,
            bootstrap,
            ipv6,
            iface_provider,
            client: AsyncMutex::new(None),
        }
    }

    async fn get_or_init(&self) -> Result<Arc<DoqClient>, DnsUpstreamError> {
        let mut guard = self.client.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }

        let ip = self.resolve_bootstrap_ip().await?;
        let binder = make_dns_udp_binder(ip, Arc::clone(&self.iface_provider));
        let client = Arc::new(
            DoqClient::new_direct(SocketAddr::new(ip, self.port), self.host.clone())?
                .with_udp_binder(binder),
        );
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }

    async fn resolve_bootstrap_ip(&self) -> Result<IpAddr, DnsUpstreamError> {
        if let Some(bootstrap) = &self.bootstrap {
            let q = DnsMessage::build_query(0x4242, &self.host, RecordType::A)
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
            let wire = q
                .encode()
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
            if let Ok(resp_wire) = bootstrap.exchange(&wire).await
                && let Ok(resp) = DnsMessage::parse(&resp_wire)
                && let Some(ip) = resp
                    .extract_ips()
                    .into_iter()
                    .find(|ip| ip.is_ipv4() && !is_fake_ip(*ip))
            {
                return Ok(ip);
            }
            if self.ipv6 {
                let q6 = DnsMessage::build_query(0x4243, &self.host, RecordType::Aaaa)
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
                let wire6 = q6
                    .encode()
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
                if let Ok(resp_wire) = bootstrap.exchange(&wire6).await
                    && let Ok(resp) = DnsMessage::parse(&resp_wire)
                    && let Some(ip) = resp
                        .extract_ips()
                        .into_iter()
                        .find(|ip| ip.is_ipv6() && !is_fake_ip(*ip))
                {
                    return Ok(ip);
                }
            }
        }

        // Fall back to system lookup for unchained DoQ bootstrap when no plain IP `dns-server`
        // responded, rejecting any synthetic Fake-IP returned by local resolvers to prevent loops.
        let mut addrs = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .map_err(|err| {
                DnsUpstreamError::Transport(format!("bootstrap lookup for {}: {err}", self.host))
            })?;
        addrs
            .find(|sa| (self.ipv6 || sa.is_ipv4()) && !is_fake_ip(sa.ip()))
            .map(|sa| sa.ip())
            .ok_or_else(|| {
                DnsUpstreamError::Transport(format!(
                    "bootstrap lookup returned no usable IP for {}",
                    self.host
                ))
            })
    }
}

impl DnsUpstream for BootstrappedDoqUpstream {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async move {
            let client = self.get_or_init().await?;
            client.exchange(wire_query).await
        })
    }
}

/// Proxied plain UDP DNS upstream carrying queries through an [`OutboundDialer`]'s `dial_udp`
/// without opening a direct OS UDP socket (for `udp://host:53` `rule-dns-server` entries, V001).
struct ProxiedUdpDnsUpstream {
    dialer: Arc<dyn OutboundDialer>,
    target: TargetAddr,
    timeout: Duration,
}

impl ProxiedUdpDnsUpstream {
    fn new(dialer: Arc<dyn OutboundDialer>, target: TargetAddr) -> Self {
        Self {
            dialer,
            target,
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl DnsUpstream for ProxiedUdpDnsUpstream {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async move {
            if wire_query.len() < 12 {
                return Err(DnsUpstreamError::Protocol("DNS query too short".into()));
            }
            let orig_id = u16::from_be_bytes([wire_query[0], wire_query[1]]);
            let dg = tokio::time::timeout(self.timeout, self.dialer.dial_udp(&self.target))
                .await
                .map_err(|_| DnsUpstreamError::Timeout)?
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
            tokio::time::timeout(
                self.timeout,
                dg.send(&self.target, PacketBuf::from_payload(wire_query)),
            )
            .await
            .map_err(|_| DnsUpstreamError::Timeout)?
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;

            let (_src, pkt) = tokio::time::timeout(self.timeout, dg.recv())
                .await
                .map_err(|_| DnsUpstreamError::Timeout)?
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
            let mut resp = pkt.payload().to_vec();
            rewrite_packet_id(&mut resp, orig_id)
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
            Ok(resp)
        })
    }
}

/// Constructed Tier-1 and Tier-2 DNS upstreams plus compiled [`DnsEngine`].
pub struct BuiltDnsStack {
    /// Compiled two-tier [`DnsEngine`].
    pub engine: Arc<DnsEngine>,
    /// Tier-1 direct/domestic upstream retained for `ProbeDns`.
    pub tier1_upstream: Option<Arc<dyn DnsUpstream>>,
    /// Tier-2 proxied rule-evaluation upstream retained for `ProbeDns`.
    pub tier2_upstream: Option<Arc<dyn DnsUpstream>>,
}

/// Builds a two-tier [`DnsEngine`] enforcing the Overlay vs Underlay IPv6 invariant (`ipv6 =
/// general.ipv6 || general.ipv6_vif` for `RuleTier2` AAAA support while `DirectOutbound` filters
/// Tier-1 underlay dials to `V4Only` when `general.ipv6 == false`, V001).
#[must_use]
pub fn build_dns_stack(
    general: &GeneralConfig,
    hosts: &[HostEntry],
    tier2_dialer: Option<Arc<dyn OutboundDialer>>,
    pre_match_reject: Option<PreMatchRejectFn>,
    iface_provider: InterfaceIndexProvider,
) -> BuiltDnsStack {
    let plain_bootstrap =
        build_plain_dns_upstreams(&general.dns_server, general.ipv6, &iface_provider);
    let tier1_upstream = build_tier1_upstream(
        &general.encrypted_dns_server,
        plain_bootstrap.clone(),
        general.ipv6,
        &iface_provider,
    );
    let tier2_upstream =
        tier2_dialer.and_then(|dialer| build_tier2_upstream(&general.rule_dns_server, dialer));

    let static_hosts: Vec<(String, Vec<IpAddr>)> = hosts
        .iter()
        .filter_map(|entry| match &entry.value {
            HostValue::Ips(ips) if !ips.is_empty() => Some((entry.host.clone(), ips.clone())),
            _ => None,
        })
        .collect();

    let cfg = DnsEngineConfig {
        // Allow RuleTier2 AAAA queries whenever either general.ipv6 or general.ipv6_vif is set;
        // DirectOutbound enforces V4Only on local underlay dials when general.ipv6 == false (V001).
        ipv6: general.ipv6 || general.ipv6_vif,
        ipv6_vif: general.ipv6_vif,
        suppress_canaries: true,
        fake_ip_capacity: velum_dns_fakeip::DEFAULT_FAKE_IP_CAPACITY,
        always_real_ip: general.always_real_ip.clone(),
        hosts: static_hosts,
        pre_match_reject,
        tier1_upstream: tier1_upstream.clone(),
        tier2_upstream: tier2_upstream.clone(),
    };

    BuiltDnsStack {
        engine: Arc::new(DnsEngine::new(cfg)),
        tier1_upstream,
        tier2_upstream,
    }
}

fn make_dns_udp_binder(
    server_ip: IpAddr,
    iface_provider: InterfaceIndexProvider,
) -> UdpSocketBinder {
    if server_ip.is_loopback() {
        return Arc::new(std::net::UdpSocket::bind);
    }
    Arc::new(move |bind_addr| {
        velum_platform_apple::bind_std_udp_socket(bind_addr, iface_provider())
    })
}

fn make_dns_tcp_binder(
    server_ip: IpAddr,
    iface_provider: InterfaceIndexProvider,
) -> TcpSocketBinder {
    let is_loopback = server_ip.is_loopback();
    Arc::new(move |server_addr| {
        let if_idx = if is_loopback { None } else { iface_provider() };
        velum_platform_apple::bind_tokio_tcp_socket(server_addr, if_idx)
    })
}

fn build_plain_dns_upstreams(
    entries: &[String],
    ipv6: bool,
    iface_provider: &InterfaceIndexProvider,
) -> Option<Arc<dyn DnsUpstream>> {
    let mut upstreams: Vec<Arc<dyn DnsUpstream>> = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("system") {
            continue;
        }
        let stripped = trimmed
            .strip_prefix("udp://")
            .or_else(|| trimmed.strip_prefix("dns://"))
            .unwrap_or(trimmed);
        if let Some(addr) = parse_socket_addr_with_default_port(stripped, DEFAULT_PLAIN_DNS_PORT) {
            if !ipv6 && addr.is_ipv6() {
                debug!(
                    entry = %trimmed,
                    "skipping IPv6 plain dns-server entry while ipv6 = false"
                );
                continue;
            }
            let udp_binder = make_dns_udp_binder(addr.ip(), Arc::clone(iface_provider));
            let tcp_binder = make_dns_tcp_binder(addr.ip(), Arc::clone(iface_provider));
            upstreams.push(Arc::new(
                PlainDnsUpstream::new(addr)
                    .with_udp_binder(udp_binder)
                    .with_tcp_binder(tcp_binder),
            ));
        } else {
            debug!(entry = %trimmed, "skipping non-IP dns-server entry");
        }
    }
    FallbackDnsUpstream::from_vec(upstreams)
}

fn build_tier1_upstream(
    encrypted_entries: &[String],
    plain_bootstrap: Option<Arc<dyn DnsUpstream>>,
    ipv6: bool,
    iface_provider: &InterfaceIndexProvider,
) -> Option<Arc<dyn DnsUpstream>> {
    let mut upstreams: Vec<Arc<dyn DnsUpstream>> = Vec::new();
    for raw in encrypted_entries {
        let trimmed = raw.trim();
        if let Some(rest) = strip_prefix_ci(trimmed, "quic://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            if let Some((host, port)) = split_host_port_default(authority, DEFAULT_DOQ_PORT) {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    if !ipv6 && ip.is_ipv6() {
                        debug!(
                            server = %trimmed,
                            "skipping IPv6 direct DoQ entry while ipv6 = false"
                        );
                        continue;
                    }
                    let binder = make_dns_udp_binder(ip, Arc::clone(iface_provider));
                    match DoqClient::new_direct(SocketAddr::new(ip, port), ip.to_string()) {
                        Ok(client) => upstreams.push(Arc::new(client.with_udp_binder(binder))),
                        Err(err) => {
                            warn!(server = %trimmed, error = %err, "failed to configure direct DoQ server");
                        }
                    }
                } else {
                    upstreams.push(Arc::new(BootstrappedDoqUpstream::new(
                        host,
                        port,
                        plain_bootstrap.clone(),
                        ipv6,
                        Arc::clone(iface_provider),
                    )));
                }
            }
        }
    }
    if let Some(plain) = plain_bootstrap {
        upstreams.push(plain);
    }
    FallbackDnsUpstream::from_vec(upstreams)
}

fn build_tier2_upstream(
    entries: &[String],
    dialer: Arc<dyn OutboundDialer>,
) -> Option<Arc<dyn DnsUpstream>> {
    let mut upstreams: Vec<Arc<dyn DnsUpstream>> = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = strip_prefix_ci(trimmed, "quic://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            if let Some((host, port)) = split_host_port_default(authority, DEFAULT_DOQ_PORT) {
                let target = if let Ok(ip) = host.parse::<IpAddr>() {
                    TargetAddr::new(TargetHost::from_ip(ip), port)
                } else {
                    TargetAddr::from_domain(host.clone(), port)
                };
                match DoqClient::new_proxied(Arc::clone(&dialer), target, host) {
                    Ok(client) => upstreams.push(Arc::new(client)),
                    Err(err) => {
                        warn!(server = %trimmed, error = %err, "failed to configure proxied Tier-2 DoQ server");
                    }
                }
            }
        } else {
            let rest = strip_prefix_ci(trimmed, "udp://").unwrap_or(trimmed);
            let authority = rest.split('/').next().unwrap_or(rest);
            if let Some((host, port)) = split_host_port_default(authority, DEFAULT_PLAIN_DNS_PORT) {
                let target = if let Ok(ip) = host.parse::<IpAddr>() {
                    TargetAddr::new(TargetHost::from_ip(ip), port)
                } else {
                    TargetAddr::from_domain(host, port)
                };
                upstreams.push(Arc::new(ProxiedUdpDnsUpstream::new(
                    Arc::clone(&dialer),
                    target,
                )));
            }
        }
    }
    FallbackDnsUpstream::from_vec(upstreams)
}

/// Runs a side-by-side Fake-IP, Tier-1 direct, and Tier-2 proxied DNS diagnostic probe for
/// `ControlRequest::ProbeDns` (V001).
pub async fn run_dns_probe(
    engine: &DnsEngine,
    tier1: Option<&dyn DnsUpstream>,
    tier2: Option<&dyn DnsUpstream>,
    domain: &str,
    record_type_str: &str,
) -> DnsProbeResult {
    let qtype = parse_record_type(record_type_str);
    let canonical_qtype = record_type_str.trim().to_ascii_uppercase();

    let query_wire = DnsMessage::build_query(0x1234, domain, qtype)
        .and_then(|msg| msg.encode())
        .ok();

    let fake_ip = if let Some(ref wire) = query_wire {
        match engine.handle_dns_query(wire).await {
            Ok(resp_wire) => DnsMessage::parse(&resp_wire)
                .ok()
                .and_then(|msg| msg.extract_ips().into_iter().next())
                .map(|ip| ip.to_string()),
            Err(_) => None,
        }
    } else {
        None
    };

    let (tier1_ips, tier1_rtt_ms, tier1_error) =
        probe_single_upstream(tier1, query_wire.as_deref()).await;
    let (tier2_ips, tier2_rtt_ms, tier2_error) =
        probe_single_upstream(tier2, query_wire.as_deref()).await;

    DnsProbeResult {
        domain: domain.to_owned(),
        record_type: canonical_qtype,
        fake_ip,
        tier1_ips,
        tier1_rtt_ms,
        tier1_error,
        tier2_ips,
        tier2_rtt_ms,
        tier2_error,
    }
}

async fn probe_single_upstream(
    upstream: Option<&dyn DnsUpstream>,
    wire: Option<&[u8]>,
) -> (Vec<String>, Option<u64>, Option<String>) {
    let Some(upstream) = upstream else {
        return (Vec::new(), None, Some("upstream not configured".to_owned()));
    };
    let Some(wire) = wire else {
        return (Vec::new(), None, Some("invalid domain name".to_owned()));
    };
    let started = Instant::now();
    match upstream.exchange(wire).await {
        Ok(resp_wire) => {
            let rtt = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match DnsMessage::parse(&resp_wire) {
                Ok(msg) if msg.header.rcode == ResponseCode::NoError => {
                    let ips = msg
                        .extract_ips()
                        .into_iter()
                        .map(|ip| ip.to_string())
                        .collect();
                    (ips, Some(rtt), None)
                }
                Ok(msg) => (
                    Vec::new(),
                    Some(rtt),
                    Some(format!("DNS RCODE {:?}", msg.header.rcode)),
                ),
                Err(err) => (Vec::new(), Some(rtt), Some(err.to_string())),
            }
        }
        Err(err) => (Vec::new(), None, Some(err.to_string())),
    }
}

fn parse_record_type(raw: &str) -> RecordType {
    match raw.trim().to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::Aaaa,
        "HTTPS" => RecordType::Https,
        "SVCB" => RecordType::Svcb,
        "CNAME" => RecordType::Cname,
        "TXT" => RecordType::Txt,
        "PTR" => RecordType::Ptr,
        "MX" => RecordType::Mx,
        "SRV" => RecordType::Srv,
        other => other
            .parse::<u16>()
            .map(RecordType::Other)
            .unwrap_or(RecordType::A),
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_socket_addr_with_default_port(raw: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = raw.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    None
}

fn split_host_port_default(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            after.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_s.parse::<u16>()
    {
        return Some((host.to_owned(), port));
    }
    Some((trimmed.to_owned(), default_port))
}
