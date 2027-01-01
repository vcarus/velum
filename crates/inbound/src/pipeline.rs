//! Unified inbound routing pipeline: address canonicalization, Fake-IP reverse lookup, bounded
//! TCP/QUIC sniffing, two-phase rule evaluation, `block-quic` / UDP fallback enforcement, dial
//! orchestration, and cancellable bidirectional relaying (V001).

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use velum_core_types::{
    DialError, DnsResolver, DomainSource, InboundSource, OutboundDialer, ProxyDatagram,
    ProxyStream, SessionMeta, TargetAddr, TargetHost, TransportProtocol,
};
use velum_dns_fakeip::is_fake_ip;
use velum_rule_engine::{RouterEngine, RuleAction, RuleDecision};
use velum_sniff::{
    DEFAULT_SNIFF_TIMEOUT, QuicInitialSniffer, SniffVerdict, sniff_tcp_bytes, sniff_tcp_stream,
};

use crate::tracker::{FlowHandle, FlowInit, FlowTracker};

/// Buffer size per direction in bidirectional TCP relays.
const TCP_RELAY_BUF_BYTES: usize = 16 * 1024;

/// QUIC UDP/443 blocking policy enforced by [`InboundRouter`] (`[General]` `block-quic`, V001).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum BlockQuicMode {
    /// Allow QUIC UDP/443 traffic across all policies.
    #[default]
    Off,
    /// Block QUIC UDP/443 traffic matching proxied policies while allowing `DIRECT`.
    On,
    /// Block QUIC UDP/443 traffic across all policies including `DIRECT`.
    All,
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

impl LocalHostOverrides {
    /// Rewrites `target` if its host is a domain matching a configured `[Host]` IP or alias entry,
    /// following up to 8 alias hops safely without cycles.
    #[must_use]
    pub fn rewrite_target(&self, target: &TargetAddr) -> TargetAddr {
        let TargetHost::Domain(orig) = &target.host else {
            return target.clone();
        };
        let mut current = orig.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut visited = vec![current.clone()];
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
                ProxyHostTarget::Alias(next_raw) => {
                    let next = next_raw.trim().trim_end_matches('.').to_ascii_lowercase();
                    if next.is_empty() || visited.iter().any(|s| s == &next) {
                        break;
                    }
                    visited.push(next.clone());
                    current = next;
                    rewritten = true;
                }
            }
        }

        if rewritten {
            TargetAddr::from_domain(current, target.port)
        } else {
            target.clone()
        }
    }

    fn find_match(&self, domain_lower: &str) -> Option<&ProxyHostTarget> {
        for (pattern, target) in &self.entries {
            if host_pattern_matches(pattern, domain_lower) {
                return Some(target);
            }
        }
        None
    }
}

fn host_pattern_matches(pattern: &str, domain_lower: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed == "*" {
        return true;
    }
    let norm = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if let Some(suffix) = norm.strip_prefix("+.").or_else(|| norm.strip_prefix('.')) {
        domain_lower == suffix
            || (domain_lower.len() > suffix.len()
                && domain_lower.ends_with(suffix)
                && domain_lower.as_bytes()[domain_lower.len() - suffix.len() - 1] == b'.')
    } else if let Some(suffix) = norm.strip_prefix("*.") {
        domain_lower.len() > suffix.len()
            && domain_lower.ends_with(suffix)
            && domain_lower.as_bytes()[domain_lower.len() - suffix.len() - 1] == b'.'
    } else {
        domain_lower == norm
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

/// Shared inbound router unifying HTTP, SOCKS5, Telegram MTProto, and TUN traffic (V001).
pub struct InboundRouter {
    rules: Arc<RouterEngine>,
    dns: Arc<dyn DnsResolver>,
    policies: Arc<dyn PolicyLookup>,
    tracker: Arc<FlowTracker>,
    process_lookup: Option<ProcessLookupFn>,
    config: RouterConfig,
    local_host_overrides: Option<Arc<LocalHostOverrides>>,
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
        Self {
            rules,
            dns,
            policies,
            tracker,
            process_lookup,
            config,
            local_host_overrides: None,
            shutdown_tx,
            shutdown_rx,
        }
    }

    /// Attaches `[Host]` overrides applied to non-`DIRECT` domain dials when
    /// `use-local-host-item-for-proxy = true`.
    #[must_use]
    pub fn with_local_host_overrides(mut self, overrides: Option<Arc<LocalHostOverrides>>) -> Self {
        self.local_host_overrides = overrides;
        self
    }

    /// Returns the active `[Host]` proxy overrides, if `use-local-host-item-for-proxy = true`.
    #[must_use]
    pub fn local_host_overrides(&self) -> Option<&LocalHostOverrides> {
        self.local_host_overrides.as_deref()
    }

    /// Returns the shared [`FlowTracker`] tracking all active and recently closed flows.
    #[must_use]
    pub fn tracker(&self) -> &Arc<FlowTracker> {
        &self.tracker
    }

    /// Returns the active [`RouterConfig`].
    #[must_use]
    pub const fn config(&self) -> RouterConfig {
        self.config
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
        let (mut resolved_target, mut resolved_source) =
            self.canonicalize_target(target, domain_source);

        // On real-IP flows with buffered first-flight bytes, recover TLS SNI or HTTP Host before
        // evaluating domain rules without consuming or altering the early payload.
        if self.config.enable_sniff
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

        let mut decision = self
            .rules
            .evaluate(&meta, inbound_port, self.dns.as_ref())
            .await;

        if self.config.exclude_simple_hostnames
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

        let is_direct = matches!(decision.action, RuleAction::Direct);
        let dial_target = if !is_direct && let Some(overrides) = &self.local_host_overrides {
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
        let (mut resolved_target, mut resolved_source) =
            self.canonicalize_target(target, domain_source);

        // Inspect first UDP datagram for QUIC v1/v2 Initial SNI whenever destination is a real IP.
        if self.config.enable_sniff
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

        let mut decision = self
            .rules
            .evaluate(&meta, inbound_port, self.dns.as_ref())
            .await;

        if self.config.exclude_simple_hostnames
            && is_simple_hostname_target(&meta.target.host)
            && is_final_fallback_decision(&decision)
        {
            decision.action = RuleAction::Direct;
        }

        let is_quic =
            meta.domain_source == Some(DomainSource::SniffQuicSni) || meta.target.port == 443;
        let is_direct_action = matches!(decision.action, RuleAction::Direct);

        if is_quic && should_block_quic(self.config.block_quic, is_direct_action) {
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
        let mut effective_direct = is_direct_action;

        if !supports_udp {
            if self.config.udp_unsupported_reject {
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

        let dial_target = if !effective_direct && let Some(overrides) = &self.local_host_overrides {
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

        if self.config.enable_sniff && resolved_target.host.as_ip().is_some() {
            let (sniffed, buffered) =
                sniff_tcp_stream(&mut stream, self.config.sniff_timeout).await?;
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
/// clean TCP half-close propagation, and instant cancellation on `cancel_rx` or `shutdown_rx`.
pub async fn relay_bidirectional<C, O>(
    client: C,
    outbound: O,
    handle: &FlowHandle,
    mut cancel_rx: watch::Receiver<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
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

    let c2o = async {
        let mut buf = vec![0u8; TCP_RELAY_BUF_BYTES];
        loop {
            let n = client_r.read(&mut buf).await?;
            if n == 0 {
                let _ = outbound_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            outbound_w.write_all(&buf[..n]).await?;
            handle.add_tx(u64::try_from(n).unwrap_or(u64::MAX));
        }
    };

    let o2c = async {
        let mut buf = vec![0u8; TCP_RELAY_BUF_BYTES];
        loop {
            let n = outbound_r.read(&mut buf).await?;
            if n == 0 {
                let _ = client_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            client_w.write_all(&buf[..n]).await?;
            handle.add_rx(u64::try_from(n).unwrap_or(u64::MAX));
        }
    };

    let relay = async {
        let (r1, r2) = tokio::join!(c2o, o2c);
        r1.and(r2)
    };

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

const fn should_block_quic(mode: BlockQuicMode, is_direct: bool) -> bool {
    match mode {
        BlockQuicMode::Off => false,
        BlockQuicMode::On => !is_direct,
        BlockQuicMode::All => true,
    }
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
