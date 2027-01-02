//! Enhanced Mode `utun` bridge connecting [`velum_netstack_utun::NetstackEngine`] to
//! [`velum_inbound::InboundRouter`], [`crate::dns_builder::SwappableDnsResolver`],
//! [`velum_rule_engine::RouterEngine`], and the persistent [`HelperEngineClient`] session (V001).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use velum_config_surge::GeneralConfig;
use velum_control::LockdownState;
use velum_core_types::{
    BoxFuture, DialError, InboundSource, SessionMeta, TargetAddr, TargetHost, TransportProtocol,
};
use velum_inbound::{FlowInit, FlowTracker, InboundRouter, RouteError};
use velum_netstack_utun::{
    NetstackConfig, NetstackEngine, SynVerdict, TunFlowDispatcher, TunReject, TunUdpSession,
    VirtualTcpStream,
};
use velum_platform_apple::{
    EngineHelperRequest, EngineHelperResponse, HelperEngineClient, HelperIpcError,
    LockdownModeState, ValidatedIfName,
};
use velum_rule_engine::{
    CompiledRule, CompiledRuleKind, Condition, Phase1Result, ProtocolPredicate, RouterEngine,
    RuleAction, RuleDecision,
};
use velum_utun_ffi::{AsyncTunDevice, MAX_UTUN_MTU, MIN_UTUN_MTU};

use crate::control::csprng_16_bytes;
use crate::dns_builder::SwappableDnsResolver;
use crate::engine::validated_default_utun_mtu;
use crate::pcap::{PcapTapTunDevice, UtunPcapCapturer};

/// Virtual IPv4 DNS address advertised to `configd` and intercepted by `NetstackEngine` (V001).
const ENHANCED_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Idle read timeout bounding RFC 1035 TCP DNS connections intercepted on `utun` (V001).
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Fallback canonical UUID used only if `/dev/urandom` cannot be read.
const FALLBACK_DNS_SERVICE_UUID: &str = "00000000-0000-4000-8000-000000000001";

/// Error returned while enabling Enhanced Mode, distinguishing helper unavailability from internal
/// setup failures.
#[derive(Debug)]
pub(crate) enum EnhancedModeError {
    /// `velum-helper` engine Unix socket could not be reached.
    Unavailable(String),
    /// Privileged helper verb or local `utun` setup failed.
    Internal(String),
}

impl std::fmt::Display for EnhancedModeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(msg) | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

/// Bridges `netstack-utun` L3/L4 callbacks directly into live `velumd` DNS, rule evaluation, flow
/// accounting, and `InboundRouter` dispatch without circular crate dependencies (V001).
pub struct DaemonTunDispatcher {
    router_engine: Arc<RouterEngine>,
    dns_resolver: Arc<SwappableDnsResolver>,
    inbound_router: Arc<ArcSwap<InboundRouter>>,
    flow_tracker: Arc<FlowTracker>,
    shutdown_rx: watch::Receiver<bool>,
}

impl DaemonTunDispatcher {
    /// Constructs a new [`DaemonTunDispatcher`] referencing lock-free hot-reloadable daemon state.
    #[must_use]
    pub fn new(
        router_engine: Arc<RouterEngine>,
        dns_resolver: Arc<SwappableDnsResolver>,
        inbound_router: Arc<ArcSwap<InboundRouter>>,
        flow_tracker: Arc<FlowTracker>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            router_engine,
            dns_resolver,
            inbound_router,
            flow_tracker,
            shutdown_rx,
        }
    }

    fn record_precheck_reject(&self, meta: &SessionMeta, decision: &RuleDecision) {
        self.flow_tracker.record_rejected(FlowInit {
            protocol: meta.protocol,
            inbound: meta.inbound,
            src_addr: meta.src_addr,
            process_pid: None,
            process_name: None,
            process_path: None,
            target: meta.target.clone(),
            domain_source: meta.domain_source,
            rule_action: decision.action.to_string(),
            rule_summary: Arc::clone(&decision.attribution.rule_summary),
            rule_index: decision.attribution.rule_index,
            rule_line: decision.attribution.source_line,
            rule_set_name: decision.attribution.rule_set_name.clone(),
            rule_set_line: decision.attribution.rule_set_line,
            eval_micros: decision.attribution.eval_micros,
            outbound_chain: vec!["REJECT".to_owned()],
            handshake_ms: None,
            is_direct: false,
        });
    }
}

impl TunFlowDispatcher for DaemonTunDispatcher {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        velum_dns_fakeip::is_fake_ip(ip)
    }

    fn handle_dns_udp<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Option<Vec<u8>>> {
        let engine = self.dns_resolver.load();
        let tracker = Arc::clone(&self.flow_tracker);
        Box::pin(async move {
            tracker.record_dns_query();
            engine.handle_dns_query(query).await.ok()
        })
    }

    fn spawn_dns_tcp(&self, mut stream: VirtualTcpStream, src: SocketAddr, dst: SocketAddr) {
        let dns_resolver = Arc::clone(&self.dns_resolver);
        let tracker = Arc::clone(&self.flow_tracker);
        let mut shutdown_rx = self.shutdown_rx.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            loop {
                let read_len = tokio::select! {
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                    res = tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)) => res,
                };
                match read_len {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Ok(Err(err)) => {
                        debug!(%src, %dst, error = %err, "TUN TCP DNS length read closed");
                        break;
                    }
                    Err(_) => break,
                }

                let msg_len = usize::from(u16::from_be_bytes(len_buf));
                if msg_len == 0 {
                    break;
                }
                let mut query = vec![0u8; msg_len];
                let read_body = tokio::select! {
                    _ = wait_shutdown(&mut shutdown_rx) => break,
                    res = tokio::time::timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut query)) => res,
                };
                if !matches!(read_body, Ok(Ok(_))) {
                    break;
                }

                tracker.record_dns_query();
                let engine = dns_resolver.load();
                let Ok(reply) = engine.handle_dns_query(&query).await else {
                    break;
                };
                let Ok(reply_len) = u16::try_from(reply.len()) else {
                    break;
                };
                if stream.write_all(&reply_len.to_be_bytes()).await.is_err()
                    || stream.write_all(&reply).await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
        });
    }

    fn precheck_tcp_syn(&self, src: SocketAddr, dst: TargetAddr) -> SynVerdict {
        let (resolved_target, domain_source) =
            self.inbound_router.load().canonicalize_target(dst, None);
        let TargetHost::Domain(_) = resolved_target.host else {
            // Defer real-IP targets to `spawn_tcp_flow` so bounded TLS SNI / HTTP Host sniffing
            // runs before deciding a policy rejection.
            return SynVerdict::Accept;
        };

        let meta = SessionMeta {
            protocol: TransportProtocol::Tcp,
            inbound: InboundSource::Tun,
            target: resolved_target.clone(),
            domain_source,
            src_addr: Some(src),
            process_name: None,
            process_pid: None,
        };

        // Always evaluate via RouterEngine so OutboundMode overrides and full source-order rules
        // are respected rather than bypassing earlier allow rules with a domain pre-match shortcut
        // (V001).
        if let Phase1Result::Decided(decision) = self.router_engine.evaluate_phase1(&meta, None)
            && decision.action == RuleAction::Reject
        {
            if decision.attribution.rule_index == usize::MAX {
                self.record_precheck_reject(&meta, &decision);
                return SynVerdict::RejectRst;
            }
            let snapshot = self.router_engine.load();
            let rules = snapshot.rules();
            let check_len = decision
                .attribution
                .rule_index
                .saturating_add(1)
                .min(rules.len());
            // Reject at SYN time only when no earlier or matching rule depends on process metadata
            // or payload sniffing that is not yet available before the handshake completes.
            if !rules[..check_len].iter().any(rule_needs_runtime_context) {
                self.record_precheck_reject(&meta, &decision);
                return SynVerdict::RejectRst;
            }
        }

        SynVerdict::Accept
    }

    fn spawn_tcp_flow(&self, mut stream: VirtualTcpStream, src: SocketAddr, dst: TargetAddr) {
        let router = self.inbound_router.load_full();
        tokio::spawn(async move {
            // Borrow `&mut stream` so late policy rejection or pre-connect dial refusal can still
            // emit an immediate `TCP RST|ACK` via `stream.abort_with_rst()` (V001).
            let res = router.dispatch_tun_tcp(&mut stream, src, dst.clone()).await;
            match res {
                Ok(()) => {}
                Err(
                    RouteError::Rejected(_)
                    | RouteError::PolicyNotFound(_)
                    | RouteError::Dial(DialError::Refused(_) | DialError::PreConnect(_)),
                ) => {
                    stream.abort_with_rst();
                }
                Err(err) => {
                    debug!(%src, %dst, error = %err, "TUN TCP flow exited with error");
                }
            }
        });
    }

    fn open_udp_flow<'a>(
        &'a self,
        src: SocketAddr,
        dst: TargetAddr,
        first_payload: &'a [u8],
    ) -> BoxFuture<'a, Result<TunUdpSession, TunReject>> {
        let router = self.inbound_router.load_full();
        Box::pin(async move {
            match router.dispatch_tun_udp(src, dst, first_payload).await {
                Ok(established) => {
                    // Keep `FlowHandle` alive across both TX and RX NAT tasks so dropping both
                    // closures moves the UDP flow cleanly into closed history on session exit.
                    let handle = Arc::new(established.handle);
                    let tx_handle = Arc::clone(&handle);
                    let rx_handle = handle;
                    Ok(TunUdpSession {
                        datagram: established.datagram,
                        target: established.target,
                        cancel_rx: Some(established.cancel_rx),
                        on_tx: Some(Arc::new(move |bytes| tx_handle.add_tx(bytes))),
                        on_rx: Some(Arc::new(move |bytes| rx_handle.add_rx(bytes))),
                    })
                }
                Err(RouteError::Rejected(msg)) => {
                    if msg.contains("block-quic") {
                        Err(TunReject::BlockQuic)
                    } else if msg.contains("does not support UDP") {
                        Err(TunReject::Unreachable)
                    } else {
                        Err(TunReject::PolicyReject)
                    }
                }
                Err(RouteError::PolicyNotFound(_) | RouteError::Dial(_) | RouteError::Io(_)) => {
                    Err(TunReject::Unreachable)
                }
            }
        })
    }
}

/// Subset of `[General]` Enhanced Mode settings captured when a `utun` session starts so profile
/// hot reloads can reconcile routes/`pf` in place or rebuild the `utun` session seamlessly (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnhancedGeneralSnapshot {
    pub(crate) ipv6_vif: bool,
    pub(crate) hijack_dns: Vec<String>,
    pub(crate) vif_lockdown: bool,
    pub(crate) include_local_networks: bool,
    pub(crate) tun_excluded_routes: Vec<String>,
}

impl EnhancedGeneralSnapshot {
    #[must_use]
    pub(crate) fn from_general(general: &GeneralConfig) -> Self {
        Self {
            ipv6_vif: general.ipv6_vif,
            hijack_dns: general.hijack_dns.clone(),
            vif_lockdown: general.vif_lockdown,
            include_local_networks: general.include_local_networks,
            tun_excluded_routes: general.tun_excluded_routes.clone(),
        }
    }

    #[must_use]
    pub(crate) fn requires_utun_rebuild(&self, next: &Self) -> bool {
        self.ipv6_vif != next.ipv6_vif || self.hijack_dns != next.hijack_dns
    }

    #[must_use]
    pub(crate) fn requires_in_place_update(&self, next: &Self) -> bool {
        self.vif_lockdown != next.vif_lockdown
            || self.include_local_networks != next.include_local_networks
            || self.tun_excluded_routes != next.tun_excluded_routes
    }
}

/// Active Enhanced Mode session owning the persistent `HelperEngineClient` socket and `utun`
/// packet pump task (V001).
///
/// Keeping `helper_client` open for the entire lifetime of Enhanced Mode is a hard `V001`
/// invariant: `velum-helper` interprets EOF on `helper-engine.sock` while `vif-lockdown` is armed
/// as a `velumd` crash and immediately transitions to fail-closed `LockdownHold`.
pub(crate) struct RunningEnhancedSession {
    pub(crate) helper_client: HelperEngineClient,
    pub(crate) utun_name: ValidatedIfName,
    pub(crate) mtu: u16,
    pub(crate) vif_lockdown: bool,
    pub(crate) snapshot: EnhancedGeneralSnapshot,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) pump_task: JoinHandle<()>,
}

/// Connects to `velum-helper`, opens and configures a `utun` device, installs routes/DNS/`pf`, and
/// starts the [`NetstackEngine`] packet pump (V001).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_enhanced_session(
    helper_engine_socket: &Path,
    utun_mtu_override: Option<u16>,
    general: &GeneralConfig,
    router_engine: Arc<RouterEngine>,
    dns_resolver: Arc<SwappableDnsResolver>,
    inbound_router: Arc<ArcSwap<InboundRouter>>,
    flow_tracker: Arc<FlowTracker>,
    pcap_capturer: Arc<UtunPcapCapturer>,
) -> Result<RunningEnhancedSession, EnhancedModeError> {
    let mut client = HelperEngineClient::connect(helper_engine_socket)
        .await
        .map_err(|err| {
            EnhancedModeError::Unavailable(format!("velum-helper engine socket unavailable: {err}"))
        })?;

    let req_mtu = utun_mtu_override
        .map(|m| m.clamp(MIN_UTUN_MTU, MAX_UTUN_MTU))
        .unwrap_or_else(validated_default_utun_mtu);
    let (utun_name, mtu, owned_fd) = match client
        .request(&EngineHelperRequest::OpenUtun {
            mtu: req_mtu,
            ipv6_vif: general.ipv6_vif,
        })
        .await
        .map_err(|err| EnhancedModeError::Internal(format!("OpenUtun failed: {err}")))?
    {
        (EngineHelperResponse::UtunOpened { utun_name, mtu }, Some(fd)) => (utun_name, mtu, fd),
        (EngineHelperResponse::UtunOpened { .. }, None) => {
            return Err(EnhancedModeError::Internal(
                "velum-helper returned UtunOpened without SCM_RIGHTS utun descriptor".to_owned(),
            ));
        }
        (EngineHelperResponse::Error { message }, _) => {
            return Err(EnhancedModeError::Internal(format!(
                "velum-helper rejected OpenUtun: {message}"
            )));
        }
        (other, _) => {
            return Err(EnhancedModeError::Internal(format!(
                "unexpected OpenUtun reply from velum-helper: {other:?}"
            )));
        }
    };

    // Sending `SetRoutes` immediately after `OpenUtun` also proves receipt of the `SCM_RIGHTS`
    // descriptor so `velum-helper` releases its `retained_utun_fd` safely without XNU `unp_gc`
    // closing an in-flight socket (V001).
    if let Err(err) = client
        .set_routes(
            utun_name.clone(),
            general.ipv6_vif,
            general.vif_lockdown,
            general.include_local_networks,
            general.tun_excluded_routes.clone(),
        )
        .await
    {
        let _ = client.clear_routes().await;
        return Err(EnhancedModeError::Internal(format!(
            "SetRoutes failed: {err}"
        )));
    }

    let dns_service_uuid = generate_dns_service_uuid();
    if let Err(err) = client
        .publish_dns(
            dns_service_uuid,
            vec![IpAddr::V4(ENHANCED_DNS_IPV4)],
            general.ipv6_vif,
        )
        .await
    {
        let _ = client.clear_routes().await;
        return Err(EnhancedModeError::Internal(format!(
            "PublishDns failed: {err}"
        )));
    }

    if let Err(err) = client
        .arm_pf(
            general.vif_lockdown,
            general.include_local_networks,
            general.ipv6_vif,
            Some(utun_name.clone()),
        )
        .await
    {
        let _ = client.unpublish_dns().await;
        let _ = client.clear_routes().await;
        return Err(EnhancedModeError::Internal(format!("ArmPf failed: {err}")));
    }

    let tun_dev: Arc<dyn velum_core_types::TunDevice> =
        match AsyncTunDevice::from_owned_fd(owned_fd, utun_name.as_str().to_owned(), mtu) {
            Ok(dev) => Arc::new(PcapTapTunDevice::new(Arc::new(dev), pcap_capturer)),
            Err(err) => {
                let _ = client.unpublish_dns().await;
                let _ = client.clear_routes().await;
                let _ = client.disarm_pf().await;
                return Err(EnhancedModeError::Internal(format!(
                    "failed to initialize AsyncTunDevice for '{utun_name}': {err}"
                )));
            }
        };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let netstack_cfg = build_netstack_config(mtu, general);
    let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(DaemonTunDispatcher::new(
        router_engine,
        dns_resolver,
        inbound_router,
        flow_tracker,
        shutdown_rx.clone(),
    ));
    let (netstack, outbound_rx) = NetstackEngine::new(netstack_cfg, dispatcher);
    let pump_ifname = utun_name.as_str().to_owned();
    let pump_task = tokio::spawn(async move {
        if let Err(err) = Arc::new(netstack)
            .run_tun_pump(tun_dev, outbound_rx, shutdown_rx)
            .await
        {
            warn!(
                utun = %pump_ifname,
                error = %err,
                "Enhanced Mode utun packet pump exited with error"
            );
        }
    });

    info!(
        utun = %utun_name,
        mtu,
        ipv6_vif = general.ipv6_vif,
        vif_lockdown = general.vif_lockdown,
        "Enhanced Mode enabled"
    );

    Ok(RunningEnhancedSession {
        helper_client: client,
        utun_name,
        mtu,
        vif_lockdown: general.vif_lockdown,
        snapshot: EnhancedGeneralSnapshot::from_general(general),
        shutdown_tx,
        pump_task,
    })
}

/// Stops the `utun` packet pump and optionally runs full privileged teardown (`unpublish_dns`,
/// `clear_routes`, `disarm_pf`) before closing the persistent `HelperEngineClient` (V001).
///
/// When `disarm_helper == false` (daemon shutdown with `vif_lockdown == true`), skips `disarm_pf`
/// so dropping `helper_client` causes `velum-helper` to hold fail-closed `LockdownHold` across
/// daemon restarts (V001).
pub(crate) async fn stop_enhanced_session(
    mut session: RunningEnhancedSession,
    helper_engine_socket: &Path,
    disarm_helper: bool,
) -> Result<()> {
    let _ = session.shutdown_tx.send(true);
    let _ = session.pump_task.await;

    if !disarm_helper {
        drop(session.helper_client);
        return Ok(());
    }

    let mut first_err: Option<anyhow::Error> = None;
    let mut needs_reconnect = false;

    if let Err(err) = session.helper_client.unpublish_dns().await {
        needs_reconnect = match &err {
            HelperIpcError::Io(_) | HelperIpcError::Framing(_) => true,
            HelperIpcError::Remote(msg) => msg.to_ascii_lowercase().contains("superseded"),
            _ => false,
        };
        first_err = Some(anyhow!("UnpublishDns failed: {err}"));
    }

    // If the persistent engine socket broke (for example after a helper restart), reconnect once
    // so routes and `pf` teardown still execute cleanly.
    if needs_reconnect && let Ok(fresh) = HelperEngineClient::connect(helper_engine_socket).await {
        session.helper_client = fresh;
        first_err = None;
        if let Err(err) = session.helper_client.unpublish_dns().await {
            first_err = Some(anyhow!("UnpublishDns failed after reconnect: {err}"));
        }
    }

    if let Err(err) = session.helper_client.clear_routes().await {
        warn!(error = %err, "ClearRoutes failed during Enhanced Mode disable");
        if first_err.is_none() {
            first_err = Some(anyhow!("ClearRoutes failed: {err}"));
        }
    }

    if let Err(err) = session.helper_client.disarm_pf().await {
        warn!(error = %err, "DisarmPf failed during Enhanced Mode disable");
        if first_err.is_none() {
            first_err = Some(anyhow!("DisarmPf failed: {err}"));
        }
    }

    // Drop after `DisarmPf` completes so `velum-helper` observes EOF in `Disarmed` instead of
    // transitioning into `LockdownHold`.
    drop(session.helper_client);

    info!(utun = %session.utun_name, "Enhanced Mode disabled");
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Builds a [`NetstackConfig`] from active `utun` MTU and `[General]` Enhanced Mode settings.
#[must_use]
pub(crate) fn build_netstack_config(mtu: u16, general: &GeneralConfig) -> NetstackConfig {
    let mut cfg = NetstackConfig {
        utun_mtu: mtu,
        ipv6_vif: general.ipv6_vif,
        ..NetstackConfig::default()
    };

    if !general.hijack_dns.is_empty() {
        let mut parsed = Vec::new();
        let mut wildcard_53 = false;
        for raw in &general.hijack_dns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "*:53" || trimmed == "*" {
                wildcard_53 = true;
                continue;
            }
            if let Ok(sa) = trimmed.parse::<SocketAddr>() {
                parsed.push(sa);
            } else if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<IpAddr>() {
                parsed.push(SocketAddr::new(ip, 53));
            } else {
                warn!(entry = %trimmed, "ignoring unparseable hijack-dns entry");
            }
        }
        cfg.hijack_dns = parsed;
        cfg.hijack_all_port_53 = wildcard_53;
    }

    cfg
}

/// Maps `velum-helper`'s IPC [`LockdownModeState`] onto `velum-control`'s [`LockdownState`].
#[must_use]
pub(crate) fn map_helper_lockdown_state(mode: LockdownModeState) -> LockdownState {
    match mode {
        LockdownModeState::Disarmed => LockdownState::Disarmed,
        LockdownModeState::ArmedLockdown { .. } => LockdownState::ArmedLockdown,
        LockdownModeState::LockdownHold => LockdownState::LockdownHold,
        LockdownModeState::ArmedFailOpen => LockdownState::ArmedFailOpen,
        LockdownModeState::CaptivePortalBypass { remaining_secs } => {
            LockdownState::CaptivePortalBypass {
                remaining_secs: u16::try_from(remaining_secs).unwrap_or(u16::MAX),
            }
        }
    }
}

/// Generates a random RFC 4122 version-4 canonical 36-character UUID for `PublishDns`.
fn generate_dns_service_uuid() -> String {
    let Ok(mut b) = csprng_16_bytes() else {
        return FALLBACK_DNS_SERVICE_UUID.to_owned();
    };
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn condition_needs_runtime_context(cond: &Condition) -> bool {
    match cond {
        Condition::ProcessName(_)
        | Condition::Protocol(ProtocolPredicate::Http | ProtocolPredicate::Https) => true,
        Condition::And(items) | Condition::Or(items) => {
            items.iter().any(condition_needs_runtime_context)
        }
        Condition::Not(inner) => condition_needs_runtime_context(inner),
        _ => false,
    }
}

fn rule_needs_runtime_context(rule: &CompiledRule) -> bool {
    match &rule.kind {
        CompiledRuleKind::Match(cond) => condition_needs_runtime_context(cond),
        CompiledRuleKind::RuleSet { rules, .. } => rules
            .iter()
            .any(|entry| condition_needs_runtime_context(&entry.condition)),
        CompiledRuleKind::Final { .. } => false,
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_dns_uuid_passes_helper_ipc_validation() {
        let uuid = generate_dns_service_uuid();
        let req = EngineHelperRequest::PublishDns {
            service_uuid: uuid,
            dns_servers: vec![IpAddr::V4(ENHANCED_DNS_IPV4)],
            ipv6_vif: false,
        };
        assert!(req.validate().is_ok());
    }

    #[test]
    fn build_netstack_config_parses_hijack_dns_entries() {
        let general = GeneralConfig {
            ipv6_vif: true,
            hijack_dns: vec![
                "*:53".to_owned(),
                "8.8.8.8:53".to_owned(),
                "1.1.1.1".to_owned(),
                "invalid-entry".to_owned(),
            ],
            ..GeneralConfig::default()
        };
        let cfg = build_netstack_config(4064, &general);
        assert_eq!(cfg.utun_mtu, 4064);
        assert!(cfg.ipv6_vif);
        assert!(cfg.hijack_all_port_53);
        assert_eq!(
            cfg.hijack_dns,
            vec![
                "8.8.8.8:53".parse::<SocketAddr>().expect("valid"),
                "1.1.1.1:53".parse::<SocketAddr>().expect("valid"),
            ]
        );
    }

    #[test]
    fn precheck_tcp_syn_respects_earlier_dest_port_and_process_name_rules() {
        use std::sync::Arc;

        use velum_core_types::{OutboundDialer, TargetAddr};
        use velum_dns_fakeip::{DnsEngine, DnsEngineConfig, DnsMessage, RecordType};
        use velum_inbound::{PolicyLookup, RouterConfig};
        use velum_outbound::RejectOutbound;
        use velum_rule_engine::{EmptyGeoAsn, RouterSnapshot, RuleResources};

        struct DummyPolicies;
        impl PolicyLookup for DummyPolicies {
            fn resolve(
                &self,
                _action: &RuleAction,
            ) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)> {
                Some((
                    Arc::new(RejectOutbound::default()),
                    vec!["DIRECT".into()],
                    true,
                ))
            }
        }

        let build_dispatcher = |rules_text: &str| {
            let snapshot = Arc::new(
                RouterSnapshot::from_rules_text(
                    rules_text,
                    &RuleResources::new(),
                    Arc::new(EmptyGeoAsn),
                )
                .expect("compile rules"),
            );
            let router_engine = Arc::new(RouterEngine::new(snapshot));
            let dns_engine = Arc::new(DnsEngine::new(DnsEngineConfig::default()));
            // Allocate a deterministic Fake-IP for `ads.example` so `precheck_tcp_syn` resolves it.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            let fake_ip = rt.block_on(async {
                let q = DnsMessage::build_query(0x1234, "ads.example", RecordType::A)
                    .expect("query")
                    .encode()
                    .expect("encode");
                let r = dns_engine.handle_dns_query(&q).await.expect("handle dns");
                DnsMessage::parse(&r)
                    .expect("parse")
                    .extract_ips()
                    .into_iter()
                    .next()
                    .expect("fake ip")
            });
            let swappable_dns = Arc::new(SwappableDnsResolver::new(dns_engine));
            let tracker = Arc::new(FlowTracker::new());
            let inbound_router = Arc::new(ArcSwap::from(Arc::new(InboundRouter::new(
                Arc::clone(&router_engine),
                swappable_dns.clone(),
                Arc::new(DummyPolicies),
                Arc::clone(&tracker),
                None,
                RouterConfig::default(),
            ))));
            let (_tx, rx) = watch::channel(false);
            let dispatcher =
                DaemonTunDispatcher::new(router_engine, swappable_dns, inbound_router, tracker, rx);
            (dispatcher, fake_ip)
        };

        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)), 50_000);

        // 1. Earlier `DEST-PORT,8443,DIRECT` must prevent pre-SYN RST on port 8443, while port 443
        //    still gets immediate `RejectRst`.
        let (disp_port, fake_ip_port) = build_dispatcher(
            "DEST-PORT,8443,DIRECT\nDOMAIN,ads.example,REJECT,pre-matching\nFINAL,DIRECT\n",
        );
        assert_eq!(
            disp_port.precheck_tcp_syn(
                src,
                TargetAddr::from_socket_addr(SocketAddr::new(fake_ip_port, 8443))
            ),
            SynVerdict::Accept
        );
        assert_eq!(
            disp_port.precheck_tcp_syn(
                src,
                TargetAddr::from_socket_addr(SocketAddr::new(fake_ip_port, 443))
            ),
            SynVerdict::RejectRst
        );

        // 2. Earlier `PROCESS-NAME,curl,DIRECT` depends on post-SYN runtime context, so SYN must
        //    be accepted for full rule evaluation rather than short-circuited to `RejectRst`.
        let (disp_proc, fake_ip_proc) = build_dispatcher(
            "PROCESS-NAME,curl,DIRECT\nDOMAIN,ads.example,REJECT,pre-matching\nFINAL,DIRECT\n",
        );
        assert_eq!(
            disp_proc.precheck_tcp_syn(
                src,
                TargetAddr::from_socket_addr(SocketAddr::new(fake_ip_proc, 443))
            ),
            SynVerdict::Accept
        );
    }
}
