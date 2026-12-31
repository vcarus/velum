//! Core `velumd` engine assembly: profile checking, Overlay vs Underlay IPv6 invariant, DAG
//! outbound construction with in-place `bauta` hot reload, `PolicyRegistry`, lock-free
//! `PolicyLookup`, listener supervision, and 60-second throughput sparkline sampling (V001).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use arc_swap::ArcSwap;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use velum_config_surge::{
    BlockQuicMode as CfgBlockQuicMode, BuiltInPolicy, IpVersionPref as CfgIpVersionPref,
    MlDsaAlgorithm as CfgMlDsaAlgorithm, NamedProxy, ProfileDocument, ProfileWarning, ProxyConfig,
    ProxyGroupKind, ShadowsocksCipher as CfgSsCipher, UdpUnsupportedBehaviour, VelumProfile,
};
use velum_control::{ExternalResourceStatus, LockdownState, RedactedLogBuffer};
use velum_core_types::{OutboundDialer, TargetAddr, TargetHost};
use velum_dns_fakeip::{
    DnsEngine, DnsUpstream, PreMatchRejectFn, serve_tcp_listener, serve_udp_socket,
};
use velum_fetch::{ResourceCache, ResourceFetcher};
use velum_inbound::{
    BlockQuicMode as InboundBlockQuicMode, DcEndpointMap, FlowTracker, InboundRouter,
    MtProtoConfig, MtProtoInboundSecret, PolicyLookup, ProcessLookupFn, RouterConfig,
    serve_http_listener, serve_mtproto_listener, serve_socks5_listener,
};
use velum_netstack_utun::DEFAULT_UTUN_MTU;
use velum_outbound::{
    BautaConfig, BautaOutbound, ChainProtocol, ChainWarning, DirectOutbound, FecSettings,
    InProcessDatapath, InterfaceIndexProvider, IpVersionPref as OutIpVersionPref,
    MasqueCarrierConfig, MasqueConfig, MasqueOutbound, MlDsaAlgorithm as OutMlDsaAlgorithm,
    OutboundRegistry, PlannedProxy, ProxyChainSpec, RejectOutbound,
    ShadowsocksCipher as OutSsCipher, ShadowsocksConfig, ShadowsocksOutbound,
    parse_obfuscation_key, validate_and_plan_chains,
};
use velum_platform_apple::{
    HelperEngineClient, HelperIpcError, PhysicalInterfaceMonitor, lookup_local_socket_process,
};
use velum_policy_group::{
    GroupKind, GroupSpec, PolicyNode, PolicyRegistry, SelectionPersistence, SmartConfig,
};
use velum_rule_engine::{GeoAsnLookup, RouterEngine, RouterSnapshot, RuleAction};
use velum_sniff::DEFAULT_SNIFF_TIMEOUT;
use velum_utun_ffi::{MAX_UTUN_MTU, MIN_UTUN_MTU};

use crate::cli::{Cli, ResolvedPaths};
use crate::control::DaemonControlHandler;
use crate::dns_builder::{SwappableDnsResolver, build_dns_stack};
use crate::resources::{
    LoadedExternalResources, load_external_resources_cache_first, refresh_remote_resources,
};
use crate::tun_bridge::{
    EnhancedGeneralSnapshot, EnhancedModeError, RunningEnhancedSession, map_helper_lockdown_state,
    start_enhanced_session, stop_enhanced_session,
};

/// Typed error returned by [`DaemonState::trigger_captive_bypass`].
#[derive(Debug)]
pub(crate) enum CaptiveBypassError {
    /// `velum-helper` engine Unix socket could not be reached.
    Unavailable(String),
    /// Duration or lockdown precondition was rejected by validation or `velum-helper`.
    InvalidRequest(String),
    /// Transport or internal helper failure.
    Internal(String),
}

/// Default HTTP latency probe URL when `proxy-test-url` is not specified in `[General]`.
pub const DEFAULT_PROBE_HTTP_URL: &str = "http://cp.cloudflare.com/generate_204";

/// Default UDP DNS latency probe target when `proxy-test-udp` is not specified in `[General]`.
pub const DEFAULT_PROBE_UDP_TARGET: &str = "1.1.1.1:53";

/// Number of 1-second samples retained in the Overview throughput sparkline ring buffer.
const SPARKLINE_SAMPLES: usize = 60;

/// Monotonic sequence counter for atomic profile temp-file writes.
static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validated baseline `utun` MTU clamped to `utun-ffi`'s `[MIN_UTUN_MTU, MAX_UTUN_MTU]` bounds.
#[must_use]
pub const fn validated_default_utun_mtu() -> u16 {
    if DEFAULT_UTUN_MTU < MIN_UTUN_MTU {
        MIN_UTUN_MTU
    } else if DEFAULT_UTUN_MTU > MAX_UTUN_MTU {
        MAX_UTUN_MTU
    } else {
        DEFAULT_UTUN_MTU
    }
}

/// Optional test/embedding overrides applied when starting [`VelumRuntime`] programmatically.
#[derive(Default, Clone)]
pub struct EngineOptions {
    /// Optional Telegram DC endpoint overrides (`(dc_abs, ipv4, ipv6)`) for offline tests.
    pub mtproto_dc_overrides: Vec<(u16, Option<SocketAddr>, Option<SocketAddr>)>,
    /// Optional GeoIP/ASN lookup override used instead of an external MMDB file in tests.
    pub geo_asn_override: Option<Arc<dyn GeoAsnLookup>>,
    /// Disable `velum-control` peer verification (default `false` in production; used on Linux
    /// and unprivileged tests).
    pub skip_control_peer_verify: bool,
}

/// Bound listener addresses exposed by a running [`VelumRuntime`].
#[derive(Debug, Clone, Default)]
pub struct BoundAddrs {
    /// Bound HTTP proxy listener address, if configured.
    pub http: Option<SocketAddr>,
    /// Bound SOCKS5 proxy listener address, if configured.
    pub socks5: Option<SocketAddr>,
    /// Bound Telegram MTProto listener address, if configured.
    pub mtproto: Option<SocketAddr>,
    /// Bound local UDP DNS listener address, if `--dns-listen` was supplied.
    pub dns_udp: Option<SocketAddr>,
    /// Bound local TCP DNS listener address, if `--dns-listen` was supplied.
    pub dns_tcp: Option<SocketAddr>,
    /// Bound Unix control RPC socket path.
    pub control_socket: PathBuf,
}

/// Summary returned by offline `--check` validation of a profile.
#[derive(Debug, Clone)]
pub struct CheckReport {
    /// Number of compiled proxies.
    pub proxy_count: usize,
    /// Number of compiled proxy groups.
    pub group_count: usize,
    /// Number of compiled rules.
    pub rule_count: usize,
    /// Non-fatal profile compilation warnings.
    pub profile_warnings: Vec<ProfileWarning>,
    /// Non-fatal proxy chain PMTU warnings.
    pub chain_warnings: Vec<ChainWarning>,
}

/// Validates a profile file offline (CST parse, semantic compile, proxy chain DAG, policy group
/// DAG, and rule snapshot parse) without binding any sockets (V001).
pub fn check_profile(path: &Path) -> Result<CheckReport> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read profile '{}'", path.display()))?;
    validate_profile_text(&raw)
        .with_context(|| format!("profile validation failed for '{}'", path.display()))
}

/// Validates raw profile text end-to-end (CST parse, semantic compile, proxy chain DAG, policy
/// group DAG, and rule snapshot parse) before writing to disk or reloading live state (V001).
pub(crate) fn validate_profile_text(raw: &str) -> Result<CheckReport> {
    let doc = ProfileDocument::parse(raw).map_err(|err| anyhow!("failed to parse CST: {err}"))?;
    let profile = doc
        .compile()
        .map_err(|err| anyhow!("failed to compile profile: {err}"))?;

    let specs = build_chain_specs(&profile.proxies, &HashMap::new());
    let plan = validate_and_plan_chains(&specs)
        .map_err(|err| anyhow!("proxy chain validation failed: {err}"))?;

    // Validate policy group references and acyclicity using dummy leaf names.
    validate_group_dag(&profile, &plan.nodes)?;

    // Validate rules syntax against rule-engine.
    let rules_text = extract_active_rules_text(&doc);
    let _snapshot = RouterSnapshot::from_rules_text(
        &rules_text,
        &velum_rule_engine::RuleResources::new(),
        Arc::new(velum_rule_engine::EmptyGeoAsn),
    )
    .map_err(|err| anyhow!("rule compilation failed: {err}"))?;

    Ok(CheckReport {
        proxy_count: profile.proxies.len(),
        group_count: profile.proxy_groups.len(),
        rule_count: profile.rules.len(),
        profile_warnings: profile.warnings,
        chain_warnings: plan.warnings,
    })
}

/// Immutable policy lookup snapshot swapped atomically on hot reload.
pub(crate) struct PolicySnapshot {
    pub registry: Arc<PolicyRegistry>,
    pub planned: HashMap<String, PlannedProxy>,
}

impl PolicySnapshot {
    /// Resolves `action` to its dialer, full outbound chain labels (`["SMART", "node", "relay"]`),
    /// and effective UDP relay capability.
    pub(crate) fn resolve_with_chain(
        &self,
        action: &RuleAction,
    ) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)> {
        match action {
            RuleAction::Reject => None,
            RuleAction::Direct => {
                let dialer = self.registry.get("DIRECT")?;
                Some((dialer, vec!["DIRECT".to_owned()], true))
            }
            RuleAction::Policy(name) => {
                let dialer = self.registry.get(name)?;
                let mut chain = Vec::new();
                let mut visited = HashSet::new();
                let supports_udp = self.trace_chain_and_udp(name, &mut chain, &mut visited);
                Some((dialer, chain, supports_udp))
            }
        }
    }

    fn trace_chain_and_udp(
        &self,
        name: &str,
        chain: &mut Vec<String>,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(name.to_owned()) {
            return false;
        }
        chain.push(name.to_owned());
        match self.registry.get_node(name) {
            Some(PolicyNode::Select(group)) => {
                let selected = group.selected_name();
                self.trace_chain_and_udp(&selected, chain, visited)
            }
            Some(PolicyNode::Smart(group)) => {
                let selected = group.selected_name();
                let mut any_udp = false;
                for member in group.members() {
                    if self.node_supports_udp(&member, &mut HashSet::new()) {
                        any_udp = true;
                        break;
                    }
                }
                if !selected.is_empty() {
                    let _ = self.trace_chain_and_udp(&selected, chain, visited);
                }
                any_udp
            }
            Some(PolicyNode::Leaf(_)) => {
                if let Some(plan) = self.planned.get(name) {
                    chain.extend(plan.underlying_chain.iter().cloned());
                    plan.effective_udp_supported
                } else {
                    !name.eq_ignore_ascii_case("REJECT")
                }
            }
            None => false,
        }
    }

    fn node_supports_udp(&self, name: &str, visited: &mut HashSet<String>) -> bool {
        if !visited.insert(name.to_owned()) {
            return false;
        }
        match self.registry.get_node(name) {
            Some(PolicyNode::Select(group)) => {
                let selected = group.selected_name();
                self.node_supports_udp(&selected, visited)
            }
            Some(PolicyNode::Smart(group)) => group
                .members()
                .iter()
                .any(|m| self.node_supports_udp(m, visited)),
            Some(PolicyNode::Leaf(_)) => self
                .planned
                .get(name)
                .map(|p| p.effective_udp_supported)
                .unwrap_or_else(|| !name.eq_ignore_ascii_case("REJECT")),
            None => false,
        }
    }
}

/// Lock-free [`PolicyLookup`] backed by [`ArcSwap<PolicySnapshot>`].
pub(crate) struct SwappablePolicyLookup {
    current: ArcSwap<PolicySnapshot>,
}

impl SwappablePolicyLookup {
    pub(crate) fn new(snapshot: Arc<PolicySnapshot>) -> Self {
        Self {
            current: ArcSwap::from(snapshot),
        }
    }

    pub(crate) fn load(&self) -> Arc<PolicySnapshot> {
        self.current.load_full()
    }

    pub(crate) fn swap(&self, next: Arc<PolicySnapshot>) {
        self.current.store(next);
    }
}

impl PolicyLookup for SwappablePolicyLookup {
    fn resolve(&self, action: &RuleAction) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)> {
        self.current.load().resolve_with_chain(action)
    }
}

/// Equality key deciding whether DNS engine must be rebuilt on hot reload (preserving the active
/// `FakeIpPool` whenever only rules or proxies changed).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsFingerprint {
    ipv6: bool,
    ipv6_vif: bool,
    dns_server: Vec<String>,
    encrypted_dns_server: Vec<String>,
    rule_dns_server: Vec<String>,
    always_real_ip: Vec<String>,
    hosts: Vec<velum_config_surge::HostEntry>,
    tier2_policy: Option<String>,
}

impl DnsFingerprint {
    fn from_profile(profile: &VelumProfile, tier2_policy: Option<String>) -> Self {
        Self {
            ipv6: profile.general.ipv6,
            ipv6_vif: profile.general.ipv6_vif,
            dns_server: profile.general.dns_server.clone(),
            encrypted_dns_server: profile.general.encrypted_dns_server.clone(),
            rule_dns_server: profile.general.rule_dns_server.clone(),
            always_real_ip: profile.general.always_real_ip.clone(),
            hosts: profile.hosts.clone(),
            tier2_policy,
        }
    }
}

/// Active profile state held under a lock for control RPC queries and hot reloads.
pub(crate) struct ActiveProfileState {
    pub name: String,
    pub path: PathBuf,
    pub raw_text: String,
    pub doc: ProfileDocument,
    pub profile: VelumProfile,
    pub external_resources: Vec<ExternalResourceStatus>,
}

/// Mutable mode and cached telemetry state shared between engine tasks and control RPC.
pub(crate) struct RuntimeTelemetry {
    pub system_proxy_enabled: bool,
    pub enhanced_mode_enabled: bool,
    pub lockdown_state: LockdownState,
    pub utun_interface: Option<String>,
    pub utun_mtu: Option<u16>,
    pub pf_anchor_active: bool,
    pub tier1_dns_rtt_ms: Option<u64>,
    pub tier2_dns_rtt_ms: Option<u64>,
    pub proxy_tcp_rtt: HashMap<String, u64>,
    pub proxy_udp_rtt: HashMap<String, u64>,
}

impl Default for RuntimeTelemetry {
    fn default() -> Self {
        Self {
            system_proxy_enabled: false,
            enhanced_mode_enabled: false,
            lockdown_state: LockdownState::Disarmed,
            utun_interface: None,
            utun_mtu: None,
            pf_anchor_active: false,
            tier1_dns_rtt_ms: None,
            tier2_dns_rtt_ms: None,
            proxy_tcp_rtt: HashMap::new(),
            proxy_udp_rtt: HashMap::new(),
        }
    }
}

/// 60-second upload/download throughput sparkline ring buffer sampled every second.
pub(crate) struct SparklineState {
    pub last_tx: u64,
    pub last_rx: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub up_samples: VecDeque<u64>,
    pub down_samples: VecDeque<u64>,
}

impl SparklineState {
    fn new() -> Self {
        Self {
            last_tx: 0,
            last_rx: 0,
            upload_bps: 0,
            download_bps: 0,
            up_samples: VecDeque::from(vec![0u64; SPARKLINE_SAMPLES]),
            down_samples: VecDeque::from(vec![0u64; SPARKLINE_SAMPLES]),
        }
    }

    fn record_totals(&mut self, tx: u64, rx: u64) {
        let up = tx.saturating_sub(self.last_tx);
        let down = rx.saturating_sub(self.last_rx);
        self.last_tx = tx;
        self.last_rx = rx;
        self.upload_bps = up;
        self.download_bps = down;
        if self.up_samples.len() >= SPARKLINE_SAMPLES {
            self.up_samples.pop_front();
        }
        if self.down_samples.len() >= SPARKLINE_SAMPLES {
            self.down_samples.pop_front();
        }
        self.up_samples.push_back(up);
        self.down_samples.push_back(down);
    }
}

struct RunningListener<K> {
    key: K,
    bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl<K> RunningListener<K> {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SimpleListenerKey {
    requested: SocketAddr,
    allow_wifi_access: bool,
    router_cfg: RouterConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MtProtoListenerKey {
    requested: SocketAddr,
    allow_wifi_access: bool,
    prefer_ipv6: bool,
    secret_bytes: Vec<u8>,
    router_cfg: RouterConfig,
}

struct RunningDnsServer {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl RunningDnsServer {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.udp_task.await;
        let _ = self.tcp_task.await;
    }
}

struct ListenerSupervisor {
    http: Option<RunningListener<SimpleListenerKey>>,
    socks5: Option<RunningListener<SimpleListenerKey>>,
    mtproto: Option<RunningListener<MtProtoListenerKey>>,
    dns: Option<RunningDnsServer>,
}

impl ListenerSupervisor {
    fn new() -> Self {
        Self {
            http: None,
            socks5: None,
            mtproto: None,
            dns: None,
        }
    }

    async fn stop_all(&mut self) {
        if let Some(l) = self.http.take() {
            l.stop().await;
        }
        if let Some(l) = self.socks5.take() {
            l.stop().await;
        }
        if let Some(l) = self.mtproto.take() {
            l.stop().await;
        }
        if let Some(d) = self.dns.take() {
            d.stop().await;
        }
    }
}

/// Shared daemon state owned by [`VelumRuntime`] and accessed by [`DaemonControlHandler`].
pub(crate) struct DaemonState {
    pub started_at: Instant,
    pub profile_dir: PathBuf,
    pub control_socket: PathBuf,
    pub helper_engine_socket: PathBuf,
    pub dns_listen_arg: Option<SocketAddr>,
    pub options: EngineOptions,
    pub cache: ResourceCache,
    pub fetcher: ResourceFetcher,
    pub selection_persistence: SelectionPersistence,
    pub iface_monitor: Arc<PhysicalInterfaceMonitor>,
    pub router_engine: Arc<RouterEngine>,
    pub dns_resolver: Arc<SwappableDnsResolver>,
    pub tier1_upstream: RwLock<Option<Arc<dyn DnsUpstream>>>,
    pub tier2_upstream: RwLock<Option<Arc<dyn DnsUpstream>>>,
    pub policy_lookup: Arc<SwappablePolicyLookup>,
    pub flow_tracker: Arc<FlowTracker>,
    pub inbound_router: Arc<ArcSwap<InboundRouter>>,
    pub active_profile: RwLock<ActiveProfileState>,
    pub telemetry: RwLock<RuntimeTelemetry>,
    pub sparkline: Mutex<SparklineState>,
    pub log_buffer: Arc<RedactedLogBuffer>,
    shutdown_tx: watch::Sender<bool>,
    bautas: AsyncMutex<HashMap<String, Arc<BautaOutbound>>>,
    masques: AsyncMutex<HashMap<String, Arc<MasqueOutbound>>>,
    dns_fingerprint: AsyncMutex<Option<DnsFingerprint>>,
    listeners: AsyncMutex<ListenerSupervisor>,
    enhanced_session: AsyncMutex<Option<RunningEnhancedSession>>,
    reload_lock: AsyncMutex<()>,
}

impl DaemonState {
    /// Applies a validated profile document from disk or RPC, hot-reloading `bauta` in place,
    /// swapping `RouterEngine` and `PolicyRegistry` atomically, and rebinding only listeners whose
    /// configuration changed (V001).
    pub(crate) async fn apply_profile(
        self: &Arc<Self>,
        profile_name: String,
        profile_path: PathBuf,
        raw_text: String,
    ) -> Result<VelumProfile> {
        let _guard = self.reload_lock.lock().await;

        let doc = ProfileDocument::parse(&raw_text)
            .map_err(|err| anyhow!("profile CST parse failed: {err}"))?;
        let profile = doc
            .compile()
            .map_err(|err| anyhow!("profile compile failed: {err}"))?;

        let loaded_ext =
            load_external_resources_cache_first(&profile, &self.cache, &self.profile_dir).await;
        let geo_asn = self
            .options
            .geo_asn_override
            .clone()
            .unwrap_or_else(|| Arc::clone(&loaded_ext.geo_asn));

        let rules_text = extract_active_rules_text(&doc);
        let new_rule_snapshot =
            RouterSnapshot::from_rules_text(&rules_text, &loaded_ext.rule_resources, geo_asn)
                .map_err(|err| anyhow!("rule compilation failed: {err}"))?;

        // Validate proxy chains BEFORE touching live state.
        let all_proxies = collect_all_proxies(&profile, &loaded_ext.group_subscription_proxies);
        let specs = build_chain_specs(&profile.proxies, &loaded_ext.group_subscription_proxies);
        let plan = validate_and_plan_chains(&specs)
            .map_err(|err| anyhow!("proxy chain validation failed: {err}"))?;
        for w in &plan.warnings {
            warn!(warning = %w, "proxy chain PMTU warning");
        }

        // Preserve existing live SelectGroup selections overlaid on persisted disk selections.
        let mut selections = self.selection_persistence.load().unwrap_or_default();
        for (group, member) in self.policy_lookup.load().registry.current_selections() {
            selections.insert(group, member);
        }

        let dns_trait: Arc<dyn velum_core_types::DnsResolver> = self.dns_resolver.clone();
        let iface_provider = make_interface_provider(Arc::clone(&self.iface_monitor));
        let mut existing_bautas = self.bautas.lock().await;
        let mut existing_masques = self.masques.lock().await;

        let (outbound_registry, next_bautas, next_masques) = build_outbounds(
            &profile.general,
            &all_proxies,
            &plan,
            dns_trait,
            Arc::clone(&iface_provider),
            &existing_bautas,
        )
        .await?;

        let policy_registry =
            build_policy_registry(&profile, &loaded_ext, &outbound_registry, &selections)?;

        let policy_snapshot = Arc::new(PolicySnapshot {
            registry: Arc::clone(&policy_registry),
            planned: plan.nodes.clone(),
        });

        // Swap RouterEngine and PolicyLookup atomically.
        self.router_engine.swap(Arc::new(new_rule_snapshot));
        self.policy_lookup.swap(policy_snapshot);

        // Close any replaced or removed bauta and masque outbounds so old QUIC endpoints do not
        // leak across reloads.
        for (name, old_bauta) in existing_bautas.iter() {
            if !next_bautas
                .get(name)
                .is_some_and(|next| Arc::ptr_eq(old_bauta, next))
            {
                old_bauta.close();
            }
        }
        *existing_bautas = next_bautas;
        drop(existing_bautas);

        for (name, old_masque) in existing_masques.iter() {
            if !next_masques
                .get(name)
                .is_some_and(|next| Arc::ptr_eq(old_masque, next))
            {
                old_masque.close();
            }
        }
        *existing_masques = next_masques;
        drop(existing_masques);

        // Rebuild DnsEngine only when DNS configuration or Tier-2 proxy target changed, so hot
        // reloads of rules/proxies preserve active Fake-IP allocations.
        let tier2_policy_name = pick_tier2_dns_policy(&profile);
        let next_dns_fp = DnsFingerprint::from_profile(&profile, tier2_policy_name.clone());
        let mut fp_guard = self.dns_fingerprint.lock().await;
        let dns_changed = fp_guard.as_ref() != Some(&next_dns_fp);
        if dns_changed {
            let tier2_dialer = tier2_policy_name
                .as_deref()
                .and_then(|name| policy_registry.get(name));
            let pre_match = make_pre_match_fn(Arc::clone(&self.router_engine));
            let built_dns = build_dns_stack(
                &profile.general,
                &profile.hosts,
                tier2_dialer,
                Some(pre_match),
                iface_provider,
            );
            self.dns_resolver.swap(Arc::clone(&built_dns.engine));
            *self
                .tier1_upstream
                .write()
                .unwrap_or_else(|p| p.into_inner()) = built_dns.tier1_upstream;
            *self
                .tier2_upstream
                .write()
                .unwrap_or_else(|p| p.into_inner()) = built_dns.tier2_upstream;
            *fp_guard = Some(next_dns_fp);
        }
        drop(fp_guard);

        // Update InboundRouter if RouterConfig changed, sharing the daemon-wide shutdown channel
        // so previously spawned sessions observe daemon shutdown too (V001).
        let router_cfg = build_router_config(&profile.general);
        let current_router = self.inbound_router.load_full();
        let active_router = if current_router.config() == router_cfg {
            current_router
        } else {
            let next_dns: Arc<dyn velum_core_types::DnsResolver> = self.dns_resolver.clone();
            let next_policies: Arc<dyn PolicyLookup> = self.policy_lookup.clone();
            let next_router = Arc::new(InboundRouter::with_shutdown(
                Arc::clone(&self.router_engine),
                next_dns,
                next_policies,
                Arc::clone(&self.flow_tracker),
                Some(make_process_lookup_fn()),
                router_cfg,
                self.shutdown_tx.clone(),
            ));
            self.inbound_router.store(Arc::clone(&next_router));
            next_router
        };

        // Reconcile inbound and optional DNS listeners without touching unchanged ones.
        self.reconcile_listeners(&profile, active_router, dns_changed)
            .await?;

        // Persist updated active profile metadata before reconciling Enhanced Mode and system proxy
        // so `set_system_proxy` observes the updated `skip-proxy` list.
        {
            let mut active = self
                .active_profile
                .write()
                .unwrap_or_else(|p| p.into_inner());
            active.name = profile_name;
            active.path = profile_path;
            active.raw_text = raw_text;
            active.doc = doc;
            active.profile = profile.clone();
            active.external_resources = loaded_ext.statuses;
        }

        // Persist merged selections.
        let _ = self.selection_persistence.save(&selections);

        // Reconcile any active Enhanced Mode session and macOS system proxy settings against the
        // newly applied `[General]` config and listener bindings (V001).
        self.reconcile_enhanced_and_system_proxy(&profile.general)
            .await?;

        Ok(profile)
    }

    async fn reconcile_enhanced_and_system_proxy(
        &self,
        new_general: &velum_config_surge::GeneralConfig,
    ) -> Result<()> {
        let next_snapshot = EnhancedGeneralSnapshot::from_general(new_general);
        let mut enhanced_guard = self.enhanced_session.lock().await;
        if let Some(existing) = enhanced_guard.as_mut() {
            if existing.snapshot.requires_utun_rebuild(&next_snapshot) {
                let mut old_session = enhanced_guard
                    .take()
                    .expect("enhanced_session checked Some");
                if new_general.vif_lockdown {
                    // Transition `pf` to fail-closed `LockdownHold` BEFORE tearing down the old
                    // `utun` session so zero packets leak across the `utun` swap (V001).
                    old_session
                        .helper_client
                        .arm_pf(
                            true,
                            new_general.include_local_networks,
                            new_general.ipv6_vif,
                            None,
                        )
                        .await
                        .map_err(|err| {
                            anyhow!("failed to enter LockdownHold before utun rebuild: {err}")
                        })?;
                    let _ = old_session.shutdown_tx.send(true);
                    let _ = old_session.pump_task.await;
                    if let Err(err) = old_session.helper_client.clear_routes().await {
                        warn!(error = %err, "ClearRoutes failed during LockdownHold utun swap");
                    }
                    // Drop without `disarm_pf` so `velum-helper` holds `LockdownHold` until the
                    // replacement session opens a new `utun` and arms `ArmedLockdown`.
                    drop(old_session.helper_client);
                } else {
                    if let Err(err) =
                        stop_enhanced_session(old_session, &self.helper_engine_socket, true).await
                    {
                        warn!(error = %err, "error stopping previous Enhanced Mode session before rebuild");
                    }
                }

                match start_enhanced_session(
                    &self.helper_engine_socket,
                    new_general,
                    Arc::clone(&self.router_engine),
                    Arc::clone(&self.dns_resolver),
                    Arc::clone(&self.inbound_router),
                    Arc::clone(&self.flow_tracker),
                )
                .await
                {
                    Ok(new_session) => {
                        let utun_name = new_session.utun_name.as_str().to_owned();
                        let mtu = new_session.mtu;
                        let vif_lockdown = new_session.vif_lockdown;
                        *enhanced_guard = Some(new_session);
                        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                        tel.enhanced_mode_enabled = true;
                        tel.utun_interface = Some(utun_name);
                        tel.utun_mtu = Some(mtu);
                        tel.pf_anchor_active = true;
                        tel.lockdown_state = if vif_lockdown {
                            LockdownState::ArmedLockdown
                        } else {
                            LockdownState::ArmedFailOpen
                        };
                    }
                    Err(err) => {
                        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                        tel.enhanced_mode_enabled = false;
                        tel.utun_interface = None;
                        tel.utun_mtu = None;
                        tel.pf_anchor_active = new_general.vif_lockdown;
                        tel.lockdown_state = if new_general.vif_lockdown {
                            LockdownState::LockdownHold
                        } else {
                            LockdownState::Disarmed
                        };
                        return Err(anyhow!(
                            "failed to rebuild Enhanced Mode session on reload: {err}"
                        ));
                    }
                }
            } else if existing.snapshot.requires_in_place_update(&next_snapshot) {
                let utun = existing.utun_name.clone();
                existing
                    .helper_client
                    .clear_routes()
                    .await
                    .map_err(|err| anyhow!("ClearRoutes failed during reload: {err}"))?;
                existing
                    .helper_client
                    .set_routes(
                        utun.clone(),
                        new_general.ipv6_vif,
                        new_general.vif_lockdown,
                        new_general.include_local_networks,
                        new_general.tun_excluded_routes.clone(),
                    )
                    .await
                    .map_err(|err| anyhow!("SetRoutes failed during reload: {err}"))?;
                existing
                    .helper_client
                    .arm_pf(
                        new_general.vif_lockdown,
                        new_general.include_local_networks,
                        new_general.ipv6_vif,
                        Some(utun),
                    )
                    .await
                    .map_err(|err| anyhow!("ArmPf failed during reload: {err}"))?;
                existing.vif_lockdown = new_general.vif_lockdown;
                existing.snapshot = next_snapshot;

                let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                tel.pf_anchor_active = true;
                tel.lockdown_state = if new_general.vif_lockdown {
                    LockdownState::ArmedLockdown
                } else {
                    LockdownState::ArmedFailOpen
                };
            }
        }
        drop(enhanced_guard);

        let sys_proxy_enabled = self
            .telemetry
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .system_proxy_enabled;
        if sys_proxy_enabled {
            let bound = self.bound_addrs().await;
            let want_enabled = bound.http.is_some() || bound.socks5.is_some();
            self.set_system_proxy(want_enabled)
                .await
                .map_err(|err| anyhow!("failed to reconcile system proxy on reload: {err}"))?;
        }

        Ok(())
    }

    async fn reconcile_listeners(
        &self,
        profile: &VelumProfile,
        router: Arc<InboundRouter>,
        dns_changed: bool,
    ) -> Result<()> {
        let mut sup = self.listeners.lock().await;
        let router_cfg = router.config();
        let allow_wifi = profile.general.allow_wifi_access;

        // 1. HTTP listener: when the requested SocketAddr changes, bind the new socket BEFORE
        // stopping the old listener so bind errors never leave the daemon without a listener.
        let desired_http = profile
            .general
            .http_listen
            .map(|requested| SimpleListenerKey {
                requested,
                allow_wifi_access: allow_wifi,
                router_cfg,
            });
        if sup.http.as_ref().map(|r| &r.key) != desired_http.as_ref() {
            match desired_http {
                Some(key) => {
                    let same_addr = sup
                        .http
                        .as_ref()
                        .is_some_and(|old| old.key.requested == key.requested);
                    let listener = if same_addr {
                        if let Some(old) = sup.http.take() {
                            old.stop().await;
                        }
                        TcpListener::bind(key.requested).await.with_context(|| {
                            format!("failed to bind http-listen on {}", key.requested)
                        })?
                    } else {
                        let bound = TcpListener::bind(key.requested).await.with_context(|| {
                            format!("failed to bind http-listen on {}", key.requested)
                        })?;
                        if let Some(old) = sup.http.take() {
                            old.stop().await;
                        }
                        bound
                    };
                    let bound_addr = listener.local_addr()?;
                    let (tx, rx) = watch::channel(false);
                    let task_router = Arc::clone(&router);
                    let task = tokio::spawn(async move {
                        if let Err(err) =
                            serve_http_listener(listener, task_router, key.allow_wifi_access, rx)
                                .await
                        {
                            warn!(%bound_addr, error = %err, "HTTP listener exited with error");
                        }
                    });
                    info!(%bound_addr, "HTTP proxy listener bound");
                    sup.http = Some(RunningListener {
                        key,
                        bound_addr,
                        shutdown_tx: tx,
                        task,
                    });
                }
                None => {
                    if let Some(old) = sup.http.take() {
                        old.stop().await;
                    }
                }
            }
        }

        // 2. SOCKS5 listener.
        let desired_socks5 = profile
            .general
            .socks5_listen
            .map(|requested| SimpleListenerKey {
                requested,
                allow_wifi_access: allow_wifi,
                router_cfg,
            });
        if sup.socks5.as_ref().map(|r| &r.key) != desired_socks5.as_ref() {
            match desired_socks5 {
                Some(key) => {
                    let same_addr = sup
                        .socks5
                        .as_ref()
                        .is_some_and(|old| old.key.requested == key.requested);
                    let listener = if same_addr {
                        if let Some(old) = sup.socks5.take() {
                            old.stop().await;
                        }
                        TcpListener::bind(key.requested).await.with_context(|| {
                            format!("failed to bind socks5-listen on {}", key.requested)
                        })?
                    } else {
                        let bound = TcpListener::bind(key.requested).await.with_context(|| {
                            format!("failed to bind socks5-listen on {}", key.requested)
                        })?;
                        if let Some(old) = sup.socks5.take() {
                            old.stop().await;
                        }
                        bound
                    };
                    let bound_addr = listener.local_addr()?;
                    let (tx, rx) = watch::channel(false);
                    let task_router = Arc::clone(&router);
                    let task = tokio::spawn(async move {
                        if let Err(err) =
                            serve_socks5_listener(listener, task_router, key.allow_wifi_access, rx)
                                .await
                        {
                            warn!(%bound_addr, error = %err, "SOCKS5 listener exited with error");
                        }
                    });
                    info!(%bound_addr, "SOCKS5 proxy listener bound");
                    sup.socks5 = Some(RunningListener {
                        key,
                        bound_addr,
                        shutdown_tx: tx,
                        task,
                    });
                }
                None => {
                    if let Some(old) = sup.socks5.take() {
                        old.stop().await;
                    }
                }
            }
        }

        // 3. Local Telegram MTProto listener (requires both mtproto-listen and mtproto-secret).
        let desired_mtproto = match (
            profile.general.mtproto_listen,
            profile.general.mtproto_secret.as_ref(),
        ) {
            (Some(requested), Some(secret)) => Some(MtProtoListenerKey {
                requested,
                allow_wifi_access: allow_wifi,
                prefer_ipv6: profile.general.ipv6,
                secret_bytes: secret.as_bytes().to_vec(),
                router_cfg,
            }),
            _ => None,
        };
        if sup.mtproto.as_ref().map(|r| &r.key) != desired_mtproto.as_ref() {
            match desired_mtproto {
                Some(key) => {
                    let inbound_secret = MtProtoInboundSecret::from_raw_bytes(&key.secret_bytes)
                        .map_err(|err| anyhow!("invalid mtproto-secret: {err}"))?;
                    let mut dc_map = DcEndpointMap::official();
                    for &(dc, v4, v6) in &self.options.mtproto_dc_overrides {
                        dc_map.insert_dc(dc, v4, v6);
                    }
                    let mut mt_cfg = MtProtoConfig::new(inbound_secret);
                    mt_cfg.dc_map = dc_map;
                    mt_cfg.prefer_ipv6 = key.prefer_ipv6;
                    mt_cfg.allow_wifi_access = key.allow_wifi_access;

                    let same_addr = sup
                        .mtproto
                        .as_ref()
                        .is_some_and(|old| old.key.requested == key.requested);
                    let listener = if same_addr {
                        if let Some(old) = sup.mtproto.take() {
                            old.stop().await;
                        }
                        TcpListener::bind(key.requested).await.with_context(|| {
                            format!("failed to bind mtproto-listen on {}", key.requested)
                        })?
                    } else {
                        let bound = TcpListener::bind(key.requested).await.with_context(|| {
                            format!("failed to bind mtproto-listen on {}", key.requested)
                        })?;
                        if let Some(old) = sup.mtproto.take() {
                            old.stop().await;
                        }
                        bound
                    };
                    let bound_addr = listener.local_addr()?;
                    let (tx, rx) = watch::channel(false);
                    let task_router = Arc::clone(&router);
                    let task = tokio::spawn(async move {
                        if let Err(err) =
                            serve_mtproto_listener(listener, task_router, Arc::new(mt_cfg), rx)
                                .await
                        {
                            warn!(%bound_addr, error = %err, "MTProto listener exited with error");
                        }
                    });
                    info!(%bound_addr, "MTProto proxy listener bound");
                    sup.mtproto = Some(RunningListener {
                        key,
                        bound_addr,
                        shutdown_tx: tx,
                        task,
                    });
                }
                None => {
                    if let Some(old) = sup.mtproto.take() {
                        old.stop().await;
                    }
                }
            }
        }

        // 4. Optional local UDP+TCP DNS listener (`--dns-listen`).
        if let Some(dns_req) = self.dns_listen_arg
            && (sup.dns.is_none() || dns_changed)
        {
            let target_addr = match sup.dns.take() {
                Some(old) => {
                    let prev_addr = old.udp_addr;
                    old.stop().await;
                    // Preserve the originally assigned ephemeral port across reloads when `:0`
                    // was supplied on startup.
                    if dns_req.port() == 0 {
                        prev_addr
                    } else {
                        dns_req
                    }
                }
                None => dns_req,
            };
            let (udp_sock, tcp_listener, udp_addr, tcp_addr) =
                bind_dns_udp_and_tcp(target_addr).await?;
            let (tx, rx_udp) = watch::channel(false);
            let rx_tcp = tx.subscribe();
            let dns_engine = self.dns_resolver.load();
            let engine_for_udp = Arc::clone(&dns_engine);
            let udp_task = tokio::spawn(async move {
                if let Err(err) = serve_udp_socket(engine_for_udp, udp_sock, rx_udp).await {
                    warn!(%udp_addr, error = %err, "UDP DNS listener exited with error");
                }
            });
            let tcp_task = tokio::spawn(async move {
                if let Err(err) = serve_tcp_listener(dns_engine, tcp_listener, rx_tcp).await {
                    warn!(%tcp_addr, error = %err, "TCP DNS listener exited with error");
                }
            });
            info!(%udp_addr, %tcp_addr, "local DNS UDP+TCP listener bound");
            sup.dns = Some(RunningDnsServer {
                udp_addr,
                tcp_addr,
                shutdown_tx: tx,
                udp_task,
                tcp_task,
            });
        }

        Ok(())
    }

    /// Returns the currently bound listener socket addresses.
    pub(crate) async fn bound_addrs(&self) -> BoundAddrs {
        let sup = self.listeners.lock().await;
        BoundAddrs {
            http: sup.http.as_ref().map(|l| l.bound_addr),
            socks5: sup.socks5.as_ref().map(|l| l.bound_addr),
            mtproto: sup.mtproto.as_ref().map(|l| l.bound_addr),
            dns_udp: sup.dns.as_ref().map(|d| d.udp_addr),
            dns_tcp: sup.dns.as_ref().map(|d| d.tcp_addr),
            control_socket: self.control_socket.clone(),
        }
    }

    /// Refreshes remote external resources and triggers a hot reload of the active profile.
    pub(crate) async fn refresh_external_resources(
        self: &Arc<Self>,
        name: Option<&str>,
    ) -> Result<Vec<ExternalResourceStatus>> {
        let (profile, active_name, active_path, raw_text) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.clone(),
                guard.name.clone(),
                guard.path.clone(),
                guard.raw_text.clone(),
            )
        };

        let dialer = {
            let snap = self.policy_lookup.load();
            pick_tier2_dns_policy(&profile)
                .and_then(|p| snap.registry.get(&p))
                .or_else(|| snap.registry.get("DIRECT"))
                .ok_or_else(|| anyhow!("no DIRECT outbound available for resource refresh"))?
        };

        let errors =
            refresh_remote_resources(&profile, name, &self.cache, &self.fetcher, dialer.as_ref())
                .await;
        let _ = self
            .apply_profile(active_name, active_path, raw_text)
            .await?;

        if !errors.is_empty() {
            warn!(errors = ?errors, "some external resources failed to refresh");
        }
        let statuses = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .external_resources
            .clone();
        Ok(statuses)
    }

    /// Enables Enhanced Mode (`utun` + `netstack-utun` + `velum-helper`), keeping the
    /// `HelperEngineClient` connection alive for the session's entire lifetime (V001).
    pub(crate) async fn enable_enhanced_mode(&self) -> std::result::Result<(), EnhancedModeError> {
        let mut guard = self.enhanced_session.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.pump_task.is_finished() {
                return Ok(());
            }
            if let Some(dead) = guard.take() {
                let _ = stop_enhanced_session(dead, &self.helper_engine_socket, true).await;
            }
        }

        let general = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .general
            .clone();

        let session = start_enhanced_session(
            &self.helper_engine_socket,
            &general,
            Arc::clone(&self.router_engine),
            Arc::clone(&self.dns_resolver),
            Arc::clone(&self.inbound_router),
            Arc::clone(&self.flow_tracker),
        )
        .await?;

        let utun_name = session.utun_name.as_str().to_owned();
        let mtu = session.mtu;
        let vif_lockdown = session.vif_lockdown;
        *guard = Some(session);
        drop(guard);

        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.enhanced_mode_enabled = true;
        tel.utun_interface = Some(utun_name);
        tel.utun_mtu = Some(mtu);
        tel.pf_anchor_active = true;
        tel.lockdown_state = if vif_lockdown {
            LockdownState::ArmedLockdown
        } else {
            LockdownState::ArmedFailOpen
        };
        Ok(())
    }

    /// Disables Enhanced Mode cleanly (`unpublish_dns`, `clear_routes`, `disarm_pf`) before
    /// closing the persistent `HelperEngineClient` so `velum-helper` transitions to `Disarmed`
    /// (V001).
    pub(crate) async fn disable_enhanced_mode(&self) -> Result<()> {
        let session = {
            let mut guard = self.enhanced_session.lock().await;
            guard.take()
        };

        let result = if let Some(active) = session {
            stop_enhanced_session(active, &self.helper_engine_socket, true).await
        } else {
            Ok(())
        };

        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.enhanced_mode_enabled = false;
        tel.utun_interface = None;
        tel.utun_mtu = None;
        tel.pf_anchor_active = false;
        tel.lockdown_state = LockdownState::Disarmed;
        result
    }

    /// Configures or clears macOS system proxy settings, reusing the active Enhanced Mode
    /// `HelperEngineClient` when running so `velum-helper`'s active engine session is never
    /// superseded (V001).
    pub(crate) async fn set_system_proxy(
        &self,
        enabled: bool,
    ) -> std::result::Result<(), EnhancedModeError> {
        let bound = self.bound_addrs().await;
        let skip_hosts = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .general
            .skip_proxy
            .clone();

        let mut enhanced_guard = self.enhanced_session.lock().await;
        let res = if let Some(session) = enhanced_guard.as_mut() {
            if enabled {
                session
                    .helper_client
                    .set_system_proxy(
                        bound.http.map(|a| a.port()),
                        bound.socks5.map(|a| a.port()),
                        skip_hosts,
                    )
                    .await
            } else {
                session.helper_client.clear_system_proxy().await
            }
        } else {
            drop(enhanced_guard);
            let mut client = HelperEngineClient::connect(&self.helper_engine_socket)
                .await
                .map_err(|err| {
                    EnhancedModeError::Unavailable(format!(
                        "velum-helper engine socket unavailable: {err}"
                    ))
                })?;
            if enabled {
                client
                    .set_system_proxy(
                        bound.http.map(|a| a.port()),
                        bound.socks5.map(|a| a.port()),
                        skip_hosts,
                    )
                    .await
            } else {
                client.clear_system_proxy().await
            }
        };

        res.map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
        self.telemetry
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_proxy_enabled = enabled;
        Ok(())
    }

    /// Arms or disarms fail-closed `pf` `com.velum` lockdown, reusing the active Enhanced Mode
    /// session when running so the DNS leak guard (`ArmedFailOpen`) remains enforced under
    /// Enhanced Mode (V001).
    pub(crate) async fn set_lockdown(
        &self,
        enabled: bool,
    ) -> std::result::Result<(), EnhancedModeError> {
        let (include_local, ipv6_vif) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.general.include_local_networks,
                guard.profile.general.ipv6_vif,
            )
        };

        let mut enhanced_guard = self.enhanced_session.lock().await;
        if let Some(session) = enhanced_guard.as_mut() {
            let utun = session.utun_name.clone();
            session
                .helper_client
                .arm_pf(enabled, include_local, ipv6_vif, Some(utun))
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            session.vif_lockdown = enabled;
            session.snapshot.vif_lockdown = enabled;
            drop(enhanced_guard);

            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.pf_anchor_active = true;
            tel.lockdown_state = if enabled {
                LockdownState::ArmedLockdown
            } else {
                LockdownState::ArmedFailOpen
            };
            return Ok(());
        }
        drop(enhanced_guard);

        let mut client = HelperEngineClient::connect(&self.helper_engine_socket)
            .await
            .map_err(|err| {
                EnhancedModeError::Unavailable(format!(
                    "velum-helper engine socket unavailable: {err}"
                ))
            })?;
        if enabled {
            client
                .arm_pf(true, include_local, ipv6_vif, None)
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.pf_anchor_active = true;
            tel.lockdown_state = LockdownState::LockdownHold;
        } else {
            if let Err(err) = client.unpublish_dns().await {
                warn!(error = %err, "UnpublishDns failed during standalone SetLockdown(false)");
            }
            if let Err(err) = client.clear_routes().await {
                warn!(error = %err, "ClearRoutes failed during standalone SetLockdown(false)");
            }
            if let Err(err) = client.clear_system_proxy().await {
                warn!(error = %err, "ClearSystemProxy failed during standalone SetLockdown(false)");
            }
            client
                .disarm_pf()
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.pf_anchor_active = false;
            tel.lockdown_state = LockdownState::Disarmed;
            tel.system_proxy_enabled = false;
        }
        Ok(())
    }

    /// Triggers a time-bounded captive-portal bypass exclusively over `helper-engine.sock`,
    /// reusing the active Enhanced Mode `HelperEngineClient` when running so `velum-helper`'s
    /// active engine session is never superseded (V001).
    pub(crate) async fn trigger_captive_bypass(
        &self,
        duration_secs: u16,
    ) -> std::result::Result<(), CaptiveBypassError> {
        let mut enhanced_guard = self.enhanced_session.lock().await;
        let res = if let Some(session) = enhanced_guard.as_mut() {
            session
                .helper_client
                .captive_portal_bypass(duration_secs)
                .await
        } else {
            drop(enhanced_guard);
            let mut client = HelperEngineClient::connect(&self.helper_engine_socket)
                .await
                .map_err(|err| {
                    CaptiveBypassError::Unavailable(format!(
                        "velum-helper engine socket '{}' unavailable: {err}",
                        self.helper_engine_socket.display()
                    ))
                })?;
            client.captive_portal_bypass(duration_secs).await
        };

        match res {
            Ok((mode, pf_anchor_loaded)) => {
                let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                tel.lockdown_state = map_helper_lockdown_state(mode);
                tel.pf_anchor_active = pf_anchor_loaded;
                Ok(())
            }
            Err(HelperIpcError::Validation(msg) | HelperIpcError::Remote(msg)) => {
                Err(CaptiveBypassError::InvalidRequest(msg))
            }
            Err(err) => Err(CaptiveBypassError::Internal(err.to_string())),
        }
    }

    /// Queries `velum-helper` once on startup (when `helper-engine.sock` exists and before any
    /// Enhanced Mode session starts) so boot/crash `LockdownHold` is immediately visible in
    /// `GetOverview` (V001).
    pub(crate) async fn sync_initial_helper_status(&self) {
        if !self.helper_engine_socket.exists() {
            return;
        }
        let Ok(mut client) = HelperEngineClient::connect(&self.helper_engine_socket).await else {
            debug!(
                socket = %self.helper_engine_socket.display(),
                "velum-helper engine socket not reachable during startup status sync"
            );
            return;
        };
        match client.get_status().await {
            Ok((mode, pf_anchor_loaded)) => {
                let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                tel.lockdown_state = map_helper_lockdown_state(mode);
                tel.pf_anchor_active = pf_anchor_loaded;
            }
            Err(err) => {
                debug!(error = %err, "initial velum-helper GetStatus query failed");
            }
        }
    }

    /// Stops Enhanced Mode, all listeners, active flows, and `bauta`/`masque` endpoints cleanly.
    pub(crate) async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.inbound_router.load().shutdown();

        let enhanced = {
            let mut guard = self.enhanced_session.lock().await;
            guard.take()
        };
        if let Some(session) = enhanced {
            // On graceful shutdown with `vif_lockdown == false`, tear down routes/DNS/pf cleanly;
            // when `vif_lockdown == true`, stop the pump and drop `helper_client` so
            // `velum-helper` holds fail-closed `LockdownHold` across daemon restarts (V001).
            let disarm_helper = !session.vif_lockdown;
            let _ = stop_enhanced_session(session, &self.helper_engine_socket, disarm_helper).await;
        }

        let mut sup = self.listeners.lock().await;
        sup.stop_all().await;
        drop(sup);

        let bautas = self.bautas.lock().await;
        for bauta in bautas.values() {
            bauta.close();
        }
        drop(bautas);

        let masques = self.masques.lock().await;
        for masque in masques.values() {
            masque.close();
        }
    }
}

/// Live running `velumd` instance exposing bound addresses and clean shutdown control.
pub struct VelumRuntime {
    state: Arc<DaemonState>,
    control_shutdown_tx: watch::Sender<bool>,
    control_task: Option<JoinHandle<()>>,
    sparkline_task: JoinHandle<()>,
    iface_task: JoinHandle<()>,
}

impl VelumRuntime {
    /// Starts `velumd` with `cli` and `options`, binding all configured proxy, DNS, and control
    /// sockets before returning and emitting `tracing::info!("velumd ready")` (V001).
    pub async fn start(
        cli: Cli,
        options: EngineOptions,
        log_buffer: Arc<RedactedLogBuffer>,
    ) -> Result<Self> {
        let paths = cli.resolve_paths()?;
        let raw_text = tokio::fs::read_to_string(&paths.config_path)
            .await
            .with_context(|| format!("failed to read profile '{}'", paths.config_path.display()))?;

        let state = Self::init_state(&cli, &paths, options, log_buffer).await?;
        state.sync_initial_helper_status().await;
        let profile = state
            .apply_profile(
                paths.profile_name.clone(),
                paths.config_path.clone(),
                raw_text,
            )
            .await?;

        for warning in &profile.warnings {
            warn!(
                line = ?warning.line,
                section = ?warning.section,
                code = ?warning.code,
                "{}",
                warning.message
            );
        }

        // Bind control RPC Unix domain socket before emitting readiness.
        let (control_listener, control_owner_uid) = bind_control_unix_socket(&cli.control_socket)?;
        let handler: Arc<dyn velum_control::ControlHandler> =
            Arc::new(DaemonControlHandler::new(Arc::clone(&state)));
        let (control_shutdown_tx, control_shutdown_rx) = watch::channel(false);
        let peer_verifier =
            build_control_peer_verifier(state.options.skip_control_peer_verify, control_owner_uid);
        let control_socket_log = cli.control_socket.clone();
        let control_task = tokio::spawn(async move {
            if let Err(err) = velum_control::serve_unix_socket(
                control_listener,
                handler,
                peer_verifier,
                control_shutdown_rx,
            )
            .await
            {
                warn!(
                    socket = %control_socket_log.display(),
                    error = %err,
                    "control RPC listener exited with error"
                );
            }
        });

        // Start 1-second throughput sparkline sampler and physical interface monitor refresh.
        let sparkline_state = Arc::clone(&state);
        let sparkline_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let totals = sparkline_state.flow_tracker.totals();
                let tx = totals.tcp_tx.saturating_add(totals.udp_tx);
                let rx = totals.tcp_rx.saturating_add(totals.udp_rx);
                sparkline_state
                    .sparkline
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .record_totals(tx, rx);
            }
        });
        let iface_task = state
            .iface_monitor
            .spawn_refresh_loop(Duration::from_secs(10));

        info!(
            control_socket = %cli.control_socket.display(),
            profile = %paths.profile_name,
            "velumd ready"
        );

        Ok(Self {
            state,
            control_shutdown_tx,
            control_task: Some(control_task),
            sparkline_task,
            iface_task,
        })
    }

    async fn init_state(
        cli: &Cli,
        paths: &ResolvedPaths,
        options: EngineOptions,
        log_buffer: Arc<RedactedLogBuffer>,
    ) -> Result<Arc<DaemonState>> {
        ensure_private_dir(&paths.state_dir, true).with_context(|| {
            format!(
                "failed to create state directory '{}'",
                paths.state_dir.display()
            )
        })?;
        ensure_private_dir(&paths.profile_dir, false).with_context(|| {
            format!(
                "failed to create profile directory '{}'",
                paths.profile_dir.display()
            )
        })?;

        let cache = ResourceCache::new(paths.state_dir.join("cache"));
        let fetcher = ResourceFetcher::new()
            .map_err(|err| anyhow!("failed to initialize HTTPS resource fetcher: {err}"))?;
        let selection_persistence =
            SelectionPersistence::new(paths.state_dir.join("select-state.json"));
        let iface_monitor = Arc::new(PhysicalInterfaceMonitor::new());

        let initial_snapshot = Arc::new(RouterSnapshot::new(
            Vec::new(),
            Arc::new(velum_rule_engine::EmptyGeoAsn),
            Vec::new(),
        ));
        let router_engine = Arc::new(RouterEngine::new(initial_snapshot));

        let initial_dns = Arc::new(DnsEngine::new(velum_dns_fakeip::DnsEngineConfig::default()));
        let dns_resolver = Arc::new(SwappableDnsResolver::new(initial_dns));

        let initial_dns_trait: Arc<dyn velum_core_types::DnsResolver> = dns_resolver.clone();
        let direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
            "DIRECT",
            Some(Arc::clone(&initial_dns_trait)),
            OutIpVersionPref::V4Only,
            Some(make_interface_provider(Arc::clone(&iface_monitor))),
        ));
        let reject: Arc<dyn OutboundDialer> = Arc::new(RejectOutbound::default());
        let initial_registry =
            PolicyRegistry::build(vec![direct, reject], Vec::new(), &BTreeMap::new())
                .map_err(|err| anyhow!("initial policy registry build failed: {err}"))?;
        let policy_lookup = Arc::new(SwappablePolicyLookup::new(Arc::new(PolicySnapshot {
            registry: Arc::new(initial_registry),
            planned: HashMap::new(),
        })));
        let flow_tracker = Arc::new(FlowTracker::new());
        let (shutdown_tx, _) = watch::channel(false);
        let initial_policies_trait: Arc<dyn PolicyLookup> = policy_lookup.clone();
        let initial_router = Arc::new(InboundRouter::with_shutdown(
            Arc::clone(&router_engine),
            initial_dns_trait,
            initial_policies_trait,
            Arc::clone(&flow_tracker),
            Some(make_process_lookup_fn()),
            RouterConfig::default(),
            shutdown_tx.clone(),
        ));

        let empty_doc = ProfileDocument::default();
        let empty_profile = empty_doc
            .compile()
            .map_err(|err| anyhow!("empty profile compile failed: {err}"))?;

        Ok(Arc::new(DaemonState {
            started_at: Instant::now(),
            profile_dir: paths.profile_dir.clone(),
            control_socket: cli.control_socket.clone(),
            helper_engine_socket: cli.helper_engine_socket.clone(),
            dns_listen_arg: cli.dns_listen,
            options,
            cache,
            fetcher,
            selection_persistence,
            iface_monitor,
            router_engine,
            dns_resolver,
            tier1_upstream: RwLock::new(None),
            tier2_upstream: RwLock::new(None),
            policy_lookup,
            flow_tracker,
            inbound_router: Arc::new(ArcSwap::from(initial_router)),
            active_profile: RwLock::new(ActiveProfileState {
                name: paths.profile_name.clone(),
                path: paths.config_path.clone(),
                raw_text: String::new(),
                doc: empty_doc,
                profile: empty_profile,
                external_resources: Vec::new(),
            }),
            telemetry: RwLock::new(RuntimeTelemetry::default()),
            sparkline: Mutex::new(SparklineState::new()),
            log_buffer,
            shutdown_tx,
            bautas: AsyncMutex::new(HashMap::new()),
            masques: AsyncMutex::new(HashMap::new()),
            dns_fingerprint: AsyncMutex::new(None),
            listeners: AsyncMutex::new(ListenerSupervisor::new()),
            enhanced_session: AsyncMutex::new(None),
            reload_lock: AsyncMutex::new(()),
        }))
    }

    /// Returns the actual bound socket addresses of all active listeners.
    pub async fn bound_addrs(&self) -> BoundAddrs {
        self.state.bound_addrs().await
    }

    /// Triggers a live hot reload from disk (used by `SIGHUP` and tests).
    pub async fn reload_from_disk(&self) -> Result<()> {
        let (name, path) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.path.clone())
        };
        let raw = tokio::fs::read_to_string(&path)
            .await
            .with_context(|| format!("failed to read profile '{}'", path.display()))?;
        let _ = self.state.apply_profile(name, path, raw).await?;
        Ok(())
    }

    /// Waits for `SIGINT` / `SIGTERM` while servicing `SIGHUP` live reloads, then shuts down
    /// gracefully and removes the control socket file.
    pub async fn run_until_signal(self) -> Result<()> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigint = signal(SignalKind::interrupt())?;
            let mut sigterm = signal(SignalKind::terminate())?;
            let mut sighup = signal(SignalKind::hangup())?;

            loop {
                tokio::select! {
                    _ = sigint.recv() => {
                        info!("received SIGINT; shutting down velumd");
                        break;
                    }
                    _ = sigterm.recv() => {
                        info!("received SIGTERM; shutting down velumd");
                        break;
                    }
                    _ = sighup.recv() => {
                        info!("received SIGHUP; reloading active profile");
                        if let Err(err) = self.reload_from_disk().await {
                            warn!(error = %err, "SIGHUP hot reload failed; keeping previous state");
                        }
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await?;
        }

        self.shutdown().await;
        Ok(())
    }

    /// Gracefully stops all listeners, active flows, background samplers, and removes the Unix
    /// control socket file.
    pub async fn shutdown(mut self) {
        self.sparkline_task.abort();
        self.iface_task.abort();
        let _ = self.control_shutdown_tx.send(true);
        if let Some(task) = self.control_task.take() {
            let _ = task.await;
        }
        self.state.shutdown().await;
        let _ = std::fs::remove_file(&self.state.control_socket);
    }
}

fn ensure_private_dir(dir: &Path, enforce_existing: bool) -> Result<()> {
    let existed = dir.exists();
    if !existed {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    #[cfg(unix)]
    if !existed || enforce_existing {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `contents` to `dest` via a sibling `0o600` temp file, `sync_all`, and
/// `rename` so crashes never leave a truncated profile on disk (V001).
pub(crate) fn atomic_write_private_file(dest: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent, false)
        .with_context(|| format!("failed to create directory '{}'", parent.display()))?;

    let stem = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profile.conf");
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, dest)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed atomic write to '{}'", dest.display()));
    }
    Ok(())
}

async fn bind_dns_udp_and_tcp(
    requested: SocketAddr,
) -> Result<(Arc<UdpSocket>, TcpListener, SocketAddr, SocketAddr)> {
    if requested.port() != 0 {
        let udp = Arc::new(
            UdpSocket::bind(requested)
                .await
                .with_context(|| format!("failed to bind UDP DNS on {requested}"))?,
        );
        let tcp = TcpListener::bind(requested)
            .await
            .with_context(|| format!("failed to bind TCP DNS on {requested}"))?;
        let udp_addr = udp.local_addr()?;
        let tcp_addr = tcp.local_addr()?;
        return Ok((udp, tcp, udp_addr, tcp_addr));
    }

    // When port 0 is requested, pair UDP and TCP on the same ephemeral port when available.
    for _ in 0..8 {
        let udp = Arc::new(UdpSocket::bind(requested).await?);
        let udp_addr = udp.local_addr()?;
        if let Ok(tcp) = TcpListener::bind(udp_addr).await {
            let tcp_addr = tcp.local_addr()?;
            return Ok((udp, tcp, udp_addr, tcp_addr));
        }
    }
    let udp = Arc::new(UdpSocket::bind(requested).await?);
    let tcp = TcpListener::bind(requested).await?;
    let udp_addr = udp.local_addr()?;
    let tcp_addr = tcp.local_addr()?;
    Ok((udp, tcp, udp_addr, tcp_addr))
}

#[cfg(unix)]
fn bind_control_unix_socket(path: &Path) -> Result<(tokio::net::UnixListener, u32)> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    bail!(
                        "refusing to bind control socket inside non-directory or symlink '{}'",
                        parent.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed to create control socket directory '{}'",
                        parent.display()
                    )
                })?;
                let created_meta = std::fs::symlink_metadata(parent).with_context(|| {
                    format!(
                        "failed to lstat control socket directory '{}'",
                        parent.display()
                    )
                })?;
                if created_meta.file_type().is_symlink() || !created_meta.file_type().is_dir() {
                    bail!(
                        "refusing to bind control socket inside non-directory or symlink '{}'",
                        parent.display()
                    );
                }
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to lstat control socket directory '{}'",
                        parent.display()
                    )
                });
            }
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(path).with_context(|| {
                    format!("failed to remove stale control socket '{}'", path.display())
                })?;
            } else {
                bail!(
                    "refusing to overwrite non-socket path '{}' for --control-socket",
                    path.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to lstat control socket '{}'", path.display()));
        }
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("failed to bind control Unix socket '{}'", path.display()))?;
    let pre_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to lstat bound control socket '{}'", path.display()))?;
    if !pre_meta.file_type().is_socket() {
        bail!(
            "refusing to chmod non-socket path '{}' for --control-socket",
            path.display()
        );
    }
    // Allow local console `admin` operators to connect(2) when `velumd` runs as `_velum:_velum`;
    // `verify_unix_peer` rejects unauthorized UIDs before reading a single byte (V001).
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).with_context(|| {
        format!(
            "failed to set 0o666 permissions on control socket '{}'",
            path.display()
        )
    })?;
    let post_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat control socket '{}'", path.display()))?;
    if !post_meta.file_type().is_socket() {
        bail!(
            "bound control socket path '{}' is no longer a socket",
            path.display()
        );
    }
    Ok((listener, post_meta.uid()))
}

#[cfg(unix)]
fn build_control_peer_verifier(skip: bool, self_uid: u32) -> Option<velum_control::PeerVerifier> {
    if skip {
        return None;
    }
    let allowed_uids = if self_uid == 0 {
        vec![0]
    } else {
        vec![self_uid, 0]
    };
    // Verify local control RPC peers via `LOCAL_PEERTOKEN` (macOS) or `SO_PEERCRED` (Linux),
    // permitting the daemon UID, `root`, and macOS `admin` group operators (V001).
    Some(Arc::new(move |stream: &tokio::net::UnixStream| {
        velum_platform_apple::verify_unix_peer(
            stream,
            &velum_platform_apple::PeerAuthPolicy::UidAllowlist {
                allowed_uids: allowed_uids.clone(),
                allow_admin_gid: true,
            },
        )
        .map(|_| ())
        .map_err(|err| err.to_string())
    }))
}

fn make_interface_provider(monitor: Arc<PhysicalInterfaceMonitor>) -> InterfaceIndexProvider {
    Arc::new(move || monitor.current().map(|iface| iface.index))
}

fn make_process_lookup_fn() -> ProcessLookupFn {
    Arc::new(|proto, src, dst| {
        lookup_local_socket_process(proto, src, dst)
            .map(|info| (info.pid, info.name, info.exe_path))
    })
}

fn make_pre_match_fn(router_engine: Arc<RouterEngine>) -> PreMatchRejectFn {
    Arc::new(move |domain: &str| router_engine.evaluate_dns_pre_match(domain).is_some())
}

fn build_router_config(general: &velum_config_surge::GeneralConfig) -> RouterConfig {
    RouterConfig {
        block_quic: match general.block_quic {
            CfgBlockQuicMode::Off => InboundBlockQuicMode::Off,
            CfgBlockQuicMode::On => InboundBlockQuicMode::On,
            CfgBlockQuicMode::All => InboundBlockQuicMode::All,
        },
        udp_unsupported_reject: matches!(
            general.udp_policy_not_supported_behaviour,
            UdpUnsupportedBehaviour::Reject
        ),
        sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
        enable_sniff: true,
    }
}

fn extract_active_rules_text(doc: &ProfileDocument) -> String {
    let mut lines = Vec::new();
    for _ in 0..doc.preamble.len() {
        lines.push(String::new());
    }
    for section in &doc.sections {
        // Keep exact 1-based line alignment with the original `.conf` file so Decision Inspector
        // `rule_line` points directly to the source line.
        lines.push(String::new());
        if section.name.eq_ignore_ascii_case("Rule") {
            for raw in &section.lines {
                lines.push(raw.text.clone());
            }
        } else {
            for _ in 0..section.lines.len() {
                lines.push(String::new());
            }
        }
    }
    lines.join("\n")
}

fn collect_all_proxies(
    profile: &VelumProfile,
    sub_proxies: &HashMap<String, Vec<NamedProxy>>,
) -> HashMap<String, NamedProxy> {
    let mut map = HashMap::new();
    for proxy in &profile.proxies {
        map.insert(proxy.name.clone(), proxy.clone());
    }
    for list in sub_proxies.values() {
        for proxy in list {
            map.entry(proxy.name.clone())
                .or_insert_with(|| proxy.clone());
        }
    }
    map
}

fn build_chain_specs(
    proxies: &[NamedProxy],
    sub_proxies: &HashMap<String, Vec<NamedProxy>>,
) -> Vec<ProxyChainSpec> {
    let mut seen = HashSet::new();
    let mut specs = Vec::new();

    for proxy in proxies
        .iter()
        .chain(sub_proxies.values().flat_map(|v| v.iter()))
    {
        if !seen.insert(proxy.name.clone()) {
            continue;
        }
        let (protocol, underlying_proxy) = match &proxy.config {
            ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => (ChainProtocol::Direct, None),
            ProxyConfig::BuiltIn(
                BuiltInPolicy::Reject | BuiltInPolicy::RejectTinygif | BuiltInPolicy::RejectDrop,
            ) => (ChainProtocol::Reject, None),
            ProxyConfig::Bauta(cfg) => (
                ChainProtocol::Bauta { fec: cfg.fec },
                cfg.underlying_proxy.clone(),
            ),
            ProxyConfig::Masque(cfg) => (ChainProtocol::Masque, cfg.underlying_proxy.clone()),
            ProxyConfig::Shadowsocks(cfg) => {
                let cipher = map_ss_cipher(cfg.cipher);
                let eih_count = if cipher.is_2022() {
                    cfg.eih.len() + cfg.password.as_str().matches(':').count()
                } else {
                    cfg.eih.len()
                };
                (
                    ChainProtocol::Shadowsocks {
                        cipher,
                        udp_relay: cfg.udp_relay,
                        eih_count,
                    },
                    cfg.underlying_proxy.clone(),
                )
            }
        };
        specs.push(ProxyChainSpec {
            name: proxy.name.clone(),
            protocol,
            underlying_proxy,
        });
    }

    specs
}

fn validate_group_dag(
    profile: &VelumProfile,
    planned_proxies: &HashMap<String, PlannedProxy>,
) -> Result<()> {
    let mut leaves: Vec<Arc<dyn OutboundDialer>> = Vec::new();
    let mut leaf_names = HashSet::new();
    for builtin in ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"] {
        leaf_names.insert(builtin.to_owned());
        leaves.push(Arc::new(RejectOutbound::new(builtin)));
    }
    for name in planned_proxies.keys() {
        if leaf_names.insert(name.clone()) {
            leaves.push(Arc::new(RejectOutbound::new(name.clone())));
        }
    }

    let mut specs = Vec::new();
    for grp in &profile.proxy_groups {
        // Subscription-only groups without static members are allowed during offline `--check`
        // because remote `policy-path` nodes are loaded at runtime.
        if grp.members.is_empty()
            && grp.include_other_groups.is_empty()
            && !grp.policy_paths.is_empty()
        {
            continue;
        }
        specs.push(GroupSpec {
            name: grp.name.clone(),
            kind: map_group_kind(grp.kind),
            members: grp.members.clone(),
            include_other_groups: grp.include_other_groups.clone(),
            smart_config: None,
            hidden: grp.hidden,
            test_url: grp.test_url.clone(),
            test_udp: None,
        });
    }

    let _ = PolicyRegistry::build(leaves, specs, &BTreeMap::new())
        .map_err(|err| anyhow!("proxy group validation failed: {err}"))?;
    Ok(())
}

type BuiltOutbounds = (
    OutboundRegistry,
    HashMap<String, Arc<BautaOutbound>>,
    HashMap<String, Arc<MasqueOutbound>>,
);

async fn build_outbounds(
    general: &velum_config_surge::GeneralConfig,
    proxies: &HashMap<String, NamedProxy>,
    plan: &velum_outbound::ChainPlan,
    dns: Arc<dyn velum_core_types::DnsResolver>,
    iface_provider: InterfaceIndexProvider,
    existing_bautas: &HashMap<String, Arc<BautaOutbound>>,
) -> Result<BuiltOutbounds> {
    let mut registry = OutboundRegistry::new();
    let mut next_bautas = HashMap::new();
    let mut next_masques = HashMap::new();

    // Underlay IPv6 invariant: `general.ipv6 == false` restricts local physical underlay dials
    // (`DirectOutbound` and unchained proxy servers with `ip-version = dual`) to IPv4 while inner
    // proxy tunnels always permit IPv6 destinations (V001).
    let direct_ip_pref = if general.ipv6 {
        OutIpVersionPref::Dual
    } else {
        OutIpVersionPref::V4Only
    };
    let builtin_direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
        "DIRECT",
        Some(Arc::clone(&dns)),
        direct_ip_pref,
        Some(Arc::clone(&iface_provider)),
    ));
    registry.register(Arc::clone(&builtin_direct));
    registry.register(Arc::new(RejectOutbound::new("REJECT")));
    registry.register(Arc::new(RejectOutbound::new("REJECT-TINYGIF")));
    registry.register(Arc::new(RejectOutbound::new("REJECT-DROP")));

    for name in &plan.build_order {
        let Some(named) = proxies.get(name) else {
            continue;
        };
        let planned = &plan.nodes[name];
        let dialer: Arc<dyn OutboundDialer> = match &named.config {
            ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => Arc::new(DirectOutbound::new(
                name.clone(),
                Some(Arc::clone(&dns)),
                direct_ip_pref,
                Some(Arc::clone(&iface_provider)),
            )),
            ProxyConfig::BuiltIn(
                BuiltInPolicy::Reject | BuiltInPolicy::RejectTinygif | BuiltInPolicy::RejectDrop,
            ) => Arc::new(RejectOutbound::new(name.clone())),
            ProxyConfig::Bauta(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let carrier = build_masque_carrier(
                    cfg.underlying_proxy.as_deref(),
                    planned.outer_mtu_overhead,
                    &registry,
                    Arc::clone(&dns),
                    effective_ip_pref,
                    Arc::clone(&iface_provider),
                )?;
                let obfs_key = cfg
                    .obfuscation_key
                    .as_ref()
                    .map(|raw| parse_obfuscation_key(raw.as_str()))
                    .transpose()
                    .map_err(|err| anyhow!("proxy '{}': {err}", name))?;
                let fec = if cfg.fec {
                    let defaults = FecSettings::default();
                    Some(FecSettings {
                        burst_mb: cfg.fec_burst_mb.unwrap_or(defaults.burst_mb),
                        rate_mbps: cfg.fec_rate_mbps.unwrap_or(defaults.rate_mbps),
                    })
                } else {
                    None
                };
                let bauta_cfg = BautaConfig {
                    name: name.clone(),
                    host: cfg.host.clone(),
                    port: cfg.port,
                    sni: cfg
                        .sni
                        .clone()
                        .unwrap_or_else(|| target_host_to_sni(&cfg.host)),
                    username: cfg.username.clone(),
                    password: cfg.password.clone(),
                    server_cert_fingerprint_sha256: cfg.server_cert_fingerprint_sha256.clone(),
                    ml_dsa_cert_fingerprint_sha256: cfg.ml_dsa_cert_fingerprint_sha256.clone(),
                    ml_dsa_algorithm: cfg.ml_dsa_algorithm.map(map_ml_dsa_alg),
                    ech_config: cfg.ech_config.clone(),
                    obfuscation_key: obfs_key,
                    fec,
                    initial_rtt: Duration::from_millis(cfg.initial_rtt_ms.unwrap_or(333)),
                    carrier,
                };

                let bauta = if let Some(prev) = existing_bautas.get(name)
                    && prev.can_reload_in_place(&bauta_cfg)
                {
                    prev.reload_from_config(&bauta_cfg)
                        .map_err(|err| anyhow!("in-place bauta reload for '{}': {err}", name))?;
                    Arc::clone(prev)
                } else {
                    Arc::new(
                        BautaOutbound::from_config(bauta_cfg)
                            .await
                            .map_err(|err| anyhow!("failed to build bauta '{}': {err}", name))?,
                    )
                };
                next_bautas.insert(name.clone(), Arc::clone(&bauta));
                bauta
            }
            ProxyConfig::Masque(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let carrier = build_masque_carrier(
                    cfg.underlying_proxy.as_deref(),
                    planned.outer_mtu_overhead,
                    &registry,
                    Arc::clone(&dns),
                    effective_ip_pref,
                    Arc::clone(&iface_provider),
                )?;
                let masque_cfg = MasqueConfig {
                    name: name.clone(),
                    host: cfg.host.clone(),
                    port: cfg.port,
                    sni: cfg
                        .sni
                        .clone()
                        .unwrap_or_else(|| target_host_to_sni(&cfg.host)),
                    username: cfg.username.clone(),
                    password: cfg.password.clone(),
                    server_cert_fingerprint_sha256: cfg.server_cert_fingerprint_sha256.clone(),
                    ml_dsa_cert_fingerprint_sha256: cfg.ml_dsa_cert_fingerprint_sha256.clone(),
                    ml_dsa_algorithm: cfg.ml_dsa_algorithm.map(map_ml_dsa_alg),
                    custom_tls: None,
                    initial_rtt: Duration::from_millis(333),
                    carrier,
                };
                let masque = Arc::new(
                    MasqueOutbound::from_config(masque_cfg)
                        .await
                        .map_err(|err| anyhow!("failed to build masque '{}': {err}", name))?,
                );
                next_masques.insert(name.clone(), Arc::clone(&masque));
                masque
            }
            ProxyConfig::Shadowsocks(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let carrier: Arc<dyn OutboundDialer> = match cfg.underlying_proxy.as_deref() {
                    Some(up) if !up.eq_ignore_ascii_case("DIRECT") => registry
                        .get(up)
                        .ok_or_else(|| anyhow!("missing underlying-proxy '{up}' for '{name}'"))?,
                    _ => Arc::new(DirectOutbound::new(
                        format!("{name}-underlay"),
                        Some(Arc::clone(&dns)),
                        effective_ip_pref,
                        Some(Arc::clone(&iface_provider)),
                    )),
                };
                let ss_cfg = ShadowsocksConfig {
                    name: name.clone(),
                    host: cfg.host.clone(),
                    port: cfg.port,
                    cipher: map_ss_cipher(cfg.cipher),
                    password: cfg.password.clone(),
                    udp_relay: cfg.udp_relay,
                    eih: cfg.eih.clone(),
                    carrier,
                };
                Arc::new(
                    ShadowsocksOutbound::new(ss_cfg)
                        .map_err(|err| anyhow!("failed to build shadowsocks '{}': {err}", name))?,
                )
            }
        };
        registry.register_as(name.clone(), dialer);
    }

    Ok((registry, next_bautas, next_masques))
}

fn build_masque_carrier(
    underlying: Option<&str>,
    outer_mtu_overhead: u16,
    registry: &OutboundRegistry,
    dns: Arc<dyn velum_core_types::DnsResolver>,
    ip_version: OutIpVersionPref,
    interface_provider: InterfaceIndexProvider,
) -> Result<MasqueCarrierConfig> {
    match underlying {
        Some(up) if !up.eq_ignore_ascii_case("DIRECT") => {
            let outer = registry
                .get(up)
                .ok_or_else(|| anyhow!("missing underlying-proxy '{up}'"))?;
            Ok(MasqueCarrierConfig::Chained {
                underlying_name: up.to_owned(),
                outer,
                outer_mtu_overhead,
            })
        }
        _ => Ok(MasqueCarrierConfig::Direct {
            datapath: InProcessDatapath::default(),
            dns: Some(dns),
            ip_version,
            interface_provider: Some(interface_provider),
        }),
    }
}

fn build_policy_registry(
    profile: &VelumProfile,
    loaded_ext: &LoadedExternalResources,
    outbound_registry: &OutboundRegistry,
    persisted_selections: &BTreeMap<String, String>,
) -> Result<Arc<PolicyRegistry>> {
    let mut leaves = Vec::new();
    for name in outbound_registry.names() {
        if let Some(dialer) = outbound_registry.get(&name) {
            leaves.push(dialer);
        }
    }

    let default_test_url = profile.general.proxy_test_url.clone();
    let default_test_udp = profile
        .general
        .proxy_test_udp
        .as_deref()
        .and_then(parse_udp_probe_target);

    let mut specs = Vec::with_capacity(profile.proxy_groups.len());
    for grp in &profile.proxy_groups {
        let mut members = grp.members.clone();
        if let Some(sub_nodes) = loaded_ext.group_subscription_proxies.get(&grp.name) {
            for node in sub_nodes {
                if !members.contains(&node.name) {
                    members.push(node.name.clone());
                }
            }
        }
        // If a subscription group has zero cached members on an offline first boot, fall back to
        // REJECT (fail-closed, never DIRECT) so startup still succeeds until the user refreshes.
        if members.is_empty() && grp.include_other_groups.is_empty() {
            warn!(
                group = %grp.name,
                "proxy group has no resolved members yet; using fail-closed REJECT placeholder"
            );
            members.push("REJECT".to_owned());
        }
        let smart_config = if grp.kind == ProxyGroupKind::Smart {
            let mut cfg = SmartConfig::default();
            if let Some(tol) = grp.tolerance_ms {
                cfg.tolerance_ms = f64::from(u32::try_from(tol).unwrap_or(u32::MAX));
            }
            Some(cfg)
        } else {
            None
        };
        specs.push(GroupSpec {
            name: grp.name.clone(),
            kind: map_group_kind(grp.kind),
            members,
            include_other_groups: grp.include_other_groups.clone(),
            smart_config,
            hidden: grp.hidden,
            test_url: grp.test_url.clone().or_else(|| default_test_url.clone()),
            test_udp: default_test_udp.clone(),
        });
    }

    let reg = PolicyRegistry::build(leaves, specs, persisted_selections)
        .map_err(|err| anyhow!("failed to build policy groups: {err}"))?;
    Ok(Arc::new(reg))
}

fn pick_tier2_dns_policy(profile: &VelumProfile) -> Option<String> {
    // Prefer an explicit "Proxy" group/policy, then the FINAL rule's non-builtin target, then the
    // first proxy group, then the first non-builtin proxy.
    if profile.proxy_group("Proxy").is_some() || profile.proxy("Proxy").is_some() {
        return Some("Proxy".to_owned());
    }
    for rule in &profile.rules {
        if rule.enabled
            && matches!(
                rule.expr,
                velum_config_surge::RuleExpr::Leaf {
                    kind: velum_config_surge::RuleKind::Final,
                    ..
                }
            )
            && !rule.policy.eq_ignore_ascii_case("DIRECT")
            && !rule.policy.eq_ignore_ascii_case("REJECT")
        {
            return Some(rule.policy.clone());
        }
    }
    if let Some(grp) = profile.proxy_groups.first() {
        return Some(grp.name.clone());
    }
    for p in &profile.proxies {
        if !matches!(p.config, ProxyConfig::BuiltIn(_)) {
            return Some(p.name.clone());
        }
    }
    None
}

fn effective_underlay_ip_pref(pref: CfgIpVersionPref, general_ipv6: bool) -> OutIpVersionPref {
    match pref {
        CfgIpVersionPref::Dual => {
            if general_ipv6 {
                OutIpVersionPref::Dual
            } else {
                OutIpVersionPref::V4Only
            }
        }
        CfgIpVersionPref::V4Only => OutIpVersionPref::V4Only,
        CfgIpVersionPref::V6Only => OutIpVersionPref::V6Only,
        CfgIpVersionPref::PreferV4 => {
            if general_ipv6 {
                OutIpVersionPref::PreferV4
            } else {
                OutIpVersionPref::V4Only
            }
        }
        CfgIpVersionPref::PreferV6 => {
            if general_ipv6 {
                OutIpVersionPref::PreferV6
            } else {
                OutIpVersionPref::V4Only
            }
        }
    }
}

fn map_ss_cipher(cipher: CfgSsCipher) -> OutSsCipher {
    match cipher {
        CfgSsCipher::Aes128Gcm => OutSsCipher::Aes128Gcm,
        CfgSsCipher::Aes256Gcm => OutSsCipher::Aes256Gcm,
        CfgSsCipher::ChaCha20IetfPoly1305 => OutSsCipher::ChaCha20IetfPoly1305,
        CfgSsCipher::Blake3_2022Aes128Gcm => OutSsCipher::Blake3_2022Aes128Gcm,
        CfgSsCipher::Blake3_2022Aes256Gcm => OutSsCipher::Blake3_2022Aes256Gcm,
        CfgSsCipher::Blake3_2022ChaCha20Poly1305 => OutSsCipher::Blake3_2022ChaCha20Poly1305,
    }
}

fn map_ml_dsa_alg(alg: CfgMlDsaAlgorithm) -> OutMlDsaAlgorithm {
    match alg {
        CfgMlDsaAlgorithm::MlDsa44 => OutMlDsaAlgorithm::MlDsa44,
        CfgMlDsaAlgorithm::MlDsa65 => OutMlDsaAlgorithm::MlDsa65,
        CfgMlDsaAlgorithm::MlDsa87 => OutMlDsaAlgorithm::MlDsa87,
    }
}

fn map_group_kind(kind: ProxyGroupKind) -> GroupKind {
    match kind {
        ProxyGroupKind::Select => GroupKind::Select,
        ProxyGroupKind::Smart => GroupKind::Smart,
    }
}

fn target_host_to_sni(host: &TargetHost) -> String {
    match host {
        TargetHost::Ip(ip) => ip.to_string(),
        TargetHost::Domain(domain) => domain.to_string(),
    }
}

/// Parses a `host:port`, bare IP, or Surge `domain@server[:port]` `proxy-test-udp` string into a
/// [`TargetAddr`].
#[must_use]
pub(crate) fn parse_udp_probe_target(raw: &str) -> Option<TargetAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let server_part = match trimmed.split_once('@') {
        Some((domain, srv)) => {
            let d = domain.trim();
            let s = srv.trim();
            if d.is_empty() || s.is_empty() {
                return None;
            }
            s
        }
        None => trimmed,
    };
    if let Ok(sa) = server_part.parse::<SocketAddr>() {
        return (sa.port() > 0).then(|| TargetAddr::from_socket_addr(sa));
    }
    if let Ok(ip) = server_part.parse::<IpAddr>() {
        return Some(TargetAddr::new(TargetHost::from_ip(ip), 53));
    }
    if let Some((host, port_s)) = server_part.rsplit_once(':')
        && let Ok(port) = port_s.parse::<u16>()
        && !host.is_empty()
        && port > 0
    {
        return Some(TargetAddr::from_domain(host.to_ascii_lowercase(), port));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn underlay_ip_pref_clamps_prefer_v6_when_ipv6_disabled() {
        assert_eq!(
            effective_underlay_ip_pref(CfgIpVersionPref::PreferV6, false),
            OutIpVersionPref::V4Only
        );
        assert_eq!(
            effective_underlay_ip_pref(CfgIpVersionPref::PreferV6, true),
            OutIpVersionPref::PreferV6
        );
        assert_eq!(
            effective_underlay_ip_pref(CfgIpVersionPref::V6Only, false),
            OutIpVersionPref::V6Only
        );
    }

    #[test]
    fn parse_udp_probe_target_returns_none_on_invalid_input() {
        assert!(parse_udp_probe_target("").is_none());
        assert!(parse_udp_probe_target("not-a-host-or-ip").is_none());
        assert!(parse_udp_probe_target("1.1.1.1:0").is_none());
        assert!(parse_udp_probe_target("dns.example.com:0").is_none());
        assert_eq!(
            parse_udp_probe_target("1.1.1.1:53"),
            Some(TargetAddr::from_socket_addr(
                "1.1.1.1:53".parse().expect("valid")
            ))
        );
        assert_eq!(
            parse_udp_probe_target("dns.example.com:5353"),
            Some(TargetAddr::from_domain("dns.example.com", 5353))
        );
        assert_eq!(
            parse_udp_probe_target("example.com@1.1.1.1"),
            Some(TargetAddr::from_socket_addr(
                "1.1.1.1:53".parse().expect("valid")
            ))
        );
        assert_eq!(
            parse_udp_probe_target("example.com@dns.example.com:5353"),
            Some(TargetAddr::from_domain("dns.example.com", 5353))
        );
        assert!(parse_udp_probe_target("@1.1.1.1").is_none());
        assert!(parse_udp_probe_target("example.com@").is_none());
    }

    #[test]
    fn build_chain_specs_counts_ss2022_colon_separated_eih_segments() {
        let conf = "[Proxy]\n\
            SS22 = ss, ss.example.com, 443, encrypt-method=2022-blake3-aes-128-gcm, \
            password=QUFBQUFBQUFBQUFBQUFBQQ==:QkJCQkJCQkJCQkJCQkJCQg==, \
            udp-relay=true, eih=Q0NDQ0NDQ0NDQ0NDQ0NDQw==\n";
        let profile = ProfileDocument::parse(conf)
            .expect("parse")
            .compile()
            .expect("compile");
        let specs = build_chain_specs(&profile.proxies, &HashMap::new());
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].protocol,
            ChainProtocol::Shadowsocks {
                cipher: OutSsCipher::Blake3_2022Aes128Gcm,
                udp_relay: true,
                eih_count: 2,
            }
        );
    }
}
