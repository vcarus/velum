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
    BautaDatapath, BlockQuicMode as CfgBlockQuicMode, BuiltInPolicy, HostValue,
    IpVersionPref as CfgIpVersionPref, MlDsaAlgorithm as CfgMlDsaAlgorithm, NamedProxy,
    ProfileDocument, ProfileWarning, ProxyConfig, ProxyGroupKind, SgModuleInput,
    SgModuleOverlayReport, ShadowsocksCipher as CfgSsCipher, UdpUnsupportedBehaviour, VelumProfile,
    WarningCode, compute_policy_priority_multiplier, expand_inline_group_members,
};
use velum_control::{
    DEFAULT_GEOIP_MMDB_URL, DaemonSettingsView, ExternalResourceKind, ExternalResourceStatus,
    LockdownState, RedactedLogBuffer, redact_secrets,
};
use velum_core_types::{
    BoxFuture, DialError, DomainSource, InboundSource, OutboundDialer, ProxyDatagram, ProxyStream,
    SessionMeta, TargetAddr, TargetHost, TransportProtocol,
};
use velum_dns_fakeip::{
    DnsEngine, DnsUpstream, PreMatchRejectFn, serve_tcp_listener, serve_udp_socket,
};
use velum_fetch::{ResourceCache, ResourceFetcher};
use velum_inbound::{
    BlockQuicMode as InboundBlockQuicMode, DcEndpointMap, FlowTracker, InboundRouter,
    LocalHostOverrides, MtProtoConfig, MtProtoInboundSecret, PolicyLookup, ProcessLookupFn,
    ProxyHostTarget, RouterConfig, serve_http_listener, serve_mtproto_listener,
    serve_socks5_listener,
};
use velum_netstack_utun::DEFAULT_UTUN_MTU;
use velum_outbound::{
    BautaConfig, BautaOutbound, ChainProtocol, ChainWarning, DestinationInterfaceResolver,
    DirectOutbound, FecSettings, InProcessDatapath, InterfaceIndexProvider,
    IpVersionPref as OutIpVersionPref, MasqueCarrierConfig, MasqueConfig, MasqueOutbound,
    MlDsaAlgorithm as OutMlDsaAlgorithm, OutboundRegistry, PlannedProxy, ProxyChainSpec,
    RejectOutbound, ShadowsocksCipher as OutSsCipher, ShadowsocksConfig, ShadowsocksOutbound,
    parse_obfuscation_key, validate_and_plan_chains,
};
use velum_platform_apple::{
    HelperEngineClient, HelperIpcError, PhysicalInterfaceMonitor, lookup_local_socket_process,
};
use velum_policy_group::{
    GroupKind, GroupSpec, PolicyNode, PolicyRegistry, ProbeTarget, SelectionPersistence,
    SmartConfig,
};
use velum_rule_engine::{
    CompiledRuleKind, GeoAsnLookup, Phase1Result, RouterEngine, RouterSnapshot, RuleAction,
    RuleResources, RuleSource,
};
use velum_sniff::DEFAULT_SNIFF_TIMEOUT;
use velum_utun_ffi::{MAX_UTUN_MTU, MIN_UTUN_MTU};

use crate::cli::{Cli, ResolvedPaths};
use crate::control::DaemonControlHandler;
use crate::dns_builder::{SwappableDnsResolver, build_dns_stack};
use crate::modules::{
    load_enabled_modules, load_module_registry, now_unix_secs, refresh_remote_modules,
};
use crate::resources::{
    DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS, LoadedExternalResources, MAX_GEOIP_MMDB_BYTES,
    collect_resource_descriptors, download_and_install_geoip_mmdb, is_geoip_resource_name,
    is_http_url, load_external_resources_cache_first, refresh_remote_resources_matching,
};
use crate::settings::{
    GEOIP_WEEKLY_REFRESH_MS, PersistedDaemonSettings, effective_geoip_url, effective_log_level,
    geoip_mmdb_path, load_daemon_settings, now_unix_ms, save_daemon_settings,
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

/// Built-in minimal Surge-compatible default profile materialized on cold start when the profile
/// directory contains no `.conf` files (never injects any default `rule-dns-server`, V001).
pub const BUILTIN_DEFAULT_PROFILE: &str = include_str!("../../../docs/Default.conf");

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
    /// Permit cleartext `http://127.0.0.1` / `http://[::1]` resource fetches strictly in tests.
    pub allow_loopback_http_fetch: bool,
}

/// Bound listener addresses exposed by a running [`VelumRuntime`].
#[derive(Debug, Clone, Default)]
pub struct BoundAddrs {
    /// Primary bound HTTP proxy listener address, if configured.
    pub http: Option<SocketAddr>,
    /// Additional bound HTTP proxy listener addresses beyond the primary listener.
    pub http_extra: Vec<SocketAddr>,
    /// Primary bound SOCKS5 proxy listener address, if configured.
    pub socks5: Option<SocketAddr>,
    /// Additional bound SOCKS5 proxy listener addresses beyond the primary listener.
    pub socks5_extra: Vec<SocketAddr>,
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

/// Validates a profile file offline (CST parse, semantic compile with any enabled sibling runtime
/// `.sgmodule` overlays, proxy chain DAG, policy group DAG, and rule snapshot parse) without
/// binding any sockets (V001, V003).
pub fn check_profile(path: &Path) -> Result<CheckReport> {
    let profile_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let state_dir = profile_dir.join(".velum-state");
    check_profile_with_dirs(path, profile_dir, &state_dir)
}

/// Validates a profile file offline against explicit `profile_dir` and `state_dir` runtime
/// `.sgmodule` overlay directories without binding any sockets (V001, V003).
pub fn check_profile_with_dirs(
    path: &Path,
    profile_dir: &Path,
    state_dir: &Path,
) -> Result<CheckReport> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read profile '{}'", path.display()))?;
    validate_profile_text_with_modules(&raw, profile_dir, state_dir)
        .with_context(|| format!("profile validation failed for '{}'", path.display()))
}

/// Validates raw profile text end-to-end with any enabled runtime `.sgmodule` overlays under
/// `profile_dir` and `state_dir` before writing to disk or reloading live state (V001, V003).
pub(crate) fn validate_profile_text_with_modules(
    raw: &str,
    profile_dir: &Path,
    state_dir: &Path,
) -> Result<CheckReport> {
    let loaded_modules = load_enabled_modules(profile_dir, state_dir);
    let module_inputs: Vec<SgModuleInput<'_>> = loaded_modules
        .iter()
        .map(|m| SgModuleInput {
            id: m.record.id.as_str(),
            content: m.content.as_str(),
            arguments: &m.record.arguments,
        })
        .collect();
    validate_profile_text_and_inputs(raw, &module_inputs)
}

/// Validates raw profile text end-to-end without runtime `.sgmodule` overlays (V001).
#[allow(dead_code)]
pub(crate) fn validate_profile_text(raw: &str) -> Result<CheckReport> {
    validate_profile_text_and_inputs(raw, &[])
}

fn validate_profile_text_and_inputs(
    raw: &str,
    module_inputs: &[SgModuleInput<'_>],
) -> Result<CheckReport> {
    let doc = ProfileDocument::parse(raw).map_err(|err| anyhow!("failed to parse CST: {err}"))?;
    let (mut profile, module_reports) = doc
        .compile_with_modules(module_inputs)
        .map_err(|err| anyhow!("failed to compile profile: {err}"))?;

    let specs = build_chain_specs(&profile, &HashMap::new())?;
    let plan = validate_and_plan_chains(&specs)
        .map_err(|err| anyhow!("proxy chain validation failed: {err}"))?;

    // Validate policy group references and acyclicity using dummy leaf names, collecting non-fatal
    // warnings for retired/undefined static group members matching Surge 6.13 semantics.
    let group_warnings = validate_group_dag(&profile, &plan.nodes)?;
    profile.warnings.extend(group_warnings);

    // Validate rules syntax (including enabled `.sgmodule` rule overlays) against rule-engine.
    let rules_text = extract_active_rules_text(&doc);
    let module_rule_entries: Vec<(String, String)> = module_reports
        .iter()
        .filter(|r| r.applied)
        .flat_map(|r| {
            r.rule_lines
                .iter()
                .map(move |line| (r.id.clone(), line.clone()))
        })
        .collect();
    let _snapshot = build_router_snapshot_with_overlays(
        &[],
        &rules_text,
        &module_rule_entries,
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
    read_etc_hosts: bool,
    etc_hosts_meta: Option<(u128, u64)>,
    exclude_simple_hostnames: bool,
    dns_server: Vec<String>,
    encrypted_dns_server: Vec<String>,
    rule_dns_server: Vec<String>,
    always_real_ip: Vec<String>,
    hosts: Vec<velum_config_surge::HostEntry>,
    tier2_policy: Option<String>,
}

impl DnsFingerprint {
    fn from_profile(profile: &VelumProfile, tier2_policy: Option<String>) -> Self {
        let etc_hosts_meta = if profile.general.read_etc_hosts {
            std::fs::metadata("/etc/hosts").ok().map(|meta| {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                (mtime_ns, meta.len())
            })
        } else {
            None
        };
        Self {
            ipv6: profile.general.ipv6,
            ipv6_vif: profile.general.ipv6_vif,
            read_etc_hosts: profile.general.read_etc_hosts,
            etc_hosts_meta,
            exclude_simple_hostnames: profile.general.exclude_simple_hostnames,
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
    pub module_reports: Vec<SgModuleOverlayReport>,
    pub rule_resources: Arc<RuleResources>,
    pub geo_asn: Arc<dyn GeoAsnLookup>,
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
    pub last_reload_error: Option<String>,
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
            last_reload_error: None,
        }
    }
}

/// Portable file metadata stamp `(len, mtime_nanos, inode)` used by the debounced file watcher.
type FileStamp = (u64, u128, u64);

/// Disk metadata fingerprint covering the active `.conf`, `modules.json`, and `modules/*.sgmodule`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskWatchFingerprint {
    profile: Option<FileStamp>,
    modules_json: Option<FileStamp>,
    module_files: Vec<(String, FileStamp)>,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MtProtoListenerKey {
    requested: SocketAddr,
    allow_wifi_access: bool,
    prefer_ipv6: bool,
    secret_bytes: Vec<u8>,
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
    http: Vec<RunningListener<SimpleListenerKey>>,
    socks5: Vec<RunningListener<SimpleListenerKey>>,
    mtproto: Option<RunningListener<MtProtoListenerKey>>,
    dns: Option<RunningDnsServer>,
}

impl ListenerSupervisor {
    fn new() -> Self {
        Self {
            http: Vec::new(),
            socks5: Vec::new(),
            mtproto: None,
            dns: None,
        }
    }

    async fn stop_all(&mut self) {
        for l in self.http.drain(..) {
            l.stop().await;
        }
        for l in self.socks5.drain(..) {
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
    pub profile_dir: RwLock<PathBuf>,
    pub state_dir: PathBuf,
    pub daemon_settings: RwLock<PersistedDaemonSettings>,
    pub control_socket: PathBuf,
    pub helper_engine_socket: PathBuf,
    pub dns_listen_arg: Option<SocketAddr>,
    pub utun_mtu_override: Option<u16>,
    pub options: EngineOptions,
    pub cache: ResourceCache,
    pub fetcher: ResourceFetcher,
    pub selection_persistence: SelectionPersistence,
    pub iface_monitor: Arc<PhysicalInterfaceMonitor>,
    pub router_engine: Arc<RouterEngine>,
    pub explicit_global_policy: RwLock<Option<String>>,
    pub dns_resolver: Arc<SwappableDnsResolver>,
    pub tier1_upstream: RwLock<Option<Arc<dyn DnsUpstream>>>,
    pub tier2_upstream: RwLock<Option<Arc<dyn DnsUpstream>>>,
    pub policy_lookup: Arc<SwappablePolicyLookup>,
    pub flow_tracker: Arc<FlowTracker>,
    pub inbound_router: Arc<ArcSwap<InboundRouter>>,
    pub active_profile: RwLock<ActiveProfileState>,
    pub temp_rules: RwLock<Vec<String>>,
    pub telemetry: RwLock<RuntimeTelemetry>,
    pub sparkline: Mutex<SparklineState>,
    pub log_buffer: Arc<RedactedLogBuffer>,
    shutdown_tx: watch::Sender<bool>,
    bautas: AsyncMutex<HashMap<String, Arc<BautaOutbound>>>,
    masques: AsyncMutex<HashMap<String, Arc<MasqueOutbound>>>,
    dns_fingerprint: AsyncMutex<Option<DnsFingerprint>>,
    disk_fingerprint: AsyncMutex<Option<DiskWatchFingerprint>>,
    listeners: AsyncMutex<ListenerSupervisor>,
    enhanced_session: AsyncMutex<Option<RunningEnhancedSession>>,
    pub reload_lock: AsyncMutex<()>,
    refresh_lock: AsyncMutex<()>,
    pub module_lock: AsyncMutex<()>,
}

impl DaemonState {
    /// Returns the currently active profile directory path.
    pub(crate) fn current_profile_dir(&self) -> PathBuf {
        self.profile_dir
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Returns whether external file-watcher auto-reload is currently enabled.
    pub(crate) fn auto_reload_enabled(&self) -> bool {
        self.daemon_settings
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .auto_reload_profile
    }

    /// Synchronizes [`RedactedLogBuffer`]'s dynamic capture threshold from machine-local override
    /// or `[General] loglevel` without modifying `.conf` files.
    pub(crate) fn sync_log_level(&self, profile: &VelumProfile) {
        let settings = self
            .daemon_settings
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        self.log_buffer
            .set_max_level(effective_log_level(&settings, profile));
    }

    /// Builds a [`DaemonSettingsView`] snapshot for `GetDaemonSettings` and `UpdateDaemonSettings`.
    pub(crate) fn daemon_settings_view(&self) -> DaemonSettingsView {
        let settings = self
            .daemon_settings
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let profile_dir = self.current_profile_dir();
        let (active_profile, profile) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.profile.clone())
        };
        let eff_geoip = effective_geoip_url(&settings, &profile);
        let eff_log = effective_log_level(&settings, &profile);
        let mmdb_on_disk = geoip_mmdb_path(&self.state_dir).is_file()
            || (!is_http_url(&eff_geoip) && Path::new(&eff_geoip).is_file());
        DaemonSettingsView {
            profile_dir: profile_dir.display().to_string(),
            active_profile,
            auto_reload_profile: settings.auto_reload_profile,
            effective_log_level: eff_log,
            log_level_override: settings.log_level_override,
            state_dir: self.state_dir.display().to_string(),
            geoip_default_url: DEFAULT_GEOIP_MMDB_URL.to_owned(),
            geoip_custom_url: settings.geoip_custom_url,
            effective_geoip_url: eff_geoip,
            auto_update_geoip_weekly: settings.auto_update_geoip_weekly,
            geoip_last_updated_unix_ms: settings.geoip_last_updated_unix_ms,
            geoip_installed: mmdb_on_disk,
        }
    }

    /// Downloads, validates, and atomically installs the effective GeoIP `Country.mmdb` into
    /// `<state_dir>/Country.mmdb`, persists `geoip_last_updated_unix_ms`, and reloads the active
    /// profile's `GeoAsnLookup` snapshot.
    pub(crate) async fn refresh_geoip_database(self: &Arc<Self>) -> Result<()> {
        let (settings, profile) = {
            let s = self
                .daemon_settings
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let p = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .profile
                .clone();
            (s, p)
        };
        let url = effective_geoip_url(&settings, &profile);
        let dialer = self.make_failover_fetch_dialer(profile);
        let updated_ms =
            download_and_install_geoip_mmdb(&url, &self.state_dir, &self.fetcher, &dialer).await?;
        {
            let mut guard = self
                .daemon_settings
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.geoip_last_updated_unix_ms = Some(updated_ms);
            let snapshot = guard.clone();
            drop(guard);
            let _ = save_daemon_settings(&self.state_dir, &snapshot);
        }
        let (cur_name, cur_path, cur_raw) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.name.clone(),
                guard.path.clone(),
                guard.raw_text.clone(),
            )
        };
        let _ = self.apply_profile(cur_name, cur_path, cur_raw).await?;
        Ok(())
    }

    /// Returns `true` when automatic weekly GeoIP refresh is enabled and due.
    pub(crate) fn is_weekly_geoip_due(&self) -> bool {
        let settings = self
            .daemon_settings
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if !settings.auto_update_geoip_weekly {
            return false;
        }
        let profile = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        let url = effective_geoip_url(&settings, &profile);
        if !is_http_url(&url) {
            return false;
        }
        let now = now_unix_ms();
        match settings.geoip_last_updated_unix_ms {
            None => !geoip_mmdb_path(&self.state_dir).is_file(),
            Some(last) => now.saturating_sub(last) >= GEOIP_WEEKLY_REFRESH_MS,
        }
    }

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
        self.apply_profile_locked(profile_name, profile_path, raw_text)
            .await
    }

    /// Inner profile reload implementation; callers MUST hold `self.reload_lock` across disk writes
    /// and live swaps so concurrent RPC mutations never interleave (V001).
    pub(crate) async fn apply_profile_locked(
        self: &Arc<Self>,
        profile_name: String,
        profile_path: PathBuf,
        raw_text: String,
    ) -> Result<VelumProfile> {
        let profile_dir = self.current_profile_dir();
        let doc = ProfileDocument::parse(&raw_text)
            .map_err(|err| anyhow!("profile CST parse failed: {err}"))?;
        let loaded_modules = load_enabled_modules(&profile_dir, &self.state_dir);
        let module_inputs: Vec<SgModuleInput<'_>> = loaded_modules
            .iter()
            .map(|m| SgModuleInput {
                id: m.record.id.as_str(),
                content: m.content.as_str(),
                arguments: &m.record.arguments,
            })
            .collect();
        let (profile, module_reports) = doc
            .compile_with_modules(&module_inputs)
            .map_err(|err| anyhow!("profile compile failed: {err}"))?;

        let eff_geoip_url = {
            let settings = self
                .daemon_settings
                .read()
                .unwrap_or_else(|p| p.into_inner());
            effective_geoip_url(&settings, &profile)
        };
        let loaded_ext = load_external_resources_cache_first(
            &profile,
            &self.cache,
            &profile_dir,
            &self.state_dir,
            &eff_geoip_url,
        )
        .await;
        let geo_asn = self
            .options
            .geo_asn_override
            .clone()
            .unwrap_or_else(|| Arc::clone(&loaded_ext.geo_asn));

        let rules_text = extract_active_rules_text(&doc);
        let temp_rules = self
            .temp_rules
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let module_rule_entries: Vec<(String, String)> = module_reports
            .iter()
            .filter(|r| r.applied)
            .flat_map(|r| {
                r.rule_lines
                    .iter()
                    .map(move |line| (r.id.clone(), line.clone()))
            })
            .collect();
        let new_rule_snapshot = build_router_snapshot_with_overlays(
            &temp_rules,
            &rules_text,
            &module_rule_entries,
            &loaded_ext.rule_resources,
            Arc::clone(&geo_asn),
        )?;

        // Validate proxy chains and unified proxy/group DAG BEFORE touching live state.
        let all_proxies = collect_all_proxies(&profile, &loaded_ext.group_subscription_proxies);
        let specs = build_chain_specs(&profile, &loaded_ext.group_subscription_proxies)?;
        let plan = validate_and_plan_chains(&specs)
            .map_err(|err| anyhow!("proxy chain validation failed: {err}"))?;
        for w in &plan.warnings {
            warn!(warning = %w, "proxy chain PMTU warning");
        }

        // Preserve existing live SelectGroup selections and SmartGroup EWMA/cooldown telemetry
        // across hot reloads so subscription refreshes never wipe learned Smart scores (V001).
        let prev_policy_snapshot = self.policy_lookup.load();
        let prev_smart_states = prev_policy_snapshot.registry.export_smart_states();
        let mut selections = self.selection_persistence.load().unwrap_or_default();
        for (group, member) in prev_policy_snapshot.registry.current_selections() {
            selections.insert(group, member);
        }

        let group_names: HashSet<String> = profile
            .proxy_groups
            .iter()
            .map(|g| g.name.clone())
            .collect();
        let dns_trait: Arc<dyn velum_core_types::DnsResolver> = self.dns_resolver.clone();
        let iface_provider = make_interface_provider(Arc::clone(&self.iface_monitor));
        let dest_iface_resolver =
            make_destination_interface_resolver(Arc::clone(&self.iface_monitor));
        let mut existing_bautas = self.bautas.lock().await;
        let mut existing_masques = self.masques.lock().await;

        let (outbound_registry, next_bautas, next_masques) = build_outbounds(
            &profile.general,
            &all_proxies,
            &group_names,
            Arc::clone(&self.policy_lookup),
            &plan,
            dns_trait,
            Arc::clone(&self.iface_monitor),
            Arc::clone(&iface_provider),
            Arc::clone(&dest_iface_resolver),
            &existing_bautas,
        )
        .await?;

        let policy_registry = build_policy_registry(
            &profile,
            &loaded_ext,
            &group_names,
            &outbound_registry,
            &selections,
        )?;
        policy_registry.import_smart_states(&prev_smart_states);

        let policy_snapshot = Arc::new(PolicySnapshot {
            registry: Arc::clone(&policy_registry),
            planned: plan.nodes.clone(),
        });

        // Swap RouterEngine and PolicyLookup atomically.
        self.router_engine.swap(Arc::new(new_rule_snapshot));
        self.policy_lookup.swap(policy_snapshot);

        // Preserve any explicit global target that still exists in the reloaded profile; otherwise
        // pick a smart default so Global mode routes immediately without manual setup.
        let (cur_mode, _) = self.router_engine.routing_mode();
        let next_global_policy = {
            let mut explicit = self
                .explicit_global_policy
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(chosen) = explicit.as_deref()
                && policy_registry.get(chosen).is_some()
            {
                chosen.to_owned()
            } else {
                *explicit = None;
                pick_default_global_policy(&profile)
            }
        };
        self.router_engine
            .set_routing_mode(cur_mode, Some(Arc::from(next_global_policy)));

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
                dest_iface_resolver,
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

        // Update the single long-lived InboundRouter in place via `ArcSwap` so running HTTP,
        // SOCKS5, MTProto, and `utun` listeners observe updated `block-quic`, `[Proxy]` overrides,
        // `DIRECT` aliases, and `[Host]` overrides in O(1) without wiping `AdaptiveQuicDetector`.
        let router_cfg = build_router_config(&profile.general);
        let host_overrides = build_local_host_overrides(&profile);
        let (per_policy_quic, direct_policy_names) = build_per_policy_quic_and_direct(&all_proxies);
        let active_router = self.inbound_router.load_full();
        active_router.update_dynamic_config(
            router_cfg,
            host_overrides,
            per_policy_quic,
            direct_policy_names,
        );

        // Reconcile inbound and optional DNS listeners without touching unchanged ones.
        self.reconcile_listeners(&profile, active_router, dns_changed)
            .await?;

        // Persist updated active profile metadata before reconciling Enhanced Mode and system proxy
        // so `set_system_proxy` observes the updated `skip-proxy` list.
        let disk_fp = compute_disk_fingerprint(&profile_path, &profile_dir, &self.state_dir);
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
            active.module_reports = module_reports;
            active.rule_resources = Arc::new(loaded_ext.rule_resources);
            active.geo_asn = geo_asn;
        }
        *self.disk_fingerprint.lock().await = Some(disk_fp);
        self.sync_log_level(&profile);
        {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.last_reload_error = None;
        }

        // Persist merged selections.
        let _ = self.selection_persistence.save(&selections);

        // Reconcile any active Enhanced Mode session and macOS system proxy settings against the
        // newly applied `[General]` config and listener bindings (V001).
        self.reconcile_enhanced_and_system_proxy(&profile.general)
            .await?;

        Ok(profile)
    }

    /// Rebuilds and atomically swaps [`RouterSnapshot`] in memory after ephemeral `rule temp`
    /// changes without touching listeners, outbounds, or `default.conf`.
    pub(crate) fn rebuild_router_snapshot_only(&self) -> Result<()> {
        let (rules_text, module_rule_entries, rule_resources, geo_asn) = {
            let active = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let rules_text = extract_active_rules_text(&active.doc);
            let module_entries: Vec<(String, String)> = active
                .module_reports
                .iter()
                .filter(|r| r.applied)
                .flat_map(|r| {
                    r.rule_lines
                        .iter()
                        .map(move |line| (r.id.clone(), line.clone()))
                })
                .collect();
            (
                rules_text,
                module_entries,
                Arc::clone(&active.rule_resources),
                Arc::clone(&active.geo_asn),
            )
        };
        let temp_rules = self
            .temp_rules
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let next_snapshot = build_router_snapshot_with_overlays(
            &temp_rules,
            &rules_text,
            &module_rule_entries,
            &rule_resources,
            geo_asn,
        )?;
        self.router_engine.swap(Arc::new(next_snapshot));
        Ok(())
    }

    /// Reloads the active `.conf` profile from disk, recording any redacted failure in
    /// `telemetry.last_reload_error` while keeping the previous valid profile active (V001).
    pub(crate) async fn reload_from_disk(self: &Arc<Self>) -> Result<VelumProfile> {
        let (name, path) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.path.clone())
        };
        let raw = match tokio::fs::read_to_string(&path).await {
            Ok(text) => text,
            Err(err) => {
                let msg = format!("failed to read profile '{}': {err}", path.display());
                self.record_reload_error(&msg);
                return Err(anyhow!(msg));
            }
        };
        match self.apply_profile(name, path, raw).await {
            Ok(profile) => Ok(profile),
            Err(err) => {
                self.record_reload_error(&err.to_string());
                Err(err)
            }
        }
    }

    pub(crate) fn record_reload_error(&self, message: &str) {
        let redacted = redact_secrets(message);
        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.last_reload_error = Some(redacted);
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
                    self.utun_mtu_override,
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
        let allow_wifi = profile.general.allow_wifi_access;

        // 1. HTTP listeners: bind all unique configured `http-listen` addresses, preserving
        // unchanged listeners and binding new sockets BEFORE stopping removed ones.
        let desired_http: Vec<SimpleListenerKey> = effective_listen_addrs(
            profile.general.http_listen,
            &profile.general.http_listen_addrs,
        )
        .into_iter()
        .map(|requested| SimpleListenerKey {
            requested,
            allow_wifi_access: allow_wifi,
        })
        .collect();
        reconcile_multi_simple_listeners(
            &mut sup.http,
            &desired_http,
            "http-listen",
            false,
            Arc::clone(&router),
        )
        .await?;

        // 2. SOCKS5 listeners: bind all unique configured `socks5-listen` addresses so secondary
        // ports (for example `127.0.0.1:1080, 127.0.0.1:1089`) match `IN-PORT` rules cleanly.
        let desired_socks5: Vec<SimpleListenerKey> = effective_listen_addrs(
            profile.general.socks5_listen,
            &profile.general.socks5_listen_addrs,
        )
        .into_iter()
        .map(|requested| SimpleListenerKey {
            requested,
            allow_wifi_access: allow_wifi,
        })
        .collect();
        reconcile_multi_simple_listeners(
            &mut sup.socks5,
            &desired_socks5,
            "socks5-listen",
            true,
            Arc::clone(&router),
        )
        .await?;

        // 3. Local Telegram MTProto listener (requires both mtproto-listen and mtproto-secret).
        let desired_mtproto = match (
            profile.general.mtproto_listen,
            profile.general.mtproto_secret.as_ref(),
        ) {
            (Some(requested), Some(secret)) => Some(MtProtoListenerKey {
                requested,
                allow_wifi_access: allow_wifi,
                prefer_ipv6: profile.general.mtproto_ipv6.unwrap_or(profile.general.ipv6),
                secret_bytes: secret.as_bytes().to_vec(),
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
            http: sup.http.first().map(|l| l.bound_addr),
            http_extra: sup.http.iter().skip(1).map(|l| l.bound_addr).collect(),
            socks5: sup.socks5.first().map(|l| l.bound_addr),
            socks5_extra: sup.socks5.iter().skip(1).map(|l| l.bound_addr).collect(),
            mtproto: sup.mtproto.as_ref().map(|l| l.bound_addr),
            dns_udp: sup.dns.as_ref().map(|d| d.udp_addr),
            dns_tcp: sup.dns.as_ref().map(|d| d.tcp_addr),
            control_socket: self.control_socket.clone(),
        }
    }

    /// Builds a deadlock-free [`FailoverFetchDialer`] evaluating routing rules first, falling back
    /// to `DIRECT`, and finally to the first static unchained leaf proxy on cold-cache bootstrap.
    pub(crate) fn make_failover_fetch_dialer(&self, profile: VelumProfile) -> FailoverFetchDialer {
        FailoverFetchDialer {
            router_engine: Arc::clone(&self.router_engine),
            policy_lookup: Arc::clone(&self.policy_lookup),
            profile,
        }
    }

    /// Refreshes remote external resources and remote `.sgmodule` files in two stages:
    /// `PolicyPath` subscriptions first (with immediate hot reload when updated so subscription
    /// carrier groups like `RelayHK` become populated), then remaining `RuleSet`/`DomainSet`/MMDB
    /// and remote `.sgmodule` files (hot-reloading when any updated) (V001).
    pub(crate) async fn refresh_external_resources(
        self: &Arc<Self>,
        name: Option<&str>,
    ) -> Result<Vec<ExternalResourceStatus>> {
        if let Some(target) = name
            && is_geoip_resource_name(target)
        {
            self.refresh_geoip_database().await?;
            let statuses = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .external_resources
                .clone();
            return Ok(statuses);
        }
        let _ = self.refresh_external_resources_staged(name, false).await?;
        let statuses = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .external_resources
            .clone();
        Ok(statuses)
    }

    /// Two-stage conditional refresh used by both explicit `RefreshExternalResources` and
    /// cold-cache / periodic background refresh (`only_due == true` skips fresh cached resources).
    /// Serialized under `refresh_lock` and re-reads current active profile state before each
    /// reload so concurrent profile edits or switches are never clobbered. Returns the total count
    /// of resources updated on disk.
    pub(crate) async fn refresh_external_resources_staged(
        self: &Arc<Self>,
        name: Option<&str>,
        only_due: bool,
    ) -> Result<usize> {
        self.refresh_external_resources_staged_inner(name, only_due, false)
            .await
    }

    async fn refresh_external_resources_staged_inner(
        self: &Arc<Self>,
        name: Option<&str>,
        only_due: bool,
        probe_smart_before_stage2: bool,
    ) -> Result<usize> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let (profile, ext_statuses) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.profile.clone(), guard.external_resources.clone())
        };
        let now = now_unix_secs();
        let fetched_by_name: HashMap<(ExternalResourceKind, String), Option<u64>> = ext_statuses
            .iter()
            .map(|s| ((s.kind, s.name.clone()), s.fetched_unix_secs))
            .collect();
        let is_due = |kind: ExternalResourceKind, res_name: &str, interval: Option<u64>| -> bool {
            if !only_due {
                return true;
            }
            let max_age = interval
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS);
            match fetched_by_name
                .get(&(kind, res_name.to_owned()))
                .copied()
                .flatten()
            {
                None => true,
                Some(ts) => now.saturating_sub(ts) >= max_age,
            }
        };

        let mut total_updated = 0usize;
        let mut all_errors = Vec::new();

        // Stage 1: Fetch `PolicyPath` subscriptions first via failover dialer and hot-reload
        // immediately when updated so carrier/exit subscription groups become usable before
        // fetching RuleSets, DomainSets, MMDB, or remote modules.
        let stage1_dialer = self.make_failover_fetch_dialer(profile.clone());
        let (pp_updated, pp_errors) = refresh_remote_resources_matching(
            &profile,
            name,
            |desc| {
                desc.kind == ExternalResourceKind::PolicyPath
                    && is_due(desc.kind, &desc.name, desc.update_interval_secs)
            },
            &self.cache,
            &self.fetcher,
            &stage1_dialer,
        )
        .await;
        total_updated += pp_updated;
        all_errors.extend(pp_errors);

        if pp_updated > 0 {
            let (cur_name, cur_path, cur_raw) = {
                let guard = self
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                (
                    guard.name.clone(),
                    guard.path.clone(),
                    guard.raw_text.clone(),
                )
            };
            let _ = self.apply_profile(cur_name, cur_path, cur_raw).await?;
        }

        // Calibrate `Smart` groups in bottom-up topological order (`RelayHK` carrier before parent
        // `SMART`) whenever startup bootstrap runs or newly fetched `policy-path` nodes arrived so
        // Stage 2 `RuleSet`/`DomainSet` fetches never stall on unprobed dead static candidates.
        let post_stage1_profile = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        if (probe_smart_before_stage2 || pp_updated > 0)
            && has_probable_smart_groups(&post_stage1_profile)
        {
            self.probe_all_smart_groups_topo().await;
        }

        // Stage 2: Refresh remaining external resources (`RuleSet`, `DomainSet`, `GeoIpMmdb`) and
        // any remote `.sgmodule` files using the freshly reloaded routing/policy state.
        let updated_profile = post_stage1_profile;
        let stage2_dialer = self.make_failover_fetch_dialer(updated_profile.clone());
        let (rest_updated, rest_errors) = refresh_remote_resources_matching(
            &updated_profile,
            name,
            |desc| {
                desc.kind != ExternalResourceKind::PolicyPath
                    && is_due(desc.kind, &desc.name, desc.update_interval_secs)
            },
            &self.cache,
            &self.fetcher,
            &stage2_dialer,
        )
        .await;
        total_updated += rest_updated;
        all_errors.extend(rest_errors);

        let should_refresh_modules = !only_due
            || has_due_remote_module(&self.state_dir, now, DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS);
        let cur_profile_dir = self.current_profile_dir();
        let mod_updated = if should_refresh_modules {
            let (m_upd, m_errs) = refresh_remote_modules(
                &cur_profile_dir,
                &self.state_dir,
                name,
                &self.module_lock,
                &self.cache,
                &self.fetcher,
                &stage2_dialer,
            )
            .await;
            all_errors.extend(m_errs);
            m_upd
        } else {
            0
        };
        total_updated += mod_updated;

        if rest_updated > 0 || mod_updated > 0 {
            let (cur_name, cur_path, cur_raw) = {
                let guard = self
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                (
                    guard.name.clone(),
                    guard.path.clone(),
                    guard.raw_text.clone(),
                )
            };
            let _ = self.apply_profile(cur_name, cur_path, cur_raw).await?;
        }

        if !all_errors.is_empty() {
            warn!(errors = ?all_errors, "some external resources failed to refresh");
        }
        Ok(total_updated)
    }

    /// Probes all `Smart` policy groups concurrently in bottom-up topological order (leaf/carrier
    /// `Smart` groups before parent `Smart` groups) so parent groups inherit calibrated carriers.
    pub(crate) async fn probe_all_smart_groups_topo(&self) {
        let (profile, default_url, probe_timeout) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let url = guard
                .profile
                .general
                .proxy_test_url
                .clone()
                .unwrap_or_else(|| DEFAULT_PROBE_HTTP_URL.to_owned());
            let timeout = Duration::from_secs(guard.profile.general.test_timeout_secs.max(1));
            (guard.profile.clone(), url, timeout)
        };

        let ordered_smart_groups = smart_groups_in_topo_order(&profile);
        let snap = self.policy_lookup.load();
        for group_name in ordered_smart_groups {
            let target = snap
                .registry
                .default_probe_target(&group_name)
                .unwrap_or_else(|| ProbeTarget::TcpHttp {
                    url: default_url.clone(),
                });
            match snap
                .registry
                .probe_group(&group_name, &target, probe_timeout)
                .await
            {
                Ok(report) => {
                    let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                    for item in report.results {
                        if let Some(ms) = item.rtt_ms {
                            tel.proxy_tcp_rtt.insert(item.member.to_string(), ms);
                        }
                    }
                }
                Err(err) => {
                    debug!(group = %group_name, error = %err, "background smart group probe skipped");
                }
            }
        }
    }

    /// Returns `true` when any configured HTTP(S) external resource or remote `.sgmodule` is
    /// missing from disk cache or past its refresh interval (`43_200 s` default).
    pub(crate) fn has_due_remote_resources(&self) -> bool {
        let now = now_unix_secs();
        let (profile, statuses) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.profile.clone(), guard.external_resources.clone())
        };
        let fetched_by_name: HashMap<(ExternalResourceKind, String), Option<u64>> = statuses
            .iter()
            .map(|s| ((s.kind, s.name.clone()), s.fetched_unix_secs))
            .collect();
        for desc in collect_resource_descriptors(&profile) {
            if !is_http_url(&desc.url) {
                continue;
            }
            let max_age = desc
                .update_interval_secs
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS);
            let fetched = fetched_by_name
                .get(&(desc.kind, desc.name))
                .copied()
                .flatten();
            if fetched.is_none_or(|ts| now.saturating_sub(ts) >= max_age) {
                return true;
            }
        }
        has_due_remote_module(&self.state_dir, now, DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS)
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
            self.utun_mtu_override,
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

        let sys_proxy = {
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
            tel.system_proxy_enabled
        };
        save_runtime_modes(&self.state_dir, true, sys_proxy);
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

        let sys_proxy = {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.enhanced_mode_enabled = false;
            tel.utun_interface = None;
            tel.utun_mtu = None;
            tel.pf_anchor_active = false;
            tel.lockdown_state = LockdownState::Disarmed;
            tel.system_proxy_enabled
        };
        save_runtime_modes(&self.state_dir, false, sys_proxy);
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
        let (mut skip_hosts, exclude_simple) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.general.skip_proxy.clone(),
                guard.profile.general.exclude_simple_hostnames,
            )
        };
        if exclude_simple {
            for host in ["<local>", "localhost"] {
                if !skip_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    skip_hosts.push(host.to_owned());
                }
            }
        }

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
        let enhanced = {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.system_proxy_enabled = enabled;
            tel.enhanced_mode_enabled
        };
        save_runtime_modes(&self.state_dir, enhanced, enabled);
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
            drop(tel);
            save_runtime_modes(&self.state_dir, false, false);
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
    bootstrap_task: JoinHandle<()>,
    refresh_task: JoinHandle<()>,
    watcher_task: JoinHandle<()>,
}

impl VelumRuntime {
    /// Starts `velumd` with `cli` and `options`, binding all configured proxy, DNS, and control
    /// sockets before returning and emitting `tracing::info!("velumd ready")` (V001).
    pub async fn start(
        cli: Cli,
        options: EngineOptions,
        log_buffer: Arc<RedactedLogBuffer>,
    ) -> Result<Self> {
        let mut paths = cli.resolve_paths()?;
        ensure_private_dir(&paths.state_dir, true).with_context(|| {
            format!(
                "failed to create state directory '{}'",
                paths.state_dir.display()
            )
        })?;
        let daemon_settings = load_daemon_settings(&paths.state_dir);
        let explicit_config = cli.config.is_some();

        if !explicit_config {
            if let Some(ref custom_dir) = daemon_settings.custom_profile_dir
                && custom_dir.is_dir()
            {
                paths.profile_dir = custom_dir.clone();
                paths.config_path = paths.profile_dir.join("Default.conf");
            }
            if let Some(ref saved_active) = daemon_settings.active_profile_name {
                let candidate = paths.profile_dir.join(format!("{saved_active}.conf"));
                if candidate.is_file() {
                    paths.config_path = candidate;
                    paths.profile_name = saved_active.clone();
                }
            }
        }

        let (resolved_config_path, resolved_profile_name) = materialize_default_profile_if_needed(
            &paths.config_path,
            &paths.profile_dir,
            explicit_config,
        )?;
        paths.config_path = resolved_config_path;
        paths.profile_name = resolved_profile_name;

        let raw_text = tokio::fs::read_to_string(&paths.config_path)
            .await
            .with_context(|| format!("failed to read profile '{}'", paths.config_path.display()))?;

        if let Some(override_level) = daemon_settings.log_level_override {
            log_buffer.set_max_level(override_level);
        }

        let state = Self::init_state(&cli, &paths, daemon_settings, options, log_buffer).await?;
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

        // Automatically resume Enhanced Mode and System Proxy across `launchd` respawns or host
        // reboots whenever previously active or whenever `velum-helper` is in `LockdownHold`.
        let persisted_modes = load_runtime_modes(&paths.state_dir);
        let helper_in_hold = state
            .telemetry
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .lockdown_state
            == LockdownState::LockdownHold;
        if (persisted_modes.enhanced_mode || helper_in_hold)
            && let Err(err) = state.enable_enhanced_mode().await
        {
            warn!(error = %err, "failed to auto-resume Enhanced Mode on startup");
        }
        if persisted_modes.system_proxy
            && let Err(err) = state.set_system_proxy(true).await
        {
            warn!(error = %err, "failed to auto-resume System Proxy on startup");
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

        // Background cold-cache resource bootstrap + topological Smart group initial probe
        // (respecting daemon shutdown so startup stays non-blocking and tests stay fast).
        let bootstrap_state = Arc::clone(&state);
        let mut bootstrap_shutdown = state.shutdown_tx.subscribe();
        let bootstrap_task = tokio::spawn(async move {
            let work = async {
                let mut probed_in_refresh = false;
                if bootstrap_state.has_due_remote_resources() {
                    match bootstrap_state
                        .refresh_external_resources_staged_inner(None, true, true)
                        .await
                    {
                        Ok(_) => probed_in_refresh = true,
                        Err(err) => {
                            warn!(error = %err, "startup external resource bootstrap failed")
                        }
                    }
                }
                if !probed_in_refresh {
                    let active_profile = bootstrap_state
                        .active_profile
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .profile
                        .clone();
                    if has_probable_smart_groups(&active_profile) {
                        bootstrap_state.probe_all_smart_groups_topo().await;
                    }
                }
            };
            tokio::select! {
                () = work => {}
                _ = wait_shutdown_flag(&mut bootstrap_shutdown) => {}
            }
        });

        // Periodic 60-second background check conditionally refreshing due external resources,
        // remote `.sgmodule` files, and weekly GeoIP `Country.mmdb` (hot-reloading only when a
        // payload actually changed).
        let refresh_state = Arc::clone(&state);
        let mut refresh_shutdown = state.shutdown_tx.subscribe();
        let refresh_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if refresh_state.has_due_remote_resources()
                            && let Err(err) = refresh_state
                                .refresh_external_resources_staged(None, true)
                                .await
                        {
                            warn!(error = %err, "periodic external resource refresh failed");
                        }
                        if refresh_state.is_weekly_geoip_due()
                            && let Err(err) = refresh_state.refresh_geoip_database().await
                        {
                            warn!(error = %err, "periodic weekly GeoIP refresh failed");
                        }
                    }
                    _ = wait_shutdown_flag(&mut refresh_shutdown) => break,
                }
            }
        });

        // Zero-dependency debounced file watcher polling active `.conf`, `modules.json`, and
        // `modules/*.sgmodule` every 750 ms (250 ms stability debounce before calling
        // `reload_from_disk`, gated by `daemon_settings.auto_reload_profile`, preserving the
        // running profile and recording `last_reload_error` on invalid edits, V001).
        let watch_state = Arc::clone(&state);
        let mut watch_shutdown = state.shutdown_tx.subscribe();
        let watcher_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(750));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if !watch_state.auto_reload_enabled() {
                            continue;
                        }
                        let active_path = watch_state
                            .active_profile
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .path
                            .clone();
                        let watch_profile_dir = watch_state.current_profile_dir();
                        let observed = compute_disk_fingerprint(
                            &active_path,
                            &watch_profile_dir,
                            &watch_state.state_dir,
                        );
                        let baseline = watch_state.disk_fingerprint.lock().await.clone();
                        if baseline.as_ref() == Some(&observed) {
                            continue;
                        }
                        // Debounce 250 ms until two consecutive reads match so editor atomic
                        // saves or cloud sync finish before compiling.
                        let mut stable = observed;
                        for _ in 0..6 {
                            tokio::select! {
                                () = tokio::time::sleep(Duration::from_millis(250)) => {}
                                _ = wait_shutdown_flag(&mut watch_shutdown) => return,
                            }
                            let cur_path = watch_state
                                .active_profile
                                .read()
                                .unwrap_or_else(|p| p.into_inner())
                                .path
                                .clone();
                            let cur_dir = watch_state.current_profile_dir();
                            let next = compute_disk_fingerprint(
                                &cur_path,
                                &cur_dir,
                                &watch_state.state_dir,
                            );
                            if next == stable {
                                break;
                            }
                            stable = next;
                        }
                        if !watch_state.auto_reload_enabled() {
                            continue;
                        }
                        // Re-check against baseline in case an RPC save already applied this exact
                        // disk state during the debounce window.
                        if watch_state.disk_fingerprint.lock().await.as_ref() == Some(&stable) {
                            continue;
                        }
                        info!("detected on-disk profile/module change; reloading");
                        if let Err(err) = watch_state.reload_from_disk().await {
                            warn!(
                                error = %err,
                                "auto-reload failed; keeping previous valid profile active"
                            );
                            // Advance baseline to the failing disk state so the watcher waits for
                            // a subsequent edit instead of retrying every 750 ms.
                            *watch_state.disk_fingerprint.lock().await = Some(stable);
                        }
                    }
                    _ = wait_shutdown_flag(&mut watch_shutdown) => break,
                }
            }
        });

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
            bootstrap_task,
            refresh_task,
            watcher_task,
        })
    }

    async fn init_state(
        cli: &Cli,
        paths: &ResolvedPaths,
        daemon_settings: PersistedDaemonSettings,
        options: EngineOptions,
        log_buffer: Arc<RedactedLogBuffer>,
    ) -> Result<Arc<DaemonState>> {
        ensure_private_dir(&paths.state_dir, true).with_context(|| {
            format!(
                "failed to create state directory '{}'",
                paths.state_dir.display()
            )
        })?;
        ensure_private_dir(&paths.profile_dir, true).with_context(|| {
            format!(
                "failed to create profile directory '{}'",
                paths.profile_dir.display()
            )
        })?;

        let cache = ResourceCache::new(paths.state_dir.join("cache"));
        let mut fetcher = ResourceFetcher::new()
            .map_err(|err| anyhow!("failed to initialize HTTPS resource fetcher: {err}"))?
            .with_max_body_bytes(MAX_GEOIP_MMDB_BYTES);
        if options.allow_loopback_http_fetch {
            fetcher = fetcher.with_allow_loopback_http(true);
        }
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
        let direct: Arc<dyn OutboundDialer> = Arc::new(
            DirectOutbound::new(
                "DIRECT",
                Some(Arc::clone(&initial_dns_trait)),
                OutIpVersionPref::V4Only,
                Some(make_interface_provider(Arc::clone(&iface_monitor))),
            )
            .with_destination_interface_resolver(Some(
                make_destination_interface_resolver(Arc::clone(&iface_monitor)),
            )),
        );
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
            profile_dir: RwLock::new(paths.profile_dir.clone()),
            state_dir: paths.state_dir.clone(),
            daemon_settings: RwLock::new(daemon_settings),
            control_socket: cli.control_socket.clone(),
            helper_engine_socket: cli.helper_engine_socket.clone(),
            dns_listen_arg: cli.dns_listen,
            utun_mtu_override: cli.utun_mtu,
            options,
            cache,
            fetcher,
            selection_persistence,
            iface_monitor,
            router_engine,
            explicit_global_policy: RwLock::new(None),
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
                module_reports: Vec::new(),
                rule_resources: Arc::new(RuleResources::new()),
                geo_asn: Arc::new(velum_rule_engine::EmptyGeoAsn),
            }),
            temp_rules: RwLock::new(Vec::new()),
            telemetry: RwLock::new(RuntimeTelemetry::default()),
            sparkline: Mutex::new(SparklineState::new()),
            log_buffer,
            shutdown_tx,
            bautas: AsyncMutex::new(HashMap::new()),
            masques: AsyncMutex::new(HashMap::new()),
            dns_fingerprint: AsyncMutex::new(None),
            disk_fingerprint: AsyncMutex::new(None),
            listeners: AsyncMutex::new(ListenerSupervisor::new()),
            enhanced_session: AsyncMutex::new(None),
            reload_lock: AsyncMutex::new(()),
            refresh_lock: AsyncMutex::new(()),
            module_lock: AsyncMutex::new(()),
        }))
    }

    /// Returns the actual bound socket addresses of all active listeners.
    pub async fn bound_addrs(&self) -> BoundAddrs {
        self.state.bound_addrs().await
    }

    /// Triggers a live hot reload from disk (used by `SIGHUP` and tests).
    pub async fn reload_from_disk(&self) -> Result<()> {
        let _ = self.state.reload_from_disk().await?;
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
        self.watcher_task.abort();
        self.bootstrap_task.abort();
        self.refresh_task.abort();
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

/// Cold-start helper: when `config_path` does not exist and `profile_dir` contains zero `*.conf`
/// files, creates `profile_dir` (`0700`) and atomically writes [`BUILTIN_DEFAULT_PROFILE`]
/// (`0600`) without injecting any default `rule-dns-server` (V001).
pub(crate) fn materialize_default_profile_if_needed(
    config_path: &Path,
    profile_dir: &Path,
    explicit_config: bool,
) -> Result<(PathBuf, String)> {
    if config_path.exists() {
        let name = config_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Default")
            .to_owned();
        return Ok((config_path.to_path_buf(), name));
    }

    let mut existing_confs: Vec<PathBuf> = std::fs::read_dir(profile_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("conf"))
        .collect();
    existing_confs.sort();

    if existing_confs.is_empty() {
        ensure_private_dir(profile_dir, false).with_context(|| {
            format!(
                "failed to create profile directory '{}'",
                profile_dir.display()
            )
        })?;
        let target = if explicit_config {
            config_path.to_path_buf()
        } else {
            profile_dir.join("Default.conf")
        };
        atomic_write_private_file(&target, BUILTIN_DEFAULT_PROFILE.as_bytes())?;
        let name = target
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Default")
            .to_owned();
        return Ok((target, name));
    }

    if !explicit_config {
        let preferred = existing_confs
            .iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("Default.conf"))
            .or_else(|| {
                existing_confs
                    .iter()
                    .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("default.conf"))
            })
            .unwrap_or(&existing_confs[0]);
        let name = preferred
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Default")
            .to_owned();
        return Ok((preferred.clone(), name));
    }

    let name = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_owned();
    Ok((config_path.to_path_buf(), name))
}

pub(crate) fn ensure_private_dir(dir: &Path, enforce_existing: bool) -> Result<()> {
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

fn make_destination_interface_resolver(
    monitor: Arc<PhysicalInterfaceMonitor>,
) -> DestinationInterfaceResolver {
    Arc::new(move |dst: IpAddr| monitor.interface_for_destination(dst))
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
            CfgBlockQuicMode::PerPolicy => InboundBlockQuicMode::PerPolicy,
            CfgBlockQuicMode::Adaptive => InboundBlockQuicMode::Adaptive,
            CfgBlockQuicMode::On => InboundBlockQuicMode::On,
            CfgBlockQuicMode::All => InboundBlockQuicMode::All,
        },
        udp_unsupported_reject: matches!(
            general.udp_policy_not_supported_behaviour,
            UdpUnsupportedBehaviour::Reject
        ),
        sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
        enable_sniff: true,
        exclude_simple_hostnames: general.exclude_simple_hostnames,
    }
}

fn build_per_policy_quic_and_direct(
    proxies: &HashMap<String, NamedProxy>,
) -> (
    Arc<HashMap<String, InboundBlockQuicMode>>,
    Arc<HashSet<String>>,
) {
    use velum_config_surge::ProxyBlockQuic;
    let map_proxy = |q: ProxyBlockQuic| match q {
        ProxyBlockQuic::Adaptive => InboundBlockQuicMode::Adaptive,
        ProxyBlockQuic::On => InboundBlockQuicMode::On,
        ProxyBlockQuic::Off => InboundBlockQuicMode::Off,
    };
    let mut quic_overrides = HashMap::new();
    let mut direct_names = HashSet::new();
    for (name, proxy) in proxies {
        match &proxy.config {
            ProxyConfig::Bauta(b) => {
                quic_overrides.insert(name.clone(), map_proxy(b.block_quic));
            }
            ProxyConfig::Masque(m) => {
                quic_overrides.insert(name.clone(), map_proxy(m.block_quic));
            }
            ProxyConfig::Shadowsocks(s) => {
                quic_overrides.insert(name.clone(), map_proxy(s.block_quic));
            }
            ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => {
                direct_names.insert(name.clone());
                quic_overrides.insert(name.clone(), InboundBlockQuicMode::Off);
            }
            ProxyConfig::BuiltIn(_) => {}
        }
    }
    (Arc::new(quic_overrides), Arc::new(direct_names))
}

fn build_local_host_overrides(profile: &VelumProfile) -> Option<Arc<LocalHostOverrides>> {
    if !profile.general.use_local_host_item_for_proxy {
        return None;
    }
    let mut entries = Vec::new();
    for entry in &profile.hosts {
        match &entry.value {
            HostValue::Ips(ips) if !ips.is_empty() => {
                entries.push((entry.host.clone(), ProxyHostTarget::Ips(ips.clone())));
            }
            HostValue::Alias(target) if !target.trim().is_empty() => {
                entries.push((entry.host.clone(), ProxyHostTarget::Alias(target.clone())));
            }
            _ => {}
        }
    }
    if entries.is_empty() {
        return None;
    }
    Some(Arc::new(LocalHostOverrides {
        entries,
        ipv6: profile.general.ipv6 || profile.general.ipv6_vif,
    }))
}

fn effective_listen_addrs(primary: Option<SocketAddr>, all: &[SocketAddr]) -> Vec<SocketAddr> {
    if !all.is_empty() {
        return all.to_vec();
    }
    primary.into_iter().collect()
}

async fn reconcile_multi_simple_listeners(
    running: &mut Vec<RunningListener<SimpleListenerKey>>,
    desired: &[SimpleListenerKey],
    label: &str,
    is_socks5: bool,
    router: Arc<InboundRouter>,
) -> Result<()> {
    let current_keys: Vec<&SimpleListenerKey> = running.iter().map(|r| &r.key).collect();
    let desired_refs: Vec<&SimpleListenerKey> = desired.iter().collect();
    if current_keys == desired_refs {
        return Ok(());
    }

    // Phase 1: pre-bind every genuinely new socket address BEFORE stopping any existing listener
    // so a bind failure on a secondary port leaves all currently active listeners intact (V001).
    let mut prebound: HashMap<usize, (TcpListener, SocketAddr)> = HashMap::new();
    for (idx, key) in desired.iter().enumerate() {
        let already_held = running
            .iter()
            .any(|r| &r.key == key || r.key.requested == key.requested);
        if already_held {
            continue;
        }
        let listener = TcpListener::bind(key.requested)
            .await
            .with_context(|| format!("failed to bind {label} on {}", key.requested))?;
        let bound_addr = listener.local_addr()?;
        prebound.insert(idx, (listener, bound_addr));
    }

    let mut old_list = std::mem::take(running);
    let mut next_list: Vec<RunningListener<SimpleListenerKey>> = Vec::with_capacity(desired.len());

    for (idx, key) in desired.iter().enumerate() {
        if let Some(pos) = old_list.iter().position(|r| &r.key == key) {
            next_list.push(old_list.remove(pos));
            continue;
        }
        let (listener, bound_addr) = if let Some(pair) = prebound.remove(&idx) {
            pair
        } else {
            // Same socket address with changed options: stop the old socket on that exact port
            // before rebinding; preserve surviving listeners if the rebind fails.
            if let Some(same_pos) = old_list
                .iter()
                .position(|r| r.key.requested == key.requested)
            {
                old_list.remove(same_pos).stop().await;
            }
            match TcpListener::bind(key.requested).await {
                Ok(l) => match l.local_addr() {
                    Ok(addr) => (l, addr),
                    Err(err) => {
                        next_list.extend(old_list);
                        *running = next_list;
                        return Err(err.into());
                    }
                },
                Err(err) => {
                    next_list.extend(old_list);
                    *running = next_list;
                    return Err(err)
                        .with_context(|| format!("failed to bind {label} on {}", key.requested));
                }
            }
        };
        let (tx, rx) = watch::channel(false);
        let task_router = Arc::clone(&router);
        let allow_wifi = key.allow_wifi_access;
        let task = tokio::spawn(async move {
            let res = if is_socks5 {
                serve_socks5_listener(listener, task_router, allow_wifi, rx).await
            } else {
                serve_http_listener(listener, task_router, allow_wifi, rx).await
            };
            if let Err(err) = res {
                warn!(%bound_addr, error = %err, "proxy listener exited with error");
            }
        });
        info!(%bound_addr, listener = label, "proxy listener bound");
        next_list.push(RunningListener {
            key: key.clone(),
            bound_addr,
            shutdown_tx: tx,
            task,
        });
    }

    for stale in old_list {
        stale.stop().await;
    }
    *running = next_list;
    Ok(())
}

/// Builds a [`RouterSnapshot`] layering ephemeral in-memory `temp_rules` at highest priority,
/// base profile `[Rule]` entries (preserving 1-based source line numbers from `default.conf`),
/// and runtime `.sgmodule` overlay rules spliced right before the first `FINAL` rule (V001, V003).
fn build_router_snapshot_with_overlays(
    temp_rules: &[String],
    base_rules_text: &str,
    module_rule_entries: &[(String, String)],
    resources: &RuleResources,
    geo_asn: Arc<dyn GeoAsnLookup>,
) -> Result<RouterSnapshot> {
    let (base_rules, mut warnings) =
        velum_rule_engine::parse_rules_text(base_rules_text, resources)
            .map_err(|err| anyhow!("rule compilation failed: {err}"))?;

    let mut rules =
        Vec::with_capacity(temp_rules.len() + base_rules.len() + module_rule_entries.len());
    let mut sources = Vec::with_capacity(rules.capacity());

    for (idx, raw_line) in temp_rules.iter().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        match velum_rule_engine::parse_rule_line(raw_line, line_no, resources) {
            Ok(velum_rule_engine::ParsedRuleLine::Rule {
                rule,
                warnings: mut rule_warnings,
            }) => {
                rules.push(rule);
                sources.push(RuleSource::Temp);
                warnings.append(&mut rule_warnings);
            }
            Ok(velum_rule_engine::ParsedRuleLine::Warning(w)) => warnings.push(w),
            Ok(velum_rule_engine::ParsedRuleLine::Skip) => {}
            Err(err) => warn!(error = %err, "skipping invalid temp rule line"),
        }
    }

    for rule in base_rules {
        rules.push(rule);
        sources.push(RuleSource::Profile);
    }

    if !module_rule_entries.is_empty() {
        let mut extra_rules = Vec::with_capacity(module_rule_entries.len());
        let mut extra_sources = Vec::with_capacity(module_rule_entries.len());
        for (idx, (mod_id, raw_line)) in module_rule_entries.iter().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            match velum_rule_engine::parse_rule_line(raw_line, line_no, resources) {
                Ok(velum_rule_engine::ParsedRuleLine::Rule {
                    rule,
                    warnings: mut rule_warnings,
                }) => {
                    extra_rules.push(rule);
                    extra_sources.push(RuleSource::Module(Arc::from(mod_id.as_str())));
                    warnings.append(&mut rule_warnings);
                }
                Ok(velum_rule_engine::ParsedRuleLine::Warning(w)) => warnings.push(w),
                Ok(velum_rule_engine::ParsedRuleLine::Skip) => {}
                Err(err) => {
                    warn!(module = %mod_id, error = %err, "skipping invalid runtime module rule line");
                }
            }
        }
        if !extra_rules.is_empty() {
            let insert_pos = rules
                .iter()
                .position(|r| matches!(r.kind, CompiledRuleKind::Final { .. }))
                .unwrap_or(rules.len());
            rules.splice(insert_pos..insert_pos, extra_rules);
            sources.splice(insert_pos..insert_pos, extra_sources);
        }
    }
    Ok(RouterSnapshot::new_with_sources(
        rules, sources, geo_asn, warnings,
    ))
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt as _;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0u64;
    Some((meta.len(), mtime_ns, ino))
}

fn compute_disk_fingerprint(
    profile_path: &Path,
    profile_dir: &Path,
    state_dir: &Path,
) -> DiskWatchFingerprint {
    let profile = file_stamp(profile_path);
    let modules_json = file_stamp(&state_dir.join("modules.json"));
    let mut module_files = Vec::new();
    let mods_dir = profile_dir.join("modules");
    if let Ok(rd) = std::fs::read_dir(&mods_dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("sgmodule")
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && let Some(stamp) = file_stamp(&path)
            {
                module_files.push((name.to_owned(), stamp));
            }
        }
    }
    module_files.sort_by(|a, b| a.0.cmp(&b.0));
    DiskWatchFingerprint {
        profile,
        modules_json,
        module_files,
    }
}

/// Failover [`OutboundDialer`] for fetching remote `policy-path`, `RULE-SET`, `DOMAIN-SET`, MMDB,
/// and `.sgmodule` URLs without cold-cache bootstrap deadlocks (V001).
///
/// Evaluates `router_engine.evaluate_phase1` for the resource URL's host first; tries the matched
/// policy when not `REJECT`; on `DialError` (for example an empty unpopulated carrier group like
/// `RelayHK`), automatically falls back to `DIRECT`, and finally to the first static unchained
/// leaf proxy in `profile.proxies`.
pub(crate) struct FailoverFetchDialer {
    router_engine: Arc<RouterEngine>,
    policy_lookup: Arc<SwappablePolicyLookup>,
    profile: VelumProfile,
}

impl FailoverFetchDialer {
    fn first_static_unchained_leaf(&self) -> Option<String> {
        self.profile.proxies.iter().find_map(|p| match &p.config {
            ProxyConfig::BuiltIn(_) => None,
            ProxyConfig::Bauta(b) if b.underlying_proxy.is_none() => Some(p.name.clone()),
            ProxyConfig::Masque(m) if m.underlying_proxy.is_none() => Some(p.name.clone()),
            ProxyConfig::Shadowsocks(s) if s.underlying_proxy.is_none() => Some(p.name.clone()),
            _ => None,
        })
    }
}

impl OutboundDialer for FailoverFetchDialer {
    fn name(&self) -> &str {
        "failover-fetch"
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let meta = SessionMeta {
                protocol: TransportProtocol::Tcp,
                inbound: InboundSource::Http,
                target: target.clone(),
                domain_source: matches!(target.host, TargetHost::Domain(_))
                    .then_some(DomainSource::ProxyLiteral),
                src_addr: None,
                process_name: None,
                process_pid: None,
            };

            let snap = self.policy_lookup.load();
            let mut tried_direct = false;
            let mut tried_policies: HashSet<String> = HashSet::new();
            let mut last_err: Option<DialError> = None;
            // Per-candidate connect ceiling sized above `SmartGroup`'s 4 s per-member pre-connect
            // timeout so unprobed smart failover across dead candidates completes before outer
            // failover fires (V001).
            const CANDIDATE_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

            let primary_action = match self.router_engine.evaluate_phase1(&meta, None) {
                Phase1Result::Decided(decision) => Some(decision.action),
                Phase1Result::NeedsTier2Dns { .. } => {
                    pick_tier2_dns_policy(&self.profile).map(RuleAction::Policy)
                }
            };

            if let Some(action) = primary_action
                && !matches!(action, RuleAction::Reject)
                && let Some((dialer, _, _)) = snap.resolve_with_chain(&action)
            {
                match &action {
                    RuleAction::Direct => tried_direct = true,
                    RuleAction::Policy(p) => {
                        tried_policies.insert(p.clone());
                    }
                    RuleAction::Reject => {}
                }
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    dialer.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            policy = %action,
                            target = %target,
                            error = %err,
                            "resource fetch via primary policy failed; attempting failover"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            policy = %action,
                            target = %target,
                            "resource fetch via primary policy timed out; attempting failover"
                        );
                        last_err = Some(DialError::PreConnect(
                            "primary resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            // Try the profile's primary proxy group (for example `Proxy` / `🍃 Proxy` / `SMART`)
            // when the matched rule or `FINAL` resolved to `DIRECT` and failed on a blocked CDN.
            if let Some(proxy_group_name) = pick_tier2_dns_policy(&self.profile)
                && tried_policies.insert(proxy_group_name.clone())
                && let Some(group_dialer) = snap.registry.get(&proxy_group_name)
            {
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    group_dialer.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            policy = %proxy_group_name,
                            target = %target,
                            error = %err,
                            "resource fetch proxy-group failover failed"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            policy = %proxy_group_name,
                            target = %target,
                            "resource fetch proxy-group failover timed out"
                        );
                        last_err = Some(DialError::PreConnect(
                            "proxy-group resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            if !tried_direct && let Some(direct) = snap.registry.get("DIRECT") {
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    direct.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            target = %target,
                            error = %err,
                            "resource fetch DIRECT failover failed"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            target = %target,
                            "resource fetch DIRECT failover timed out"
                        );
                        last_err = Some(DialError::PreConnect(
                            "DIRECT resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            if let Some(leaf_name) = self.first_static_unchained_leaf()
                && let Some(leaf_dialer) = snap.registry.get(&leaf_name)
            {
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    leaf_dialer.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            leaf = %leaf_name,
                            target = %target,
                            error = %err,
                            "resource fetch static leaf failover failed"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            leaf = %leaf_name,
                            target = %target,
                            "resource fetch static leaf failover timed out"
                        );
                        last_err = Some(DialError::PreConnect(
                            "static leaf resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                DialError::PreConnect("no outbound available for external resource fetch".into())
            }))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            let snap = self.policy_lookup.load();
            let direct = snap.registry.get("DIRECT").ok_or_else(|| {
                DialError::PreConnect("no DIRECT outbound available for UDP".into())
            })?;
            direct.dial_udp(target).await
        })
    }
}

/// Computes bottom-up topological order of all `Smart` policy groups across both direct group
/// membership (`members`, `include-other-group`) and proxy `underlying-proxy` carrier edges so
/// carrier `Smart` groups (such as `RelayHK`) are probed before parent `Smart` groups (`SMART`).
pub(crate) fn smart_groups_in_topo_order(profile: &VelumProfile) -> Vec<String> {
    let proxy_underlying: HashMap<&str, &str> = profile
        .proxies
        .iter()
        .filter_map(|p| {
            velum_config_surge::proxy_underlying_name(&p.config).map(|up| (p.name.as_str(), up))
        })
        .collect();
    let group_map: HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)> = profile
        .proxy_groups
        .iter()
        .map(|g| {
            (
                g.name.as_str(),
                (g, expand_inline_group_members(g, &profile.proxies)),
            )
        })
        .collect();

    let mut visited: HashSet<String> = HashSet::new();
    let mut order: Vec<String> = Vec::new();

    fn dfs(
        name: &str,
        proxy_underlying: &HashMap<&str, &str>,
        group_map: &HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)>,
        visited: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) {
        if !visited.insert(name.to_owned()) {
            return;
        }
        if let Some((grp, members)) = group_map.get(name) {
            for dep in members.iter().chain(grp.include_other_groups.iter()) {
                if group_map.contains_key(dep.as_str()) {
                    dfs(dep, proxy_underlying, group_map, visited, order);
                } else if let Some(&carrier) = proxy_underlying.get(dep.as_str()) {
                    dfs(carrier, proxy_underlying, group_map, visited, order);
                }
            }
            if grp.kind == ProxyGroupKind::Smart {
                order.push(grp.name.clone());
            }
        } else if let Some(&carrier) = proxy_underlying.get(name) {
            dfs(carrier, proxy_underlying, group_map, visited, order);
        }
    }

    for grp in &profile.proxy_groups {
        dfs(
            &grp.name,
            &proxy_underlying,
            &group_map,
            &mut visited,
            &mut order,
        );
    }
    order
}

fn has_probable_smart_groups(profile: &VelumProfile) -> bool {
    let proxy_map: HashMap<&str, &ProxyConfig> = profile
        .proxies
        .iter()
        .map(|p| (p.name.as_str(), &p.config))
        .collect();
    for grp in &profile.proxy_groups {
        if grp.kind != ProxyGroupKind::Smart {
            continue;
        }
        if !grp.policy_paths.is_empty() {
            return true;
        }
        for member in expand_inline_group_members(grp, &profile.proxies) {
            if member.eq_ignore_ascii_case("DIRECT")
                || member.eq_ignore_ascii_case("REJECT")
                || member.eq_ignore_ascii_case("REJECT-TINYGIF")
                || member.eq_ignore_ascii_case("REJECT-DROP")
            {
                continue;
            }
            if let Some(cfg) = proxy_map.get(member.as_str()) {
                if !matches!(cfg, ProxyConfig::BuiltIn(_)) {
                    return true;
                }
            } else {
                // Nested policy group member.
                return true;
            }
        }
    }
    false
}

fn has_due_remote_module(state_dir: &Path, now: u64, interval_secs: u64) -> bool {
    let registry = load_module_registry(state_dir);
    for rec in registry.modules {
        if let Some(url) = rec.source_url
            && is_http_url(&url)
            && rec
                .updated_unix_secs
                .is_none_or(|ts| now.saturating_sub(ts) >= interval_secs)
        {
            return true;
        }
    }
    false
}

async fn wait_shutdown_flag(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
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

/// Late-bound [`OutboundDialer`] adapter allowing a `[Proxy]`'s `underlying-proxy` to reference a
/// `[Proxy Group]` (`select` or `smart`) inside the unified policy DAG (V001).
#[derive(Clone)]
struct PolicyGroupCarrierDialer {
    group_name: String,
    policy_lookup: Arc<SwappablePolicyLookup>,
}

impl OutboundDialer for PolicyGroupCarrierDialer {
    fn name(&self) -> &str {
        &self.group_name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let group = self
                .policy_lookup
                .load()
                .registry
                .get(&self.group_name)
                .ok_or_else(|| {
                    DialError::PreConnect(format!(
                        "underlying policy group '{}' not available",
                        self.group_name
                    ))
                })?;
            group.dial_tcp(target, early).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            let group = self
                .policy_lookup
                .load()
                .registry
                .get(&self.group_name)
                .ok_or_else(|| {
                    DialError::PreConnect(format!(
                        "underlying policy group '{}' not available",
                        self.group_name
                    ))
                })?;
            group.dial_udp(target).await
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct PersistedRuntimeModes {
    enhanced_mode: bool,
    system_proxy: bool,
}

fn load_runtime_modes(state_dir: &Path) -> PersistedRuntimeModes {
    let path = state_dir.join("runtime-modes.json");
    let Some(val) = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return PersistedRuntimeModes::default();
    };
    PersistedRuntimeModes {
        enhanced_mode: val
            .get("enhanced_mode")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        system_proxy: val
            .get("system_proxy")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    }
}

fn save_runtime_modes(state_dir: &Path, enhanced_mode: bool, system_proxy: bool) {
    let path = state_dir.join("runtime-modes.json");
    let payload = serde_json::json!({
        "enhanced_mode": enhanced_mode,
        "system_proxy": system_proxy,
    });
    if let Ok(bytes) = serde_json::to_vec(&payload)
        && let Err(err) = atomic_write_private_file(&path, &bytes)
    {
        warn!(path = %path.display(), error = %err, "failed to persist runtime-modes.json");
    }
}

fn proxy_chain_protocol(cfg: &ProxyConfig) -> (ChainProtocol, Option<String>) {
    match cfg {
        ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => (ChainProtocol::Direct, None),
        ProxyConfig::BuiltIn(
            BuiltInPolicy::Reject | BuiltInPolicy::RejectTinygif | BuiltInPolicy::RejectDrop,
        ) => (ChainProtocol::Reject, None),
        ProxyConfig::Bauta(b) => (
            ChainProtocol::Bauta { fec: b.fec },
            b.underlying_proxy.clone(),
        ),
        ProxyConfig::Masque(m) => (ChainProtocol::Masque, m.underlying_proxy.clone()),
        ProxyConfig::Shadowsocks(s) => {
            let cipher = map_ss_cipher(s.cipher);
            let eih_count = if cipher.is_2022() {
                s.eih.len() + s.password.as_str().matches(':').count()
            } else {
                s.eih.len()
            };
            (
                ChainProtocol::Shadowsocks {
                    cipher,
                    udp_relay: s.udp_relay,
                    eih_count,
                },
                s.underlying_proxy.clone(),
            )
        }
    }
}

fn build_chain_specs(
    profile: &VelumProfile,
    sub_proxies: &HashMap<String, Vec<NamedProxy>>,
) -> Result<Vec<ProxyChainSpec>> {
    let mut proxy_order = Vec::new();
    let mut proxy_map: HashMap<String, (ChainProtocol, Option<String>)> = HashMap::new();
    for proxy in profile
        .proxies
        .iter()
        .chain(sub_proxies.values().flat_map(|v| v.iter()))
    {
        if proxy_map.contains_key(&proxy.name) {
            continue;
        }
        proxy_order.push(proxy.name.clone());
        proxy_map.insert(proxy.name.clone(), proxy_chain_protocol(&proxy.config));
    }

    let mut group_map: HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)> =
        HashMap::new();
    for grp in &profile.proxy_groups {
        if proxy_map.contains_key(&grp.name) || group_map.contains_key(grp.name.as_str()) {
            bail!("duplicate policy or group name '{}'", grp.name);
        }
        let mut members = expand_inline_group_members(grp, &profile.proxies);
        if let Some(sub_nodes) = sub_proxies.get(&grp.name) {
            for node in sub_nodes {
                if !members.contains(&node.name) {
                    members.push(node.name.clone());
                }
            }
        }
        group_map.insert(grp.name.as_str(), (grp, members));
    }

    // Validate acyclicity and compute `(supports_udp, max_mtu_overhead)` in postorder across the
    // unified `(Proxies U ProxyGroups)` graph so proxies may chain over `[Proxy Group]`s.
    let mut color: HashMap<String, u8> = HashMap::new();
    let mut computed: HashMap<String, (bool, u16)> = HashMap::new();

    #[allow(clippy::too_many_arguments)]
    fn visit_unified(
        name: &str,
        proxy_map: &HashMap<String, (ChainProtocol, Option<String>)>,
        group_map: &HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)>,
        color: &mut HashMap<String, u8>,
        stack: &mut Vec<String>,
        computed: &mut HashMap<String, (bool, u16)>,
    ) -> Result<(bool, u16)> {
        if name.eq_ignore_ascii_case("DIRECT") && !proxy_map.contains_key(name) {
            return Ok((true, 0));
        }
        if (name.eq_ignore_ascii_case("REJECT")
            || name.eq_ignore_ascii_case("REJECT-TINYGIF")
            || name.eq_ignore_ascii_case("REJECT-DROP"))
            && !proxy_map.contains_key(name)
        {
            return Ok((false, 0));
        }
        if let Some(&cached) = computed.get(name) {
            return Ok(cached);
        }
        match color.get(name).copied().unwrap_or(0) {
            2 => return Ok(computed.get(name).copied().unwrap_or((false, 0))),
            1 => {
                let start = stack.iter().position(|s| s == name).unwrap_or(0);
                let mut cycle = stack[start..].to_vec();
                cycle.push(name.to_owned());
                bail!(
                    "policy/underlying-proxy cycle detected: {}",
                    cycle.join(" -> ")
                );
            }
            _ => {}
        }

        color.insert(name.to_owned(), 1);
        stack.push(name.to_owned());

        let result = if let Some((proto, underlying)) = proxy_map.get(name) {
            let (outer_udp, outer_overhead) = match underlying.as_deref() {
                None => (true, 0),
                Some(up) => {
                    if !proxy_map.contains_key(up)
                        && !group_map.contains_key(up)
                        && !up.eq_ignore_ascii_case("DIRECT")
                    {
                        bail!("proxy '{name}' references unknown underlying-proxy '{up}'");
                    }
                    visit_unified(up, proxy_map, group_map, color, stack, computed)?
                }
            };
            (
                proto.supports_udp() && outer_udp,
                outer_overhead.saturating_add(proto.own_mtu_overhead()),
            )
        } else if let Some((grp, members)) = group_map.get(name) {
            let mut any_child = false;
            let mut any_udp = false;
            let mut max_overhead = 0u16;
            for dep in members.iter().chain(grp.include_other_groups.iter()) {
                let known = dep.eq_ignore_ascii_case("DIRECT")
                    || dep.eq_ignore_ascii_case("REJECT")
                    || dep.eq_ignore_ascii_case("REJECT-TINYGIF")
                    || dep.eq_ignore_ascii_case("REJECT-DROP")
                    || proxy_map.contains_key(dep.as_str())
                    || group_map.contains_key(dep.as_str());
                if !known {
                    continue;
                }
                any_child = true;
                let (c_udp, c_overhead) =
                    visit_unified(dep, proxy_map, group_map, color, stack, computed)?;
                if c_udp {
                    any_udp = true;
                    max_overhead = max_overhead.max(c_overhead);
                }
            }
            if !any_child && !grp.policy_paths.is_empty() {
                // Subscription-backed group before initial remote fetch: conservatively reserve
                // 64 bytes of outer UDP encapsulation budget until cached subscription nodes load.
                (true, 64)
            } else {
                (any_udp, max_overhead)
            }
        } else {
            bail!("unknown policy or group '{name}'");
        };

        stack.pop();
        color.insert(name.to_owned(), 2);
        computed.insert(name.to_owned(), result);
        Ok(result)
    }

    let mut stack = Vec::new();
    for name in &proxy_order {
        let _ = visit_unified(
            name,
            &proxy_map,
            &group_map,
            &mut color,
            &mut stack,
            &mut computed,
        )?;
    }
    for grp in &profile.proxy_groups {
        let _ = visit_unified(
            &grp.name,
            &proxy_map,
            &group_map,
            &mut color,
            &mut stack,
            &mut computed,
        )?;
    }

    let mut specs = Vec::with_capacity(proxy_order.len() + profile.proxy_groups.len());
    for grp in &profile.proxy_groups {
        let (supports_udp, max_mtu_overhead) =
            computed.get(&grp.name).copied().unwrap_or((false, 0));
        specs.push(ProxyChainSpec {
            name: grp.name.clone(),
            protocol: ChainProtocol::Group {
                supports_udp,
                max_mtu_overhead,
            },
            underlying_proxy: None,
        });
    }
    for name in proxy_order {
        let (protocol, underlying_proxy) = proxy_map.remove(&name).expect("proxy entry present");
        specs.push(ProxyChainSpec {
            name,
            protocol,
            underlying_proxy,
        });
    }

    Ok(specs)
}

fn canonical_builtin_policy_name(name: &str) -> Option<&'static str> {
    ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"]
        .into_iter()
        .find(|&builtin| name.eq_ignore_ascii_case(builtin))
}

fn validate_group_dag(
    profile: &VelumProfile,
    planned_proxies: &HashMap<String, PlannedProxy>,
) -> Result<Vec<ProfileWarning>> {
    let group_names: HashSet<&str> = profile
        .proxy_groups
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    let mut leaves: Vec<Arc<dyn OutboundDialer>> = Vec::new();
    let mut leaf_names = HashSet::new();
    for builtin in ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"] {
        if !group_names.contains(builtin) && leaf_names.insert(builtin.to_owned()) {
            leaves.push(Arc::new(RejectOutbound::new(builtin)));
        }
    }
    for name in planned_proxies.keys() {
        if !group_names.contains(name.as_str()) && leaf_names.insert(name.clone()) {
            leaves.push(Arc::new(RejectOutbound::new(name.clone())));
        }
    }

    let mut warnings = Vec::new();
    let mut specs = Vec::new();
    for grp in &profile.proxy_groups {
        let raw_members = expand_inline_group_members(grp, &profile.proxies);
        let mut members = Vec::with_capacity(raw_members.len());
        for m in raw_members {
            if leaf_names.contains(m.as_str()) || group_names.contains(m.as_str()) {
                members.push(m);
            } else if let Some(canon) = canonical_builtin_policy_name(&m) {
                members.push(canon.to_owned());
            } else {
                warnings.push(ProfileWarning::new(
                    Some(grp.line),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnknownProxyGroupOption,
                    format!(
                        "omitting undefined member '{m}' from proxy group '{}'",
                        grp.name
                    ),
                ));
            }
        }
        let mut include_other_groups = Vec::with_capacity(grp.include_other_groups.len());
        for inc in &grp.include_other_groups {
            if group_names.contains(inc.as_str()) {
                include_other_groups.push(inc.clone());
            } else {
                warnings.push(ProfileWarning::new(
                    Some(grp.line),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnknownProxyGroupOption,
                    format!(
                        "omitting undefined include-other-group '{inc}' from proxy group '{}'",
                        grp.name
                    ),
                ));
            }
        }
        // Subscription-only groups without static members or groups whose members were all retired
        // fall back fail-closed to REJECT so other referencing groups still validate cleanly.
        if members.is_empty() && include_other_groups.is_empty() {
            members.push("REJECT".to_owned());
        }
        specs.push(GroupSpec {
            name: grp.name.clone(),
            kind: map_group_kind(grp.kind),
            members,
            include_other_groups,
            smart_config: None,
            member_priorities: HashMap::new(),
            priority_resolver: None,
            recovery_probe: None,
            hidden: grp.hidden,
            test_url: grp.test_url.clone(),
            test_udp: None,
            test_udp_domain: None,
        });
    }

    let _ = PolicyRegistry::build(leaves, specs, &BTreeMap::new())
        .map_err(|err| anyhow!("proxy group validation failed: {err}"))?;
    Ok(warnings)
}

type BuiltOutbounds = (
    OutboundRegistry,
    HashMap<String, Arc<BautaOutbound>>,
    HashMap<String, Arc<MasqueOutbound>>,
);

#[allow(clippy::too_many_arguments)]
async fn build_outbounds(
    general: &velum_config_surge::GeneralConfig,
    proxies: &HashMap<String, NamedProxy>,
    group_names: &HashSet<String>,
    policy_lookup: Arc<SwappablePolicyLookup>,
    plan: &velum_outbound::ChainPlan,
    dns: Arc<dyn velum_core_types::DnsResolver>,
    iface_monitor: Arc<PhysicalInterfaceMonitor>,
    iface_provider: InterfaceIndexProvider,
    dest_iface_resolver: DestinationInterfaceResolver,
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
    let builtin_direct: Arc<dyn OutboundDialer> = Arc::new(
        DirectOutbound::new(
            "DIRECT",
            Some(Arc::clone(&dns)),
            direct_ip_pref,
            Some(Arc::clone(&iface_provider)),
        )
        .with_destination_interface_resolver(Some(Arc::clone(&dest_iface_resolver))),
    );
    registry.register(Arc::clone(&builtin_direct));
    registry.register(Arc::new(RejectOutbound::new("REJECT")));
    registry.register(Arc::new(RejectOutbound::new("REJECT-TINYGIF")));
    registry.register(Arc::new(RejectOutbound::new("REJECT-DROP")));

    for g_name in group_names {
        let adapter: Arc<dyn OutboundDialer> = Arc::new(PolicyGroupCarrierDialer {
            group_name: g_name.clone(),
            policy_lookup: Arc::clone(&policy_lookup),
        });
        registry.register_as(g_name.clone(), adapter);
    }

    for name in &plan.build_order {
        let Some(named) = proxies.get(name) else {
            continue;
        };
        let planned = &plan.nodes[name];
        let dialer: Arc<dyn OutboundDialer> = match &named.config {
            ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => Arc::new(
                DirectOutbound::new(
                    name.clone(),
                    Some(Arc::clone(&dns)),
                    direct_ip_pref,
                    Some(Arc::clone(&iface_provider)),
                )
                .with_destination_interface_resolver(Some(Arc::clone(&dest_iface_resolver))),
            ),
            ProxyConfig::BuiltIn(
                BuiltInPolicy::Reject | BuiltInPolicy::RejectTinygif | BuiltInPolicy::RejectDrop,
            ) => Arc::new(RejectOutbound::new(name.clone())),
            ProxyConfig::Bauta(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let (proxy_iface_provider, proxy_dest_resolver) = make_proxy_interface_hooks(
                    cfg.interface.as_deref(),
                    &iface_provider,
                    &dest_iface_resolver,
                );
                let carrier = build_masque_carrier(
                    cfg.underlying_proxy.as_deref(),
                    planned.outer_mtu_overhead,
                    resolve_in_process_datapath(
                        cfg.datapath,
                        &cfg.host,
                        cfg.interface.as_deref(),
                        &iface_monitor,
                    ),
                    &registry,
                    Arc::clone(&dns),
                    effective_ip_pref,
                    proxy_iface_provider,
                    proxy_dest_resolver,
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
                let (proxy_iface_provider, proxy_dest_resolver) = make_proxy_interface_hooks(
                    cfg.interface.as_deref(),
                    &iface_provider,
                    &dest_iface_resolver,
                );
                let carrier = build_masque_carrier(
                    cfg.underlying_proxy.as_deref(),
                    planned.outer_mtu_overhead,
                    resolve_in_process_datapath(
                        cfg.datapath,
                        &cfg.host,
                        cfg.interface.as_deref(),
                        &iface_monitor,
                    ),
                    &registry,
                    Arc::clone(&dns),
                    effective_ip_pref,
                    proxy_iface_provider,
                    proxy_dest_resolver,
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
                    ech_config: cfg.ech_config.clone(),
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
                let (proxy_iface_provider, proxy_dest_resolver) = make_proxy_interface_hooks(
                    cfg.interface.as_deref(),
                    &iface_provider,
                    &dest_iface_resolver,
                );
                let carrier: Arc<dyn OutboundDialer> = match cfg.underlying_proxy.as_deref() {
                    Some(up) if !up.eq_ignore_ascii_case("DIRECT") => registry
                        .get(up)
                        .ok_or_else(|| anyhow!("missing underlying-proxy '{up}' for '{name}'"))?,
                    _ => Arc::new(
                        DirectOutbound::new(
                            format!("{name}-underlay"),
                            Some(Arc::clone(&dns)),
                            effective_ip_pref,
                            Some(proxy_iface_provider),
                        )
                        .with_destination_interface_resolver(Some(proxy_dest_resolver)),
                    ),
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

fn make_proxy_interface_hooks(
    explicit_interface: Option<&str>,
    base_provider: &InterfaceIndexProvider,
    base_dest_resolver: &DestinationInterfaceResolver,
) -> (InterfaceIndexProvider, DestinationInterfaceResolver) {
    let Some(trimmed) = explicit_interface.map(str::trim).filter(|s| !s.is_empty()) else {
        return (Arc::clone(base_provider), Arc::clone(base_dest_resolver));
    };
    let name_for_provider = trimmed.to_owned();
    let name_for_dest = trimmed.to_owned();
    let provider: InterfaceIndexProvider =
        Arc::new(move || velum_platform_apple::resolve_interface_index_by_name(&name_for_provider));
    let dest_resolver: DestinationInterfaceResolver = Arc::new(move |dst: IpAddr| {
        if dst.is_loopback() {
            None
        } else {
            velum_platform_apple::resolve_interface_index_by_name(&name_for_dest)
        }
    });
    (provider, dest_resolver)
}

/// Resolves the direct OS UDP datapath for `bauta` and `masque` outbounds. Under
/// [`BautaDatapath::Auto`], selects [`InProcessDatapath::Socket`] when `host` is a loopback IP,
/// an explicit virtual `bridge*` / `vmenet*` interface is requested, or the destination routes out
/// a secondary/virtual bridge interface where Apple `Network.framework` channels are unavailable
/// (V005).
fn resolve_in_process_datapath(
    datapath: BautaDatapath,
    host: &TargetHost,
    explicit_interface: Option<&str>,
    iface_monitor: &PhysicalInterfaceMonitor,
) -> InProcessDatapath {
    match datapath {
        BautaDatapath::NetworkFramework => InProcessDatapath::NetworkFramework,
        BautaDatapath::Socket => InProcessDatapath::Socket,
        BautaDatapath::Auto => {
            if let Some(ifname) = explicit_interface.map(str::trim).filter(|s| !s.is_empty()) {
                let lower = ifname.to_ascii_lowercase();
                if lower.starts_with("bridge")
                    || lower.starts_with("vmenet")
                    || lower.starts_with("lo")
                {
                    return InProcessDatapath::Socket;
                }
            }
            if let TargetHost::Ip(ip) = host {
                if ip.is_loopback() {
                    return InProcessDatapath::Socket;
                }
                if let IpAddr::V4(v4) = ip {
                    let [a, b, c, _] = v4.octets();
                    if a == 192 && b == 168 && (c & 0x80) != 0 {
                        return InProcessDatapath::Socket;
                    }
                }
                if let Some(dst_idx) = iface_monitor.interface_for_destination(*ip) {
                    if velum_platform_apple::is_virtual_bridge_interface_index(dst_idx) {
                        return InProcessDatapath::Socket;
                    }
                    if let Some(primary) = iface_monitor.current()
                        && dst_idx != primary.index
                    {
                        return InProcessDatapath::Socket;
                    }
                }
            }
            InProcessDatapath::default()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_masque_carrier(
    underlying: Option<&str>,
    outer_mtu_overhead: u16,
    datapath: InProcessDatapath,
    registry: &OutboundRegistry,
    dns: Arc<dyn velum_core_types::DnsResolver>,
    ip_version: OutIpVersionPref,
    interface_provider: InterfaceIndexProvider,
    dest_iface_resolver: DestinationInterfaceResolver,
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
            datapath,
            dns: Some(dns),
            ip_version,
            interface_provider: Some(interface_provider),
            destination_interface_resolver: Some(dest_iface_resolver),
        }),
    }
}

fn build_policy_registry(
    profile: &VelumProfile,
    loaded_ext: &LoadedExternalResources,
    group_names: &HashSet<String>,
    outbound_registry: &OutboundRegistry,
    persisted_selections: &BTreeMap<String, String>,
) -> Result<Arc<PolicyRegistry>> {
    let mut leaves = Vec::new();
    let mut known_leaf_names = HashSet::new();
    for name in outbound_registry.names() {
        if group_names.contains(&name) {
            continue;
        }
        if let Some(dialer) = outbound_registry.get(&name) {
            known_leaf_names.insert(name);
            leaves.push(dialer);
        }
    }

    let default_test_url = profile.general.proxy_test_url.clone();
    let default_test_udp_spec = profile
        .general
        .proxy_test_udp
        .as_deref()
        .and_then(parse_udp_probe_spec);
    let default_test_udp = default_test_udp_spec.as_ref().map(|(t, _)| t.clone());
    let default_test_udp_domain = default_test_udp_spec.and_then(|(_, d)| d);

    let mut specs = Vec::with_capacity(profile.proxy_groups.len());
    for grp in &profile.proxy_groups {
        let mut raw_members = expand_inline_group_members(grp, &profile.proxies);
        if let Some(sub_nodes) = loaded_ext.group_subscription_proxies.get(&grp.name) {
            for node in sub_nodes {
                if !raw_members.contains(&node.name) {
                    raw_members.push(node.name.clone());
                }
            }
        }
        let mut members = Vec::with_capacity(raw_members.len());
        for m in raw_members {
            if known_leaf_names.contains(m.as_str()) || group_names.contains(m.as_str()) {
                members.push(m);
            } else if let Some(canon) = canonical_builtin_policy_name(&m)
                && (known_leaf_names.contains(canon) || group_names.contains(canon))
            {
                members.push(canon.to_owned());
            } else {
                warn!(
                    group = %grp.name,
                    member = %m,
                    "omitting undefined member from proxy group"
                );
            }
        }
        let mut include_other_groups = Vec::with_capacity(grp.include_other_groups.len());
        for inc in &grp.include_other_groups {
            if group_names.contains(inc.as_str()) {
                include_other_groups.push(inc.clone());
            } else {
                warn!(
                    group = %grp.name,
                    include_other_group = %inc,
                    "omitting undefined include-other-group from proxy group"
                );
            }
        }
        // If a subscription group has zero cached members on an offline first boot (or all static
        // members were retired), fall back to REJECT (fail-closed, never DIRECT) so startup still
        // succeeds cleanly.
        if members.is_empty() && include_other_groups.is_empty() {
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
        let priority_resolver: Option<velum_policy_group::PriorityMultiplierFn> =
            if grp.kind == ProxyGroupKind::Smart && !grp.policy_priorities.is_empty() {
                let rules = grp.policy_priorities.clone();
                Some(Arc::new(move |member_name: &str| {
                    compute_policy_priority_multiplier(member_name, &rules)
                }))
            } else {
                None
            };
        let has_real_member = members.iter().any(|m| {
            !m.eq_ignore_ascii_case("DIRECT")
                && !m.eq_ignore_ascii_case("REJECT")
                && !m.eq_ignore_ascii_case("REJECT-TINYGIF")
                && !m.eq_ignore_ascii_case("REJECT-DROP")
        }) || !include_other_groups.is_empty();
        let recovery_probe = if grp.kind == ProxyGroupKind::Smart && has_real_member {
            let url = grp
                .test_url
                .clone()
                .or_else(|| default_test_url.clone())
                .unwrap_or_else(|| DEFAULT_PROBE_HTTP_URL.to_owned());
            let timeout = Duration::from_secs(profile.general.test_timeout_secs.max(1));
            let stale_interval = Duration::from_secs(grp.interval_secs.unwrap_or(300).max(60));
            Some((ProbeTarget::TcpHttp { url }, timeout, stale_interval))
        } else {
            None
        };
        specs.push(GroupSpec {
            name: grp.name.clone(),
            kind: map_group_kind(grp.kind),
            members,
            include_other_groups,
            smart_config,
            member_priorities: HashMap::new(),
            priority_resolver,
            recovery_probe,
            hidden: grp.hidden,
            test_url: grp.test_url.clone().or_else(|| default_test_url.clone()),
            test_udp: default_test_udp.clone(),
            test_udp_domain: default_test_udp_domain.clone(),
        });
    }

    let reg = PolicyRegistry::build(leaves, specs, persisted_selections)
        .map_err(|err| anyhow!("failed to build policy groups: {err}"))?;
    Ok(Arc::new(reg))
}

fn pick_tier2_dns_policy(profile: &VelumProfile) -> Option<String> {
    // Prefer an explicit "Proxy" group/policy (including emoji-prefixed Surge groups like
    // "🍃 Proxy"), then the FINAL rule's non-direct/non-reject target, then the first proxy group,
    // then the first non-builtin proxy.
    if profile.proxy_group("Proxy").is_some() || profile.proxy("Proxy").is_some() {
        return Some("Proxy".to_owned());
    }
    if let Some(grp) = profile.proxy_groups.iter().find(|g| {
        let stripped = g
            .name
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
            .trim();
        stripped.eq_ignore_ascii_case("proxy")
    }) {
        return Some(grp.name.clone());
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
            && !profile
                .proxy(&rule.policy)
                .is_some_and(|p| matches!(p.config, ProxyConfig::BuiltIn(_)))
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

/// Picks the default target policy used when `OutboundMode::Global` is activated without an
/// explicit user override: prefer a group named `"Proxy"`/`"PROXY"` (case-insensitive), else the
/// `FINAL` rule's named policy, else the first `[Proxy Group]`, else the first `[Proxy]`, else
/// `"DIRECT"`.
pub(crate) fn pick_default_global_policy(profile: &VelumProfile) -> String {
    if let Some(grp) = profile
        .proxy_groups
        .iter()
        .find(|g| g.name.eq_ignore_ascii_case("proxy"))
    {
        return grp.name.clone();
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
            && (profile.proxy_group(&rule.policy).is_some()
                || profile.proxy(&rule.policy).is_some())
        {
            return rule.policy.clone();
        }
    }
    if let Some(grp) = profile.proxy_groups.first() {
        return grp.name.clone();
    }
    if let Some(proxy) = profile
        .proxies
        .iter()
        .find(|p| !matches!(p.config, ProxyConfig::BuiltIn(_)))
        .or_else(|| profile.proxies.first())
    {
        return proxy.name.clone();
    }
    "DIRECT".to_owned()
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
/// `(TargetAddr, Option<query_domain>)` pair.
#[must_use]
pub(crate) fn parse_udp_probe_spec(raw: &str) -> Option<(TargetAddr, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (query_domain, server_part) = match trimmed.split_once('@') {
        Some((domain, srv)) => {
            let d = domain.trim();
            let s = srv.trim();
            if d.is_empty() || s.is_empty() {
                return None;
            }
            (Some(d.to_owned()), s)
        }
        None => (None, trimmed),
    };
    let target = if let Ok(sa) = server_part.parse::<SocketAddr>() {
        (sa.port() > 0).then(|| TargetAddr::from_socket_addr(sa))
    } else if let Ok(ip) = server_part.parse::<IpAddr>() {
        Some(TargetAddr::new(TargetHost::from_ip(ip), 53))
    } else if let Some((host, port_s)) = server_part.rsplit_once(':')
        && let Ok(port) = port_s.parse::<u16>()
        && !host.is_empty()
        && port > 0
    {
        Some(TargetAddr::from_domain(host.to_ascii_lowercase(), port))
    } else {
        None
    }?;
    Some((target, query_domain))
}

/// Parses a `host:port`, bare IP, or Surge `domain@server[:port]` `proxy-test-udp` string into a
/// [`TargetAddr`].
#[must_use]
#[cfg(test)]
pub(crate) fn parse_udp_probe_target(raw: &str) -> Option<TargetAddr> {
    parse_udp_probe_spec(raw).map(|(target, _)| target)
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
        let specs = build_chain_specs(&profile, &HashMap::new()).expect("chain specs");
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

    #[test]
    fn validate_profile_omits_undefined_group_members_with_warning_but_rejects_bad_underlying() {
        let conf = "[Proxy]\n\
            LiveA = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\n\
            [Proxy Group]\n\
            # RetiredGroup = select, LiveA\n\
            Media = select, LiveA, RetiredGroup, DIRECT\n\
            OnlyRetired = select, GhostNode, include-other-group=GhostGroup\n\n\
            [Rule]\n\
            FINAL,Media\n";
        let report = validate_profile_text(conf).expect("retired group member warns and succeeds");
        assert_eq!(report.proxy_count, 1);
        assert_eq!(report.group_count, 2);
        assert!(report.profile_warnings.iter().any(|w| {
            w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("RetiredGroup")
        }));
        assert!(report.profile_warnings.iter().any(|w| {
            w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("GhostNode")
        }));
        assert!(report.profile_warnings.iter().any(|w| {
            w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("GhostGroup")
        }));

        let bad_underlying = "[Proxy]\n\
            Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret, underlying-proxy=MissingRelay\n";
        assert!(validate_profile_text(bad_underlying).is_err());
    }

    #[test]
    fn pick_default_global_policy_follows_priority_order() {
        let with_proxy_group = "[Proxy]\n\
            Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
            [Proxy Group]\n\
            Auto = smart, Edge\n\
            PROXY = select, Auto, Edge\n\
            [Rule]\n\
            FINAL,Auto\n";
        let p1 = ProfileDocument::parse(with_proxy_group)
            .expect("parse")
            .compile()
            .expect("compile");
        assert_eq!(pick_default_global_policy(&p1), "PROXY");

        let with_final_named = "[Proxy]\n\
            Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
            [Proxy Group]\n\
            FirstGrp = select, Edge\n\
            FallbackGrp = smart, Edge\n\
            [Rule]\n\
            FINAL,FallbackGrp\n";
        let p2 = ProfileDocument::parse(with_final_named)
            .expect("parse")
            .compile()
            .expect("compile");
        assert_eq!(pick_default_global_policy(&p2), "FallbackGrp");

        let with_only_proxy = "[Proxy]\n\
            Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
            [Rule]\n\
            FINAL,DIRECT\n";
        let p3 = ProfileDocument::parse(with_only_proxy)
            .expect("parse")
            .compile()
            .expect("compile");
        assert_eq!(pick_default_global_policy(&p3), "Edge");

        let empty = "[Rule]\nFINAL,DIRECT\n";
        let p4 = ProfileDocument::parse(empty)
            .expect("parse")
            .compile()
            .expect("compile");
        assert_eq!(pick_default_global_policy(&p4), "DIRECT");
    }

    #[test]
    fn cold_start_materializes_default_conf_without_rule_dns_server() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("velumd-cold-start-{}-{unique}", std::process::id()));
        let profile_dir = root.join("profiles");
        let missing = profile_dir.join("default.conf");

        let (created_path, name) =
            materialize_default_profile_if_needed(&missing, &profile_dir, false)
                .expect("cold-start materialization succeeds");
        assert_eq!(name, "Default");
        assert!(created_path.is_file());

        let raw = std::fs::read_to_string(&created_path).expect("read created Default.conf");
        assert!(!raw.contains("rule-dns-server"));
        let compiled = ProfileDocument::parse(&raw)
            .expect("parse materialized Default.conf")
            .compile()
            .expect("compile materialized Default.conf");
        assert!(compiled.general.rule_dns_server.is_empty());
        assert_eq!(compiled.general.dns_server, vec!["system"]);
        assert_eq!(compiled.general.loglevel.as_deref(), Some("info"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_in_process_datapath_selects_socket_for_loopback_and_bridge_subnets() {
        use std::net::Ipv4Addr;
        use std::num::NonZeroU32;
        use velum_platform_apple::{ConnectedSubnet, PrimaryInterface};

        let monitor = PhysicalInterfaceMonitor::with_subnets_for_test(
            Some(PrimaryInterface {
                name: "en0".to_owned(),
                index: NonZeroU32::new(4).expect("non-zero"),
                ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
                ipv6: None,
            }),
            vec![
                ConnectedSubnet::new(
                    "en0",
                    NonZeroU32::new(4).expect("non-zero"),
                    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    24,
                )
                .expect("en0 subnet"),
                ConnectedSubnet::new(
                    "bridge102",
                    NonZeroU32::new(19).expect("non-zero"),
                    IpAddr::V4(Ipv4Addr::new(10, 211, 55, 2)),
                    24,
                )
                .expect("bridge102 subnet"),
            ],
        );

        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::Auto,
                &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
                &monitor
            ),
            InProcessDatapath::Socket
        );
        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::Auto,
                &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 215, 2))),
                None,
                &monitor
            ),
            InProcessDatapath::Socket
        );
        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::Auto,
                &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(10, 211, 55, 9))),
                None,
                &monitor
            ),
            InProcessDatapath::Socket
        );
        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::Auto,
                &TargetHost::from_domain("edge.example.com"),
                Some("bridge101"),
                &monitor
            ),
            InProcessDatapath::Socket
        );
        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::Auto,
                &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
                None,
                &monitor
            ),
            InProcessDatapath::default()
        );
        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::Socket,
                &TargetHost::from_domain("edge.example.com"),
                None,
                &monitor
            ),
            InProcessDatapath::Socket
        );
        assert_eq!(
            resolve_in_process_datapath(
                BautaDatapath::NetworkFramework,
                &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
                &monitor
            ),
            InProcessDatapath::NetworkFramework
        );
    }
}
