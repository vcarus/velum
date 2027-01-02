//! Core `velumd` engine assembly: profile checking, Overlay vs Underlay IPv6 invariant, DAG
//! outbound construction with in-place `bauta` hot reload, `PolicyRegistry`, lock-free
//! `PolicyLookup`, listener supervision, event-driven network roaming recovery, and 60-second
//! throughput sparkline sampling (V001, V006).

mod helper_ops;
mod listeners;
mod resource_sync;
mod topology;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow};
use arc_swap::ArcSwap;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use velum_config_surge::{
    ProfileDocument, ProfileWarning, SgModuleInput, SgModuleOverlayReport, VelumProfile,
};
use velum_control::{
    DEFAULT_GEOIP_MMDB_URL, DaemonSettingsView, ExternalResourceStatus, LockdownState,
    RedactedLogBuffer, redact_secrets,
};
use velum_core_types::OutboundDialer;
use velum_dns_fakeip::{DnsEngine, DnsUpstream, PreMatchRejectFn};
use velum_fetch::{ResourceCache, ResourceFetcher};
use velum_inbound::{FlowTracker, InboundRouter, PolicyLookup, ProcessLookupFn, RouterConfig};
use velum_netstack_utun::DEFAULT_UTUN_MTU;
use velum_outbound::{
    BautaOutbound, ChainWarning, DestinationInterfaceResolver, DirectOutbound,
    InterfaceIndexProvider, IpVersionPref as OutIpVersionPref, MasqueOutbound, OutboundRegistry,
    RejectOutbound, validate_and_plan_chains,
};
use velum_platform_apple::{PhysicalInterfaceMonitor, lookup_local_socket_process};
use velum_policy_group::{PolicyRegistry, SelectionPersistence};
use velum_rule_engine::{GeoAsnLookup, RouterEngine, RouterSnapshot, RuleResources};
use velum_utun_ffi::{MAX_UTUN_MTU, MIN_UTUN_MTU};

use crate::cli::{Cli, ResolvedPaths};
use crate::control::DaemonControlHandler;
use crate::dns_builder::{SwappableDnsResolver, build_dns_stack};
use crate::modules::load_enabled_modules;
use crate::pcap::UtunPcapCapturer;
use crate::resources::{MAX_GEOIP_MMDB_BYTES, is_http_url, load_external_resources_cache_first};
use crate::settings::{
    PersistedDaemonSettings, effective_geoip_url, effective_log_level, geoip_mmdb_path,
    load_daemon_settings,
};
use crate::traffic_stats::TrafficStatsStore;
use crate::tun_bridge::{RunningEnhancedSession, stop_enhanced_session};

pub(crate) use helper_ops::CaptiveBypassError;
use helper_ops::load_runtime_modes;
use listeners::{ListenerSupervisor, bind_control_unix_socket, build_control_peer_verifier};
use resource_sync::has_probable_smart_groups;
#[allow(unused_imports)]
pub(crate) use resource_sync::{FailoverFetchDialer, smart_groups_in_topo_order};
#[cfg(test)]
pub(crate) use topology::parse_udp_probe_target;
#[allow(unused_imports)]
pub(crate) use topology::{
    PolicySnapshot, SwappablePolicyLookup, parse_udp_probe_spec, pick_default_global_policy,
    pick_tier2_dns_policy, proxy_chips, proxy_kind_str, proxy_underlying,
};
use topology::{
    build_chain_specs, build_local_host_overrides, build_outbounds,
    build_per_policy_quic_and_direct, build_policy_registry, build_proxy_meta, build_router_config,
    build_router_snapshot_with_overlays, collect_all_proxies, extract_active_rules_text,
    validate_group_dag,
};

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

/// Returns `true` when `raw` contains at least one case-insensitive `#!include` directive (`V011`).
pub(crate) fn has_include_directive(raw: &str) -> bool {
    !velum_config_surge::extract_include_targets(raw).is_empty()
}

/// Remaps `VelumProfile.rules` CST indices when `#!include` directives are present so rules
/// defined directly in the master `.conf` preserve their exact `0..unexpanded_doc.rule_count()`
/// slot while rules spliced from detached `.dconf` files carry `MODULE_OVERLAY_CST_INDEX` and
/// `source_module = Some("include:<filename>")` (`V011`).
fn remap_detached_rule_cst_indices(
    raw_text: &str,
    profile_dir: &Path,
    unexpanded_doc: &ProfileDocument,
    profile: &mut VelumProfile,
) {
    profile.total_cst_rules = unexpanded_doc.rule_count();
    let mut base_rules = profile
        .rules
        .iter_mut()
        .filter(|r| r.source_module.is_none());
    let mut active_section: Option<String> = None;
    let mut master_cst_idx = 0usize;

    for raw_line in raw_text.lines() {
        let trimmed = raw_line.trim();
        if let Some(inner) = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            active_section = Some(inner.to_owned());
            continue;
        }

        let include_targets = velum_config_surge::extract_include_targets(raw_line);
        if !include_targets.is_empty() {
            for (_sec, filename) in include_targets {
                let snippet = match active_section.as_deref() {
                    Some(sec) => format!("[{sec}]\n#!include {filename}\n"),
                    None => format!("#!include {filename}\n"),
                };
                let count = velum_config_surge::expand_surge_includes(&snippet, profile_dir)
                    .ok()
                    .and_then(|exp| ProfileDocument::parse(&exp).ok())
                    .and_then(|doc| doc.compile().ok())
                    .map_or(0, |compiled| compiled.rules.len());
                for _ in 0..count {
                    if let Some(rule) = base_rules.next() {
                        rule.cst_index = velum_config_surge::MODULE_OVERLAY_CST_INDEX;
                        rule.source_module = Some(format!("include:{filename}"));
                    }
                }
            }
            continue;
        }

        if active_section
            .as_deref()
            .is_some_and(|sec| sec.eq_ignore_ascii_case("Rule"))
        {
            let snippet = format!("[Rule]\n{raw_line}\n");
            if let Ok(doc1) = ProfileDocument::parse(&snippet)
                && doc1.rule_count() == 1
            {
                let this_idx = master_cst_idx;
                master_cst_idx += 1;
                if doc1
                    .compile()
                    .is_ok_and(|compiled| compiled.rules.len() == 1)
                    && let Some(rule) = base_rules.next()
                {
                    rule.cst_index = this_idx;
                }
            }
        }
    }
}

/// Validates raw profile text end-to-end with any enabled runtime `.sgmodule` overlays under
/// `profile_dir` and `state_dir` before writing to disk or reloading live state (V001, V003, V011).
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
    if has_include_directive(raw) && profile_dir.is_dir() {
        let expanded = velum_config_surge::expand_surge_includes(raw, profile_dir)
            .map_err(|err| anyhow!("detached #!include expansion failed: {err}"))?;
        validate_profile_text_and_inputs(&expanded, &module_inputs)
    } else {
        validate_profile_text_and_inputs(raw, &module_inputs)
    }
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
    pub profile: Arc<VelumProfile>,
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
    pub proxy_tcp_probe_failed: HashSet<String>,
    pub proxy_udp_probe_failed: HashSet<String>,
    pub bound_http_listen: Option<SocketAddr>,
    pub bound_socks5_listen: Option<SocketAddr>,
    pub skipped_listeners: Vec<String>,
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
            proxy_tcp_probe_failed: HashSet::new(),
            proxy_udp_probe_failed: HashSet::new(),
            bound_http_listen: None,
            bound_socks5_listen: None,
            skipped_listeners: Vec::new(),
            last_reload_error: None,
        }
    }
}

/// Portable file metadata stamp `(len, mtime_nanos, inode)` used by the debounced file watcher.
type FileStamp = (u64, u128, u64);

/// Disk metadata fingerprint covering the active `.conf`, detached `*.dconf` files,
/// `modules.json`, and `modules/*.sgmodule` (`V011`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskWatchFingerprint {
    profile: Option<FileStamp>,
    detached_files: Vec<(String, FileStamp)>,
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
    pub sample_seq: u64,
    pub latest_unix_secs: u64,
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
            sample_seq: 0,
            latest_unix_secs: 0,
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
        self.sample_seq = self.sample_seq.wrapping_add(1);
        self.latest_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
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
    pub pcap_capturer: Arc<UtunPcapCapturer>,
    pub traffic_stats: Arc<TrafficStatsStore>,
    shutdown_tx: watch::Sender<bool>,
    roaming_probe_inflight: AtomicBool,
    bautas: AsyncMutex<HashMap<String, Arc<BautaOutbound>>>,
    masques: AsyncMutex<HashMap<String, Arc<MasqueOutbound>>>,
    dns_fingerprint: AsyncMutex<Option<DnsFingerprint>>,
    disk_fingerprint: AsyncMutex<Option<DiskWatchFingerprint>>,
    last_topology_warnings: Mutex<HashSet<String>>,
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

    /// Applies a validated profile document from disk or RPC, hot-reloading `bauta` in place,
    /// swapping `RouterEngine` and `PolicyRegistry` atomically, and rebinding only listeners whose
    /// configuration changed (V001).
    pub(crate) async fn apply_profile(
        self: &Arc<Self>,
        profile_name: String,
        profile_path: PathBuf,
        raw_text: String,
    ) -> Result<Arc<VelumProfile>> {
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
    ) -> Result<Arc<VelumProfile>> {
        let profile_dir = self.current_profile_dir();
        // Keep the unexpanded CST in `active.doc` / `active.raw_text` so `GetRawProfile` and
        // `ApplyConfigMutations` preserve `#!include` directives unflattened on disk (`V011`).
        let unexpanded_doc = ProfileDocument::parse(&raw_text)
            .map_err(|err| anyhow!("profile CST parse failed: {err}"))?;
        let has_includes = has_include_directive(&raw_text);
        let expanded_raw = if has_includes {
            velum_config_surge::expand_surge_includes(&raw_text, &profile_dir)
                .map_err(|err| anyhow!("detached #!include expansion failed: {err}"))?
        } else {
            raw_text.clone()
        };
        let compiled_doc = ProfileDocument::parse(&expanded_raw)
            .map_err(|err| anyhow!("expanded profile CST parse failed: {err}"))?;
        let loaded_modules = load_enabled_modules(&profile_dir, &self.state_dir);
        let module_inputs: Vec<SgModuleInput<'_>> = loaded_modules
            .iter()
            .map(|m| SgModuleInput {
                id: m.record.id.as_str(),
                content: m.content.as_str(),
                arguments: &m.record.arguments,
            })
            .collect();
        let (mut profile, module_reports) = compiled_doc
            .compile_with_modules(&module_inputs)
            .map_err(|err| anyhow!("profile compile failed: {err}"))?;
        if has_includes {
            remap_detached_rule_cst_indices(&raw_text, &profile_dir, &unexpanded_doc, &mut profile);
        }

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

        let rules_text = extract_active_rules_text(&compiled_doc);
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
        let mut topology_warnings: Vec<String> = plan
            .warnings
            .iter()
            .map(|w| format!("proxy chain PMTU warning: {w}"))
            .collect();

        // Preserve existing live SelectGroup selections, SmartGroup EWMA/cooldown telemetry, and
        // (for in-place reloads of the same profile) runtime `policy-avoid` and Smart decision
        // audit history across hot reloads so refreshes never wipe operator diagnostics (V001,
        // V009).
        let same_profile = {
            let active = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            active.name == profile_name
        };
        let prev_policy_snapshot = self.policy_lookup.load();
        let prev_smart_states = prev_policy_snapshot.registry.export_smart_states();
        let (prev_avoided, prev_smart_decisions) = if same_profile {
            (
                prev_policy_snapshot.registry.avoided_policies(),
                prev_policy_snapshot.registry.export_smart_decisions(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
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
            &mut topology_warnings,
        )?;
        // Deduplicate repeated topology warnings across hot reloads so unchanged warnings do not
        // spam `warn!` on every reload while newly introduced warnings remain prominent.
        {
            let mut prev = self
                .last_topology_warnings
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for msg in &topology_warnings {
                if prev.contains(msg) {
                    debug!("{msg}");
                } else {
                    warn!("{msg}");
                }
            }
            *prev = topology_warnings.into_iter().collect();
        }
        policy_registry.import_smart_states(&prev_smart_states);
        if same_profile {
            policy_registry.import_avoided_policies(&prev_avoided);
            policy_registry.import_smart_decisions(prev_smart_decisions);
        }

        let policy_snapshot = Arc::new(PolicySnapshot {
            registry: Arc::clone(&policy_registry),
            outbound_registry: Arc::new(outbound_registry),
            planned: plan.nodes.clone(),
            proxy_meta: build_proxy_meta(&all_proxies),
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
        self.reconcile_listeners(&profile, active_router, dns_changed, false)
            .await?;

        // Persist updated active profile metadata before reconciling Enhanced Mode and system proxy
        // so `set_system_proxy` observes the updated `skip-proxy` list.
        let disk_fp = compute_disk_fingerprint_async(
            profile_path.clone(),
            profile_dir,
            self.state_dir.clone(),
        )
        .await;
        let profile = Arc::new(profile);
        {
            let mut active = self
                .active_profile
                .write()
                .unwrap_or_else(|p| p.into_inner());
            active.name = profile_name;
            active.path = profile_path;
            active.raw_text = raw_text;
            active.doc = unexpanded_doc;
            active.profile = Arc::clone(&profile);
            active.external_resources = loaded_ext.statuses;
            active.module_reports = module_reports;
            active.rule_resources = Arc::new(loaded_ext.rule_resources);
            active.geo_asn = geo_asn;
        }
        *self.disk_fingerprint.lock().await = disk_fp;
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
    /// changes without touching listeners, outbounds, or `default.conf` (`V001`, `V011`).
    pub(crate) fn rebuild_router_snapshot_only(&self) -> Result<()> {
        let profile_dir = self.current_profile_dir();
        let (rules_text, module_rule_entries, rule_resources, geo_asn) = {
            let active = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let rules_text = if has_include_directive(&active.raw_text) && profile_dir.is_dir() {
                let expanded =
                    velum_config_surge::expand_surge_includes(&active.raw_text, &profile_dir)
                        .map_err(|err| anyhow!("detached #!include expansion failed: {err}"))?;
                let expanded_doc = ProfileDocument::parse(&expanded)
                    .map_err(|err| anyhow!("expanded profile CST parse failed: {err}"))?;
                extract_active_rules_text(&expanded_doc)
            } else {
                extract_active_rules_text(&active.doc)
            };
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
    pub(crate) async fn reload_from_disk(self: &Arc<Self>) -> Result<Arc<VelumProfile>> {
        let _guard = self.reload_lock.lock().await;
        self.reload_from_disk_locked().await
    }

    /// Inner disk reload helper; callers MUST hold `self.reload_lock`.
    pub(crate) async fn reload_from_disk_locked(self: &Arc<Self>) -> Result<Arc<VelumProfile>> {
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
        match self.apply_profile_locked(name, path, raw).await {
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

    /// Stops Enhanced Mode, active `.pcap` capture, all listeners, active flows, and
    /// `bauta`/`masque` endpoints cleanly, flushing any in-flight traffic stats to disk (`V010`).
    pub(crate) async fn shutdown(&self) {
        self.flow_tracker.flush_active_traffic();
        let _ = self.traffic_stats.save_if_dirty();
        let _ = self.pcap_capturer.stop("shutdown");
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
    roaming_task: JoinHandle<()>,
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

        // Start 1-second throughput sparkline sampler (also flushing active flow traffic deltas
        // every 10 s and persisting dirty traffic stats every 30 s, `V010`) and event-driven host
        // interface monitor (`PF_ROUTE` on macOS, 60 s fallback polling elsewhere, `V006`).
        let sparkline_state = Arc::clone(&state);
        let mut sparkline_shutdown = state.shutdown_tx.subscribe();
        let sparkline_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            let mut tick_count: u64 = 0;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        tick_count = tick_count.wrapping_add(1);
                        let totals = sparkline_state.flow_tracker.totals();
                        let tx = totals.tcp_tx.saturating_add(totals.udp_tx);
                        let rx = totals.tcp_rx.saturating_add(totals.udp_rx);
                        sparkline_state
                            .sparkline
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .record_totals(tx, rx);
                        if tick_count.is_multiple_of(2) {
                            sparkline_state.try_reclaim_skipped_listeners().await;
                        }
                        if tick_count.is_multiple_of(10) {
                            sparkline_state.flow_tracker.flush_active_traffic();
                        }
                        if tick_count.is_multiple_of(30) {
                            let stats = Arc::clone(&sparkline_state.traffic_stats);
                            let _ = tokio::task::spawn_blocking(move || stats.save_if_dirty()).await;
                        }
                    }
                    _ = wait_shutdown_flag(&mut sparkline_shutdown) => break,
                }
            }
        });
        let mut net_change_rx = state.iface_monitor.subscribe_changes();
        let iface_task = state
            .iface_monitor
            .spawn_event_watcher(Duration::from_secs(60));
        let roaming_state = Arc::clone(&state);
        let mut roaming_shutdown = state.shutdown_tx.subscribe();
        let roaming_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    recv = net_change_rx.recv() => match recv {
                        Ok(event) => roaming_state.handle_network_change(Some(event)).await,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            warn!(
                                skipped,
                                "network change subscriber lagged; triggering roaming recovery"
                            );
                            roaming_state.handle_network_change(None).await;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    _ = wait_shutdown_flag(&mut roaming_shutdown) => break,
                }
            }
        });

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
                        let Some(observed) = compute_disk_fingerprint_async(
                            active_path,
                            watch_profile_dir,
                            watch_state.state_dir.clone(),
                        )
                        .await
                        else {
                            continue;
                        };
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
                            let Some(next) = compute_disk_fingerprint_async(
                                cur_path,
                                cur_dir,
                                watch_state.state_dir.clone(),
                            )
                            .await
                            else {
                                continue;
                            };
                            if next == stable {
                                break;
                            }
                            stable = next;
                        }
                        if !watch_state.auto_reload_enabled() {
                            continue;
                        }
                        // Re-verify `disk_fingerprint` under `reload_lock` so an in-flight RPC
                        // save that already applied this exact disk state never triggers a
                        // redundant second reload.
                        let _reload_guard = watch_state.reload_lock.lock().await;
                        if watch_state.disk_fingerprint.lock().await.as_ref() == Some(&stable) {
                            continue;
                        }
                        info!("detected on-disk profile/module change; reloading");
                        if let Err(err) = watch_state.reload_from_disk_locked().await {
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
            roaming_task,
            bootstrap_task,
            refresh_task,
            watcher_task,
        })
    }

    pub(super) async fn init_state(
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
            outbound_registry: Arc::new(OutboundRegistry::new()),
            planned: HashMap::new(),
            proxy_meta: HashMap::new(),
        })));
        let flow_tracker = Arc::new(FlowTracker::new());
        let traffic_stats = Arc::new(TrafficStatsStore::load_or_new(&paths.state_dir));
        let traffic_sink: Arc<dyn velum_inbound::FlowTrafficSink> = traffic_stats.clone();
        flow_tracker.set_traffic_sink(Some(traffic_sink));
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
        let initial_geo_asn = options
            .geo_asn_override
            .clone()
            .unwrap_or_else(|| Arc::new(velum_rule_engine::EmptyGeoAsn));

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
                profile: Arc::new(empty_profile),
                external_resources: Vec::new(),
                module_reports: Vec::new(),
                rule_resources: Arc::new(RuleResources::new()),
                geo_asn: initial_geo_asn,
            }),
            temp_rules: RwLock::new(Vec::new()),
            telemetry: RwLock::new(RuntimeTelemetry::default()),
            sparkline: Mutex::new(SparklineState::new()),
            log_buffer,
            pcap_capturer: Arc::new(UtunPcapCapturer::new()),
            traffic_stats,
            shutdown_tx,
            roaming_probe_inflight: AtomicBool::new(false),
            bautas: AsyncMutex::new(HashMap::new()),
            masques: AsyncMutex::new(HashMap::new()),
            dns_fingerprint: AsyncMutex::new(None),
            disk_fingerprint: AsyncMutex::new(None),
            last_topology_warnings: Mutex::new(HashSet::new()),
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
        self.roaming_task.abort();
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

async fn compute_disk_fingerprint_async(
    profile_path: PathBuf,
    profile_dir: PathBuf,
    state_dir: PathBuf,
) -> Option<DiskWatchFingerprint> {
    tokio::task::spawn_blocking(move || {
        compute_disk_fingerprint(&profile_path, &profile_dir, &state_dir)
    })
    .await
    .ok()
}

fn compute_disk_fingerprint(
    profile_path: &Path,
    profile_dir: &Path,
    state_dir: &Path,
) -> DiskWatchFingerprint {
    let profile = file_stamp(profile_path);
    let mut detached_files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(profile_dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_file()
                && path.extension().and_then(|e| e.to_str()) == Some("dconf")
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && let Some(stamp) = file_stamp(&path)
            {
                detached_files.push((name.to_owned(), stamp));
            }
        }
    }
    detached_files.sort_by(|a, b| a.0.cmp(&b.0));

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
        detached_files,
        modules_json,
        module_files,
    }
}

pub(super) async fn wait_shutdown_flag(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}
