#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Command-line control and diagnostics client (`velumctl`) for `velumd` and `velum-helper`:
//! offline profile checking, Surge profile import, policy inspection and selection, live flow
//! control, Telegram MTProto `tg://proxy` deep-link generation, rule/DNS diagnostics, and
//! fail-closed `vif-lockdown` emergency disarm / captive-portal bypass (V001).

use std::collections::{BTreeMap, HashMap};
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use velum_config_surge::{
    BuiltInPolicy, MtProtoSecret, ProfileDocument, ProfileWarning, ProxyConfig, ProxyGroupConfig,
    ProxyGroupKind, SgModuleInput, SurgeImportOptions, VelumProfile, WarningCode,
    expand_inline_group_members, expand_surge_includes, extract_include_targets,
    import_surge_detached_bundle, import_surge_profile_with_raw_toml_and_options,
    parse_sgmodule_meta, proxy_underlying_name, tg_proxy_links,
};
use velum_control::{
    ConfigMutation, ConnectionFilter, ControlClient, ControlRequest, ControlResponse,
    DEFAULT_CONTROL_SOCKET, DaemonSettingsPatch, DoctorCheck, DoctorCheckStatus,
    DoctorOverallStatus, DoctorReport, LogLevel, OutboundMode, ProfileView, TrafficStatPeriod,
};
use velum_core_types::TransportProtocol;
use velum_platform_apple::{
    AdminHelperResponse, HELPER_ADMIN_SOCKET, HelperAdminClient, LockdownModeState,
    MAX_CAPTIVE_BYPASS_SECS,
};

/// Default Fake-TLS cover domain when regenerating an `ee` secret without `--cover-domain`.
const DEFAULT_COVER_DOMAIN: &str = "www.cloudflare.com";

/// Default Surge CLI binary path inspected when `--surge-active-modules` is requested.
const DEFAULT_SURGE_CLI_PATH: &str = "/Applications/Surge.app/Contents/Applications/surge-cli";

/// Monotonic sequence suffix for atomic file writes.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Command-line control and diagnostics client for Velum.
#[derive(Debug, Parser)]
#[command(
    name = "velumctl",
    version,
    about = "Velum control and diagnostics CLI"
)]
struct Cli {
    /// Unix domain socket path for `velumd` control RPC.
    #[arg(long, global = true, value_name = "PATH", default_value = DEFAULT_CONTROL_SOCKET)]
    socket: PathBuf,

    /// Unix domain socket path for emergency `velum-helper` admin verbs.
    #[arg(long, global = true, value_name = "PATH", default_value = HELPER_ADMIN_SOCKET)]
    helper_admin_socket: PathBuf,

    /// Emit structured JSON output instead of human-readable text.
    #[arg(long, global = true)]
    json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LockdownAction {
    /// Query current lockdown state (falls back to `velum-helper` if `velumd` is unreachable).
    Status,
    /// Arm fail-closed `pf` `com.velum` lockdown via `velumd`.
    On,
    /// Disarm lockdown (falls back to `velum-helper` emergency disarm if `velumd` is unreachable).
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeAction {
    /// Query current mode state from `velumd`.
    Status,
    /// Enable mode via `velumd`.
    On,
    /// Disable mode via `velumd`.
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutboundModeArg {
    /// Evaluate `[Rule]` entries normally.
    Rule,
    /// Route all non-loopback traffic through the configured global target policy.
    Global,
    /// Route all traffic directly out the primary interface.
    Direct,
}

impl From<OutboundModeArg> for OutboundMode {
    fn from(value: OutboundModeArg) -> Self {
        match value {
            OutboundModeArg::Rule => Self::Rule,
            OutboundModeArg::Global => Self::Global,
            OutboundModeArg::Direct => Self::Direct,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ToggleState {
    /// Enable the rule.
    On,
    /// Disable the rule.
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ConfigSection {
    /// `[General]` settings.
    General,
    /// `[Proxy]` outbounds.
    Proxies,
    /// `[Proxy Group]` groups.
    Groups,
    /// `[Rule]` entries.
    Rules,
    /// `[Host]` entries.
    Hosts,
    /// Installed runtime `.sgmodule` overlays.
    Modules,
}

#[derive(Debug, Subcommand)]
enum RuleTempCommand {
    /// List active in-memory ephemeral rules.
    List,
    /// Prepend a validated ephemeral rule in memory without modifying `default.conf`.
    Add {
        /// Surge `[Rule]` line to prepend.
        rule_line: String,
    },
    /// Remove an ephemeral rule by 0-based index or exact line text.
    Remove {
        /// Zero-based index or exact rule text.
        target: String,
    },
    /// Clear all active ephemeral rules.
    Clear,
}

#[derive(Debug, Subcommand)]
enum RuleCommand {
    /// Manage ephemeral in-memory override rules (`list`, `add`, `remove`, `clear`).
    Temp {
        /// Ephemeral rule action.
        #[command(subcommand)]
        action: RuleTempCommand,
    },
    /// Explain rule evaluation showing skipped/near-miss rules and the winning origin layer.
    Explain {
        /// Destination domain or IP literal.
        host: String,
        /// Destination port (`1..=65535`).
        port: u16,
        /// Simulate UDP traffic instead of TCP.
        #[arg(long)]
        udp: bool,
        /// Optional simulated originating process name.
        #[arg(long)]
        process: Option<String>,
        /// Optional simulated inbound listener port (`IN-PORT`).
        #[arg(long)]
        in_port: Option<u16>,
    },
    /// Dry-run two-phase rule matching and outbound chain selection (Surge-CLI style alias).
    Match {
        /// Destination domain or IP literal.
        host: String,
        /// Destination port (`1..=65535`).
        port: u16,
        /// Simulate UDP traffic instead of TCP.
        #[arg(long)]
        udp: bool,
        /// Optional simulated originating process name.
        #[arg(long)]
        process: Option<String>,
        /// Optional simulated inbound listener port (`IN-PORT`).
        #[arg(long)]
        in_port: Option<u16>,
    },
    /// Show per-rule cumulative match counters (and optionally reset them).
    Stats {
        /// Reset hit counters to zero after printing.
        #[arg(long)]
        reset: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// List available `.conf` profiles in the active profile directory.
    List,
    /// Print the active profile directory path.
    Dir,
    /// Switch the machine-local profile directory (materializing `Default.conf` if empty).
    SetDir {
        /// Existing filesystem directory path.
        path: PathBuf,
    },
    /// Create a new minimal `.conf` profile from the built-in default template.
    Create {
        /// Profile name (without `.conf`).
        name: String,
    },
    /// Download, validate, and install a `.conf` profile from a remote HTTP(S) URL.
    InstallUrl {
        /// Remote profile URL.
        url: String,
        /// Optional explicit profile name (derived from URL when omitted).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Switch to the installed profile immediately after saving.
        #[arg(long)]
        activate: bool,
    },
    /// Switch the active profile and hot-reload the engine.
    Switch {
        /// Target profile name.
        name: String,
    },
    /// Delete a non-active `.conf` profile from the active profile directory.
    Delete {
        /// Profile name to remove.
        name: String,
    },
    /// Physically strip incompatible Surge directives from a stored profile and referenced `.dconf`
    /// fragments (`V011`).
    Clean {
        /// Optional profile name (defaults to the currently active profile when omitted).
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Show redacted compiled profile configuration (and installed modules).
    Show {
        /// Limit output to one section (`general`, `proxies`, `groups`, `rules`, `hosts`,
        /// `modules`).
        #[arg(long, value_enum)]
        section: Option<ConfigSection>,
    },
    /// Show active runtime `.sgmodule` and ephemeral `rule temp` overlays relative to base `.conf`.
    Diff,
    /// Set or update a `[General]` key in the active profile CST.
    SetGeneral {
        /// `[General]` key name.
        key: String,
        /// New value string.
        value: String,
    },
    /// Remove a `[General]` key from the active profile CST.
    UnsetGeneral {
        /// `[General]` key name.
        key: String,
    },
    /// Insert or update a `[Proxy]` entry in the active profile CST.
    UpsertProxy {
        /// Proxy name (left-hand side of `=`).
        name: String,
        /// Proxy specification (right-hand side of `=`).
        spec_rhs: String,
    },
    /// Remove a `[Proxy]` entry from the active profile CST.
    RemoveProxy {
        /// Proxy name to remove.
        name: String,
    },
    /// Insert or update a `[Proxy Group]` entry in the active profile CST.
    UpsertGroup {
        /// Proxy group name (left-hand side of `=`).
        name: String,
        /// Proxy group specification (right-hand side of `=`).
        spec_rhs: String,
    },
    /// Remove a `[Proxy Group]` entry from the active profile CST.
    RemoveGroup {
        /// Proxy group name to remove.
        name: String,
    },
    /// Insert a `[Rule]` line into the active profile CST (default index 0 = top of `[Rule]`).
    AddRule {
        /// Surge `[Rule]` line to insert.
        rule_line: String,
        /// Zero-based CST rule slot index (`0` inserts at top).
        #[arg(long, default_value_t = 0)]
        index: usize,
    },
    /// Remove a `[Rule]` entry by 0-based CST slot index.
    RemoveRule {
        /// Zero-based CST rule slot index.
        index: usize,
    },
    /// Enable or disable a `[Rule]` entry by 0-based CST slot index (`#!velum-disabled`).
    ToggleRule {
        /// Zero-based CST rule slot index.
        index: usize,
        /// Desired rule state (`on` or `off`).
        state: ToggleState,
    },
    /// Insert or update a `[Host]` entry in the active profile CST.
    UpsertHost {
        /// Hostname or wildcard pattern.
        host: String,
        /// Target IP list, alias, or `server:<upstream>`.
        value: String,
    },
    /// Remove a `[Host]` entry from the active profile CST.
    RemoveHost {
        /// Hostname or wildcard pattern to remove.
        host: String,
    },
    /// Restore `<active>.conf.prev` backup onto `<active>.conf` and hot-reload.
    Rollback,
}

#[derive(Debug, Subcommand)]
enum DnsCommand {
    /// Inspect or search live Fake-IP LRU pool mappings.
    FakeIp {
        /// Optional exact Fake-IP or case-insensitive domain substring filter.
        query: Option<String>,
        /// Maximum entries to return.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Clear ephemeral DNS / Fake-IP pool mappings.
    Flush,
}

#[derive(Debug, Subcommand)]
enum PolicyAvoidCommand {
    /// List all currently runtime-avoided policy names.
    List,
    /// Deprioritize a leaf policy across all `smart` groups without modifying `.conf`.
    Add {
        /// Policy name to deprioritize.
        policy: String,
    },
    /// Restore normal ranking for a previously avoided policy.
    Remove {
        /// Policy name to restore.
        policy: String,
    },
    /// Clear all active runtime `policy-avoid` entries.
    Clear,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Manage runtime ephemeral `policy-avoid` overrides (`list`, `add`, `remove`, `clear`).
    Avoid {
        /// Policy-avoid action.
        #[command(subcommand)]
        action: PolicyAvoidCommand,
    },
    /// Show recent `smart` group site-selection audit decisions ordered newest-first.
    Decisions {
        /// Optional exact `smart` group name filter.
        #[arg(long)]
        group: Option<String>,
        /// Maximum entries to return (`1..=200`, default `50`).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run a low-volume active policy diagnostic (egress IP trace, GeoIP/ASN, and STUN NAT type).
    Diagnose {
        /// Target policy or group name.
        policy: String,
        /// Optional egress trace URL override.
        #[arg(long)]
        trace_url: Option<String>,
        /// Optional primary STUN `host:port` override.
        #[arg(long)]
        stun_server: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PcapCommand {
    /// Start a bounded zero-MITM `DLT_RAW` `.pcap` capture on `utun`.
    Start {
        /// Maximum capture file bytes (`1024..=33554432`).
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Maximum captured packets (`1..=100000`).
        #[arg(long)]
        max_packets: Option<u64>,
        /// Automatic stop timeout in seconds (`1..=300`).
        #[arg(long)]
        seconds: Option<u32>,
    },
    /// Stop an active `utun` `.pcap` capture session immediately.
    Stop,
    /// Show current or most recent `utun` `.pcap` capture status.
    Status,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TrafficStatsAction {
    /// Show statistics for today (local calendar day).
    Today,
    /// Show statistics for the current local calendar month.
    ThisMonth,
    /// Show statistics for the previous local calendar month.
    LastMonth,
    /// Reset all accumulated traffic statistics immediately.
    Reset,
}

#[derive(Debug, Subcommand)]
enum ModuleCommand {
    /// List all installed runtime `.sgmodule` overlays and their apply status.
    List,
    /// Print the raw `.sgmodule` source text of an installed runtime module (`V011`).
    Show {
        /// Module identifier reported by `velumctl module list`.
        id: String,
    },
    /// Install or update a runtime `.sgmodule` overlay from a local file path or HTTPS URL.
    Add {
        /// Local `.sgmodule` file path or remote `https://` URL.
        source: String,
        /// Optional explicit module identifier (derived from `#!name` or filename when omitted).
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Install the module in a disabled state.
        #[arg(long)]
        disabled: bool,
    },
    /// Enable an installed runtime `.sgmodule` overlay and hot-reload.
    Enable {
        /// Module identifier reported by `velumctl module list`.
        id: String,
    },
    /// Disable an installed runtime `.sgmodule` overlay and hot-reload.
    Disable {
        /// Module identifier reported by `velumctl module list`.
        id: String,
    },
    /// Remove an installed runtime `.sgmodule` overlay and hot-reload.
    Remove {
        /// Module identifier reported by `velumctl module list`.
        id: String,
    },
    /// Set or clear `{{{arg}}}` argument overrides for an installed `.sgmodule` overlay (`V010`).
    Args {
        /// Module identifier reported by `velumctl module list`.
        id: String,
        /// Replacement `KEY=VALUE` argument overrides.
        #[arg(value_name = "KEY=VALUE")]
        pairs: Vec<String>,
        /// Clear all argument overrides back to module `#!arguments` defaults.
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon overview, throughput, active flows, and lockdown status.
    Status,
    /// Run a one-command health check across daemon, lockdown, DNS, policy groups, and resources.
    Doctor,
    /// Validate a `.conf` profile offline without connecting to `velumd`.
    Check {
        /// Path to the `.conf` profile to validate.
        profile: PathBuf,
    },
    /// Convert a Surge `.conf` (and optional companion `bauta.toml` / `.sgmodule` files) into a
    /// Velum profile.
    ImportSurge {
        /// Path to the source Surge `.conf` file.
        surge_conf: PathBuf,
        /// Companion `bauta.toml` mapping `<surge-config-arg>=<local-file-path>` (repeatable).
        #[arg(long = "bauta-toml", value_name = "CONFIG_PATH=FILE")]
        bauta_tomls: Vec<String>,
        /// Local `.sgmodule` file to import alongside the profile (repeatable).
        #[arg(long = "sgmodule", value_name = "PATH")]
        sgmodules: Vec<PathBuf>,
        /// Query active Surge modules via `surge-cli module list` and `surge-cli module show`.
        #[arg(long = "surge-active-modules")]
        surge_active_modules: bool,
        /// Path to `surge-cli` used with `--surge-active-modules`.
        #[arg(long = "surge-cli", value_name = "PATH", default_value = DEFAULT_SURGE_CLI_PATH)]
        surge_cli: PathBuf,
        /// State directory storing `modules.json` when installing runtime `.sgmodule` overlays
        /// (defaults to `<out-dir>/.velum-state`, matching `velumd`).
        #[arg(long = "state-dir", value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Bake `.sgmodule` entries directly into the converted `.conf` instead of installing
        /// separate runtime overlay files under `<out-dir>/modules/`.
        #[arg(long = "bake-modules")]
        bake_modules: bool,
        /// Keep `#!include` detached `.dconf` fragments separate instead of flattening them into
        /// the master `.conf` (`V011`).
        #[arg(long = "keep-detached")]
        keep_detached: bool,
        /// Write converted profile atomically to this output file instead of stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Submit import to running `velumd` and save under this profile name.
        #[arg(long, value_name = "PROFILE_NAME")]
        via_daemon: Option<String>,
    },
    /// Hot-reload the active profile from disk without dropping open connections.
    Reload,
    /// List `[Proxy Group]` and `[Proxy]` cards with live latency telemetry.
    Policies,
    /// Switch the active member of a `select` proxy group.
    Select {
        /// Proxy group name.
        group: String,
        /// Member policy name.
        member: String,
    },
    /// Probe TCP or UDP latency for a single policy.
    TestPolicy {
        /// Policy name to probe.
        policy: String,
        /// Probe UDP DNS latency instead of TCP HTTP latency.
        #[arg(long)]
        udp: bool,
    },
    /// Probe TCP or UDP latency across all members of a proxy group.
    TestGroup {
        /// Proxy group name to probe.
        group: String,
        /// Probe UDP DNS latency instead of TCP HTTP latency.
        #[arg(long)]
        udp: bool,
    },
    /// Print or regenerate local Telegram MTProto `tg://proxy` deep links.
    TgLink {
        /// Inspect or update this `.conf` profile offline instead of querying `velumd`.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Generate a fresh CSPRNG `ee` Fake-TLS secret and persist it to the profile.
        #[arg(long)]
        regenerate: bool,
        /// Cover domain embedded when regenerating an `ee` Fake-TLS secret.
        #[arg(long, value_name = "DOMAIN")]
        cover_domain: Option<String>,
    },
    /// List active and recently closed flows with Decision Inspector metadata.
    Connections {
        /// Show only currently active flows.
        #[arg(long)]
        active: bool,
        /// Filter by case-insensitive substring (host, process, rule, or policy).
        #[arg(long)]
        query: Option<String>,
        /// Filter by exact policy or group name.
        #[arg(long)]
        policy: Option<String>,
        /// Aggregate flows by `(target_host, process_name, rule_action)` sorted by total bytes.
        #[arg(long)]
        top_hosts: bool,
        /// Maximum rows printed when `--top-hosts` is enabled.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Terminate one active flow immediately by flow ID.
    KillFlow {
        /// Flow identifier reported by `velumctl connections`.
        id: u64,
    },
    /// Terminate all active flows routed through a given policy or group.
    Drain {
        /// Policy or group name to drain.
        policy: String,
    },
    /// Dry-run two-phase rule matching and outbound chain selection without sending traffic.
    TestRule {
        /// Destination domain or IP literal.
        host: String,
        /// Destination port (`1..=65535`).
        port: u16,
        /// Simulate UDP traffic instead of TCP.
        #[arg(long)]
        udp: bool,
        /// Optional simulated originating process name.
        #[arg(long)]
        process: Option<String>,
        /// Optional simulated inbound listener port (`IN-PORT`).
        #[arg(long)]
        in_port: Option<u16>,
    },
    /// Run a side-by-side Fake-IP, Encrypted DNS (Direct), and Remote Rule DNS diagnostic probe.
    ProbeDns {
        /// Domain name to query.
        domain: String,
        /// DNS record type (`A`, `AAAA`, `HTTPS`, `TXT`, etc.).
        #[arg(long, default_value = "A")]
        qtype: String,
    },
    /// Query secret-redacted daemon logs.
    Logs {
        /// Minimum severity (`error`, `warn`, `info`, `debug`, `trace`).
        #[arg(long)]
        level: Option<String>,
        /// Subsystem prefix filter.
        #[arg(long)]
        subsystem: Option<String>,
        /// Exclusive sequence cursor for incremental tailing (alias: `--after-seq`).
        #[arg(long = "since-seq", alias = "after-seq", value_name = "SEQ")]
        since_seq: Option<u64>,
        /// Maximum entries to return (`0` returns all).
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Query or update the live machine-local runtime log verbosity (`error`, `warn`, `info`,
    /// `debug`, `trace`, or `follow-profile`) without modifying `.conf`.
    LogLevel {
        /// Desired runtime log level or `follow-profile`; omit to inspect current level.
        level: Option<String>,
    },
    /// Manage `.conf` profiles and the active profile directory (`list`, `dir`, `set-dir`,
    /// `create`, `install-url`, `switch`, `delete`).
    Profile {
        /// Profile management action.
        #[command(subcommand)]
        action: ProfileCommand,
    },
    /// Print POSIX shell `export` lines pointing at Velum's local HTTP and SOCKS5 listeners.
    ExportEnv,
    /// Export a secret-redacted diagnostics bundle as JSON.
    Diagnostics {
        /// Optional file path to write the bundle (defaults to stdout).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Query, arm, or disarm fail-closed `pf` `com.velum` `vif-lockdown`.
    Lockdown {
        /// Lockdown action (`status`, `on`, or `off`).
        action: LockdownAction,
    },
    /// Trigger a temporary captive-portal bypass (`1..=300` seconds).
    CaptiveBypass {
        /// Bypass duration in seconds (`1..=300`).
        #[arg(long, default_value_t = MAX_CAPTIVE_BYPASS_SECS)]
        seconds: u16,
    },
    /// Query or switch the global outbound routing mode (`rule`, `global`, or `direct`).
    Mode {
        /// Desired outbound mode (`rule`, `global`, or `direct`); omit to query current mode.
        #[arg(value_enum)]
        mode: Option<OutboundModeArg>,
        /// Optional target policy or group name used when `global` mode is active.
        #[arg(long, value_name = "NAME")]
        policy: Option<String>,
    },
    /// Query, enable, or disable Enhanced Mode (`utun` + Fake-IP + `pf` `com.velum`).
    EnhancedMode {
        /// Mode action (`status`, `on`, or `off`).
        action: ModeAction,
    },
    /// Query, enable, or disable macOS system HTTP/SOCKS5 proxy settings.
    SystemProxy {
        /// Mode action (`status`, `on`, or `off`).
        action: ModeAction,
    },
    /// Refresh external `RULE-SET`, `DOMAIN-SET`, `policy-path`, and `Country.mmdb` resources.
    UpdateResources {
        /// Optional single resource name or URL to refresh (refreshes all when omitted).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
    },
    /// Manage runtime `.sgmodule` overlays without modifying `default.conf`.
    Module {
        /// Module action (`list`, `add`, `enable`, `disable`, or `remove`).
        #[command(subcommand)]
        action: ModuleCommand,
    },
    /// Ephemeral rule overrides (`temp`), evaluation explanations (`explain`), and hit counters
    /// (`stats`).
    Rule {
        /// Rule diagnostic or ephemeral override action.
        #[command(subcommand)]
        action: RuleCommand,
    },
    /// Inspect redacted compiled config, overlay diffs, apply surgical CST edits, or rollback.
    Config {
        /// Configuration inspection or CST mutation action.
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Inspect Fake-IP pool mappings or flush ephemeral DNS state.
    Dns {
        /// DNS diagnostic action (`fake-ip` or `flush`).
        #[command(subcommand)]
        action: DnsCommand,
    },
    /// Run a phase-timed HTTP/1.1 `HEAD` or `GET` diagnostic probe through a policy or rule match.
    HttpProbe {
        /// Target `https://` URL (or loopback `http://` in test mode).
        url: String,
        /// Optional explicit policy or group name (evaluates `[Rule]` when omitted).
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
        /// HTTP method (`HEAD` or `GET`).
        #[arg(long, default_value = "HEAD")]
        method: String,
    },
    /// Look up GeoIP Country, ASN, and AS organization for an IPv4 or IPv6 literal.
    #[command(name = "geoip")]
    Geoip {
        /// IPv4 or IPv6 address literal.
        ip: String,
    },
    /// Manage runtime `policy-avoid` overrides, `smart` decision logs, and active policy diagnosis.
    #[command(name = "policy")]
    Policy {
        /// Policy action (`avoid`, `decisions`, or `diagnose`).
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Control bounded zero-MITM `utun` `DLT_RAW` `.pcap` packet capture (`start`, `stop`,
    /// `status`).
    #[command(name = "pcap")]
    Pcap {
        /// Packet capture action.
        #[command(subcommand)]
        action: PcapCommand,
    },
    /// Show daemon physical memory footprint (`phys_footprint`, RSS) and internal table counts.
    #[command(name = "performance")]
    Performance,
    /// Query or reset persistent Surge-style traffic statistics (`today`, `this-month`,
    /// `last-month`, or `reset`, `V010`).
    #[command(name = "traffic-stats")]
    TrafficStats {
        /// Reporting window or `reset` action (defaults to `today`).
        #[arg(value_enum, default_value_t = TrafficStatsAction::Today)]
        action: TrafficStatsAction,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            if json {
                let payload = serde_json::json!({
                    "error": {
                        "message": format!("{err:#}"),
                    }
                });
                println!("{payload}");
            } else {
                eprintln!("Error: {err:#}");
            }
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let json = cli.json;
    let socket = cli.socket;
    let helper_admin = cli.helper_admin_socket;

    match cli.command {
        Command::Check { profile } => cmd_check(&profile, json),
        Command::ImportSurge {
            surge_conf,
            bauta_tomls,
            sgmodules,
            surge_active_modules,
            surge_cli,
            state_dir,
            bake_modules,
            keep_detached,
            out,
            via_daemon,
        } => {
            cmd_import_surge(
                &surge_conf,
                &bauta_tomls,
                &sgmodules,
                surge_active_modules,
                &surge_cli,
                state_dir.as_deref(),
                bake_modules,
                keep_detached,
                out.as_deref(),
                via_daemon.as_deref(),
                &socket,
                json,
            )
            .await
        }
        Command::TgLink {
            config: Some(cfg_path),
            regenerate,
            cover_domain,
        } => cmd_tg_link_offline(&cfg_path, regenerate, cover_domain.as_deref(), json),
        Command::TgLink {
            config: None,
            regenerate,
            cover_domain,
        } => {
            let resp = rpc_call(
                &socket,
                ControlRequest::GetTelegramLinks {
                    regenerate_secret: regenerate,
                    cover_domain,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        Command::Status => {
            let resp = rpc_call(&socket, ControlRequest::GetOverview).await?;
            print_response(&resp, json)
        }
        Command::Doctor => cmd_doctor(&socket, &helper_admin, json).await,
        Command::Reload => {
            let resp = rpc_call(&socket, ControlRequest::ReloadProfile).await?;
            print_response(&resp, json)
        }
        Command::Policies => {
            let resp = rpc_call(&socket, ControlRequest::ListPolicies).await?;
            print_response(&resp, json)
        }
        Command::Select { group, member } => {
            let resp =
                rpc_call(&socket, ControlRequest::SelectGroupMember { group, member }).await?;
            print_response(&resp, json)
        }
        Command::TestPolicy { policy, udp } => {
            let resp = rpc_call(&socket, ControlRequest::TestPolicyLatency { policy, udp }).await?;
            print_response(&resp, json)
        }
        Command::TestGroup { group, udp } => {
            let resp = rpc_call(&socket, ControlRequest::TestGroupLatency { group, udp }).await?;
            print_response(&resp, json)
        }
        Command::Connections {
            active,
            query,
            policy,
            top_hosts,
            limit,
        } => {
            let resp = rpc_call(
                &socket,
                ControlRequest::ListConnections {
                    filter: ConnectionFilter {
                        query,
                        active_only: active,
                        policy,
                    },
                },
            )
            .await?;
            if top_hosts {
                print_top_hosts(&resp, limit, json)
            } else {
                print_response(&resp, json)
            }
        }
        Command::KillFlow { id } => {
            let resp = rpc_call(&socket, ControlRequest::KillConnection { flow_id: id }).await?;
            print_response(&resp, json)
        }
        Command::Drain { policy } => {
            let resp = rpc_call(&socket, ControlRequest::DrainPolicy { policy }).await?;
            print_response(&resp, json)
        }
        Command::TestRule {
            host,
            port,
            udp,
            process,
            in_port,
        } => {
            let protocol = if udp {
                TransportProtocol::Udp
            } else {
                TransportProtocol::Tcp
            };
            let resp = rpc_call(
                &socket,
                ControlRequest::DryRunRule {
                    host,
                    port,
                    protocol,
                    process_name: process,
                    inbound_port: in_port,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        Command::ProbeDns { domain, qtype } => {
            let resp = rpc_call(
                &socket,
                ControlRequest::ProbeDns {
                    domain,
                    record_type: qtype,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        Command::Logs {
            level,
            subsystem,
            since_seq,
            limit,
        } => {
            let resp = rpc_call(
                &socket,
                ControlRequest::QueryLogs {
                    min_level: level,
                    subsystem,
                    after_seq: since_seq,
                    limit,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        Command::LogLevel { level } => cmd_log_level(level.as_deref(), &socket, json).await,
        Command::Profile { action } => cmd_profile(action, &socket, json).await,
        Command::ExportEnv => cmd_export_env(&socket, json).await,
        Command::Diagnostics { out } => {
            let resp = rpc_call(&socket, ControlRequest::ExportDiagnosticsBundle).await?;
            match resp {
                ControlResponse::DiagnosticsBundle(bundle) => {
                    let text = serde_json::to_string_pretty(&bundle)?;
                    if let Some(dest) = out {
                        atomic_write_file(&dest, text.as_bytes())?;
                        println!("wrote diagnostics bundle to {}", dest.display());
                    } else {
                        println!("{text}");
                    }
                    Ok(())
                }
                ControlResponse::Error { code, message } => {
                    bail!("daemon error ({code:?}): {message}")
                }
                other => bail!("unexpected response: {other:?}"),
            }
        }
        Command::Lockdown { action } => cmd_lockdown(action, &socket, &helper_admin, json).await,
        Command::CaptiveBypass { seconds } => {
            cmd_captive_bypass(seconds, &socket, &helper_admin, json).await
        }
        Command::Mode { mode, policy } => cmd_mode(mode, policy, &socket, json).await,
        Command::EnhancedMode { action } => match action {
            ModeAction::Status => {
                let resp = rpc_call(&socket, ControlRequest::GetOverview).await?;
                print_response(&resp, json)
            }
            ModeAction::On | ModeAction::Off => {
                let enabled = matches!(action, ModeAction::On);
                let resp = rpc_call(&socket, ControlRequest::SetEnhancedMode { enabled }).await?;
                print_response(&resp, json)
            }
        },
        Command::SystemProxy { action } => match action {
            ModeAction::Status => {
                let resp = rpc_call(&socket, ControlRequest::GetOverview).await?;
                print_response(&resp, json)
            }
            ModeAction::On | ModeAction::Off => {
                let enabled = matches!(action, ModeAction::On);
                let resp = rpc_call(&socket, ControlRequest::SetSystemProxy { enabled }).await?;
                print_response(&resp, json)
            }
        },
        Command::UpdateResources { name } => {
            let resp = rpc_call(&socket, ControlRequest::RefreshExternalResources { name }).await?;
            print_response(&resp, json)
        }
        Command::Module { action } => cmd_module(action, &socket, json).await,
        Command::Rule { action } => cmd_rule(action, &socket, json).await,
        Command::Config { action } => cmd_config(action, &socket, json).await,
        Command::Dns { action } => cmd_dns(action, &socket, json).await,
        Command::Geoip { ip } => {
            let resp = rpc_call(&socket, ControlRequest::LookupGeoIp { ip }).await?;
            print_response(&resp, json)
        }
        Command::Policy { action } => {
            let req = match action {
                PolicyCommand::Avoid { action: avoid } => match avoid {
                    PolicyAvoidCommand::List => ControlRequest::ListAvoidedPolicies,
                    PolicyAvoidCommand::Add { policy } => ControlRequest::SetPolicyAvoided {
                        policy,
                        avoided: true,
                    },
                    PolicyAvoidCommand::Remove { policy } => ControlRequest::SetPolicyAvoided {
                        policy,
                        avoided: false,
                    },
                    PolicyAvoidCommand::Clear => ControlRequest::ClearAvoidedPolicies,
                },
                PolicyCommand::Decisions { group, limit } => {
                    ControlRequest::ListSmartDecisions { group, limit }
                }
                PolicyCommand::Diagnose {
                    policy,
                    trace_url,
                    stun_server,
                } => ControlRequest::DiagnosePolicy {
                    policy,
                    trace_url,
                    stun_server,
                },
            };
            let resp = rpc_call(&socket, req).await?;
            print_response(&resp, json)
        }
        Command::Pcap { action } => {
            let req = match action {
                PcapCommand::Start {
                    max_bytes,
                    max_packets,
                    seconds,
                } => ControlRequest::StartPcapCapture {
                    max_bytes,
                    max_packets,
                    duration_secs: seconds,
                },
                PcapCommand::Stop => ControlRequest::StopPcapCapture,
                PcapCommand::Status => ControlRequest::GetPcapStatus,
            };
            let resp = rpc_call(&socket, req).await?;
            print_response(&resp, json)
        }
        Command::Performance => {
            let resp = rpc_call(&socket, ControlRequest::GetEnginePerformance).await?;
            print_response(&resp, json)
        }
        Command::TrafficStats { action } => {
            let req = match action {
                TrafficStatsAction::Today => ControlRequest::GetTrafficStats {
                    period: TrafficStatPeriod::Today,
                },
                TrafficStatsAction::ThisMonth => ControlRequest::GetTrafficStats {
                    period: TrafficStatPeriod::ThisMonth,
                },
                TrafficStatsAction::LastMonth => ControlRequest::GetTrafficStats {
                    period: TrafficStatPeriod::LastMonth,
                },
                TrafficStatsAction::Reset => ControlRequest::ResetTrafficStats,
            };
            let resp = rpc_call(&socket, req).await?;
            print_response(&resp, json)
        }
        Command::HttpProbe {
            url,
            policy,
            method,
        } => {
            let resp = rpc_call(
                &socket,
                ControlRequest::HttpProbe {
                    url,
                    policy,
                    method: Some(method),
                },
            )
            .await?;
            print_response(&resp, json)
        }
    }
}

async fn rpc_call(socket: &Path, req: ControlRequest) -> Result<ControlResponse> {
    let mut client = ControlClient::connect_unix(socket)
        .await
        .with_context(|| format!("failed to connect to velumd at '{}'", socket.display()))?;
    let resp = client
        .request(req)
        .await
        .with_context(|| format!("control RPC failed on '{}'", socket.display()))?;
    if let ControlResponse::Error { code, message } = &resp {
        bail!("daemon error ({code:?}): {message}");
    }
    Ok(resp)
}

fn cmd_check(path: &Path, json: bool) -> Result<()> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read profile '{}'", path.display()))?;
    let profile_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let effective_raw = if !extract_include_targets(&raw).is_empty() && profile_dir.is_dir() {
        expand_surge_includes(&raw, profile_dir).map_err(|err| {
            anyhow!(
                "detached #!include expansion failed in '{}': {err}",
                path.display()
            )
        })?
    } else {
        raw
    };
    let doc = ProfileDocument::parse(&effective_raw)
        .map_err(|err| anyhow!("CST parse error in '{}': {err}", path.display()))?;
    let state_dir = profile_dir.join(".velum-state");
    let loaded_modules = load_offline_enabled_modules(profile_dir, &state_dir);
    let module_inputs: Vec<SgModuleInput<'_>> = loaded_modules
        .iter()
        .map(|(id, content, args)| SgModuleInput {
            id: id.as_str(),
            content: content.as_str(),
            arguments: args,
        })
        .collect();
    let (mut profile, _module_reports) = doc
        .compile_with_modules(&module_inputs)
        .map_err(|err| anyhow!("compile error in '{}': {err}", path.display()))?;
    validate_offline_chains_and_groups(&mut profile)?;

    if json {
        let view = velum_control::ProfileView::from_profile(&profile);
        println!("{}", serde_json::to_string_pretty(&view)?);
    } else {
        for warning in &profile.warnings {
            eprintln!("warning: {warning}");
        }
        println!(
            "profile OK: {} proxies, {} groups, {} rules",
            profile.proxies.len(),
            profile.proxy_groups.len(),
            profile.rules.len()
        );
    }
    Ok(())
}

fn validate_offline_chains_and_groups(profile: &mut VelumProfile) -> Result<()> {
    let mut proxy_map: HashMap<&str, &ProxyConfig> = HashMap::new();
    for p in &profile.proxies {
        if proxy_map.insert(p.name.as_str(), &p.config).is_some() {
            bail!("duplicate proxy name '{}'", p.name);
        }
    }

    let mut group_map: HashMap<&str, (&ProxyGroupConfig, Vec<String>)> = HashMap::new();
    for g in &profile.proxy_groups {
        if proxy_map.contains_key(g.name.as_str()) || group_map.contains_key(g.name.as_str()) {
            bail!("duplicate policy or group name '{}'", g.name);
        }
        group_map.insert(
            g.name.as_str(),
            (g, expand_inline_group_members(g, &profile.proxies)),
        );
    }

    let builtins = ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"];
    let mut extra_warnings = Vec::new();
    for g in &profile.proxy_groups {
        let g_name = g.name.as_str();
        let (_, members) = group_map.get(g_name).expect("group inserted");
        for inc in &g.include_other_groups {
            if !group_map.contains_key(inc.as_str()) {
                extra_warnings.push(ProfileWarning::new(
                    Some(g.line),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnknownProxyGroupOption,
                    format!(
                        "omitting undefined include-other-group '{inc}' from proxy group '{g_name}'"
                    ),
                ));
            }
        }
        for m in members {
            let known = builtins.iter().any(|b| m.eq_ignore_ascii_case(b))
                || proxy_map.contains_key(m.as_str())
                || group_map.contains_key(m.as_str());
            if !known {
                extra_warnings.push(ProfileWarning::new(
                    Some(g.line),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnknownProxyGroupOption,
                    format!("omitting undefined member '{m}' from proxy group '{g_name}'"),
                ));
            }
        }
    }

    // Unified 3-color DFS across `(Proxies U ProxyGroups)` checking missing targets, cycles,
    // terminal REJECT chaining, and QUIC-over-UDP capability.
    let mut color: HashMap<&str, u8> = HashMap::new();
    let mut udp_cap: HashMap<&str, bool> = HashMap::new();

    fn visit_node<'a>(
        name: &'a str,
        proxy_map: &HashMap<&'a str, &'a ProxyConfig>,
        group_map: &'a HashMap<&'a str, (&'a ProxyGroupConfig, Vec<String>)>,
        color: &mut HashMap<&'a str, u8>,
        udp_cap: &mut HashMap<&'a str, bool>,
    ) -> Result<bool> {
        if name.eq_ignore_ascii_case("DIRECT") && !proxy_map.contains_key(name) {
            return Ok(true);
        }
        if (name.eq_ignore_ascii_case("REJECT")
            || name.eq_ignore_ascii_case("REJECT-TINYGIF")
            || name.eq_ignore_ascii_case("REJECT-DROP"))
            && !proxy_map.contains_key(name)
        {
            return Ok(false);
        }
        if let Some(&cap) = udp_cap.get(name) {
            return Ok(cap);
        }
        match color.get(name).copied().unwrap_or(0) {
            2 => return Ok(udp_cap.get(name).copied().unwrap_or(false)),
            1 => bail!("policy/underlying-proxy cycle detected involving '{name}'"),
            _ => {}
        }
        color.insert(name, 1);

        let supports_udp = if let Some((&p_key, &cfg)) = proxy_map.get_key_value(name) {
            let requires_udp = matches!(cfg, ProxyConfig::Bauta(_) | ProxyConfig::Masque(_));
            let own_udp = match cfg {
                ProxyConfig::BuiltIn(BuiltInPolicy::Direct)
                | ProxyConfig::Bauta(_)
                | ProxyConfig::Masque(_) => true,
                ProxyConfig::BuiltIn(_) => false,
                ProxyConfig::Shadowsocks(ss) => ss.udp_relay,
            };
            let outer_udp = match proxy_underlying_name(cfg) {
                None => true,
                Some(up) if up.eq_ignore_ascii_case("DIRECT") && !proxy_map.contains_key(up) => {
                    true
                }
                Some(up) => {
                    if let Some(&up_cfg) = proxy_map.get(up) {
                        if matches!(
                            up_cfg,
                            ProxyConfig::BuiltIn(
                                BuiltInPolicy::Reject
                                    | BuiltInPolicy::RejectTinygif
                                    | BuiltInPolicy::RejectDrop
                            )
                        ) {
                            bail!(
                                "proxy '{p_key}' cannot chain over terminal reject policy '{up}'"
                            );
                        }
                        let (&up_key, _) = proxy_map.get_key_value(up).expect("checked");
                        visit_node(up_key, proxy_map, group_map, color, udp_cap)?
                    } else if let Some((&g_key, _)) = group_map.get_key_value(up) {
                        visit_node(g_key, proxy_map, group_map, color, udp_cap)?
                    } else {
                        bail!("proxy '{p_key}' references unknown underlying-proxy '{up}'");
                    }
                }
            };
            if requires_udp && !outer_udp {
                let up = proxy_underlying_name(cfg).unwrap_or_default();
                bail!(
                    "proxy '{p_key}' requires UDP transport but underlying-proxy '{up}' does not support UDP"
                );
            }
            own_udp && outer_udp
        } else if let Some((&g_key, (grp, members))) = group_map.get_key_value(name) {
            let builtins = ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"];
            let mut any_child = false;
            let mut any_udp = false;
            for dep in members.iter().chain(grp.include_other_groups.iter()) {
                let dep_udp = if let Some((&pk, _)) = proxy_map.get_key_value(dep.as_str()) {
                    any_child = true;
                    visit_node(pk, proxy_map, group_map, color, udp_cap)?
                } else if let Some((&gk, _)) = group_map.get_key_value(dep.as_str()) {
                    any_child = true;
                    visit_node(gk, proxy_map, group_map, color, udp_cap)?
                } else if builtins.iter().any(|b| dep.eq_ignore_ascii_case(b)) {
                    any_child = true;
                    dep.eq_ignore_ascii_case("DIRECT")
                } else {
                    continue;
                };
                if dep_udp {
                    any_udp = true;
                }
            }
            if !any_child && !grp.policy_paths.is_empty() {
                true
            } else {
                let _ = g_key;
                any_udp
            }
        } else {
            bail!("unknown policy or group '{name}'");
        };

        color.insert(name, 2);
        udp_cap.insert(name, supports_udp);
        Ok(supports_udp)
    }

    for &p_name in proxy_map.keys() {
        let _ = visit_node(p_name, &proxy_map, &group_map, &mut color, &mut udp_cap)?;
    }
    for &g_name in group_map.keys() {
        let _ = visit_node(g_name, &proxy_map, &group_map, &mut color, &mut udp_cap)?;
    }

    profile.warnings.extend(extra_warnings);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_import_surge(
    surge_conf_path: &Path,
    bauta_tomls: &[String],
    sgmodules: &[PathBuf],
    surge_active_modules: bool,
    surge_cli: &Path,
    state_dir_opt: Option<&Path>,
    bake_modules: bool,
    keep_detached: bool,
    out_path: Option<&Path>,
    via_daemon: Option<&str>,
    socket: &Path,
    json: bool,
) -> Result<()> {
    let raw_surge_conf = std::fs::read_to_string(surge_conf_path).with_context(|| {
        format!(
            "failed to read Surge profile '{}'",
            surge_conf_path.display()
        )
    })?;
    let base_dir = surge_conf_path.parent().unwrap_or_else(|| Path::new("."));
    let mut detached_files: BTreeMap<String, String> = BTreeMap::new();
    let surge_conf = if keep_detached {
        for (_sec, rel_name) in extract_include_targets(&raw_surge_conf) {
            if detached_files.contains_key(&rel_name) {
                continue;
            }
            let rel_path = Path::new(&rel_name);
            if rel_path.is_absolute()
                || rel_name.contains("..")
                || rel_name.contains('/')
                || rel_name.contains('\\')
            {
                bail!(
                    "detached #!include target '{rel_name}' must be a sibling filename when using --keep-detached"
                );
            }
            let full_path = base_dir.join(rel_path);
            let content = std::fs::read_to_string(&full_path).with_context(|| {
                format!(
                    "failed to read detached #!include file '{}'",
                    full_path.display()
                )
            })?;
            detached_files.insert(rel_name, content);
        }
        raw_surge_conf
    } else {
        expand_surge_includes(&raw_surge_conf, base_dir).map_err(|err| {
            anyhow!(
                "failed to expand #!include directives in '{}': {err}",
                surge_conf_path.display()
            )
        })?
    };
    let mut toml_map = BTreeMap::new();
    for spec in bauta_tomls {
        let Some((config_key, local_file)) = spec.split_once('=') else {
            bail!(
                "invalid --bauta-toml '{spec}': expected '<surge-config-path>=<local-file-path>'"
            );
        };
        let toml_text = std::fs::read_to_string(local_file).with_context(|| {
            format!("failed to read companion bauta.toml '{local_file}' for '{config_key}'")
        })?;
        toml_map.insert(config_key.to_owned(), toml_text);
    }

    let mut module_sources: Vec<(String, String)> = Vec::new();
    for path in sgmodules {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read .sgmodule '{}'", path.display()))?;
        let label = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("module")
            .to_owned();
        module_sources.push((label, raw));
    }
    if surge_active_modules {
        let active = load_active_surge_modules(surge_cli)?;
        module_sources.extend(active);
    }

    if let Some(profile_name) = via_daemon {
        if bake_modules && !module_sources.is_empty() && !keep_detached {
            let options = SurgeImportOptions { module_sources };
            let (doc, _report) =
                import_surge_profile_with_raw_toml_and_options(&surge_conf, &toml_map, &options)
                    .map_err(|err| anyhow!("Surge import failed: {err}"))?;
            let resp = rpc_call(
                socket,
                ControlRequest::ApplySurgeImport {
                    profile_name: profile_name.to_owned(),
                    surge_conf: doc.to_string(),
                    bauta_tomls: BTreeMap::new(),
                    detached_files: BTreeMap::new(),
                },
            )
            .await?;
            return print_response(&resp, json);
        }

        let resp = rpc_call(
            socket,
            ControlRequest::ApplySurgeImport {
                profile_name: profile_name.to_owned(),
                surge_conf,
                bauta_tomls: toml_map,
                detached_files,
            },
        )
        .await?;
        for (label, content) in module_sources {
            let id = slugify_module_id(&label);
            let _ = rpc_call(
                socket,
                ControlRequest::InstallModule {
                    id: Some(id),
                    content: Some(content),
                    url: None,
                    enabled: true,
                },
            )
            .await?;
        }
        if surge_active_modules && let ControlResponse::CompiledProfile(ref view) = resp {
            let select_groups: Vec<String> = view
                .proxy_groups
                .iter()
                .filter(|g| g.kind == ProxyGroupKind::Select)
                .map(|g| g.name.clone())
                .collect();
            for (group, member) in load_active_surge_selections(surge_cli, &select_groups) {
                let _ = rpc_call(socket, ControlRequest::SelectGroupMember { group, member }).await;
            }
        }
        return print_response(&resp, json);
    }

    let import_options = if bake_modules {
        SurgeImportOptions {
            module_sources: module_sources.clone(),
        }
    } else {
        SurgeImportOptions::default()
    };

    let (doc, converted_detached, report) = if keep_detached {
        import_surge_detached_bundle(&surge_conf, &detached_files, &toml_map)
            .map_err(|err| anyhow!("Surge detached bundle import failed: {err}"))?
    } else {
        let (doc, report) =
            import_surge_profile_with_raw_toml_and_options(&surge_conf, &toml_map, &import_options)
                .map_err(|err| anyhow!("Surge import failed: {err}"))?;
        (doc, BTreeMap::new(), report)
    };
    let converted_conf = doc.to_string();

    let mut installed_modules: Vec<String> = Vec::new();
    let mut imported_selections: BTreeMap<String, String> = BTreeMap::new();
    if let Some(dest) = out_path {
        atomic_write_file(dest, converted_conf.as_bytes())?;
        let out_profile_dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for (filename, content) in &converted_detached {
            atomic_write_file(&out_profile_dir.join(filename), content.as_bytes())?;
        }
        let state_dir = state_dir_opt
            .map(Path::to_path_buf)
            .unwrap_or_else(|| out_profile_dir.join(".velum-state"));
        if !bake_modules && !module_sources.is_empty() {
            installed_modules =
                install_runtime_modules_offline(out_profile_dir, &state_dir, &module_sources)?;
        }
        if surge_active_modules && let Ok(compiled) = doc.compile() {
            let select_groups: Vec<String> = compiled
                .proxy_groups
                .iter()
                .filter(|g| g.kind == ProxyGroupKind::Select)
                .map(|g| g.name.clone())
                .collect();
            imported_selections = load_active_surge_selections(surge_cli, &select_groups);
            if !imported_selections.is_empty() {
                persist_select_state_offline(&state_dir, &imported_selections)?;
            }
        }
    }
    let _ = &imported_selections;

    if json {
        let payload =
            build_import_surge_json_payload(out_path, &converted_conf, &report, &installed_modules);
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
        for note in &report.notes {
            eprintln!("note: {note}");
        }
        if let Some(dest) = out_path {
            println!(
                "imported Surge profile to {} ({} bauta proxies converted, {} runtime modules installed)",
                dest.display(),
                report.converted_proxies.len(),
                installed_modules.len()
            );
        } else {
            print!("{converted_conf}");
        }
    }
    Ok(())
}

async fn cmd_log_level(level: Option<&str>, socket: &Path, json: bool) -> Result<()> {
    let resp = match level.map(str::trim).filter(|s| !s.is_empty()) {
        None => rpc_call(socket, ControlRequest::GetDaemonSettings).await?,
        Some(raw) if raw.eq_ignore_ascii_case("follow-profile") => {
            rpc_call(
                socket,
                ControlRequest::UpdateDaemonSettings(DaemonSettingsPatch {
                    clear_log_level_override: true,
                    ..DaemonSettingsPatch::default()
                }),
            )
            .await?
        }
        Some(raw) => {
            let parsed = LogLevel::parse(raw).ok_or_else(|| {
                anyhow!(
                    "invalid log level '{raw}' (expected error, warn, info, debug, trace, or follow-profile)"
                )
            })?;
            rpc_call(
                socket,
                ControlRequest::UpdateDaemonSettings(DaemonSettingsPatch {
                    log_level_override: Some(parsed),
                    ..DaemonSettingsPatch::default()
                }),
            )
            .await?
        }
    };
    if json {
        return print_response(&resp, true);
    }
    match resp {
        ControlResponse::DaemonSettings(s) => {
            let source = match s.log_level_override {
                Some(_) => "override",
                None => "follow-profile",
            };
            println!(
                "log_level={} (source={source})",
                s.effective_log_level.as_str()
            );
            Ok(())
        }
        other => print_response(&other, false),
    }
}

async fn cmd_profile(action: ProfileCommand, socket: &Path, json: bool) -> Result<()> {
    match action {
        ProfileCommand::List => {
            let resp = rpc_call(socket, ControlRequest::ListProfiles).await?;
            print_response(&resp, json)
        }
        ProfileCommand::Dir => {
            let resp = rpc_call(socket, ControlRequest::GetDaemonSettings).await?;
            if json {
                return print_response(&resp, true);
            }
            if let ControlResponse::DaemonSettings(s) = resp {
                println!("{}", s.profile_dir);
                Ok(())
            } else {
                print_response(&resp, false)
            }
        }
        ProfileCommand::SetDir { path } => {
            let resp = rpc_call(
                socket,
                ControlRequest::UpdateDaemonSettings(DaemonSettingsPatch {
                    profile_dir: Some(path.display().to_string()),
                    ..DaemonSettingsPatch::default()
                }),
            )
            .await?;
            print_response(&resp, json)
        }
        ProfileCommand::Create { name } => {
            let resp = rpc_call(socket, ControlRequest::CreateProfile { name }).await?;
            print_response(&resp, json)
        }
        ProfileCommand::InstallUrl {
            url,
            name,
            activate,
        } => {
            let resp = rpc_call(
                socket,
                ControlRequest::InstallProfileFromUrl {
                    url,
                    name,
                    activate,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        ProfileCommand::Switch { name } => {
            let resp = rpc_call(socket, ControlRequest::SwitchProfile { name }).await?;
            print_response(&resp, json)
        }
        ProfileCommand::Delete { name } => {
            let resp = rpc_call(socket, ControlRequest::DeleteProfile { name }).await?;
            print_response(&resp, json)
        }
        ProfileCommand::Clean { name } => {
            let resp = rpc_call(socket, ControlRequest::SanitizeProfile { name }).await?;
            print_response(&resp, json)
        }
    }
}

async fn cmd_export_env(socket: &Path, json: bool) -> Result<()> {
    let overview = match rpc_call(socket, ControlRequest::GetOverview).await? {
        ControlResponse::Overview(ov) => ov,
        other => bail!("unexpected response: {other:?}"),
    };
    let http = overview
        .http_listen
        .as_deref()
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1:6152");
    let socks5 = overview
        .socks5_listen
        .as_deref()
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1:6153");
    let command = format!(
        "export https_proxy=http://{http} http_proxy=http://{http} all_proxy=socks5://{socks5}"
    );
    if json {
        let payload = serde_json::json!({
            "http_listen": http,
            "socks5_listen": socks5,
            "command": command,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("{command}");
    }
    Ok(())
}

async fn cmd_mode(
    mode: Option<OutboundModeArg>,
    policy: Option<String>,
    socket: &Path,
    json: bool,
) -> Result<()> {
    match mode {
        Some(target) => {
            let resp = rpc_call(
                socket,
                ControlRequest::SetOutboundMode {
                    mode: target.into(),
                    global_policy: policy,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        None => {
            let overview = match rpc_call(socket, ControlRequest::GetOverview).await? {
                ControlResponse::Overview(ov) => ov,
                other => bail!("unexpected response: {other:?}"),
            };
            if let Some(next_policy) = policy {
                let resp = rpc_call(
                    socket,
                    ControlRequest::SetOutboundMode {
                        mode: overview.outbound_mode,
                        global_policy: Some(next_policy),
                    },
                )
                .await?;
                return print_response(&resp, json);
            }
            let summary = ControlResponse::OutboundModeUpdated {
                mode: overview.outbound_mode,
                global_policy: overview.global_policy,
            };
            print_response(&summary, json)
        }
    }
}

async fn cmd_module(action: ModuleCommand, socket: &Path, json: bool) -> Result<()> {
    match action {
        ModuleCommand::List => {
            let resp = rpc_call(socket, ControlRequest::ListModules).await?;
            print_response(&resp, json)
        }
        ModuleCommand::Show { id } => {
            let resp = rpc_call(socket, ControlRequest::GetModuleContent { id }).await?;
            print_response(&resp, json)
        }
        ModuleCommand::Add {
            source,
            id,
            disabled,
        } => {
            let is_url = (source.len() > 8
                && source
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("https://")))
                || (source.len() > 7
                    && source
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case("http://")));
            let (derived_id, content, url) = if is_url {
                (id, None, Some(source))
            } else {
                let path = Path::new(&source);
                let raw = std::fs::read_to_string(path)
                    .with_context(|| format!("failed to read .sgmodule '{}'", path.display()))?;
                let fallback_id = id.or_else(|| {
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .map(slugify_module_id)
                });
                (fallback_id, Some(raw), None)
            };
            let resp = rpc_call(
                socket,
                ControlRequest::InstallModule {
                    id: derived_id,
                    content,
                    url,
                    enabled: !disabled,
                },
            )
            .await?;
            print_response(&resp, json)
        }
        ModuleCommand::Enable { id } => {
            let resp = rpc_call(
                socket,
                ControlRequest::SetModuleEnabled { id, enabled: true },
            )
            .await?;
            print_response(&resp, json)
        }
        ModuleCommand::Disable { id } => {
            let resp = rpc_call(
                socket,
                ControlRequest::SetModuleEnabled { id, enabled: false },
            )
            .await?;
            print_response(&resp, json)
        }
        ModuleCommand::Remove { id } => {
            let resp = rpc_call(socket, ControlRequest::RemoveModule { id }).await?;
            print_response(&resp, json)
        }
        ModuleCommand::Args { id, pairs, clear } => {
            let mut arguments = BTreeMap::new();
            if !clear {
                if pairs.is_empty() {
                    bail!(
                        "provide at least one KEY=VALUE argument override or pass --clear to reset"
                    );
                }
                for pair in pairs {
                    let Some((k, v)) = pair.split_once('=') else {
                        bail!("invalid argument '{pair}': expected KEY=VALUE");
                    };
                    let key = k.trim();
                    if key.is_empty() {
                        bail!("invalid argument '{pair}': key must not be empty");
                    }
                    arguments.insert(key.to_owned(), v.trim().to_owned());
                }
            }
            let resp =
                rpc_call(socket, ControlRequest::SetModuleArguments { id, arguments }).await?;
            print_response(&resp, json)
        }
    }
}

async fn cmd_rule(action: RuleCommand, socket: &Path, json: bool) -> Result<()> {
    let req = match action {
        RuleCommand::Temp { action } => match action {
            RuleTempCommand::List => ControlRequest::ListTempRules,
            RuleTempCommand::Add { rule_line } => ControlRequest::AddTempRule { rule_line },
            RuleTempCommand::Remove { target } => ControlRequest::RemoveTempRule { target },
            RuleTempCommand::Clear => ControlRequest::ClearTempRules,
        },
        RuleCommand::Explain {
            host,
            port,
            udp,
            process,
            in_port,
        } => ControlRequest::ExplainRule {
            host,
            port,
            protocol: if udp {
                TransportProtocol::Udp
            } else {
                TransportProtocol::Tcp
            },
            process_name: process,
            inbound_port: in_port,
        },
        RuleCommand::Match {
            host,
            port,
            udp,
            process,
            in_port,
        } => ControlRequest::DryRunRule {
            host,
            port,
            protocol: if udp {
                TransportProtocol::Udp
            } else {
                TransportProtocol::Tcp
            },
            process_name: process,
            inbound_port: in_port,
        },
        RuleCommand::Stats { reset } => ControlRequest::RuleStats { reset },
    };
    let resp = rpc_call(socket, req).await?;
    print_response(&resp, json)
}

async fn cmd_config(action: ConfigCommand, socket: &Path, json: bool) -> Result<()> {
    match action {
        ConfigCommand::Show { section } => {
            let compiled = match rpc_call(socket, ControlRequest::GetCompiledProfile).await? {
                ControlResponse::CompiledProfile(view) => view,
                ControlResponse::Error { code, message } => {
                    bail!("daemon error ({code:?}): {message}")
                }
                other => bail!("unexpected response: {other:?}"),
            };
            let modules = match rpc_call(socket, ControlRequest::ListModules).await? {
                ControlResponse::Modules { modules } => modules,
                ControlResponse::Error { code, message } => {
                    bail!("daemon error ({code:?}): {message}")
                }
                other => bail!("unexpected response: {other:?}"),
            };
            print_config_show(&compiled, &modules, section, json)
        }
        ConfigCommand::Diff => {
            let resp = rpc_call(socket, ControlRequest::ConfigDiff).await?;
            print_response(&resp, json)
        }
        ConfigCommand::Rollback => {
            let resp = rpc_call(socket, ControlRequest::RollbackProfile).await?;
            print_response(&resp, json)
        }
        other => {
            let mutation = match other {
                ConfigCommand::SetGeneral { key, value } => {
                    ConfigMutation::SetGeneralKey { key, value }
                }
                ConfigCommand::UnsetGeneral { key } => ConfigMutation::RemoveGeneralKey { key },
                ConfigCommand::UpsertProxy { name, spec_rhs } => {
                    ConfigMutation::UpsertProxy { name, spec_rhs }
                }
                ConfigCommand::RemoveProxy { name } => ConfigMutation::RemoveProxy { name },
                ConfigCommand::UpsertGroup { name, spec_rhs } => ConfigMutation::UpsertProxyGroup {
                    name,
                    spec_rhs,
                    preserve_policy_paths: false,
                },
                ConfigCommand::RemoveGroup { name } => ConfigMutation::RemoveProxyGroup { name },
                ConfigCommand::AddRule { rule_line, index } => {
                    ConfigMutation::InsertRule { index, rule_line }
                }
                ConfigCommand::RemoveRule { index } => ConfigMutation::RemoveRule { index },
                ConfigCommand::ToggleRule { index, state } => ConfigMutation::SetRuleEnabled {
                    index,
                    enabled: matches!(state, ToggleState::On),
                },
                ConfigCommand::UpsertHost { host, value } => {
                    ConfigMutation::UpsertHost { host, value }
                }
                ConfigCommand::RemoveHost { host } => ConfigMutation::RemoveHost { host },
                ConfigCommand::Show { .. } | ConfigCommand::Diff | ConfigCommand::Rollback => {
                    unreachable!("handled above")
                }
            };
            let resp = rpc_call(
                socket,
                ControlRequest::ApplyConfigMutations {
                    mutations: vec![mutation],
                },
            )
            .await?;
            print_response(&resp, json)
        }
    }
}

fn print_config_show(
    view: &ProfileView,
    modules: &[velum_control::ModuleView],
    section: Option<ConfigSection>,
    json: bool,
) -> Result<()> {
    if json {
        let payload = match section {
            Some(ConfigSection::General) => serde_json::to_value(&view.general)?,
            Some(ConfigSection::Proxies) => serde_json::to_value(&view.proxies)?,
            Some(ConfigSection::Groups) => serde_json::to_value(&view.proxy_groups)?,
            Some(ConfigSection::Rules) => serde_json::to_value(&view.rules)?,
            Some(ConfigSection::Hosts) => serde_json::to_value(&view.hosts)?,
            Some(ConfigSection::Modules) => serde_json::to_value(modules)?,
            None => serde_json::json!({
                "general": view.general,
                "proxies": view.proxies,
                "proxy_groups": view.proxy_groups,
                "hosts": view.hosts,
                "rules": view.rules,
                "total_cst_rules": view.total_cst_rules,
                "warnings": view.warnings,
                "modules": modules,
            }),
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let show_all = section.is_none();
    if show_all || matches!(section, Some(ConfigSection::General)) {
        println!("[General]");
        if let Some(h) = &view.general.http_listen {
            println!("  http-listen = {h}");
        }
        if let Some(s) = &view.general.socks5_listen {
            println!("  socks5-listen = {s}");
        }
        if let Some(m) = &view.general.mtproto_listen {
            println!(
                "  mtproto-listen = {m} (secret_configured={})",
                view.general.mtproto_secret_configured
            );
        }
        println!(
            "  ipv6={} ipv6-vif={} vif-lockdown={} block-quic={:?} read-etc-hosts={}",
            view.general.ipv6,
            view.general.ipv6_vif,
            view.general.vif_lockdown,
            view.general.block_quic,
            view.general.read_etc_hosts
        );
    }
    if show_all || matches!(section, Some(ConfigSection::Proxies)) {
        println!("[Proxy] ({})", view.proxies.len());
        for p in &view.proxies {
            let endpoint = match (&p.host, p.port) {
                (Some(h), Some(port)) => format!("{h}:{port}"),
                _ => "-".to_owned(),
            };
            let via = p
                .underlying_proxy
                .as_deref()
                .map(|u| format!(" via {u}"))
                .unwrap_or_default();
            println!("  {} = {} ({endpoint}){via}", p.name, p.kind);
        }
    }
    if show_all || matches!(section, Some(ConfigSection::Groups)) {
        println!("[Proxy Group] ({})", view.proxy_groups.len());
        for g in &view.proxy_groups {
            println!(
                "  {} = {:?} ({} static members, {} policy-paths)",
                g.name,
                g.kind,
                g.members.len(),
                g.policy_paths_redacted.len()
            );
        }
    }
    if show_all || matches!(section, Some(ConfigSection::Hosts)) {
        println!("[Host] ({})", view.hosts.len());
        for h in &view.hosts {
            println!("  {} = {:?}", h.host, h.value);
        }
    }
    if show_all || matches!(section, Some(ConfigSection::Rules)) {
        println!(
            "[Rule] ({} compiled, {} base CST slots)",
            view.rules.len(),
            view.total_cst_rules
        );
        for r in &view.rules {
            let src = r.source_module.as_deref().unwrap_or("profile");
            let state = if r.enabled { "on" } else { "off" };
            println!(
                "  [#{} {} {state}] {:?} -> {}",
                r.cst_index, src, r.expr, r.policy
            );
        }
    }
    if show_all || matches!(section, Some(ConfigSection::Modules)) {
        println!("[Modules] ({})", modules.len());
        for m in modules {
            println!(
                "  {} ({}) enabled={} applied={} rules={}",
                m.id, m.name, m.enabled, m.applied, m.rules_added
            );
        }
    }
    Ok(())
}

async fn cmd_dns(action: DnsCommand, socket: &Path, json: bool) -> Result<()> {
    let req = match action {
        DnsCommand::FakeIp { query, limit } => ControlRequest::QueryFakeIp { query, limit },
        DnsCommand::Flush => ControlRequest::FlushDns,
    };
    let resp = rpc_call(socket, req).await?;
    print_response(&resp, json)
}

fn print_top_hosts(resp: &ControlResponse, limit: usize, json: bool) -> Result<()> {
    let conns = match resp {
        ControlResponse::Connections(list) => list,
        ControlResponse::Error { code, message } => {
            bail!("daemon error ({code:?}): {message}")
        }
        other => bail!("unexpected response: {other:?}"),
    };

    let mut agg: HashMap<(String, String, String), (usize, u64, u64)> = HashMap::new();
    for c in conns {
        let proc_name = c.process_name.clone().unwrap_or_else(|| "-".to_owned());
        let key = (c.target_host.clone(), proc_name, c.rule_action.clone());
        let entry = agg.entry(key).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(c.tx_bytes);
        entry.2 = entry.2.saturating_add(c.rx_bytes);
    }

    let mut rows: Vec<(String, String, String, usize, u64, u64)> = agg
        .into_iter()
        .map(|((host, proc_name, policy), (flows, tx, rx))| {
            (host, proc_name, policy, flows, tx, rx)
        })
        .collect();
    rows.sort_by(|a, b| {
        (b.4.saturating_add(b.5))
            .cmp(&(a.4.saturating_add(a.5)))
            .then_with(|| a.0.cmp(&b.0))
    });
    if limit > 0 {
        rows.truncate(limit);
    }

    if json {
        let items: Vec<serde_json::Value> = rows
            .iter()
            .map(|(host, proc_name, policy, flows, tx, rx)| {
                serde_json::json!({
                    "target_host": host,
                    "process_name": proc_name,
                    "rule_action": policy,
                    "flows": flows,
                    "tx_bytes": tx,
                    "rx_bytes": rx,
                    "total_bytes": tx.saturating_add(*rx),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else if rows.is_empty() {
        println!("no matching flows");
    } else {
        for (host, proc_name, policy, flows, tx, rx) in rows {
            println!(
                "{:<36} proc={:<16} policy={:<12} flows={:<4} total={} (tx={} rx={})",
                host,
                proc_name,
                policy,
                flows,
                tx.saturating_add(rx),
                tx,
                rx
            );
        }
    }
    Ok(())
}

fn load_active_surge_modules(surge_cli: &Path) -> Result<Vec<(String, String)>> {
    let list_out = std::process::Command::new(surge_cli)
        .args(["module", "list"])
        .output()
        .with_context(|| format!("failed to execute '{} module list'", surge_cli.display()))?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr);
        bail!(
            "'{} module list' exited with {}: {}",
            surge_cli.display(),
            list_out.status,
            stderr.trim()
        );
    }
    let list_text = String::from_utf8_lossy(&list_out.stdout);
    let enabled_names = parse_surge_cli_module_list(&list_text);
    let mut modules = Vec::with_capacity(enabled_names.len());
    for mod_name in enabled_names {
        let show_out = std::process::Command::new(surge_cli)
            .args(["module", "show", &mod_name])
            .output()
            .with_context(|| {
                format!(
                    "failed to execute '{} module show {}'",
                    surge_cli.display(),
                    mod_name
                )
            })?;
        if !show_out.status.success() {
            let stderr = String::from_utf8_lossy(&show_out.stderr);
            eprintln!(
                "warning: '{} module show {}' failed: {}",
                surge_cli.display(),
                mod_name,
                stderr.trim()
            );
            continue;
        }
        let show_text = String::from_utf8_lossy(&show_out.stdout);
        if let Some(raw_module) = extract_sgmodule_from_surge_cli_show(&show_text) {
            modules.push((mod_name, raw_module));
        }
    }
    Ok(modules)
}

/// Queries `surge-cli policy-group get <group>` for each `select` group name and extracts its
/// active selected policy so imported profiles preserve live manual group choices (for example
/// `Others -> Proxy` instead of falling back to position-0 `Direct`).
fn load_active_surge_selections(
    surge_cli: &Path,
    select_groups: &[String],
) -> BTreeMap<String, String> {
    let mut selections = BTreeMap::new();
    if !surge_cli.is_file() {
        return selections;
    }
    for group in select_groups {
        let Ok(out) = std::process::Command::new(surge_cli)
            .args(["policy-group", "get", group])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(selected) = parse_surge_cli_policy_group_selected(&stdout) {
            selections.insert(group.clone(), selected);
        }
    }
    selections
}

/// Extracts `<member>` from the `Selected: <member>` line of `surge-cli policy-group get` output.
fn parse_surge_cli_policy_group_selected(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Selected:") {
            let candidate = rest.trim();
            if !candidate.is_empty() {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn persist_select_state_offline(
    state_dir: &Path,
    imported: &BTreeMap<String, String>,
) -> Result<()> {
    let path = state_dir.join("select-state.json");
    let mut merged: BTreeMap<String, String> = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    for (k, v) in imported {
        merged.insert(k.clone(), v.clone());
    }
    let bytes = serde_json::to_vec_pretty(&merged)?;
    atomic_write_file(&path, &bytes)
}

/// Parses enabled module names (`[on] <module_name>`) from `surge-cli module list` stdout.
fn parse_surge_cli_module_list(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.len() > 4
            && let Some(prefix) = trimmed.get(..4)
            && prefix.eq_ignore_ascii_case("[on]")
        {
            let name = trimmed[4..].trim();
            if !name.is_empty() {
                out.push(name.to_owned());
            }
        }
    }
    out
}

/// Extracts raw `.sgmodule` content from `surge-cli module show <name>` stdout, skipping the
/// human-readable preamble (`Module:`, `Enabled:`, `Header:`, etc.) and starting at the first
/// `#!` directive or `[Section]` header.
fn extract_sgmodule_from_surge_cli_show(output: &str) -> Option<String> {
    let lines: Vec<&str> = output.lines().collect();
    let start_idx = lines.iter().position(|line| {
        let t = line.trim();
        t.starts_with("#!") || (t.starts_with('[') && t.ends_with(']') && t.len() > 2)
    })?;
    let mut body = lines[start_idx..].join("\n");
    if !body.ends_with('\n') {
        body.push('\n');
    }
    Some(body)
}

fn slugify_ascii_only(raw: &str) -> Option<String> {
    let mut slug = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == '.') && !slug.is_empty() && !prev_dash {
            slug.push(if ch == '_' { '_' } else { '-' });
            prev_dash = true;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches(['-', '_', '.']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(96).collect())
    }
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn slugify_module_id(raw: &str) -> String {
    if let Some(slug) = slugify_ascii_only(raw) {
        return slug;
    }
    if raw.trim().is_empty() {
        return "module".to_owned();
    }
    format!("module-{:08x}", fnv1a32(raw.as_bytes()))
}

fn derive_module_id(meta_name: Option<&str>, fallback_label: &str) -> String {
    if let Some(name) = meta_name
        && let Some(slug) = slugify_ascii_only(name)
    {
        return slug;
    }
    let stem = Path::new(fallback_label)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback_label);
    if let Some(slug) = slugify_ascii_only(stem) {
        return slug;
    }
    slugify_module_id(meta_name.unwrap_or(fallback_label))
}

fn build_import_surge_json_payload(
    out_path: Option<&Path>,
    converted_conf: &str,
    report: &velum_config_surge::ImportReport,
    installed_modules: &[String],
) -> serde_json::Value {
    // Omit raw `converted_conf` whenever `--out` writes to disk so credentials in the imported
    // profile never print to JSON stdout (`V001`).
    if let Some(dest) = out_path {
        serde_json::json!({
            "out_path": dest,
            "report": report,
            "installed_modules": installed_modules,
        })
    } else {
        serde_json::json!({
            "converted_conf": converted_conf,
            "report": report,
            "installed_modules": installed_modules,
        })
    }
}

fn load_offline_enabled_modules(
    profile_dir: &Path,
    state_dir: &Path,
) -> Vec<(String, String, BTreeMap<String, String>)> {
    let reg_path = state_dir.join("modules.json");
    let Some(records) = std::fs::read(&reg_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|v| {
            v.get("modules")
                .and_then(serde_json::Value::as_array)
                .cloned()
        })
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in records {
        let enabled = item
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !enabled {
            continue;
        }
        let Some(id) = item.get("id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let safe_id = !id.is_empty()
            && !id.starts_with('.')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !safe_id {
            continue;
        }
        let mod_path = profile_dir.join("modules").join(format!("{id}.sgmodule"));
        let Ok(content) = std::fs::read_to_string(&mod_path) else {
            continue;
        };
        let mut args = BTreeMap::new();
        if let Some(obj) = item.get("arguments").and_then(serde_json::Value::as_object) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    args.insert(k.clone(), s.to_owned());
                }
            }
        }
        out.push((id.to_owned(), content, args));
    }
    out
}

fn install_runtime_modules_offline(
    profile_dir: &Path,
    state_dir: &Path,
    module_sources: &[(String, String)],
) -> Result<Vec<String>> {
    let modules_dir = profile_dir.join("modules");
    let reg_path = state_dir.join("modules.json");
    let mut records: Vec<serde_json::Value> = std::fs::read(&reg_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|v| {
            v.get("modules")
                .and_then(serde_json::Value::as_array)
                .cloned()
        })
        .unwrap_or_default();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut installed = Vec::with_capacity(module_sources.len());
    let mut used_in_batch = std::collections::HashSet::new();

    for (label, content) in module_sources {
        let meta = parse_sgmodule_meta(content);
        let candidate = derive_module_id(meta.name.as_deref(), label);
        let mut slug = candidate.clone();
        let mut suffix = 2usize;
        while !used_in_batch.insert(slug.clone()) {
            slug = format!("{candidate}-{suffix}");
            suffix += 1;
        }
        let mod_path = modules_dir.join(format!("{slug}.sgmodule"));
        atomic_write_file(&mod_path, content.as_bytes())?;

        let display_name = meta.name.unwrap_or_else(|| label.clone());
        let entry = serde_json::json!({
            "id": slug,
            "name": display_name,
            "description": meta.description,
            "enabled": true,
            "source_url": serde_json::Value::Null,
            "arguments": {},
            "updated_unix_secs": now,
        });
        if let Some(existing) = records.iter_mut().find(|item| {
            item.get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| id == slug)
        }) {
            *existing = entry;
        } else {
            records.push(entry);
        }
        installed.push(slug);
    }

    let payload = serde_json::json!({ "modules": records });
    let bytes = serde_json::to_vec_pretty(&payload)?;
    atomic_write_file(&reg_path, &bytes)?;
    Ok(installed)
}

fn cmd_tg_link_offline(
    profile_path: &Path,
    regenerate: bool,
    cover_domain: Option<&str>,
    json: bool,
) -> Result<()> {
    let raw = std::fs::read_to_string(profile_path)
        .with_context(|| format!("failed to read profile '{}'", profile_path.display()))?;
    let mut doc = ProfileDocument::parse(&raw)
        .map_err(|err| anyhow!("failed to parse '{}': {err}", profile_path.display()))?;
    let mut compiled = doc
        .compile()
        .map_err(|err| anyhow!("failed to compile '{}': {err}", profile_path.display()))?;

    if regenerate {
        let key_16 = csprng_16_bytes()?;
        let domain = cover_domain
            .map(str::to_owned)
            .or_else(|| {
                compiled
                    .general
                    .mtproto_secret
                    .as_ref()
                    .and_then(|s| s.cover_domain().map(str::to_owned))
            })
            .unwrap_or_else(|| DEFAULT_COVER_DOMAIN.to_owned());
        let new_secret = MtProtoSecret::from_ee_parts(key_16, &domain)
            .map_err(|err| anyhow!("failed to construct ee secret: {err}"))?;
        let hex = new_secret.to_hex();
        doc.set_general_key("mtproto-secret", &hex);
        atomic_write_file(profile_path, doc.to_string().as_bytes())?;
        compiled = doc
            .compile()
            .map_err(|err| anyhow!("failed to recompile '{}': {err}", profile_path.display()))?;
    }

    let listen = compiled.general.mtproto_listen.ok_or_else(|| {
        anyhow!(
            "profile '{}' does not configure mtproto-listen in [General]",
            profile_path.display()
        )
    })?;
    let secret = compiled.general.mtproto_secret.as_ref().ok_or_else(|| {
        anyhow!(
            "profile '{}' does not configure mtproto-secret in [General] (use --regenerate to create one)",
            profile_path.display()
        )
    })?;
    let lan_ip = velum_platform_apple::detect_primary_physical_interface().and_then(|iface| {
        iface
            .ipv4
            .map(IpAddr::V4)
            .or_else(|| iface.ipv6.map(IpAddr::V6))
    });
    let links = tg_proxy_links(listen, secret, lan_ip, compiled.general.allow_wifi_access);

    if json {
        let payload = serde_json::json!({
            "listen": listen.to_string(),
            "cover_domain": secret.cover_domain(),
            "links": links,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        for link in &links {
            println!("{link}");
        }
    }
    Ok(())
}

async fn cmd_doctor(socket: &Path, helper_admin: &Path, json: bool) -> Result<()> {
    match rpc_call(socket, ControlRequest::Doctor).await {
        Ok(ControlResponse::Doctor(report)) => print_doctor_report(&report, json),
        Ok(other) => print_response(&other, json),
        Err(err) => {
            let report = build_offline_doctor_report(socket, helper_admin, &err.to_string()).await;
            print_doctor_report(&report, json)
        }
    }
}

async fn build_offline_doctor_report(
    socket: &Path,
    helper_admin: &Path,
    connect_err: &str,
) -> DoctorReport {
    let mut checks = vec![DoctorCheck {
        id: "daemon".to_owned(),
        status: DoctorCheckStatus::Fail,
        summary: format!(
            "velumd is unreachable at '{}' ({connect_err})",
            socket.display()
        ),
    }];

    let lockdown_state = match HelperAdminClient::connect(helper_admin).await {
        Ok(mut admin) => match admin.get_status().await {
            Ok(AdminHelperResponse::Status {
                mode,
                pf_anchor_loaded,
                engine_connected,
            }) => {
                let state_str = format_helper_lockdown_mode(&mode);
                let check = match mode {
                    LockdownModeState::LockdownHold | LockdownModeState::ArmedLockdown { .. } => {
                        DoctorCheck {
                            id: "lockdown".to_owned(),
                            status: DoctorCheckStatus::Fail,
                            summary: format!(
                                "velum-helper reports {state_str} (pf_anchor_loaded={pf_anchor_loaded}, engine_connected={engine_connected}) while velumd is offline; run 'velumctl lockdown off' to disarm fail-closed lockdown and restore network access"
                            ),
                        }
                    }
                    LockdownModeState::CaptivePortalBypass { remaining_secs } => DoctorCheck {
                        id: "lockdown".to_owned(),
                        status: DoctorCheckStatus::Warn,
                        summary: format!(
                            "velum-helper reports captive_portal_bypass ({remaining_secs}s remaining, pf_anchor_loaded={pf_anchor_loaded}, engine_connected={engine_connected})"
                        ),
                    },
                    LockdownModeState::ArmedFailOpen => DoctorCheck {
                        id: "lockdown".to_owned(),
                        status: DoctorCheckStatus::Warn,
                        summary: format!(
                            "velum-helper reports armed_fail_open (pf_anchor_loaded={pf_anchor_loaded}, engine_connected={engine_connected}); run 'velumctl lockdown off' if DNS guard cleanup is needed"
                        ),
                    },
                    LockdownModeState::Disarmed => DoctorCheck {
                        id: "lockdown".to_owned(),
                        status: DoctorCheckStatus::Pass,
                        summary: format!(
                            "velum-helper reports disarmed (pf_anchor_loaded={pf_anchor_loaded}, engine_connected={engine_connected})"
                        ),
                    },
                };
                checks.push(check);
                Some(state_str)
            }
            Ok(other) => {
                checks.push(DoctorCheck {
                    id: "lockdown".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    summary: format!("unexpected velum-helper admin response: {other:?}"),
                });
                None
            }
            Err(helper_err) => {
                checks.push(DoctorCheck {
                    id: "lockdown".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    summary: format!(
                        "velum-helper admin status query failed on '{}': {helper_err}",
                        helper_admin.display()
                    ),
                });
                None
            }
        },
        Err(_) => {
            checks.push(DoctorCheck {
                id: "lockdown".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary: format!(
                    "velum-helper admin socket '{}' is unreachable; lockdown state unknown",
                    helper_admin.display()
                ),
            });
            None
        }
    };

    DoctorReport {
        overall_status: DoctorOverallStatus::Unhealthy,
        daemon_online: false,
        version: None,
        uptime_secs: None,
        active_profile: None,
        profile_dir: None,
        outbound_mode: None,
        effective_log_level: None,
        last_reload_error: None,
        primary_interface: None,
        network_generation: None,
        enhanced_mode: None,
        utun_name: None,
        utun_mtu: None,
        system_proxy: None,
        lockdown_state,
        ipv6_underlay: None,
        ipv6_vif: None,
        fake_ip_allocated: None,
        fake_ip_capacity: None,
        tier1_dns_servers: Vec::new(),
        tier2_dns_configured: None,
        tier2_dns_policy: None,
        last_dns_rtt_ms: None,
        policy_groups: Vec::new(),
        resources_total: 0,
        resources_cached: 0,
        resources_missing: 0,
        geoip_loaded: false,
        enabled_modules: 0,
        recent_warn_count: 0,
        recent_error_count: 0,
        recent_alerts: Vec::new(),
        checks,
    }
}

fn format_helper_lockdown_mode(mode: &LockdownModeState) -> String {
    match mode {
        LockdownModeState::Disarmed => "disarmed".to_owned(),
        LockdownModeState::ArmedLockdown { .. } => "armed_lockdown".to_owned(),
        LockdownModeState::LockdownHold => "lockdown_hold".to_owned(),
        LockdownModeState::ArmedFailOpen => "armed_fail_open".to_owned(),
        LockdownModeState::CaptivePortalBypass { remaining_secs } => {
            format!("captive_portal_bypass ({remaining_secs}s)")
        }
    }
}

fn print_doctor_report(report: &DoctorReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    let badge = match report.overall_status {
        DoctorOverallStatus::Healthy => "[HEALTHY]",
        DoctorOverallStatus::Degraded => "[DEGRADED]",
        DoctorOverallStatus::Unhealthy => "[UNHEALTHY]",
    };
    println!(
        "{badge} Velum Doctor (daemon_online={})",
        report.daemon_online
    );

    if report.daemon_online {
        println!("\nDaemon:");
        println!(
            "  version={} | uptime={}s | profile={} | mode={} | log_level={}",
            report.version.as_deref().unwrap_or("-"),
            report.uptime_secs.unwrap_or(0),
            report.active_profile.as_deref().unwrap_or("-"),
            report.outbound_mode.as_deref().unwrap_or("-"),
            report.effective_log_level.as_deref().unwrap_or("-"),
        );
        if let Some(dir) = &report.profile_dir {
            println!("  profile_dir={dir}");
        }
        if let Some(err) = &report.last_reload_error {
            println!("  last_reload_error={err}");
        }

        println!("\nNetwork & Lockdown:");
        println!(
            "  primary_interface={} (gen={}) | enhanced_mode={} | utun={} (mtu={}) | system_proxy={} | lockdown={}",
            report.primary_interface.as_deref().unwrap_or("-"),
            report.network_generation.unwrap_or(0),
            report.enhanced_mode.unwrap_or(false),
            report.utun_name.as_deref().unwrap_or("-"),
            report
                .utun_mtu
                .map_or_else(|| "-".to_owned(), |m| m.to_string()),
            report.system_proxy.unwrap_or(false),
            report.lockdown_state.as_deref().unwrap_or("-"),
        );
        println!(
            "  ipv6_underlay={} | ipv6_vif={}",
            report.ipv6_underlay.unwrap_or(false),
            report.ipv6_vif.unwrap_or(false),
        );

        println!("\nDNS:");
        println!(
            "  fake_ip={}/{} | Encrypted DNS (Direct)={:?} | Remote Rule DNS configured={} (policy={}) | last_rtt_ms={}",
            report.fake_ip_allocated.unwrap_or(0),
            report.fake_ip_capacity.unwrap_or(0),
            report.tier1_dns_servers,
            report.tier2_dns_configured.unwrap_or(false),
            report.tier2_dns_policy.as_deref().unwrap_or("-"),
            report
                .last_dns_rtt_ms
                .map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
        );

        println!("\nPolicy Groups:");
        if report.policy_groups.is_empty() {
            println!("  (none)");
        } else {
            for grp in &report.policy_groups {
                let lat = grp
                    .latency_ms
                    .map_or_else(|| "-".to_owned(), |ms| format!("{ms}ms"));
                println!(
                    "  {} ({}) selected={} alive={}/{} latency={lat}",
                    grp.name,
                    grp.kind,
                    grp.selected.as_deref().unwrap_or("-"),
                    grp.alive_count,
                    grp.member_count,
                );
            }
        }

        println!("\nResources:");
        println!(
            "  cached={}/{} (missing={}) | geoip_loaded={} | enabled_modules={}",
            report.resources_cached,
            report.resources_total,
            report.resources_missing,
            report.geoip_loaded,
            report.enabled_modules,
        );
    } else if let Some(lockdown) = &report.lockdown_state {
        println!("\nNetwork & Lockdown:");
        println!("  lockdown={lockdown}");
    }

    println!("\nChecks:");
    for check in &report.checks {
        let tag = match check.status {
            DoctorCheckStatus::Pass => "[PASS]",
            DoctorCheckStatus::Warn => "[WARN]",
            DoctorCheckStatus::Fail => "[FAIL]",
        };
        println!("  {tag} {}: {}", check.id, check.summary);
    }

    if report.recent_warn_count > 0
        || report.recent_error_count > 0
        || !report.recent_alerts.is_empty()
    {
        println!(
            "\nRecent Alerts (warnings={}, errors={}):",
            report.recent_warn_count, report.recent_error_count
        );
        for alert in &report.recent_alerts {
            println!("  {alert}");
        }
    }

    Ok(())
}

async fn cmd_lockdown(
    action: LockdownAction,
    socket: &Path,
    helper_admin: &Path,
    json: bool,
) -> Result<()> {
    match action {
        LockdownAction::Status => {
            if let Ok(ControlResponse::Overview(ov)) =
                rpc_call(socket, ControlRequest::GetOverview).await
            {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "source": "velumd",
                            "lockdown_state": ov.lockdown_state,
                            "pf_anchor_active": ov.pf_anchor_active,
                        }))?
                    );
                } else {
                    println!(
                        "lockdown: {:?} (pf anchor active: {})",
                        ov.lockdown_state, ov.pf_anchor_active
                    );
                }
                return Ok(());
            }

            // Fall back directly to `velum-helper` admin socket when `velumd` is unreachable
            // (Plan Section 1.2).
            let mut admin = HelperAdminClient::connect(helper_admin)
                .await
                .with_context(|| {
                    format!(
                        "neither velumd ('{}') nor velum-helper admin ('{}') is reachable",
                        socket.display(),
                        helper_admin.display()
                    )
                })?;
            let status = admin.get_status().await?;
            print_helper_admin_response(&status, json)
        }
        LockdownAction::On => {
            let resp = rpc_call(socket, ControlRequest::SetLockdown { enabled: true }).await?;
            print_response(&resp, json)
        }
        LockdownAction::Off => {
            if let Ok(resp) = rpc_call(socket, ControlRequest::SetLockdown { enabled: false }).await
            {
                return print_response(&resp, json);
            }

            // Emergency direct disarm on `velum-helper` admin socket so the operator can always
            // restore networking even if `velumd` crashed or is crash-looping (Plan Section 1.2).
            let mut admin = HelperAdminClient::connect(helper_admin).await.with_context(|| {
                format!(
                    "velumd unreachable and failed to connect to velum-helper admin socket '{}'",
                    helper_admin.display()
                )
            })?;
            let mode = admin.emergency_disarm_lockdown().await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "source": "velum-helper",
                        "mode": mode,
                    }))?
                );
            } else {
                println!("emergency lockdown disarmed via velum-helper: {mode:?}");
            }
            Ok(())
        }
    }
}

async fn cmd_captive_bypass(
    seconds: u16,
    socket: &Path,
    helper_admin: &Path,
    json: bool,
) -> Result<()> {
    if seconds == 0 || seconds > MAX_CAPTIVE_BYPASS_SECS {
        bail!("captive-bypass --seconds must be in 1..={MAX_CAPTIVE_BYPASS_SECS}");
    }
    if let Ok(resp) = rpc_call(
        socket,
        ControlRequest::TriggerCaptiveBypass {
            duration_secs: seconds,
        },
    )
    .await
    {
        return print_response(&resp, json);
    }

    let mut admin = HelperAdminClient::connect(helper_admin)
        .await
        .with_context(|| {
            format!(
                "failed to trigger captive bypass via velumd or velum-helper admin socket '{}'",
                helper_admin.display()
            )
        })?;
    let mode = admin.captive_portal_bypass(seconds).await?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "source": "velum-helper",
                "mode": mode,
            }))?
        );
    } else {
        println!("captive-portal bypass active for {seconds}s: {mode:?}");
    }
    Ok(())
}

fn print_helper_admin_response(resp: &AdminHelperResponse, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    match resp {
        AdminHelperResponse::Status {
            mode,
            pf_anchor_loaded,
            engine_connected,
        } => {
            println!(
                "lockdown (helper): {mode:?} (pf_anchor_loaded={pf_anchor_loaded}, engine_connected={engine_connected})"
            );
            Ok(())
        }
        AdminHelperResponse::Ok { mode } => {
            println!("helper ok: {mode:?}");
            Ok(())
        }
        AdminHelperResponse::Error { message } => bail!("velum-helper error: {message}"),
    }
}

fn print_response(resp: &ControlResponse, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(resp)?);
        return Ok(());
    }
    match resp {
        ControlResponse::Ok => println!("ok"),
        ControlResponse::Pong { daemon_version } => println!("pong (velumd {daemon_version})"),
        ControlResponse::Overview(ov) => {
            println!(
                "velumd {} | profile={} | mode={} (global={}) | system_proxy={} | enhanced_mode={} | utun={} | primary_interface={} | uptime={}s | up={} B/s | down={} B/s | flows=TCP:{} UDP:{} | lockdown={:?}",
                ov.daemon_version,
                ov.active_profile,
                ov.outbound_mode,
                ov.global_policy.as_deref().unwrap_or("-"),
                ov.system_proxy_enabled,
                ov.enhanced_mode_enabled,
                ov.utun_interface.as_deref().unwrap_or("-"),
                ov.primary_interface.as_deref().unwrap_or("-"),
                ov.uptime_secs,
                ov.upload_bps,
                ov.download_bps,
                ov.active_tcp_flows,
                ov.active_udp_flows,
                ov.lockdown_state,
            );
            if let Some(err) = &ov.last_reload_error {
                println!("[WARN] Last reload error (running previous valid profile): {err}");
            }
        }
        ControlResponse::OutboundModeUpdated {
            mode,
            global_policy,
        } => {
            println!(
                "outbound_mode={} | global_policy={}",
                mode,
                global_policy.as_deref().unwrap_or("-")
            );
        }
        ControlResponse::Policies(pol) => {
            for grp in &pol.groups {
                let selected = grp.selected.as_deref().unwrap_or("-");
                println!(
                    "[Group] {} ({:?}, selected={}) -> {}",
                    grp.name,
                    grp.kind,
                    selected,
                    grp.members
                        .iter()
                        .map(|m| m.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            for proxy in &pol.proxies {
                let via = proxy
                    .underlying_proxy
                    .as_deref()
                    .map(|u| format!(" via {u}"))
                    .unwrap_or_default();
                println!(
                    "[Proxy] {} ({}, udp={}){via}",
                    proxy.name, proxy.kind, proxy.supports_udp
                );
            }
        }
        ControlResponse::LatencyResults(items) => {
            for item in items {
                match (&item.tcp_rtt_ms, &item.udp_rtt_ms, &item.error) {
                    (Some(ms), _, _) => println!("{}: TCP {ms} ms", item.policy),
                    (_, Some(ms), _) => println!("{}: UDP {ms} ms", item.policy),
                    (_, _, Some(err)) => println!("{}: ERROR ({err})", item.policy),
                    _ => println!("{}: no result", item.policy),
                }
            }
        }
        ControlResponse::Connections(conns) => {
            for c in conns {
                let state = if c.active { "ACTIVE" } else { "CLOSED" };
                println!(
                    "#{} [{}] {:?} {}:{} -> {} ({}) chain=[{}] tx={} rx={}",
                    c.flow_id,
                    state,
                    c.protocol,
                    c.target_host,
                    c.target_port,
                    c.rule_action,
                    c.rule_summary,
                    c.outbound_chain.join(" -> "),
                    c.tx_bytes,
                    c.rx_bytes,
                );
            }
        }
        ControlResponse::Killed { count } => println!("terminated {count} flow(s)"),
        ControlResponse::Profiles(list) => {
            for p in list {
                let mark = if p.active { "*" } else { " " };
                println!(
                    "{mark} {} ({} proxies, {} rules)",
                    p.name, p.proxy_count, p.rule_count
                );
            }
        }
        ControlResponse::RawProfile { content, .. } => print!("{content}"),
        ControlResponse::CompiledProfile(view) => {
            println!(
                "profile compiled: {} proxies, {} groups, {} rules ({} warnings)",
                view.proxies.len(),
                view.proxy_groups.len(),
                view.rules.len(),
                view.warnings.len()
            );
        }
        ControlResponse::TelegramLinks(tg) => {
            for link in &tg.links {
                println!("{link}");
            }
            if tg.links.is_empty() {
                println!("no Telegram MTProto listener configured");
            }
        }
        ControlResponse::SurgeImportPreview(prev) => print!("{}", prev.converted_conf),
        ControlResponse::SurgeImportApplied {
            profile_name,
            report,
        } => {
            println!(
                "imported profile '{profile_name}' ({} bauta proxies converted)",
                report.converted_proxies.len()
            );
        }
        ControlResponse::ProfileSanitized {
            profile_name,
            summary,
        } => {
            println!(
                "cleaned profile '{profile_name}': removed {} sections, {} general keys, {} proxies, {} groups, {} rules; pruned {} dead group members",
                summary.removed_sections.len(),
                summary.removed_general_keys.len(),
                summary.removed_proxies.len(),
                summary.removed_groups.len(),
                summary.removed_rules,
                summary.pruned_group_members,
            );
        }
        ControlResponse::DetachedConfigs(items) => {
            if items.is_empty() {
                println!("no detached .dconf files found");
            } else {
                for item in items {
                    let marker = if item.referenced_by_active {
                        "referenced"
                    } else {
                        "unreferenced"
                    };
                    println!("{:<32} {:>8} B  [{marker}]", item.filename, item.size_bytes);
                }
            }
        }
        ControlResponse::DetachedConfig { content, .. } => print!("{content}"),
        ControlResponse::ExternalResources(list) => {
            for r in list {
                println!(
                    "{} ({:?}): {} entries [{}]",
                    r.name, r.kind, r.entry_count, r.url_redacted
                );
            }
        }
        ControlResponse::Modules { modules } => {
            for m in modules {
                let state = if m.enabled {
                    if m.applied { "on" } else { "skipped" }
                } else {
                    "off"
                };
                println!(
                    "[{state}] {} ({}) | general={} hosts={} rules={}",
                    m.id, m.name, m.general_keys_applied, m.hosts_added, m.rules_added
                );
            }
        }
        ControlResponse::ModuleInstalled { module } => {
            println!(
                "installed module '{}' ({}, enabled={}, applied={})",
                module.id, module.name, module.enabled, module.applied
            );
        }
        ControlResponse::ModuleContent { content, .. } => {
            print!("{content}");
            if !content.ends_with('\n') {
                println!();
            }
        }
        ControlResponse::TempRules { rules } => {
            if rules.is_empty() {
                println!("no active ephemeral temp rules");
            } else {
                for (idx, line) in rules.iter().enumerate() {
                    println!("[{idx}] {line}");
                }
            }
        }
        ControlResponse::RuleExplain(rep) => {
            println!(
                "target={}:{} ({:?}) | winner={} [{} #{} line {}] -> {} | chain=[{}] | tier2_dns={} | ips={:?} | eval={}us",
                rep.host,
                rep.port,
                rep.protocol,
                rep.winning_summary,
                rep.winning_source,
                rep.winning_index,
                rep.winning_line,
                rep.winning_action,
                rep.outbound_chain.join(" -> "),
                rep.tier2_dns_ran,
                rep.resolved_ips,
                rep.eval_micros,
            );
            for step in &rep.skipped {
                println!(
                    "  skip [{} #{} line {}] {} -> {}",
                    step.source, step.index, step.line, step.summary, step.reason
                );
            }
        }
        ControlResponse::RuleStats { stats } => {
            for row in stats {
                println!(
                    "{:>8}  [{} #{} line {}] {} -> {}",
                    row.hits, row.source, row.index, row.line, row.summary, row.action
                );
            }
        }
        ControlResponse::ConfigDiff(diff) => {
            println!(
                "profile={} | active_modules={:?} | temp_rules={} | overlays={}",
                diff.profile_name,
                diff.active_modules,
                diff.temp_rule_count,
                diff.overlays.len()
            );
            for item in &diff.overlays {
                println!("  + [{} / {}] {}", item.source, item.kind, item.detail);
            }
        }
        ControlResponse::FakeIpEntries { entries } => {
            if entries.is_empty() {
                println!("no matching Fake-IP entries");
            } else {
                for e in entries {
                    println!("{:<18} {}", e.ip, e.domain);
                }
            }
        }
        ControlResponse::DnsFlushed {
            cleared_fake_ip_entries,
        } => {
            println!(
                "flushed DNS ephemeral state ({cleared_fake_ip_entries} Fake-IP entries cleared)"
            );
        }
        ControlResponse::HttpProbe(rep) => {
            let status = rep
                .status_line
                .as_deref()
                .or(rep.error.as_deref())
                .unwrap_or("-");
            println!(
                "{} {} | policy={} chain=[{}] | tcp={:?}ms tls={:?}ms ttfb={:?}ms total={}ms | alpn={:?} | {}",
                rep.method,
                rep.url_redacted,
                rep.resolved_policy,
                rep.outbound_chain.join(" -> "),
                rep.tcp_connect_ms,
                rep.tls_handshake_ms,
                rep.ttfb_ms,
                rep.total_ms,
                rep.alpn,
                status,
            );
        }
        ControlResponse::DryRunRule(res) => {
            println!(
                "action={} | rule={} (line {}) | chain=[{}] | eval={}us",
                res.action,
                res.rule_summary,
                res.rule_line,
                res.outbound_chain.join(" -> "),
                res.eval_micros
            );
        }
        ControlResponse::DnsProbe(res) => {
            println!(
                "{} {}: fake_ip={} | Encrypted DNS (Direct)={:?} ({:?}ms, err={:?}) | Remote Rule DNS={:?} ({:?}ms, err={:?})",
                res.domain,
                res.record_type,
                res.fake_ip.as_deref().unwrap_or("-"),
                res.tier1_ips,
                res.tier1_rtt_ms,
                res.tier1_error,
                res.tier2_ips,
                res.tier2_rtt_ms,
                res.tier2_error,
            );
        }
        ControlResponse::Logs(entries) => {
            for entry in entries {
                println!(
                    "#{} [{:?}] {}: {}",
                    entry.seq, entry.level, entry.subsystem, entry.message
                );
            }
        }
        ControlResponse::DiagnosticsBundle(bundle) => {
            println!("{}", serde_json::to_string_pretty(bundle)?);
        }
        ControlResponse::Doctor(report) => {
            print_doctor_report(report, false)?;
        }
        ControlResponse::DaemonSettings(s) => {
            println!(
                "profile_dir={} | active_profile={} | auto_reload={} | log_level={} (override={:?}) | geoip_url={} | geoip_installed={}",
                s.profile_dir,
                s.active_profile,
                s.auto_reload_profile,
                s.effective_log_level.as_str(),
                s.log_level_override,
                velum_control::redact_url_token(&s.effective_geoip_url),
                s.geoip_installed,
            );
        }
        ControlResponse::GeoIpLookup(view) => {
            println!(
                "ip={} | country={} | asn={} | org={} | db_loaded={}",
                view.ip,
                view.country.as_deref().unwrap_or("-"),
                view.asn
                    .map(|n| format!("AS{n}"))
                    .unwrap_or_else(|| "-".to_owned()),
                view.as_org.as_deref().unwrap_or("-"),
                view.database_loaded,
            );
        }
        ControlResponse::AvoidedPolicies { policies } => {
            if policies.is_empty() {
                println!("No avoided policies.");
            } else {
                for p in policies {
                    println!("{p}");
                }
            }
        }
        ControlResponse::SmartDecisions { entries } => {
            if entries.is_empty() {
                println!("No recent smart group decisions.");
            } else {
                for e in entries {
                    println!(
                        "{} | group={} | host={} | {} -> {} | reason={} | ewma={}ms",
                        e.timestamp_unix_ms,
                        e.group,
                        e.target_host,
                        e.previous_policy.as_deref().unwrap_or("-"),
                        e.chosen_policy,
                        e.reason,
                        e.chosen_ewma_ms
                            .map(|m| m.to_string())
                            .unwrap_or_else(|| "-".to_owned()),
                    );
                }
            }
        }
        ControlResponse::PolicyDiagnostics(rep) => {
            println!(
                "policy={} | chain={} | external_ip={} ({}/{}/{}) | http_rtt={}ms | nat={:?} | mapped={} | stun_rtt={}ms",
                rep.policy,
                rep.outbound_chain.join(" -> "),
                rep.external_ip.as_deref().unwrap_or("-"),
                rep.external_country.as_deref().unwrap_or("-"),
                rep.external_asn
                    .map(|n| format!("AS{n}"))
                    .unwrap_or_else(|| "-".to_owned()),
                rep.external_as_org.as_deref().unwrap_or("-"),
                rep.http_rtt_ms
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "-".to_owned()),
                rep.stun_nat_type,
                rep.stun_mapped_addr.as_deref().unwrap_or("-"),
                rep.stun_rtt_ms
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "-".to_owned()),
            );
        }
        ControlResponse::PcapStatus(st) => {
            println!(
                "active={} | packets={}/{} | bytes={}/{} | file={} | stop_reason={}",
                st.active,
                st.packets_written,
                st.max_packets,
                st.bytes_written,
                st.max_bytes,
                st.file_path.as_deref().unwrap_or("-"),
                st.stop_reason.as_deref().unwrap_or("-"),
            );
        }
        ControlResponse::EnginePerformance(perf) => {
            println!(
                "uptime={}s | phys_footprint={} | rss={} | flows={}/{}/{} (tcp/udp/closed) | fake_ip={}/{} | dns_cache={} | rules={}(+{}) | avoided={} | smart_decisions={} | logs={}",
                perf.uptime_secs,
                perf.phys_footprint_bytes
                    .map(|b| format!("{b} B"))
                    .unwrap_or_else(|| "-".to_owned()),
                perf.resident_size_bytes
                    .map(|b| format!("{b} B"))
                    .unwrap_or_else(|| "-".to_owned()),
                perf.active_tcp_flows,
                perf.active_udp_flows,
                perf.retained_closed_flows,
                perf.fake_ip_allocated,
                perf.fake_ip_capacity,
                perf.dns_cache_entries,
                perf.compiled_rules,
                perf.temp_rules,
                perf.avoided_policies,
                perf.smart_decision_entries,
                perf.retained_logs,
            );
        }
        ControlResponse::TrafficStats(report) => {
            let active = match report.period {
                TrafficStatPeriod::Today => &report.today_summary,
                TrafficStatPeriod::ThisMonth => &report.this_month_summary,
                TrafficStatPeriod::LastMonth => &report.last_month_summary,
            };
            println!(
                "traffic-stats ({:?}, {}): direct_tx={} direct_rx={} proxy_tx={} proxy_rx={} requests={}",
                report.period,
                active.label,
                active.direct_tx,
                active.direct_rx,
                active.proxy_tx,
                active.proxy_rx,
                active.requests,
            );
            println!(
                "  summaries: today={} (total={}) this_month={} (total={}) last_month={} (total={})",
                report.today_summary.label,
                report
                    .today_summary
                    .direct_tx
                    .saturating_add(report.today_summary.direct_rx)
                    .saturating_add(report.today_summary.proxy_tx)
                    .saturating_add(report.today_summary.proxy_rx),
                report.this_month_summary.label,
                report
                    .this_month_summary
                    .direct_tx
                    .saturating_add(report.this_month_summary.direct_rx)
                    .saturating_add(report.this_month_summary.proxy_tx)
                    .saturating_add(report.this_month_summary.proxy_rx),
                report.last_month_summary.label,
                report
                    .last_month_summary
                    .direct_tx
                    .saturating_add(report.last_month_summary.direct_rx)
                    .saturating_add(report.last_month_summary.proxy_tx)
                    .saturating_add(report.last_month_summary.proxy_rx),
            );
            if !report.by_policy.is_empty() {
                println!("  top policies:");
                for row in report.by_policy.iter().take(10) {
                    println!(
                        "    {:<24} tx={} rx={} reqs={}",
                        row.name, row.tx_bytes, row.rx_bytes, row.requests
                    );
                }
            }
            if !report.by_process.is_empty() {
                println!("  top processes:");
                for row in report.by_process.iter().take(10) {
                    println!(
                        "    {:<24} tx={} rx={} reqs={}",
                        row.name, row.tx_bytes, row.rx_bytes, row.requests
                    );
                }
            }
            if !report.by_host.is_empty() {
                println!("  top hosts:");
                for row in report.by_host.iter().take(10) {
                    println!(
                        "    {:<32} tx={} rx={} reqs={}",
                        row.name, row.tx_bytes, row.rx_bytes, row.requests
                    );
                }
            }
        }
        ControlResponse::Error { code, message } => {
            bail!("daemon error ({code:?}): {message}")
        }
    }
    Ok(())
}

fn csprng_16_bytes() -> Result<[u8; 16]> {
    let mut file = std::fs::File::open("/dev/urandom")
        .context("failed to open /dev/urandom for CSPRNG key generation")?;
    let mut buf = [0u8; 16];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn atomic_write_file(dest: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_existed = parent.exists();
    if !parent_existed {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .with_context(|| format!("failed to create directory '{}'", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).with_context(
                || {
                    format!(
                        "failed to set 0o700 permissions on directory '{}'",
                        parent.display()
                    )
                },
            )?;
        }
    }
    let stem = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output.conf");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()));

    let res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dest)?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to write '{}'", dest.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_surge_cli_module_list_extracts_only_enabled_modules() {
        let out = "\
[on] DNS Booster
[off] Disabled Script
  [ON]   AdBlock Rules
not a module line
[on]
";
        assert_eq!(
            parse_surge_cli_module_list(out),
            vec!["DNS Booster".to_owned(), "AdBlock Rules".to_owned()]
        );
    }

    #[test]
    fn extract_sgmodule_from_surge_cli_show_skips_human_preamble() {
        let show_with_meta = "\
Module: DNS Booster
Enabled: true
Header:
  name: DNS Booster
#!name=DNS Booster
#!system=mac
[General]
skip-proxy = %APPEND% *.corp.local
[Rule]
DOMAIN,ads.example.com,REJECT
";
        let extracted =
            extract_sgmodule_from_surge_cli_show(show_with_meta).expect("extracted meta");
        assert!(extracted.starts_with("#!name=DNS Booster\n"));
        assert!(extracted.contains("DOMAIN,ads.example.com,REJECT"));
        assert!(!extracted.contains("Enabled: true"));

        let show_section_only = "\
Module: Plain Host
Enabled: true
[Host]
app.local = 127.0.0.1
";
        let extracted2 =
            extract_sgmodule_from_surge_cli_show(show_section_only).expect("extracted section");
        assert!(extracted2.starts_with("[Host]\n"));
        assert!(extract_sgmodule_from_surge_cli_show("Module: Empty\nEnabled: true\n").is_none());
    }

    #[test]
    fn offline_runtime_module_install_writes_sgmodule_and_registry() {
        let dir = std::env::temp_dir().join(format!(
            "velumctl-mod-test-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let profile_dir = dir.join("profiles");
        let state_dir = dir.join("state");
        let installed = install_runtime_modules_offline(
            &profile_dir,
            &state_dir,
            &[(
                "My Mod".to_owned(),
                "#!name=My Overlay\n#!desc=Sample\n[Rule]\nDOMAIN,a.example.com,REJECT\n"
                    .to_owned(),
            )],
        )
        .expect("install offline");
        assert_eq!(installed, vec!["my-overlay".to_owned()]);
        assert!(profile_dir.join("modules/my-overlay.sgmodule").is_file());
        let reg_text =
            std::fs::read_to_string(state_dir.join("modules.json")).expect("read modules.json");
        assert!(reg_text.contains("\"id\": \"my-overlay\""));
        assert!(reg_text.contains("\"enabled\": true"));

        let loaded = load_offline_enabled_modules(&profile_dir, &state_dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, "my-overlay");

        let dummy_report = velum_config_surge::ImportReport::default();
        let disk_json = build_import_surge_json_payload(
            Some(Path::new("/tmp/default.conf")),
            "SECRET_CONF_BODY",
            &dummy_report,
            &installed,
        );
        assert!(disk_json.get("converted_conf").is_none());
        assert_eq!(
            disk_json
                .get("out_path")
                .and_then(serde_json::Value::as_str),
            Some("/tmp/default.conf")
        );
        let stdout_json =
            build_import_surge_json_payload(None, "PUBLIC_SAMPLE", &dummy_report, &installed);
        assert_eq!(
            stdout_json
                .get("converted_conf")
                .and_then(serde_json::Value::as_str),
            Some("PUBLIC_SAMPLE")
        );

        let retired_conf = "[Proxy]\n\
            LiveA = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
            [Proxy Group]\n\
            Media = select, LiveA, RetiredGroup\n";
        let mut compiled = ProfileDocument::parse(retired_conf)
            .expect("parse")
            .compile()
            .expect("compile");
        validate_offline_chains_and_groups(&mut compiled).expect("undefined group member warns");
        assert!(compiled.warnings.iter().any(|w| {
            w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("RetiredGroup")
        }));

        let bad_underlying = "[Proxy]\n\
            Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret, underlying-proxy=MissingRelay\n";
        let mut bad_compiled = ProfileDocument::parse(bad_underlying)
            .expect("parse")
            .compile()
            .expect("compile");
        assert!(validate_offline_chains_and_groups(&mut bad_compiled).is_err());

        let pg_out = "Others (Manual Selection Group)\n  Selected: Proxy Group\n  Options:\n    Direct\n    Proxy Group\n";
        assert_eq!(
            parse_surge_cli_policy_group_selected(pg_out),
            Some("Proxy Group".to_owned())
        );
        persist_select_state_offline(
            &state_dir,
            &BTreeMap::from([("Others".to_owned(), "Proxy Group".to_owned())]),
        )
        .expect("persist select-state.json");
        let sel_text = std::fs::read_to_string(state_dir.join("select-state.json"))
            .expect("read select-state.json");
        assert!(sel_text.contains("\"Others\": \"Proxy Group\""));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn offline_doctor_report_surfaces_lockdown_hold_and_json_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "velumctl-doctor-test-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let missing_daemon_sock = dir.join("missing-velumd.sock");
        let helper_admin_sock = dir.join("helper-admin.sock");

        // 1. Both daemon and helper sockets missing: still returns a valid structured report.
        let both_missing = build_offline_doctor_report(
            &missing_daemon_sock,
            &helper_admin_sock,
            "connection refused",
        )
        .await;
        assert!(!both_missing.daemon_online);
        assert_eq!(both_missing.overall_status, DoctorOverallStatus::Unhealthy);
        assert!(both_missing.lockdown_state.is_none());
        let json_str = serde_json::to_string(&both_missing).expect("serialize offline doctor");
        let parsed: DoctorReport =
            serde_json::from_str(&json_str).expect("deserialize offline doctor");
        assert_eq!(parsed, both_missing);

        // 2. Daemon down while a mock `velum-helper` admin listener reports `LockdownHold`:
        // doctor must surface `lockdown_hold` and instruct `velumctl lockdown off`.
        let listener =
            tokio::net::UnixListener::bind(&helper_admin_sock).expect("bind mock helper admin");
        let server_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (req_bytes, _) = velum_platform_apple::recv_frame_with_optional_fd(&stream)
                    .await
                    .expect("recv admin req");
                let _req: velum_platform_apple::AdminHelperRequest =
                    serde_json::from_slice(&req_bytes).expect("parse admin req");
                let resp = AdminHelperResponse::Status {
                    mode: LockdownModeState::LockdownHold,
                    pf_anchor_loaded: true,
                    engine_connected: false,
                };
                let resp_bytes = serde_json::to_vec(&resp).expect("serialize admin resp");
                velum_platform_apple::send_frame_with_optional_fd(&stream, &resp_bytes, None)
                    .await
                    .expect("send admin resp");
            }
        });

        let hold_report = build_offline_doctor_report(
            &missing_daemon_sock,
            &helper_admin_sock,
            "connection refused",
        )
        .await;
        let _ = server_task.await;
        assert!(!hold_report.daemon_online);
        assert_eq!(hold_report.overall_status, DoctorOverallStatus::Unhealthy);
        assert_eq!(hold_report.lockdown_state.as_deref(), Some("lockdown_hold"));
        assert!(hold_report.checks.iter().any(|c| {
            c.id == "lockdown"
                && c.status == DoctorCheckStatus::Fail
                && c.summary.contains("velumctl lockdown off")
        }));

        // Verify clap parses `velumctl --json doctor` cleanly with no positional arguments.
        let parsed_cli = Cli::try_parse_from([
            "velumctl",
            "--json",
            "--socket",
            "/tmp/test-velumd.sock",
            "--helper-admin-socket",
            "/tmp/test-helper-admin.sock",
            "doctor",
        ])
        .expect("parse velumctl doctor");
        assert!(parsed_cli.json);
        assert!(matches!(parsed_cli.command, Command::Doctor));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clap_parses_v009_cli_subcommands() {
        let geoip = Cli::try_parse_from(["velumctl", "--json", "geoip", "198.51.100.1"])
            .expect("parse geoip");
        assert!(geoip.json);
        assert!(matches!(geoip.command, Command::Geoip { ref ip } if ip == "198.51.100.1"));

        let avoid_add = Cli::try_parse_from(["velumctl", "policy", "avoid", "add", "EdgeHK"])
            .expect("parse policy avoid add");
        assert!(matches!(
            avoid_add.command,
            Command::Policy {
                action: PolicyCommand::Avoid {
                    action: PolicyAvoidCommand::Add { ref policy }
                }
            } if policy == "EdgeHK"
        ));

        let decisions = Cli::try_parse_from([
            "velumctl",
            "policy",
            "decisions",
            "--group",
            "SMART",
            "--limit",
            "25",
        ])
        .expect("parse policy decisions");
        assert!(matches!(
            decisions.command,
            Command::Policy {
                action: PolicyCommand::Decisions {
                    group: Some(ref g),
                    limit: 25
                }
            } if g == "SMART"
        ));

        let diagnose = Cli::try_parse_from([
            "velumctl",
            "policy",
            "diagnose",
            "DIRECT",
            "--trace-url",
            "http://127.0.0.1:8080/trace",
            "--stun-server",
            "127.0.0.1:3478",
        ])
        .expect("parse policy diagnose");
        assert!(matches!(
            diagnose.command,
            Command::Policy {
                action: PolicyCommand::Diagnose {
                    ref policy,
                    trace_url: Some(_),
                    stun_server: Some(_),
                }
            } if policy == "DIRECT"
        ));

        let pcap = Cli::try_parse_from([
            "velumctl",
            "pcap",
            "start",
            "--max-bytes",
            "4096",
            "--max-packets",
            "100",
            "--seconds",
            "15",
        ])
        .expect("parse pcap start");
        assert!(matches!(
            pcap.command,
            Command::Pcap {
                action: PcapCommand::Start {
                    max_bytes: Some(4096),
                    max_packets: Some(100),
                    seconds: Some(15),
                }
            }
        ));

        let perf = Cli::try_parse_from(["velumctl", "performance"]).expect("parse performance");
        assert!(matches!(perf.command, Command::Performance));

        let stats_default =
            Cli::try_parse_from(["velumctl", "traffic-stats"]).expect("parse traffic-stats");
        assert!(matches!(
            stats_default.command,
            Command::TrafficStats {
                action: TrafficStatsAction::Today
            }
        ));
        let stats_reset = Cli::try_parse_from(["velumctl", "traffic-stats", "reset"])
            .expect("parse traffic-stats reset");
        assert!(matches!(
            stats_reset.command,
            Command::TrafficStats {
                action: TrafficStatsAction::Reset
            }
        ));
        let mod_args = Cli::try_parse_from([
            "velumctl",
            "module",
            "args",
            "dns-boost",
            "DNS=223.5.5.5",
            "MODE=fast",
        ])
        .expect("parse module args");
        assert!(matches!(
            mod_args.command,
            Command::Module {
                action: ModuleCommand::Args {
                    ref id,
                    ref pairs,
                    clear: false,
                }
            } if id == "dns-boost" && pairs.len() == 2
        ));

        let clean_default =
            Cli::try_parse_from(["velumctl", "profile", "clean"]).expect("parse profile clean");
        assert!(matches!(
            clean_default.command,
            Command::Profile {
                action: ProfileCommand::Clean { name: None }
            }
        ));
        let clean_named = Cli::try_parse_from(["velumctl", "profile", "clean", "work"])
            .expect("parse profile clean named");
        assert!(matches!(
            clean_named.command,
            Command::Profile {
                action: ProfileCommand::Clean { name: Some(ref n) }
            } if n == "work"
        ));
        let keep_detached = Cli::try_parse_from([
            "velumctl",
            "import-surge",
            "/tmp/surge.conf",
            "--keep-detached",
        ])
        .expect("parse import-surge --keep-detached");
        assert!(matches!(
            keep_detached.command,
            Command::ImportSurge {
                keep_detached: true,
                ..
            }
        ));
    }
}
