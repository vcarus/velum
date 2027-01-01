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
    BuiltInPolicy, MtProtoSecret, ProfileDocument, ProxyConfig, ProxyGroupConfig,
    SurgeImportOptions, VelumProfile, expand_inline_group_members, expand_surge_includes,
    import_surge_profile_with_raw_toml_and_options, parse_sgmodule_meta, proxy_underlying_name,
    tg_proxy_links,
};
use velum_control::{
    ConnectionFilter, ControlClient, ControlRequest, ControlResponse, DEFAULT_CONTROL_SOCKET,
};
use velum_core_types::TransportProtocol;
use velum_platform_apple::{
    AdminHelperResponse, HELPER_ADMIN_SOCKET, HelperAdminClient, MAX_CAPTIVE_BYPASS_SECS,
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

#[derive(Debug, Subcommand)]
enum ModuleCommand {
    /// List all installed runtime `.sgmodule` overlays and their apply status.
    List,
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
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon overview, throughput, active flows, and lockdown status.
    Status,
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
    /// Run a side-by-side Fake-IP, Tier-1 DoQ, and Tier-2 proxied DNS diagnostic probe.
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
        /// Maximum entries to return (`0` returns all).
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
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
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    run(cli).await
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
            print_response(&resp, json)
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
            limit,
        } => {
            let resp = rpc_call(
                &socket,
                ControlRequest::QueryLogs {
                    min_level: level,
                    subsystem,
                    after_seq: None,
                    limit,
                },
            )
            .await?;
            print_response(&resp, json)
        }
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
    let doc = ProfileDocument::parse(&raw)
        .map_err(|err| anyhow!("CST parse error in '{}': {err}", path.display()))?;
    let profile = doc
        .compile()
        .map_err(|err| anyhow!("compile error in '{}': {err}", path.display()))?;
    validate_offline_chains_and_groups(&profile)?;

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

fn validate_offline_chains_and_groups(profile: &VelumProfile) -> Result<()> {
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
    for (g_name, (g, members)) in &group_map {
        for inc in &g.include_other_groups {
            if !group_map.contains_key(inc.as_str()) {
                bail!("group '{g_name}' includes unknown group '{inc}'");
            }
        }
        for m in members {
            let known = builtins.iter().any(|b| m.eq_ignore_ascii_case(b))
                || proxy_map.contains_key(m.as_str())
                || group_map.contains_key(m.as_str());
            if !known {
                bail!("group '{g_name}' references unknown member '{m}'");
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
            let mut any_child = false;
            let mut any_udp = false;
            for dep in members.iter().chain(grp.include_other_groups.iter()) {
                any_child = true;
                let dep_udp = if let Some((&pk, _)) = proxy_map.get_key_value(dep.as_str()) {
                    visit_node(pk, proxy_map, group_map, color, udp_cap)?
                } else if let Some((&gk, _)) = group_map.get_key_value(dep.as_str()) {
                    visit_node(gk, proxy_map, group_map, color, udp_cap)?
                } else {
                    dep.eq_ignore_ascii_case("DIRECT")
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
    let surge_conf = expand_surge_includes(&raw_surge_conf, base_dir).map_err(|err| {
        anyhow!(
            "failed to expand #!include directives in '{}': {err}",
            surge_conf_path.display()
        )
    })?;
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
        if bake_modules && !module_sources.is_empty() {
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
        return print_response(&resp, json);
    }

    let import_options = if bake_modules {
        SurgeImportOptions {
            module_sources: module_sources.clone(),
        }
    } else {
        SurgeImportOptions::default()
    };

    let (doc, report) =
        import_surge_profile_with_raw_toml_and_options(&surge_conf, &toml_map, &import_options)
            .map_err(|err| anyhow!("Surge import failed: {err}"))?;
    let converted_conf = doc.to_string();

    let mut installed_modules: Vec<String> = Vec::new();
    if let Some(dest) = out_path {
        atomic_write_file(dest, converted_conf.as_bytes())?;
        if !bake_modules && !module_sources.is_empty() {
            let out_profile_dir = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let state_dir = state_dir_opt
                .map(Path::to_path_buf)
                .unwrap_or_else(|| out_profile_dir.join(".velum-state"));
            installed_modules =
                install_runtime_modules_offline(out_profile_dir, &state_dir, &module_sources)?;
        }
    }

    if json {
        let payload = serde_json::json!({
            "converted_conf": converted_conf,
            "report": report,
            "installed_modules": installed_modules,
        });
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

async fn cmd_module(action: ModuleCommand, socket: &Path, json: bool) -> Result<()> {
    match action {
        ModuleCommand::List => {
            let resp = rpc_call(socket, ControlRequest::ListModules).await?;
            print_response(&resp, json)
        }
        ModuleCommand::Add {
            source,
            id,
            disabled,
        } => {
            let is_url = source.len() >= 8
                && (source[..8].eq_ignore_ascii_case("https://")
                    || source[..7].eq_ignore_ascii_case("http://"));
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
    }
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

/// Parses enabled module names (`[on] <module_name>`) from `surge-cli module list` stdout.
fn parse_surge_cli_module_list(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.len() > 4 && trimmed[..4].eq_ignore_ascii_case("[on]") {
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
                "velumd {} | profile={} | uptime={}s | up={} B/s | down={} B/s | flows=TCP:{} UDP:{} | lockdown={:?}",
                ov.daemon_version,
                ov.active_profile,
                ov.uptime_secs,
                ov.upload_bps,
                ov.download_bps,
                ov.active_tcp_flows,
                ov.active_udp_flows,
                ov.lockdown_state,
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
                "{} {}: fake_ip={} | tier1={:?} ({:?}ms, err={:?}) | tier2={:?} ({:?}ms, err={:?})",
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
