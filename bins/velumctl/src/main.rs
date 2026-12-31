#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Command-line control and diagnostics client (`velumctl`) for `velumd` and `velum-helper`:
//! offline profile checking, Surge profile import, policy inspection and selection, live flow
//! control, Telegram MTProto `tg://proxy` deep-link generation, rule/DNS diagnostics, and
//! fail-closed `vif-lockdown` emergency disarm / captive-portal bypass (V001).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use velum_config_surge::{
    BuiltInPolicy, MtProtoSecret, ProfileDocument, ProxyConfig, VelumProfile,
    import_surge_profile_with_raw_toml, tg_proxy_links,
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

#[derive(Debug, Subcommand)]
enum Command {
    /// Show daemon overview, throughput, active flows, and lockdown status.
    Status,
    /// Validate a `.conf` profile offline without connecting to `velumd`.
    Check {
        /// Path to the `.conf` profile to validate.
        profile: PathBuf,
    },
    /// Convert a Surge `.conf` (and optional companion `bauta.toml` files) into a Velum profile.
    ImportSurge {
        /// Path to the source Surge `.conf` file.
        surge_conf: PathBuf,
        /// Companion `bauta.toml` mapping `<surge-config-arg>=<local-file-path>` (repeatable).
        #[arg(long = "bauta-toml", value_name = "CONFIG_PATH=FILE")]
        bauta_tomls: Vec<String>,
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
            out,
            via_daemon,
        } => {
            cmd_import_surge(
                &surge_conf,
                &bauta_tomls,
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

    // Check missing underlying-proxy, cycles, REJECT chaining, and QUIC-over-no-UDP.
    for p in &profile.proxies {
        let mut cursor = p.name.as_str();
        let mut visited = HashSet::new();
        visited.insert(cursor);
        let requires_udp = matches!(p.config, ProxyConfig::Bauta(_) | ProxyConfig::Masque(_));
        while let Some(up) = proxy_underlying(proxy_map[cursor]) {
            if up.eq_ignore_ascii_case("DIRECT") && !proxy_map.contains_key(up) {
                break;
            }
            let Some(&up_cfg) = proxy_map.get(up) else {
                bail!(
                    "proxy '{}' references unknown underlying-proxy '{up}'",
                    p.name
                );
            };
            if !visited.insert(up) {
                bail!("underlying-proxy cycle detected involving '{up}'");
            }
            if matches!(
                up_cfg,
                ProxyConfig::BuiltIn(
                    BuiltInPolicy::Reject
                        | BuiltInPolicy::RejectTinygif
                        | BuiltInPolicy::RejectDrop
                )
            ) {
                bail!(
                    "proxy '{}' cannot chain over terminal reject policy '{up}'",
                    p.name
                );
            }
            if requires_udp && matches!(up_cfg, ProxyConfig::Shadowsocks(ss) if !ss.udp_relay) {
                bail!(
                    "proxy '{}' requires UDP transport but underlying-proxy '{up}' has udp-relay=false",
                    p.name
                );
            }
            cursor = up;
        }
    }

    // Validate group names, member references, and acyclicity.
    let mut group_names = HashSet::new();
    for g in &profile.proxy_groups {
        if proxy_map.contains_key(g.name.as_str()) || !group_names.insert(g.name.as_str()) {
            bail!("duplicate policy or group name '{}'", g.name);
        }
    }
    let builtins = ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"];
    for g in &profile.proxy_groups {
        for inc in &g.include_other_groups {
            if !group_names.contains(inc.as_str()) {
                bail!("group '{}' includes unknown group '{inc}'", g.name);
            }
        }
        for m in &g.members {
            let known = builtins.iter().any(|b| m.eq_ignore_ascii_case(b))
                || proxy_map.contains_key(m.as_str())
                || group_names.contains(m.as_str());
            if !known {
                bail!("group '{}' references unknown member '{m}'", g.name);
            }
        }
    }

    // Cycle check across groups.
    let group_map: HashMap<&str, &velum_config_surge::ProxyGroupConfig> = profile
        .proxy_groups
        .iter()
        .map(|g| (g.name.as_str(), g))
        .collect();
    let mut color: HashMap<&str, u8> = HashMap::new();
    for g in &profile.proxy_groups {
        dfs_group_cycle(g.name.as_str(), &group_map, &mut color)?;
    }

    Ok(())
}

fn dfs_group_cycle<'a>(
    name: &'a str,
    groups: &HashMap<&'a str, &'a velum_config_surge::ProxyGroupConfig>,
    color: &mut HashMap<&'a str, u8>,
) -> Result<()> {
    match color.get(name).copied().unwrap_or(0) {
        2 => return Ok(()),
        1 => bail!("policy group cycle detected involving '{name}'"),
        _ => {}
    }
    color.insert(name, 1);
    if let Some(grp) = groups.get(name) {
        for dep in grp.members.iter().chain(grp.include_other_groups.iter()) {
            if let Some((&dep_key, _)) = groups.get_key_value(dep.as_str()) {
                dfs_group_cycle(dep_key, groups, color)?;
            }
        }
    }
    color.insert(name, 2);
    Ok(())
}

fn proxy_underlying(cfg: &ProxyConfig) -> Option<&str> {
    match cfg {
        ProxyConfig::BuiltIn(_) => None,
        ProxyConfig::Bauta(b) => b.underlying_proxy.as_deref(),
        ProxyConfig::Masque(m) => m.underlying_proxy.as_deref(),
        ProxyConfig::Shadowsocks(s) => s.underlying_proxy.as_deref(),
    }
}

async fn cmd_import_surge(
    surge_conf_path: &Path,
    bauta_tomls: &[String],
    out_path: Option<&Path>,
    via_daemon: Option<&str>,
    socket: &Path,
    json: bool,
) -> Result<()> {
    let surge_conf = std::fs::read_to_string(surge_conf_path).with_context(|| {
        format!(
            "failed to read Surge profile '{}'",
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

    if let Some(profile_name) = via_daemon {
        let resp = rpc_call(
            socket,
            ControlRequest::ApplySurgeImport {
                profile_name: profile_name.to_owned(),
                surge_conf,
                bauta_tomls: toml_map,
            },
        )
        .await?;
        return print_response(&resp, json);
    }

    let (doc, report) = import_surge_profile_with_raw_toml(&surge_conf, &toml_map)
        .map_err(|err| anyhow!("Surge import failed: {err}"))?;
    let converted_conf = doc.to_string();

    if let Some(dest) = out_path {
        atomic_write_file(dest, converted_conf.as_bytes())?;
    }

    if json {
        let payload = serde_json::json!({
            "converted_conf": converted_conf,
            "report": report,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
        if let Some(dest) = out_path {
            println!(
                "imported Surge profile to {} ({} bauta proxies converted)",
                dest.display(),
                report.converted_proxies.len()
            );
        } else {
            print!("{converted_conf}");
        }
    }
    Ok(())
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
