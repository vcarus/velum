#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Privileged `root` helper LaunchDaemon library (`velum-helper`) owning `utun` creation,
//! routes, temporary `SCDynamicStore` DNS keys, system proxy toggles, and the fail-closed `pf`
//! anchor `com.velum` (V001).

pub mod pf;
pub mod server;
pub mod state;
pub mod system;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use clap::Parser;
use velum_platform_apple::{HELPER_ADMIN_SOCKET, HELPER_ENGINE_SOCKET, PeerAuthPolicy};

pub use pf::{
    BASELINE_COPROCESSOR_IFACES, BASELINE_VM_BRIDGE_IFACES, PF_ANCHOR_NAME, PfAnchorParams,
    PfRuleMode, ensure_anchor_in_main_ruleset, extract_pf_filter_rules, parse_pfctl_enable_token,
    pf_reference_token_is_live, render_pf_anchor_rules, render_pf_anchor_rules_with_interfaces,
    try_render_pf_anchor_rules, try_render_pf_anchor_rules_with_interfaces, validate_pf_user,
};
pub use server::{DEFAULT_CAPTIVE_POLL_INTERVAL, HelperDaemon, HelperServerConfig};
pub use state::{
    DEFAULT_STATE_FILE, HelperLockdownMachine, HelperMode, MachineEvent, PersistedLockdownState,
    PfEffect, STATE_SCHEMA_VERSION, TransitionEffects, current_unix_secs, load_persisted_state,
    save_persisted_state,
};
pub use system::{
    DnsPublishSpec, IPV4_LOCKDOWN_LO0_REJECT_ROUTES, IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES,
    IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES, IPV6_ROUTABLE_LO0_REJECT_ROUTES, LOCAL_IPV4_BYPASS_CIDRS,
    LOCAL_IPV6_BYPASS_CIDRS, MacOsSystemBackend, MockBackendLog, MockSystemBackend, PlannedRoute,
    PrivilegedSystemBackend, RoutePlan, SPLIT_DEFAULT_ROUTES, SystemProxySpec, UTUN_IPV4_ADDR,
    UTUN_IPV4_NETMASK, UTUN_IPV6_ADDR, UTUN_IPV6_PREFIX_LEN, VELUM_DNS_SERVICE_KEY,
    build_planned_routes, networksetup_proxy_matches_endpoint, parse_macos_active_network_services,
    render_scutil_proxy_publish_script, render_scutil_proxy_unpublish_script,
    render_scutil_publish_script, render_scutil_unpublish_script,
};

/// Default installed path of the hardened `velumd` engine binary (V001).
pub const DEFAULT_VELUMD_PATH: &str = "/usr/local/libexec/velum/velumd";

/// Command-line options for the privileged `velum-helper` LaunchDaemon (V001).
#[derive(Debug, Clone, Parser)]
#[command(
    name = "velum-helper",
    version,
    about = "Privileged root helper LaunchDaemon for Velum utun, routes, DNS, and pf com.velum"
)]
pub struct HelperCli {
    /// Unix domain socket path exposed to verified `velumd` instances.
    #[arg(long, value_name = "PATH", default_value = HELPER_ENGINE_SOCKET)]
    pub engine_socket: PathBuf,

    /// Unix domain socket path exposed to authenticated console admin operators.
    #[arg(long, value_name = "PATH", default_value = HELPER_ADMIN_SOCKET)]
    pub admin_socket: PathBuf,

    /// Root-owned `0600` JSON file persisting fail-closed lockdown state and `pfctl -E` token.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_STATE_FILE)]
    pub state_file: PathBuf,

    /// Dedicated unprivileged engine account name permitted by `pf` rule 3.
    #[arg(long, value_name = "USER", default_value = "_velum")]
    pub velum_user: String,

    /// Optional explicit UID for `--velum-user` (resolved via `/usr/bin/id -u` when omitted).
    #[arg(long, value_name = "UID")]
    pub velum_uid: Option<u32>,

    /// Installed canonical executable path required for `velumd` peer authentication.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_VELUMD_PATH)]
    pub velumd_path: PathBuf,

    /// Optional 40-hex-character (20-byte) Mach-O CDHash required for `velumd` peer verification.
    #[arg(long, value_name = "HEX40")]
    pub velumd_cdhash_hex: Option<String>,
}

impl HelperCli {
    /// Builds a production [`HelperServerConfig`] with hardened Mach-O peer verification on
    /// `helper-engine.sock` and root + macOS `admin` (`gid 80`) allowlist on `helper-admin.sock`
    /// (V001).
    pub fn build_server_config(&self) -> Result<HelperServerConfig> {
        validate_pf_user(&self.velum_user)?;
        let expected_uid = match self.velum_uid {
            Some(uid) => uid,
            None => resolve_user_uid(&self.velum_user)?,
        };
        let expected_cdhash = self
            .velumd_cdhash_hex
            .as_deref()
            .map(parse_cdhash_hex)
            .transpose()?;

        let engine_auth_policy = PeerAuthPolicy::HardenedMachO {
            expected_uid,
            expected_exe_path: Some(self.velumd_path.clone()),
            expected_cdhash,
            require_hardened_flags: true,
        };
        let admin_auth_policy = PeerAuthPolicy::UidAllowlist {
            allowed_uids: vec![0],
            allow_admin_gid: true,
        };

        Ok(HelperServerConfig {
            engine_socket: self.engine_socket.clone(),
            admin_socket: self.admin_socket.clone(),
            state_file: self.state_file.clone(),
            velum_user: self.velum_user.clone(),
            engine_auth_policy,
            admin_auth_policy,
            captive_poll_interval: DEFAULT_CAPTIVE_POLL_INTERVAL,
        })
    }
}

/// Parses a 40-character ASCII hexadecimal string into a 20-byte Mach-O CDHash (V001).
pub fn parse_cdhash_hex(raw: &str) -> Result<[u8; 20]> {
    let trimmed = raw.trim();
    if trimmed.len() != 40 {
        bail!(
            "CDHash hex string must be exactly 40 hex characters (got {})",
            trimmed.len()
        );
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 20];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])
            .ok_or_else(|| anyhow::anyhow!("invalid hex digit in CDHash"))?;
        let lo = hex_nibble(bytes[idx * 2 + 1])
            .ok_or_else(|| anyhow::anyhow!("invalid hex digit in CDHash"))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolves a validated Unix username to its numeric UID via unprivileged `/usr/bin/id -u` without
/// requiring `unsafe` FFI in `#![forbid(unsafe_code)]` `velum-helper`.
fn resolve_user_uid(user: &str) -> Result<u32> {
    validate_pf_user(user)?;
    if let Ok(uid) = user.parse::<u32>() {
        return Ok(uid);
    }
    let output = Command::new("/usr/bin/id")
        .args(["-u", "--", user])
        .output()
        .with_context(|| format!("failed to invoke /usr/bin/id -u for user '{user}'"))?;
    if !output.status.success() {
        bail!(
            "failed to resolve UID for user '{user}': {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    raw.trim()
        .parse::<u32>()
        .with_context(|| format!("invalid numeric UID '{}' returned for '{user}'", raw.trim()))
}
