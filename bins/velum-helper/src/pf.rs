//! Deterministic `pf` anchor (`com.velum`) ruleset generator and main-ruleset anchor splicing
//! for fail-closed `vif-lockdown` and non-`_velum` DNS/IPv6 leak closure (V001).

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use velum_platform_apple::ValidatedIfName;

/// Canonical XNU `pf` anchor name owned exclusively by `velum-helper` (V001).
pub const PF_ANCHOR_NAME: &str = "com.velum";

/// Operating mode determining which subset of the 7 `com.velum` `pf` rules is emitted (V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PfRuleMode {
    /// Fail-closed `vif-lockdown = true` with an active `utun` permitted by rule 2.
    ArmedLockdown,
    /// Fail-closed crash/boot hold: identical to `ArmedLockdown` except rule 2 (`<utunN>`) is
    /// strictly omitted so interface-name reuse cannot leak packets while `velumd` is dead.
    LockdownHold,
    /// Fail-open Enhanced Mode (`vif-lockdown = false`) or temporary captive-portal bypass:
    /// retains loopback, active `utun` (if any), `_velum` egress, link maintenance, and the
    /// non-`_velum` port `53`/`853` (and non-IPv6 when `!ipv6_vif`) guard without rule 7 catch-all.
    ArmedFailOpen,
}

/// Parameters controlling deterministic `pf` anchor generation for `com.velum` (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfAnchorParams<'a> {
    /// Ruleset mode (`ArmedLockdown`, `LockdownHold`, or `ArmedFailOpen`).
    pub mode: PfRuleMode,
    /// Dedicated unprivileged engine account permitted to egress physical interfaces (`_velum`).
    pub velum_user: &'a str,
    /// When `false`, private LAN and mDNS prefixes bypass rule 7 (after port `53`/`853` blocking).
    /// When `true`, rule 6 is omitted so private LAN traffic must traverse `utun` or `_velum`.
    pub include_local_networks: bool,
    /// When `true`, IPv6 VIF is enabled (`_velum` may egress dual-stack and IPv6 LAN rules apply).
    /// When `false`, `_velum` is restricted to `inet` and all non-NDP/DHCPv6 `inet6` egress is
    /// rejected unconditionally to stop `IPV6_BOUND_IF` and SLAAC `/64` leaks.
    pub ipv6_vif: bool,
    /// Active validated `utun[0-9]{1,4}` interface name permitted by rule 2. Ignored unconditionally
    /// under [`PfRuleMode::LockdownHold`] to prevent interface-name reuse across `velumd` death.
    pub utun_name: Option<&'a ValidatedIfName>,
}

/// Validates that `user` is a safe Unix username (`^[A-Za-z0-9_-]{1,32}$`) that cannot inject
/// arbitrary tokens or newlines into `pf` rules (V001).
pub fn validate_pf_user(user: &str) -> Result<()> {
    if user.is_empty() || user.len() > 32 {
        bail!("pf velum_user '{user}' length must be in 1..=32");
    }
    if !user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("pf velum_user '{user}' contains forbidden characters");
    }
    Ok(())
}

/// Validates `params` and renders the exact `com.velum` `pf` anchor ruleset (V001).
pub fn try_render_pf_anchor_rules(params: &PfAnchorParams<'_>) -> Result<String> {
    validate_pf_user(params.velum_user)?;
    Ok(render_pf_anchor_rules(params))
}

/// Renders the exact deterministic `com.velum` `pf` anchor ruleset for `params` (V001).
///
/// # Panics
///
/// Panics if `params.velum_user` fails [`validate_pf_user`]; callers with untrusted input should
/// validate beforehand or use [`try_render_pf_anchor_rules`].
#[must_use]
pub fn render_pf_anchor_rules(params: &PfAnchorParams<'_>) -> String {
    assert!(
        validate_pf_user(params.velum_user).is_ok(),
        "invalid pf velum_user passed to render_pf_anchor_rules"
    );

    let mut lines: Vec<String> = Vec::with_capacity(16);

    // 1. Loopback always remains open for local inbounds, control RPC, and lo0 RTF_REJECT handling.
    lines.push("pass quick on lo0 all".to_owned());

    // 2. Active Velum utun is permitted ONLY outside LockdownHold so a dead engine's utun name
    // can never be reused by another VPN/process to bypass fail-closed lockdown (V001).
    if params.mode != PfRuleMode::LockdownHold
        && let Some(utun) = params.utun_name
    {
        lines.push(format!("pass quick on {} all", utun.as_str()));
    }

    // 3. Only the dedicated `_velum` engine user may egress physical interfaces on TCP/UDP.
    // Restrict to `inet` when `ipv6_vif` is disabled so even `_velum` cannot leak IPv6 packets.
    if params.ipv6_vif {
        lines.push(format!(
            "pass out quick proto {{ tcp, udp }} user {} flags any keep state",
            params.velum_user
        ));
    } else {
        lines.push(format!(
            "pass out quick inet proto {{ tcp, udp }} user {} flags any keep state",
            params.velum_user
        ));
    }

    // 4. Link maintenance: DHCPv4, DHCPv6, and IPv6 NDP must stay open across Wi-Fi/DHCP renewals.
    lines.push("pass out quick proto udp from any port 68 to any port 67".to_owned());
    lines.push(
        "pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547".to_owned(),
    );
    lines.push(
        "pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }"
            .to_owned(),
    );

    // 5. Unconditional non-`_velum` DNS / DoT / DoQ block closes `en0`-scoped `mDNSResponder`
    // queries and direct LAN-router `192.168.x.1:53` / `fe80::...:53` probes (V001).
    lines.push("block return out quick proto { tcp, udp } to any port { 53, 853 }".to_owned());

    // When `ipv6_vif` is off, block all remaining non-NDP/DHCPv6 IPv6 egress on physical NICs
    // even in fail-open mode to close WebRTC `IPV6_BOUND_IF` and SLAAC `/64` leaks (V001).
    if !params.ipv6_vif {
        lines.push("block return out quick inet6 all".to_owned());
    }

    // 6. Local LAN and mDNS pass is emitted ONLY when fail-closed catch-all is active and
    // `include_local_networks = false`. Rule 5 precedes it so LAN router `:53` remains blocked.
    if params.mode != PfRuleMode::ArmedFailOpen && !params.include_local_networks {
        if params.ipv6_vif {
            lines.push(
                "pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, fe80::/10, fc00::/7, ff02::/16 }"
                    .to_owned(),
            );
        } else {
            lines.push(
                "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24 }"
                    .to_owned(),
            );
        }
    }

    // 7. Fail-closed catch-all (`block return` yields immediate TCP RST / ICMP unreachable).
    if matches!(
        params.mode,
        PfRuleMode::ArmedLockdown | PfRuleMode::LockdownHold
    ) {
        lines.push("block return out quick all".to_owned());
    }

    let mut rendered = lines.join("\n");
    rendered.push('\n');
    rendered
}

/// Inserts `anchor "<anchor_name>"` ahead of the first `com.apple/*` anchor line in an existing
/// top-level `pf` filter ruleset without altering or removing any Apple anchor (V001).
///
/// Matches both exact `anchor "<anchor_name>"` and XNU `pfctl -sr`'s normalized output
/// `anchor "<anchor_name>" all` so repeated transitions never insert duplicate anchor lines.
/// Returns `(updated_ruleset, changed)` where `changed == false` indicates the anchor is already
/// registered.
#[must_use]
pub fn ensure_anchor_in_main_ruleset(
    existing_main_rules: &str,
    anchor_name: &str,
) -> (String, bool) {
    let target_line = format!("anchor \"{anchor_name}\"");
    let target_prefix = format!("{target_line} ");
    let mut lines: Vec<&str> = existing_main_rules.lines().collect();

    if lines.iter().any(|line| {
        let trimmed = line.trim();
        trimmed == target_line || trimmed.starts_with(&target_prefix)
    }) {
        return (existing_main_rules.to_owned(), false);
    }

    let insert_idx = lines
        .iter()
        .position(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("anchor \"com.apple/")
                || trimmed.starts_with("load anchor \"com.apple/")
        })
        .unwrap_or(lines.len());

    lines.insert(insert_idx, target_line.as_str());
    let mut out = lines.join("\n");
    out.push('\n');
    (out, true)
}

/// Extracts only filter-section rules valid under `/sbin/pfctl -R -f -` from a full `/etc/pf.conf`
/// file, dropping comments, blank lines, options, scrub, dummynet, and NAT/RDR translation rules
/// so early-boot filter loading never fails or clobbers translation tables (V001).
#[must_use]
pub fn extract_pf_filter_rules(pf_conf: &str) -> String {
    let kept: Vec<&str> = pf_conf
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('#')
                && (line.starts_with("anchor ")
                    || line.starts_with("load anchor ")
                    || line.starts_with("pass ")
                    || line.starts_with("block "))
        })
        .collect();
    if kept.is_empty() {
        return String::new();
    }
    let mut out = kept.join("\n");
    out.push('\n');
    out
}

/// Extracts the numeric or alphanumeric reference token emitted by macOS `/sbin/pfctl -E`
/// (typically `Token : 1234567890`) so `velum-helper` can persist and later release it via
/// `/sbin/pfctl -X <token>` (V001).
#[must_use]
pub fn parse_pfctl_enable_token(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Token")
            .or_else(|| trimmed.strip_prefix("token"))
        else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            continue;
        };
        let token = after_colon.trim();
        if !token.is_empty()
            && token.len() <= 64
            && token.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Some(token.to_owned());
        }
    }
    None
}
