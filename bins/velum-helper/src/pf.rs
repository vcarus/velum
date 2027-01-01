//! Deterministic `pf` anchor (`com.velum`) ruleset generator and main-ruleset anchor splicing
//! for fail-closed `vif-lockdown` and non-`_velum` DNS/IPv6 leak closure (V001).

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use velum_platform_apple::{
    ValidatedIfName, is_apple_coprocessor_ifname, is_local_vm_bridge_ifname,
};

/// Canonical XNU `pf` anchor name owned exclusively by `velum-helper` (V001).
pub const PF_ANCHOR_NAME: &str = "com.velum";

/// Baseline Apple Silicon `anpi*` coprocessor interfaces always included alongside `lo0` in Rule 1
/// even before `getifaddrs` enumerates late-attaching units (V007).
pub const BASELINE_COPROCESSOR_IFACES: &[&str] = &[
    "anpi0", "anpi1", "anpi2", "anpi3", "anpi4", "anpi5", "anpi6", "anpi7",
];

/// Baseline local VM and container bridge interfaces always included in Rule 6 alongside any
/// dynamically discovered host `bridge1+` / `vmenet*` / `vmnet*` / `vnic*` interfaces (V007).
pub const BASELINE_VM_BRIDGE_IFACES: &[&str] = &[
    "bridge100",
    "bridge101",
    "bridge102",
    "bridge103",
    "vmenet0",
    "vmenet1",
    "vmenet2",
    "vmenet3",
    "vmnet1",
    "vmnet8",
    "vnic0",
    "vnic1",
];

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

/// Validates `params` and renders the exact `com.velum` `pf` anchor ruleset using baseline
/// interface lists (V001).
pub fn try_render_pf_anchor_rules(params: &PfAnchorParams<'_>) -> Result<String> {
    try_render_pf_anchor_rules_with_interfaces(params, &[], &[])
}

/// Validates `params` plus any dynamically discovered `extra_coprocessors` (`anpi*`) and
/// `extra_vm_bridges` (`bridge1+`, `vmenet*`, `vmnet*`, `vnic*`), then renders the `com.velum`
/// `pf` anchor ruleset (V007).
pub fn try_render_pf_anchor_rules_with_interfaces(
    params: &PfAnchorParams<'_>,
    extra_coprocessors: &[String],
    extra_vm_bridges: &[String],
) -> Result<String> {
    validate_pf_user(params.velum_user)?;
    for iface in extra_coprocessors {
        if !is_apple_coprocessor_ifname(iface) {
            bail!("invalid Apple coprocessor interface name '{iface}' for pf rule 1");
        }
    }
    for iface in extra_vm_bridges {
        if !is_local_vm_bridge_ifname(iface) {
            bail!("invalid local VM bridge interface name '{iface}' for pf rule 6");
        }
    }
    Ok(render_pf_anchor_rules_with_interfaces(
        params,
        extra_coprocessors,
        extra_vm_bridges,
    ))
}

/// Renders the exact deterministic `com.velum` `pf` anchor ruleset for `params` using baseline
/// interface lists (V001).
///
/// # Panics
///
/// Panics if `params.velum_user` fails [`validate_pf_user`]; callers with untrusted input should
/// validate beforehand or use [`try_render_pf_anchor_rules`].
#[must_use]
pub fn render_pf_anchor_rules(params: &PfAnchorParams<'_>) -> String {
    render_pf_anchor_rules_with_interfaces(params, &[], &[])
}

fn merge_ordered_ifaces(baseline: &[&str], extras: &[String]) -> Vec<String> {
    let mut merged: Vec<String> = baseline.iter().map(|&s| s.to_owned()).collect();
    let mut sorted_extras: Vec<&str> = extras
        .iter()
        .map(String::as_str)
        .filter(|name| !merged.iter().any(|existing| existing == name))
        .collect();
    sorted_extras.sort_unstable();
    sorted_extras.dedup();
    for extra in sorted_extras {
        merged.push(extra.to_owned());
    }
    merged
}

/// Renders the deterministic `com.velum` `pf` anchor ruleset merging baseline and validated
/// dynamically discovered `anpi*` coprocessor and local VM bridge interfaces (V007).
///
/// # Panics
///
/// Panics if `params.velum_user`, `extra_coprocessors`, or `extra_vm_bridges` fails validation.
#[must_use]
pub fn render_pf_anchor_rules_with_interfaces(
    params: &PfAnchorParams<'_>,
    extra_coprocessors: &[String],
    extra_vm_bridges: &[String],
) -> String {
    assert!(
        validate_pf_user(params.velum_user).is_ok(),
        "invalid pf velum_user passed to render_pf_anchor_rules_with_interfaces"
    );
    assert!(
        extra_coprocessors
            .iter()
            .all(|s| is_apple_coprocessor_ifname(s)),
        "invalid extra_coprocessors passed to render_pf_anchor_rules_with_interfaces"
    );
    assert!(
        extra_vm_bridges
            .iter()
            .all(|s| is_local_vm_bridge_ifname(s)),
        "invalid extra_vm_bridges passed to render_pf_anchor_rules_with_interfaces"
    );

    let mut lines: Vec<String> = Vec::with_capacity(18);
    let coprocessors = merge_ordered_ifaces(BASELINE_COPROCESSOR_IFACES, extra_coprocessors);

    // 1. Loopback and internal Apple coprocessor fabric (`anpi*` on Apple Silicon and `AC:DE:48`
    // USB-NCM `iBridge` `fe80::aede:48ff:fe00:0/104` to the Apple T2 Security Chip `en5`) stay
    // open unconditionally with `no state` so `remoted`, `biometrickitd`, and `bosUpdateProxy`
    // never stall or panic `watchdogd` across early-boot `LockdownHold` or `pfctl -k` (V001, V007).
    lines.push(format!(
        "pass quick on {{ lo0, {} }} all no state",
        coprocessors.join(", ")
    ));
    lines.push(
        "pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state"
            .to_owned(),
    );

    // 2. Active Velum utun is permitted ONLY outside LockdownHold (`no state` avoids duplicate XNU
    // pf state entries per proxied flow and mid-stream TCP `flags S/SA` drops on reload, V001).
    if params.mode != PfRuleMode::LockdownHold
        && let Some(utun) = params.utun_name
    {
        lines.push(format!("pass quick on {} all no state", utun.as_str()));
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

    // After port `53`/`853` is blocked, permit non-routable RFC 4291 link-local IPv6 (`fe80::/10`
    // to link-local unicast/multicast) when local networks are allowed (`identityservicesd` and
    // `rapportd` on `utun*`/`en0`, `usbmuxd` Wi-Fi sync, `awdl0`/`llw0`/`ap1` Continuity, mDNS), or
    // restrict strictly to `root` (`remoted` USB-NCM CoreDevice) under `include_local_networks`
    // (V007).
    if params.include_local_networks {
        lines.push(
            "pass out quick inet6 proto { tcp, udp } from fe80::/10 to fe80::/10 user root no state"
                .to_owned(),
        );
    } else {
        lines.push(
            "pass quick inet6 from fe80::/10 to { fe80::/10, ff01::/16, ff02::/16 } no state"
                .to_owned(),
        );
    }

    // When `ipv6_vif` is off, block all routable IPv6 egress (`2000::/3` global, SLAAC `/64`,
    // `fc00::/7` ULA) on physical NICs even in fail-open mode to close `IPV6_BOUND_IF` leaks.
    if !params.ipv6_vif {
        lines.push("block return out quick inet6 all".to_owned());
    }

    // 6. Local LAN, mDNS, and container/VM bridge (`bridge1+` excluding `bridge0`, `vmenet*`,
    // VMware `vmnet*`, Parallels `vnic*`) pass is emitted ONLY when fail-closed catch-all is
    // active and `include_local_networks = false`. Rule 5 precedes it so LAN `:53`/`:853` stays
    // blocked.
    if params.mode != PfRuleMode::ArmedFailOpen && !params.include_local_networks {
        let vm_bridges = merge_ordered_ifaces(BASELINE_VM_BRIDGE_IFACES, extra_vm_bridges);
        let bridge_list = vm_bridges.join(", ");
        if params.ipv6_vif {
            lines.push(format!(
                "pass out quick on {{ {bridge_list} }} all flags any keep state"
            ));
            lines.push(
                "pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, fe80::/10, fc00::/7, ff02::/16 } flags any keep state"
                    .to_owned(),
            );
        } else {
            lines.push(format!(
                "pass out quick on {{ {bridge_list} }} inet all flags any keep state"
            ));
            lines.push(
                "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24 } flags any keep state"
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

/// Returns `true` when `token` appears in the active kernel PF reference table printed by
/// `/sbin/pfctl -s References` (`TOKENS:` section), detecting pre-reboot tokens persisted in
/// `/var/db/velum/lockdown-state.json` that vanished when XNU rebooted (V001).
#[must_use]
pub fn pf_reference_token_is_live(references_output: &str, token: &str) -> bool {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let mut in_tokens = false;
    for line in references_output.lines() {
        let trimmed = line.trim();
        if trimmed == "TOKENS:" {
            in_tokens = true;
            continue;
        }
        if !in_tokens || trimmed.is_empty() || trimmed.starts_with("PID") {
            continue;
        }
        if trimmed.split_whitespace().any(|field| field == token) {
            return true;
        }
    }
    false
}
