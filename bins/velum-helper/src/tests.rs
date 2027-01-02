//! Comprehensive unit and end-to-end Unix-socket IPC tests for `velum-helper` using
//! `MockSystemBackend` without ever invoking privileged macOS binaries on the host (V001).

use std::collections::{BTreeSet, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser as _;
use tempfile::tempdir;
use velum_platform_apple::{
    AdminHelperResponse, HelperAdminClient, HelperEngineClient, LockdownModeState, PeerAuthPolicy,
    ValidatedIfName,
};

use crate::pf::{
    PF_ANCHOR_NAME, PfAnchorParams, PfRuleMode, ensure_anchor_in_main_ruleset,
    extract_pf_filter_rules, parse_pfctl_enable_token, pf_reference_token_is_live,
    render_pf_anchor_rules, try_render_pf_anchor_rules, try_render_pf_anchor_rules_with_interfaces,
    validate_pf_user,
};
use crate::server::{HelperDaemon, HelperServerConfig, bind_unix_socket, remove_socket_if_present};
use crate::state::{
    HelperLockdownMachine, HelperMode, MachineEvent, PersistedLockdownState, PfEffect,
    STATE_SCHEMA_VERSION, load_persisted_state, save_persisted_state,
};
use crate::system::{
    DnsPublishSpec, IPV4_LOCKDOWN_LO0_REJECT_ROUTES, IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES,
    IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES, IPV6_ROUTABLE_LO0_REJECT_ROUTES, MockSystemBackend,
    PlannedRoute, RoutePlan, SystemProxySpec, VELUM_DNS_SERVICE_KEY, build_planned_routes,
    networksetup_proxy_matches_endpoint, parse_macos_active_network_services,
    render_scutil_proxy_publish_script, render_scutil_proxy_unpublish_script,
    render_scutil_publish_script, render_scutil_unpublish_script,
};
use crate::{HelperCli, parse_cdhash_hex};

fn utun(name: &str) -> ValidatedIfName {
    ValidatedIfName::parse(name).expect("valid test utun name")
}

fn dyn_backend(backend: &Arc<MockSystemBackend>) -> Arc<dyn crate::PrivilegedSystemBackend> {
    let concrete: Arc<MockSystemBackend> = Arc::clone(backend);
    concrete
}

fn test_server_config(dir: &std::path::Path) -> HelperServerConfig {
    HelperServerConfig {
        engine_socket: dir.join("helper-engine.sock"),
        admin_socket: dir.join("helper-admin.sock"),
        state_file: dir.join("lockdown-state.json"),
        velum_user: "_velum".to_owned(),
        engine_auth_policy: PeerAuthPolicy::SameUid,
        admin_auth_policy: PeerAuthPolicy::SameUid,
        captive_poll_interval: Duration::from_millis(50),
    }
}

async fn wait_for_state(
    daemon: &HelperDaemon,
    timeout: Duration,
    predicate: impl Fn(&LockdownModeState) -> bool,
) -> LockdownModeState {
    let deadline = Instant::now() + timeout;
    loop {
        let state = daemon.current_ipc_state().await;
        if predicate(&state) {
            return state;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for expected helper state; last observed: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn pf_rules_armed_lockdown_dual_stack_local_bypass() {
    let u = utun("utun3");
    let rules = render_pf_anchor_rules(&PfAnchorParams {
        mode: PfRuleMode::ArmedLockdown,
        velum_user: "_velum",
        include_local_networks: false,
        ipv6_vif: true,
        utun_name: Some(&u),
    });

    let expected = "\
pass quick on { lo0, anpi0, anpi1, anpi2, anpi3, anpi4, anpi5, anpi6, anpi7 } all no state
pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state
pass quick on utun3 all no state
pass out quick proto { tcp, udp } user _velum flags any keep state
pass out quick proto udp from any port 68 to any port 67
pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547
pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }
block return out quick proto { tcp, udp } to any port { 53, 853 }
pass quick inet6 from fe80::/10 to { fe80::/10, ff01::/16, ff02::/16 } no state
pass out quick on { bridge100, bridge101, bridge102, bridge103, vmenet0, vmenet1, vmenet2, vmenet3, vmnet1, vmnet8, vnic0, vnic1 } all flags any keep state
pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, fe80::/10, fc00::/7, ff02::/16 } flags any keep state
block return out quick all
";
    assert_eq!(rules, expected);

    // Rule 5 (port 53/853 block) must strictly precede link-local, vmnet bridge, and LAN bypass
    // rules so LAN router DNS stays blocked.
    let dns_pos = rules.find("port { 53, 853 }").expect("rule 5 present");
    let ll_pos = rules
        .find("from fe80::/10 to { fe80::/10")
        .expect("link-local rule present");
    let bridge_pos = rules.find("bridge100").expect("vmnet bridge rule present");
    let lan_pos = rules.find("192.168.0.0/16").expect("rule 6 present");
    assert!(dns_pos < ll_pos);
    assert!(dns_pos < bridge_pos);
    assert!(dns_pos < lan_pos);
}

#[test]
fn pf_rules_armed_lockdown_include_local_networks_omits_rule_6() {
    let u = utun("utun1");
    let rules = render_pf_anchor_rules(&PfAnchorParams {
        mode: PfRuleMode::ArmedLockdown,
        velum_user: "_velum",
        include_local_networks: true,
        ipv6_vif: true,
        utun_name: Some(&u),
    });

    let expected = "\
pass quick on { lo0, anpi0, anpi1, anpi2, anpi3, anpi4, anpi5, anpi6, anpi7 } all no state
pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state
pass quick on utun1 all no state
pass out quick proto { tcp, udp } user _velum flags any keep state
pass out quick proto udp from any port 68 to any port 67
pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547
pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }
block return out quick proto { tcp, udp } to any port { 53, 853 }
pass out quick inet6 proto { tcp, udp } from fe80::/10 to fe80::/10 user root no state
block return out quick all
";
    assert_eq!(rules, expected);
    assert!(!rules.contains("192.168.0.0/16"));
    assert!(!rules.contains("bridge100"));
}

#[test]
fn pf_rules_ipv6_disabled_blocks_all_non_ndp_inet6_and_restricts_velum_to_inet() {
    let u = utun("utun2");
    let rules = render_pf_anchor_rules(&PfAnchorParams {
        mode: PfRuleMode::ArmedLockdown,
        velum_user: "_velum",
        include_local_networks: false,
        ipv6_vif: false,
        utun_name: Some(&u),
    });

    let expected = "\
pass quick on { lo0, anpi0, anpi1, anpi2, anpi3, anpi4, anpi5, anpi6, anpi7 } all no state
pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state
pass quick on utun2 all no state
pass out quick inet proto { tcp, udp } user _velum flags any keep state
pass out quick proto udp from any port 68 to any port 67
pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547
pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv }
block return out quick proto { tcp, udp } to any port { 53, 853 }
pass quick inet6 from fe80::/10 to { fe80::/10, ff01::/16, ff02::/16 } no state
block return out quick inet6 all
pass out quick on { bridge100, bridge101, bridge102, bridge103, vmenet0, vmenet1, vmenet2, vmenet3, vmnet1, vmnet8, vnic0, vnic1 } inet all flags any keep state
pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24 } flags any keep state
block return out quick all
";
    assert_eq!(rules, expected);
}

#[test]
fn pf_rules_lockdown_hold_omits_utun_rule_even_when_utun_name_provided() {
    let u = utun("utun9");
    let rules = render_pf_anchor_rules(&PfAnchorParams {
        mode: PfRuleMode::LockdownHold,
        velum_user: "_velum",
        include_local_networks: false,
        ipv6_vif: false,
        utun_name: Some(&u),
    });

    assert!(
        !rules.contains("pass quick on utun"),
        "LockdownHold MUST NEVER emit rule 2: {rules}"
    );
    assert!(rules.contains(
        "pass quick on { lo0, anpi0, anpi1, anpi2, anpi3, anpi4, anpi5, anpi6, anpi7 } all no state"
    ));
    assert!(rules.contains(
        "pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state"
    ));
    assert!(rules.contains("block return out quick proto { tcp, udp } to any port { 53, 853 }"));
    assert!(rules.contains("block return out quick inet6 all"));
    assert!(rules.contains("block return out quick all"));
}

#[test]
fn pf_rules_armed_fail_open_omits_catch_all_and_retains_dns_and_ipv6_guards() {
    let u = utun("utun0");
    let v4_only = render_pf_anchor_rules(&PfAnchorParams {
        mode: PfRuleMode::ArmedFailOpen,
        velum_user: "_velum",
        include_local_networks: false,
        ipv6_vif: false,
        utun_name: Some(&u),
    });
    assert!(v4_only.contains(
        "pass quick on { lo0, anpi0, anpi1, anpi2, anpi3, anpi4, anpi5, anpi6, anpi7 } all no state"
    ));
    assert!(v4_only.contains(
        "pass quick inet6 from fe80::aede:48ff:fe00:0/104 to { fe80::aede:48ff:fe00:0/104, ff01::/16, ff02::/16 } no state"
    ));
    assert!(v4_only.contains("pass quick on utun0 all no state"));
    assert!(
        v4_only.contains("pass out quick inet proto { tcp, udp } user _velum flags any keep state")
    );
    assert!(v4_only.contains("block return out quick proto { tcp, udp } to any port { 53, 853 }"));
    assert!(v4_only.contains("block return out quick inet6 all"));
    assert!(!v4_only.contains("block return out quick all"));
    assert!(!v4_only.contains("192.168.0.0/16"));

    let dual_stack = render_pf_anchor_rules(&PfAnchorParams {
        mode: PfRuleMode::ArmedFailOpen,
        velum_user: "_velum",
        include_local_networks: true,
        ipv6_vif: true,
        utun_name: None,
    });
    assert!(!dual_stack.contains("pass quick on utun"));
    assert!(!dual_stack.contains("block return out quick inet6 all"));
    assert!(!dual_stack.contains("block return out quick all"));
    assert!(
        dual_stack.contains("block return out quick proto { tcp, udp } to any port { 53, 853 }")
    );
}

#[test]
fn pf_user_validation_blocks_injection_and_anchor_splice_preserves_apple_anchors() {
    assert!(validate_pf_user("_velum").is_ok());
    assert!(validate_pf_user("velum-daemon_1").is_ok());
    assert!(validate_pf_user("").is_err());
    assert!(validate_pf_user("_velum\npass all").is_err());
    assert!(validate_pf_user("_velum; id").is_err());
    assert!(
        try_render_pf_anchor_rules(&PfAnchorParams {
            mode: PfRuleMode::LockdownHold,
            velum_user: "bad user",
            include_local_networks: false,
            ipv6_vif: false,
            utun_name: None,
        })
        .is_err()
    );

    let apple_main = "\
scrub-anchor \"com.apple/*\"
nat-anchor \"com.apple/*\"
rdr-anchor \"com.apple/*\"
dummynet-anchor \"com.apple/*\"
anchor \"com.apple/*\"
load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"
";
    let (spliced, changed) = ensure_anchor_in_main_ruleset(apple_main, PF_ANCHOR_NAME);
    assert!(changed);
    let spliced_lines: Vec<&str> = spliced.lines().collect();
    let dummynet_idx = spliced_lines
        .iter()
        .position(|&line| line == "dummynet-anchor \"com.apple/*\"")
        .expect("dummynet-anchor preserved");
    let velum_idx = spliced_lines
        .iter()
        .position(|&line| line == "anchor \"com.velum\"")
        .expect("com.velum inserted");
    let apple_idx = spliced_lines
        .iter()
        .position(|&line| line == "anchor \"com.apple/*\"")
        .expect("com.apple/* preserved");
    assert!(dummynet_idx < velum_idx);
    assert!(velum_idx < apple_idx);
    assert!(spliced.contains("nat-anchor \"com.apple/*\""));
    assert!(spliced.contains("load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\""));

    let (second, changed_again) = ensure_anchor_in_main_ruleset(&spliced, PF_ANCHOR_NAME);
    assert!(!changed_again);
    assert_eq!(second, spliced);

    // XNU `pfctl -sr` renders `anchor "com.velum"` back as `anchor "com.velum" all`; matching
    // must be idempotent so repeated state transitions never insert duplicate anchor lines.
    let xnu_sr = "\
anchor \"com.velum\" all
anchor \"com.apple/*\" all
";
    let (xnu_out, xnu_changed) = ensure_anchor_in_main_ruleset(xnu_sr, PF_ANCHOR_NAME);
    assert!(!xnu_changed);
    assert_eq!(xnu_out, xnu_sr);

    // Early-boot `/etc/pf.conf` extraction must retain only filter-section directives valid under
    // `pfctl -R -f -` while excluding scrub/nat/rdr/dummynet/options lines.
    let extracted = extract_pf_filter_rules(
        "# comment\n\
         set skip on lo0\n\
         scrub-anchor \"com.apple/*\"\n\
         nat-anchor \"com.apple/*\"\n\
         rdr-anchor \"com.apple/*\"\n\
         dummynet-anchor \"com.apple/*\"\n\
         scrub in all\n\
         nat on en0 from 10.0.0.0/8 to any -> (en0)\n\
         rdr pass on en0 proto tcp to port 80 -> 127.0.0.1 port 8080\n\
         binat on en0 from 10.0.0.2 to any -> 198.51.100.2\n\
         anchor \"com.apple/*\"\n\
         load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n\
         pass quick on lo0 all\n\
         block drop all\n",
    );
    assert_eq!(
        extracted,
        "anchor \"com.apple/*\"\n\
         load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n\
         pass quick on lo0 all\n\
         block drop all\n"
    );

    assert_eq!(
        parse_pfctl_enable_token("pf enabled\nToken : 98765432101234\n"),
        Some("98765432101234".to_owned())
    );
    assert_eq!(parse_pfctl_enable_token("pf already enabled\n"), None);

    let refs_out = "\
TOKENS:
PID      Process Name                 TOKEN                    TIMESTAMP
230      socketfilterfw               6338296539120469028      0 days 00:11:50
254      velum-helper                 98765432101234           0 days 00:01:02
";
    assert!(pf_reference_token_is_live(refs_out, "98765432101234"));
    assert!(pf_reference_token_is_live(refs_out, "6338296539120469028"));
    // Stale pre-reboot token from `lockdown-state.json` must report false.
    assert!(!pf_reference_token_is_live(
        refs_out,
        "17981883867203875197"
    ));
    assert!(!pf_reference_token_is_live(refs_out, ""));
    assert!(!pf_reference_token_is_live(refs_out, "bad token"));
}

#[cfg(target_os = "macos")]
#[test]
fn pf_anchor_rules_pass_unprivileged_pfctl_parse_syntax_check() {
    use std::process::{Command, Stdio};

    let u = utun("utun0");
    for mode in [
        PfRuleMode::ArmedLockdown,
        PfRuleMode::LockdownHold,
        PfRuleMode::ArmedFailOpen,
    ] {
        for ipv6_vif in [false, true] {
            for include_local_networks in [false, true] {
                let utun_opt = if mode == PfRuleMode::LockdownHold {
                    None
                } else {
                    Some(&u)
                };
                let rules = render_pf_anchor_rules(&PfAnchorParams {
                    mode,
                    velum_user: "root",
                    include_local_networks,
                    ipv6_vif,
                    utun_name: utun_opt,
                });

                let mut child = Command::new("/sbin/pfctl")
                    .args(["-nf", "-"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn unprivileged /sbin/pfctl -nf -");
                child
                    .stdin
                    .as_mut()
                    .expect("stdin")
                    .write_all(rules.as_bytes())
                    .expect("write pf rules");
                let output = child.wait_with_output().expect("wait pfctl -nf -");
                assert!(
                    output.status.success(),
                    "pfctl -nf - rejected rules for mode={mode:?} ipv6_vif={ipv6_vif} include_local={include_local_networks}:\nrules:\n{rules}\nstderr: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

fn lpm_lookup_v4(routes: &[PlannedRoute], probe: Ipv4Addr) -> Option<&PlannedRoute> {
    let ip_bits = u32::from(probe);
    routes
        .iter()
        .filter(|r| !r.is_ipv6)
        .filter_map(|r| {
            let (ip_str, plen_str) = r.cidr.split_once('/')?;
            let net: Ipv4Addr = ip_str.parse().ok()?;
            let plen: u8 = plen_str.parse().ok()?;
            let mask = if plen == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(plen))
            };
            ((ip_bits & mask) == (u32::from(net) & mask)).then_some((plen, r))
        })
        .max_by_key(|(plen, _)| *plen)
        .map(|(_, r)| r)
}

#[test]
fn route_and_scutil_generators_cover_ipv4_ipv6_and_override_primary() {
    // 1. Fail-closed `vif_lockdown = true`: 17 `+1-bit` utun shadow routes precede 8 `lo0`
    // `RTF_REJECT` backstops, and short `/8` `tun-excluded-routes` override overlapping `/9`
    // shadow slices cleanly.
    let plan_v4 = RoutePlan::from_request(
        utun("utun0"),
        false,
        true,
        false,
        vec![
            "1.0.0.0/8".to_owned(),
            "198.51.100.0/24".to_owned(),
            "2001:db8::/32".to_owned(),
        ],
    )
    .expect("valid v4 lockdown route plan");
    let routes_v4 = build_planned_routes(&plan_v4, Some("en0"));
    for &shadow in IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES {
        let expected_if = if shadow.starts_with("1.") {
            "en0"
        } else {
            "utun0"
        };
        assert!(
            routes_v4
                .iter()
                .any(|r| r.cidr == shadow && r.target_interface == expected_if && !r.reject),
            "missing or misrouted shadow route {shadow}"
        );
    }
    for &blackhole in IPV4_LOCKDOWN_LO0_REJECT_ROUTES {
        assert!(
            routes_v4
                .iter()
                .any(|r| r.cidr == blackhole && r.target_interface == "lo0" && r.reject),
            "missing lo0 reject route {blackhole}"
        );
    }
    // Verify forward install ordering: last utun shadow route strictly precedes first lo0 reject.
    let last_shadow_idx = routes_v4
        .iter()
        .rposition(|r| !r.is_ipv6 && r.target_interface == "utun0")
        .expect("utun shadow present");
    let first_lo0_idx = routes_v4
        .iter()
        .position(|r| !r.is_ipv6 && r.target_interface == "lo0" && r.reject)
        .expect("lo0 reject present");
    assert!(last_shadow_idx < first_lo0_idx);

    // Exhaustive LPM check across all unicast `/8` first octets `1..=223` (excluding 127 loopback):
    // while `utun0` lives, non-LAN/non-excluded destinations hit `utun0` (`!reject`), and the
    // instant `utun0` vanishes on `velumd` SIGKILL, every public IPv4 hits `lo0` (`reject`).
    let crashed_v4: Vec<PlannedRoute> = routes_v4
        .iter()
        .filter(|r| r.target_interface != "utun0")
        .cloned()
        .collect();
    for first_octet in 1u8..=223u8 {
        if first_octet == 127 {
            continue;
        }
        let sample = Ipv4Addr::new(first_octet, 200, 10, 1);
        let is_bypassed_or_excluded = first_octet == 1
            || first_octet == 10
            || (first_octet == 172 && (16..=31).contains(&200u8))
            || (first_octet == 192 && 200u8 == 168);
        let alive_hit = lpm_lookup_v4(&routes_v4, sample).expect("alive LPM match");
        let crash_hit = lpm_lookup_v4(&crashed_v4, sample).expect("crash LPM match");
        if is_bypassed_or_excluded {
            assert_eq!(alive_hit.target_interface, "en0", "sample={sample}");
            assert!(!alive_hit.reject);
            assert_eq!(crash_hit.target_interface, "en0", "sample={sample}");
            assert!(!crash_hit.reject);
        } else {
            assert_eq!(alive_hit.target_interface, "utun0", "sample={sample}");
            assert!(!alive_hit.reject);
            assert_eq!(crash_hit.target_interface, "lo0", "sample={sample}");
            assert!(
                crash_hit.reject,
                "expected lo0 RTF_REJECT on crash for {sample}"
            );
        }
    }
    assert_eq!(
        lpm_lookup_v4(&routes_v4, Ipv4Addr::new(192, 168, 123, 11))
            .unwrap()
            .target_interface,
        "en0"
    );
    assert_eq!(
        lpm_lookup_v4(&routes_v4, Ipv4Addr::new(198, 51, 100, 42))
            .unwrap()
            .target_interface,
        "en0"
    );
    for &v6_reject in IPV6_ROUTABLE_LO0_REJECT_ROUTES {
        assert!(
            routes_v4
                .iter()
                .any(|r| r.cidr == v6_reject && r.target_interface == "lo0" && r.reject),
            "missing IPv6 routable lo0 reject prefix {v6_reject}"
        );
    }
    assert!(!routes_v4.iter().any(|r| r.cidr == "8000::/1"));
    assert!(!routes_v4.iter().any(|r| r.cidr == "2001:db8::/32"));

    // 2. Dual-stack lockdown (`ipv6_vif = true, vif_lockdown = true`): 34 `+1-bit` utun shadow
    // routes precede 17 routable-only `lo0` `RTF_REJECT` backstops while strictly excluding
    // `::/10`, `fe80::/10` (Apple T2 `iBridge` `en5`), and `ff00::/8` (IPv6 NDP multicast).
    let plan_v6 = RoutePlan::from_request(
        utun("utun0"),
        true,
        true,
        false,
        vec!["2001:db8::/32".to_owned()],
    )
    .expect("valid v6 lockdown route plan");
    let routes_v6 = build_planned_routes(&plan_v6, Some("en0"));
    for &shadow6 in IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES {
        let expected_if = if shadow6 == "fc00::/8" || shadow6 == "fd00::/8" {
            "en0"
        } else {
            "utun0"
        };
        assert!(
            routes_v6
                .iter()
                .any(|r| r.cidr == shadow6 && r.target_interface == expected_if && !r.reject),
            "missing IPv6 shadow route {shadow6} -> {expected_if}"
        );
    }
    for &v6_reject in IPV6_ROUTABLE_LO0_REJECT_ROUTES {
        let (expected_if, expected_reject) = if v6_reject == "fc00::/7" {
            ("en0", false)
        } else {
            ("lo0", true)
        };
        assert!(
            routes_v6.iter().any(|r| r.cidr == v6_reject
                && r.target_interface == expected_if
                && r.reject == expected_reject),
            "missing IPv6 route {v6_reject} -> {expected_if}"
        );
    }
    assert!(
        routes_v6
            .iter()
            .any(|r| r.cidr == "fc00::/7" && r.target_interface == "en0")
    );
    assert!(
        !routes_v6.iter().any(|r| r.cidr == "fe80::/10"),
        "unscoped fe80::/10 must never be pointed at en0"
    );
    assert!(
        routes_v6
            .iter()
            .any(|r| r.cidr == "2001:db8::/32" && r.target_interface == "en0")
    );

    // Exhaustively prove across all 65,536 top-16-bit IPv6 hextets (`0x0000..=0xFFFF`) that
    // `::/10`, `fe80::/10` (including T2 `fe80::aede:48ff:fe33:4455`), and `ff00::/8` (including
    // `ff02::1:ff33:4455` NDP multicast) match ZERO Velum IPv6 routes, while every routable
    // unicast hextet (`0x0040..=0xFE7F` and `0xFEC0..=0xFEFF`) is covered by `utun0` alive and
    // `lo0 -reject` on `velumd` death.
    let parse_v6_net = |cidr: &str| -> (u128, u8) {
        let (ip_s, len_s) = cidr.split_once('/').unwrap();
        let ip: std::net::Ipv6Addr = ip_s.parse().unwrap();
        let len: u8 = len_s.parse().unwrap();
        let mask = if len == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(len))
        };
        (u128::from(ip) & mask, len)
    };
    let lpm_v6 = |table: &[PlannedRoute], addr: std::net::Ipv6Addr| -> Option<PlannedRoute> {
        let bits = u128::from(addr);
        let mut best: Option<(u8, PlannedRoute)> = None;
        for r in table.iter().filter(|r| r.is_ipv6) {
            let (net, len) = parse_v6_net(&r.cidr);
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(len))
            };
            if (bits & mask) == net && best.as_ref().is_none_or(|(b_len, _)| len >= *b_len) {
                best = Some((len, r.clone()));
            }
        }
        best.map(|(_, r)| r)
    };
    let crashed_v6: Vec<PlannedRoute> = routes_v6
        .iter()
        .filter(|r| r.target_interface != "utun0")
        .cloned()
        .collect();
    for hextet in 0u16..=u16::MAX {
        let sample = std::net::Ipv6Addr::new(hextet, 0xff9b, 0, 0, 0xaede, 0x48ff, 0xfe33, 0x4455);
        let is_excluded_non_routable =
            hextet <= 0x003f || (0xfe80..=0xfebf).contains(&hextet) || hextet >= 0xff00;
        if is_excluded_non_routable {
            assert!(
                lpm_v6(&routes_v4, sample).is_none(),
                "non-routable IPv6 {sample} must not match ipv6_vif=false routes"
            );
            assert!(
                lpm_v6(&routes_v6, sample).is_none(),
                "non-routable IPv6 {sample} must not match ipv6_vif=true routes"
            );
        } else {
            let hit_v4_only = lpm_v6(&routes_v4, sample).expect("routable v6 rejected when v6 off");
            assert_eq!(hit_v4_only.target_interface, "lo0");
            assert!(hit_v4_only.reject);

            let hit_alive = lpm_v6(&routes_v6, sample).expect("routable v6 matched when alive");
            let hit_crash = lpm_v6(&crashed_v6, sample).expect("routable v6 matched on crash");
            let is_ula_or_doc = (0xfc00..=0xfdff).contains(&hextet);
            if is_ula_or_doc {
                assert_eq!(hit_alive.target_interface, "en0");
                assert_eq!(hit_crash.target_interface, "en0");
            } else {
                assert_eq!(hit_alive.target_interface, "utun0");
                assert!(!hit_alive.reject);
                assert_eq!(hit_crash.target_interface, "lo0");
                assert!(hit_crash.reject);
            }
        }
    }

    // 3. Fail-open (`vif_lockdown = false`): lightweight `/1` IPv4 split defaults and 17
    // routable-only IPv6 routes on `utun0` with zero `lo0` `RTF_REJECT` routes.
    let plan_fail_open =
        RoutePlan::from_request(utun("utun0"), true, false, false, Vec::new()).unwrap();
    let routes_fail_open = build_planned_routes(&plan_fail_open, Some("en0"));
    assert!(
        routes_fail_open
            .iter()
            .any(|r| r.cidr == "0.0.0.0/1" && r.target_interface == "utun0" && !r.reject)
    );
    assert!(
        routes_fail_open
            .iter()
            .any(|r| r.cidr == "128.0.0.0/1" && r.target_interface == "utun0" && !r.reject)
    );
    assert!(
        routes_fail_open
            .iter()
            .any(|r| r.cidr == "2000::/3" && r.target_interface == "utun0" && !r.reject)
    );
    assert!(!routes_fail_open.iter().any(|r| r.reject));

    let dns_script = render_scutil_publish_script(&DnsPublishSpec {
        service_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
        ipv6_vif: false,
        utun_name: Some(ValidatedIfName::parse("utun7").expect("valid utun7")),
    });
    assert!(dns_script.contains("d.add InterfaceName utun7"));
    assert!(dns_script.contains("d.add ServerAddresses * 198.18.0.2"));
    assert!(dns_script.contains("d.add SupplementalMatchDomains * \"\""));
    assert!(dns_script.contains("d.add SearchOrder # 1"));
    assert!(dns_script.contains(&format!("set {VELUM_DNS_SERVICE_KEY}/DNS")));
    assert!(dns_script.contains(&format!(
        "d.add InterfaceName utun7\n\
         d.add Addresses * 198.18.0.1\n\
         d.add DestAddresses * 198.18.0.1\n\
         d.add SubnetMasks * 255.254.0.0\n\
         d.add Router 198.18.0.1\n\
         d.add OverridePrimary # 1\n\
         set {VELUM_DNS_SERVICE_KEY}/IPv4"
    )));
    assert!(dns_script.contains(&format!(
        "d.add InterfaceName utun7\n\
         d.add OverridePrimary # 1\n\
         set {VELUM_DNS_SERVICE_KEY}/IPv6"
    )));
    let dns_script_v6 = render_scutil_publish_script(&DnsPublishSpec {
        service_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
        ipv6_vif: true,
        utun_name: Some(ValidatedIfName::parse("utun7").expect("valid utun7")),
    });
    assert!(dns_script_v6.contains("d.add PrefixLength * # 64"));

    let unpub = render_scutil_unpublish_script();
    assert!(unpub.contains(&format!("remove {VELUM_DNS_SERVICE_KEY}/DNS")));
    assert!(unpub.contains(&format!("remove {VELUM_DNS_SERVICE_KEY}/IPv4")));
    assert!(unpub.contains(&format!("remove {VELUM_DNS_SERVICE_KEY}/IPv6")));
    assert!(unpub.contains(&format!("remove {VELUM_DNS_SERVICE_KEY}/Proxies")));

    let proxy_spec = SystemProxySpec {
        bind_host: "127.0.0.1".to_owned(),
        http_port: Some(23333),
        socks_port: Some(1080),
        skip_hosts: vec![
            "127.0.0.0/8".to_owned(),
            "*.local".to_owned(),
            "<local>".to_owned(),
        ],
    };
    let proxy_pub = render_scutil_proxy_publish_script(&proxy_spec);
    assert!(proxy_pub.contains("d.add HTTPEnable # 1"));
    assert!(proxy_pub.contains("d.add HTTPPort # 23333"));
    assert!(proxy_pub.contains("d.add SOCKSEnable # 1"));
    assert!(proxy_pub.contains("d.add SOCKSPort # 1080"));
    assert!(proxy_pub.contains("d.add ExceptionsList * 127.0.0.0/8 *.local <local>"));
    assert!(proxy_pub.contains("d.add ExcludeSimpleHostnames # 1"));
    assert!(proxy_pub.contains(&format!("set {VELUM_DNS_SERVICE_KEY}/Proxies")));

    let proxy_unpub = render_scutil_proxy_unpublish_script();
    assert!(proxy_unpub.contains(&format!("remove {VELUM_DNS_SERVICE_KEY}/Proxies")));

    let service_order = "\
An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en16)

(*) Disabled Ethernet
(Hardware Port: Ethernet, Device: en9)

(10) Surge
(Hardware Port: com.nssurge.surge-mac, Device: )
";
    assert_eq!(
        parse_macos_active_network_services(service_order, Some("en0")),
        vec!["Wi-Fi".to_owned()]
    );
    assert_eq!(
        parse_macos_active_network_services(service_order, None),
        vec!["Wi-Fi".to_owned(), "USB 10/100/1000 LAN".to_owned()]
    );

    let bad_proxy = SystemProxySpec {
        bind_host: "127.0.0.1".to_owned(),
        http_port: Some(0),
        socks_port: None,
        skip_hosts: vec![],
    };
    assert!(bad_proxy.validate().is_err());
}

#[test]
fn bfs_proves_zero_fail_open_state_reachable_from_armed_lockdown_without_explicit_disarm() {
    // Exhaustive BFS over the pure `HelperLockdownMachine` transition graph starting from
    // `ArmedLockdown` under all non-disarm events (`EngineDisconnected`, `EngineConnected`,
    // `UtunOpened`, `ArmPf(vif_lockdown=true)`, `Tick`). Proves `Disarmed` and `ArmedFailOpen` are
    // strictly unreachable (V001).
    let mut start = HelperLockdownMachine::new();
    let _ = start.handle_event(MachineEvent::EngineConnected).unwrap();
    let _ = start
        .handle_event(MachineEvent::ArmPf {
            vif_lockdown: true,
            include_local_networks: false,
            ipv6_vif: false,
            utun_name: Some(utun("utun0")),
        })
        .unwrap();
    assert_eq!(start.mode(), HelperMode::ArmedLockdown);

    type StateKey = (HelperMode, bool, bool);
    let key_of = |m: &HelperLockdownMachine| -> StateKey {
        (m.mode(), m.engine_connected(), m.active_utun().is_some())
    };

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<HelperLockdownMachine> = VecDeque::new();
    visited.insert(format!("{:?}", key_of(&start)));
    queue.push_back(start);

    while let Some(state) = queue.pop_front() {
        assert_ne!(state.mode(), HelperMode::Disarmed);
        assert_ne!(state.mode(), HelperMode::ArmedFailOpen);

        let events = [
            MachineEvent::EngineDisconnected,
            MachineEvent::EngineConnected,
            MachineEvent::UtunOpened {
                utun_name: utun("utun0"),
                ipv6_vif: false,
            },
            MachineEvent::ArmPf {
                vif_lockdown: true,
                include_local_networks: false,
                ipv6_vif: false,
                utun_name: Some(utun("utun0")),
            },
            MachineEvent::ArmPf {
                vif_lockdown: true,
                include_local_networks: true,
                ipv6_vif: true,
                utun_name: None,
            },
            MachineEvent::Tick {
                now_unix_secs: 10_000,
            },
        ];

        for ev in events {
            let mut next = state.clone();
            let effects = next.handle_event(ev.clone()).expect("valid transition");
            if matches!(ev, MachineEvent::EngineDisconnected) {
                assert_eq!(next.mode(), HelperMode::LockdownHold);
                assert_eq!(effects.pf_effect, PfEffect::Apply(PfRuleMode::LockdownHold));
                assert!(effects.flush_non_velum_states);
                assert!(effects.close_retained_utun);
                assert!(!effects.teardown_network_stack);
                assert!(next.active_utun().is_none());
            }
            let k = format!("{:?}", key_of(&next));
            if visited.insert(k) {
                queue.push_back(next);
            }
        }
    }
    assert!(visited.len() >= 3);
}

#[test]
fn model_check_helper_lockdown_machine_captive_expiry_and_boot_recovery() {
    // Exhaustive BFS over `HelperLockdownMachine` seeded from both cold boot and persisted
    // `desired_lockdown = true` boot recovery across discrete clock ticks `t in {100, 150, 401}`
    // and full admin/engine event transitions (V001, volto D169).
    let sample_utun = utun("utun0");
    let make_persisted =
        |mode: HelperMode, include_local: bool, ipv6_vif: bool| PersistedLockdownState {
            schema_version: STATE_SCHEMA_VERSION,
            mode,
            desired_lockdown: true,
            include_local_networks: include_local,
            ipv6_vif,
            pf_token: Some("777777".to_owned()),
            installed_routes: Vec::new(),
            owned_system_proxy: None,
            updated_unix_secs: 100,
        };

    type StateKey = (HelperMode, bool, bool, bool, bool);
    let key_of = |m: &HelperLockdownMachine| -> StateKey {
        (
            m.mode(),
            m.engine_connected(),
            m.active_utun().is_some(),
            m.include_local_networks(),
            m.ipv6_vif(),
        )
    };

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<HelperLockdownMachine> = VecDeque::new();

    // Seed 1: Cold boot.
    let cold = HelperLockdownMachine::new();
    assert_eq!(cold.mode(), HelperMode::Disarmed);
    visited.insert(format!("{:?}", key_of(&cold)));
    queue.push_back(cold);

    // Seed 2: Boot crash recovery from persisted `desired_lockdown = true` across every lockdown
    // mode (including an interrupted CaptivePortalBypass).
    for persisted_mode in [
        HelperMode::ArmedLockdown,
        HelperMode::LockdownHold,
        HelperMode::CaptivePortalBypass {
            expires_unix_secs: 400,
        },
    ] {
        for include_local in [false, true] {
            for ipv6_vif in [false, true] {
                let (recovered, effects) = HelperLockdownMachine::recover_from_persisted(Some(
                    make_persisted(persisted_mode, include_local, ipv6_vif),
                ));
                assert_eq!(recovered.mode(), HelperMode::LockdownHold);
                assert_eq!(effects.pf_effect, PfEffect::Apply(PfRuleMode::LockdownHold));
                assert!(effects.flush_non_velum_states);
                assert!(recovered.active_utun().is_none());
                assert!(!recovered.engine_connected());
                if visited.insert(format!("{:?}", key_of(&recovered))) {
                    queue.push_back(recovered);
                }
            }
        }
    }

    let mut captive_expiry_transitions = 0usize;
    let mut mid_bypass_disconnect_transitions = 0usize;
    let mut lockdown_hold_states_checked = 0usize;

    while let Some(state) = queue.pop_front() {
        // Invariant 2: Whenever mode is LockdownHold, rendered pf rules omit rule 2 (`utun`) and
        // include rule 5 (`port { 53, 853 }`) and rule 7 (`block return out quick all`).
        if state.mode() == HelperMode::LockdownHold {
            lockdown_hold_states_checked += 1;
            for utun_arg in [state.active_utun(), Some(&sample_utun)] {
                let rules = render_pf_anchor_rules(&PfAnchorParams {
                    mode: PfRuleMode::LockdownHold,
                    velum_user: "_velum",
                    include_local_networks: state.include_local_networks(),
                    ipv6_vif: state.ipv6_vif(),
                    utun_name: utun_arg,
                });
                assert!(
                    !rules.contains("pass quick on utun"),
                    "LockdownHold must omit rule 2: {rules}"
                );
                assert!(
                    rules.contains(
                        "block return out quick proto { tcp, udp } to any port { 53, 853 }"
                    ),
                    "LockdownHold must include rule 5 (53, 853): {rules}"
                );
                assert!(
                    rules.contains("block return out quick all"),
                    "LockdownHold must include rule 7 catch-all: {rules}"
                );
            }
        }

        // Cross-check persistence boot recovery from every reachable state that desires lockdown.
        if state.mode().desires_lockdown() {
            let persisted = state.to_persisted(150);
            assert!(persisted.desired_lockdown);
            let (rebooted, boot_effects) =
                HelperLockdownMachine::recover_from_persisted(Some(persisted));
            assert_eq!(rebooted.mode(), HelperMode::LockdownHold);
            assert_eq!(
                boot_effects.pf_effect,
                PfEffect::Apply(PfRuleMode::LockdownHold)
            );
            assert!(boot_effects.flush_non_velum_states);
        }

        let events = [
            MachineEvent::EngineConnected,
            MachineEvent::UtunOpened {
                utun_name: sample_utun.clone(),
                ipv6_vif: false,
            },
            MachineEvent::UtunOpened {
                utun_name: sample_utun.clone(),
                ipv6_vif: true,
            },
            MachineEvent::ArmPf {
                vif_lockdown: true,
                include_local_networks: false,
                ipv6_vif: false,
                utun_name: Some(sample_utun.clone()),
            },
            MachineEvent::ArmPf {
                vif_lockdown: true,
                include_local_networks: true,
                ipv6_vif: true,
                utun_name: None,
            },
            MachineEvent::ArmPf {
                vif_lockdown: false,
                include_local_networks: false,
                ipv6_vif: false,
                utun_name: Some(sample_utun.clone()),
            },
            MachineEvent::AdminCaptivePortalBypass {
                duration_secs: 300,
                now_unix_secs: 100,
            },
            MachineEvent::Tick { now_unix_secs: 100 },
            MachineEvent::Tick { now_unix_secs: 150 },
            MachineEvent::Tick { now_unix_secs: 401 },
            MachineEvent::EngineDisconnected,
            MachineEvent::DisarmPf,
            MachineEvent::AdminDisarmLockdown,
        ];

        for ev in events {
            let mut next = state.clone();
            match next.handle_event(ev.clone()) {
                Ok(effects) => {
                    if let (
                        HelperMode::CaptivePortalBypass { expires_unix_secs },
                        MachineEvent::Tick { now_unix_secs },
                    ) = (state.mode(), &ev)
                    {
                        if *now_unix_secs < expires_unix_secs {
                            assert_eq!(next.mode(), state.mode());
                            assert_eq!(effects.pf_effect, PfEffect::NoChange);
                        } else {
                            // Invariant 1: CaptivePortalBypass expiry ALWAYS rearms ArmedLockdown
                            // or LockdownHold, NEVER Disarmed or ArmedFailOpen.
                            captive_expiry_transitions += 1;
                            assert_ne!(next.mode(), HelperMode::Disarmed);
                            assert_ne!(next.mode(), HelperMode::ArmedFailOpen);
                            if state.engine_connected() && state.active_utun().is_some() {
                                assert_eq!(next.mode(), HelperMode::ArmedLockdown);
                                assert_eq!(
                                    effects.pf_effect,
                                    PfEffect::Apply(PfRuleMode::ArmedLockdown)
                                );
                            } else {
                                assert_eq!(next.mode(), HelperMode::LockdownHold);
                                assert_eq!(
                                    effects.pf_effect,
                                    PfEffect::Apply(PfRuleMode::LockdownHold)
                                );
                                assert!(next.active_utun().is_none());
                            }
                            assert!(effects.flush_non_velum_states);
                        }
                    }

                    if matches!(state.mode(), HelperMode::CaptivePortalBypass { .. })
                        && matches!(ev, MachineEvent::EngineDisconnected)
                    {
                        mid_bypass_disconnect_transitions += 1;
                        assert!(next.active_utun().is_none());
                        assert!(!next.engine_connected());
                        assert!(matches!(
                            next.mode(),
                            HelperMode::CaptivePortalBypass { .. }
                        ));
                        // Subsequent expiry after mid-bypass disconnect must land in LockdownHold.
                        let mut expired = next.clone();
                        let exp_effects = expired
                            .handle_event(MachineEvent::Tick { now_unix_secs: 401 })
                            .expect("post-disconnect bypass expiry");
                        assert_eq!(expired.mode(), HelperMode::LockdownHold);
                        assert_eq!(
                            exp_effects.pf_effect,
                            PfEffect::Apply(PfRuleMode::LockdownHold)
                        );
                    }

                    if visited.insert(format!("{:?}", key_of(&next))) {
                        queue.push_back(next);
                    }
                }
                Err(_) => {
                    // Only AdminCaptivePortalBypass from non-lockdown modes may fail here.
                    assert!(matches!(ev, MachineEvent::AdminCaptivePortalBypass { .. }));
                    assert!(!state.mode().desires_lockdown());
                }
            }
        }
    }

    assert!(visited.len() >= 24);
    assert!(captive_expiry_transitions >= 4);
    assert!(mid_bypass_disconnect_transitions >= 2);
    assert!(lockdown_hold_states_checked >= 4);
}

#[test]
fn cli_and_cdhash_hex_parser_validate_inputs() {
    let hex = "0123456789abcdefABCDEF012345678901234567";
    let parsed = parse_cdhash_hex(hex).expect("valid 40-char CDHash");
    assert_eq!(parsed[0], 0x01);
    assert_eq!(parsed[19], 0x67);
    assert!(parse_cdhash_hex("abcd").is_err());
    assert!(parse_cdhash_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());

    let cli = HelperCli::try_parse_from([
        "velum-helper",
        "--engine-socket",
        "/tmp/e.sock",
        "--admin-socket",
        "/tmp/a.sock",
        "--state-file",
        "/tmp/state.json",
        "--velum-user",
        "_velum",
        "--velum-uid",
        "501",
        "--velumd-cdhash-hex",
        hex,
    ])
    .expect("CLI parses");
    let cfg = cli.build_server_config().expect("builds server config");
    assert_eq!(cfg.velum_user, "_velum");
    assert!(matches!(
        cfg.engine_auth_policy,
        PeerAuthPolicy::HardenedMachO {
            expected_uid: 501,
            expected_cdhash: Some(_),
            require_hardened_flags: true,
            ..
        }
    ));
    assert!(matches!(
        cfg.admin_auth_policy,
        PeerAuthPolicy::UidAllowlist {
            allow_admin_gid: true,
            ..
        }
    ));
}

#[tokio::test]
async fn end_to_end_ipc_lockdown_crash_recovery_bypass_and_disarm() {
    let dir = tempdir().expect("tempdir");
    let cfg = test_server_config(dir.path());
    let state_file = cfg.state_file.clone();
    let engine_sock = cfg.engine_socket.clone();
    let admin_sock = cfg.admin_socket.clone();

    let backend = Arc::new(MockSystemBackend::new());
    let daemon = HelperDaemon::start(cfg, dyn_backend(&backend))
        .await
        .expect("start helper daemon");

    // 1. Connect authenticated engine and open a utun via SCM_RIGHTS.
    let mut engine = HelperEngineClient::connect(&engine_sock)
        .await
        .expect("connect engine client");
    engine.ping().await.expect("ping");

    let (utun_name, utun_fd) = engine.open_utun(4064, false).await.expect("open_utun");
    assert_eq!(utun_name.as_str(), "utun0");

    // Prove the SCM_RIGHTS fd received by the engine is genuinely readable/writable by writing
    // through the MockSystemBackend peer end before sending the next verb (verifying XNU unp_gc
    // retention as well).
    let (peer_name, mut peer_stream) = backend
        .take_last_utun_peer()
        .expect("mock backend recorded utun peer stream");
    assert_eq!(peer_name, utun_name);
    peer_stream
        .write_all(b"velum-utun-ping")
        .expect("write to mock utun peer");
    let mut received_stream = StdUnixStream::from(utun_fd);
    let mut buf = [0u8; 15];
    received_stream
        .read_exact(&mut buf)
        .expect("read from SCM_RIGHTS utun fd");
    assert_eq!(&buf, b"velum-utun-ping");
    drop(received_stream);
    drop(peer_stream);

    // 2. Configure routes, publish DNS (verifying OverridePrimary = 1 on both IPv4 & IPv6), set
    // system proxy, and arm fail-closed vif-lockdown.
    engine
        .set_routes(
            utun_name.clone(),
            false,
            true,
            false,
            vec!["198.51.100.0/24".to_owned()],
        )
        .await
        .expect("set_routes");
    engine
        .publish_dns(
            "11111111-2222-3333-4444-555555555555".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
            false,
        )
        .await
        .expect("publish_dns");
    engine
        .set_system_proxy(Some(6152), Some(6153), vec!["localhost".to_owned()])
        .await
        .expect("set_system_proxy");
    engine
        .arm_pf(true, false, false, Some(utun_name.clone()))
        .await
        .expect("arm_pf");

    backend.inspect(|log| {
        assert_eq!(log.published_dns.len(), 1);
        let script = &log.published_dns_scripts[0];
        assert!(script.contains(&format!(
            "d.add OverridePrimary # 1\nset {VELUM_DNS_SERVICE_KEY}/IPv4"
        )));
        assert!(script.contains(&format!(
            "d.add OverridePrimary # 1\nset {VELUM_DNS_SERVICE_KEY}/IPv6"
        )));
        let rules = log.applied_pf_rules.last().expect("pf rules applied");
        assert!(rules.contains("pass quick on utun0 all"));
        assert!(rules.contains("block return out quick all"));
        assert_eq!(log.flush_non_velum_states_count, 1);
    });

    // Verify 0600 permissions and ArmedLockdown persisted on disk.
    let mode_bits = std::fs::metadata(&state_file)
        .expect("state file exists")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode_bits, 0o600);
    let saved = load_persisted_state(&state_file)
        .expect("read state")
        .expect("persisted state");
    assert_eq!(saved.mode, HelperMode::ArmedLockdown);
    assert!(saved.desired_lockdown);
    assert!(saved.pf_token.is_some());

    let mut admin = HelperAdminClient::connect(&admin_sock)
        .await
        .expect("connect admin client");
    assert_eq!(
        admin.get_status().await.expect("get_status"),
        AdminHelperResponse::Status {
            mode: LockdownModeState::ArmedLockdown {
                utun_name: utun("utun0"),
            },
            pf_anchor_loaded: true,
            engine_connected: true,
        }
    );

    // 3. Simulate `kill -9 velumd` by abruptly dropping the engine socket.
    drop(engine);

    let hold_state = wait_for_state(&daemon, Duration::from_secs(2), |s| {
        matches!(s, LockdownModeState::LockdownHold)
    })
    .await;
    assert_eq!(hold_state, LockdownModeState::LockdownHold);

    backend.inspect(|log| {
        let latest = log.applied_pf_rules.last().expect("LockdownHold ruleset");
        assert!(
            !latest.contains("pass quick on utun"),
            "LockdownHold must strip rule 2 utun: {latest}"
        );
        assert!(latest.contains("block return out quick all"));
        assert_eq!(log.flush_non_velum_states_count, 2);
        assert_eq!(log.clear_routes_count, 0);
        assert_eq!(log.unpublish_dns_count, 0);
    });
    let saved_hold = load_persisted_state(&state_file)
        .expect("read state")
        .expect("persisted state");
    assert_eq!(saved_hold.mode, HelperMode::LockdownHold);
    assert!(saved_hold.desired_lockdown);

    // 4. Reconnect `velumd` -> auto-recover cleanly back to `ArmedLockdown` on `utun1`.
    let mut engine2 = HelperEngineClient::connect(&engine_sock)
        .await
        .expect("reconnect engine");
    let (utun_name2, _utun_fd2) = engine2.open_utun(4064, false).await.expect("open_utun 2");
    assert_eq!(utun_name2.as_str(), "utun1");
    engine2
        .arm_pf(true, false, false, Some(utun_name2.clone()))
        .await
        .expect("rearm pf");
    assert_eq!(
        admin.get_status().await.expect("status after rearm"),
        AdminHelperResponse::Status {
            mode: LockdownModeState::ArmedLockdown {
                utun_name: utun("utun1"),
            },
            pf_anchor_loaded: true,
            engine_connected: true,
        }
    );

    // 5. Drop engine again -> enter `LockdownHold` -> trigger 2-second `CaptivePortalBypass`
    // (2s guarantees >= 1s of slack across integer UNIX-second boundaries) -> verify rule 7
    // suspended and automatic rearm to `LockdownHold` after expiry.
    drop(engine2);
    let _ = wait_for_state(&daemon, Duration::from_secs(2), |s| {
        matches!(s, LockdownModeState::LockdownHold)
    })
    .await;

    let bypass_mode = admin
        .captive_portal_bypass(2)
        .await
        .expect("captive_portal_bypass(2)");
    assert!(matches!(
        bypass_mode,
        LockdownModeState::CaptivePortalBypass { .. }
    ));
    backend.inspect(|log| {
        let latest = log.applied_pf_rules.last().expect("bypass ruleset");
        assert!(!latest.contains("block return out quick all"));
        assert!(!latest.contains("pass quick on utun"));
    });

    // Wait for automatic background expiry timer to rearm `LockdownHold`.
    let rearmed = wait_for_state(&daemon, Duration::from_secs(4), |s| {
        matches!(s, LockdownModeState::LockdownHold)
    })
    .await;
    assert_eq!(rearmed, LockdownModeState::LockdownHold);
    backend.inspect(|log| {
        let latest = log.applied_pf_rules.last().expect("rearmed ruleset");
        assert!(latest.contains("block return out quick all"));
        assert!(!latest.contains("pass quick on utun"));
    });

    // 6. Emergency admin disarm while `velumd` is dead -> clean `Disarmed` restore.
    let disarmed = admin
        .emergency_disarm_lockdown()
        .await
        .expect("emergency_disarm_lockdown");
    assert_eq!(disarmed, LockdownModeState::Disarmed);
    backend.inspect(|log| {
        assert_eq!(log.disabled_pf_tokens.len(), 1);
        assert!(log.disabled_pf_tokens[0].is_some());
        assert_eq!(log.clear_routes_count, 1);
        assert_eq!(log.unpublish_dns_count, 1);
        assert_eq!(log.clear_system_proxy_count, 1);
    });
    let saved_final = load_persisted_state(&state_file)
        .expect("read final state")
        .expect("persisted final state");
    assert_eq!(saved_final.mode, HelperMode::Disarmed);
    assert!(!saved_final.desired_lockdown);
    assert!(saved_final.pf_token.is_none());

    daemon.shutdown().await;
}

#[tokio::test]
async fn boot_crash_recovery_enforces_lockdown_hold_before_any_client_connects() {
    let dir = tempdir().expect("tempdir");
    let cfg = test_server_config(dir.path());

    // Pre-populate `lockdown-state.json` simulating a reboot or crash during `ArmedLockdown`.
    let persisted = PersistedLockdownState {
        schema_version: STATE_SCHEMA_VERSION,
        mode: HelperMode::ArmedLockdown,
        desired_lockdown: true,
        include_local_networks: false,
        ipv6_vif: false,
        pf_token: Some("424242".to_owned()),
        installed_routes: Vec::new(),
        owned_system_proxy: None,
        updated_unix_secs: 1_700_000_000,
    };
    save_persisted_state(&cfg.state_file, &persisted).expect("seed persisted state");

    let backend = Arc::new(MockSystemBackend::new());
    let daemon = HelperDaemon::start(cfg.clone(), dyn_backend(&backend))
        .await
        .expect("boot helper daemon");

    // Immediately upon boot (before any engine or admin client connects), `LockdownHold` must be
    // active with rule 2 absent and non-`_velum` states flushed.
    assert_eq!(
        daemon.current_ipc_state().await,
        LockdownModeState::LockdownHold
    );
    backend.inspect(|log| {
        assert_eq!(log.applied_pf_rules.len(), 1);
        let boot_rules = &log.applied_pf_rules[0];
        assert!(!boot_rules.contains("pass quick on utun"));
        assert!(boot_rules.contains("block return out quick all"));
        assert!(
            boot_rules
                .contains("block return out quick proto { tcp, udp } to any port { 53, 853 }")
        );
        assert_eq!(log.flush_non_velum_states_count, 1);
    });

    let recovered = load_persisted_state(&cfg.state_file)
        .expect("read recovered state")
        .expect("state exists");
    assert_eq!(recovered.mode, HelperMode::LockdownHold);
    assert_eq!(recovered.pf_token.as_deref(), Some("424242"));

    daemon.shutdown().await;
}

#[tokio::test]
async fn fail_open_disconnect_restores_dns_routes_proxy_and_pf_within_200ms() {
    let dir = tempdir().expect("tempdir");
    let cfg = test_server_config(dir.path());
    let engine_sock = cfg.engine_socket.clone();

    let backend = Arc::new(MockSystemBackend::new());
    let daemon = HelperDaemon::start(cfg, dyn_backend(&backend))
        .await
        .expect("start helper daemon");

    let mut engine = HelperEngineClient::connect(&engine_sock)
        .await
        .expect("connect engine");
    let (utun_name, _fd) = engine.open_utun(4064, false).await.expect("open_utun");
    engine
        .set_routes(utun_name.clone(), false, false, false, vec![])
        .await
        .expect("set_routes");
    engine
        .publish_dns(
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
            false,
        )
        .await
        .expect("publish_dns");
    engine
        .set_system_proxy(Some(6152), None, vec![])
        .await
        .expect("set_system_proxy");
    engine
        .arm_pf(false, false, false, Some(utun_name))
        .await
        .expect("arm_pf fail-open");

    assert_eq!(
        daemon.current_ipc_state().await,
        LockdownModeState::ArmedFailOpen
    );

    let dropped_at = Instant::now();
    drop(engine);

    let state = wait_for_state(&daemon, Duration::from_millis(200), |s| {
        matches!(s, LockdownModeState::Disarmed)
    })
    .await;
    assert_eq!(state, LockdownModeState::Disarmed);
    assert!(
        dropped_at.elapsed() < Duration::from_millis(200),
        "fail-open teardown took {:?}",
        dropped_at.elapsed()
    );

    backend.inspect(|log| {
        assert_eq!(log.disabled_pf_tokens.len(), 1);
        assert_eq!(log.clear_routes_count, 1);
        assert_eq!(log.unpublish_dns_count, 1);
        assert_eq!(log.clear_system_proxy_count, 1);
    });

    daemon.shutdown().await;
}

#[tokio::test]
async fn unauthorized_admin_peer_is_rejected_pre_frame() {
    let dir = tempdir().expect("tempdir");
    let mut cfg = test_server_config(dir.path());
    cfg.admin_auth_policy = PeerAuthPolicy::UidAllowlist {
        allowed_uids: vec![u32::MAX - 1],
        allow_admin_gid: false,
    };
    let admin_sock = cfg.admin_socket.clone();

    let backend = Arc::new(MockSystemBackend::new());
    let daemon = HelperDaemon::start(cfg, dyn_backend(&backend))
        .await
        .expect("start helper daemon");

    let mut admin = HelperAdminClient::connect(&admin_sock)
        .await
        .expect("unix connect succeeds before server-side peer verify drops stream");
    let err = admin
        .get_status()
        .await
        .expect_err("server must drop unauthorized admin peer before reading/replying");
    assert!(
        !err.to_string().is_empty(),
        "expected framing/IO rejection error"
    );

    daemon.shutdown().await;
}

#[tokio::test]
async fn socket_toctou_refuses_regular_file_symlink_and_symlinked_parent() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().expect("tempdir");

    // 1. Regular file at socket path must not be unlinked or bound over.
    let regular_file = dir.path().join("not-a-socket.txt");
    std::fs::write(&regular_file, b"keep-me").expect("write regular file");
    assert!(remove_socket_if_present(&regular_file).is_err());
    assert!(bind_unix_socket(&regular_file, 0o666).is_err());
    assert_eq!(
        std::fs::read(&regular_file).expect("regular file intact"),
        b"keep-me"
    );

    // 2. Symlink at socket path (even pointing to a real file) must not be unlinked.
    let symlink_sock = dir.path().join("symlink.sock");
    symlink(&regular_file, &symlink_sock).expect("create symlink");
    assert!(remove_socket_if_present(&symlink_sock).is_err());
    assert!(bind_unix_socket(&symlink_sock, 0o666).is_err());
    assert!(std::fs::symlink_metadata(&symlink_sock).is_ok());
    assert_eq!(
        std::fs::read(&regular_file).expect("symlink target intact"),
        b"keep-me"
    );

    // 3. Symlinked parent directory must be rejected by both `bind_unix_socket` and
    //    `save_persisted_state`.
    let real_sub = dir.path().join("real-sub");
    std::fs::create_dir(&real_sub).expect("create real_sub");
    let link_parent = dir.path().join("link-parent");
    symlink(&real_sub, &link_parent).expect("create parent symlink");
    assert!(bind_unix_socket(&link_parent.join("helper.sock"), 0o666).is_err());

    let persisted = PersistedLockdownState {
        schema_version: STATE_SCHEMA_VERSION,
        mode: HelperMode::Disarmed,
        desired_lockdown: false,
        include_local_networks: false,
        ipv6_vif: false,
        pf_token: None,
        installed_routes: Vec::new(),
        owned_system_proxy: None,
        updated_unix_secs: 1_700_000_000,
    };
    assert!(save_persisted_state(&link_parent.join("state.json"), &persisted).is_err());

    // 4. Valid real state dir gets 0o700 enforced on every save even if previously relaxed.
    std::fs::set_permissions(&real_sub, std::fs::Permissions::from_mode(0o755))
        .expect("relax perms");
    save_persisted_state(&real_sub.join("state.json"), &persisted).expect("save ok");
    let mode_bits = std::fs::symlink_metadata(&real_sub)
        .expect("lstat")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode_bits, 0o700);
}

#[tokio::test]
async fn engine_status_captive_bypass_session_fencing_and_route_persistence() {
    let dir = tempdir().expect("tempdir");
    let cfg = test_server_config(dir.path());
    let state_file = cfg.state_file.clone();
    let engine_sock = cfg.engine_socket.clone();

    let backend = Arc::new(MockSystemBackend::new());
    let daemon = HelperDaemon::start(cfg, dyn_backend(&backend))
        .await
        .expect("start helper daemon");

    let mut engine1 = HelperEngineClient::connect(&engine_sock)
        .await
        .expect("connect engine 1");
    assert_eq!(
        engine1.get_status().await.expect("initial status"),
        (LockdownModeState::Disarmed, false)
    );

    let (utun_name, _fd1) = engine1.open_utun(4064, false).await.expect("open_utun");
    engine1
        .set_routes(
            utun_name.clone(),
            false,
            true,
            false,
            vec!["198.51.100.0/24".to_owned()],
        )
        .await
        .expect("set_routes");

    // Verify routes were persisted to `lockdown-state.json`.
    let saved_with_routes = load_persisted_state(&state_file)
        .expect("load state")
        .expect("state present");
    assert!(!saved_with_routes.installed_routes.is_empty());

    // Arm fail-open first and verify non-`_velum` state flush runs on ArmedFailOpen (`[P1-1]`).
    engine1
        .arm_pf(false, false, false, Some(utun_name.clone()))
        .await
        .expect("arm_pf fail-open");
    backend.inspect(|log| {
        assert_eq!(log.flush_non_velum_states_count, 1);
    });

    // Arm fail-closed lockdown and trigger CaptivePortalBypass over `helper-engine.sock`.
    engine1
        .arm_pf(true, false, false, Some(utun_name.clone()))
        .await
        .expect("arm_pf lockdown");
    let (bypass_mode, pf_loaded) = engine1
        .captive_portal_bypass(30)
        .await
        .expect("engine captive_portal_bypass");
    assert!(pf_loaded);
    assert!(matches!(
        bypass_mode,
        LockdownModeState::CaptivePortalBypass { remaining_secs } if remaining_secs > 0
    ));

    // Connect a second engine session; session 1 is now superseded and must be fenced off from
    // mutating verbs (`[P1-2]`).
    let mut engine2 = HelperEngineClient::connect(&engine_sock)
        .await
        .expect("connect engine 2");
    engine2.ping().await.expect("engine 2 ping");

    let fenced_err = engine1
        .disarm_pf()
        .await
        .expect_err("superseded session 1 must be rejected");
    assert!(
        fenced_err.to_string().contains("superseded"),
        "expected superseded error, got: {fenced_err}"
    );

    // Session 2 can still clear routes and disarm cleanly, clearing persisted routes too.
    engine2.clear_routes().await.expect("engine 2 clear_routes");
    let saved_cleared = load_persisted_state(&state_file)
        .expect("load state")
        .expect("state present");
    assert!(saved_cleared.installed_routes.is_empty());
    engine2.disarm_pf().await.expect("engine 2 disarm_pf");

    // Verify dynamic `anpi*` and local VM bridge discovery merges validated host interfaces into
    // Rules 1 and 6 while strictly rejecting `bridge0` and injection payloads.
    let u = utun("utun4");
    let params = PfAnchorParams {
        mode: PfRuleMode::ArmedLockdown,
        velum_user: "_velum",
        include_local_networks: false,
        ipv6_vif: false,
        utun_name: Some(&u),
    };
    let dynamic_rendered = try_render_pf_anchor_rules_with_interfaces(
        &params,
        &["anpi9".to_owned(), "anpi0".to_owned()],
        &[
            "bridge108".to_owned(),
            "vmnet12".to_owned(),
            "vnic4".to_owned(),
            "bridge100".to_owned(),
        ],
    )
    .expect("valid dynamic pf interfaces");
    assert!(dynamic_rendered.contains("anpi7, anpi9 } all no state"));
    assert!(dynamic_rendered.contains("vnic1, bridge108, vmnet12, vnic4 } inet all"));
    assert!(
        try_render_pf_anchor_rules_with_interfaces(&params, &[], &["bridge0".to_owned()]).is_err()
    );
    assert!(try_render_pf_anchor_rules_with_interfaces(&params, &["en0".to_owned()], &[]).is_err());

    backend.set_dynamic_pf_interfaces(vec!["anpi11".to_owned()], vec!["bridge109".to_owned()]);
    engine2
        .arm_pf(true, false, false, Some(utun_name))
        .await
        .expect("re-arm with dynamic interfaces");
    backend.inspect(|log| {
        let latest = log
            .applied_pf_rules
            .last()
            .expect("latest dynamic pf rules");
        assert!(latest.contains("anpi11"));
        assert!(latest.contains("bridge109"));
    });
    engine2
        .disarm_pf()
        .await
        .expect("disarm after dynamic re-arm");

    // Verify `owned_system_proxy` persistence and non-clobbering `networksetup` endpoint matching.
    let active_web =
        "Enabled: Yes\nServer: 127.0.0.1\nPort: 23333\nAuthenticated Proxy Enabled: 0\n";
    let disabled_web =
        "Enabled: No\nServer: 127.0.0.1\nPort: 23333\nAuthenticated Proxy Enabled: 0\n";
    let other_proxy =
        "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
    assert!(networksetup_proxy_matches_endpoint(
        active_web,
        "127.0.0.1",
        23333
    ));
    assert!(!networksetup_proxy_matches_endpoint(
        disabled_web,
        "127.0.0.1",
        23333
    ));
    assert!(!networksetup_proxy_matches_endpoint(
        other_proxy,
        "127.0.0.1",
        23333
    ));

    engine2
        .set_system_proxy(Some(23333), Some(1080), vec!["localhost".to_owned()])
        .await
        .expect("set_system_proxy");
    let saved_proxy = load_persisted_state(&state_file)
        .expect("load state")
        .expect("state present");
    assert_eq!(
        saved_proxy
            .owned_system_proxy
            .as_ref()
            .and_then(|s| s.http_port),
        Some(23333)
    );
    engine2
        .clear_system_proxy()
        .await
        .expect("clear_system_proxy");
    let cleared_proxy = load_persisted_state(&state_file)
        .expect("load state")
        .expect("state present");
    assert!(cleared_proxy.owned_system_proxy.is_none());

    // Backward-compatible schema v1 JSON lacking `owned_system_proxy` must deserialize cleanly.
    let legacy_json = r#"{
      "schema_version": 1,
      "mode": { "mode": "disarmed" },
      "desired_lockdown": false,
      "include_local_networks": false,
      "ipv6_vif": false,
      "pf_token": null,
      "installed_routes": [],
      "updated_unix_secs": 1700000000
    }"#;
    let legacy_parsed: PersistedLockdownState =
        serde_json::from_str(legacy_json).expect("legacy lockdown-state.json parses");
    assert!(legacy_parsed.owned_system_proxy.is_none());

    drop(engine1);
    drop(engine2);
    daemon.shutdown().await;
}
