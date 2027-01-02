//! Privileged macOS system mutation boundary (`PrivilegedSystemBackend`), production
//! `MacOsSystemBackend` using static argv executables, and deterministic `MockSystemBackend` for
//! unprivileged tests (V001).

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use velum_platform_apple::{
    ValidatedIfName, detect_apple_coprocessor_interfaces, detect_local_vm_bridge_interfaces,
    detect_primary_physical_interface,
};
use velum_utun_ffi::{MAX_UTUN_MTU, MIN_UTUN_MTU};

use crate::pf::{
    PF_ANCHOR_NAME, ensure_anchor_in_main_ruleset, extract_pf_filter_rules,
    parse_pfctl_enable_token, pf_reference_token_is_live,
};

/// IPv4 address assigned to Velum's `utun` interface (`198.18.0.1/15`, V001).
pub const UTUN_IPV4_ADDR: &str = "198.18.0.1";

/// IPv4 netmask for the Fake-IP `198.18.0.0/15` prefix (`255.254.0.0`, V001).
pub const UTUN_IPV4_NETMASK: &str = "255.254.0.0";

/// IPv6 address assigned to Velum's `utun` interface when `ipv6-vif = true` (V001).
pub const UTUN_IPV6_ADDR: &str = "fd00:198:18::1";

/// IPv6 prefix length assigned to Velum's `utun` interface when `ipv6-vif = true` (V001).
pub const UTUN_IPV6_PREFIX_LEN: &str = "64";

/// Canonical `SCDynamicStore` temporary service prefix written by `velum-helper` (V001).
pub const VELUM_DNS_SERVICE_KEY: &str = "State:/Network/Service/com.velum.dns";

/// RFC 1918 and IPv4 link-local prefixes excluded from `utun` when `include-local-networks = false`.
pub const LOCAL_IPV4_BYPASS_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// IPv6 ULA prefix excluded from `utun` when `include-local-networks = false` (XNU already
/// installs per-interface scoped `fe80::%<if>/64` link-local routes automatically, so unscoped
/// `fe80::/10` must never be pointed at `en0`).
pub const LOCAL_IPV6_BYPASS_CIDRS: &[&str] = &["fc00::/7"];

/// Velum's four split-default route prefixes (`(is_ipv6, cidr)`) used in fail-open mode and as
/// IPv6 `lo0` `RTF_REJECT` backstops.
pub const SPLIT_DEFAULT_ROUTES: &[(bool, &str)] = &[
    (false, "0.0.0.0/1"),
    (false, "128.0.0.0/1"),
    (true, "::/1"),
    (true, "8000::/1"),
];

/// Eight `lo0` `RTF_REJECT` IPv4 blackhole prefixes covering `1.0.0.0..=255.255.255.255` under
/// `vif-lockdown = true`. Shadowed by `+1-bit` [`IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES`] while `utun`
/// is up, and exposed in 0 us inside XNU `exit1()` the instant `velumd` dies (V007).
pub const IPV4_LOCKDOWN_LO0_REJECT_ROUTES: &[&str] = &[
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/5",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/2",
    "128.0.0.0/1",
];

/// Seventeen `+1-bit` `utun` IPv4 shadow prefixes partitioning `0.0.0.0/0` so every public IPv4
/// destination outranks [`IPV4_LOCKDOWN_LO0_REJECT_ROUTES`] while `velumd`'s `utun` is alive
/// (V007).
pub const IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES: &[&str] = &[
    "0.0.0.0/8",
    "1.0.0.0/9",
    "1.128.0.0/9",
    "2.0.0.0/8",
    "3.0.0.0/8",
    "4.0.0.0/7",
    "6.0.0.0/7",
    "8.0.0.0/6",
    "12.0.0.0/6",
    "16.0.0.0/5",
    "24.0.0.0/5",
    "32.0.0.0/4",
    "48.0.0.0/4",
    "64.0.0.0/3",
    "96.0.0.0/3",
    "128.0.0.0/2",
    "192.0.0.0/2",
];

/// Seventeen disjoint routable-only IPv6 prefixes partitioning `::/0` while strictly excluding
/// `::/10` (`::`, `::1`, `::ffff:0:0/96`), `fe80::/10` (RFC 4291 Link-Local, including Apple T2
/// `iBridge` `en5` `fe80::aede:48ff:fe00:0/104` and physical NIC NDP), and `ff00::/8` (RFC 4291
/// Multicast, including Neighbor Solicitation `ff02::1:ff00:0/104`). Leaving `fe80::/10` and
/// `ff00::/8` uncovered in XNU's unscoped radix tree prevents `rtrequest_common_locked` NDP
/// neighbor-cloning collisions and `ENETUNREACH` on `remoted` T2 heartbeats (`V007`).
pub const IPV6_ROUTABLE_LO0_REJECT_ROUTES: &[&str] = &[
    "40::/10",
    "80::/9",
    "100::/8",
    "200::/7",
    "400::/6",
    "800::/5",
    "1000::/4",
    "2000::/3",
    "4000::/2",
    "8000::/2",
    "c000::/3",
    "e000::/4",
    "f000::/5",
    "f800::/6",
    "fc00::/7",
    "fe00::/9",
    "fec0::/10",
];

/// Thirty-four `+1-bit` `utun` IPv6 shadow prefixes splitting every entry of
/// [`IPV6_ROUTABLE_LO0_REJECT_ROUTES`] into exact halves when `ipv6-vif = true` and
/// `vif-lockdown = true`, outranking `lo0` `RTF_REJECT` while `utun` is up without ever touching
/// `::/10`, `fe80::/10`, or `ff00::/8` (`V007`).
pub const IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES: &[&str] = &[
    "40::/11",
    "60::/11",
    "80::/10",
    "c0::/10",
    "100::/9",
    "180::/9",
    "200::/8",
    "300::/8",
    "400::/7",
    "600::/7",
    "800::/6",
    "c00::/6",
    "1000::/5",
    "1800::/5",
    "2000::/4",
    "3000::/4",
    "4000::/3",
    "6000::/3",
    "8000::/3",
    "a000::/3",
    "c000::/4",
    "d000::/4",
    "e000::/5",
    "e800::/5",
    "f000::/6",
    "f400::/6",
    "f800::/7",
    "fa00::/7",
    "fc00::/8",
    "fd00::/8",
    "fe00::/10",
    "fe40::/10",
    "fec0::/11",
    "fee0::/11",
];

/// Validated routing plan installed onto `utun` and `lo0` (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePlan {
    /// Active validated `utun[0-9]{1,4}` interface name.
    pub utun_name: ValidatedIfName,
    /// When `true`, route `::/1` and `8000::/1` into `utun`; when `false`, install `lo0`
    /// `RTF_REJECT` routes for both IPv6 halves so kernel returns `EHOSTUNREACH` immediately.
    pub ipv6_vif: bool,
    /// Records whether fail-closed `vif-lockdown` is enabled for this route plan (actual physical
    /// egress blocking is enforced by `pf` anchor `com.velum` alongside `lo0` IPv6 reject routes).
    pub vif_lockdown: bool,
    /// When `false`, private LAN prefixes are excluded from `utun` routing.
    pub include_local_networks: bool,
    /// Validated IPv4 exclusion CIDRs (`tun-excluded-routes`).
    pub excluded_v4: Vec<String>,
    /// Validated IPv6 exclusion CIDRs (`tun-excluded-routes`).
    pub excluded_v6: Vec<String>,
}

impl RoutePlan {
    /// Builds a validated [`RoutePlan`] by splitting `excluded_cidrs` into IPv4 and IPv6 lists.
    pub fn from_request(
        utun_name: ValidatedIfName,
        ipv6_vif: bool,
        vif_lockdown: bool,
        include_local_networks: bool,
        excluded_cidrs: Vec<String>,
    ) -> Result<Self> {
        let mut excluded_v4 = Vec::new();
        let mut excluded_v6 = Vec::new();
        for cidr in excluded_cidrs {
            let Some((ip_part, prefix_part)) = cidr.split_once('/') else {
                bail!("invalid CIDR '{cidr}': missing /prefix");
            };
            let prefix: u8 = prefix_part
                .parse()
                .with_context(|| format!("invalid CIDR prefix in '{cidr}'"))?;
            if ip_part.parse::<Ipv4Addr>().is_ok() && prefix <= 32 {
                excluded_v4.push(cidr);
            } else if ip_part.parse::<Ipv6Addr>().is_ok() && prefix <= 128 {
                excluded_v6.push(cidr);
            } else {
                bail!("invalid IP or prefix length in CIDR '{cidr}'");
            }
        }
        Ok(Self {
            utun_name,
            ipv6_vif,
            vif_lockdown,
            include_local_networks,
            excluded_v4,
            excluded_v6,
        })
    }
}

/// Deterministic BSD route action generated from a [`RoutePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedRoute {
    /// `true` for `-inet6`, `false` for `-inet`.
    pub is_ipv6: bool,
    /// Destination CIDR prefix (for example `0.0.0.0/1` or `::/1`).
    pub cidr: String,
    /// Target egress interface or gateway (`utunN`, `lo0`, or physical interface name).
    pub target_interface: String,
    /// When `true`, attaches BSD `-reject` (`RTF_REJECT`) so unmatched packets fail immediately.
    pub reject: bool,
}

fn parse_v4_cidr_bits(cidr: &str) -> Option<(u32, u8)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    Some((u32::from(ip) & mask, prefix))
}

fn parse_v6_cidr_bits(cidr: &str) -> Option<(u128, u8)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    Some((u128::from(ip) & mask, prefix))
}

fn v4_cidr_contains(outer: &str, inner: &str) -> bool {
    let (Some((outer_net, outer_len)), Some((inner_net, inner_len))) =
        (parse_v4_cidr_bits(outer), parse_v4_cidr_bits(inner))
    else {
        return false;
    };
    if outer_len > inner_len {
        return false;
    }
    let outer_mask = if outer_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(outer_len))
    };
    (inner_net & outer_mask) == outer_net
}

fn v6_cidr_contains(outer: &str, inner: &str) -> bool {
    let (Some((outer_net, outer_len)), Some((inner_net, inner_len))) =
        (parse_v6_cidr_bits(outer), parse_v6_cidr_bits(inner))
    else {
        return false;
    };
    if outer_len > inner_len {
        return false;
    }
    let outer_mask = if outer_len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(outer_len))
    };
    (inner_net & outer_mask) == outer_net
}

/// Computes the exact list of BSD route entries for `plan` (V001, V007).
///
/// Under `vif_lockdown = true`, `utun` shadow prefixes are emitted ahead of `lo0` `RTF_REJECT`
/// backstops so forward installation covers every block before arming `RTF_REJECT` and reverse
/// teardown removes `RTF_REJECT` before uncovering `utun`.
#[must_use]
pub fn build_planned_routes(
    plan: &RoutePlan,
    physical_interface: Option<&str>,
) -> Vec<PlannedRoute> {
    let mut routes = Vec::new();
    let utun = plan.utun_name.as_str();

    if plan.vif_lockdown {
        for &shadow in IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES {
            let target = match physical_interface {
                Some(phys_if)
                    if plan
                        .excluded_v4
                        .iter()
                        .any(|excl| v4_cidr_contains(excl, shadow)) =>
                {
                    phys_if
                }
                _ => utun,
            };
            routes.push(PlannedRoute {
                is_ipv6: false,
                cidr: shadow.to_owned(),
                target_interface: target.to_owned(),
                reject: false,
            });
        }
        for &blackhole in IPV4_LOCKDOWN_LO0_REJECT_ROUTES {
            routes.push(PlannedRoute {
                is_ipv6: false,
                cidr: blackhole.to_owned(),
                target_interface: "lo0".to_owned(),
                reject: true,
            });
        }
    } else {
        for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
            routes.push(PlannedRoute {
                is_ipv6: false,
                cidr: cidr.to_owned(),
                target_interface: utun.to_owned(),
                reject: false,
            });
        }
    }

    if plan.ipv6_vif && plan.vif_lockdown {
        for &shadow6 in IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES {
            let bypass_ula = !plan.include_local_networks
                && LOCAL_IPV6_BYPASS_CIDRS
                    .iter()
                    .any(|byp| v6_cidr_contains(byp, shadow6));
            let bypass_excl = plan
                .excluded_v6
                .iter()
                .any(|excl| v6_cidr_contains(excl, shadow6));
            let target = match physical_interface {
                Some(phys_if) if bypass_ula || bypass_excl => phys_if,
                _ => utun,
            };
            routes.push(PlannedRoute {
                is_ipv6: true,
                cidr: shadow6.to_owned(),
                target_interface: target.to_owned(),
                reject: false,
            });
        }
        for &cidr in IPV6_ROUTABLE_LO0_REJECT_ROUTES {
            if !plan.include_local_networks
                && physical_interface.is_some()
                && LOCAL_IPV6_BYPASS_CIDRS.contains(&cidr)
            {
                continue;
            }
            routes.push(PlannedRoute {
                is_ipv6: true,
                cidr: cidr.to_owned(),
                target_interface: "lo0".to_owned(),
                reject: true,
            });
        }
    } else {
        for &cidr in IPV6_ROUTABLE_LO0_REJECT_ROUTES {
            if plan.ipv6_vif
                && !plan.include_local_networks
                && physical_interface.is_some()
                && LOCAL_IPV6_BYPASS_CIDRS.contains(&cidr)
            {
                continue;
            }
            routes.push(PlannedRoute {
                is_ipv6: true,
                cidr: cidr.to_owned(),
                target_interface: if plan.ipv6_vif {
                    utun.to_owned()
                } else {
                    "lo0".to_owned()
                },
                reject: !plan.ipv6_vif,
            });
        }
    }

    if let Some(phys_if) = physical_interface {
        if !plan.include_local_networks {
            for cidr in LOCAL_IPV4_BYPASS_CIDRS {
                routes.push(PlannedRoute {
                    is_ipv6: false,
                    cidr: (*cidr).to_owned(),
                    target_interface: phys_if.to_owned(),
                    reject: false,
                });
            }
            if plan.ipv6_vif {
                for cidr in LOCAL_IPV6_BYPASS_CIDRS {
                    routes.push(PlannedRoute {
                        is_ipv6: true,
                        cidr: (*cidr).to_owned(),
                        target_interface: phys_if.to_owned(),
                        reject: false,
                    });
                }
            }
        }
        for cidr in &plan.excluded_v4 {
            routes.push(PlannedRoute {
                is_ipv6: false,
                cidr: cidr.clone(),
                target_interface: phys_if.to_owned(),
                reject: false,
            });
        }
        if plan.ipv6_vif {
            for cidr in &plan.excluded_v6 {
                routes.push(PlannedRoute {
                    is_ipv6: true,
                    cidr: cidr.clone(),
                    target_interface: phys_if.to_owned(),
                    reject: false,
                });
            }
        }
    }

    routes
}

/// Validated temporary `SCDynamicStore` DNS publication payload (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPublishSpec {
    /// Canonical UUID supplied by `velumd` for correlation.
    pub service_uuid: String,
    /// Ordered DNS resolver addresses (typically `["198.18.0.2"]`).
    pub dns_servers: Vec<IpAddr>,
    /// Whether IPv6 VIF is active (`OverridePrimary = 1` is ALWAYS published on both `IPv4` and
    /// `IPv6` so `configd` never leaves `en0` RA RDNSS as primary IPv6 resolver, V001).
    pub ipv6_vif: bool,
    /// Active `utun` interface bound to the temporary `SCDynamicStore` service so macOS `configd`
    /// (`IPMonitor`) transitions `PrimaryInterface` cleanly without dropping the physical NIC's
    /// interface-scoped default route (`RTF_IFSCOPE`) or NECP path viability (V001).
    #[serde(default)]
    pub utun_name: Option<ValidatedIfName>,
}

/// Renders the exact `/usr/sbin/scutil` stdin script publishing temporary `SCDynamicStore` keys
/// `State:/Network/Service/com.velum.dns/{IPv4,IPv6,DNS}` with `OverridePrimary = 1` on both
/// `IPv4` and `IPv6` (V001).
#[must_use]
pub fn render_scutil_publish_script(spec: &DnsPublishSpec) -> String {
    let servers = if spec.dns_servers.is_empty() {
        "198.18.0.2".to_owned()
    } else {
        spec.dns_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };

    let Some(utun) = spec.utun_name.as_ref().map(ValidatedIfName::as_str) else {
        return format!(
            "d.init\n\
             d.add ServerAddresses * {servers}\n\
             d.add SupplementalMatchDomains * \"\"\n\
             d.add SearchOrder # 1\n\
             d.add VelumServiceUUID {uuid}\n\
             set {key}/DNS\n\
             d.init\n\
             d.add OverridePrimary # 1\n\
             set {key}/IPv4\n\
             d.init\n\
             d.add OverridePrimary # 1\n\
             set {key}/IPv6\n\
             quit\n",
            uuid = spec.service_uuid,
            key = VELUM_DNS_SERVICE_KEY
        );
    };

    let ipv6_block = if spec.ipv6_vif {
        format!(
            "d.init\n\
             d.add InterfaceName {utun}\n\
             d.add Addresses * {v6_addr}\n\
             d.add PrefixLength * # {v6_prefix}\n\
             d.add Router {v6_addr}\n\
             d.add OverridePrimary # 1\n\
             set {key}/IPv6\n",
            v6_addr = UTUN_IPV6_ADDR,
            v6_prefix = UTUN_IPV6_PREFIX_LEN,
            key = VELUM_DNS_SERVICE_KEY,
        )
    } else {
        format!(
            "d.init\n\
             d.add InterfaceName {utun}\n\
             d.add OverridePrimary # 1\n\
             set {key}/IPv6\n",
            key = VELUM_DNS_SERVICE_KEY,
        )
    };

    format!(
        "d.init\n\
         d.add InterfaceName {utun}\n\
         d.add ServerAddresses * {servers}\n\
         d.add SupplementalMatchDomains * \"\"\n\
         d.add SearchOrder # 1\n\
         d.add VelumServiceUUID {uuid}\n\
         set {key}/DNS\n\
         d.init\n\
         d.add InterfaceName {utun}\n\
         d.add Addresses * {v4_addr}\n\
         d.add DestAddresses * {v4_addr}\n\
         d.add SubnetMasks * {v4_mask}\n\
         d.add Router {v4_addr}\n\
         d.add OverridePrimary # 1\n\
         set {key}/IPv4\n\
         {ipv6_block}\
         quit\n",
        uuid = spec.service_uuid,
        key = VELUM_DNS_SERVICE_KEY,
        v4_addr = UTUN_IPV4_ADDR,
        v4_mask = UTUN_IPV4_NETMASK,
    )
}

/// Renders the `/usr/sbin/scutil` stdin script removing all temporary Velum `SCDynamicStore` keys.
#[must_use]
pub fn render_scutil_unpublish_script() -> String {
    format!(
        "remove {key}/DNS\n\
         remove {key}/IPv4\n\
         remove {key}/IPv6\n\
         remove {key}/Proxies\n\
         quit\n",
        key = VELUM_DNS_SERVICE_KEY
    )
}

/// Renders the `/usr/sbin/scutil` stdin script publishing `State:/Network/Service/com.velum.dns/Proxies`
/// so `configd` populates top-level `State:/Network/Global/Proxies` (and `scutil --proxy` /
/// `CFNetworkCopySystemProxySettings()`) whenever Enhanced Mode owns `PrimaryService` (V007).
#[must_use]
pub fn render_scutil_proxy_publish_script(spec: &SystemProxySpec) -> String {
    let mut lines = vec!["d.init".to_owned()];
    if let Some(port) = spec.http_port {
        lines.push("d.add HTTPEnable # 1".to_owned());
        lines.push(format!("d.add HTTPProxy {}", spec.bind_host));
        lines.push(format!("d.add HTTPPort # {port}"));
        lines.push("d.add HTTPSEnable # 1".to_owned());
        lines.push(format!("d.add HTTPSProxy {}", spec.bind_host));
        lines.push(format!("d.add HTTPSPort # {port}"));
    }
    if let Some(port) = spec.socks_port {
        lines.push("d.add SOCKSEnable # 1".to_owned());
        lines.push(format!("d.add SOCKSProxy {}", spec.bind_host));
        lines.push(format!("d.add SOCKSPort # {port}"));
    }
    let safe_exceptions: Vec<&str> = spec
        .skip_hosts
        .iter()
        .map(String::as_str)
        .filter(|h| !h.contains('"') && !h.contains('\'') && !h.contains('\\'))
        .collect();
    if !safe_exceptions.is_empty() {
        lines.push(format!(
            "d.add ExceptionsList * {}",
            safe_exceptions.join(" ")
        ));
    }
    let exclude_simple = spec
        .skip_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case("<local>") || h.eq_ignore_ascii_case("localhost"));
    lines.push(format!(
        "d.add ExcludeSimpleHostnames # {}",
        if exclude_simple { 1 } else { 0 }
    ));
    lines.push(format!("set {VELUM_DNS_SERVICE_KEY}/Proxies"));
    lines.push("quit".to_owned());
    lines.push(String::new());
    lines.join("\n")
}

/// Renders the `/usr/sbin/scutil` stdin script removing Velum's synthetic `Proxies` key.
#[must_use]
pub fn render_scutil_proxy_unpublish_script() -> String {
    format!("remove {VELUM_DNS_SERVICE_KEY}/Proxies\nquit\n")
}

/// Parses `/usr/sbin/networksetup -listnetworkserviceorder` output and selects the active physical
/// network service(s) for system proxy updates, skipping disabled entries (`*`) and virtual VPN
/// services with an empty `Device: ` field so `set_system_proxy` does not spawn dozens of redundant
/// `networksetup` subprocesses across disconnected adapters (V007).
#[must_use]
pub fn parse_macos_active_network_services(
    order_output: &str,
    primary_iface: Option<&str>,
) -> Vec<String> {
    let mut all_physical: Vec<(String, String)> = Vec::new();
    let mut pending_service: Option<String> = None;

    for raw_line in order_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("An asterisk") {
            pending_service = None;
            continue;
        }
        if let Some(svc) = pending_service.take() {
            if let Some(rest) = line.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
                && let Some((_, dev_part)) = rest.split_once("Device:")
            {
                let dev = dev_part.trim();
                if !dev.is_empty() {
                    all_physical.push((svc, dev.to_owned()));
                }
            }
            continue;
        }
        if line.starts_with("(*)") || line.starts_with('*') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('(')
            && let Some((num, name)) = rest.split_once(')')
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
        {
            let svc = name.trim();
            if !svc.is_empty() {
                pending_service = Some(svc.to_owned());
            }
        }
    }

    if let Some(primary) = primary_iface {
        let matched: Vec<String> = all_physical
            .iter()
            .filter(|(_, dev)| dev == primary)
            .map(|(svc, _)| svc.clone())
            .collect();
        if !matched.is_empty() {
            return matched;
        }
    }

    all_physical.into_iter().map(|(svc, _)| svc).collect()
}

/// Validated macOS system proxy configuration payload (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxySpec {
    /// Loopback or LAN bind host (`127.0.0.1` by default).
    pub bind_host: String,
    /// Optional non-zero local HTTP proxy port.
    pub http_port: Option<u16>,
    /// Optional non-zero local SOCKS5 proxy port.
    pub socks_port: Option<u16>,
    /// Hostnames and patterns skipped by macOS system proxy clients.
    pub skip_hosts: Vec<String>,
}

impl SystemProxySpec {
    /// Validates that at least one non-zero port is set and every `skip_hosts` entry is printable
    /// ASCII without whitespace or control characters.
    pub fn validate(&self) -> Result<()> {
        if self.http_port.is_none() && self.socks_port.is_none() {
            bail!("SystemProxySpec requires at least one of http_port or socks_port");
        }
        if self.http_port == Some(0) || self.socks_port == Some(0) {
            bail!("SystemProxySpec proxy ports must be non-zero");
        }
        if self.bind_host.is_empty()
            || !self
                .bind_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'))
        {
            bail!("SystemProxySpec bind_host '{}' is invalid", self.bind_host);
        }
        for host in &self.skip_hosts {
            if host.is_empty()
                || host.len() > 255
                || !host.bytes().all(|b| (0x21..=0x7E).contains(&b))
            {
                bail!("SystemProxySpec contains invalid skip_host '{host}'");
            }
        }
        Ok(())
    }
}

/// Abstract privileged OS mutation interface separating production macOS LaunchDaemon execution
/// from deterministic unprivileged unit and integration tests (V001).
pub trait PrivilegedSystemBackend: Send + Sync {
    /// Allocates a new kernel `utun` interface with validated `mtu` and returns `(name, fd)`.
    fn open_utun(&self, mtu: u16, ipv6_vif: bool) -> Result<(ValidatedIfName, OwnedFd)>;

    /// Assigns `198.18.0.1/15` (and `fd00:198:18::1/64` when `ipv6_vif`) and MTU onto `utun_name`.
    fn configure_utun_addresses(
        &self,
        utun_name: &ValidatedIfName,
        mtu: u16,
        ipv6_vif: bool,
    ) -> Result<()>;

    /// Installs split default routes onto `utun` plus optional `lo0` `RTF_REJECT` and exclusions.
    fn set_routes(&self, plan: &RoutePlan) -> Result<()>;

    /// Removes all routes previously installed by Velum.
    fn clear_routes(&self) -> Result<()>;

    /// Returns the list of routes currently tracked as installed by Velum for crash-recovery
    /// persistence.
    fn installed_routes(&self) -> Vec<PlannedRoute> {
        Vec::new()
    }

    /// Seeds the backend's tracked route list from persisted crash-recovery state at startup.
    fn restore_installed_routes(&self, _routes: Vec<PlannedRoute>) {}

    /// Publishes temporary `SCDynamicStore` IPv4/IPv6/DNS override keys.
    fn publish_dns(&self, spec: &DnsPublishSpec) -> Result<()>;

    /// Removes temporary `SCDynamicStore` keys published by Velum.
    fn unpublish_dns(&self) -> Result<()>;

    /// Returns sorted, validated host `(apple_coprocessor_ifaces, local_vm_bridge_ifaces)` to
    /// merge dynamically into `com.velum` Rules 1 and 6 on each `pf` apply (V007).
    fn discover_dynamic_pf_interfaces(&self) -> (Vec<String>, Vec<String>) {
        (Vec::new(), Vec::new())
    }

    /// Ensures `pf` is enabled (`-E`), registers `anchor "com.velum"` ahead of `com.apple/*`
    /// without clobbering existing anchors, loads `ruleset` into `com.velum`, and returns the
    /// active `pfctl -E` reference token.
    fn apply_pf_anchor(
        &self,
        ruleset: &str,
        existing_token: Option<&str>,
    ) -> Result<Option<String>>;

    /// Flushes `pf` anchor `com.velum` (`-a com.velum -F all`) and releases `token` (`-X <token>`).
    fn disable_pf_anchor(&self, token: Option<&str>) -> Result<()>;

    /// Flushes stale non-`_velum` `pf` states so active sockets immediately re-evaluate the updated
    /// `com.velum` anchor (V001).
    fn flush_non_velum_states(&self, velum_user: &str) -> Result<()>;

    /// Configures macOS system HTTP and/or SOCKS5 proxy settings on active network services.
    fn set_system_proxy(&self, spec: &SystemProxySpec) -> Result<()>;

    /// Disables macOS system HTTP and SOCKS5 proxy settings configured by Velum.
    fn clear_system_proxy(&self) -> Result<()>;

    /// Seeds the backend's owned system proxy endpoint from persisted crash-recovery state at
    /// startup so `clear_system_proxy` only clears services still pointing at Velum (V007).
    fn restore_owned_system_proxy(&self, _spec: Option<SystemProxySpec>) {}
}

/// Returns `true` when `networksetup -getwebproxy` / `-getsecurewebproxy` /
/// `-getsocksfirewallproxy` output indicates the proxy is currently enabled (`Enabled: Yes`) and
/// points to `(expected_host, expected_port)` (V007).
#[must_use]
pub fn networksetup_proxy_matches_endpoint(
    output: &str,
    expected_host: &str,
    expected_port: u16,
) -> bool {
    let mut enabled = false;
    let mut server: Option<&str> = None;
    let mut port: Option<u16> = None;
    for line in output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("Enabled") {
            enabled = val.eq_ignore_ascii_case("Yes") || val == "1";
        } else if key.eq_ignore_ascii_case("Server") {
            server = Some(val);
        } else if key.eq_ignore_ascii_case("Port") {
            port = val.parse::<u16>().ok();
        }
    }
    enabled
        && server.is_some_and(|s| s.eq_ignore_ascii_case(expected_host))
        && port == Some(expected_port)
}

/// Production root macOS backend invoking `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/scutil`,
/// `/sbin/pfctl`, and `/usr/sbin/networksetup` strictly via static argv and validated stdin (V001).
#[derive(Debug, Default)]
pub struct MacOsSystemBackend {
    installed_routes: Mutex<Vec<PlannedRoute>>,
    routes_verified_live: AtomicBool,
    proxy_services: Mutex<Vec<String>>,
    owned_system_proxy: Mutex<Option<SystemProxySpec>>,
    physical_v4_gateway: Mutex<Option<(String, Ipv4Addr)>>,
}

impl MacOsSystemBackend {
    /// Creates a new production macOS system backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures and caches the active physical interface's IPv4 default gateway before or during
    /// Enhanced Mode route transitions so `IP_BOUND_IF` sockets always have an interface-scoped
    /// default route (`RTF_IFSCOPE`) on that physical NIC (V001).
    fn capture_physical_v4_gateway(&self, phys_if: &str) -> Option<Ipv4Addr> {
        if let Some(gw) = discover_macos_physical_ipv4_gateway(phys_if) {
            let mut guard = self
                .physical_v4_gateway
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some((phys_if.to_owned(), gw));
            return Some(gw);
        }
        let guard = self
            .physical_v4_gateway
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .filter(|(cached_if, _)| cached_if == phys_if)
            .map(|(_, gw)| *gw)
    }

    /// Ensures `<phys_if>` carries an `RTF_IFSCOPE` IPv4 default route (`default -> <gw>`) in XNU
    /// after `SCDynamicStore` primary-service updates so `IP_BOUND_IF` sockets never fail with
    /// `ENETUNREACH` while `configd` processes notifications asynchronously (V001).
    fn ensure_physical_scoped_default_route(&self) {
        let Some(phys_if) = detect_primary_physical_interface().map(|iface| iface.name) else {
            return;
        };
        let Some(gw) = self.capture_physical_v4_gateway(&phys_if) else {
            return;
        };
        if has_scoped_ipv4_default_gateway(&phys_if, gw) {
            return;
        }
        let gw_str = gw.to_string();
        let args = [
            "-n", "add", "-inet", "default", &gw_str, "-ifscope", &phys_if,
        ];
        if let Err(err) = run_checked("/sbin/route", &args, None)
            && !err.to_string().contains("File exists")
        {
            debug!(
                interface = %phys_if,
                gateway = %gw,
                error = %err,
                "scoped physical default route add returned non-zero status"
            );
        }
    }
}

impl PrivilegedSystemBackend for MacOsSystemBackend {
    fn open_utun(&self, mtu: u16, _ipv6_vif: bool) -> Result<(ValidatedIfName, OwnedFd)> {
        if !(MIN_UTUN_MTU..=MAX_UTUN_MTU).contains(&mtu) {
            bail!("MTU {mtu} outside permitted range {MIN_UTUN_MTU}..={MAX_UTUN_MTU}");
        }
        let (fd, raw_name) = velum_utun_ffi::open_kernel_utun(None, mtu)
            .with_context(|| format!("failed to open kernel utun with MTU {mtu}"))?;
        let name = ValidatedIfName::parse(&raw_name)
            .map_err(|err| anyhow!("kernel returned invalid utun name '{raw_name}': {err}"))?;
        // A newly allocated kernel `utun` fd starts with an empty routing table even when XNU
        // recycles a previously used `utunN` index (such as `utun4` across daemon restarts), so
        // the next `set_routes` call must install every `utun` prefix rather than skipping entries
        // remembered from a prior `utun` lifetime.
        self.routes_verified_live.store(false, Ordering::Relaxed);
        Ok((name, fd))
    }

    fn configure_utun_addresses(
        &self,
        utun_name: &ValidatedIfName,
        mtu: u16,
        ipv6_vif: bool,
    ) -> Result<()> {
        if !(MIN_UTUN_MTU..=MAX_UTUN_MTU).contains(&mtu) {
            bail!("MTU {mtu} outside permitted range {MIN_UTUN_MTU}..={MAX_UTUN_MTU}");
        }
        let mtu_str = mtu.to_string();
        let v4_args = [
            utun_name.as_str(),
            "inet",
            UTUN_IPV4_ADDR,
            UTUN_IPV4_ADDR,
            "netmask",
            UTUN_IPV4_NETMASK,
            "mtu",
            &mtu_str,
            "up",
        ];
        run_ifconfig_clearing_stale_utun_routes(utun_name.as_str(), false, &v4_args)?;

        if ipv6_vif {
            let v6_args = [
                utun_name.as_str(),
                "inet6",
                UTUN_IPV6_ADDR,
                "prefixlen",
                UTUN_IPV6_PREFIX_LEN,
                "up",
            ];
            run_ifconfig_clearing_stale_utun_routes(utun_name.as_str(), true, &v6_args)?;
        }
        Ok(())
    }

    fn set_routes(&self, plan: &RoutePlan) -> Result<()> {
        let physical = detect_primary_physical_interface().map(|iface| iface.name);
        if let Some(ref phys_if) = physical {
            let _ = self.capture_physical_v4_gateway(phys_if);
        }
        // Install the physical NIC's `RTF_IFSCOPE` default route BEFORE directing host traffic
        // into `utun` so `_velum`'s `IP_BOUND_IF` outbound sockets never see a transient
        // `ENETUNREACH` window during tunnel bring-up (V007).
        self.ensure_physical_scoped_default_route();
        let can_reuse_live = self.routes_verified_live.load(Ordering::Relaxed);
        let prev_routes = self
            .installed_routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let planned = build_planned_routes(plan, physical.as_deref());
        let mut installed = Vec::with_capacity(planned.len());

        for entry in planned {
            if can_reuse_live && prev_routes.contains(&entry) {
                installed.push(entry);
                continue;
            }
            let family = if entry.is_ipv6 { "-inet6" } else { "-inet" };
            // When roaming moves a Velum-owned prefix (such as RFC 1918 LAN bypasses) from an
            // older interface to a new primary interface (including across a daemon restart),
            // delete the older Velum-owned route first so `route add` succeeds instead of hitting
            // `File exists`.
            if let Some(old) = prev_routes.iter().find(|r| {
                r.is_ipv6 == entry.is_ipv6
                    && r.cidr == entry.cidr
                    && (r.target_interface != entry.target_interface || r.reject != entry.reject)
            }) {
                if old.target_interface.is_empty() {
                    let _ = run_checked(
                        "/sbin/route",
                        &["-n", "delete", family, "-net", &old.cidr],
                        None,
                    );
                } else {
                    let _ = run_checked(
                        "/sbin/route",
                        &[
                            "-n",
                            "delete",
                            family,
                            "-net",
                            &old.cidr,
                            "-ifp",
                            &old.target_interface,
                        ],
                        None,
                    );
                }
            }
            let mut args: Vec<&str> = vec!["-n", "add", family, "-net", &entry.cidr];
            if entry.reject {
                args.push("-reject");
            }
            args.push("-interface");
            args.push(&entry.target_interface);
            match run_checked("/sbin/route", &args, None) {
                Ok(_) => installed.push(entry),
                Err(err) if is_velum_owned_global_route(&entry) => {
                    // Delete and re-add Velum's owned global/shadow/reject prefixes because BSD
                    // `route change` ORs `rtm_flags` without clearing `RTF_REJECT` when switching
                    // a prefix such as `128.0.0.0/1` or `::/1` between `lo0 -reject` and `utun`.
                    let _ = run_checked(
                        "/sbin/route",
                        &["-n", "delete", family, "-net", &entry.cidr],
                        None,
                    );
                    run_checked("/sbin/route", &args, None).with_context(|| {
                        format!(
                            "failed to replace Velum route {} -> {} (initial add error: {err})",
                            entry.cidr, entry.target_interface
                        )
                    })?;
                    installed.push(entry);
                }
                Err(err) if err.to_string().contains("File exists") => {
                    if prev_routes.contains(&entry) {
                        // A Velum-owned physical-interface route (such as an RFC 1918 LAN bypass)
                        // survived a `utun` recycle; retain ownership in `installed` so the stale
                        // sweep below does not delete it and `clear_routes` still tears it down.
                        installed.push(entry);
                    } else {
                        // Preserve pre-existing macOS LAN, link-local, and physical subnet routes
                        // and omit them from `installed_routes` so teardown never deletes host
                        // routes.
                        debug!(
                            cidr = %entry.cidr,
                            target = %entry.target_interface,
                            "preserving pre-existing host route"
                        );
                    }
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to install route {} -> {}",
                            entry.cidr, entry.target_interface
                        )
                    });
                }
            }
        }

        info!(
            utun = %plan.utun_name,
            ipv6_vif = plan.ipv6_vif,
            vif_lockdown = plan.vif_lockdown,
            installed_count = installed.len(),
            "installed utun route plan"
        );
        let stale_previous: Vec<PlannedRoute> = {
            let mut guard = self
                .installed_routes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let prev = std::mem::replace(&mut *guard, installed.clone());
            prev.into_iter()
                .filter(|old| {
                    !installed
                        .iter()
                        .any(|cur| cur.is_ipv6 == old.is_ipv6 && cur.cidr == old.cidr)
                })
                .collect()
        };
        // Remove prefixes from the prior plan that are no longer part of the new plan (for
        // example when toggling live between 17+8 lockdown shadow routes and 2 fail-open routes)
        // in reverse order so `lo0 -reject` backstops clear before uncovering `utun`.
        for old in stale_previous.into_iter().rev() {
            let family = if old.is_ipv6 { "-inet6" } else { "-inet" };
            if old.target_interface.is_empty() {
                let _ = run_checked(
                    "/sbin/route",
                    &["-n", "delete", family, "-net", &old.cidr],
                    None,
                );
            } else {
                let _ = run_checked(
                    "/sbin/route",
                    &[
                        "-n",
                        "delete",
                        family,
                        "-net",
                        &old.cidr,
                        "-ifp",
                        &old.target_interface,
                    ],
                    None,
                );
            }
        }
        self.routes_verified_live.store(true, Ordering::Relaxed);
        self.ensure_physical_scoped_default_route();
        Ok(())
    }

    fn clear_routes(&self) -> Result<()> {
        self.routes_verified_live.store(false, Ordering::Relaxed);
        let routes = {
            let mut guard = self
                .installed_routes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *guard)
        };
        if routes.is_empty() {
            // Even when persisted route state is empty, sweep all Velum split-default, `lo0`
            // `RTF_REJECT` backstop, and `utun` shadow prefixes so orphaned routes never strand
            // host networking (V001, V007).
            for &cidr in IPV4_LOCKDOWN_LO0_REJECT_ROUTES {
                let _ = run_checked(
                    "/sbin/route",
                    &["-n", "delete", "-inet", "-net", cidr, "-ifp", "lo0"],
                    None,
                );
            }
            for &cidr in IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES {
                let _ = run_checked(
                    "/sbin/route",
                    &["-n", "delete", "-inet", "-net", cidr],
                    None,
                );
            }
            for &cidr in IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES {
                let _ = run_checked(
                    "/sbin/route",
                    &["-n", "delete", "-inet6", "-net", cidr],
                    None,
                );
            }
            for &cidr in IPV6_ROUTABLE_LO0_REJECT_ROUTES {
                let _ = run_checked(
                    "/sbin/route",
                    &["-n", "delete", "-inet6", "-net", cidr],
                    None,
                );
            }
            for &(is_ipv6, cidr) in SPLIT_DEFAULT_ROUTES {
                let family = if is_ipv6 { "-inet6" } else { "-inet" };
                let args = ["-n", "delete", family, "-net", cidr];
                if let Err(err) = run_checked("/sbin/route", &args, None) {
                    debug!(
                        cidr,
                        error = %err,
                        "ignoring missing split-default route during fallback clear_routes"
                    );
                }
            }
            return Ok(());
        }
        for entry in routes.into_iter().rev() {
            let family = if entry.is_ipv6 { "-inet6" } else { "-inet" };
            let res = if entry.target_interface.is_empty() {
                run_checked(
                    "/sbin/route",
                    &["-n", "delete", family, "-net", entry.cidr.as_str()],
                    None,
                )
            } else {
                // Verify `-ifp <target_interface>` in the live kernel routing table so teardown
                // never removes a prefix subsequently claimed by another VPN or physical NIC (V007).
                run_checked(
                    "/sbin/route",
                    &[
                        "-n",
                        "delete",
                        family,
                        "-net",
                        entry.cidr.as_str(),
                        "-ifp",
                        entry.target_interface.as_str(),
                    ],
                    None,
                )
            };
            if let Err(err) = res {
                debug!(
                    cidr = %entry.cidr,
                    target = %entry.target_interface,
                    error = %err,
                    "ignoring missing or reassigned route during clear_routes"
                );
            }
        }
        Ok(())
    }

    fn installed_routes(&self) -> Vec<PlannedRoute> {
        self.installed_routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn restore_installed_routes(&self, routes: Vec<PlannedRoute>) {
        // Routes loaded from `lockdown-state.json` on helper startup are retained strictly for
        // `clear_routes` teardown; XNU destroys `utunN` routes automatically when the prior
        // `velumd` fd closes, so `routes_verified_live` must stay `false`.
        self.routes_verified_live.store(false, Ordering::Relaxed);
        let mut guard = self
            .installed_routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = routes;
    }

    fn publish_dns(&self, spec: &DnsPublishSpec) -> Result<()> {
        if let Some(phys_if) = detect_primary_physical_interface().map(|iface| iface.name) {
            let _ = self.capture_physical_v4_gateway(&phys_if);
        }
        let script = render_scutil_publish_script(spec);
        let _ = run_checked("/usr/sbin/scutil", &[], Some(script.as_bytes()))?;
        // Allow `configd` (`IPMonitor`) a brief window to process the `SCDynamicStore` primary
        // transition, then ensure the physical NIC's `RTF_IFSCOPE` default route is present before
        // returning to `velumd`.
        std::thread::sleep(std::time::Duration::from_millis(60));
        self.ensure_physical_scoped_default_route();
        // If System Proxy is already enabled when Enhanced Mode starts, publish `Proxies` under
        // `com.velum.dns` so `configd` populates top-level `State:/Network/Global/Proxies` (V007).
        let owned_proxy = self
            .owned_system_proxy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(proxy_spec) = owned_proxy {
            let proxy_script = render_scutil_proxy_publish_script(&proxy_spec);
            let _ = run_checked("/usr/sbin/scutil", &[], Some(proxy_script.as_bytes()));
        }
        Ok(())
    }

    fn unpublish_dns(&self) -> Result<()> {
        let script = render_scutil_unpublish_script();
        let _ = run_checked("/usr/sbin/scutil", &[], Some(script.as_bytes()))?;
        Ok(())
    }

    fn discover_dynamic_pf_interfaces(&self) -> (Vec<String>, Vec<String>) {
        (
            detect_apple_coprocessor_interfaces(),
            detect_local_vm_bridge_interfaces(),
        )
    }

    fn apply_pf_anchor(
        &self,
        ruleset: &str,
        existing_token: Option<&str>,
    ) -> Result<Option<String>> {
        let verified_existing = existing_token.and_then(|tok| {
            let Ok((refs_stdout, _)) =
                run_checked_split("/sbin/pfctl", &["-s", "References"], None)
            else {
                return None;
            };
            if pf_reference_token_is_live(&refs_stdout, tok) {
                Some(tok.to_owned())
            } else {
                info!(
                    stale_token = tok,
                    "persisted pfctl -E token is no longer present in kernel; acquiring fresh token"
                );
                None
            }
        });

        let token = match verified_existing {
            Some(tok) => Some(tok),
            None => {
                let enable_out = run_checked("/sbin/pfctl", &["-E"], None)?;
                let parsed = parse_pfctl_enable_token(&enable_out);
                if parsed.is_none() {
                    warn!("pfctl -E succeeded without a parseable reference token");
                }
                parsed
            }
        };

        // Splice `anchor "com.velum"` into the filter-only ruleset (`pfctl -R -f -`) ahead of
        // `anchor "com.apple/*"` so macOS NAT, RDR, scrub, and dummynet rules stay untouched
        // (V001). Use stdout only because macOS `pfctl -sr` writes ALTQ warnings to stderr.
        let (current_main_stdout, _) = run_checked_split("/sbin/pfctl", &["-sr"], None)?;
        let main_was_empty = current_main_stdout.trim().is_empty();
        let base_filter_rules = if main_was_empty {
            let pf_conf = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
            extract_pf_filter_rules(&pf_conf)
        } else {
            current_main_stdout
        };
        let (updated_main, changed) =
            ensure_anchor_in_main_ruleset(&base_filter_rules, PF_ANCHOR_NAME);
        if changed || main_was_empty {
            let _ = run_checked(
                "/sbin/pfctl",
                &["-R", "-f", "-"],
                Some(updated_main.as_bytes()),
            )?;
        }

        let _ = run_checked(
            "/sbin/pfctl",
            &["-a", PF_ANCHOR_NAME, "-f", "-"],
            Some(ruleset.as_bytes()),
        )?;
        info!(anchor = PF_ANCHOR_NAME, "applied pf anchor ruleset");
        Ok(token)
    }

    fn disable_pf_anchor(&self, token: Option<&str>) -> Result<()> {
        let _ = run_checked("/sbin/pfctl", &["-a", PF_ANCHOR_NAME, "-F", "all"], None)?;
        if let Some(tok) = token {
            if !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_alphanumeric()) {
                if let Err(err) = run_checked("/sbin/pfctl", &["-X", tok], None) {
                    // Kernel PF reference tokens vanish across macOS reboots or external `pfctl -d`
                    // resets; once `com.velum` is flushed, never fail disarm on a stale token.
                    warn!(
                        token = tok,
                        error = %err,
                        "ignoring stale or invalid pfctl -X token after flushing com.velum anchor"
                    );
                }
            } else {
                warn!(token = tok, "skipping malformed pfctl -X token");
            }
        }
        info!(anchor = PF_ANCHOR_NAME, "disarmed pf anchor");
        Ok(())
    }

    fn flush_non_velum_states(&self, _velum_user: &str) -> Result<()> {
        // Kill established IPv4 and IPv6 states so existing physical-NIC sockets immediately
        // re-evaluate the newly loaded `com.velum` anchor (V001).
        for net in ["0.0.0.0/0", "::/0"] {
            if let Err(err) = run_checked("/sbin/pfctl", &["-k", net], None) {
                warn!(
                    network = net,
                    error = %err,
                    "pfctl -k state flush returned non-zero status"
                );
            }
        }
        Ok(())
    }

    fn set_system_proxy(&self, spec: &SystemProxySpec) -> Result<()> {
        spec.validate()?;
        let services = list_macos_target_proxy_services()?;
        let already_applied = {
            let owned = self
                .owned_system_proxy
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let tracked = self
                .proxy_services
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            owned.as_ref() == Some(spec)
                && !services.is_empty()
                && services.iter().all(|svc| tracked.contains(svc))
                && macos_any_system_proxy_enabled()
        };
        if !already_applied {
            for svc in &services {
                if let Some(port) = spec.http_port {
                    let port_str = port.to_string();
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setwebproxy", svc, &spec.bind_host, &port_str],
                        None,
                    )?;
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setwebproxystate", svc, "on"],
                        None,
                    )?;
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setsecurewebproxy", svc, &spec.bind_host, &port_str],
                        None,
                    )?;
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setsecurewebproxystate", svc, "on"],
                        None,
                    )?;
                }
                if let Some(port) = spec.socks_port {
                    let port_str = port.to_string();
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setsocksfirewallproxy", svc, &spec.bind_host, &port_str],
                        None,
                    )?;
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setsocksfirewallproxystate", svc, "on"],
                        None,
                    )?;
                }
                if !spec.skip_hosts.is_empty() {
                    let mut args: Vec<&str> = Vec::with_capacity(2 + spec.skip_hosts.len());
                    args.push("-setproxybypassdomains");
                    args.push(svc);
                    for host in &spec.skip_hosts {
                        args.push(host.as_str());
                    }
                    let _ = run_checked("/usr/sbin/networksetup", &args, None)?;
                }
            }
        }
        // Publish `Proxies` on `State:/Network/Service/com.velum.dns/Proxies` so macOS `configd`
        // exposes the active proxy at top-level `State:/Network/Global/Proxies` (`scutil --proxy`
        // and `CFNetworkCopySystemProxySettings()`) while Enhanced Mode owns `PrimaryService`.
        let proxy_script = render_scutil_proxy_publish_script(spec);
        let _ = run_checked("/usr/sbin/scutil", &[], Some(proxy_script.as_bytes()))?;
        {
            let mut guard = self
                .proxy_services
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Union newly configured services across roaming (for example Wi-Fi -> Ethernet) so
            // `clear_system_proxy` disables proxies on every service Velum touched.
            for svc in services {
                if !guard.contains(&svc) {
                    guard.push(svc);
                }
            }
        }
        {
            let mut owned = self
                .owned_system_proxy
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *owned = Some(spec.clone());
        }
        Ok(())
    }

    fn clear_system_proxy(&self) -> Result<()> {
        let owned = {
            let mut guard = self
                .owned_system_proxy
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };
        let services = {
            let mut guard = self
                .proxy_services
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let tracked = std::mem::take(&mut *guard);
            let Some(ref spec) = owned else {
                // Velum does not own any active system proxy configuration; return immediately
                // without spawning `networksetup` or clobbering third-party proxy settings (V007).
                return Ok(());
            };
            let _ = spec;
            if tracked.is_empty() {
                if !macos_any_system_proxy_enabled() {
                    return Ok(());
                }
                list_macos_network_services().unwrap_or_default()
            } else {
                tracked
            }
        };
        let Some(spec) = owned else {
            return Ok(());
        };
        let unpub_proxy = render_scutil_proxy_unpublish_script();
        let _ = run_checked("/usr/sbin/scutil", &[], Some(unpub_proxy.as_bytes()));

        for svc in services {
            if let Some(http_port) = spec.http_port {
                if let Ok((web_out, _)) =
                    run_checked_split("/usr/sbin/networksetup", &["-getwebproxy", &svc], None)
                    && networksetup_proxy_matches_endpoint(&web_out, &spec.bind_host, http_port)
                {
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setwebproxystate", &svc, "off"],
                        None,
                    );
                }
                if let Ok((sec_out, _)) = run_checked_split(
                    "/usr/sbin/networksetup",
                    &["-getsecurewebproxy", &svc],
                    None,
                ) && networksetup_proxy_matches_endpoint(&sec_out, &spec.bind_host, http_port)
                {
                    let _ = run_checked(
                        "/usr/sbin/networksetup",
                        &["-setsecurewebproxystate", &svc, "off"],
                        None,
                    );
                }
            }
            if let Some(socks_port) = spec.socks_port
                && let Ok((socks_out, _)) = run_checked_split(
                    "/usr/sbin/networksetup",
                    &["-getsocksfirewallproxy", &svc],
                    None,
                )
                && networksetup_proxy_matches_endpoint(&socks_out, &spec.bind_host, socks_port)
            {
                let _ = run_checked(
                    "/usr/sbin/networksetup",
                    &["-setsocksfirewallproxystate", &svc, "off"],
                    None,
                );
            }
        }
        Ok(())
    }

    fn restore_owned_system_proxy(&self, spec: Option<SystemProxySpec>) {
        let mut guard = self
            .owned_system_proxy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = spec;
    }
}

fn macos_any_system_proxy_enabled() -> bool {
    let Ok((stdout, _)) = run_checked_split("/usr/sbin/scutil", &["--proxy"], None) else {
        return true;
    };
    stdout.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "HTTPEnable : 1" || trimmed == "HTTPSEnable : 1" || trimmed == "SOCKSEnable : 1"
    })
}

fn is_velum_owned_global_route(entry: &PlannedRoute) -> bool {
    if SPLIT_DEFAULT_ROUTES
        .iter()
        .any(|&(is_ipv6, cidr)| entry.is_ipv6 == is_ipv6 && entry.cidr == cidr)
    {
        return true;
    }
    if !entry.is_ipv6 {
        IPV4_LOCKDOWN_LO0_REJECT_ROUTES.contains(&entry.cidr.as_str())
            || IPV4_LOCKDOWN_UTUN_SHADOW_ROUTES.contains(&entry.cidr.as_str())
    } else {
        IPV6_ROUTABLE_LO0_REJECT_ROUTES.contains(&entry.cidr.as_str())
            || IPV6_LOCKDOWN_UTUN_SHADOW_ROUTES.contains(&entry.cidr.as_str())
    }
}

/// Configures `utun_if` with `/sbin/ifconfig`, retrying on `File exists` while clearing only
/// stale routes and `SCDynamicStore` keys belonging to the address family being configured so
/// `ipv6_vif = true` never deletes the `198.18.0.0/15` IPv4 Fake-IP route (V001).
fn run_ifconfig_clearing_stale_utun_routes(
    utun_if: &str,
    is_ipv6: bool,
    args: &[&str],
) -> Result<()> {
    let ff02_scoped = format!("ff02::%{utun_if}/32");
    let fe80_scoped = format!("fe80::%{utun_if}/64");

    const MAX_ATTEMPTS: usize = 15;
    for attempt in 0..MAX_ATTEMPTS {
        match run_checked("/sbin/ifconfig", args, None) {
            Ok(_) => return Ok(()),
            Err(err) if attempt + 1 < MAX_ATTEMPTS && err.to_string().contains("File exists") => {
                if is_ipv6 {
                    let clear_v6_key =
                        format!("remove {key}/IPv6\nquit\n", key = VELUM_DNS_SERVICE_KEY);
                    let _ = run_checked("/usr/sbin/scutil", &[], Some(clear_v6_key.as_bytes()));
                    for route_args in [
                        &["-n", "delete", "-inet6", "-net", ff02_scoped.as_str()][..],
                        &["-n", "delete", "-inet6", "-net", fe80_scoped.as_str()][..],
                        &["-n", "delete", "-inet6", "-host", UTUN_IPV6_ADDR][..],
                        &["-n", "delete", "-inet6", "-net", "fd00:198:18::/64"][..],
                    ] {
                        let _ = run_checked("/sbin/route", route_args, None);
                    }
                } else {
                    let clear_v4_key =
                        format!("remove {key}/IPv4\nquit\n", key = VELUM_DNS_SERVICE_KEY);
                    let _ = run_checked("/usr/sbin/scutil", &[], Some(clear_v4_key.as_bytes()));
                    for route_args in [
                        &["-n", "delete", "-inet", "-net", "198.18.0.1/32"][..],
                        &["-n", "delete", "-inet", "-host", UTUN_IPV4_ADDR][..],
                        &["-n", "delete", "-inet", "-net", "198.18.0.0/15"][..],
                    ] {
                        let _ = run_checked("/sbin/route", route_args, None);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("loop returns on final attempt")
}

fn parse_route_get_gateway_v4(output: &str, expected_if: &str) -> Option<Ipv4Addr> {
    let mut gateway: Option<Ipv4Addr> = None;
    let mut iface_matches = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:")
            && let Ok(ip) = rest.trim().parse::<Ipv4Addr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && ip.to_string() != UTUN_IPV4_ADDR
        {
            gateway = Some(ip);
        } else if let Some(rest) = trimmed.strip_prefix("interface:")
            && rest.trim() == expected_if
        {
            iface_matches = true;
        }
    }
    if iface_matches { gateway } else { None }
}

fn has_scoped_ipv4_default_gateway(phys_if: &str, expected_gw: Ipv4Addr) -> bool {
    let Ok((stdout, _)) = run_checked_split(
        "/sbin/route",
        &["-n", "get", "-ifscope", phys_if, "default"],
        None,
    ) else {
        return false;
    };
    parse_route_get_gateway_v4(&stdout, phys_if) == Some(expected_gw)
}

fn discover_macos_physical_ipv4_gateway(phys_if: &str) -> Option<Ipv4Addr> {
    if let Ok((stdout, _)) = run_checked_split(
        "/sbin/route",
        &["-n", "get", "-ifscope", phys_if, "default"],
        None,
    ) && let Some(gw) = parse_route_get_gateway_v4(&stdout, phys_if)
    {
        return Some(gw);
    }
    if let Ok((stdout, _)) = run_checked_split("/sbin/route", &["-n", "get", "default"], None)
        && let Some(gw) = parse_route_get_gateway_v4(&stdout, phys_if)
    {
        return Some(gw);
    }
    if let Ok((stdout, _)) = run_checked_split(
        "/usr/sbin/ipconfig",
        &["getoption", phys_if, "router"],
        None,
    ) && let Ok(ip) = stdout.trim().parse::<Ipv4Addr>()
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && ip.to_string() != UTUN_IPV4_ADDR
    {
        return Some(ip);
    }
    // Fallback: inspect DHCP/static `State:/Network/Service/*/IPv4` dictionaries in
    // `SCDynamicStore`, which retain `Router` for `<phys_if>` even while a VPN owns `default`.
    let list_script = "list State:/Network/Service/[^/]+/IPv4\nquit\n";
    let Ok((list_out, _)) =
        run_checked_split("/usr/sbin/scutil", &[], Some(list_script.as_bytes()))
    else {
        return None;
    };
    let mut show_cmd = String::new();
    for line in list_out.lines() {
        if let Some((_, key)) = line.split_once("= ") {
            let key = key.trim();
            if key.starts_with("State:/Network/Service/") && key.ends_with("/IPv4") {
                show_cmd.push_str("show ");
                show_cmd.push_str(key);
                show_cmd.push('\n');
            }
        }
    }
    if show_cmd.is_empty() {
        return None;
    }
    show_cmd.push_str("quit\n");
    let Ok((dicts_out, _)) = run_checked_split("/usr/sbin/scutil", &[], Some(show_cmd.as_bytes()))
    else {
        return None;
    };
    for block in dicts_out.split("<dictionary> {") {
        let mut if_match = false;
        let mut router: Option<Ipv4Addr> = None;
        for line in block.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("InterfaceName :") {
                if rest.trim() == phys_if {
                    if_match = true;
                }
            } else if let Some(rest) = trimmed.strip_prefix("Router :")
                && let Ok(ip) = rest.trim().parse::<Ipv4Addr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && ip.to_string() != UTUN_IPV4_ADDR
            {
                router = Some(ip);
            }
        }
        if if_match && router.is_some() {
            return router;
        }
    }
    None
}

fn list_macos_target_proxy_services() -> Result<Vec<String>> {
    let primary_iface = detect_primary_physical_interface().map(|iface| iface.name);
    if let Ok(order_out) = run_checked(
        "/usr/sbin/networksetup",
        &["-listnetworkserviceorder"],
        None,
    ) {
        let filtered = parse_macos_active_network_services(&order_out, primary_iface.as_deref());
        if !filtered.is_empty() {
            return Ok(filtered);
        }
    }
    list_macos_network_services()
}

fn list_macos_network_services() -> Result<Vec<String>> {
    let out = run_checked("/usr/sbin/networksetup", &["-listallnetworkservices"], None)?;
    let services = out
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(str::to_owned)
        .collect();
    Ok(services)
}

fn run_checked_split(
    binary: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<(String, String)> {
    let mut cmd = Command::new(binary);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn '{binary}'"))?;
    if let Some(input) = stdin_bytes
        && let Some(mut child_stdin) = child.stdin.take()
    {
        child_stdin
            .write_all(input)
            .with_context(|| format!("failed to write stdin to '{binary}'"))?;
    }
    let output = child
        .wait_with_output()
        .with_context(|| format!("failed to wait on '{binary}'"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(anyhow!(
            "'{binary}' exited with {}: stderr='{}' stdout='{}'",
            output.status,
            stderr.trim(),
            stdout.trim()
        ));
    }
    Ok((stdout, stderr))
}

fn run_checked(binary: &str, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<String> {
    let (stdout, stderr) = run_checked_split(binary, args, stdin_bytes)?;
    if stdout.is_empty() {
        Ok(stderr)
    } else if stderr.is_empty() {
        Ok(stdout)
    } else {
        Ok(format!("{stdout}\n{stderr}"))
    }
}

/// Recorded privileged system calls observed by [`MockSystemBackend`] during tests.
#[derive(Debug, Default)]
pub struct MockBackendLog {
    /// `(utun_name, mtu, ipv6_vif)` recorded on each `open_utun` call.
    pub opened_utuns: Vec<(ValidatedIfName, u16, bool)>,
    /// `(utun_name, mtu, ipv6_vif)` recorded on each `configure_utun_addresses` call.
    pub configured_utuns: Vec<(ValidatedIfName, u16, bool)>,
    /// Every [`RoutePlan`] passed to `set_routes`.
    pub route_plans: Vec<RoutePlan>,
    /// Currently tracked routes installed by the mock backend.
    pub tracked_routes: Vec<PlannedRoute>,
    /// Number of times `clear_routes` ran.
    pub clear_routes_count: usize,
    /// Every [`DnsPublishSpec`] passed to `publish_dns`.
    pub published_dns: Vec<DnsPublishSpec>,
    /// Rendered `scutil` scripts generated for each `publish_dns` call.
    pub published_dns_scripts: Vec<String>,
    /// Number of times `unpublish_dns` ran.
    pub unpublish_dns_count: usize,
    /// Exact `pf` anchor rulesets passed to `apply_pf_anchor`, in chronological order.
    pub applied_pf_rules: Vec<String>,
    /// Tokens passed to `disable_pf_anchor`.
    pub disabled_pf_tokens: Vec<Option<String>>,
    /// Number of times `flush_non_velum_states` ran.
    pub flush_non_velum_states_count: usize,
    /// Every [`SystemProxySpec`] passed to `set_system_proxy`.
    pub system_proxies: Vec<SystemProxySpec>,
    /// Number of times `clear_system_proxy` ran.
    pub clear_system_proxy_count: usize,
    /// Peer ends of mock `utun` socketpairs so tests can verify `SCM_RIGHTS` I/O end to end.
    pub utun_peer_ends: Vec<(ValidatedIfName, StdUnixStream)>,
    /// Optional dynamic `(coprocessors, vm_bridges)` injected into `discover_dynamic_pf_interfaces`.
    pub dynamic_pf_interfaces: (Vec<String>, Vec<String>),
}

/// Deterministic, host-safe mock implementation of [`PrivilegedSystemBackend`] for unprivileged
/// unit and integration testing without ever invoking macOS privileged binaries (V001).
#[derive(Debug)]
pub struct MockSystemBackend {
    next_utun: AtomicU32,
    next_token: AtomicU32,
    log: Mutex<MockBackendLog>,
}

impl Default for MockSystemBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockSystemBackend {
    /// Creates an empty [`MockSystemBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_utun: AtomicU32::new(0),
            next_token: AtomicU32::new(1000),
            log: Mutex::new(MockBackendLog::default()),
        }
    }

    /// Runs `f` with read access to the recorded [`MockBackendLog`].
    pub fn inspect<R>(&self, f: impl FnOnce(&MockBackendLog) -> R) -> R {
        let guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&guard)
    }

    /// Configures mock dynamic `(apple_coprocessors, local_vm_bridges)` returned to `velum-helper`
    /// during `pf` anchor rendering in tests (V007).
    pub fn set_dynamic_pf_interfaces(&self, coprocessors: Vec<String>, vm_bridges: Vec<String>) {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.dynamic_pf_interfaces = (coprocessors, vm_bridges);
    }

    /// Takes the peer end of the most recently created mock `utun` socketpair for I/O verification.
    pub fn take_last_utun_peer(&self) -> Option<(ValidatedIfName, StdUnixStream)> {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.utun_peer_ends.pop()
    }
}

impl PrivilegedSystemBackend for MockSystemBackend {
    fn open_utun(&self, mtu: u16, ipv6_vif: bool) -> Result<(ValidatedIfName, OwnedFd)> {
        if !(MIN_UTUN_MTU..=MAX_UTUN_MTU).contains(&mtu) {
            bail!("MTU {mtu} outside permitted range {MIN_UTUN_MTU}..={MAX_UTUN_MTU}");
        }
        let idx = self.next_utun.fetch_add(1, Ordering::Relaxed);
        let name = ValidatedIfName::parse(&format!("utun{idx}"))
            .map_err(|err| anyhow!("failed to construct mock utun name: {err}"))?;
        let (client_end, peer_end) =
            StdUnixStream::pair().context("failed to allocate mock utun UnixStream pair")?;
        let fd: OwnedFd = client_end.into();

        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.opened_utuns.push((name.clone(), mtu, ipv6_vif));
        guard.utun_peer_ends.push((name.clone(), peer_end));
        Ok((name, fd))
    }

    fn configure_utun_addresses(
        &self,
        utun_name: &ValidatedIfName,
        mtu: u16,
        ipv6_vif: bool,
    ) -> Result<()> {
        if !(MIN_UTUN_MTU..=MAX_UTUN_MTU).contains(&mtu) {
            bail!("MTU {mtu} outside permitted range {MIN_UTUN_MTU}..={MAX_UTUN_MTU}");
        }
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .configured_utuns
            .push((utun_name.clone(), mtu, ipv6_vif));
        Ok(())
    }

    fn set_routes(&self, plan: &RoutePlan) -> Result<()> {
        let planned = build_planned_routes(plan, Some("en0"));
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.route_plans.push(plan.clone());
        guard.tracked_routes = planned;
        Ok(())
    }

    fn clear_routes(&self) -> Result<()> {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear_routes_count += 1;
        guard.tracked_routes.clear();
        Ok(())
    }

    fn installed_routes(&self) -> Vec<PlannedRoute> {
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tracked_routes
            .clone()
    }

    fn restore_installed_routes(&self, routes: Vec<PlannedRoute>) {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.tracked_routes = routes;
    }

    fn publish_dns(&self, spec: &DnsPublishSpec) -> Result<()> {
        let script = render_scutil_publish_script(spec);
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.published_dns.push(spec.clone());
        guard.published_dns_scripts.push(script);
        Ok(())
    }

    fn unpublish_dns(&self) -> Result<()> {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.unpublish_dns_count += 1;
        Ok(())
    }

    fn discover_dynamic_pf_interfaces(&self) -> (Vec<String>, Vec<String>) {
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .dynamic_pf_interfaces
            .clone()
    }

    fn apply_pf_anchor(
        &self,
        ruleset: &str,
        existing_token: Option<&str>,
    ) -> Result<Option<String>> {
        let token = match existing_token {
            Some(tok) => Some(tok.to_owned()),
            None => Some(self.next_token.fetch_add(1, Ordering::Relaxed).to_string()),
        };
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.applied_pf_rules.push(ruleset.to_owned());
        Ok(token)
    }

    fn disable_pf_anchor(&self, token: Option<&str>) -> Result<()> {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.disabled_pf_tokens.push(token.map(str::to_owned));
        Ok(())
    }

    fn flush_non_velum_states(&self, _velum_user: &str) -> Result<()> {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.flush_non_velum_states_count += 1;
        Ok(())
    }

    fn set_system_proxy(&self, spec: &SystemProxySpec) -> Result<()> {
        spec.validate()?;
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.system_proxies.push(spec.clone());
        Ok(())
    }

    fn clear_system_proxy(&self) -> Result<()> {
        let mut guard = self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear_system_proxy_count += 1;
        Ok(())
    }
}
