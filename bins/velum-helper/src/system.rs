//! Privileged macOS system mutation boundary (`PrivilegedSystemBackend`), production
//! `MacOsSystemBackend` using static argv executables, and deterministic `MockSystemBackend` for
//! unprivileged tests (V001).

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use velum_platform_apple::{ValidatedIfName, detect_primary_physical_interface};
use velum_utun_ffi::{MAX_UTUN_MTU, MIN_UTUN_MTU};

use crate::pf::{
    PF_ANCHOR_NAME, ensure_anchor_in_main_ruleset, extract_pf_filter_rules,
    parse_pfctl_enable_token,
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

/// IPv6 link-local and ULA prefixes excluded from `utun` when `include-local-networks = false`.
pub const LOCAL_IPV6_BYPASS_CIDRS: &[&str] = &["fe80::/10", "fc00::/7"];

/// Velum's four split-default route prefixes (`(is_ipv6, cidr)`) owned exclusively by Velum.
pub const SPLIT_DEFAULT_ROUTES: &[(bool, &str)] = &[
    (false, "0.0.0.0/1"),
    (false, "128.0.0.0/1"),
    (true, "::/1"),
    (true, "8000::/1"),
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

/// Computes the exact list of BSD route entries for `plan` (V001).
#[must_use]
pub fn build_planned_routes(
    plan: &RoutePlan,
    physical_interface: Option<&str>,
) -> Vec<PlannedRoute> {
    let mut routes = Vec::new();
    let utun = plan.utun_name.as_str();

    // Split IPv4 default route captures all unicast IPv4 into `utun` without replacing the host's
    // underlying default route entry.
    for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
        routes.push(PlannedRoute {
            is_ipv6: false,
            cidr: cidr.to_owned(),
            target_interface: utun.to_owned(),
            reject: false,
        });
    }

    // Dual-stack IPv6 routes to `utun` when `ipv6_vif = true`, or installs kernel `lo0`
    // `RTF_REJECT` routes (`::/1` and `8000::/1`) when `ipv6_vif = false` (survives `velumd`
    // death with 0-us `EHOSTUNREACH`, V001).
    for cidr in ["::/1", "8000::/1"] {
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
         quit\n",
        key = VELUM_DNS_SERVICE_KEY
    )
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
}

/// Production root macOS backend invoking `/sbin/ifconfig`, `/sbin/route`, `/usr/sbin/scutil`,
/// `/sbin/pfctl`, and `/usr/sbin/networksetup` strictly via static argv and validated stdin (V001).
#[derive(Debug, Default)]
pub struct MacOsSystemBackend {
    installed_routes: Mutex<Vec<PlannedRoute>>,
    proxy_services: Mutex<Vec<String>>,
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
        run_ifconfig_clearing_stale_utun_routes(utun_name.as_str(), &v4_args)?;

        if ipv6_vif {
            let v6_args = [
                utun_name.as_str(),
                "inet6",
                UTUN_IPV6_ADDR,
                "prefixlen",
                UTUN_IPV6_PREFIX_LEN,
                "up",
            ];
            run_ifconfig_clearing_stale_utun_routes(utun_name.as_str(), &v6_args)?;
        }
        Ok(())
    }

    fn set_routes(&self, plan: &RoutePlan) -> Result<()> {
        let physical = detect_primary_physical_interface().map(|iface| iface.name);
        if let Some(ref phys_if) = physical {
            let _ = self.capture_physical_v4_gateway(phys_if);
        }
        let planned = build_planned_routes(plan, physical.as_deref());
        let mut installed = Vec::with_capacity(planned.len());

        for entry in planned {
            let family = if entry.is_ipv6 { "-inet6" } else { "-inet" };
            let mut args: Vec<&str> = vec!["-n", "add", family, "-net", &entry.cidr];
            if entry.reject {
                args.push("-reject");
            }
            args.push("-interface");
            args.push(&entry.target_interface);
            match run_checked("/sbin/route", &args, None) {
                Ok(_) => installed.push(entry),
                Err(err) if is_split_default_route(&entry) => {
                    // Only Velum's four split-default prefixes may be updated in place via `change`.
                    let mut change_args = args;
                    change_args[1] = "change";
                    run_checked("/sbin/route", &change_args, None).with_context(|| {
                        format!(
                            "failed to install or update split-default route {} -> {} (initial add error: {err})",
                            entry.cidr, entry.target_interface
                        )
                    })?;
                    installed.push(entry);
                }
                Err(err) if err.to_string().contains("File exists") => {
                    // Preserve pre-existing macOS LAN, link-local, and physical subnet routes and
                    // omit them from `installed_routes` so teardown never deletes host routes.
                    debug!(
                        cidr = %entry.cidr,
                        target = %entry.target_interface,
                        "preserving pre-existing host route"
                    );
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
        let mut guard = self
            .installed_routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = installed;
        self.ensure_physical_scoped_default_route();
        Ok(())
    }

    fn clear_routes(&self) -> Result<()> {
        let routes = {
            let mut guard = self
                .installed_routes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *guard)
        };
        if routes.is_empty() {
            // Even when persisted route state is empty, run best-effort cleanup of Velum's four
            // split-default prefixes so orphaned routes never strand host networking (V001).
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
            let args = ["-n", "delete", family, "-net", entry.cidr.as_str()];
            if let Err(err) = run_checked("/sbin/route", &args, None) {
                debug!(
                    cidr = %entry.cidr,
                    error = %err,
                    "ignoring missing route during clear_routes"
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
        Ok(())
    }

    fn unpublish_dns(&self) -> Result<()> {
        let script = render_scutil_unpublish_script();
        let _ = run_checked("/usr/sbin/scutil", &[], Some(script.as_bytes()))?;
        Ok(())
    }

    fn apply_pf_anchor(
        &self,
        ruleset: &str,
        existing_token: Option<&str>,
    ) -> Result<Option<String>> {
        let token = match existing_token {
            Some(tok) => Some(tok.to_owned()),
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
                let _ = run_checked("/sbin/pfctl", &["-X", tok], None)?;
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
        let services = list_macos_network_services()?;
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
        let mut guard = self
            .proxy_services
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = services;
        Ok(())
    }

    fn clear_system_proxy(&self) -> Result<()> {
        let services = {
            let mut guard = self
                .proxy_services
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_empty() {
                if !macos_any_system_proxy_enabled() {
                    return Ok(());
                }
                list_macos_network_services().unwrap_or_default()
            } else {
                std::mem::take(&mut *guard)
            }
        };
        for svc in services {
            let _ = run_checked(
                "/usr/sbin/networksetup",
                &["-setwebproxystate", &svc, "off"],
                None,
            );
            let _ = run_checked(
                "/usr/sbin/networksetup",
                &["-setsecurewebproxystate", &svc, "off"],
                None,
            );
            let _ = run_checked(
                "/usr/sbin/networksetup",
                &["-setsocksfirewallproxystate", &svc, "off"],
                None,
            );
        }
        Ok(())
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

fn is_split_default_route(entry: &PlannedRoute) -> bool {
    SPLIT_DEFAULT_ROUTES
        .iter()
        .any(|&(is_ipv6, cidr)| entry.is_ipv6 == is_ipv6 && entry.cidr == cidr)
}

/// Clears any stale `SCDynamicStore` `IPv4`/`IPv6` service keys and orphaned `198.18.0.1`,
/// `fd00:198:18::1`, or recycled-`utun` `ff02::%<utun>/32` / `fe80::%<utun>/64` radix entries left
/// behind in `LockdownHold` after `SIGKILL`, retrying `/sbin/ifconfig` briefly on `File exists`
/// while `configd` (`IPMonitor`) and XNU `dlil` finish detaching the previous `utun` (V001).
fn run_ifconfig_clearing_stale_utun_routes(utun_if: &str, args: &[&str]) -> Result<()> {
    let clear_ip_keys = format!(
        "remove {key}/IPv4\nremove {key}/IPv6\nquit\n",
        key = VELUM_DNS_SERVICE_KEY
    );
    let _ = run_checked("/usr/sbin/scutil", &[], Some(clear_ip_keys.as_bytes()));
    let ff02_scoped = format!("ff02::%{utun_if}/32");
    let fe80_scoped = format!("fe80::%{utun_if}/64");

    const MAX_ATTEMPTS: usize = 15;
    for attempt in 0..MAX_ATTEMPTS {
        for route_args in [
            &["-n", "delete", "-inet", "-net", "198.18.0.1/32"][..],
            &["-n", "delete", "-inet", "-host", UTUN_IPV4_ADDR][..],
            &["-n", "delete", "-inet", "-net", "198.18.0.0/15"][..],
            &["-n", "delete", "-inet6", "-net", ff02_scoped.as_str()][..],
            &["-n", "delete", "-inet6", "-net", fe80_scoped.as_str()][..],
            &["-n", "delete", "-inet6", "-host", UTUN_IPV6_ADDR][..],
            &["-n", "delete", "-inet6", "-net", "fd00:198:18::/64"][..],
        ] {
            let _ = run_checked("/sbin/route", route_args, None);
        }
        match run_checked("/sbin/ifconfig", args, None) {
            Ok(_) => return Ok(()),
            Err(err) if attempt + 1 < MAX_ATTEMPTS && err.to_string().contains("File exists") => {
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
