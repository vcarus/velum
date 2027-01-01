//! Primary physical network interface discovery, periodic monitoring, and `IP_BOUND_IF` /
//! `IPV6_BOUND_IF` egress socket binding (V001).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::debug;

/// Minimum elapsed time between on-demand `getifaddrs` connected-subnet refreshes triggered by
/// misses on private/local destinations (such as lazily created OrbStack Docker bridges, V001).
const SUBNET_ON_DEMAND_REFRESH_MIN_INTERVAL: Duration = Duration::from_millis(250);

/// Broadcast channel capacity for [`NetworkChangeEvent`] notifications (V006).
const NETWORK_CHANGE_CHANNEL_CAPACITY: usize = 32;

/// Coalescing window after a relevant macOS `PF_ROUTE` event so multi-step Wi-Fi/DHCP/route
/// bursts trigger a single host interface refresh (V006).
#[cfg(target_os = "macos")]
const PF_ROUTE_COALESCE_WINDOW: Duration = Duration::from_millis(75);

/// Darwin BSD routing socket header version (`RTM_VERSION` in `<net/route.h>`, V006).
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_VERSION: u8 = 5;

/// Darwin `PF_ROUTE` message types indicating route, address, or interface transitions (V006).
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_ADD: u8 = 0x1;
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_DELETE: u8 = 0x2;
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_CHANGE: u8 = 0x3;
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_NEWADDR: u8 = 0xc;
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_DELADDR: u8 = 0xd;
#[cfg(any(target_os = "macos", test, kani))]
const DARWIN_RTM_IFINFO: u8 = 0xe;

/// Returns `true` when `buf` starts with a well-formed Darwin `PF_ROUTE` message header whose
/// `rtm_version` matches `RTM_VERSION` (`5`) and whose `rtm_type` signals an interface, address,
/// or routing transition (`RTM_ADD`, `RTM_DELETE`, `RTM_CHANGE`, `RTM_NEWADDR`, `RTM_DELADDR`, or
/// `RTM_IFINFO`, V006).
#[cfg(any(target_os = "macos", test, kani))]
pub(crate) fn is_relevant_pf_route_message(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    let msg_len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
    if msg_len < 4 || msg_len > buf.len() {
        return false;
    }
    if buf[2] != DARWIN_RTM_VERSION {
        return false;
    }
    matches!(
        buf[3],
        DARWIN_RTM_ADD
            | DARWIN_RTM_DELETE
            | DARWIN_RTM_CHANGE
            | DARWIN_RTM_NEWADDR
            | DARWIN_RTM_DELADDR
            | DARWIN_RTM_IFINFO
    )
}

/// Directly connected host subnet harvested from an active non-tunnel interface (`en*`, `bridge*`,
/// `vmenet*`, etc.) for destination-aware egress socket binding (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedSubnet {
    /// BSD interface name (for example `en0` or `bridge102`).
    pub name: String,
    /// Non-zero kernel interface index (`if_nametoindex`) passed to `IP_BOUND_IF` / `IPV6_BOUND_IF`.
    pub index: NonZeroU32,
    /// Masked network prefix address (IPv4 or IPv6).
    pub network: IpAddr,
    /// Prefix length in bits (`1..=32` for IPv4, `1..=128` for IPv6).
    pub prefix_len: u8,
}

impl ConnectedSubnet {
    /// Constructs a [`ConnectedSubnet`], masking `addr` to `prefix_len` bits; returns `None` when
    /// `prefix_len` is `0` or exceeds the address family width.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        index: NonZeroU32,
        addr: IpAddr,
        prefix_len: u8,
    ) -> Option<Self> {
        let network = mask_ip(addr, prefix_len)?;
        Some(Self {
            name: name.into(),
            index,
            network,
            prefix_len,
        })
    }

    /// Returns `true` when `dst` belongs to this subnet's address family and prefix.
    #[must_use]
    pub fn contains(&self, dst: IpAddr) -> bool {
        match (self.network, dst) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 || self.prefix_len > 32 {
                    return false;
                }
                let mask = ipv4_prefix_mask(self.prefix_len);
                (u32::from(ip) & mask) == (u32::from(net) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 || self.prefix_len > 128 {
                    return false;
                }
                let mask = ipv6_prefix_mask(self.prefix_len);
                (u128::from(ip) & mask) == (u128::from(net) & mask)
            }
            _ => false,
        }
    }
}

fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    }
}

fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    }
}

fn mask_ip(addr: IpAddr, prefix_len: u8) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(v4) if (1..=32).contains(&prefix_len) => {
            let masked = u32::from(v4) & ipv4_prefix_mask(prefix_len);
            Some(IpAddr::V4(Ipv4Addr::from(masked)))
        }
        IpAddr::V6(v6) if (1..=128).contains(&prefix_len) => {
            let masked = u128::from(v6) & ipv6_prefix_mask(prefix_len);
            Some(IpAddr::V6(Ipv6Addr::from(masked)))
        }
        _ => None,
    }
}

fn is_private_or_ula_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

#[cfg(target_os = "macos")]
fn is_tunnel_or_excluded_subnet_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXCLUDED_PREFIXES: &[&str] = &[
        "lo", "utun", "tun", "tap", "gif", "stf", "awdl", "llw", "anpi",
    ];
    EXCLUDED_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

#[cfg(target_os = "macos")]
fn is_excluded_subnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_fake_ip = a == 198 && (b & 0xfe) == 18;
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_fake_ip
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_fake_ip = segs[0] == 0xfd00 && segs[1] == 0x0198 && segs[2] == 0x0018;
            v6.is_loopback()
                || is_ipv6_link_local(v6)
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_fake_ip
        }
    }
}

#[cfg(target_os = "macos")]
fn netmask_to_prefix_len(mask: IpAddr) -> Option<u8> {
    match mask {
        IpAddr::V4(v4) => {
            let ones = u32::from(v4).leading_ones();
            (ones > 0).then(|| u8::try_from(ones).ok()).flatten()
        }
        IpAddr::V6(v6) => {
            let ones = u128::from(v6).leading_ones();
            (ones > 0).then(|| u8::try_from(ones).ok()).flatten()
        }
    }
}

/// Harvests directly connected IPv4/IPv6 subnets across active non-tunnel host interfaces
/// (including physical `en*` NICs and local VM/container bridges such as `bridge*` and `vmenet*`).
#[must_use]
pub fn detect_connected_subnets() -> Vec<ConnectedSubnet> {
    #[cfg(target_os = "macos")]
    {
        detect_macos_connected_subnets()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_connected_subnets() -> Vec<ConnectedSubnet> {
    use std::collections::HashSet;

    let mut subnets = Vec::new();
    let mut seen: HashSet<(NonZeroU32, IpAddr, u8)> = HashSet::new();
    let mut push_dedup = |subnet: ConnectedSubnet| {
        if seen.insert((subnet.index, subnet.network, subnet.prefix_len)) {
            subnets.push(subnet);
        }
    };

    let mut ibridge_ifaces: HashSet<String> = HashSet::new();
    if let Ok(raw_entries) = crate::macos_ffi::enumerate_interfaces() {
        for entry in &raw_entries {
            if let Some(IpAddr::V6(v6)) = entry.addr
                && is_apple_ibridge_ipv6(v6)
            {
                ibridge_ifaces.insert(entry.name.clone());
            }
        }

        let required_flags = u32::try_from(libc::IFF_UP | libc::IFF_RUNNING).unwrap_or(0);
        let excluded_flags = u32::try_from(libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT).unwrap_or(0);

        for entry in raw_entries {
            if (entry.flags & required_flags) != required_flags
                || (entry.flags & excluded_flags) != 0
            {
                continue;
            }
            if is_tunnel_or_excluded_subnet_interface(&entry.name)
                || ibridge_ifaces.contains(&entry.name)
            {
                continue;
            }
            let (Some(addr), Some(mask)) = (entry.addr, entry.netmask) else {
                continue;
            };
            if addr.is_ipv4() != mask.is_ipv4() || is_excluded_subnet_ip(addr) {
                continue;
            }
            let Some(prefix_len) = netmask_to_prefix_len(mask) else {
                continue;
            };
            if let Some(subnet) = ConnectedSubnet::new(entry.name, entry.index, addr, prefix_len) {
                push_dedup(subnet);
            }
        }
    }

    // Merge active non-default routed subnets from `NET_RT_DUMP` so routed private/container
    // subnets behind local bridges (for example OrbStack networks behind `bridge101`) are found
    // even when they are not directly assigned to a host interface via `getifaddrs` (V005).
    for (ifname, index, dst_ip, prefix_len) in crate::macos_ffi::enumerate_routed_subnets() {
        if is_tunnel_or_excluded_subnet_interface(&ifname)
            || ibridge_ifaces.contains(&ifname)
            || is_excluded_subnet_ip(dst_ip)
        {
            continue;
        }
        let min_prefix = if dst_ip.is_ipv6() { 16 } else { 8 };
        if prefix_len < min_prefix {
            continue;
        }
        if let Some(subnet) = ConnectedSubnet::new(ifname, index, dst_ip, prefix_len) {
            push_dedup(subnet);
        }
    }

    subnets
}

/// Resolves a BSD interface name (such as `"en0"` or `"bridge101"`) to its non-zero kernel
/// interface index on macOS; returns `None` on non-macOS targets or unknown names (V005).
#[must_use]
pub fn resolve_interface_index_by_name(name: &str) -> Option<NonZeroU32> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::nametoindex(name)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = name;
        None
    }
}

/// Resolves a non-zero kernel interface index back to its BSD interface name on macOS; returns
/// `None` on non-macOS targets or unknown indices (V005).
#[must_use]
pub fn interface_name_for_index(index: NonZeroU32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::ifindex_to_name(index.get())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = index;
        None
    }
}

/// Validates a canonical numeric interface unit suffix (`"0"` or `[1-9][0-9]{0,3}`).
fn has_canonical_if_unit(suffix: &str, allow_zero: bool) -> bool {
    if suffix.is_empty() || suffix.len() > 4 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if suffix == "0" {
        return allow_zero;
    }
    !suffix.starts_with('0')
}

/// Returns `true` when `name` is a canonical Apple Silicon internal coprocessor interface name
/// (`anpi0`..`anpi9999`, strict lowercase ASCII, safe for direct interpolation into `pf` rules,
/// V007).
#[must_use]
pub fn is_apple_coprocessor_ifname(name: &str) -> bool {
    name.strip_prefix("anpi")
        .is_some_and(|unit| has_canonical_if_unit(unit, true))
}

/// Returns `true` when `name` is a canonical local VM or container bridge interface name
/// (`bridge1`..`bridge9999` excluding physical Thunderbolt `bridge0`, `vmenet0`..`vmenet9999`,
/// VMware `vmnet0`..`vmnet9999`, or Parallels `vnic0`..`vnic9999`, strict lowercase ASCII, V007).
#[must_use]
pub fn is_local_vm_bridge_ifname(name: &str) -> bool {
    if let Some(unit) = name.strip_prefix("bridge") {
        return has_canonical_if_unit(unit, false);
    }
    for prefix in ["vmenet", "vmnet", "vnic"] {
        if let Some(unit) = name.strip_prefix(prefix) {
            return has_canonical_if_unit(unit, true);
        }
    }
    false
}

/// Enumerates sorted, deduplicated Apple Silicon `anpi*` coprocessor interface names currently
/// attached on this macOS host (`Vec::new()` on non-macOS targets, V007).
#[must_use]
pub fn detect_apple_coprocessor_interfaces() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        harvest_matching_macos_ifnames(is_apple_coprocessor_ifname)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Enumerates sorted, deduplicated local VM/container bridge interface names (`bridge1+`,
/// `vmenet*`, `vmnet*`, `vnic*`, excluding physical Thunderbolt `bridge0`) currently attached on
/// this macOS host (`Vec::new()` on non-macOS targets, V007).
#[must_use]
pub fn detect_local_vm_bridge_interfaces() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        harvest_matching_macos_ifnames(is_local_vm_bridge_ifname)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn harvest_matching_macos_ifnames(predicate: fn(&str) -> bool) -> Vec<String> {
    use std::collections::BTreeSet;

    let Ok(entries) = crate::macos_ffi::enumerate_interfaces() else {
        return Vec::new();
    };
    let mut matched = BTreeSet::new();
    for entry in entries {
        if predicate(&entry.name) {
            matched.insert(entry.name);
        }
    }
    matched.into_iter().collect()
}

/// Returns `true` when `name` identifies a macOS virtual bridge or VM network interface
/// (`bridge*`, `vmenet*`, VMware `vmnet*`, or Parallels `vnic*`, case-insensitive).
pub(crate) fn is_virtual_bridge_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("bridge")
        || lower.starts_with("vmenet")
        || lower.starts_with("vmnet")
        || lower.starts_with("vnic")
}

/// Returns `true` on macOS when `index` resolves to a virtual bridge or VM network interface
/// (`bridge*` or `vmenet*`, case-insensitive), and `false` elsewhere (V005).
#[must_use]
pub fn is_virtual_bridge_interface_index(index: NonZeroU32) -> bool {
    interface_name_for_index(index).is_some_and(|name| is_virtual_bridge_interface_name(&name))
}

fn find_longest_prefix_match(subnets: &[ConnectedSubnet], dst: IpAddr) -> Option<NonZeroU32> {
    subnets
        .iter()
        .filter(|subnet| subnet.contains(dst))
        .max_by_key(|subnet| subnet.prefix_len)
        .map(|subnet| subnet.index)
}

/// Active physical egress interface selected for direct and proxy-server outbound sockets so
/// traffic never loops back into `utun` (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrimaryInterface {
    /// BSD interface name (for example `en0` or `en1`).
    pub name: String,
    /// Non-zero kernel interface index (`if_nametoindex`) passed to `IP_BOUND_IF` / `IPV6_BOUND_IF`.
    pub index: NonZeroU32,
    /// Preferred IPv4 address currently assigned to this interface, if any.
    pub ipv4: Option<Ipv4Addr>,
    /// Preferred IPv6 address currently assigned to this interface, if any.
    pub ipv6: Option<Ipv6Addr>,
}

/// Returns `true` when `name` identifies a loopback, tunnel, peer-to-peer, bridge, or virtual
/// interface that must never be selected as Velum's physical egress NIC (V001).
#[must_use]
pub fn is_virtual_or_tunnel_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const BLOCKED_PREFIXES: &[&str] = &[
        "lo", "utun", "tun", "tap", "gif", "stf", "awdl", "llw", "anpi", "bridge", "vmenet",
        "vmnet", "vnic",
    ];
    BLOCKED_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Returns `true` when `addr` belongs to Apple's internal `AC:DE:48` IEEE Private OUI EUI-64
/// link-local IPv6 block (`fe80::aede:48ff:fe00:0/104`, ignoring any embedded XNU kernel scope ID
/// in segment 1), used by `iBridge` USB-NCM links to the Apple T2 Security Chip (`en5`) and
/// internal USB-NCM companion controllers (V001).
#[must_use]
pub const fn is_apple_ibridge_ipv6(addr: Ipv6Addr) -> bool {
    let segs = addr.segments();
    (segs[0] & 0xffc0) == 0xfe80
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xaede
        && segs[5] == 0x48ff
        && (segs[6] & 0xff00) == 0xfe00
}

/// Selects the best physical egress interface from `candidates`, excluding virtual/tunnel names,
/// Apple `iBridge` T2 USB-NCM coprocessor links (`fe80::aede:48ff:fe00:0/104`), and interfaces
/// carrying only an auto-assigned IPv6 link-local `fe80::/10` address with zero L3 routability
/// (V001).
#[must_use]
pub fn select_primary_physical_candidate(
    candidates: Vec<PrimaryInterface>,
    default_route_if: Option<&str>,
) -> Option<PrimaryInterface> {
    let routable: Vec<PrimaryInterface> = candidates
        .into_iter()
        .filter(|iface| {
            if is_virtual_or_tunnel_interface(&iface.name) {
                return false;
            }
            if iface.ipv6.is_some_and(is_apple_ibridge_ipv6) {
                return false;
            }
            let has_v4 = iface.ipv4.is_some_and(|ip| !ip.is_loopback());
            let has_routable_v6 = iface
                .ipv6
                .is_some_and(|v6| !v6.is_loopback() && !is_ipv6_link_local(v6));
            has_v4 || has_routable_v6
        })
        .collect();
    if routable.is_empty() {
        return None;
    }

    // Prefer the BSD default-route interface whenever it is a routable physical interface
    // (ignoring `utun*` when Enhanced Mode or another VPN holds the default route).
    if let Some(default_if) = default_route_if
        && !is_virtual_or_tunnel_interface(default_if)
        && let Some(matched) = routable.iter().find(|c| c.name == default_if)
    {
        return Some(matched.clone());
    }

    routable.into_iter().min_by_key(interface_rank_key)
}

/// Discovers the best active physical egress interface on this host.
///
/// On macOS this inspects `getifaddrs` for `IFF_UP | IFF_RUNNING` non-loopback, non-virtual
/// interfaces, excluding internal Apple `iBridge` USB-NCM coprocessor links and IPv6-link-local-only
/// ports, preferring the BSD default-route interface when it is not a tunnel (such as `utun*`) and
/// otherwise ranking active `en*` interfaces carrying routable IPv4/IPv6 addresses. Returns `None`
/// on non-macOS targets.
#[must_use]
pub fn detect_primary_physical_interface() -> Option<PrimaryInterface> {
    #[cfg(target_os = "macos")]
    {
        detect_macos_primary_physical_interface()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_primary_physical_interface() -> Option<PrimaryInterface> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;

    let raw_entries = crate::macos_ffi::enumerate_interfaces().ok()?;
    let required_flags = u32::try_from(libc::IFF_UP | libc::IFF_RUNNING).unwrap_or(0);
    let loopback_flag = u32::try_from(libc::IFF_LOOPBACK).unwrap_or(0);

    let mut ibridge_ifaces: BTreeSet<String> = BTreeSet::new();
    for entry in &raw_entries {
        if let Some(IpAddr::V6(v6)) = entry.addr
            && is_apple_ibridge_ipv6(v6)
        {
            ibridge_ifaces.insert(entry.name.clone());
        }
    }

    let mut grouped: BTreeMap<String, PrimaryInterface> = BTreeMap::new();
    for entry in raw_entries {
        if (entry.flags & required_flags) != required_flags {
            continue;
        }
        if (entry.flags & loopback_flag) != 0
            || is_virtual_or_tunnel_interface(&entry.name)
            || ibridge_ifaces.contains(&entry.name)
        {
            continue;
        }
        let slot = grouped
            .entry(entry.name.clone())
            .or_insert_with(|| PrimaryInterface {
                name: entry.name.clone(),
                index: entry.index,
                ipv4: None,
                ipv6: None,
            });
        match entry.addr {
            Some(IpAddr::V4(v4))
                if !v4.is_loopback()
                    && (slot.ipv4.is_none()
                        || (slot.ipv4.is_some_and(|ip| ip.is_link_local())
                            && !v4.is_link_local())) =>
            {
                slot.ipv4 = Some(v4);
            }
            Some(IpAddr::V6(v6))
                if !v6.is_loopback()
                    && (slot.ipv6.is_none()
                        || (slot.ipv6.is_some_and(is_ipv6_link_local)
                            && !is_ipv6_link_local(v6))) =>
            {
                slot.ipv6 = Some(v6);
            }
            _ => {}
        }
    }

    let default_if = crate::macos_ffi::default_route_interface_name();
    select_primary_physical_candidate(grouped.into_values().collect(), default_if.as_deref())
}

const fn is_ipv6_link_local(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

fn interface_rank_key(iface: &PrimaryInterface) -> (u8, u8, u32, u32) {
    let has_routable_v4 = iface.ipv4.is_some_and(|ip| !ip.is_link_local());
    let has_routable_v6 = iface.ipv6.is_some_and(|ip| !is_ipv6_link_local(ip));
    let address_tier = if has_routable_v4 {
        0
    } else if has_routable_v6 {
        1
    } else {
        2
    };
    let (en_tier, en_num) = match iface
        .name
        .strip_prefix("en")
        .and_then(|suffix| suffix.parse::<u32>().ok())
    {
        Some(n) => (0, n),
        None => (1, u32::MAX),
    };
    (address_tier, en_tier, en_num, iface.index.get())
}

/// Effective host network transition emitted by [`PhysicalInterfaceMonitor`] when the primary
/// physical egress interface or the connected/routed subnet table changes (V006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkChangeEvent {
    /// Monotonically increasing generation counter incremented on each effective host network
    /// transition.
    pub generation: u64,
    /// Primary physical interface prior to the transition.
    pub previous: Option<PrimaryInterface>,
    /// Primary physical interface after the transition.
    pub current: Option<PrimaryInterface>,
    /// Whether the set of directly connected / routed host subnets changed.
    pub subnets_changed: bool,
}

fn subnet_sort_key(subnet: &ConnectedSubnet) -> (&str, u32, u8, u8, [u8; 16]) {
    let (family, bytes) = match subnet.network {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            (4u8, [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        }
        IpAddr::V6(v6) => (6u8, v6.octets()),
    };
    (
        subnet.name.as_str(),
        subnet.index.get(),
        subnet.prefix_len,
        family,
        bytes,
    )
}

fn canonicalize_subnets(mut subnets: Vec<ConnectedSubnet>) -> Vec<ConnectedSubnet> {
    subnets.sort_by(|a, b| subnet_sort_key(a).cmp(&subnet_sort_key(b)));
    subnets.dedup();
    subnets
}

struct SubnetCache {
    subnets: Vec<ConnectedSubnet>,
    last_refreshed: Instant,
    allow_on_demand_refresh: bool,
}

/// Thread-safe tracker caching the current primary physical egress interface and directly
/// connected host subnets with event-driven `PF_ROUTE`, periodic, and lazy on-demand refresh
/// (V001, V006).
pub struct PhysicalInterfaceMonitor {
    current: RwLock<Option<PrimaryInterface>>,
    subnets: RwLock<SubnetCache>,
    generation: AtomicU64,
    change_tx: broadcast::Sender<NetworkChangeEvent>,
}

impl PhysicalInterfaceMonitor {
    /// Creates a monitor populated with the current [`detect_primary_physical_interface`] and
    /// [`detect_connected_subnets`] snapshots.
    #[must_use]
    pub fn new() -> Self {
        let (change_tx, _) = broadcast::channel(NETWORK_CHANGE_CHANNEL_CAPACITY);
        Self {
            current: RwLock::new(detect_primary_physical_interface()),
            subnets: RwLock::new(SubnetCache {
                subnets: canonicalize_subnets(detect_connected_subnets()),
                last_refreshed: Instant::now(),
                allow_on_demand_refresh: true,
            }),
            generation: AtomicU64::new(0),
            change_tx,
        }
    }

    /// Creates a monitor seeded with an explicit initial interface snapshot (useful in tests).
    #[must_use]
    pub fn with_initial(initial: Option<PrimaryInterface>) -> Self {
        Self::with_subnets_for_test(initial, Vec::new())
    }

    /// Creates a deterministic monitor seeded with an explicit primary interface and connected
    /// subnet table without querying host `getifaddrs` (useful in cross-platform unit tests).
    #[must_use]
    pub fn with_subnets_for_test(
        initial: Option<PrimaryInterface>,
        subnets: Vec<ConnectedSubnet>,
    ) -> Self {
        let (change_tx, _) = broadcast::channel(NETWORK_CHANGE_CHANNEL_CAPACITY);
        Self {
            current: RwLock::new(initial),
            subnets: RwLock::new(SubnetCache {
                subnets: canonicalize_subnets(subnets),
                last_refreshed: Instant::now(),
                allow_on_demand_refresh: false,
            }),
            generation: AtomicU64::new(0),
            change_tx,
        }
    }

    /// Returns the currently cached primary physical interface, if any.
    #[must_use]
    pub fn current(&self) -> Option<PrimaryInterface> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Returns the monotonically increasing generation counter incremented on each effective
    /// host network transition (V006).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Subscribes to [`NetworkChangeEvent`] broadcasts emitted whenever the primary physical
    /// interface or connected/routed subnet set changes (V006).
    #[must_use]
    pub fn subscribe_changes(&self) -> broadcast::Receiver<NetworkChangeEvent> {
        self.change_tx.subscribe()
    }

    /// Resolves the best egress interface index for `dst` so directly connected local host
    /// subnets (such as secondary Ethernet NICs or OrbStack `bridge*` networks) bind to their
    /// owning interface while general internet traffic binds to [`Self::current`] (V001).
    ///
    /// Loopback targets always return `None` so XNU does not reject `IP_BOUND_IF` on `lo0`.
    #[must_use]
    pub fn interface_for_destination(&self, dst: IpAddr) -> Option<NonZeroU32> {
        if dst.is_loopback() {
            return None;
        }

        let should_refresh = {
            let guard = self
                .subnets
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(matched) = find_longest_prefix_match(&guard.subnets, dst) {
                return Some(matched);
            }
            cfg!(target_os = "macos")
                && guard.allow_on_demand_refresh
                && is_private_or_ula_ip(dst)
                && guard.last_refreshed.elapsed() >= SUBNET_ON_DEMAND_REFRESH_MIN_INTERVAL
        };

        if should_refresh {
            // Re-harvest connected subnets once when a private/ULA destination misses so lazily
            // created bridges (such as OrbStack `bridge102`) work immediately without waiting for
            // the periodic refresh timer.
            let fresh = canonicalize_subnets(detect_connected_subnets());
            let mut guard = self
                .subnets
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.subnets = fresh;
            guard.last_refreshed = Instant::now();
            if let Some(matched) = find_longest_prefix_match(&guard.subnets, dst) {
                return Some(matched);
            }
        }

        self.current().map(|iface| iface.index)
    }

    /// Applies an explicit `(primary, subnets)` snapshot, incrementing [`Self::generation`] and
    /// broadcasting a [`NetworkChangeEvent`] only when either the primary interface or the
    /// canonicalized connected-subnet set actually changed (V006).
    pub(crate) fn apply_snapshot(
        &self,
        next: Option<PrimaryInterface>,
        next_subnets: Vec<ConnectedSubnet>,
    ) -> (Option<PrimaryInterface>, Option<NetworkChangeEvent>) {
        let canonical_subnets = canonicalize_subnets(next_subnets);

        // Always lock `current` before `subnets` to guarantee atomic generation ordering without
        // deadlocking against readers, which never hold both locks simultaneously.
        let mut current_guard = self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let subnets_changed = {
            let mut sub_guard = self
                .subnets
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let changed = sub_guard.subnets != canonical_subnets;
            sub_guard.subnets = canonical_subnets;
            sub_guard.last_refreshed = Instant::now();
            changed
        };

        let primary_changed = *current_guard != next;
        let event = if primary_changed || subnets_changed {
            let previous = current_guard.clone();
            if primary_changed {
                debug!(previous = ?previous, current = ?next, "primary physical interface updated");
                *current_guard = next.clone();
            }
            let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            let ev = NetworkChangeEvent {
                generation,
                previous,
                current: next.clone(),
                subnets_changed,
            };
            let _ = self.change_tx.send(ev.clone());
            Some(ev)
        } else {
            None
        };

        (next, event)
    }

    /// Re-queries the host network interfaces and connected subnets, updates cached state, and
    /// returns the current primary interface alongside a [`NetworkChangeEvent`] whenever the
    /// primary interface or connected-subnet set changed (V006).
    pub fn refresh_with_event(&self) -> (Option<PrimaryInterface>, Option<NetworkChangeEvent>) {
        let next = detect_primary_physical_interface();
        let next_subnets = detect_connected_subnets();
        self.apply_snapshot(next, next_subnets)
    }

    /// Re-queries the host network interfaces and connected subnets, updates the cached snapshots,
    /// and returns the current primary physical interface.
    pub fn refresh(&self) -> Option<PrimaryInterface> {
        self.refresh_with_event().0
    }

    /// Spawns a background Tokio task that watches for host network transitions using a macOS
    /// `PF_ROUTE` socket via `AsyncFd` (zero periodic wakeups at idle) and falls back to
    /// `fallback_interval` polling on non-macOS targets or if `PF_ROUTE` setup fails (V006).
    #[must_use]
    pub fn spawn_event_watcher(
        self: &Arc<Self>,
        fallback_interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let monitor = Arc::clone(self);
        tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            {
                match crate::macos_ffi::open_pf_route_socket()
                    .and_then(crate::macos_ffi::register_owned_async_fd)
                {
                    Ok(async_fd) => {
                        debug!("started event-driven macOS PF_ROUTE network watcher");
                        if run_pf_route_watcher_loop(&monitor, async_fd).await {
                            return;
                        }
                        debug!(
                            fallback_ms = fallback_interval.as_millis(),
                            "macOS PF_ROUTE watcher encountered socket error; switching to fallback polling"
                        );
                    }
                    Err(err) => {
                        debug!(
                            error = %err,
                            fallback_ms = fallback_interval.as_millis(),
                            "macOS PF_ROUTE watcher unavailable; switching to fallback polling"
                        );
                    }
                }
            }

            run_polling_refresh_loop(&monitor, fallback_interval).await;
        })
    }

    /// Spawns a background Tokio task refreshing the primary physical interface every `interval`.
    #[must_use]
    pub fn spawn_refresh_loop(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let monitor = Arc::clone(self);
        tokio::spawn(async move {
            run_polling_refresh_loop(&monitor, interval).await;
        })
    }
}

async fn run_polling_refresh_loop(monitor: &PhysicalInterfaceMonitor, interval: Duration) {
    let safe_interval = interval.max(Duration::from_millis(1));
    let mut ticker = tokio::time::interval(safe_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so periodic refreshes start after `interval`.
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let _ = monitor.refresh_with_event();
    }
}

#[cfg(target_os = "macos")]
async fn run_pf_route_watcher_loop(
    monitor: &PhysicalInterfaceMonitor,
    async_fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
) -> bool {
    use std::os::fd::AsFd as _;

    loop {
        let Ok(mut guard) = async_fd.readable().await else {
            return true;
        };
        let drain_result =
            crate::macos_ffi::drain_pf_route_socket_status(async_fd.get_ref().as_fd());
        match drain_result {
            Ok((relevant, drained_to_would_block)) => {
                if drained_to_would_block {
                    guard.clear_ready();
                }
                drop(guard);

                if relevant {
                    // Coalesce multi-message Wi-Fi/DHCP/route bursts into one host snapshot refresh.
                    tokio::time::sleep(PF_ROUTE_COALESCE_WINDOW).await;
                    let _ = crate::macos_ffi::drain_pf_route_socket(async_fd.get_ref().as_fd());
                    let _ = monitor.refresh_with_event();
                } else if !drained_to_would_block {
                    tokio::task::yield_now().await;
                }
            }
            Err(err) => {
                drop(guard);
                debug!(error = %err, "PF_ROUTE socket drain failed");
                return false;
            }
        }
    }
}

impl Default for PhysicalInterfaceMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// Binds `socket` to `if_index` via `IP_BOUND_IF` (IPv4) or `IPV6_BOUND_IF` (IPv6) on Apple
/// targets so outbound UDP/TCP flows bypass `utun` routing loops (V001).
pub fn bind_socket_to_interface(
    socket: &socket2::Socket,
    is_ipv6: bool,
    if_index: NonZeroU32,
) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    {
        if is_ipv6 {
            socket.bind_device_by_index_v6(Some(if_index))
        } else {
            socket.bind_device_by_index_v4(Some(if_index))
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    {
        let _ = (socket, is_ipv6, if_index);
        Ok(())
    }
}

/// Thread-safe callback binding a socket (`(socket, is_ipv6)`) to the active physical interface.
pub type SocketBinder = Arc<dyn Fn(&socket2::Socket, bool) -> io::Result<()> + Send + Sync>;

/// Constructs a reusable UDP socket binder closure that reads `monitor.current()` and applies
/// `IP_BOUND_IF` / `IPV6_BOUND_IF` on Apple targets whenever a physical egress interface is known.
#[must_use]
pub fn udp_socket_binder(monitor: Arc<PhysicalInterfaceMonitor>) -> SocketBinder {
    Arc::new(move |socket: &socket2::Socket, is_ipv6: bool| {
        if let Some(iface) = monitor.current() {
            bind_socket_to_interface(socket, is_ipv6, iface.index)?;
        }
        Ok(())
    })
}

/// Creates a standard [`std::net::UdpSocket`] bound to `bind_addr` and optionally pinned to
/// `if_index` via `IP_BOUND_IF` / `IPV6_BOUND_IF` so Tier-1 DNS bypasses `utun` (V001).
pub fn bind_std_udp_socket(
    bind_addr: std::net::SocketAddr,
    if_index: Option<NonZeroU32>,
) -> io::Result<std::net::UdpSocket> {
    let domain = socket2::Domain::for_address(bind_addr);
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if let Some(idx) = if_index {
        bind_socket_to_interface(&sock, bind_addr.is_ipv6(), idx)?;
    }
    sock.bind(&socket2::SockAddr::from(bind_addr))?;
    Ok(std::net::UdpSocket::from(sock))
}

/// Creates a non-blocking [`tokio::net::TcpSocket`] matching `server_addr`'s address family and
/// optionally pinned to `if_index` via `IP_BOUND_IF` / `IPV6_BOUND_IF` before connecting (V001).
pub fn bind_tokio_tcp_socket(
    server_addr: std::net::SocketAddr,
    if_index: Option<NonZeroU32>,
) -> io::Result<tokio::net::TcpSocket> {
    let domain = socket2::Domain::for_address(server_addr);
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    if let Some(idx) = if_index {
        bind_socket_to_interface(&sock, server_addr.is_ipv6(), idx)?;
    }
    let std_stream = std::net::TcpStream::from(sock);
    Ok(tokio::net::TcpSocket::from_std_stream(std_stream))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves that `is_relevant_pf_route_message` is panic-free across all short and malformed
    /// header slices (`0..=8` bytes) and accepts iff `rtm_msglen` fits `[4, buf.len()]`,
    /// `rtm_version == 5`, and `rtm_type` is one of the six network transition opcodes (V006,
    /// volto D169).
    #[kani::proof]
    fn proof_pf_route_message_header_filter_bounds() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];

        let accepted = is_relevant_pf_route_message(slice);
        let expected = if len < 4 {
            false
        } else {
            let msg_len = usize::from(u16::from_ne_bytes([raw[0], raw[1]]));
            let valid_type = matches!(
                raw[3],
                DARWIN_RTM_ADD
                    | DARWIN_RTM_DELETE
                    | DARWIN_RTM_CHANGE
                    | DARWIN_RTM_NEWADDR
                    | DARWIN_RTM_DELADDR
                    | DARWIN_RTM_IFINFO
            );
            msg_len >= 4 && msg_len <= len && raw[2] == DARWIN_RTM_VERSION && valid_type
        };
        assert!(accepted == expected);
    }
}
