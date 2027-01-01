//! Primary physical network interface discovery, periodic monitoring, and `IP_BOUND_IF` /
//! `IPV6_BOUND_IF` egress socket binding (V001).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::debug;

/// Minimum elapsed time between on-demand `getifaddrs` connected-subnet refreshes triggered by
/// misses on private/local destinations (such as lazily created OrbStack Docker bridges, V001).
const SUBNET_ON_DEMAND_REFRESH_MIN_INTERVAL: Duration = Duration::from_millis(250);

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

    if let Ok(raw_entries) = crate::macos_ffi::enumerate_interfaces() {
        let required_flags = u32::try_from(libc::IFF_UP | libc::IFF_RUNNING).unwrap_or(0);
        let excluded_flags = u32::try_from(libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT).unwrap_or(0);

        for entry in raw_entries {
            if (entry.flags & required_flags) != required_flags
                || (entry.flags & excluded_flags) != 0
            {
                continue;
            }
            if is_tunnel_or_excluded_subnet_interface(&entry.name) {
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
        if is_tunnel_or_excluded_subnet_interface(&ifname) || is_excluded_subnet_ip(dst_ip) {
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

/// Returns `true` when `name` identifies a macOS virtual bridge or VM network interface
/// (`bridge*` or `vmenet*`, case-insensitive).
pub(crate) fn is_virtual_bridge_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("bridge") || lower.starts_with("vmenet")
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
    ];
    BLOCKED_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Discovers the best active physical egress interface on this host.
///
/// On macOS this inspects `getifaddrs` for `IFF_UP | IFF_RUNNING` non-loopback, non-virtual
/// interfaces, preferring the BSD default-route interface when it is not a tunnel (such as
/// `utun*`) and otherwise ranking active `en*` interfaces carrying routable IPv4/IPv6 addresses.
/// Returns `None` on non-macOS targets.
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
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    let raw_entries = crate::macos_ffi::enumerate_interfaces().ok()?;
    let required_flags = u32::try_from(libc::IFF_UP | libc::IFF_RUNNING).unwrap_or(0);
    let loopback_flag = u32::try_from(libc::IFF_LOOPBACK).unwrap_or(0);

    let mut grouped: BTreeMap<String, PrimaryInterface> = BTreeMap::new();
    for entry in raw_entries {
        if (entry.flags & required_flags) != required_flags {
            continue;
        }
        if (entry.flags & loopback_flag) != 0 || is_virtual_or_tunnel_interface(&entry.name) {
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

    // Drop interfaces that have neither an IPv4 nor an IPv6 address assigned.
    let candidates: Vec<PrimaryInterface> = grouped
        .into_values()
        .filter(|iface| iface.ipv4.is_some() || iface.ipv6.is_some())
        .collect();
    if candidates.is_empty() {
        return None;
    }

    // Prefer the BSD default-route interface whenever it is a physical interface (ignoring `utun*`
    // when Enhanced Mode or another VPN holds the default route).
    if let Some(default_if) = crate::macos_ffi::default_route_interface_name()
        && !is_virtual_or_tunnel_interface(&default_if)
        && let Some(matched) = candidates.iter().find(|c| c.name == default_if)
    {
        return Some(matched.clone());
    }

    candidates.into_iter().min_by_key(interface_rank_key)
}

#[cfg(target_os = "macos")]
fn is_ipv6_link_local(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(target_os = "macos")]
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

struct SubnetCache {
    subnets: Vec<ConnectedSubnet>,
    last_refreshed: Instant,
    allow_on_demand_refresh: bool,
}

/// Thread-safe tracker caching the current primary physical egress interface and directly
/// connected host subnets with manual, periodic, and lazy on-demand refresh (V001).
pub struct PhysicalInterfaceMonitor {
    current: RwLock<Option<PrimaryInterface>>,
    subnets: RwLock<SubnetCache>,
}

impl PhysicalInterfaceMonitor {
    /// Creates a monitor populated with the current [`detect_primary_physical_interface`] and
    /// [`detect_connected_subnets`] snapshots.
    #[must_use]
    pub fn new() -> Self {
        Self {
            current: RwLock::new(detect_primary_physical_interface()),
            subnets: RwLock::new(SubnetCache {
                subnets: detect_connected_subnets(),
                last_refreshed: Instant::now(),
                allow_on_demand_refresh: true,
            }),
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
        Self {
            current: RwLock::new(initial),
            subnets: RwLock::new(SubnetCache {
                subnets,
                last_refreshed: Instant::now(),
                allow_on_demand_refresh: false,
            }),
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
            let fresh = detect_connected_subnets();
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

    /// Re-queries the host network interfaces and connected subnets, updates the cached snapshots,
    /// and returns the current primary physical interface.
    pub fn refresh(&self) -> Option<PrimaryInterface> {
        let next = detect_primary_physical_interface();
        let next_subnets = detect_connected_subnets();
        {
            let mut sub_guard = self
                .subnets
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sub_guard.subnets = next_subnets;
            sub_guard.last_refreshed = Instant::now();
        }
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *guard != next {
            debug!(previous = ?*guard, current = ?next, "primary physical interface updated");
            *guard = next.clone();
        }
        next
    }

    /// Spawns a background Tokio task refreshing the primary physical interface every `interval`.
    #[must_use]
    pub fn spawn_refresh_loop(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let monitor = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume the immediate first tick so periodic refreshes start after `interval`.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let _ = monitor.refresh();
            }
        })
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
