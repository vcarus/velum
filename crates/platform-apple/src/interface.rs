//! Primary physical network interface discovery, periodic monitoring, and `IP_BOUND_IF` /
//! `IPV6_BOUND_IF` egress socket binding (V001).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::debug;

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

/// Thread-safe tracker caching the current primary physical egress interface with manual refresh
/// and optional periodic background refresh.
pub struct PhysicalInterfaceMonitor {
    current: RwLock<Option<PrimaryInterface>>,
}

impl PhysicalInterfaceMonitor {
    /// Creates a monitor populated with the current [`detect_primary_physical_interface`] snapshot.
    #[must_use]
    pub fn new() -> Self {
        Self::with_initial(detect_primary_physical_interface())
    }

    /// Creates a monitor seeded with an explicit initial interface snapshot (useful in tests).
    #[must_use]
    pub fn with_initial(initial: Option<PrimaryInterface>) -> Self {
        Self {
            current: RwLock::new(initial),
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

    /// Re-queries the host network interfaces, updates the cached snapshot, and returns it.
    pub fn refresh(&self) -> Option<PrimaryInterface> {
        let next = detect_primary_physical_interface();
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
