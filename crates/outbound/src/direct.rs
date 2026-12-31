//! Direct physical-interface outbound dialer and fail-closed `REJECT` outbound (V001).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::SockRef;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::{Mutex, Notify};
use velum_core_types::{
    BoxFuture, DialError, DnsResolver, DnsTier, OutboundDialer, PacketBuf, ProxyDatagram,
    ProxyStream, TargetAddr, TargetHost,
};

use crate::IpVersionPref;

/// Default TCP connect timeout for [`DirectOutbound`].
pub const DEFAULT_DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum cached domain resolutions retained per [`DirectUdpDatagram`] association.
const DIRECT_UDP_DNS_CACHE_MAX: usize = 64;

/// Time-to-live for cached per-association Tier-1 DNS lookups in [`DirectUdpDatagram`].
const DIRECT_UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum UDP payload accepted on a direct OS socket (`65,535 - 20 IP - 8 UDP`).
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;

/// Hook returning the kernel interface index of the current primary physical network interface so
/// direct sockets bind `IP_BOUND_IF` / `IPV6_BOUND_IF` on Apple platforms and never loop into
/// `utun` (V001).
pub type InterfaceIndexProvider = Arc<dyn Fn() -> Option<NonZeroU32> + Send + Sync>;

/// Orders and filters candidate IP addresses according to `pref`, preserving relative order within
/// each address family (V001).
#[must_use]
pub fn order_ips_by_pref(ips: Vec<IpAddr>, pref: IpVersionPref) -> Vec<IpAddr> {
    match pref {
        IpVersionPref::Dual => ips,
        IpVersionPref::V4Only => ips.into_iter().filter(IpAddr::is_ipv4).collect(),
        IpVersionPref::V6Only => ips.into_iter().filter(IpAddr::is_ipv6).collect(),
        IpVersionPref::PreferV4 => {
            let (mut v4, v6): (Vec<_>, Vec<_>) = ips.into_iter().partition(IpAddr::is_ipv4);
            v4.extend(v6);
            v4
        }
        IpVersionPref::PreferV6 => {
            let (mut v6, v4): (Vec<_>, Vec<_>) = ips.into_iter().partition(IpAddr::is_ipv6);
            v6.extend(v4);
            v6
        }
    }
}

/// Checks whether `ip` is allowed by `pref` for a single IP-literal target.
#[must_use]
pub const fn ip_allowed_by_pref(ip: IpAddr, pref: IpVersionPref) -> bool {
    match pref {
        IpVersionPref::Dual | IpVersionPref::PreferV4 | IpVersionPref::PreferV6 => true,
        IpVersionPref::V4Only => ip.is_ipv4(),
        IpVersionPref::V6Only => ip.is_ipv6(),
    }
}

/// Binds a socket reference to `interface` via `IP_BOUND_IF` or `IPV6_BOUND_IF` on Apple
/// platforms, leaving non-Apple platforms as a no-op (V001).
#[cfg(target_vendor = "apple")]
pub(crate) fn bind_sock_ref_interface(
    sock: SockRef<'_>,
    is_ipv6: bool,
    interface: Option<NonZeroU32>,
) -> io::Result<()> {
    if let Some(idx) = interface {
        if is_ipv6 {
            sock.bind_device_by_index_v6(Some(idx))?;
        } else {
            sock.bind_device_by_index_v4(Some(idx))?;
        }
    }
    Ok(())
}

/// No-op interface binding on non-Apple platforms where `IP_BOUND_IF` does not exist.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn bind_sock_ref_interface(
    _sock: SockRef<'_>,
    _is_ipv6: bool,
    _interface: Option<NonZeroU32>,
) -> io::Result<()> {
    Ok(())
}

/// Resolves `target` using `DnsTier::DirectTier1` (never Tier-2) and orders candidate socket
/// addresses according to `ip_version` (V001).
async fn resolve_direct_candidates(
    target: &TargetAddr,
    dns: Option<&Arc<dyn DnsResolver>>,
    ip_version: IpVersionPref,
) -> Result<Vec<SocketAddr>, DialError> {
    if target.port == 0 {
        return Err(DialError::PreConnect("target port must be non-zero".into()));
    }
    match &target.host {
        TargetHost::Ip(ip) => {
            if !ip_allowed_by_pref(*ip, ip_version) {
                return Err(DialError::PreConnect(format!(
                    "target IP {ip} is disallowed by ip-version preference {ip_version:?}"
                )));
            }
            Ok(vec![SocketAddr::new(*ip, target.port)])
        }
        TargetHost::Domain(domain) => {
            let resolver = dns.ok_or_else(|| {
                DialError::PreConnect(format!(
                    "cannot resolve domain {domain}: no DirectTier1 DNS resolver configured"
                ))
            })?;
            let resolved = resolver
                .resolve_ips(domain, DnsTier::DirectTier1)
                .await
                .map_err(|err| {
                    DialError::PreConnect(format!(
                        "DirectTier1 DNS resolution failed for {domain}: {err}"
                    ))
                })?;
            let ordered = order_ips_by_pref(resolved, ip_version);
            if ordered.is_empty() {
                return Err(DialError::PreConnect(format!(
                    "DirectTier1 DNS returned no usable addresses for {domain} under {ip_version:?}"
                )));
            }
            Ok(ordered
                .into_iter()
                .map(|ip| SocketAddr::new(ip, target.port))
                .collect())
        }
    }
}

/// Opens a direct ephemeral UDP socket for `is_ipv6`, binding `IP_BOUND_IF` / `IPV6_BOUND_IF`
/// before any packet is sent so physical egress never loops into `utun` (V001).
fn bind_direct_udp_socket(
    is_ipv6: bool,
    interface: Option<NonZeroU32>,
) -> io::Result<Arc<UdpSocket>> {
    let bind_addr = if is_ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    bind_sock_ref_interface(SockRef::from(&std_sock), is_ipv6, interface)?;
    Ok(Arc::new(UdpSocket::from_std(std_sock)?))
}

/// Direct physical-interface TCP and full-cone UDP outbound dialer (V001).
#[derive(Clone)]
pub struct DirectOutbound {
    name: String,
    dns: Option<Arc<dyn DnsResolver>>,
    ip_version: IpVersionPref,
    interface_provider: Option<InterfaceIndexProvider>,
    connect_timeout: Duration,
}

impl DirectOutbound {
    /// Creates a new direct outbound policy using optional Tier-1 DNS and physical interface
    /// binding hooks.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        dns: Option<Arc<dyn DnsResolver>>,
        ip_version: IpVersionPref,
        interface_provider: Option<InterfaceIndexProvider>,
    ) -> Self {
        Self {
            name: name.into(),
            dns,
            ip_version,
            interface_provider,
            connect_timeout: DEFAULT_DIRECT_CONNECT_TIMEOUT,
        }
    }

    /// Overrides the per-candidate TCP connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Returns the configured IP address family preference.
    #[must_use]
    pub const fn ip_version(&self) -> IpVersionPref {
        self.ip_version
    }

    /// Queries the optional physical interface provider for the current egress interface index.
    #[must_use]
    pub fn current_interface_index(&self) -> Option<NonZeroU32> {
        self.interface_provider.as_ref().and_then(|hook| hook())
    }

    #[cfg(test)]
    pub(crate) fn create_udp_datagram_for_test(&self) -> DirectUdpDatagram {
        DirectUdpDatagram {
            sockets: Mutex::new(DirectUdpSockets::default()),
            socket_added: Notify::new(),
            dns: self.dns.clone(),
            ip_version: self.ip_version,
            interface_provider: self.interface_provider.clone(),
            dns_cache: Mutex::new(HashMap::new()),
        }
    }
}

impl OutboundDialer for DirectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let candidates =
                resolve_direct_candidates(target, self.dns.as_ref(), self.ip_version).await?;
            let interface = self.current_interface_index();
            let mut last_err = String::from("no candidate addresses");

            for addr in candidates {
                let tcp_socket = match addr {
                    SocketAddr::V4(_) => TcpSocket::new_v4(),
                    SocketAddr::V6(_) => TcpSocket::new_v6(),
                }
                .map_err(|err| DialError::PreConnect(format!("create TCP socket: {err}")))?;

                // Bind to the physical interface before connect so SYN never routes into utun,
                // while leaving loopback addresses (`127.0.0.0/8`, `::1`) unbound because macOS
                // XNU rejects loopback connects pinned to a non-lo0 interface via IP_BOUND_IF
                // (V001).
                let bind_iface = if addr.ip().is_loopback() {
                    None
                } else {
                    interface
                };
                if let Err(err) =
                    bind_sock_ref_interface(SockRef::from(&tcp_socket), addr.is_ipv6(), bind_iface)
                {
                    last_err = format!("bind physical interface for {addr}: {err}");
                    continue;
                }

                let connect_res =
                    tokio::time::timeout(self.connect_timeout, tcp_socket.connect(addr)).await;
                let mut stream = match connect_res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        last_err = format!("TCP connect {addr}: {err}");
                        continue;
                    }
                    Err(_) => {
                        last_err = format!("TCP connect {addr} timed out");
                        continue;
                    }
                };

                if let Err(err) = stream.set_nodelay(true) {
                    tracing::debug!(%addr, %err, "failed to enable TCP_NODELAY on direct socket");
                }

                if !early.is_empty() {
                    // The TCP handshake has already completed, so an early write error may occur
                    // after bytes reached the peer and must not be replayed by smart failover.
                    stream
                        .write_all(early)
                        .await
                        .map_err(DialError::PostConnect)?;
                }

                let boxed: Box<dyn ProxyStream> = Box::new(stream);
                return Ok(boxed);
            }

            Err(DialError::PreConnect(last_err))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        // Defer socket creation until the destination IP is known in `send()` so loopback targets
        // (including `"localhost"` resolved via Tier-1 DNS) bind an unbound loopback slot rather
        // than inheriting a physical `IP_BOUND_IF` socket that fails with `EHOSTUNREACH` (V001).
        let boxed: Box<dyn ProxyDatagram> = Box::new(DirectUdpDatagram {
            sockets: Mutex::new(DirectUdpSockets::default()),
            socket_added: Notify::new(),
            dns: self.dns.clone(),
            ip_version: self.ip_version,
            interface_provider: self.interface_provider.clone(),
            dns_cache: Mutex::new(HashMap::new()),
        });
        Box::pin(std::future::ready(Ok(boxed)))
    }
}

#[derive(Default)]
struct DirectUdpSockets {
    v4_phys: Option<Arc<UdpSocket>>,
    v6_phys: Option<Arc<UdpSocket>>,
    v4_loop: Option<Arc<UdpSocket>>,
    v6_loop: Option<Arc<UdpSocket>>,
}

struct CachedDnsEntry {
    ip: IpAddr,
    expires_at: Instant,
}

/// Full-cone direct UDP association separating physical-interface-bound sockets from unbound
/// loopback sockets, resolving domain destinations via `DnsTier::DirectTier1` with a bounded
/// per-association cache (V001).
pub(crate) struct DirectUdpDatagram {
    sockets: Mutex<DirectUdpSockets>,
    socket_added: Notify,
    dns: Option<Arc<dyn DnsResolver>>,
    ip_version: IpVersionPref,
    interface_provider: Option<InterfaceIndexProvider>,
    dns_cache: Mutex<HashMap<Arc<str>, CachedDnsEntry>>,
}

impl DirectUdpDatagram {
    async fn resolve_send_addr(&self, target: &TargetAddr) -> Result<SocketAddr, DialError> {
        if target.port == 0 {
            return Err(DialError::PreConnect(
                "UDP target port must be non-zero".into(),
            ));
        }
        match &target.host {
            TargetHost::Ip(ip) => {
                if !ip_allowed_by_pref(*ip, self.ip_version) {
                    return Err(DialError::PreConnect(format!(
                        "UDP target IP {ip} is disallowed by ip-version preference {:?}",
                        self.ip_version
                    )));
                }
                Ok(SocketAddr::new(*ip, target.port))
            }
            TargetHost::Domain(domain) => {
                let now = Instant::now();
                {
                    let mut cache = self.dns_cache.lock().await;
                    if let Some(entry) = cache.get(domain) {
                        if now < entry.expires_at {
                            return Ok(SocketAddr::new(entry.ip, target.port));
                        }
                        cache.remove(domain);
                    }
                }
                let candidates =
                    resolve_direct_candidates(target, self.dns.as_ref(), self.ip_version).await?;
                let chosen = candidates[0];
                {
                    let mut cache = self.dns_cache.lock().await;
                    if cache.len() >= DIRECT_UDP_DNS_CACHE_MAX && !cache.contains_key(domain) {
                        cache.retain(|_, entry| now < entry.expires_at);
                        if cache.len() >= DIRECT_UDP_DNS_CACHE_MAX
                            && let Some(oldest) = cache
                                .iter()
                                .min_by_key(|(_, entry)| entry.expires_at)
                                .map(|(key, _)| key.clone())
                        {
                            cache.remove(&oldest);
                        }
                    }
                    cache.insert(
                        domain.clone(),
                        CachedDnsEntry {
                            ip: chosen.ip(),
                            expires_at: now + DIRECT_UDP_DNS_CACHE_TTL,
                        },
                    );
                }
                Ok(chosen)
            }
        }
    }

    pub(crate) async fn socket_for_family(
        &self,
        is_ipv6: bool,
        is_loopback: bool,
    ) -> Result<Arc<UdpSocket>, DialError> {
        let mut guard = self.sockets.lock().await;
        let slot = match (is_ipv6, is_loopback) {
            (false, false) => &mut guard.v4_phys,
            (true, false) => &mut guard.v6_phys,
            (false, true) => &mut guard.v4_loop,
            (true, true) => &mut guard.v6_loop,
        };
        if let Some(sock) = slot {
            return Ok(Arc::clone(sock));
        }
        // Keep loopback slots unbound because macOS XNU rejects sends to `127.0.0.0/8` or `::1`
        // from sockets pinned to a non-`lo0` interface via `IP_BOUND_IF` / `IPV6_BOUND_IF` (V001).
        let interface = if is_loopback {
            None
        } else {
            self.interface_provider.as_ref().and_then(|hook| hook())
        };
        let sock = bind_direct_udp_socket(is_ipv6, interface).map_err(DialError::PostConnect)?;
        *slot = Some(Arc::clone(&sock));
        drop(guard);
        self.socket_added.notify_waiters();
        Ok(sock)
    }

    #[cfg(test)]
    pub(crate) async fn slot_occupancy_for_test(&self) -> (bool, bool, bool, bool) {
        let guard = self.sockets.lock().await;
        (
            guard.v4_phys.is_some(),
            guard.v6_phys.is_some(),
            guard.v4_loop.is_some(),
            guard.v6_loop.is_some(),
        )
    }
}

async fn recv_optional_udp(sock: Option<&UdpSocket>) -> Result<(TargetAddr, PacketBuf), DialError> {
    let Some(sock) = sock else {
        return std::future::pending().await;
    };
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let (n, src) = sock
        .recv_from(&mut buf)
        .await
        .map_err(DialError::PostConnect)?;
    Ok((
        TargetAddr::from_socket_addr(src),
        PacketBuf::from_payload(&buf[..n]),
    ))
}

impl ProxyDatagram for DirectUdpDatagram {
    fn mtu_overhead(&self) -> u16 {
        0
    }

    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        Box::pin(async move {
            let addr = self.resolve_send_addr(target).await?;
            let sock = self
                .socket_for_family(addr.is_ipv6(), addr.ip().is_loopback())
                .await?;
            sock.send_to(payload.payload(), addr)
                .await
                .map_err(DialError::PostConnect)?;
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            loop {
                // Register and enable the waiter before locking `self.sockets` so a concurrent
                // `send()` opening a new slot cannot miss waking this receiver.
                let notified = self.socket_added.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let (v4_phys, v6_phys, v4_loop, v6_loop) = {
                    let guard = self.sockets.lock().await;
                    (
                        guard.v4_phys.clone(),
                        guard.v6_phys.clone(),
                        guard.v4_loop.clone(),
                        guard.v6_loop.clone(),
                    )
                };

                if v4_phys.is_none() && v6_phys.is_none() && v4_loop.is_none() && v6_loop.is_none()
                {
                    notified.await;
                    continue;
                }

                tokio::select! {
                    res = recv_optional_udp(v4_phys.as_deref()) => return res,
                    res = recv_optional_udp(v6_phys.as_deref()) => return res,
                    res = recv_optional_udp(v4_loop.as_deref()) => return res,
                    res = recv_optional_udp(v6_loop.as_deref()) => return res,
                    () = notified => {
                        // A new socket slot became active while awaiting; re-poll including it.
                        continue;
                    }
                }
            }
        })
    }
}

/// Fail-closed `REJECT` outbound refusing both TCP and UDP dials with HTTP `403` (V001).
#[derive(Debug, Clone)]
pub struct RejectOutbound {
    name: String,
}

impl RejectOutbound {
    /// Creates a named reject policy (conventionally `"REJECT"`).
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl Default for RejectOutbound {
    fn default() -> Self {
        Self::new("REJECT")
    }
}

impl OutboundDialer for RejectOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a TargetAddr,
        _early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(std::future::ready(Err(DialError::Refused(403))))
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(std::future::ready(Err(DialError::Refused(403))))
    }
}
