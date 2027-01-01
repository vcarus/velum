//! Direct physical-interface outbound dialer and fail-closed `REJECT` outbound (V001).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use socket2::SockRef;
use tokio::io::{AsyncWriteExt as _, ReadBuf};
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

/// Target OS socket receive and send buffer size (`2 MiB`, best-effort) for direct UDP sockets so
/// bursty QUIC and media streams avoid silent kernel drops (V005).
const DIRECT_UDP_SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;

/// Hook returning the kernel interface index of the current primary physical network interface so
/// direct sockets bind `IP_BOUND_IF` / `IPV6_BOUND_IF` on Apple platforms and never loop into
/// `utun` (V001).
pub type InterfaceIndexProvider = Arc<dyn Fn() -> Option<NonZeroU32> + Send + Sync>;

/// Destination-aware egress interface resolver returning the kernel interface index (`en*`,
/// `bridge*`, etc.) appropriate for a specific target IP address, or `None` for unbound/loopback
/// sockets (V001).
pub type DestinationInterfaceResolver = Arc<dyn Fn(IpAddr) -> Option<NonZeroU32> + Send + Sync>;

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
    let sock_ref = SockRef::from(&std_sock);
    let _ = sock_ref.set_recv_buffer_size(DIRECT_UDP_SOCKET_BUF_BYTES);
    let _ = sock_ref.set_send_buffer_size(DIRECT_UDP_SOCKET_BUF_BYTES);
    bind_sock_ref_interface(sock_ref, is_ipv6, interface)?;
    Ok(Arc::new(UdpSocket::from_std(std_sock)?))
}

/// Direct physical-interface TCP and full-cone UDP outbound dialer (V001).
#[derive(Clone)]
pub struct DirectOutbound {
    name: String,
    dns: Option<Arc<dyn DnsResolver>>,
    ip_version: IpVersionPref,
    interface_provider: Option<InterfaceIndexProvider>,
    destination_interface_resolver: Option<DestinationInterfaceResolver>,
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
            destination_interface_resolver: None,
            connect_timeout: DEFAULT_DIRECT_CONNECT_TIMEOUT,
        }
    }

    /// Attaches a destination-aware egress interface resolver that selects the appropriate local
    /// interface per candidate IP (for example `bridge102` for local containers and `en0` for
    /// internet targets, V001).
    #[must_use]
    pub fn with_destination_interface_resolver(
        mut self,
        resolver: Option<DestinationInterfaceResolver>,
    ) -> Self {
        self.destination_interface_resolver = resolver;
        self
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

    fn resolve_interface_for_ip(&self, ip: IpAddr) -> Option<NonZeroU32> {
        if ip.is_loopback() {
            None
        } else if let Some(resolver) = &self.destination_interface_resolver {
            resolver(ip)
        } else {
            self.current_interface_index()
        }
    }

    #[cfg(test)]
    pub(crate) fn create_udp_datagram_for_test(&self) -> DirectUdpDatagram {
        DirectUdpDatagram::new(
            self.dns.clone(),
            self.ip_version,
            self.interface_provider.clone(),
            self.destination_interface_resolver.clone(),
        )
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
            let mut last_err = String::from("no candidate addresses");

            for addr in candidates {
                let tcp_socket = match addr {
                    SocketAddr::V4(_) => TcpSocket::new_v4(),
                    SocketAddr::V6(_) => TcpSocket::new_v6(),
                }
                .map_err(|err| DialError::PreConnect(format!("create TCP socket: {err}")))?;

                // Bind to the destination's egress interface before connect so SYN never routes
                // into utun while leaving loopback addresses (`127.0.0.0/8`, `::1`) unbound (V001).
                let bind_iface = self.resolve_interface_for_ip(addr.ip());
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
        let boxed: Box<dyn ProxyDatagram> = Box::new(DirectUdpDatagram::new(
            self.dns.clone(),
            self.ip_version,
            self.interface_provider.clone(),
            self.destination_interface_resolver.clone(),
        ));
        Box::pin(std::future::ready(Ok(boxed)))
    }
}

type PhysSocketKey = (bool, Option<NonZeroU32>);

#[derive(Default)]
struct DirectUdpSockets {
    /// Non-loopback sockets keyed by `(is_ipv6, bound_interface_index)` so one association can
    /// reach both the primary NIC (`en0`) and local host bridges (`bridge102`) cleanly (V001).
    phys: HashMap<PhysSocketKey, Arc<UdpSocket>>,
    v4_loop: Option<Arc<UdpSocket>>,
    v6_loop: Option<Arc<UdpSocket>>,
}

impl DirectUdpSockets {
    /// Rebuilds the immutable lock-free read snapshot whenever a new socket slot is inserted (at
    /// most 1 to 4 times per UDP association, V005).
    fn to_snapshot(&self) -> Arc<DirectUdpSnapshot> {
        let mut all = Vec::with_capacity(self.phys.len() + 2);
        if let Some(sock) = &self.v4_loop {
            all.push(Arc::clone(sock));
        }
        if let Some(sock) = &self.v6_loop {
            all.push(Arc::clone(sock));
        }
        let mut first_phys = None;
        for (&key, sock) in &self.phys {
            if first_phys.is_none() {
                first_phys = Some((key, Arc::clone(sock)));
            }
            all.push(Arc::clone(sock));
        }
        Arc::new(DirectUdpSnapshot {
            all,
            first_phys,
            phys: self.phys.clone(),
            v4_loop: self.v4_loop.clone(),
            v6_loop: self.v6_loop.clone(),
        })
    }
}

/// Lock-free read snapshot for steady-state [`DirectUdpDatagram`] `send()` and `recv()` calls so
/// neither datapath takes an async mutex or allocates a socket `Vec` per packet (V005).
#[derive(Default)]
struct DirectUdpSnapshot {
    all: Vec<Arc<UdpSocket>>,
    first_phys: Option<(PhysSocketKey, Arc<UdpSocket>)>,
    phys: HashMap<PhysSocketKey, Arc<UdpSocket>>,
    v4_loop: Option<Arc<UdpSocket>>,
    v6_loop: Option<Arc<UdpSocket>>,
}

struct CachedDnsEntry {
    ip: IpAddr,
    expires_at: Instant,
}

/// Full-cone direct UDP association separating interface-bound physical/bridge sockets from
/// unbound loopback sockets, resolving domain destinations via `DnsTier::DirectTier1` with a
/// bounded per-association cache (V001).
pub(crate) struct DirectUdpDatagram {
    sockets: Mutex<DirectUdpSockets>,
    snapshot: ArcSwap<DirectUdpSnapshot>,
    /// Reusable receive buffer lazily allocated once to `MAX_UDP_DATAGRAM_BYTES` on first `recv`,
    /// avoiding 65 KiB zero-fill allocations per UDP packet (V005).
    recv_buf: Mutex<Vec<u8>>,
    socket_added: Notify,
    dns: Option<Arc<dyn DnsResolver>>,
    ip_version: IpVersionPref,
    interface_provider: Option<InterfaceIndexProvider>,
    destination_interface_resolver: Option<DestinationInterfaceResolver>,
    dns_cache: Mutex<HashMap<Arc<str>, CachedDnsEntry>>,
}

impl DirectUdpDatagram {
    fn new(
        dns: Option<Arc<dyn DnsResolver>>,
        ip_version: IpVersionPref,
        interface_provider: Option<InterfaceIndexProvider>,
        destination_interface_resolver: Option<DestinationInterfaceResolver>,
    ) -> Self {
        Self {
            sockets: Mutex::new(DirectUdpSockets::default()),
            snapshot: ArcSwap::from_pointee(DirectUdpSnapshot::default()),
            recv_buf: Mutex::new(Vec::new()),
            socket_added: Notify::new(),
            dns,
            ip_version,
            interface_provider,
            destination_interface_resolver,
            dns_cache: Mutex::new(HashMap::new()),
        }
    }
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

    pub(crate) async fn socket_for_ip(&self, ip: IpAddr) -> Result<Arc<UdpSocket>, DialError> {
        let is_ipv6 = ip.is_ipv6();
        let is_loopback = ip.is_loopback();
        if is_loopback {
            {
                let snap = self.snapshot.load();
                let cached = if is_ipv6 {
                    &snap.v6_loop
                } else {
                    &snap.v4_loop
                };
                if let Some(sock) = cached {
                    return Ok(Arc::clone(sock));
                }
            }
            let mut guard = self.sockets.lock().await;
            let slot = if is_ipv6 {
                &mut guard.v6_loop
            } else {
                &mut guard.v4_loop
            };
            if let Some(sock) = slot {
                return Ok(Arc::clone(sock));
            }
            // Keep loopback slots unbound because macOS XNU rejects sends to `127.0.0.0/8` or `::1`
            // from sockets pinned to a non-`lo0` interface via `IP_BOUND_IF` / `IPV6_BOUND_IF`
            // (V001).
            let sock = bind_direct_udp_socket(is_ipv6, None).map_err(DialError::PostConnect)?;
            *slot = Some(Arc::clone(&sock));
            self.snapshot.store(guard.to_snapshot());
            drop(guard);
            self.socket_added.notify_waiters();
            return Ok(sock);
        }

        let interface = if let Some(resolver) = &self.destination_interface_resolver {
            resolver(ip)
        } else {
            self.interface_provider.as_ref().and_then(|hook| hook())
        };
        let key = (is_ipv6, interface);
        {
            let snap = self.snapshot.load();
            if let Some((first_key, sock)) = &snap.first_phys
                && *first_key == key
            {
                return Ok(Arc::clone(sock));
            }
            if let Some(sock) = snap.phys.get(&key) {
                return Ok(Arc::clone(sock));
            }
        }
        let mut guard = self.sockets.lock().await;
        if let Some(sock) = guard.phys.get(&key) {
            return Ok(Arc::clone(sock));
        }
        let sock = bind_direct_udp_socket(is_ipv6, interface).map_err(DialError::PostConnect)?;
        guard.phys.insert(key, Arc::clone(&sock));
        self.snapshot.store(guard.to_snapshot());
        drop(guard);
        self.socket_added.notify_waiters();
        Ok(sock)
    }

    #[cfg(test)]
    pub(crate) async fn socket_for_family(
        &self,
        is_ipv6: bool,
        is_loopback: bool,
    ) -> Result<Arc<UdpSocket>, DialError> {
        let sample_ip = match (is_ipv6, is_loopback) {
            (false, true) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            (true, true) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            (false, false) => IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            (true, false) => IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        };
        self.socket_for_ip(sample_ip).await
    }

    #[cfg(test)]
    pub(crate) async fn slot_occupancy_for_test(&self) -> (bool, bool, bool, bool) {
        let guard = self.sockets.lock().await;
        let has_v4_phys = guard.phys.keys().any(|&(is_v6, _)| !is_v6);
        let has_v6_phys = guard.phys.keys().any(|&(is_v6, _)| is_v6);
        (
            has_v4_phys,
            has_v6_phys,
            guard.v4_loop.is_some(),
            guard.v6_loop.is_some(),
        )
    }
}

async fn recv_any_udp(
    socks: &[Arc<UdpSocket>],
    buf: &mut [u8],
) -> Result<(TargetAddr, PacketBuf), DialError> {
    if let [only] = socks {
        return std::future::poll_fn(|cx| {
            let mut read_buf = ReadBuf::new(buf);
            match only.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(src)) => Poll::Ready(Ok((
                    TargetAddr::from_socket_addr(src),
                    PacketBuf::from_payload(read_buf.filled()),
                ))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(DialError::PostConnect(err))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
    }
    std::future::poll_fn(|cx| {
        for sock in socks {
            let mut read_buf = ReadBuf::new(buf);
            match sock.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(src)) => {
                    return Poll::Ready(Ok((
                        TargetAddr::from_socket_addr(src),
                        PacketBuf::from_payload(read_buf.filled()),
                    )));
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(DialError::PostConnect(err))),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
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
            let sock = self.socket_for_ip(addr.ip()).await?;
            sock.send_to(payload.payload(), addr)
                .await
                .map_err(DialError::PostConnect)?;
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut recv_buf = self.recv_buf.lock().await;
            if recv_buf.is_empty() {
                recv_buf.resize(MAX_UDP_DATAGRAM_BYTES, 0);
            }
            loop {
                // Register and enable the waiter before reading `self.snapshot` so a concurrent
                // `send()` opening a new slot cannot miss waking this receiver.
                let notified = self.socket_added.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let snap = self.snapshot.load_full();
                if snap.all.is_empty() {
                    notified.await;
                    continue;
                }

                tokio::select! {
                    res = recv_any_udp(&snap.all, &mut recv_buf) => return res,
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
