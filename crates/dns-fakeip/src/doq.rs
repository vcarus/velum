//! RFC 9250 DNS over QUIC (`DoQ`) client (direct UDP socket and proxied `OutboundDialer`
//! `ProxyDatagram` modes) plus plain UDP/TCP DNS upstream transport (V001).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{AsyncUdpSocket, ClientConfig as QuinnClientConfig, Connection, Endpoint, UdpPoller};
use quinn_proto::{EndpointConfig, TransportConfig, VarInt};
use rustls::ClientConfig as RustlsClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tracing::{debug, warn};
use velum_core_types::{
    BoxFuture, DnsResolveError, OutboundDialer, PacketBuf, ProxyDatagram, TargetAddr, TargetHost,
};

use crate::wire::{DNS_HEADER_LEN, DnsHeader, rewrite_packet_id};

/// RFC 9250 ALPN identifier for DNS over QUIC.
pub const DOQ_ALPN: &[u8] = b"doq";

/// Default timeout for a single upstream DNS query exchange.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum RFC 1035 TCP / RFC 9250 DoQ framed DNS payload length (`65,535` bytes).
pub const MAX_DNS_MESSAGE_BYTES: usize = 65_535;

/// Idle timeout configured on [`DoqClient`]'s QUIC transport (`30 s`) and mirrored by the
/// dual-clock sleep detector (V005, volto D169).
const DOQ_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum probe wait on a reused pooled DoQ QUIC session before evicting it as blackholed and
/// retrying on a fresh connection within the remaining outer query timeout (V005).
const DOQ_REUSED_PROBE_TIMEOUT_CAP: Duration = Duration::from_millis(1500);

/// Keep-alive interval configured on [`DoqClient`]'s QUIC transport (`10 s`) and minimum sleep
/// duration counted toward a slept-through session close (V005, volto D169).
const DOQ_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Synthetic RFC 5737 peer address handed to `quinn` when dialing a domain-addressed proxied DoQ
/// server whose real packets are carried exclusively by [`ProxyDatagram`].
const SYNTHETIC_PROXIED_PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Channel capacity for the `ProxyDatagram` <-> `AsyncUdpSocket` bridge queues.
const PROXY_DATAGRAM_QUEUE_CAP: usize = 128;

/// Callback creating a bound standard UDP socket (for example applying `IP_BOUND_IF` /
/// `IPV6_BOUND_IF` on Apple platforms in Milestone 2 without adding OS socket dependencies here).
pub type UdpSocketBinder = Arc<dyn Fn(SocketAddr) -> io::Result<std::net::UdpSocket> + Send + Sync>;

/// Callback creating a configured Tokio TCP socket (for example applying `IP_BOUND_IF` /
/// `IPV6_BOUND_IF` on Apple platforms) before connecting during plain-DNS `TC=1` TCP fallback
/// (V001).
pub type TcpSocketBinder = Arc<dyn Fn(SocketAddr) -> io::Result<TcpSocket> + Send + Sync>;

/// Failure returned by an upstream DNS transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsUpstreamError {
    /// Upstream DNS configuration or TLS initialization failed.
    Config(String),
    /// Upstream query timed out.
    Timeout,
    /// Network, QUIC, TLS, or proxy dial error.
    Transport(String),
    /// Upstream returned a truncated or malformed DNS wire frame.
    Protocol(String),
}

impl fmt::Display for DnsUpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "DNS upstream configuration error: {msg}"),
            Self::Timeout => write!(f, "DNS upstream query timed out"),
            Self::Transport(msg) => write!(f, "DNS upstream transport error: {msg}"),
            Self::Protocol(msg) => write!(f, "DNS upstream protocol error: {msg}"),
        }
    }
}

impl std::error::Error for DnsUpstreamError {}

impl From<DnsUpstreamError> for DnsResolveError {
    fn from(err: DnsUpstreamError) -> Self {
        Self::Transport(err.to_string())
    }
}

/// Object-safe wire-level upstream DNS transport implemented by [`DoqClient`],
/// [`PlainDnsUpstream`], and test mocks.
pub trait DnsUpstream: Send + Sync {
    /// Exchanges a raw RFC 1035 DNS query wire frame and returns the raw wire response with the
    /// original query transaction ID preserved.
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>>;

    /// Human-readable server authority label identifying this upstream (for example
    /// `"quic://dns.example"` or `"192.0.2.53:53"`).
    fn server_label(&self) -> String {
        "upstream".to_owned()
    }

    /// Exchanges a raw RFC 1035 DNS query wire frame and returns both the raw wire response and
    /// the exact answering upstream's server label.
    fn exchange_with_server<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<(Vec<u8>, String), DnsUpstreamError>> {
        Box::pin(async move {
            let resp = self.exchange(wire_query).await?;
            Ok((resp, self.server_label()))
        })
    }

    /// Notifies the upstream transport that the host network path changed so pooled sockets bound
    /// to a stale physical interface can be closed and rebound lazily on the next query.
    fn notify_network_changed<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Builds the default `rustls::ClientConfig` for RFC 9250 DoQ backed by `aws-lc-rs`,
/// `rustls-platform-verifier`, and ALPN `b"doq"` (V001).
pub fn default_doq_tls_config() -> Result<Arc<RustlsClientConfig>, DnsUpstreamError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut cfg = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| DnsUpstreamError::Config(err.to_string()))?
        .with_platform_verifier()
        .map_err(|err| DnsUpstreamError::Config(err.to_string()))?
        .with_no_client_auth();
    cfg.alpn_protocols = vec![DOQ_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

fn ensure_doq_alpn(tls_config: Arc<RustlsClientConfig>) -> Arc<RustlsClientConfig> {
    if tls_config
        .alpn_protocols
        .iter()
        .any(|proto| proto.as_slice() == DOQ_ALPN)
    {
        return tls_config;
    }
    let mut cloned = (*tls_config).clone();
    cloned.alpn_protocols = vec![DOQ_ALPN.to_vec()];
    Arc::new(cloned)
}

fn build_quinn_client_config(
    tls_config: Arc<RustlsClientConfig>,
) -> Result<QuinnClientConfig, DnsUpstreamError> {
    let tls_with_alpn = ensure_doq_alpn(tls_config);
    let quic_crypto = QuicClientConfig::try_from(tls_with_alpn)
        .map_err(|err| DnsUpstreamError::Config(format!("invalid QUIC TLS config: {err}")))?;
    let mut transport = TransportConfig::default();
    let idle = VarInt::from_u32(30_000).into();
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(DOQ_KEEP_ALIVE_INTERVAL));
    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

/// Paired reading of the awake-only clock (`std::time::Instant`) and a sleep-inclusive monotonic
/// clock (`CLOCK_MONOTONIC` on Apple, `CLOCK_BOOTTIME` on Linux/Android) to detect same-network
/// sleep/wake cycles while `quinn`'s idle timer paused (V005, volto D169).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SleepClockReading {
    awake: Instant,
    total: Option<Duration>,
}

impl SleepClockReading {
    #[cfg(test)]
    pub(crate) const fn new(awake: Instant, total: Option<Duration>) -> Self {
        Self { awake, total }
    }

    fn now() -> Self {
        Self {
            awake: Instant::now(),
            total: read_sleep_inclusive_clock(),
        }
    }

    pub(crate) fn passed_until(self, later: Self) -> Duration {
        let awake_delta = later.awake.saturating_duration_since(self.awake);
        sleep_clock_passed_and_slept(awake_delta, self.total, later.total).0
    }

    pub(crate) fn slept_until(self, later: Self) -> Duration {
        let awake_delta = later.awake.saturating_duration_since(self.awake);
        sleep_clock_passed_and_slept(awake_delta, self.total, later.total).1
    }
}

/// Pure `Duration` tick delta computation shared between [`SleepClockReading`] and zero-syscall
/// Kani harnesses, returning `(passed, slept)` (V006, volto D169).
pub(crate) fn sleep_clock_passed_and_slept(
    awake_delta: Duration,
    before_total: Option<Duration>,
    after_total: Option<Duration>,
) -> (Duration, Duration) {
    let passed = match (before_total, after_total) {
        (Some(before), Some(after)) => after.saturating_sub(before).max(awake_delta),
        _ => awake_delta,
    };
    let slept = passed.saturating_sub(awake_delta);
    (passed, slept)
}

/// Pure threshold check shared between [`session_slept_through`] and Kani proofs (V006).
pub(crate) fn durations_slept_through(passed: Duration, slept: Duration) -> bool {
    passed >= DOQ_IDLE_TIMEOUT && slept >= DOQ_KEEP_ALIVE_INTERVAL
}

/// Returns `true` when elapsed wall-clock time since `last_activity` reached `DOQ_IDLE_TIMEOUT`
/// (`30 s`) and at least `DOQ_KEEP_ALIVE_INTERVAL` (`10 s`) of that silence occurred while the
/// machine was asleep, indicating the server has likely already expired the QUIC connection (V005,
/// volto D169).
pub(crate) fn session_slept_through(
    last_activity: SleepClockReading,
    now: SleepClockReading,
) -> bool {
    durations_slept_through(
        last_activity.passed_until(now),
        last_activity.slept_until(now),
    )
}

#[cfg(target_vendor = "apple")]
fn read_sleep_inclusive_clock() -> Option<Duration> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    Duration::try_from(now).ok()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_sleep_inclusive_clock() -> Option<Duration> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::try_from(now).ok()
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn read_sleep_inclusive_clock() -> Option<Duration> {
    None
}

type SleepClockFn = Arc<dyn Fn() -> SleepClockReading + Send + Sync>;

enum DoqMode {
    Direct {
        server_addr: SocketAddr,
    },
    Proxied {
        dialer: Arc<dyn OutboundDialer>,
        target: TargetAddr,
    },
}

struct LiveDoqSession {
    // Keep the Endpoint alive for the lifetime of the Connection (and abort ProxyUdpSocket pump
    // tasks cleanly when replaced or dropped).
    _endpoint: Endpoint,
    connection: Connection,
    last_activity: SleepClockReading,
}

/// RFC 9250 DNS over QUIC client supporting both direct UDP sockets (Tier-1 domestic DoQ) and
/// proxied UDP datagram tunnels over [`OutboundDialer`] (Tier-2 `rule-dns-server`) (V001).
pub struct DoqClient {
    mode: DoqMode,
    server_name: String,
    display_label: String,
    quinn_config: QuinnClientConfig,
    timeout: Duration,
    udp_binder: Option<UdpSocketBinder>,
    clock: Option<SleepClockFn>,
    session: AsyncMutex<Option<LiveDoqSession>>,
}

impl fmt::Debug for DoqClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoqClient")
            .field("server_name", &self.server_name)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl DoqClient {
    /// Creates a direct UDP DoQ client using the OS trust store (`rustls-platform-verifier`).
    pub fn new_direct(
        server_addr: SocketAddr,
        server_name: impl Into<String>,
    ) -> Result<Self, DnsUpstreamError> {
        let tls = default_doq_tls_config()?;
        Self::with_tls_config_direct(server_addr, server_name, tls)
    }

    /// Creates a direct UDP DoQ client using an explicit `rustls::ClientConfig`.
    pub fn with_tls_config_direct(
        server_addr: SocketAddr,
        server_name: impl Into<String>,
        tls_config: Arc<RustlsClientConfig>,
    ) -> Result<Self, DnsUpstreamError> {
        let server_name = server_name.into();
        validate_server_name(&server_name)?;
        let quinn_config = build_quinn_client_config(tls_config)?;
        let display_label = if server_name.parse::<IpAddr>().is_ok() {
            if server_addr.port() != 853 {
                format!("quic://{server_addr}")
            } else {
                format!("quic://{}", server_addr.ip())
            }
        } else {
            format!("quic://{server_name}")
        };
        Ok(Self {
            mode: DoqMode::Direct { server_addr },
            server_name,
            display_label,
            quinn_config,
            timeout: DEFAULT_DNS_TIMEOUT,
            udp_binder: None,
            clock: None,
            session: AsyncMutex::new(None),
        })
    }

    /// Creates a proxied DoQ client carrying every QUIC datagram through `dialer.dial_udp(target)`
    /// with zero direct host UDP sockets opened (V001).
    pub fn new_proxied(
        dialer: Arc<dyn OutboundDialer>,
        target: TargetAddr,
        server_name: impl Into<String>,
    ) -> Result<Self, DnsUpstreamError> {
        let tls = default_doq_tls_config()?;
        Self::with_tls_config_proxied(dialer, target, server_name, tls)
    }

    /// Creates a proxied DoQ client using an explicit `rustls::ClientConfig`.
    pub fn with_tls_config_proxied(
        dialer: Arc<dyn OutboundDialer>,
        target: TargetAddr,
        server_name: impl Into<String>,
        tls_config: Arc<RustlsClientConfig>,
    ) -> Result<Self, DnsUpstreamError> {
        let server_name = server_name.into();
        validate_server_name(&server_name)?;
        let quinn_config = build_quinn_client_config(tls_config)?;
        let display_label = format!("quic://{server_name}");
        Ok(Self {
            mode: DoqMode::Proxied { dialer, target },
            server_name,
            display_label,
            quinn_config,
            timeout: DEFAULT_DNS_TIMEOUT,
            udp_binder: None,
            clock: None,
            session: AsyncMutex::new(None),
        })
    }

    /// Overrides the display authority label reported by [`DnsUpstream::server_label`].
    #[must_use]
    pub fn with_display_label(mut self, label: impl Into<String>) -> Self {
        self.display_label = label.into();
        self
    }

    /// Overrides the per-query timeout (default `5 s`).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Injects a custom UDP socket binder used in direct mode (for example to pin sockets to a
    /// physical egress interface via `IP_BOUND_IF` / `IPV6_BOUND_IF`).
    #[must_use]
    pub fn with_udp_binder(mut self, binder: UdpSocketBinder) -> Self {
        self.udp_binder = Some(binder);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: SleepClockFn) -> Self {
        self.clock = Some(clock);
        self
    }

    fn read_clock(&self) -> SleepClockReading {
        self.clock
            .as_ref()
            .map_or_else(SleepClockReading::now, |clock| clock())
    }

    /// Closes and drops any cached QUIC session so its bound UDP socket or proxied UDP relay
    /// closes immediately and the next [`Self::query`] dials fresh on the active network interface
    /// (V005).
    pub async fn reset_session(&self) {
        let live = self.session.lock().await.take();
        if let Some(live) = live {
            live.connection.close(0u32.into(), b"network changed");
            drop(live);
        }
    }

    /// Executes one RFC 9250 DoQ query, reusing the active QUIC connection and automatically
    /// reconnecting once if the cached connection closed.
    pub async fn query(&self, wire_query: &[u8]) -> Result<Vec<u8>, DnsUpstreamError> {
        if wire_query.len() < DNS_HEADER_LEN || wire_query.len() > MAX_DNS_MESSAGE_BYTES {
            return Err(DnsUpstreamError::Protocol(format!(
                "invalid DNS query length {}",
                wire_query.len()
            )));
        }
        timeout(self.timeout, self.query_with_retry(wire_query))
            .await
            .map_err(|_| DnsUpstreamError::Timeout)?
    }

    async fn query_with_retry(&self, wire_query: &[u8]) -> Result<Vec<u8>, DnsUpstreamError> {
        let (conn, reused) = self.get_or_connect().await?;
        let first_attempt = if reused {
            let probe_timeout = self
                .timeout
                .checked_div(2)
                .unwrap_or(self.timeout)
                .min(DOQ_REUSED_PROBE_TIMEOUT_CAP);
            match timeout(probe_timeout, exchange_over_doq_conn(&conn, wire_query)).await {
                Ok(res) => res,
                Err(_) => {
                    debug!(
                        server = %self.server_name,
                        probe_timeout_ms = probe_timeout.as_millis(),
                        "reused DoQ session timed out; closing and retrying on fresh connection"
                    );
                    conn.close(0u32.into(), b"doq probe timeout");
                    self.invalidate_if_same(&conn).await;
                    let (fresh, _) = self.get_or_connect().await?;
                    let resp = exchange_over_doq_conn(&fresh, wire_query).await?;
                    self.mark_activity(&fresh).await;
                    return Ok(resp);
                }
            }
        } else {
            exchange_over_doq_conn(&conn, wire_query).await
        };

        match first_attempt {
            Ok(resp) => {
                self.mark_activity(&conn).await;
                Ok(resp)
            }
            Err(DnsUpstreamError::Transport(first_err)) => {
                debug!(
                    server = %self.server_name,
                    error = %first_err,
                    "DoQ stream failed; reconnecting once"
                );
                self.invalidate_if_same(&conn).await;
                let (fresh, _) = self.get_or_connect().await?;
                let resp = exchange_over_doq_conn(&fresh, wire_query).await?;
                self.mark_activity(&fresh).await;
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    async fn mark_activity(&self, active: &Connection) {
        let now = self.read_clock();
        let mut guard = self.session.lock().await;
        if let Some(live) = guard.as_mut()
            && live.connection.stable_id() == active.stable_id()
        {
            live.last_activity = now;
        }
    }

    async fn invalidate_if_same(&self, failed: &Connection) {
        let mut guard = self.session.lock().await;
        if let Some(live) = guard.as_ref()
            && live.connection.stable_id() == failed.stable_id()
        {
            *guard = None;
        }
    }

    async fn get_or_connect(&self) -> Result<(Connection, bool), DnsUpstreamError> {
        let mut guard = self.session.lock().await;
        if let Some(live) = guard.as_ref() {
            if live.connection.close_reason().is_none()
                && !session_slept_through(live.last_activity, self.read_clock())
            {
                return Ok((live.connection.clone(), true));
            }
            if let Some(stale) = guard.take() {
                if stale.connection.close_reason().is_none() {
                    debug!(
                        server = %self.server_name,
                        "DoQ session slept through idle timeout; closing and reconnecting"
                    );
                    stale
                        .connection
                        .close(0u32.into(), b"slept through idle timeout");
                }
                drop(stale);
            }
        }
        let live = self.connect_fresh().await?;
        let conn = live.connection.clone();
        *guard = Some(live);
        Ok((conn, false))
    }

    async fn connect_fresh(&self) -> Result<LiveDoqSession, DnsUpstreamError> {
        let (endpoint, peer_addr) = match &self.mode {
            DoqMode::Direct { server_addr } => {
                let bind_addr = if server_addr.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let endpoint = if let Some(binder) = &self.udp_binder {
                    let std_sock = binder(bind_addr).map_err(|err| {
                        DnsUpstreamError::Transport(format!("custom DoQ UDP bind failed: {err}"))
                    })?;
                    let runtime = quinn::default_runtime().ok_or_else(|| {
                        DnsUpstreamError::Transport(
                            "no async runtime for direct DoQ endpoint".into(),
                        )
                    })?;
                    Endpoint::new(EndpointConfig::default(), None, std_sock, runtime).map_err(
                        |err| {
                            DnsUpstreamError::Transport(format!(
                                "failed to wrap custom DoQ UDP socket: {err}"
                            ))
                        },
                    )?
                } else {
                    Endpoint::client(bind_addr).map_err(|err| {
                        DnsUpstreamError::Transport(format!("failed to bind DoQ UDP socket: {err}"))
                    })?
                };
                (endpoint, *server_addr)
            }
            DoqMode::Proxied { dialer, target } => {
                let datagram: Arc<dyn ProxyDatagram> = Arc::from(
                    dialer
                        .dial_udp(target)
                        .await
                        .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?,
                );
                let mtu_overhead = datagram.mtu_overhead();
                let peer_addr = match &target.host {
                    TargetHost::Ip(ip) => SocketAddr::new(*ip, target.port),
                    TargetHost::Domain(_) => {
                        SocketAddr::new(IpAddr::V4(SYNTHETIC_PROXIED_PEER_IP), target.port)
                    }
                };
                let socket = Arc::new(ProxyUdpSocket::spawn(datagram, target.clone(), peer_addr));
                let mut endpoint_cfg = EndpointConfig::default();
                let max_payload = 1472u16.saturating_sub(mtu_overhead).max(1200);
                endpoint_cfg
                    .max_udp_payload_size(max_payload)
                    .map_err(|err| DnsUpstreamError::Config(err.to_string()))?;
                let runtime = quinn::default_runtime().ok_or_else(|| {
                    DnsUpstreamError::Transport("no async runtime for proxied DoQ endpoint".into())
                })?;
                let endpoint =
                    Endpoint::new_with_abstract_socket(endpoint_cfg, None, socket, runtime)
                        .map_err(|err| {
                            DnsUpstreamError::Transport(format!(
                                "failed to create proxied DoQ endpoint: {err}"
                            ))
                        })?;
                (endpoint, peer_addr)
            }
        };

        let connecting = endpoint
            .connect_with(self.quinn_config.clone(), peer_addr, &self.server_name)
            .map_err(|err| {
                DnsUpstreamError::Transport(format!("DoQ connect setup failed: {err}"))
            })?;
        let connection = connecting.await.map_err(|err| {
            DnsUpstreamError::Transport(format!("DoQ QUIC handshake failed: {err}"))
        })?;
        Ok(LiveDoqSession {
            _endpoint: endpoint,
            connection,
            last_activity: self.read_clock(),
        })
    }
}

impl DnsUpstream for DoqClient {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async move { self.query(wire_query).await })
    }

    fn server_label(&self) -> String {
        self.display_label.clone()
    }

    fn notify_network_changed<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.reset_session().await;
        })
    }
}

async fn exchange_over_doq_conn(
    conn: &Connection,
    wire_query: &[u8],
) -> Result<Vec<u8>, DnsUpstreamError> {
    let orig_id = u16::from_be_bytes([wire_query[0], wire_query[1]]);
    let mut framed = Vec::with_capacity(2 + wire_query.len());
    let len_u16 = u16::try_from(wire_query.len()).map_err(|_| {
        DnsUpstreamError::Protocol("DNS query exceeds 65535-byte DoQ frame limit".into())
    })?;
    framed.extend_from_slice(&len_u16.to_be_bytes());
    framed.extend_from_slice(wire_query);
    // RFC 9250 Section 4.2.1 requires query Message ID = 0 over QUIC.
    framed[2] = 0;
    framed[3] = 0;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|err| DnsUpstreamError::Transport(format!("DoQ open_bi failed: {err}")))?;
    send.write_all(&framed)
        .await
        .map_err(|err| DnsUpstreamError::Transport(format!("DoQ stream write failed: {err}")))?;
    // RFC 9250 Section 4.2: send STREAM FIN immediately after the framed query.
    send.finish()
        .map_err(|err| DnsUpstreamError::Transport(format!("DoQ stream finish failed: {err}")))?;

    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await.map_err(|err| {
        DnsUpstreamError::Transport(format!("DoQ response length read failed: {err}"))
    })?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len < DNS_HEADER_LEN {
        return Err(DnsUpstreamError::Protocol(format!(
            "DoQ response shorter than 12-byte DNS header ({resp_len} bytes)"
        )));
    }
    let mut resp = vec![0u8; resp_len];
    recv.read_exact(&mut resp).await.map_err(|err| {
        DnsUpstreamError::Transport(format!("DoQ response body read failed: {err}"))
    })?;
    let resp_header =
        DnsHeader::parse(&resp).map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
    if !resp_header.qr {
        return Err(DnsUpstreamError::Protocol(
            "DoQ upstream returned query (QR=0) instead of response".into(),
        ));
    }
    rewrite_packet_id(&mut resp, orig_id)
        .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
    Ok(resp)
}

fn validate_server_name(name: &str) -> Result<(), DnsUpstreamError> {
    if name.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    ServerName::try_from(name.to_owned())
        .map(|_| ())
        .map_err(|_| DnsUpstreamError::Config(format!("invalid DoQ server_name '{name}'")))
}

/// Adapts an [`Arc<dyn ProxyDatagram>`] into `quinn::AsyncUdpSocket` so Tier-2 DoQ traffic never
/// opens a direct OS UDP socket on the host (V001).
struct ProxyUdpSocket {
    tx_out: mpsc::Sender<PacketBuf>,
    rx_in: StdMutex<mpsc::Receiver<Result<Bytes, String>>>,
    writable_waiters: Arc<StdMutex<Vec<Waker>>>,
    peer_addr: SocketAddr,
    abort_handles: [AbortHandle; 2],
}

impl ProxyUdpSocket {
    fn spawn(datagram: Arc<dyn ProxyDatagram>, target: TargetAddr, peer_addr: SocketAddr) -> Self {
        let (tx_out, mut rx_out) = mpsc::channel::<PacketBuf>(PROXY_DATAGRAM_QUEUE_CAP);
        let (tx_in, rx_in) = mpsc::channel::<Result<Bytes, String>>(PROXY_DATAGRAM_QUEUE_CAP);
        let writable_waiters: Arc<StdMutex<Vec<Waker>>> = Arc::new(StdMutex::new(Vec::new()));

        let send_datagram = datagram.clone();
        let send_waiters = writable_waiters.clone();
        let send_handle = tokio::spawn(async move {
            while let Some(pkt) = rx_out.recv().await {
                wake_all(&send_waiters);
                if let Err(err) = send_datagram.send(&target, pkt).await {
                    warn!(error = %err, "proxied DoQ UDP send failed");
                    break;
                }
            }
            wake_all(&send_waiters);
        })
        .abort_handle();

        let recv_handle = tokio::spawn(async move {
            loop {
                match datagram.recv().await {
                    Ok((_src, pkt)) => {
                        if tx_in.send(Ok(pkt.into_bytes())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx_in.send(Err(err.to_string())).await;
                        break;
                    }
                }
            }
        })
        .abort_handle();

        Self {
            tx_out,
            rx_in: StdMutex::new(rx_in),
            writable_waiters,
            peer_addr,
            abort_handles: [send_handle, recv_handle],
        }
    }
}

impl Drop for ProxyUdpSocket {
    fn drop(&mut self) {
        for handle in &self.abort_handles {
            handle.abort();
        }
    }
}

impl fmt::Debug for ProxyUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyUdpSocket")
            .field("peer_addr", &self.peer_addr)
            .finish_non_exhaustive()
    }
}

struct ProxyUdpPoller {
    tx_out: mpsc::Sender<PacketBuf>,
    waiters: Arc<StdMutex<Vec<Waker>>>,
}

impl fmt::Debug for ProxyUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for ProxyUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx_out.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "proxied DoQ datagram channel closed",
            )));
        }
        if self.tx_out.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        let mut guard = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        // Re-check channel capacity under lock so no wakeup between capacity check and registration
        // can be missed.
        if self.tx_out.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "proxied DoQ datagram channel closed",
            )));
        }
        if self.tx_out.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        guard.push(cx.waker().clone());
        Poll::Pending
    }
}

fn wake_all(waiters: &StdMutex<Vec<Waker>>) {
    let drained: Vec<Waker> = {
        let mut guard = waiters.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard)
    };
    for waker in drained {
        waker.wake();
    }
}

impl AsyncUdpSocket for ProxyUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ProxyUdpPoller {
            tx_out: self.tx_out.clone(),
            waiters: self.writable_waiters.clone(),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let send_chunk = |bytes: &[u8]| -> io::Result<()> {
            self.tx_out
                .try_send(PacketBuf::from_payload(bytes))
                .map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => {
                        io::Error::from(io::ErrorKind::WouldBlock)
                    }
                    mpsc::error::TrySendError::Closed(_) => io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "proxied DoQ datagram channel closed",
                    ),
                })
        };
        match transmit.segment_size {
            Some(seg) if !transmit.contents.is_empty() => {
                for chunk in transmit.contents.chunks(seg.max(1)) {
                    send_chunk(chunk)?;
                }
                Ok(())
            }
            _ => send_chunk(transmit.contents),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let limit = bufs.len().min(metas.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut guard = self.rx_in.lock().unwrap_or_else(PoisonError::into_inner);
        let first = match guard.poll_recv(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "proxied DoQ datagram receiver closed",
                )));
            }
            Poll::Ready(Some(Err(msg))) => return Poll::Ready(Err(io::Error::other(msg))),
            Poll::Ready(Some(Ok(bytes))) => bytes,
        };

        let first_len = first.len().min(bufs[0].len());
        bufs[0][..first_len].copy_from_slice(&first[..first_len]);
        metas[0] = quinn::udp::RecvMeta {
            addr: self.peer_addr,
            len: first_len,
            stride: first_len,
            ecn: None,
            dst_ip: None,
        };

        let mut handed = 1usize;
        while handed < limit {
            match guard.try_recv() {
                Ok(Ok(datagram)) => {
                    let len = datagram.len().min(bufs[handed].len());
                    bufs[handed][..len].copy_from_slice(&datagram[..len]);
                    metas[handed] = quinn::udp::RecvMeta {
                        addr: self.peer_addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    handed += 1;
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        Poll::Ready(Ok(handed))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Plain UDP DNS upstream with automatic RFC 1035 TCP fallback when `TC=1` is set (used for
/// plain-IP `dns-server` bootstrap and local tests).
#[derive(Clone)]
pub struct PlainDnsUpstream {
    server_addr: SocketAddr,
    timeout: Duration,
    udp_binder: Option<UdpSocketBinder>,
    tcp_binder: Option<TcpSocketBinder>,
}

impl fmt::Debug for PlainDnsUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlainDnsUpstream")
            .field("server_addr", &self.server_addr)
            .field("timeout", &self.timeout)
            .field("has_udp_binder", &self.udp_binder.is_some())
            .field("has_tcp_binder", &self.tcp_binder.is_some())
            .finish()
    }
}

impl PlainDnsUpstream {
    /// Creates a plain UDP/TCP DNS upstream targeting `server_addr`.
    #[must_use]
    pub const fn new(server_addr: SocketAddr) -> Self {
        Self {
            server_addr,
            timeout: DEFAULT_DNS_TIMEOUT,
            udp_binder: None,
            tcp_binder: None,
        }
    }

    /// Overrides the per-query timeout (default `5 s`).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Injects a custom UDP socket binder (for example to apply `IP_BOUND_IF` / `IPV6_BOUND_IF`).
    #[must_use]
    pub fn with_udp_binder(mut self, binder: UdpSocketBinder) -> Self {
        self.udp_binder = Some(binder);
        self
    }

    /// Injects a custom TCP socket binder used during RFC 1035 `TC=1` TCP fallback (for example to
    /// apply `IP_BOUND_IF` / `IPV6_BOUND_IF` so fallback traffic never loops into `utun`).
    #[must_use]
    pub fn with_tcp_binder(mut self, binder: TcpSocketBinder) -> Self {
        self.tcp_binder = Some(binder);
        self
    }

    async fn exchange_udp_or_tcp(&self, wire_query: &[u8]) -> Result<Vec<u8>, DnsUpstreamError> {
        if wire_query.len() < DNS_HEADER_LEN || wire_query.len() > MAX_DNS_MESSAGE_BYTES {
            return Err(DnsUpstreamError::Protocol(
                "invalid DNS query length".into(),
            ));
        }
        let expected_id = u16::from_be_bytes([wire_query[0], wire_query[1]]);
        let bind_addr = if self.server_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = if let Some(binder) = &self.udp_binder {
            let std_sock =
                binder(bind_addr).map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
            std_sock
                .set_nonblocking(true)
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
            UdpSocket::from_std(std_sock)
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?
        } else {
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?
        };
        sock.connect(self.server_addr)
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
        sock.send(wire_query)
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;

        let mut buf = vec![0u8; 4096];
        // Ignore spoofed or mismatched UDP datagrams until a QR=1 response with matching ID arrives
        // or the outer exchange timeout fires.
        loop {
            let n = sock
                .recv(&mut buf)
                .await
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
            let Ok(header) = DnsHeader::parse(&buf[..n]) else {
                debug!("ignoring malformed UDP DNS packet from upstream");
                continue;
            };
            if !header.qr || header.id != expected_id {
                debug!(
                    expected_id,
                    got_id = header.id,
                    qr = header.qr,
                    "ignoring mismatched UDP DNS datagram"
                );
                continue;
            }
            if header.tc {
                return self.exchange_tcp(wire_query, expected_id).await;
            }
            buf.truncate(n);
            return Ok(buf);
        }
    }

    async fn exchange_tcp(
        &self,
        wire_query: &[u8],
        expected_id: u16,
    ) -> Result<Vec<u8>, DnsUpstreamError> {
        let len_u16 = u16::try_from(wire_query.len()).map_err(|_| {
            DnsUpstreamError::Protocol("DNS query exceeds TCP framing limit".into())
        })?;
        let mut stream = if let Some(binder) = &self.tcp_binder {
            let socket = binder(self.server_addr)
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
            socket
                .connect(self.server_addr)
                .await
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?
        } else {
            TcpStream::connect(self.server_addr)
                .await
                .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?
        };
        stream
            .write_all(&len_u16.to_be_bytes())
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
        stream
            .write_all(wire_query)
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;

        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if resp_len < DNS_HEADER_LEN {
            return Err(DnsUpstreamError::Protocol(
                "TCP DNS response shorter than 12-byte header".into(),
            ));
        }
        let mut resp = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|err| DnsUpstreamError::Transport(err.to_string()))?;
        let header =
            DnsHeader::parse(&resp).map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
        if !header.qr || header.id != expected_id {
            return Err(DnsUpstreamError::Protocol(format!(
                "TCP DNS response failed QR/ID check (qr={}, id={}, expected={expected_id})",
                header.qr, header.id
            )));
        }
        Ok(resp)
    }
}

impl DnsUpstream for PlainDnsUpstream {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async move {
            timeout(self.timeout, self.exchange_udp_or_tcp(wire_query))
                .await
                .map_err(|_| DnsUpstreamError::Timeout)?
        })
    }

    fn server_label(&self) -> String {
        self.server_addr.to_string()
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves that `sleep_clock_passed_and_slept` and `durations_slept_through` are overflow- and
    /// panic-free across all `Duration` pairs, preserve `passed >= awake_delta` and
    /// `passed == awake_delta + slept`, never report sleep when the second clock is absent, and
    /// trigger session expiry iff `passed >= 30 s` and `slept >= 10 s` (V006, volto D169).
    #[kani::proof]
    fn proof_doq_sleep_clock_thresholds_and_monotonicity() {
        let awake_secs: u64 = kani::any();
        let awake_nanos: u32 = kani::any();
        kani::assume(awake_nanos < 1_000_000_000);
        let awake_delta = Duration::new(awake_secs, awake_nanos);

        let has_before: bool = kani::any();
        let has_after: bool = kani::any();
        let before_secs: u64 = kani::any();
        let before_nanos: u32 = kani::any();
        let after_secs: u64 = kani::any();
        let after_nanos: u32 = kani::any();
        kani::assume(before_nanos < 1_000_000_000);
        kani::assume(after_nanos < 1_000_000_000);

        let before = if has_before {
            Some(Duration::new(before_secs, before_nanos))
        } else {
            None
        };
        let after = if has_after {
            Some(Duration::new(after_secs, after_nanos))
        } else {
            None
        };

        let (passed, slept) = sleep_clock_passed_and_slept(awake_delta, before, after);
        assert!(passed >= awake_delta);
        assert!(awake_delta.checked_add(slept) == Some(passed));

        if !has_before || !has_after {
            assert!(slept == Duration::ZERO);
            assert!(!durations_slept_through(passed, slept));
        }

        let expired = durations_slept_through(passed, slept);
        assert!(expired == (passed >= DOQ_IDLE_TIMEOUT && slept >= DOQ_KEEP_ALIVE_INTERVAL));
    }
}
