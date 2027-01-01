//! Unified in-process `bauta`, pinned `volto` `masque`, and public-CA WebPKI `masque` outbounds
//! backed by [`volto::client::InProcessClient`] (V001).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::ClientConfig as RustlsClientConfig;
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use rustls_platform_verifier::BuilderVerifierExt as _;
use serde::Deserialize as _;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;
use velum_core_types::{
    BoxFuture, DialError, DnsResolver, DnsTier, OutboundDialer, PacketBuf, ProxyDatagram,
    ProxyStream, TargetAddr, TargetHost,
};
use volto::client::{
    BasicCredentials, DatagramPoller, DatagramTransport, FecSettings, InProcessCarrier,
    InProcessClient, InProcessConfig, InProcessDatapath, InProcessReload, InProcessTls,
    InProcessUdpFlow, ResolvedRoute, RouteResolver, TargetHost as VoltoTargetHost, TcpConnectError,
    UdpFlowError, UdpOpenError,
};
use volto::config::ObfuscationKey;
use volto::quicapi;
use volto::tls::{ClientSettings, MlDsaAlgorithm};
use zeroize::Zeroizing;

use crate::direct::{
    DestinationInterfaceResolver, InterfaceIndexProvider, ip_allowed_by_pref, order_ips_by_pref,
};
use crate::{IpVersionPref, OutboundError};

/// Conservative per-packet QUIC short-header plus HTTP/3 `CONNECT-UDP` datagram overhead in bytes.
pub const QUIC_H3_UDP_OVERHEAD: u16 = 40;

/// Wire trailer overhead added by `volto` forward error correction (`TRAILER_LEN = 14`, D150).
pub const BAUTA_FEC_TRAILER_OVERHEAD: u16 = 14;

/// HTTP/3 ALPN wire identifier for standard RFC 9298 `masque` TLS configurations.
const H3_ALPN: &[u8] = b"h3";

/// Bounded channel capacity between [`ChainDatagramTransport`] and its outer [`OutboundDialer`]
/// UDP pump task.
const CHAIN_DATAGRAM_QUEUE: usize = 128;

/// Reconnect backoff after an outer chained UDP association fails before retrying `dial_udp`.
const CHAIN_UDP_RECONNECT_BACKOFF: Duration = Duration::from_millis(100);

/// Bounded channel capacity bridging an [`InProcessUdpFlow`] into [`ProxyDatagram`].
const MASQUE_UDP_FLOW_QUEUE: usize = 256;

/// Maximum queued outbound CONNECT-UDP datagrams drained per pump wakeup to amortize scheduling
/// overhead across bursts without starving inbound receives (V005).
const MASQUE_UDP_TX_BURST_MAX: usize = 16;

/// Aborts a spawned background pump task immediately when its owning transport or flow drops.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Parses a 32-byte SHA-256 certificate fingerprint in plain hex or colon-separated hex
/// (`"AA:BB:..."` or `"aabb..."`).
pub fn parse_sha256_fingerprint(raw: &str) -> Result<[u8; 32], OutboundError> {
    let trimmed = raw.trim();
    let hex_only: String = if trimmed.contains(':') {
        let mut out = String::with_capacity(64);
        let mut parts = 0usize;
        for part in trimmed.split(':') {
            if part.len() != 2 {
                return Err(OutboundError::InvalidFingerprint(format!(
                    "expected 2-digit colon-separated hex octets, got segment {part:?}"
                )));
            }
            out.push_str(part);
            parts += 1;
        }
        if parts != 32 {
            return Err(OutboundError::InvalidFingerprint(format!(
                "expected 32 colon-separated hex octets, got {parts}"
            )));
        }
        out
    } else {
        if trimmed.len() != 64 {
            return Err(OutboundError::InvalidFingerprint(format!(
                "expected 64 hex characters, got {}",
                trimmed.len()
            )));
        }
        trimmed.to_owned()
    };

    let mut out = [0u8; 32];
    let bytes = hex_only.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, OutboundError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(OutboundError::InvalidFingerprint(format!(
            "invalid hex byte {other:#x}"
        ))),
    }
}

/// Parses a Base64-encoded 32-byte `volto` [`ObfuscationKey`] string from a `bauta` profile
/// `obfuscation-key=...` parameter (V001).
pub fn parse_obfuscation_key(raw: &str) -> Result<ObfuscationKey, OutboundError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OutboundError::InvalidBase64(
            "obfuscation-key must not be empty".into(),
        ));
    }
    ObfuscationKey::deserialize(serde_json::Value::String(trimmed.to_owned()))
        .map_err(|err| OutboundError::InvalidBase64(format!("invalid obfuscation-key: {err}")))
}

/// Builds a pinned `volto` [`InProcessTls::Pinned`] configuration from either a classical leaf
/// SHA-256 fingerprint or an ML-DSA leaf SHA-256 fingerprint (with optional ML-DSA algorithm
/// restriction and Base64 ECHConfigList) (V001).
pub fn build_pinned_tls(
    server_cert_fingerprint_sha256: Option<&str>,
    ml_dsa_cert_fingerprint_sha256: Option<&str>,
    ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    ech_config_b64: Option<&str>,
) -> Result<InProcessTls, OutboundError> {
    let mut settings = match (
        server_cert_fingerprint_sha256,
        ml_dsa_cert_fingerprint_sha256,
    ) {
        (Some(_), Some(_)) => {
            return Err(OutboundError::Config(
                "specify either server-cert-fingerprint-sha256 or ml-dsa-cert-fingerprint-sha256, not both"
                    .into(),
            ));
        }
        (None, None) => {
            return Err(OutboundError::Config(
                "pinned bauta/masque TLS requires a SHA-256 certificate fingerprint".into(),
            ));
        }
        (Some(classical), None) => {
            if ml_dsa_algorithm.is_some() {
                return Err(OutboundError::Config(
                    "ml-dsa-algorithm requires ml-dsa-cert-fingerprint-sha256".into(),
                ));
            }
            ClientSettings::new(parse_sha256_fingerprint(classical)?)
        }
        (None, Some(ml_dsa)) => {
            let fp = parse_sha256_fingerprint(ml_dsa)?;
            match ml_dsa_algorithm {
                Some(alg) => ClientSettings::ml_dsa_with(alg, fp),
                None => ClientSettings::ml_dsa(fp),
            }
        }
    };

    if let Some(ech_b64) = ech_config_b64 {
        let ech_bytes = BASE64_STANDARD
            .decode(ech_b64.trim())
            .map_err(|err| OutboundError::InvalidBase64(format!("invalid ech-config: {err}")))?;
        settings = settings.with_ech(ech_bytes);
    }

    Ok(InProcessTls::Pinned(settings))
}

/// Builds a WebPKI [`quicapi::ClientConfig`] (`quinn::ClientConfig`) for standard public-CA
/// `masque` servers on `aws-lc-rs` and `rustls-platform-verifier`, enforcing ALPN `h3` (V001).
///
/// Passing `custom_tls = Some(cfg)` lets tests inject an `rcgen`-trusted root store while keeping
/// the identical QUIC/HTTP/3 `InProcessClient` pipeline.
pub fn build_webpki_quinn_config(
    custom_tls: Option<Arc<RustlsClientConfig>>,
) -> Result<quicapi::ClientConfig, OutboundError> {
    let tls_cfg = match custom_tls {
        Some(cfg) => ensure_h3_alpn(cfg),
        None => {
            let provider = Arc::new(rustls_aws_lc_rs::default_provider());
            let mut cfg = RustlsClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| OutboundError::Masque(err.to_string()))?
                .with_platform_verifier()
                .map_err(|err| OutboundError::Masque(err.to_string()))?
                .with_no_client_auth();
            cfg.alpn_protocols = vec![H3_ALPN.to_vec()];
            Arc::new(cfg)
        }
    };

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|err| OutboundError::Masque(format!("invalid QUIC TLS config: {err}")))?;
    Ok(quicapi::ClientConfig::new(Arc::new(quic_crypto)))
}

fn ensure_h3_alpn(tls: Arc<RustlsClientConfig>) -> Arc<RustlsClientConfig> {
    if tls.alpn_protocols.iter().any(|p| p.as_slice() == H3_ALPN) {
        return tls;
    }
    let mut cloned = (*tls).clone();
    cloned.alpn_protocols = vec![H3_ALPN.to_vec()];
    Arc::new(cloned)
}

/// Per-attempt route resolver helper for direct `bauta` and `masque` outbounds that resolves
/// hostnames strictly via `DnsTier::DirectTier1` and attaches the primary physical interface index
/// even for IP-literal servers (V001 Round-2 Audit `[C5]`).
#[derive(Clone)]
pub struct VelumRouteResolver {
    host: TargetHost,
    port: u16,
    dns: Option<Arc<dyn DnsResolver>>,
    ip_version: IpVersionPref,
    interface_provider: Option<InterfaceIndexProvider>,
    destination_interface_resolver: Option<DestinationInterfaceResolver>,
}

impl VelumRouteResolver {
    /// Constructs a route resolver targeting `(host, port)`.
    #[must_use]
    pub fn new(
        host: TargetHost,
        port: u16,
        dns: Option<Arc<dyn DnsResolver>>,
        ip_version: IpVersionPref,
        interface_provider: Option<InterfaceIndexProvider>,
    ) -> Self {
        Self {
            host,
            port,
            dns,
            ip_version,
            interface_provider,
            destination_interface_resolver: None,
        }
    }

    /// Attaches a destination-aware egress interface resolver taking precedence over
    /// `interface_provider` for non-loopback targets (V001).
    #[must_use]
    pub fn with_destination_interface_resolver(
        mut self,
        resolver: Option<DestinationInterfaceResolver>,
    ) -> Self {
        self.destination_interface_resolver = resolver;
        self
    }

    /// Resolves the destination socket address via `DnsTier::DirectTier1` (respecting
    /// `ip_version`) and always attaches the current physical interface index from
    /// `interface_provider` for non-loopback targets, including IP literals (V001 `[C5]`).
    pub async fn resolve_route(&self) -> Result<ResolvedRoute, OutboundError> {
        let remote = match &self.host {
            TargetHost::Ip(ip) => {
                if !ip_allowed_by_pref(*ip, self.ip_version) {
                    return Err(OutboundError::Config(format!(
                        "server IP {ip} is disallowed by ip-version preference {:?}",
                        self.ip_version
                    )));
                }
                SocketAddr::new(*ip, self.port)
            }
            TargetHost::Domain(domain) => {
                let resolver = self.dns.as_ref().ok_or_else(|| {
                    OutboundError::Config(format!(
                        "cannot resolve server domain {domain}: no DirectTier1 DNS resolver configured"
                    ))
                })?;
                let ips = resolver
                    .resolve_ips(domain, DnsTier::DirectTier1)
                    .await
                    .map_err(|err| {
                        OutboundError::Masque(format!(
                            "DirectTier1 DNS lookup failed for {domain}: {err}"
                        ))
                    })?;
                let ordered = order_ips_by_pref(ips, self.ip_version);
                let Some(ip) = ordered.into_iter().next() else {
                    return Err(OutboundError::Masque(format!(
                        "DirectTier1 DNS returned no addresses for {domain} under {:?}",
                        self.ip_version
                    )));
                };
                SocketAddr::new(ip, self.port)
            }
        };
        // Leave loopback targets unbound so macOS XNU never rejects loopback egress on en0.
        let interface = if remote.ip().is_loopback() {
            None
        } else if let Some(resolver) = &self.destination_interface_resolver {
            resolver(remote.ip())
        } else {
            self.interface_provider.as_ref().and_then(|hook| hook())
        };
        Ok(ResolvedRoute {
            remote,
            interface,
            interface_name: None,
        })
    }
}

impl RouteResolver for VelumRouteResolver {
    fn resolve(&self) -> Pin<Box<dyn Future<Output = anyhow::Result<ResolvedRoute>> + Send + '_>> {
        Box::pin(async move { self.resolve_route().await.map_err(anyhow::Error::new) })
    }
}

type ReservePermitFut = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<PacketBuf>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

/// Per-connection [`DatagramPoller`] backed by `tokio::sync::mpsc::Sender::reserve_owned` so
/// concurrent QUIC connections never busy-spin or clobber each other's wakers.
struct ChainDatagramPoller {
    tx: mpsc::Sender<PacketBuf>,
    pending: Mutex<Option<ReservePermitFut>>,
}

impl fmt::Debug for ChainDatagramPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainDatagramPoller")
            .field("capacity", &self.tx.capacity())
            .finish()
    }
}

impl DatagramPoller for ChainDatagramPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "chained UDP transport closed",
            )));
        }
        let mut slot = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            if self.tx.capacity() > 0 {
                return Poll::Ready(Ok(()));
            }
            *slot = Some(Box::pin(self.tx.clone().reserve_owned()));
        }
        let fut = slot.as_mut().expect("pending reserve future");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_permit)) => {
                // Dropping the reserved permit immediately frees the slot for the caller's
                // subsequent `try_send`.
                *slot = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                *slot = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "chained UDP transport closed",
                )))
            }
        }
    }
}

/// [`DatagramTransport`] bridging an inner QUIC [`InProcessClient`] over any outer
/// [`OutboundDialer`]'s UDP relay with lazy dialing, automatic reconnect on error, and
/// non-spinning per-connection [`DatagramPoller`] backpressure (V001).
pub struct ChainDatagramTransport {
    server_target: TargetAddr,
    outer_name: String,
    mtu_overhead: u16,
    tx: mpsc::Sender<PacketBuf>,
    rx: Mutex<mpsc::Receiver<io::Result<PacketBuf>>>,
    _pump: AbortOnDrop,
}

impl fmt::Debug for ChainDatagramTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainDatagramTransport")
            .field("server_target", &self.server_target)
            .field("outer", &self.outer_name)
            .field("mtu_overhead", &self.mtu_overhead)
            .finish()
    }
}

impl ChainDatagramTransport {
    /// Creates a chained datagram carrier that lazily dials `outer.dial_udp(&server_target)` on
    /// the first outbound QUIC packet and propagates `outer_mtu_overhead` into `volto`'s PMTU
    /// ceiling.
    #[must_use]
    pub fn new(
        outer: Arc<dyn OutboundDialer>,
        server_target: TargetAddr,
        outer_mtu_overhead: u16,
    ) -> Arc<Self> {
        let (out_tx, out_rx) = mpsc::channel::<PacketBuf>(CHAIN_DATAGRAM_QUEUE);
        let (in_tx, in_rx) = mpsc::channel::<io::Result<PacketBuf>>(CHAIN_DATAGRAM_QUEUE);
        let outer_name = outer.name().to_owned();
        let pump_target = server_target.clone();

        let handle = tokio::spawn(run_chain_udp_pump(outer, pump_target, out_rx, in_tx));

        Arc::new(Self {
            server_target,
            outer_name,
            mtu_overhead: outer_mtu_overhead,
            tx: out_tx,
            rx: Mutex::new(in_rx),
            _pump: AbortOnDrop(handle),
        })
    }
}

impl DatagramTransport for ChainDatagramTransport {
    fn mtu_overhead(&self) -> u16 {
        self.mtu_overhead
    }

    fn create_poller(&self) -> Option<Pin<Box<dyn DatagramPoller>>> {
        Some(Box::pin(ChainDatagramPoller {
            tx: self.tx.clone(),
            pending: Mutex::new(None),
        }))
    }

    fn try_send(&self, datagram: &[u8]) -> io::Result<()> {
        self.tx
            .try_send(PacketBuf::from_payload(datagram))
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
                mpsc::error::TrySendError::Closed(_) => io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "chained UDP transport pump stopped",
                ),
            })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap_or_else(PoisonError::into_inner);
        match rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(pkt))) => {
                let bytes = pkt.payload();
                if bytes.len() > buf.len() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "chained UDP datagram of {} bytes exceeds receive buffer of {} bytes",
                            bytes.len(),
                            buf.len()
                        ),
                    )));
                }
                buf[..bytes.len()].copy_from_slice(bytes);
                Poll::Ready(Ok(bytes.len()))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(err)),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "chained UDP transport stopped",
            ))),
        }
    }
}

/// Background pump maintaining the outer [`ProxyDatagram`] association for
/// [`ChainDatagramTransport`], dialing lazily on first transmit and reconnecting automatically if
/// the outer UDP relay fails.
async fn run_chain_udp_pump(
    outer: Arc<dyn OutboundDialer>,
    server_target: TargetAddr,
    mut out_rx: mpsc::Receiver<PacketBuf>,
    in_tx: mpsc::Sender<io::Result<PacketBuf>>,
) {
    let mut active: Option<Box<dyn ProxyDatagram>> = None;
    loop {
        let Some(datagram) = active.as_ref() else {
            let Some(first_pkt) = out_rx.recv().await else {
                break;
            };
            match outer.dial_udp(&server_target).await {
                Ok(dg) => {
                    if let Err(err) = dg.send(&server_target, first_pkt).await {
                        tracing::debug!(
                            outer = outer.name(),
                            target = %server_target,
                            %err,
                            "initial chained UDP send failed; will reconnect"
                        );
                        tokio::time::sleep(CHAIN_UDP_RECONNECT_BACKOFF).await;
                        continue;
                    }
                    active = Some(dg);
                }
                Err(err) => {
                    tracing::debug!(
                        outer = outer.name(),
                        target = %server_target,
                        %err,
                        "chained outer dial_udp failed; waiting before retry"
                    );
                    tokio::time::sleep(CHAIN_UDP_RECONNECT_BACKOFF).await;
                }
            }
            continue;
        };

        tokio::select! {
            maybe_out = out_rx.recv() => {
                let Some(pkt) = maybe_out else {
                    break;
                };
                if let Err(err) = datagram.send(&server_target, pkt).await {
                    tracing::debug!(
                        outer = outer.name(),
                        target = %server_target,
                        %err,
                        "chained outer UDP send failed; dropping association for reconnect"
                    );
                    active = None;
                }
            }
            in_res = datagram.recv() => {
                match in_res {
                    Ok((_src, pkt)) => {
                        match in_tx.try_send(Ok(pkt)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                // Drop excess inbound datagrams on backpressure just like an OS
                                // UDP receive buffer so QUIC congestion control sees loss.
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            outer = outer.name(),
                            target = %server_target,
                            %err,
                            "chained outer UDP recv failed; dropping association for reconnect"
                        );
                        active = None;
                        tokio::time::sleep(CHAIN_UDP_RECONNECT_BACKOFF).await;
                    }
                }
            }
        }
    }
}

/// Carrier selection for [`BautaConfig`] and [`MasqueConfig`].
#[derive(Clone)]
pub enum MasqueCarrierConfig {
    /// Direct OS datapath resolved via `DnsTier::DirectTier1` and physical interface hook.
    Direct {
        /// OS packet datapath (`NetworkFramework` default on Apple, `Socket` elsewhere).
        datapath: InProcessDatapath,
        /// Optional Tier-1 DNS resolver for hostname server addresses.
        dns: Option<Arc<dyn DnsResolver>>,
        /// IP version preference for resolving the proxy server hostname.
        ip_version: IpVersionPref,
        /// Optional physical interface index provider (`IP_BOUND_IF` / `IPV6_BOUND_IF`).
        interface_provider: Option<InterfaceIndexProvider>,
        /// Optional destination-aware interface resolver overriding `interface_provider`.
        destination_interface_resolver: Option<DestinationInterfaceResolver>,
    },
    /// Chained over an outer [`OutboundDialer`] via [`ChainDatagramTransport`].
    Chained {
        /// Name of the underlying proxy policy for startup-signature tracking.
        underlying_name: String,
        /// Outer outbound dialer supporting UDP relay.
        outer: Arc<dyn OutboundDialer>,
        /// Cumulative per-packet UDP encapsulation overhead of the outer chain in bytes.
        outer_mtu_overhead: u16,
    },
    /// Custom pre-constructed [`DatagramTransport`] (for tests or custom carriers).
    CustomTransport {
        /// Diagnostic label for startup-signature tracking.
        label: String,
        /// Custom datagram carrier.
        transport: Arc<dyn DatagramTransport>,
    },
}

/// Startup-only parameter signature used to verify whether an in-place [`InProcessClient::reload`]
/// is permitted without recreating the QUIC endpoint (`Round-2 Audit [L1]`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupSignature {
    host: TargetHost,
    port: u16,
    has_obfuscation_key: bool,
    fec_enabled: bool,
    underlying_proxy: Option<String>,
    datapath: Option<InProcessDatapath>,
}

fn carrier_datapath(carrier: &MasqueCarrierConfig) -> Option<InProcessDatapath> {
    match carrier {
        MasqueCarrierConfig::Direct { datapath, .. } => Some(*datapath),
        MasqueCarrierConfig::Chained { .. } | MasqueCarrierConfig::CustomTransport { .. } => None,
    }
}

/// Configuration for [`BautaOutbound`] (`session_auth = true`, pinned TLS, optional obfuscation,
/// FEC, and ECH).
#[derive(Clone)]
pub struct BautaConfig {
    /// Policy name for routing telemetry and diagnostics.
    pub name: String,
    /// Server IP literal or hostname.
    pub host: TargetHost,
    /// Server UDP port (`1..=65535`).
    pub port: u16,
    /// TLS SNI and HTTP/3 `:authority` hostname.
    pub sni: String,
    /// Optional HTTP Basic authentication username.
    pub username: Option<String>,
    /// Optional HTTP Basic authentication password (zeroized on drop).
    pub password: Option<Zeroizing<String>>,
    /// Classical leaf SHA-256 certificate fingerprint (plain or colon-separated hex).
    pub server_cert_fingerprint_sha256: Option<String>,
    /// ML-DSA leaf SHA-256 certificate fingerprint (plain or colon-separated hex).
    pub ml_dsa_cert_fingerprint_sha256: Option<String>,
    /// Optional ML-DSA parameter set restriction.
    pub ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    /// Optional Base64 ECHConfigList.
    pub ech_config: Option<String>,
    /// Optional 32-byte `volto` wire obfuscation key.
    pub obfuscation_key: Option<ObfuscationKey>,
    /// Optional forward error correction ceilings (requires `obfuscation_key`).
    pub fec: Option<FecSettings>,
    /// Assumed initial RTT (`10..=10_000` ms, default `333 ms`).
    pub initial_rtt: Duration,
    /// Direct or chained packet carrier.
    pub carrier: MasqueCarrierConfig,
}

impl fmt::Debug for BautaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BautaConfig")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "server_cert_fingerprint_sha256",
                &self.server_cert_fingerprint_sha256,
            )
            .field(
                "ml_dsa_cert_fingerprint_sha256",
                &self.ml_dsa_cert_fingerprint_sha256,
            )
            .field("ml_dsa_algorithm", &self.ml_dsa_algorithm)
            .field("ech_config", &self.ech_config.as_ref().map(|_| "[SET]"))
            .field("obfuscation_key", &self.obfuscation_key)
            .field("fec", &self.fec)
            .field("initial_rtt", &self.initial_rtt)
            .finish()
    }
}

/// Configuration for [`MasqueOutbound`] (`session_auth = false`, supporting both pinned `volto`
/// servers and standard public-CA WebPKI RFC 9298 servers).
#[derive(Clone)]
pub struct MasqueConfig {
    /// Policy name for routing telemetry and diagnostics.
    pub name: String,
    /// Server IP literal or hostname.
    pub host: TargetHost,
    /// Server UDP port (`1..=65535`).
    pub port: u16,
    /// TLS SNI and HTTP/3 `:authority` hostname.
    pub sni: String,
    /// Optional HTTP Basic authentication username.
    pub username: Option<String>,
    /// Optional HTTP Basic authentication password (zeroized on drop).
    pub password: Option<Zeroizing<String>>,
    /// Optional classical leaf SHA-256 certificate pin (switches to pinned TLS when set).
    pub server_cert_fingerprint_sha256: Option<String>,
    /// Optional ML-DSA leaf SHA-256 certificate pin (switches to pinned TLS when set).
    pub ml_dsa_cert_fingerprint_sha256: Option<String>,
    /// Optional ML-DSA parameter set restriction.
    pub ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    /// Optional Base64 ECHConfigList (`ech-config`, used when pinned TLS is active).
    pub ech_config: Option<String>,
    /// Optional custom `rustls::ClientConfig` override for WebPKI mode (used by `rcgen` tests).
    pub custom_tls: Option<Arc<RustlsClientConfig>>,
    /// Assumed initial RTT (`10..=10_000` ms, default `333 ms`).
    pub initial_rtt: Duration,
    /// Direct or chained packet carrier.
    pub carrier: MasqueCarrierConfig,
}

impl fmt::Debug for MasqueConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueConfig")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("sni", &self.sni)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "server_cert_fingerprint_sha256",
                &self.server_cert_fingerprint_sha256,
            )
            .field(
                "ml_dsa_cert_fingerprint_sha256",
                &self.ml_dsa_cert_fingerprint_sha256,
            )
            .field("ml_dsa_algorithm", &self.ml_dsa_algorithm)
            .field("ech_config", &self.ech_config)
            .field("custom_tls", &self.custom_tls.is_some())
            .field("initial_rtt", &self.initial_rtt)
            .finish()
    }
}

fn build_credentials(
    username: Option<&str>,
    password: Option<&Zeroizing<String>>,
) -> Result<Option<BasicCredentials>, OutboundError> {
    match (username, password) {
        (None, None) => Ok(None),
        (Some(user), Some(pass)) => BasicCredentials::new(user, pass.as_str())
            .map(Some)
            .map_err(|err| OutboundError::Config(format!("invalid HTTP Basic credentials: {err}"))),
        (Some(user), None) => BasicCredentials::new(user, "")
            .map(Some)
            .map_err(|err| OutboundError::Config(format!("invalid HTTP Basic credentials: {err}"))),
        (None, Some(_)) => Err(OutboundError::Config(
            "password requires a matching username".into(),
        )),
    }
}

fn carrier_underlying_name(carrier: &MasqueCarrierConfig) -> Option<String> {
    match carrier {
        MasqueCarrierConfig::Direct { .. } => None,
        MasqueCarrierConfig::Chained {
            underlying_name, ..
        } => Some(underlying_name.clone()),
        MasqueCarrierConfig::CustomTransport { label, .. } => Some(label.clone()),
    }
}

/// Saved parameters needed to rebuild a [`ChainDatagramTransport`] after a host network path
/// change so the inner QUIC connection migrates onto a freshly dialed outer UDP relay (V005).
#[derive(Clone)]
struct ChainedCarrierSpec {
    outer: Arc<dyn OutboundDialer>,
    server_target: TargetAddr,
    outer_mtu_overhead: u16,
}

async fn build_inprocess_carrier(
    host: &TargetHost,
    port: u16,
    carrier: MasqueCarrierConfig,
) -> Result<(InProcessCarrier, u16, Option<ChainedCarrierSpec>), OutboundError> {
    match carrier {
        MasqueCarrierConfig::Direct {
            datapath,
            dns,
            ip_version,
            interface_provider,
            destination_interface_resolver,
        } => {
            if let TargetHost::Ip(ip) = host
                && !ip_allowed_by_pref(*ip, ip_version)
            {
                return Err(OutboundError::Config(format!(
                    "server IP {ip} is disallowed by ip-version preference {ip_version:?}"
                )));
            }
            let resolver = Arc::new(
                VelumRouteResolver::new(host.clone(), port, dns, ip_version, interface_provider)
                    .with_destination_interface_resolver(destination_interface_resolver),
            );
            let initial_ipv6 = match host {
                TargetHost::Ip(ip) => ip.is_ipv6(),
                TargetHost::Domain(_) => match resolver.resolve_route().await {
                    Ok(route) => route.remote.is_ipv6(),
                    Err(_) => matches!(ip_version, IpVersionPref::V6Only | IpVersionPref::PreferV6),
                },
            };
            // Pass the dynamic `VelumRouteResolver` directly into `InProcessCarrier::Direct` so
            // every QUIC reconnect re-resolves Tier-1 DNS and attaches the live physical NIC index
            // (V001).
            Ok((
                InProcessCarrier::Direct {
                    datapath,
                    resolver,
                    initial_ipv6,
                },
                0,
                None,
            ))
        }
        MasqueCarrierConfig::Chained {
            outer,
            outer_mtu_overhead,
            ..
        } => {
            let server_target = TargetAddr::new(host.clone(), port);
            let spec = ChainedCarrierSpec {
                outer: Arc::clone(&outer),
                server_target: server_target.clone(),
                outer_mtu_overhead,
            };
            let transport = ChainDatagramTransport::new(outer, server_target, outer_mtu_overhead);
            Ok((
                InProcessCarrier::Transport(transport),
                outer_mtu_overhead,
                Some(spec),
            ))
        }
        MasqueCarrierConfig::CustomTransport { transport, .. } => {
            let overhead = transport.mtu_overhead();
            Ok((InProcessCarrier::Transport(transport), overhead, None))
        }
    }
}

/// Wrapper around [`volto::client::InProcessClient`] for pinned `bauta` and `volto` `masque`
/// outbound policies (V001).
#[derive(Clone)]
pub struct BautaOutbound {
    name: String,
    client: InProcessClient,
    mtu_overhead: u16,
    signature: Option<StartupSignature>,
    chained_carrier_spec: Option<ChainedCarrierSpec>,
}

impl BautaOutbound {
    /// Creates a named outbound wrapper around an already-initialized [`InProcessClient`].
    #[must_use]
    pub fn new(name: impl Into<String>, client: InProcessClient) -> Self {
        Self {
            name: name.into(),
            client,
            mtu_overhead: QUIC_H3_UDP_OVERHEAD,
            signature: None,
            chained_carrier_spec: None,
        }
    }

    /// Builds a `bauta` outbound (`session_auth = true`, pinned TLS, optional obfuscation/FEC/ECH,
    /// direct or chained carrier) from [`BautaConfig`] (V001).
    pub async fn from_config(config: BautaConfig) -> Result<Self, OutboundError> {
        let tls = build_pinned_tls(
            config.server_cert_fingerprint_sha256.as_deref(),
            config.ml_dsa_cert_fingerprint_sha256.as_deref(),
            config.ml_dsa_algorithm,
            config.ech_config.as_deref(),
        )?;
        let credentials = build_credentials(config.username.as_deref(), config.password.as_ref())?;
        let signature = StartupSignature {
            host: config.host.clone(),
            port: config.port,
            has_obfuscation_key: config.obfuscation_key.is_some(),
            fec_enabled: config.fec.is_some(),
            underlying_proxy: carrier_underlying_name(&config.carrier),
            datapath: carrier_datapath(&config.carrier),
        };
        let server_label = TargetAddr::new(config.host.clone(), config.port).authority();
        let (carrier, outer_overhead, chained_carrier_spec) =
            build_inprocess_carrier(&config.host, config.port, config.carrier).await?;

        let fec_overhead = if config.fec.is_some() {
            BAUTA_FEC_TRAILER_OVERHEAD
        } else {
            0
        };
        let mtu_overhead = QUIC_H3_UDP_OVERHEAD
            .saturating_add(fec_overhead)
            .saturating_add(outer_overhead);

        let client = InProcessClient::new(InProcessConfig {
            server_label,
            server_port: config.port,
            sni: config.sni,
            tls,
            carrier,
            obfuscation_key: config.obfuscation_key,
            fec: config.fec,
            session_auth: true,
            initial_rtt: config.initial_rtt,
            credentials,
        })
        .map_err(|err| OutboundError::Masque(err.to_string()))?;

        Ok(Self {
            name: config.name,
            client,
            mtu_overhead,
            signature: Some(signature),
            chained_carrier_spec,
        })
    }

    /// Returns the policy name for diagnostics and routing telemetry.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Borrows the underlying [`InProcessClient`].
    #[must_use]
    pub fn inner(&self) -> &InProcessClient {
        &self.client
    }

    /// Returns cumulative per-packet UDP encapsulation overhead in bytes (QUIC/H3 + optional FEC +
    /// optional outer chain).
    #[must_use]
    pub const fn mtu_overhead(&self) -> u16 {
        self.mtu_overhead
    }

    /// Starts an eager initial QUIC/HTTP/3 connection attempt.
    pub async fn open_at_start(&self) {
        self.client.open_at_start().await;
    }

    /// Returns `true` when `next` preserves all startup-only parameters (`host`, `port`,
    /// `obfuscation_key`, `fec` toggle, `underlying_proxy`) and can be hot-reloaded in place
    /// (`Round-2 Audit [L1]`).
    #[must_use]
    pub fn can_reload_in_place(&self, next: &BautaConfig) -> bool {
        let Some(sig) = &self.signature else {
            return false;
        };
        sig.host == next.host
            && sig.port == next.port
            && sig.has_obfuscation_key == next.obfuscation_key.is_some()
            && sig.fec_enabled == next.fec.is_some()
            && sig.underlying_proxy == carrier_underlying_name(&next.carrier)
            && sig.datapath == carrier_datapath(&next.carrier)
    }

    /// Hot-reloads TLS, SNI, credentials, initial RTT, and FEC ceilings in place from `next`,
    /// returning [`OutboundError::RestartRequired`] if any startup-only field changed (`L1`).
    pub fn reload_from_config(&self, next: &BautaConfig) -> Result<(), OutboundError> {
        if !self.can_reload_in_place(next) {
            return Err(OutboundError::RestartRequired(
                "startup-only bauta parameter changed (host, port, obfuscation-key, fec, or underlying-proxy)"
                    .into(),
            ));
        }
        let tls = build_pinned_tls(
            next.server_cert_fingerprint_sha256.as_deref(),
            next.ml_dsa_cert_fingerprint_sha256.as_deref(),
            next.ml_dsa_algorithm,
            next.ech_config.as_deref(),
        )?;
        let credentials = build_credentials(next.username.as_deref(), next.password.as_ref())?;
        self.reload(InProcessReload {
            sni: next.sni.clone(),
            tls,
            fec: next.fec,
            initial_rtt: next.initial_rtt,
            credentials,
        })
    }

    /// Applies an [`InProcessReload`] directly to the running [`InProcessClient`].
    pub fn reload(&self, reload: InProcessReload) -> Result<(), OutboundError> {
        self.client
            .reload(reload)
            .map_err(|err| OutboundError::Masque(err.to_string()))
    }

    /// Replaces the custom [`DatagramTransport`] under a chained client without dropping active
    /// tunnels.
    pub fn rebind_transport(
        &self,
        transport: Arc<dyn DatagramTransport>,
        notify: bool,
    ) -> Result<(), OutboundError> {
        self.client
            .rebind_transport(transport, notify)
            .map_err(|err| OutboundError::Masque(err.to_string()))
    }

    /// Migrates a chained QUIC carrier onto a fresh [`ChainDatagramTransport`] after a host
    /// network path change so the outer UDP relay re-dials on the new physical interface without
    /// dropping open HTTP/3 tunnels (V005).
    ///
    /// Returns `true` when a chained carrier was rebound and `false` when no manual transport
    /// rebind is required (direct carriers rely on `Network.framework` path monitoring or
    /// per-attempt [`VelumRouteResolver`]) or if the endpoint rejected rebinding.
    pub fn notify_network_changed(&self) -> bool {
        let Some(spec) = &self.chained_carrier_spec else {
            return false;
        };
        let fresh = ChainDatagramTransport::new(
            Arc::clone(&spec.outer),
            spec.server_target.clone(),
            spec.outer_mtu_overhead,
        );
        match self.rebind_transport(fresh, true) {
            Ok(()) => true,
            Err(err) => {
                tracing::debug!(
                    proxy = %self.name,
                    outer = spec.outer.name(),
                    %err,
                    "failed to rebind chained QUIC carrier after network change"
                );
                false
            }
        }
    }

    /// Completes once a fatal receive error or socket failure permanently stops the underlying
    /// QUIC endpoint so the caller can rebuild the outbound.
    pub async fn endpoint_stopped(&self) {
        self.client.endpoint_stopped().await;
    }

    /// Closes open and draining QUIC connections cleanly with `H3_NO_ERROR`.
    pub fn close(&self) {
        self.client.close();
    }

    /// Waits briefly for queued `CONNECTION_CLOSE` frames to flush.
    pub async fn closed(&self) {
        self.client.closed().await;
    }
}

impl OutboundDialer for BautaOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let stream = self
                .client
                .connect_tcp(&target.authority(), early)
                .await
                .map_err(map_tcp_connect_error)?;
            let boxed: Box<dyn ProxyStream> = Box::new(stream);
            Ok(boxed)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            let volto_host = match &target.host {
                TargetHost::Ip(ip) => VoltoTargetHost::Ip(*ip),
                TargetHost::Domain(name) => VoltoTargetHost::Domain(name.to_string()),
            };
            let flow = self
                .client
                .open_udp_flow(volto_host, target.port)
                .map_err(map_udp_open_error)?;
            let boxed: Box<dyn ProxyDatagram> = Box::new(MasqueUdpDatagram::new(
                target.clone(),
                self.mtu_overhead,
                flow,
            ));
            Ok(boxed)
        })
    }
}

/// Unified HTTP/3 RFC 9298 `masque` outbound (`session_auth = false`), supporting both pinned
/// `volto` servers and standard public-CA WebPKI servers over [`InProcessClient`] (V001).
#[derive(Clone)]
pub struct MasqueOutbound {
    inner: BautaOutbound,
}

impl MasqueOutbound {
    /// Builds a `masque` outbound from [`MasqueConfig`], choosing pinned TLS when a SHA-256
    /// certificate fingerprint is supplied or WebPKI `rustls-platform-verifier` TLS otherwise.
    pub async fn from_config(config: MasqueConfig) -> Result<Self, OutboundError> {
        let has_pin = config.server_cert_fingerprint_sha256.is_some()
            || config.ml_dsa_cert_fingerprint_sha256.is_some();
        let tls = if has_pin {
            build_pinned_tls(
                config.server_cert_fingerprint_sha256.as_deref(),
                config.ml_dsa_cert_fingerprint_sha256.as_deref(),
                config.ml_dsa_algorithm,
                config.ech_config.as_deref(),
            )?
        } else {
            InProcessTls::Custom(build_webpki_quinn_config(config.custom_tls)?)
        };

        let credentials = build_credentials(config.username.as_deref(), config.password.as_ref())?;
        let signature = StartupSignature {
            host: config.host.clone(),
            port: config.port,
            has_obfuscation_key: false,
            fec_enabled: false,
            underlying_proxy: carrier_underlying_name(&config.carrier),
            datapath: carrier_datapath(&config.carrier),
        };
        let server_label = TargetAddr::new(config.host.clone(), config.port).authority();
        let (carrier, outer_overhead, chained_carrier_spec) =
            build_inprocess_carrier(&config.host, config.port, config.carrier).await?;

        let mtu_overhead = QUIC_H3_UDP_OVERHEAD.saturating_add(outer_overhead);
        let client = InProcessClient::new(InProcessConfig {
            server_label,
            server_port: config.port,
            sni: config.sni,
            tls,
            carrier,
            obfuscation_key: None,
            fec: None,
            session_auth: false,
            initial_rtt: config.initial_rtt,
            credentials,
        })
        .map_err(|err| OutboundError::Masque(err.to_string()))?;

        Ok(Self {
            inner: BautaOutbound {
                name: config.name,
                client,
                mtu_overhead,
                signature: Some(signature),
                chained_carrier_spec,
            },
        })
    }

    /// Borrows the underlying [`InProcessClient`].
    #[must_use]
    pub fn inner(&self) -> &InProcessClient {
        self.inner.inner()
    }

    /// Returns cumulative per-packet UDP encapsulation overhead in bytes.
    #[must_use]
    pub const fn mtu_overhead(&self) -> u16 {
        self.inner.mtu_overhead()
    }

    /// Applies an [`InProcessReload`] directly to the running [`InProcessClient`].
    pub fn reload(&self, reload: InProcessReload) -> Result<(), OutboundError> {
        self.inner.reload(reload)
    }

    /// Replaces the custom [`DatagramTransport`] under a chained client without dropping active
    /// tunnels.
    pub fn rebind_transport(
        &self,
        transport: Arc<dyn DatagramTransport>,
        notify: bool,
    ) -> Result<(), OutboundError> {
        self.inner.rebind_transport(transport, notify)
    }

    /// Migrates a chained QUIC carrier onto a fresh [`ChainDatagramTransport`] after a host
    /// network path change, returning `true` when rebound (V005).
    pub fn notify_network_changed(&self) -> bool {
        self.inner.notify_network_changed()
    }

    /// Completes once the underlying QUIC endpoint stops permanently.
    pub async fn endpoint_stopped(&self) {
        self.inner.endpoint_stopped().await;
    }

    /// Closes open and draining QUIC connections cleanly.
    pub fn close(&self) {
        self.inner.close();
    }

    /// Waits briefly for queued `CONNECTION_CLOSE` frames to flush.
    pub async fn closed(&self) {
        self.inner.closed().await;
    }
}

impl OutboundDialer for MasqueOutbound {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        self.inner.dial_tcp(target, early)
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        self.inner.dial_udp(target)
    }
}

/// Per-target HTTP/3 `CONNECT-UDP` datagram adapter wrapping [`InProcessUdpFlow`] into
/// [`ProxyDatagram`] without lock contention between concurrent `send` and `recv` calls.
struct MasqueUdpDatagram {
    target: TargetAddr,
    mtu_overhead: u16,
    tx: mpsc::Sender<PacketBuf>,
    rx: AsyncMutex<mpsc::Receiver<Result<PacketBuf, DialError>>>,
    _pump: AbortOnDrop,
}

impl MasqueUdpDatagram {
    fn new(target: TargetAddr, mtu_overhead: u16, mut flow: InProcessUdpFlow) -> Self {
        let (out_tx, mut out_rx) = mpsc::channel::<PacketBuf>(MASQUE_UDP_FLOW_QUEUE);
        let (in_tx, in_rx) = mpsc::channel::<Result<PacketBuf, DialError>>(MASQUE_UDP_FLOW_QUEUE);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    maybe_out = out_rx.recv() => {
                        let Some(first_pkt) = maybe_out else {
                            break;
                        };
                        if let Err(err) = flow.send(first_pkt.payload()).await {
                            let _ = in_tx.send(Err(map_udp_flow_error(err))).await;
                            break;
                        }
                        let mut stop_pump = false;
                        for _ in 1..MASQUE_UDP_TX_BURST_MAX {
                            match out_rx.try_recv() {
                                Ok(pkt) => {
                                    if let Err(err) = flow.send(pkt.payload()).await {
                                        let _ = in_tx.send(Err(map_udp_flow_error(err))).await;
                                        stop_pump = true;
                                        break;
                                    }
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    stop_pump = true;
                                    break;
                                }
                            }
                        }
                        if stop_pump {
                            break;
                        }
                    }
                    maybe_in = flow.recv() => {
                        match maybe_in {
                            Some(bytes) => {
                                if in_tx.send(Ok(PacketBuf::from_payload(&bytes))).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let outcome = flow.outcome();
                                let _ = in_tx.send(Err(map_udp_flow_error(UdpFlowError::Closed(outcome)))).await;
                                break;
                            }
                        }
                    }
                }
            }
        });

        Self {
            target,
            mtu_overhead,
            tx: out_tx,
            rx: AsyncMutex::new(in_rx),
            _pump: AbortOnDrop(handle),
        }
    }
}

impl ProxyDatagram for MasqueUdpDatagram {
    fn mtu_overhead(&self) -> u16 {
        self.mtu_overhead
    }

    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        Box::pin(async move {
            if target != &self.target {
                return Err(DialError::PostConnect(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "CONNECT-UDP flow is bound to {} and cannot send to {target}",
                        self.target
                    ),
                )));
            }
            self.tx.send(payload).await.map_err(|_| {
                DialError::PostConnect(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "CONNECT-UDP flow closed",
                ))
            })
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some(Ok(pkt)) => Ok((self.target.clone(), pkt)),
                Some(Err(err)) => Err(err),
                None => Err(DialError::PostConnect(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "CONNECT-UDP flow closed",
                ))),
            }
        })
    }
}

/// Converts a `volto` pre-connect TCP failure into Velum's failover-aware [`DialError`] (V001).
#[must_use]
pub fn map_tcp_connect_error(error: TcpConnectError) -> DialError {
    match error {
        TcpConnectError::Unreachable => DialError::PreConnect(error.to_string()),
        TcpConnectError::Refused(status) => DialError::Refused(status),
        TcpConnectError::PreConnectStream(reason) => DialError::PreConnect(reason),
    }
}

/// Converts a synchronous `volto` [`UdpOpenError`] into Velum's failover-aware [`DialError`].
#[must_use]
pub fn map_udp_open_error(error: UdpOpenError) -> DialError {
    match error {
        UdpOpenError::TargetRefused => DialError::Refused(403),
        UdpOpenError::InvalidTarget | UdpOpenError::TargetBackoff | UdpOpenError::NoPermit => {
            DialError::PreConnect(error.to_string())
        }
    }
}

fn map_udp_flow_error(error: UdpFlowError) -> DialError {
    match error {
        UdpFlowError::PayloadTooLarge(len) => DialError::PostConnect(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CONNECT-UDP payload of {len} bytes exceeds limit"),
        )),
        UdpFlowError::Closed(outcome) => DialError::PostConnect(io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("CONNECT-UDP flow closed ({outcome:?})"),
        )),
    }
}
