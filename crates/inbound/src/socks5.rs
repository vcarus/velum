//! Local RFC 1928 SOCKS5 proxy inbound supporting `CONNECT` (`0x01`) and `UDP ASSOCIATE` (`0x03`)
//! with client IP/port latching, bounded per-target LRU UDP flows, and TCP-control teardown
//! (V001).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use velum_core_types::{
    DialError, DomainSource, InboundSource, PacketBuf, ProxyDatagram, TargetAddr, TargetHost,
};

use crate::pipeline::{InboundRouter, RouteError, is_peer_allowed, wait_flag};
use crate::tracker::FlowHandle;

/// Maximum concurrent per-target UDP flows retained inside one SOCKS5 `UDP ASSOCIATE` session.
pub const MAX_SOCKS5_UDP_FLOWS: usize = 128;

/// Maximum UDP datagram buffer size accepted on a local SOCKS5 UDP relay socket.
const MAX_UDP_DATAGRAM_BYTES: usize = 65_535;

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_NO_ACCEPTABLE: u8 = 0xff;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NETWORK_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONNECTION_REFUSED: u8 = 0x05;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// Runs the local SOCKS5 listener accept loop until `shutdown_rx` becomes `true`, bounding
/// concurrent client sessions to [`crate::MAX_INBOUND_CONCURRENT_CONNS`] (`volto D112`).
pub async fn serve_socks5_listener(
    listener: TcpListener,
    router: Arc<InboundRouter>,
    allow_wifi_access: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    let permits = Arc::new(Semaphore::new(crate::MAX_INBOUND_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer_addr) = accepted?;
                if !is_peer_allowed(peer_addr, allow_wifi_access) {
                    tracing::warn!(%peer_addr, %local_addr, "rejected non-loopback SOCKS5 client");
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(%peer_addr, %local_addr, "SOCKS5 concurrency limit reached; dropping client");
                    drop(stream);
                    continue;
                };
                let router = Arc::clone(&router);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_socks5_stream(stream, peer_addr, local_addr, router).await {
                        tracing::debug!(%peer_addr, error = %err, "SOCKS5 session ended");
                    }
                });
            }
            () = wait_flag(&mut shutdown_rx) => {
                return Ok(());
            }
        }
    }
}

/// Serves a single accepted SOCKS5 client [`TcpStream`].
pub async fn handle_socks5_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    handle_socks5_io(stream, peer_addr, local_addr, router).await
}

/// Serves a single SOCKS5 session over any bidirectional async stream.
pub async fn handle_socks5_io<S>(
    stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    handle_socks5_io_with_timeout(
        stream,
        peer_addr,
        local_addr,
        router,
        crate::DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
}

pub(crate) async fn handle_socks5_io_with_timeout<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
    handshake_timeout: std::time::Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some((cmd, target, domain_source)) = tokio::time::timeout(
        handshake_timeout,
        read_socks5_handshake(&mut stream, local_addr),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timed out"))??
    else {
        return Ok(());
    };

    match cmd {
        CMD_CONNECT => {
            if target.port == 0 {
                send_socks5_reply(&mut stream, REP_GENERAL_FAILURE, local_addr).await?;
                let _ = stream.shutdown().await;
                return Ok(());
            }
            let established = match router
                .dial_tcp(
                    InboundSource::Socks5,
                    Some(local_addr.port()),
                    Some(peer_addr),
                    Some(local_addr),
                    target,
                    domain_source,
                    Bytes::new(),
                )
                .await
            {
                Ok(flow) => flow,
                Err(err) => {
                    send_socks5_reply(&mut stream, socks5_reply_code(&err), local_addr).await?;
                    let _ = stream.shutdown().await;
                    return Ok(());
                }
            };

            send_socks5_reply(&mut stream, REP_SUCCEEDED, local_addr).await?;
            router.relay_tcp(stream, established).await
        }
        CMD_UDP_ASSOCIATE => run_udp_associate(stream, peer_addr, local_addr, router).await,
        _ => {
            send_socks5_reply(&mut stream, REP_COMMAND_NOT_SUPPORTED, local_addr).await?;
            let _ = stream.shutdown().await;
            Ok(())
        }
    }
}

async fn read_socks5_handshake<S>(
    stream: &mut S,
    local_addr: SocketAddr,
) -> io::Result<Option<(u8, TargetAddr, Option<DomainSource>)>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // RFC 1928 Section 3: version identifier / method selection message.
    let mut greeting = [0u8; 2];
    if let Err(err) = stream.read_exact(&mut greeting).await {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(err);
    }
    if greeting[0] != SOCKS_VERSION {
        return Ok(None);
    }
    let nmethods = usize::from(greeting[1]);
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&METHOD_NO_AUTH) {
        let _ = stream
            .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
            .await;
        let _ = stream.shutdown().await;
        return Ok(None);
    }
    stream.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;
    stream.flush().await?;

    // RFC 1928 Section 4: request header `[VER, CMD, RSV, ATYP]`.
    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != SOCKS_VERSION || req_hdr[2] != 0x00 {
        send_socks5_reply(stream, REP_GENERAL_FAILURE, local_addr).await?;
        return Ok(None);
    }

    let (target, domain_source) = match read_socks5_target(stream, req_hdr[3]).await {
        Ok(pair) => pair,
        Err(SocksAddrError::UnsupportedAtyp) => {
            send_socks5_reply(stream, REP_ATYP_NOT_SUPPORTED, local_addr).await?;
            return Ok(None);
        }
        Err(SocksAddrError::InvalidDomain) => {
            send_socks5_reply(stream, REP_GENERAL_FAILURE, local_addr).await?;
            return Ok(None);
        }
        Err(SocksAddrError::Io(err)) => return Err(err),
    };

    Ok(Some((req_hdr[1], target, domain_source)))
}

struct UdpFlowEntry {
    datagram: Arc<dyn ProxyDatagram>,
    target: TargetAddr,
    handle: Arc<FlowHandle>,
    recv_task: JoinHandle<()>,
    last_used_seq: u64,
}

impl UdpFlowEntry {
    fn abort(self) {
        self.recv_task.abort();
        drop(self.handle);
    }
}

async fn run_udp_associate<S>(
    mut control_stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let bind_addr = SocketAddr::new(local_addr.ip(), 0);
    let udp_socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    let udp_local = udp_socket.local_addr()?;

    send_socks5_reply(&mut control_stream, REP_SUCCEEDED, udp_local).await?;

    // Lock the association to the TCP control client's IP and latch its UDP port on the first
    // valid packet so unrelated peers cannot inject datagrams into this relay (V001).
    let expected_client_ip = canonical_ip(peer_addr.ip());
    let mut latched_client_udp: Option<SocketAddr> = None;

    let mut flows: HashMap<TargetAddr, UdpFlowEntry> = HashMap::new();
    let mut lru_seq = 0u64;
    let mut udp_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut tcp_probe = [0u8; 16];
    let mut shutdown_rx = router.subscribe_shutdown();

    loop {
        tokio::select! {
            ctrl_read = control_stream.read(&mut tcp_probe) => {
                match ctrl_read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        // RFC 1928 Section 6: ignore unexpected client bytes on the control socket
                        // and keep monitoring until EOF or error tears down the association.
                    }
                }
            }
            () = wait_flag(&mut shutdown_rx) => {
                break;
            }
            recv_res = udp_socket.recv_from(&mut udp_buf) => {
                let (n, src) = match recv_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!(%peer_addr, error = %err, "SOCKS5 UDP socket recv error");
                        break;
                    }
                };
                if canonical_ip(src.ip()) != expected_client_ip {
                    continue;
                }
                if let Some(latched) = latched_client_udp
                    && src != latched
                {
                    continue;
                }

                let Some((target, domain_source, payload)) = decode_socks5_udp_frame(&udp_buf[..n]) else {
                    continue;
                };

                // Latch the client's UDP endpoint only after a valid RFC 1928 frame arrives from
                // the authorized client IP.
                let client_udp_addr = *latched_client_udp.get_or_insert(src);
                lru_seq = lru_seq.saturating_add(1);

                let flow_key = target.clone();
                if let Some(entry) = flows.get_mut(&flow_key) {
                    entry.last_used_seq = lru_seq;
                    let pkt = PacketBuf::from_payload(payload);
                    let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
                    if entry.datagram.send(&entry.target, pkt).await.is_ok() {
                        entry.handle.add_tx(len);
                    }
                    continue;
                }

                if flows.len() >= MAX_SOCKS5_UDP_FLOWS
                    && let Some(evict_key) = flows
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_used_seq)
                        .map(|(k, _)| k.clone())
                    && let Some(evicted) = flows.remove(&evict_key)
                {
                    evicted.abort();
                }

                let established = match router
                    .open_udp_flow(
                        InboundSource::Socks5,
                        Some(local_addr.port()),
                        Some(peer_addr),
                        Some(local_addr),
                        target,
                        domain_source,
                        Some(payload),
                    )
                    .await
                {
                    Ok(flow) => flow,
                    Err(err) => {
                        tracing::debug!(%peer_addr, error = %err, "SOCKS5 UDP target rejected/failed");
                        continue;
                    }
                };

                let datagram: Arc<dyn ProxyDatagram> = Arc::from(established.datagram);
                let handle = Arc::new(established.handle);
                let flow_target = established.target;
                let mut cancel_rx = established.cancel_rx;
                let mut task_shutdown = router.subscribe_shutdown();

                let recv_datagram = Arc::clone(&datagram);
                let recv_handle = Arc::clone(&handle);
                let recv_socket = Arc::clone(&udp_socket);
                let recv_task = tokio::spawn(async move {
                    let mut hdr = BytesMut::with_capacity(64);
                    loop {
                        tokio::select! {
                            () = wait_flag(&mut cancel_rx) => break,
                            () = wait_flag(&mut task_shutdown) => break,
                            res = recv_datagram.recv() => {
                                let Ok((resp_addr, mut pkt)) = res else {
                                    break;
                                };
                                let payload_len = u64::try_from(pkt.len()).unwrap_or(u64::MAX);
                                hdr.clear();
                                if !encode_socks5_udp_header(&resp_addr, &mut hdr) {
                                    continue;
                                }
                                pkt.prepend(&hdr);
                                if recv_socket.send_to(pkt.payload(), client_udp_addr).await.is_err() {
                                    break;
                                }
                                recv_handle.add_rx(payload_len);
                            }
                        }
                    }
                });

                let pkt = PacketBuf::from_payload(payload);
                let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
                if datagram.send(&flow_target, pkt).await.is_ok() {
                    handle.add_tx(len);
                }

                flows.insert(
                    flow_key,
                    UdpFlowEntry {
                        datagram,
                        target: flow_target,
                        handle,
                        recv_task,
                        last_used_seq: lru_seq,
                    },
                );
            }
        }
    }

    for (_, entry) in flows {
        entry.abort();
    }
    Ok(())
}

/// Decodes one RFC 1928 Section 7 SOCKS5 UDP datagram frame, dropping malformed headers and
/// fragmented packets (`FRAG != 0`).
#[must_use]
pub fn decode_socks5_udp_frame(frame: &[u8]) -> Option<(TargetAddr, Option<DomainSource>, &[u8])> {
    if frame.len() < 4 {
        return None;
    }
    // RFC 1928 Section 7: RSV must be 0x0000 and FRAG != 0x00 fragmentation is unsupported.
    if frame[0] != 0x00 || frame[1] != 0x00 || frame[2] != 0x00 {
        return None;
    }
    let atyp = frame[3];
    let mut pos = 4usize;

    let (host, domain_source) = match atyp {
        ATYP_IPV4 => {
            if frame.len() < pos + 4 + 2 {
                return None;
            }
            let ip = Ipv4Addr::new(frame[pos], frame[pos + 1], frame[pos + 2], frame[pos + 3]);
            pos += 4;
            (TargetHost::from_ip(IpAddr::V4(ip)), None)
        }
        ATYP_DOMAIN => {
            let dlen = usize::from(*frame.get(pos)?);
            pos += 1;
            if dlen == 0 || frame.len() < pos + dlen + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&frame[pos..pos + dlen]).ok()?;
            pos += dlen;
            if let Ok(ip) = domain.parse::<IpAddr>() {
                (TargetHost::from_ip(ip), None)
            } else {
                (
                    TargetHost::from_domain(domain.to_ascii_lowercase()),
                    Some(DomainSource::ProxyLiteral),
                )
            }
        }
        ATYP_IPV6 => {
            if frame.len() < pos + 16 + 2 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&frame[pos..pos + 16]);
            pos += 16;
            (
                TargetHost::from_ip(IpAddr::V6(Ipv6Addr::from(octets))),
                None,
            )
        }
        _ => return None,
    };

    let port = u16::from_be_bytes([frame[pos], frame[pos + 1]]);
    if port == 0 {
        return None;
    }
    pos += 2;
    Some((TargetAddr::new(host, port), domain_source, &frame[pos..]))
}

/// Encodes an RFC 1928 Section 7 SOCKS5 UDP header (`[0x00, 0x00, 0x00, ATYP, ADDR, PORT]`) into
/// `out`.
///
/// Returns `false` if `target` is a domain longer than 255 bytes.
pub fn encode_socks5_udp_header(target: &TargetAddr, out: &mut BytesMut) -> bool {
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match &target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            out.extend_from_slice(&[ATYP_IPV4]);
            out.extend_from_slice(&v4.octets());
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            out.extend_from_slice(&[ATYP_IPV6]);
            out.extend_from_slice(&v6.octets());
        }
        TargetHost::Domain(domain) => {
            let Ok(len) = u8::try_from(domain.len()) else {
                return false;
            };
            out.extend_from_slice(&[ATYP_DOMAIN, len]);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    true
}

enum SocksAddrError {
    UnsupportedAtyp,
    InvalidDomain,
    Io(io::Error),
}

async fn read_socks5_target<S: AsyncRead + Unpin>(
    stream: &mut S,
    atyp: u8,
) -> Result<(TargetAddr, Option<DomainSource>), SocksAddrError> {
    let (host, domain_source) = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream
                .read_exact(&mut octets)
                .await
                .map_err(SocksAddrError::Io)?;
            (
                TargetHost::from_ip(IpAddr::V4(Ipv4Addr::from(octets))),
                None,
            )
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(SocksAddrError::Io)?;
            let len = usize::from(len_buf[0]);
            if len == 0 {
                return Err(SocksAddrError::InvalidDomain);
            }
            let mut domain_bytes = vec![0u8; len];
            stream
                .read_exact(&mut domain_bytes)
                .await
                .map_err(SocksAddrError::Io)?;
            let domain =
                String::from_utf8(domain_bytes).map_err(|_| SocksAddrError::InvalidDomain)?;
            if let Ok(ip) = domain.parse::<IpAddr>() {
                (TargetHost::from_ip(ip), None)
            } else {
                (
                    TargetHost::from_domain(domain.to_ascii_lowercase()),
                    Some(DomainSource::ProxyLiteral),
                )
            }
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream
                .read_exact(&mut octets)
                .await
                .map_err(SocksAddrError::Io)?;
            (
                TargetHost::from_ip(IpAddr::V6(Ipv6Addr::from(octets))),
                None,
            )
        }
        _ => return Err(SocksAddrError::UnsupportedAtyp),
    };

    let mut port_bytes = [0u8; 2];
    stream
        .read_exact(&mut port_bytes)
        .await
        .map_err(SocksAddrError::Io)?;
    let port = u16::from_be_bytes(port_bytes);

    Ok((TargetAddr::new(host, port), domain_source))
}

async fn send_socks5_reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    rep: u8,
    bind_addr: SocketAddr,
) -> io::Result<()> {
    let mut out = BytesMut::with_capacity(22);
    out.extend_from_slice(&[SOCKS_VERSION, rep, 0x00]);
    match canonical_ip(bind_addr.ip()) {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&[ATYP_IPV4]);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&[ATYP_IPV6]);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&bind_addr.port().to_be_bytes());
    stream.write_all(&out).await?;
    stream.flush().await
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match TargetHost::from_ip(ip) {
        TargetHost::Ip(canon) => canon,
        TargetHost::Domain(_) => ip,
    }
}

fn socks5_reply_code(err: &RouteError) -> u8 {
    match err {
        RouteError::Rejected(_) | RouteError::Dial(DialError::Refused(403)) => REP_NOT_ALLOWED,
        RouteError::Dial(DialError::Refused(_)) => REP_CONNECTION_REFUSED,
        RouteError::Dial(DialError::PreConnect(_)) | RouteError::PolicyNotFound(_) => {
            REP_HOST_UNREACHABLE
        }
        RouteError::Dial(DialError::PostConnect(io_err)) | RouteError::Io(io_err) => {
            match io_err.kind() {
                io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
                io::ErrorKind::NetworkUnreachable => REP_NETWORK_UNREACHABLE,
                io::ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,
                _ => REP_GENERAL_FAILURE,
            }
        }
    }
}
