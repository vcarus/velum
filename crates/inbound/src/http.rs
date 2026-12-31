//! Local HTTP proxy inbound supporting RFC 9110 `CONNECT` tunneling and absolute-URI / origin-form
//! plain HTTP/1.x request forwarding with hop-by-hop header stripping (V001).

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use velum_core_types::{DialError, DomainSource, InboundSource, TargetAddr, TargetHost};

use crate::pipeline::{InboundRouter, RouteError, is_peer_allowed, wait_flag};

/// Maximum HTTP request header block size buffered before returning `431` (V001).
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Maximum `early` payload bytes forwarded into `OutboundDialer::dial_tcp` (`PreConnect` replay
/// contract, V001). Any excess is written to the established stream before entering `relay_tcp`.
const MAX_EARLY_BYTES: usize = 16 * 1024;

const HTTP_200_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const HTTP_400_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_403_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_431_HEADER_TOO_LARGE: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_502_BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Runs the local HTTP proxy listener accept loop until `shutdown_rx` becomes `true`, bounding
/// concurrent client sessions to [`crate::MAX_INBOUND_CONCURRENT_CONNS`] (`volto D112`).
pub async fn serve_http_listener(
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
                    tracing::warn!(%peer_addr, %local_addr, "rejected non-loopback HTTP proxy client");
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(%peer_addr, %local_addr, "HTTP proxy concurrency limit reached; dropping client");
                    drop(stream);
                    continue;
                };
                let router = Arc::clone(&router);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_http_stream(stream, peer_addr, local_addr, router).await {
                        tracing::debug!(%peer_addr, error = %err, "HTTP proxy session ended");
                    }
                });
            }
            () = wait_flag(&mut shutdown_rx) => {
                return Ok(());
            }
        }
    }
}

/// Serves a single accepted HTTP proxy client [`TcpStream`].
pub async fn handle_http_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    handle_http_io(stream, peer_addr, local_addr, router).await
}

/// Serves a single HTTP proxy session over any bidirectional async stream.
pub async fn handle_http_io<S>(
    stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    handle_http_io_with_timeout(
        stream,
        peer_addr,
        local_addr,
        router,
        crate::DEFAULT_HANDSHAKE_TIMEOUT,
    )
    .await
}

pub(crate) async fn handle_http_io_with_timeout<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    router: Arc<InboundRouter>,
    handshake_timeout: std::time::Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (header_bytes, tail_bytes) =
        match tokio::time::timeout(handshake_timeout, read_http_header_block(&mut stream)).await {
            Ok(Ok(Some(pair))) => pair,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(HeaderReadError::TooLarge)) => {
                send_error_and_close(&mut stream, HTTP_431_HEADER_TOO_LARGE).await;
                return Ok(());
            }
            Ok(Err(HeaderReadError::Io(err))) => return Err(err),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP proxy handshake timed out",
                ));
            }
        };

    let Ok(header_text) = std::str::from_utf8(&header_bytes) else {
        send_error_and_close(&mut stream, HTTP_400_BAD_REQUEST).await;
        return Ok(());
    };

    let Some(parsed) = parse_http_proxy_request(header_text, &tail_bytes) else {
        send_error_and_close(&mut stream, HTTP_400_BAD_REQUEST).await;
        return Ok(());
    };

    match parsed {
        ParsedHttpRequest::Connect {
            target,
            domain_source,
            early,
        } => {
            let (dial_early, overflow_early) = split_early_bytes(early);
            let mut established = match router
                .dial_tcp(
                    InboundSource::Http,
                    Some(local_addr.port()),
                    Some(peer_addr),
                    Some(local_addr),
                    target,
                    domain_source,
                    dial_early,
                )
                .await
            {
                Ok(flow) => flow,
                Err(err) => {
                    send_error_and_close(&mut stream, http_error_response(&err)).await;
                    return Ok(());
                }
            };

            if !overflow_early.is_empty() {
                established.stream.write_all(&overflow_early).await?;
                established
                    .handle
                    .add_tx(u64::try_from(overflow_early.len()).unwrap_or(u64::MAX));
            }

            stream.write_all(HTTP_200_ESTABLISHED).await?;
            stream.flush().await?;
            router.relay_tcp(stream, established).await
        }
        ParsedHttpRequest::Plain {
            target,
            domain_source,
            rewritten_early,
        } => {
            let (dial_early, overflow_early) = split_early_bytes(rewritten_early);
            let mut established = match router
                .dial_tcp(
                    InboundSource::Http,
                    Some(local_addr.port()),
                    Some(peer_addr),
                    Some(local_addr),
                    target,
                    domain_source,
                    dial_early,
                )
                .await
            {
                Ok(flow) => flow,
                Err(err) => {
                    send_error_and_close(&mut stream, http_error_response(&err)).await;
                    return Ok(());
                }
            };

            if !overflow_early.is_empty() {
                established.stream.write_all(&overflow_early).await?;
                established
                    .handle
                    .add_tx(u64::try_from(overflow_early.len()).unwrap_or(u64::MAX));
            }

            router.relay_tcp(stream, established).await
        }
    }
}

async fn send_error_and_close<S: AsyncWrite + Unpin>(stream: &mut S, resp: &[u8]) {
    let _ = stream.write_all(resp).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

enum HeaderReadError {
    TooLarge,
    Io(io::Error),
}

async fn read_http_header_block<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<(Bytes, Bytes)>, HeaderReadError> {
    let mut buf = BytesMut::with_capacity(4096);
    let mut scratch = [0u8; 4096];

    loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            let header_end = pos + 4;
            let header = buf.split_to(header_end).freeze();
            let tail = buf.freeze();
            return Ok(Some((header, tail)));
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HeaderReadError::TooLarge);
        }
        let remaining = MAX_HTTP_HEADER_BYTES - buf.len();
        let to_read = remaining.min(scratch.len());
        let n = stream
            .read(&mut scratch[..to_read])
            .await
            .map_err(HeaderReadError::Io)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&scratch[..n]);
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[derive(Debug)]
enum ParsedHttpRequest {
    Connect {
        target: TargetAddr,
        domain_source: Option<DomainSource>,
        early: Bytes,
    },
    Plain {
        target: TargetAddr,
        domain_source: Option<DomainSource>,
        rewritten_early: Bytes,
    },
}

fn split_early_bytes(bytes: Bytes) -> (Bytes, Bytes) {
    if bytes.len() <= MAX_EARLY_BYTES {
        (bytes, Bytes::new())
    } else {
        (
            bytes.slice(..MAX_EARLY_BYTES),
            bytes.slice(MAX_EARLY_BYTES..),
        )
    }
}

fn parse_http_proxy_request(header_text: &str, tail_bytes: &Bytes) -> Option<ParsedHttpRequest> {
    let trimmed_end = header_text.strip_suffix("\r\n\r\n")?;
    let mut lines = trimmed_end.split("\r\n");
    let request_line = lines.next()?;

    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next()?;
    let request_target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || !version.starts_with("HTTP/1.")
    {
        return None;
    }

    // Validate every header field-name strictly as RFC 9110 `tchar` (rejecting obs-fold and
    // whitespace before `:`) and reject duplicate `Host` headers across all request forms (V001).
    let mut headers: Vec<(&str, &str, &str)> = Vec::new();
    let mut host_header_value: Option<&str> = None;
    let mut host_count = 0usize;
    for line in lines {
        if line.is_empty() {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return None;
        }
        if name.eq_ignore_ascii_case("Host") {
            host_count += 1;
            if host_count > 1 {
                return None;
            }
            let trimmed_val = value.trim();
            if !trimmed_val.is_empty() {
                host_header_value = Some(trimmed_val);
            }
        }
        headers.push((line, name, value));
    }

    if method == "CONNECT" {
        let (target, domain_source) = parse_authority(request_target, None)?;
        return Some(ParsedHttpRequest::Connect {
            target,
            domain_source,
            early: tail_bytes.clone(),
        });
    }

    // Reject pipelined trailing bytes on bodyless plain HTTP requests so a second request cannot
    // smuggle across the single-transaction connection (V001).
    let has_body_framing = headers.iter().any(|(_, name, _)| {
        name.eq_ignore_ascii_case("Content-Length")
            || name.eq_ignore_ascii_case("Transfer-Encoding")
    });
    if !has_body_framing && !tail_bytes.is_empty() {
        return None;
    }

    let is_absolute_uri = strip_http_scheme_prefix(request_target).is_some();
    let (target, domain_source, origin_path) =
        if let Some(rest) = strip_http_scheme_prefix(request_target) {
            let (authority, path_part) = match rest.find(['/', '?']) {
                Some(idx) if rest.as_bytes()[idx] == b'?' => {
                    (&rest[..idx], format!("/{}", &rest[idx..]))
                }
                Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
                None => (rest, "/".to_owned()),
            };
            let (target, domain_source) = parse_authority(authority, Some(80))?;
            (target, domain_source, path_part)
        } else if request_target.starts_with('/') || request_target == "*" {
            let host_header = host_header_value?;
            let (target, domain_source) = parse_authority(host_header, Some(80))?;
            (target, domain_source, request_target.to_owned())
        } else {
            return None;
        };

    // Collect comma-separated hop-by-hop header names declared in `Connection:` (RFC 9110 §7.6.1).
    let mut connection_tokens: Vec<String> = Vec::new();
    for &(_, name, value) in &headers {
        if name.eq_ignore_ascii_case("Connection") {
            for token in value.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    connection_tokens.push(trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    // Rewrite absolute-URI proxy request to origin-form, replace any client `Host` header on
    // absolute-URI requests (RFC 9112 §3.2.2), strip all hop-by-hop headers, and force
    // `Connection: close` so each plain-HTTP proxy session serves one transaction (V001).
    let mut out = BytesMut::with_capacity(header_text.len() + tail_bytes.len() + 96);
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(origin_path.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"\r\n");

    let mut emitted_host = false;
    for (line, name, _value) in headers {
        if name.eq_ignore_ascii_case("Host") {
            if is_absolute_uri {
                continue;
            }
            emitted_host = true;
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
            continue;
        }
        if is_hop_by_hop_header(name, &connection_tokens) {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if is_absolute_uri || !emitted_host {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(format_host_header(&target).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(tail_bytes);

    Some(ParsedHttpRequest::Plain {
        target,
        domain_source,
        rewritten_early: out.freeze(),
    })
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_hop_by_hop_header(name: &str, connection_tokens: &[String]) -> bool {
    const STANDARD_HOP_BY_HOP: &[&str] = &[
        "Connection",
        "Proxy-Connection",
        "Keep-Alive",
        "Proxy-Authorization",
        "Proxy-Authenticate",
        "TE",
        "Trailer",
        "Upgrade",
    ];
    STANDARD_HOP_BY_HOP
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        || connection_tokens
            .iter()
            .any(|t| name.eq_ignore_ascii_case(t))
}

fn strip_http_scheme_prefix(s: &str) -> Option<&str> {
    if s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://") {
        Some(&s[7..])
    } else {
        None
    }
}

fn is_valid_authority_host(host: &str) -> bool {
    !host.bytes().any(|b| {
        matches!(b, b'@' | b'/' | b'\\' | b':' | b'[' | b']')
            || b.is_ascii_whitespace()
            || b.is_ascii_control()
    })
}

fn parse_authority(
    raw: &str,
    default_port: Option<u16>,
) -> Option<(TargetAddr, Option<DomainSource>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (host_str, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        let ipv6_str = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port?
        } else {
            let port_str = after.strip_prefix(':')?;
            port_str.parse::<u16>().ok()?
        };
        if port == 0 {
            return None;
        }
        let v6: Ipv6Addr = ipv6_str.parse().ok()?;
        let target = TargetAddr::new(TargetHost::from_ip(IpAddr::V6(v6)), port);
        return Some((target, None));
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        (h, port)
    } else {
        (trimmed, default_port?)
    };

    if host_str.is_empty() || port == 0 || !is_valid_authority_host(host_str) {
        return None;
    }

    if let Ok(ip) = host_str.parse::<IpAddr>() {
        Some((TargetAddr::new(TargetHost::from_ip(ip), port), None))
    } else {
        Some((
            TargetAddr::from_domain(host_str.to_ascii_lowercase(), port),
            Some(DomainSource::ProxyLiteral),
        ))
    }
}

fn format_host_header(target: &TargetAddr) -> String {
    match (&target.host, target.port) {
        (TargetHost::Ip(IpAddr::V4(v4)), 80) => v4.to_string(),
        (TargetHost::Ip(IpAddr::V4(v4)), port) => format!("{v4}:{port}"),
        (TargetHost::Ip(IpAddr::V6(v6)), 80) => format!("[{v6}]"),
        (TargetHost::Ip(IpAddr::V6(v6)), port) => format!("[{v6}]:{port}"),
        (TargetHost::Domain(domain), 80) => domain.to_string(),
        (TargetHost::Domain(domain), port) => format!("{domain}:{port}"),
    }
}

fn http_error_response(err: &RouteError) -> &'static [u8] {
    match err {
        RouteError::Rejected(_) | RouteError::Dial(DialError::Refused(403)) => HTTP_403_FORBIDDEN,
        RouteError::PolicyNotFound(_) | RouteError::Dial(_) | RouteError::Io(_) => {
            HTTP_502_BAD_GATEWAY
        }
    }
}
