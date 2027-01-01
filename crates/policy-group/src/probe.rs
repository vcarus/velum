//! TCP HTTP/TLS and UDP DNS outbound health probers (V001).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use velum_core_types::{OutboundDialer, PacketBuf, TargetAddr, TargetHost};

use crate::ProbeError;

/// Cap HTTP probe header reads at 4 KiB so a misbehaving endpoint cannot exhaust memory.
const MAX_HTTP_PROBE_READ: usize = 4096;

/// RFC 1035 DNS header size in bytes.
const DNS_HEADER_LEN: usize = 12;

/// Default DNS query domain used when `proxy-test-udp` omits a `domain@server` prefix.
pub const DEFAULT_UDP_PROBE_DOMAIN: &str = "example.com";

/// Maximum RFC 1035 label length in bytes.
const MAX_DNS_LABEL_LEN: usize = 63;

/// Maximum RFC 1035 wire QNAME length in bytes.
const MAX_DNS_QNAME_LEN: usize = 255;

/// Monotonic seed combined with sub-second timing to avoid duplicate UDP DNS probe TXIDs.
static DNS_TXID_COUNTER: AtomicU16 = AtomicU16::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeScheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedProbeUrl {
    scheme: ProbeScheme,
    host_header: String,
    sni_host: Option<String>,
    target: TargetAddr,
    path: String,
}

/// Probes TCP latency through `dialer` against `test_url` within `timeout`.
///
/// For `http://` URLs this sends an HTTP/1.1 `HEAD` request and verifies a valid `HTTP/1.x` status
/// line. For `https://` URLs this dials the target port, sends a minimal RFC 5246/8446 TLS
/// ClientHello (with SNI when targeting a domain), and verifies a valid TLS Handshake or Alert
/// record header without pulling TLS crates into `velum-policy-group`.
pub async fn probe_tcp_http(
    dialer: &dyn OutboundDialer,
    test_url: &str,
    timeout: Duration,
) -> Result<Duration, ProbeError> {
    let parsed = parse_probe_url(test_url)?;
    let start = Instant::now();

    let fut = async move {
        let mut stream = dialer.dial_tcp(&parsed.target, &[]).await?;
        match parsed.scheme {
            ProbeScheme::Http => {
                let req = build_http_head_request(&parsed.host_header, &parsed.path);
                stream.write_all(&req).await?;
                stream.flush().await?;

                let mut buf = BytesMut::with_capacity(512);
                let mut scratch = [0u8; 512];
                while buf.len() < MAX_HTTP_PROBE_READ {
                    let n = stream.read(&mut scratch).await?;
                    if n == 0 {
                        break;
                    }
                    let take = n.min(MAX_HTTP_PROBE_READ - buf.len());
                    buf.extend_from_slice(&scratch[..take]);
                    if buf.windows(2).any(|w| w == b"\r\n") {
                        break;
                    }
                }
                validate_http_status_line(&buf)?;
            }
            ProbeScheme::Https => {
                let hello = build_minimal_tls_client_hello(parsed.sni_host.as_deref());
                stream.write_all(&hello).await?;
                stream.flush().await?;

                let mut hdr = [0u8; 5];
                stream.read_exact(&mut hdr).await?;
                validate_tls_record_header(&hdr)?;
            }
        }
        Ok::<Duration, ProbeError>(start.elapsed())
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ProbeError::Timeout)?
}

/// Probes UDP latency through `dialer` by sending an RFC 1035 `A` query for `example.com` with a
/// non-zero transaction ID to `dns_target` and awaiting a matching `QR == 1` DNS response within
/// `timeout`.
pub async fn probe_udp_dns(
    dialer: &dyn OutboundDialer,
    dns_target: &TargetAddr,
    timeout: Duration,
) -> Result<Duration, ProbeError> {
    probe_udp_dns_domain(dialer, dns_target, None, timeout).await
}

/// Probes UDP latency through `dialer` by sending an RFC 1035 `A` query for `query_domain`
/// (falling back to [`DEFAULT_UDP_PROBE_DOMAIN`] when `None` or not a valid QNAME) to `dns_target`
/// and awaiting a matching `QR == 1` DNS response within `timeout`.
pub async fn probe_udp_dns_domain(
    dialer: &dyn OutboundDialer,
    dns_target: &TargetAddr,
    query_domain: Option<&str>,
    timeout: Duration,
) -> Result<Duration, ProbeError> {
    let txid = next_nonzero_txid();
    let query = build_udp_dns_query(txid, query_domain);

    let start = Instant::now();
    let fut = async move {
        let datagram = dialer.dial_udp(dns_target).await?;
        datagram
            .send(dns_target, PacketBuf::from_payload(&query))
            .await?;

        loop {
            let (_src, reply) = datagram.recv().await?;
            let payload = reply.payload();
            if is_matching_dns_response(payload, txid) {
                return Ok::<Duration, ProbeError>(start.elapsed());
            }
        }
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ProbeError::Timeout)?
}

fn next_nonzero_txid() -> u16 {
    let seq = DNS_TXID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let txid = seq ^ 0xA55A;
    if txid == 0 { 1 } else { txid }
}

/// Builds an RFC 1035 `A` / `IN` query packet for `query_domain`, falling back to `example.com`
/// when `query_domain` is `None` or not a valid wire QNAME.
#[must_use]
pub(crate) fn build_udp_dns_query(txid: u16, query_domain: Option<&str>) -> Vec<u8> {
    let qname = query_domain
        .and_then(encode_dns_qname)
        .unwrap_or_else(|| b"\x07example\x03com\x00".to_vec());
    let mut buf = BytesMut::with_capacity(DNS_HEADER_LEN + qname.len() + 4);
    buf.put_u16(txid);
    buf.put_u16(0x0100); // Standard query with Recursion Desired (RD=1).
    buf.put_u16(1); // QDCOUNT = 1.
    buf.put_u16(0); // ANCOUNT = 0.
    buf.put_u16(0); // NSCOUNT = 0.
    buf.put_u16(0); // ARCOUNT = 0.
    buf.put_slice(&qname);
    buf.put_u16(1); // QTYPE = A.
    buf.put_u16(1); // QCLASS = IN.
    buf.to_vec()
}

fn encode_dns_qname(domain: &str) -> Option<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        let len = label.len();
        if len == 0
            || len > MAX_DNS_LABEL_LEN
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        let len_u8 = u8::try_from(len).ok()?;
        out.push(len_u8);
        for b in label.bytes() {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
    (out.len() <= MAX_DNS_QNAME_LEN).then_some(out)
}

pub(crate) fn is_matching_dns_response(payload: &[u8], expected_txid: u16) -> bool {
    if payload.len() < DNS_HEADER_LEN {
        return false;
    }
    let reply_txid = u16::from_be_bytes([payload[0], payload[1]]);
    let is_response = (payload[2] & 0x80) != 0;
    reply_txid == expected_txid && is_response
}

fn parse_probe_url(raw: &str) -> Result<ParsedProbeUrl, ProbeError> {
    let (scheme, default_port, rest) = if let Some(s) = raw.strip_prefix("http://") {
        (ProbeScheme::Http, 80u16, s)
    } else if let Some(s) = raw.strip_prefix("https://") {
        (ProbeScheme::Https, 443u16, s)
    } else {
        return Err(ProbeError::InvalidUrl(
            "scheme must be http:// or https://".into(),
        ));
    };

    if rest.is_empty() || rest.bytes().any(|b| b < 0x21 || b == 0x7F) {
        return Err(ProbeError::InvalidUrl(
            "URL contains empty host or control/whitespace characters".into(),
        ));
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(ProbeError::InvalidUrl(
            "authority must not be empty or contain userinfo".into(),
        ));
    }

    let (host_str, port, explicit_port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let close = bracket_rest
            .find(']')
            .ok_or_else(|| ProbeError::InvalidUrl("unclosed IPv6 bracket in host".into()))?;
        let ip_literal = &bracket_rest[..close];
        let after = &bracket_rest[close + 1..];
        let (port, explicit) = if after.is_empty() {
            (default_port, false)
        } else if let Some(port_str) = after.strip_prefix(':') {
            (parse_nonzero_port(port_str)?, true)
        } else {
            return Err(ProbeError::InvalidUrl(
                "unexpected characters after IPv6 literal".into(),
            ));
        };
        (ip_literal, port, explicit)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(ProbeError::InvalidUrl(
                "IPv6 hosts in URLs must be bracketed".into(),
            ));
        }
        (h, parse_nonzero_port(port_str)?, true)
    } else {
        (authority, default_port, false)
    };

    if host_str.is_empty() {
        return Err(ProbeError::InvalidUrl("host is empty".into()));
    }

    let (target, sni_host, host_header) = match host_str.parse::<IpAddr>() {
        Ok(ip) => {
            let hdr = match (ip, explicit_port) {
                (IpAddr::V6(v6), true) => format!("[{v6}]:{port}"),
                (IpAddr::V6(v6), false) => format!("[{v6}]"),
                (IpAddr::V4(v4), true) => format!("{v4}:{port}"),
                (IpAddr::V4(v4), false) => v4.to_string(),
            };
            (TargetAddr::new(TargetHost::from_ip(ip), port), None, hdr)
        }
        Err(_) => {
            let hdr = if explicit_port {
                format!("{host_str}:{port}")
            } else {
                host_str.to_owned()
            };
            (
                TargetAddr::from_domain(host_str, port),
                Some(host_str.to_owned()),
                hdr,
            )
        }
    };

    Ok(ParsedProbeUrl {
        scheme,
        host_header,
        sni_host,
        target,
        path: path.to_owned(),
    })
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, ProbeError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| ProbeError::InvalidUrl(format!("invalid port '{port_str}'")))?;
    if port == 0 {
        return Err(ProbeError::InvalidUrl("port 0 is not allowed".into()));
    }
    Ok(port)
}

fn build_http_head_request(host_header: &str, path: &str) -> BytesMut {
    let mut buf = BytesMut::with_capacity(96 + host_header.len() + path.len());
    buf.put_slice(b"HEAD ");
    buf.put_slice(path.as_bytes());
    buf.put_slice(b" HTTP/1.1\r\nHost: ");
    buf.put_slice(host_header.as_bytes());
    buf.put_slice(b"\r\nUser-Agent: Velum-Probe/1\r\nConnection: close\r\n\r\n");
    buf
}

fn validate_http_status_line(buf: &[u8]) -> Result<u16, ProbeError> {
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| ProbeError::Protocol("HTTP status line missing CRLF terminator".into()))?;
    let line = std::str::from_utf8(&buf[..line_end])
        .map_err(|_| ProbeError::Protocol("HTTP status line is not valid UTF-8".into()))?;
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| ProbeError::Protocol(format!("unexpected HTTP status line '{line}'")))?;
    let code_str = rest.get(..3).ok_or_else(|| {
        ProbeError::Protocol("HTTP status line missing 3-digit status code".into())
    })?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| ProbeError::Protocol(format!("invalid HTTP status code '{code_str}'")))?;
    if !(100..=599).contains(&code) {
        return Err(ProbeError::Protocol(format!(
            "HTTP status code {code} out of range"
        )));
    }
    Ok(code)
}

/// Builds a minimal well-formed TLS 1.2/1.3 ClientHello record for `https://` reachability probes
/// without linking a TLS state machine into `velum-policy-group`.
fn build_minimal_tls_client_hello(sni_host: Option<&str>) -> BytesMut {
    let mut extensions = BytesMut::new();
    if let Some(host) = sni_host {
        let host_bytes = host.as_bytes();
        if let Ok(host_len) = u16::try_from(host_bytes.len())
            && let Some(list_len) = host_len.checked_add(3)
            && let Some(ext_len) = list_len.checked_add(2)
        {
            extensions.put_u16(0x0000); // Extension: server_name (RFC 6066).
            extensions.put_u16(ext_len);
            extensions.put_u16(list_len);
            extensions.put_u8(0x00); // NameType: host_name.
            extensions.put_u16(host_len);
            extensions.put_slice(host_bytes);
        }
    }
    // supported_versions (TLS 1.3 and TLS 1.2) so modern TLS 1.3-only servers reply with
    // ServerHello instead of rejecting legacy ClientHello.
    extensions.put_u16(0x002B);
    extensions.put_u16(5);
    extensions.put_u8(4);
    extensions.put_u16(0x0304);
    extensions.put_u16(0x0303);

    let mut body = BytesMut::with_capacity(64 + extensions.len());
    body.put_u16(0x0303); // Legacy client_version: TLS 1.2.
    body.put_slice(&[0x56; 32]); // Deterministic probe random bytes (no key material derived).
    body.put_u8(0); // Empty legacy_session_id.
    // Standard AEAD cipher suites (TLS 1.3 + TLS 1.2).
    body.put_u16(6);
    body.put_u16(0x1301); // TLS_AES_128_GCM_SHA256
    body.put_u16(0x1302); // TLS_AES_256_GCM_SHA384
    body.put_u16(0xC02F); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    body.put_u8(1); // Compression methods length.
    body.put_u8(0); // Null compression.
    let ext_len = u16::try_from(extensions.len()).unwrap_or(0);
    body.put_u16(ext_len);
    if ext_len > 0 {
        body.put_slice(&extensions);
    }

    let handshake_len = u32::try_from(body.len()).unwrap_or(0);
    let record_len = u16::try_from(body.len() + 4).unwrap_or(0);

    let mut record = BytesMut::with_capacity(9 + body.len());
    record.put_u8(0x16); // ContentType: Handshake.
    record.put_u16(0x0301); // Record layer legacy_record_version: TLS 1.0.
    record.put_u16(record_len);
    record.put_u8(0x01); // HandshakeType: ClientHello.
    let len_bytes = handshake_len.to_be_bytes();
    record.put_slice(&len_bytes[1..4]); // 24-bit handshake body length.
    record.put_slice(&body);
    record
}

fn validate_tls_record_header(hdr: &[u8; 5]) -> Result<(), ProbeError> {
    let content_type = hdr[0];
    let major = hdr[1];
    let minor = hdr[2];
    let valid_type = matches!(content_type, 0x15 | 0x16); // Alert or Handshake (ServerHello).
    let valid_version = major == 0x03 && (0x01..=0x04).contains(&minor);
    if !valid_type || !valid_version {
        return Err(ProbeError::Protocol(format!(
            "unexpected TLS record header {:02x} {:02x} {:02x}",
            content_type, major, minor
        )));
    }
    Ok(())
}
