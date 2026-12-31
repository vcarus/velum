//! Bounded TCP first-flight byte and async stream sniffer for TLS SNI and HTTP `Host` (V001).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};
use velum_core_types::DomainSource;

use crate::{MAX_SNIFF_BYTES, TcpSniffVerdict, http, tls};

/// Sniffs `buf` as either a TLS ClientHello or an HTTP/1.x request up to [`MAX_SNIFF_BYTES`].
///
/// Short-circuits to [`TcpSniffVerdict::NoMatch`] when the leading byte matches neither TLS
/// handshake (`0x16`) nor a supported ASCII HTTP method prefix, or when `buf.len()` reaches
/// [`MAX_SNIFF_BYTES`] without yielding a valid domain.
#[must_use]
pub fn sniff_tcp_bytes(buf: &[u8]) -> TcpSniffVerdict {
    if buf.is_empty() {
        return TcpSniffVerdict::NeedMore;
    }

    let verdict = if buf[0] == 0x16 {
        tls::sniff_tls_tcp(buf)
    } else {
        http::sniff_http_tcp(buf)
    };

    match verdict {
        TcpSniffVerdict::NeedMore if buf.len() >= MAX_SNIFF_BYTES => TcpSniffVerdict::NoMatch,
        other => other,
    }
}

/// Reads up to [`MAX_SNIFF_BYTES`] from `stream` within `timeout`, returning any recovered domain
/// together with every buffered early byte for lossless replay to the outbound dialer (V001).
///
/// Timeout or EOF before a verdict completes returns `Ok((None, buffered_bytes))` so
/// server-speaks-first protocols (such as SSH or SMTP) proceed cleanly without error.
pub async fn sniff_tcp_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> io::Result<(Option<(Arc<str>, DomainSource)>, Bytes)> {
    let mut buf = BytesMut::with_capacity(2048);
    let mut scratch = [0u8; 4096];
    let deadline = Instant::now() + timeout;

    loop {
        let remaining = MAX_SNIFF_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            return Ok((None, buf.freeze()));
        }
        let chunk_len = remaining.min(scratch.len());
        let read_result = timeout_at(deadline, stream.read(&mut scratch[..chunk_len])).await;
        match read_result {
            Err(_elapsed) => return Ok((None, buf.freeze())),
            Ok(Err(err)) => return Err(err),
            Ok(Ok(0)) => return Ok((None, buf.freeze())),
            Ok(Ok(n)) => {
                buf.extend_from_slice(&scratch[..n]);
                match sniff_tcp_bytes(&buf) {
                    TcpSniffVerdict::Matched { domain, source } => {
                        return Ok((Some((domain, source)), buf.freeze()));
                    }
                    TcpSniffVerdict::NoMatch => return Ok((None, buf.freeze())),
                    TcpSniffVerdict::NeedMore => {}
                }
            }
        }
    }
}
