//! Policy-routed HTTPS/HTTP/1.1 fetcher backed by `tokio-rustls`, `aws-lc-rs`, and
//! `rustls-platform-verifier` (V001).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use velum_core_types::{OutboundDialer, ProxyStream};

use crate::FetchError;
use crate::cache::CachedResourceMeta;
use crate::url::{ParsedUrl, Scheme};

/// Maximum response body bytes drained and discarded by [`ResourceFetcher::probe_http`].
const MAX_HTTP_PROBE_DRAIN_BYTES: usize = 64 * 1024;

/// Phase-timed diagnostic result returned by [`ResourceFetcher::probe_http`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProbeOutcome {
    /// Redacted URL (`scheme://host[:port]/[REDACTED]`).
    pub url_redacted: String,
    /// HTTP method sent (`"HEAD"` or `"GET"`).
    pub method: String,
    /// TCP connect latency through the dialer in milliseconds.
    pub tcp_connect_ms: Option<u64>,
    /// TLS handshake latency in milliseconds (`None` for loopback `http://`).
    pub tls_handshake_ms: Option<u64>,
    /// Time from request send to first response header byte in milliseconds.
    pub ttfb_ms: Option<u64>,
    /// Total end-to-end probe duration in milliseconds.
    pub total_ms: u64,
    /// Parsed HTTP status code, if a response arrived.
    pub status_code: Option<u16>,
    /// Raw HTTP status line (for example `"HTTP/1.1 200 OK"`).
    pub status_line: Option<String>,
    /// Negotiated TLS ALPN protocol, if any.
    pub alpn: Option<String>,
    /// Human-readable error message when any phase failed.
    pub error: Option<String>,
}

/// Default HTTP `User-Agent` advertised on resource and subscription fetches so Surge-aware
/// subscription endpoints return native Surge proxy lists.
pub const DEFAULT_USER_AGENT: &str = "Surge Mac/6.13.1 Velum/0.1";

/// Default response body cap (`32 MiB`, sized for `Country.mmdb` and large remote rule sets).
pub const DEFAULT_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Default wall-clock timeout for a complete fetch (including redirects).
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum HTTP redirect hops followed per fetch.
pub const DEFAULT_MAX_REDIRECTS: usize = 5;

/// Upper bound on HTTP response header block size so malformed servers cannot exhaust memory.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Upper bound on HTTP response header lines accepted in a single response.
const MAX_HEADER_LINES: usize = 128;

/// Upper bound on a chunked transfer-encoding size line (hex digits plus optional chunk extension).
const MAX_CHUNK_LINE_BYTES: usize = 256;

/// Upper bound on chunked trailer block size after the terminating `0` chunk.
const MAX_TRAILER_BYTES: usize = 16 * 1024;

/// Parsed `Subscription-Userinfo` response header quota and expiration metadata (V009).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubscriptionUserInfo {
    /// Cumulative uploaded bytes reported by the subscription provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    /// Cumulative downloaded bytes reported by the subscription provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    /// Total traffic quota in bytes allocated to the subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Subscription expiration time as a Unix timestamp in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_unix_secs: Option<u64>,
}

/// Parses a `;`-separated `Subscription-Userinfo` header value (`upload`, `download`, `total`,
/// `expire`) case-insensitively as unsigned ASCII `u64` integers, returning `Some` iff at least
/// one known field parsed cleanly (V009).
#[must_use]
pub fn parse_subscription_userinfo(raw: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    let mut any = false;
    for token in raw.split(';') {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(parsed) = value.parse::<u64>() else {
            continue;
        };
        if key.eq_ignore_ascii_case("upload") {
            info.upload_bytes = Some(parsed);
            any = true;
        } else if key.eq_ignore_ascii_case("download") {
            info.download_bytes = Some(parsed);
            any = true;
        } else if key.eq_ignore_ascii_case("total") {
            info.total_bytes = Some(parsed);
            any = true;
        } else if key.eq_ignore_ascii_case("expire") {
            info.expire_unix_secs = Some(parsed);
            any = true;
        }
    }
    any.then_some(info)
}

/// Payload and validators returned from an HTTP `200 OK` resource fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedResource {
    /// Final URL after following any redirects.
    pub final_url: String,
    /// Raw response payload bytes.
    pub body: Bytes,
    /// Optional `ETag` response header value.
    pub etag: Option<String>,
    /// Optional `Last-Modified` response header value.
    pub last_modified: Option<String>,
    /// Optional parsed `Subscription-Userinfo` response header metadata.
    pub subscription_userinfo: Option<SubscriptionUserInfo>,
}

/// Result of a conditional or unconditional fetch request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// Server returned `200 OK` with a fresh body.
    Ok(FetchedResource),
    /// Server returned `304 Not Modified`; callers should keep the cached payload.
    NotModified {
        /// Final URL after following any redirects.
        final_url: String,
        /// Optional updated `ETag` validator echoed by the `304` response.
        etag: Option<String>,
        /// Optional updated `Last-Modified` validator echoed by the `304` response.
        last_modified: Option<String>,
        /// Optional updated `Subscription-Userinfo` metadata echoed by the `304` response.
        subscription_userinfo: Option<SubscriptionUserInfo>,
    },
}

/// Policy-routed HTTP/1.1 + TLS resource fetcher for remote `RULE-SET`, `DOMAIN-SET`,
/// `policy-path`, and `Country.mmdb` files (V001).
#[derive(Clone)]
pub struct ResourceFetcher {
    tls_config: Arc<ClientConfig>,
    max_body_bytes: usize,
    timeout: Duration,
    max_redirects: usize,
    allow_loopback_http: bool,
    user_agent: String,
}

impl std::fmt::Debug for ResourceFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceFetcher")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("timeout", &self.timeout)
            .field("max_redirects", &self.max_redirects)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field("user_agent", &self.user_agent)
            .finish_non_exhaustive()
    }
}

impl ResourceFetcher {
    /// Builds a fetcher backed by `aws-lc-rs` and OS trust verification via
    /// `rustls-platform-verifier` (V001).
    pub fn new() -> Result<Self, FetchError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| FetchError::Tls(err.to_string()))?
            .with_platform_verifier()
            .map_err(|err| FetchError::Tls(err.to_string()))?
            .with_no_client_auth();
        Ok(Self::with_tls_config(Arc::new(tls_config)))
    }

    /// Builds a fetcher using an explicit `rustls::ClientConfig` (useful for tests with `rcgen`
    /// certificates or custom trust anchors).
    #[must_use]
    pub fn with_tls_config(tls_config: Arc<ClientConfig>) -> Self {
        Self {
            tls_config,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            timeout: DEFAULT_FETCH_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            allow_loopback_http: false,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
        }
    }

    /// Overrides the HTTP `User-Agent` header sent on resource requests, rejecting empty values or
    /// strings containing CR, LF, or NUL control bytes.
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Result<Self, FetchError> {
        let value = user_agent.into();
        if value.trim().is_empty() {
            return Err(FetchError::InvalidUrl(
                "header User-Agent must not be empty".into(),
            ));
        }
        validate_header_value(&value, "User-Agent")?;
        self.user_agent = value;
        Ok(self)
    }

    /// Overrides the maximum response body size in bytes (default `32 MiB`).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Overrides the end-to-end request timeout (default `30 s`).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the maximum number of HTTP redirect hops (default `5`).
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Enables or disables cleartext `http://` fetches strictly for loopback hosts (`127.0.0.0/8`,
    /// `::1`, `localhost`). Remote `http://` URLs are always rejected.
    #[must_use]
    pub const fn with_allow_loopback_http(mut self, allow: bool) -> Self {
        self.allow_loopback_http = allow;
        self
    }

    /// Fetches `url` through `dialer`, sending `If-None-Match` / `If-Modified-Since` validators
    /// when `conditional` metadata is provided.
    pub async fn fetch(
        &self,
        url: &str,
        conditional: Option<&CachedResourceMeta>,
        dialer: &dyn OutboundDialer,
    ) -> Result<FetchOutcome, FetchError> {
        let fut = self.fetch_inner(url, conditional, dialer);
        timeout(self.timeout, fut)
            .await
            .map_err(|_| FetchError::Timeout)?
    }

    async fn fetch_inner(
        &self,
        raw_url: &str,
        conditional: Option<&CachedResourceMeta>,
        dialer: &dyn OutboundDialer,
    ) -> Result<FetchOutcome, FetchError> {
        let mut current = ParsedUrl::parse(raw_url)?;
        for hop in 0..=self.max_redirects {
            if current.scheme == Scheme::Http
                && !(self.allow_loopback_http && current.is_loopback())
            {
                return Err(FetchError::HttpNotAllowed(current.redacted_url_string()));
            }
            debug!(
                policy = dialer.name(),
                url = %current.redacted_url_string(),
                hop,
                "fetching external resource"
            );
            let response = self.fetch_single_hop(&current, conditional, dialer).await?;
            match response.status {
                200 => {
                    return Ok(FetchOutcome::Ok(FetchedResource {
                        final_url: current.as_url_string(),
                        body: response.body,
                        etag: response.etag,
                        last_modified: response.last_modified,
                        subscription_userinfo: response.subscription_userinfo,
                    }));
                }
                304 => {
                    return Ok(FetchOutcome::NotModified {
                        final_url: current.as_url_string(),
                        etag: response.etag,
                        last_modified: response.last_modified,
                        subscription_userinfo: response.subscription_userinfo,
                    });
                }
                301 | 302 | 307 | 308 => {
                    if hop == self.max_redirects {
                        return Err(FetchError::TooManyRedirects {
                            limit: self.max_redirects,
                        });
                    }
                    let location = response.location.ok_or_else(|| {
                        FetchError::InvalidResponse(format!(
                            "HTTP {} redirect missing Location header",
                            response.status
                        ))
                    })?;
                    let next = current.resolve_redirect(&location)?;
                    debug!(
                        from = %current.redacted_url_string(),
                        to = %next.redacted_url_string(),
                        status = response.status,
                        "following resource redirect"
                    );
                    current = next;
                }
                other => {
                    warn!(
                        url = %current.redacted_url_string(),
                        status = other,
                        "external resource returned non-success HTTP status"
                    );
                    return Err(FetchError::HttpStatus(other));
                }
            }
        }
        Err(FetchError::TooManyRedirects {
            limit: self.max_redirects,
        })
    }

    /// Executes a single-hop diagnostic HTTP/1.1 `HEAD` or `GET` probe through `dialer`, measuring
    /// TCP connect, TLS handshake (plus negotiated ALPN), TTFB, and total duration while draining
    /// at most `64 KiB` of response body without persisting any payload (V001).
    pub async fn probe_http(
        &self,
        raw_url: &str,
        method: &str,
        dialer: &dyn OutboundDialer,
        probe_timeout: Duration,
    ) -> HttpProbeOutcome {
        let total_started = Instant::now();
        let method_upper = method.trim().to_ascii_uppercase();
        let method_clean = if method_upper == "GET" {
            "GET".to_owned()
        } else {
            "HEAD".to_owned()
        };
        let parsed = match ParsedUrl::parse(raw_url) {
            Ok(u) => u,
            Err(err) => {
                return HttpProbeOutcome {
                    url_redacted: crate::url::redact_fetch_url(raw_url),
                    method: method_clean,
                    tcp_connect_ms: None,
                    tls_handshake_ms: None,
                    ttfb_ms: None,
                    total_ms: dur_to_ms(total_started.elapsed()),
                    status_code: None,
                    status_line: None,
                    alpn: None,
                    error: Some(err.to_string()),
                };
            }
        };
        let url_redacted = parsed.redacted_url_string();
        if parsed.scheme == Scheme::Http && !(self.allow_loopback_http && parsed.is_loopback()) {
            return HttpProbeOutcome {
                url_redacted: url_redacted.clone(),
                method: method_clean,
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                ttfb_ms: None,
                total_ms: dur_to_ms(total_started.elapsed()),
                status_code: None,
                status_line: None,
                alpn: None,
                error: Some(FetchError::HttpNotAllowed(url_redacted).to_string()),
            };
        }

        let mut outcome = HttpProbeOutcome {
            url_redacted,
            method: method_clean.clone(),
            tcp_connect_ms: None,
            tls_handshake_ms: None,
            ttfb_ms: None,
            total_ms: 0,
            status_code: None,
            status_line: None,
            alpn: None,
            error: None,
        };

        let target = parsed.to_target_addr();
        let tcp_started = Instant::now();
        let stream = match timeout(probe_timeout, dialer.dial_tcp(&target, &[])).await {
            Ok(Ok(s)) => {
                outcome.tcp_connect_ms = Some(dur_to_ms(tcp_started.elapsed()));
                s
            }
            Ok(Err(err)) => {
                outcome.error = Some(format!("TCP connect failed: {err}"));
                outcome.total_ms = dur_to_ms(total_started.elapsed());
                return outcome;
            }
            Err(_) => {
                outcome.error = Some("TCP connect timed out".to_owned());
                outcome.total_ms = dur_to_ms(total_started.elapsed());
                return outcome;
            }
        };

        let request = match build_probe_http_request(&parsed, &method_clean, &self.user_agent) {
            Ok(req) => req,
            Err(err) => {
                outcome.error = Some(err.to_string());
                outcome.total_ms = dur_to_ms(total_started.elapsed());
                return outcome;
            }
        };

        let remaining = probe_timeout.saturating_sub(total_started.elapsed());
        if remaining.is_zero() {
            outcome.error = Some("probe timed out".to_owned());
            outcome.total_ms = dur_to_ms(total_started.elapsed());
            return outcome;
        }

        match parsed.scheme {
            Scheme::Https => {
                let server_name = match server_name_from_host(&parsed.host) {
                    Ok(sn) => sn,
                    Err(err) => {
                        outcome.error = Some(err.to_string());
                        outcome.total_ms = dur_to_ms(total_started.elapsed());
                        return outcome;
                    }
                };
                let tls_started = Instant::now();
                let connector = TlsConnector::from(self.tls_config.clone());
                let mut tls_stream =
                    match timeout(remaining, connector.connect(server_name, stream)).await {
                        Ok(Ok(s)) => {
                            outcome.tls_handshake_ms = Some(dur_to_ms(tls_started.elapsed()));
                            outcome.alpn =
                                s.get_ref().1.alpn_protocol().map(|b| {
                                    sanitize_untrusted_text(&String::from_utf8_lossy(b), 64)
                                });
                            s
                        }
                        Ok(Err(err)) => {
                            outcome.error = Some(format!("TLS handshake failed: {err}"));
                            outcome.total_ms = dur_to_ms(total_started.elapsed());
                            return outcome;
                        }
                        Err(_) => {
                            outcome.error = Some("TLS handshake timed out".to_owned());
                            outcome.total_ms = dur_to_ms(total_started.elapsed());
                            return outcome;
                        }
                    };
                let left = probe_timeout.saturating_sub(total_started.elapsed());
                match timeout(
                    left,
                    exchange_http_probe(&mut tls_stream, &request, &method_clean),
                )
                .await
                {
                    Ok(Ok((ttfb_ms, code, line))) => {
                        outcome.ttfb_ms = Some(ttfb_ms);
                        outcome.status_code = Some(code);
                        outcome.status_line = Some(line);
                    }
                    Ok(Err(err)) => outcome.error = Some(err.to_string()),
                    Err(_) => outcome.error = Some("HTTP response timed out".to_owned()),
                }
            }
            Scheme::Http => {
                let mut plain = stream;
                match timeout(
                    remaining,
                    exchange_http_probe(&mut plain, &request, &method_clean),
                )
                .await
                {
                    Ok(Ok((ttfb_ms, code, line))) => {
                        outcome.ttfb_ms = Some(ttfb_ms);
                        outcome.status_code = Some(code);
                        outcome.status_line = Some(line);
                    }
                    Ok(Err(err)) => outcome.error = Some(err.to_string()),
                    Err(_) => outcome.error = Some("HTTP response timed out".to_owned()),
                }
            }
        }
        outcome.total_ms = dur_to_ms(total_started.elapsed());
        outcome
    }

    async fn fetch_single_hop(
        &self,
        url: &ParsedUrl,
        conditional: Option<&CachedResourceMeta>,
        dialer: &dyn OutboundDialer,
    ) -> Result<RawHttpResponse, FetchError> {
        let target = url.to_target_addr();
        let stream: Box<dyn ProxyStream> = dialer.dial_tcp(&target, &[]).await?;
        let request = build_http_request(url, conditional, &self.user_agent)?;
        match url.scheme {
            Scheme::Https => {
                let server_name = server_name_from_host(&url.host)?;
                let connector = TlsConnector::from(self.tls_config.clone());
                let mut tls_stream = connector
                    .connect(server_name, stream)
                    .await
                    .map_err(|err| FetchError::Tls(err.to_string()))?;
                exchange_http(&mut tls_stream, &request, self.max_body_bytes).await
            }
            Scheme::Http => {
                let mut plain = stream;
                exchange_http(&mut plain, &request, self.max_body_bytes).await
            }
        }
    }
}

struct RawHttpResponse {
    status: u16,
    etag: Option<String>,
    last_modified: Option<String>,
    location: Option<String>,
    subscription_userinfo: Option<SubscriptionUserInfo>,
    body: Bytes,
}

fn server_name_from_host(host: &str) -> Result<ServerName<'static>, FetchError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }
    ServerName::try_from(host.to_owned())
        .map_err(|_| FetchError::InvalidUrl(format!("invalid TLS SNI host '{host}'")))
}

fn dur_to_ms(dur: Duration) -> u64 {
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn build_probe_http_request(
    url: &ParsedUrl,
    method: &str,
    user_agent: &str,
) -> Result<Vec<u8>, FetchError> {
    validate_header_value(user_agent, "User-Agent")?;
    let mut req = String::with_capacity(256);
    req.push_str(method);
    req.push(' ');
    req.push_str(&url.path_and_query);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(&url.host_header());
    req.push_str("\r\nUser-Agent: ");
    req.push_str(user_agent);
    req.push_str("\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
    Ok(req.into_bytes())
}

async fn exchange_http_probe<S>(
    stream: &mut S,
    request: &[u8],
    method: &str,
) -> Result<(u64, u16, String), FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req_started = Instant::now();
    stream.write_all(request).await?;
    stream.flush().await?;

    let mut read_buf = BytesMut::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut ttfb_ms: Option<u64> = None;
    let header_end = loop {
        if let Some(pos) = find_subslice(&read_buf, b"\r\n\r\n") {
            let end = pos + 4;
            if end > MAX_HEADER_BYTES {
                return Err(FetchError::InvalidResponse(
                    "HTTP response headers exceeded 64 KiB limit".into(),
                ));
            }
            break end;
        }
        if read_buf.len() >= MAX_HEADER_BYTES {
            return Err(FetchError::InvalidResponse(
                "HTTP response headers exceeded 64 KiB limit".into(),
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(FetchError::InvalidResponse(
                "unexpected EOF while reading HTTP response headers".into(),
            ));
        }
        if ttfb_ms.is_none() {
            ttfb_ms = Some(dur_to_ms(req_started.elapsed()));
        }
        read_buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = read_buf.split_to(header_end);
    let header_text = std::str::from_utf8(&header_bytes).map_err(|_| {
        FetchError::InvalidResponse("HTTP response headers are not valid UTF-8".into())
    })?;
    let status_line_raw = header_text
        .split("\r\n")
        .next()
        .ok_or_else(|| FetchError::InvalidResponse("missing HTTP status line".into()))?;
    let status_code = parse_status_line(status_line_raw)?;
    let status_line = sanitize_untrusted_text(status_line_raw, 256);

    // For GET probes, drain and discard up to 64 KiB of body cleanly without persisting payload.
    if method == "GET" {
        let mut drained = read_buf.len();
        let mut sink = [0u8; 4096];
        while drained < MAX_HTTP_PROBE_DRAIN_BYTES {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    }

    Ok((
        ttfb_ms.unwrap_or_else(|| dur_to_ms(req_started.elapsed())),
        status_code,
        status_line,
    ))
}

fn build_http_request(
    url: &ParsedUrl,
    conditional: Option<&CachedResourceMeta>,
    user_agent: &str,
) -> Result<Vec<u8>, FetchError> {
    validate_header_value(user_agent, "User-Agent")?;
    let mut req = String::with_capacity(256);
    req.push_str("GET ");
    req.push_str(&url.path_and_query);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(&url.host_header());
    req.push_str("\r\nUser-Agent: ");
    req.push_str(user_agent);
    req.push_str("\r\nAccept-Encoding: identity\r\nConnection: close\r\n");

    if let Some(meta) = conditional {
        if let Some(etag) = &meta.etag {
            validate_header_value(etag, "If-None-Match")?;
            req.push_str("If-None-Match: ");
            req.push_str(etag);
            req.push_str("\r\n");
        }
        if let Some(last_modified) = &meta.last_modified {
            validate_header_value(last_modified, "If-Modified-Since")?;
            req.push_str("If-Modified-Since: ");
            req.push_str(last_modified);
            req.push_str("\r\n");
        }
    }
    req.push_str("\r\n");
    Ok(req.into_bytes())
}

fn validate_header_value(value: &str, name: &str) -> Result<(), FetchError> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(FetchError::InvalidUrl(format!(
            "header {name} contains forbidden control characters"
        )));
    }
    Ok(())
}

async fn exchange_http<S>(
    stream: &mut S,
    request: &[u8],
    max_body_bytes: usize,
) -> Result<RawHttpResponse, FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request).await?;
    stream.flush().await?;

    let mut read_buf = BytesMut::with_capacity(4096);
    let header_end = read_headers(stream, &mut read_buf).await?;
    let header_bytes = read_buf.split_to(header_end);
    let headers = parse_response_headers(&header_bytes)?;

    // Status 304 and redirects carry no payload we need to store.
    if headers.status != 200 {
        return Ok(RawHttpResponse {
            status: headers.status,
            etag: headers.etag,
            last_modified: headers.last_modified,
            location: headers.location,
            subscription_userinfo: headers.subscription_userinfo,
            body: Bytes::new(),
        });
    }

    let body = if headers.chunked {
        read_chunked_body(stream, &mut read_buf, max_body_bytes).await?
    } else if let Some(content_length) = headers.content_length {
        read_fixed_body(stream, &mut read_buf, content_length, max_body_bytes).await?
    } else {
        read_eof_body(stream, &mut read_buf, max_body_bytes).await?
    };

    Ok(RawHttpResponse {
        status: headers.status,
        etag: headers.etag,
        last_modified: headers.last_modified,
        location: headers.location,
        subscription_userinfo: headers.subscription_userinfo,
        body,
    })
}

async fn read_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<usize, FetchError> {
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = find_subslice(buf, b"\r\n\r\n") {
            let header_end = pos + 4;
            if header_end > MAX_HEADER_BYTES {
                return Err(FetchError::InvalidResponse(
                    "HTTP response headers exceeded 64 KiB limit".into(),
                ));
            }
            return Ok(header_end);
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(FetchError::InvalidResponse(
                "HTTP response headers exceeded 64 KiB limit".into(),
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(FetchError::InvalidResponse(
                "unexpected EOF while reading HTTP response headers".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

struct ParsedHeaders {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    etag: Option<String>,
    last_modified: Option<String>,
    location: Option<String>,
    subscription_userinfo: Option<SubscriptionUserInfo>,
}

fn parse_response_headers(raw: &[u8]) -> Result<ParsedHeaders, FetchError> {
    let header_text = std::str::from_utf8(raw).map_err(|_| {
        FetchError::InvalidResponse("HTTP response headers are not valid UTF-8".into())
    })?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| FetchError::InvalidResponse("missing HTTP status line".into()))?;
    let status = parse_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut etag = None;
    let mut last_modified = None;
    let mut location = None;
    let mut subscription_userinfo = None;
    let mut count = 0usize;

    for line in lines {
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADER_LINES {
            return Err(FetchError::InvalidResponse(
                "HTTP response exceeded header line limit".into(),
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(FetchError::InvalidResponse(format!(
                "malformed HTTP header line '{line}'"
            )));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            // Require strictly ASCII digits so signed literals like "+5" are rejected.
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FetchError::InvalidResponse(format!(
                    "invalid Content-Length '{value}'"
                )));
            }
            let parsed: usize = value.parse().map_err(|_| {
                FetchError::InvalidResponse(format!("invalid Content-Length '{value}'"))
            })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(FetchError::InvalidResponse(
                    "conflicting Content-Length headers".into(),
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // Only a single "chunked" transfer coding is supported; reject stacked or unknown
            // codings (e.g. gzip, chunked) rather than silently returning corrupted payloads.
            let tokens: Vec<&str> = value.split(',').map(str::trim).collect();
            if chunked || tokens.len() != 1 || !tokens[0].eq_ignore_ascii_case("chunked") {
                return Err(FetchError::InvalidResponse(format!(
                    "unsupported Transfer-Encoding '{value}'"
                )));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("etag") {
            etag = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("last-modified") {
            last_modified = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("subscription-userinfo") {
            subscription_userinfo = parse_subscription_userinfo(value);
        }
    }

    // RFC 9112 Section 6.3: reject ambiguous responses carrying both framing headers.
    if chunked && content_length.is_some() {
        return Err(FetchError::InvalidResponse(
            "HTTP response carries both Transfer-Encoding and Content-Length".into(),
        ));
    }

    Ok(ParsedHeaders {
        status,
        content_length,
        chunked,
        etag,
        last_modified,
        location,
        subscription_userinfo,
    })
}

fn sanitize_untrusted_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > max_bytes {
            break;
        }
        out.push(safe);
    }
    out.trim().to_owned()
}

fn parse_status_line(line: &str) -> Result<u16, FetchError> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| FetchError::InvalidResponse("empty status line".into()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(FetchError::InvalidResponse(format!(
            "unsupported HTTP version '{}'",
            sanitize_untrusted_text(version, 64)
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| FetchError::InvalidResponse("missing HTTP status code".into()))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FetchError::InvalidResponse(format!(
            "invalid HTTP status code '{}'",
            sanitize_untrusted_text(code_str, 64)
        )));
    }
    code_str.parse::<u16>().map_err(|_| {
        FetchError::InvalidResponse(format!(
            "invalid HTTP status code '{}'",
            sanitize_untrusted_text(code_str, 64)
        ))
    })
}

async fn read_fixed_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    content_length: usize,
    max_body_bytes: usize,
) -> Result<Bytes, FetchError> {
    if content_length > max_body_bytes {
        return Err(FetchError::BodyTooLarge {
            limit: max_body_bytes,
        });
    }
    let mut out = BytesMut::with_capacity(content_length.min(64 * 1024));
    let from_buf = buf.len().min(content_length);
    out.extend_from_slice(&buf.split_to(from_buf));
    let mut chunk = [0u8; 8192];
    while out.len() < content_length {
        let remaining = content_length - out.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).await?;
        if n == 0 {
            return Err(FetchError::InvalidResponse(
                "unexpected EOF before Content-Length bytes received".into(),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out.freeze())
}

async fn read_eof_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    max_body_bytes: usize,
) -> Result<Bytes, FetchError> {
    if buf.len() > max_body_bytes {
        return Err(FetchError::BodyTooLarge {
            limit: max_body_bytes,
        });
    }
    let mut out = buf.split();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(out.freeze());
        }
        if out.len().saturating_add(n) > max_body_bytes {
            return Err(FetchError::BodyTooLarge {
                limit: max_body_bytes,
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    max_body_bytes: usize,
) -> Result<Bytes, FetchError> {
    let mut out = BytesMut::new();
    loop {
        let size_line = read_crlf_line(stream, buf, MAX_CHUNK_LINE_BYTES).await?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        // Cap hex length to 16 digits so malformed chunk sizes cannot overflow u64 or usize.
        if size_hex.is_empty()
            || size_hex.len() > 16
            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(FetchError::InvalidResponse(format!(
                "invalid chunk size '{size_hex}'"
            )));
        }
        let chunk_len_u64 = u64::from_str_radix(size_hex, 16).map_err(|_| {
            FetchError::InvalidResponse(format!("chunk size overflow '{size_hex}'"))
        })?;
        let chunk_len = usize::try_from(chunk_len_u64).map_err(|_| FetchError::BodyTooLarge {
            limit: max_body_bytes,
        })?;
        if chunk_len == 0 {
            consume_chunk_trailers(stream, buf).await?;
            return Ok(out.freeze());
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(FetchError::BodyTooLarge {
                limit: max_body_bytes,
            });
        }
        read_exact_into(stream, buf, &mut out, chunk_len).await?;
        let crlf = read_exact_bytes(stream, buf, 2).await?;
        if crlf != b"\r\n" {
            return Err(FetchError::InvalidResponse(
                "missing CRLF after chunk payload".into(),
            ));
        }
    }
}

async fn consume_chunk_trailers<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<(), FetchError> {
    let mut consumed = 0usize;
    loop {
        let line = read_crlf_line(stream, buf, MAX_TRAILER_BYTES).await?;
        if line.is_empty() {
            return Ok(());
        }
        consumed = consumed.saturating_add(line.len() + 2);
        if consumed > MAX_TRAILER_BYTES {
            return Err(FetchError::InvalidResponse(
                "chunked trailer section exceeded 16 KiB limit".into(),
            ));
        }
    }
}

async fn read_crlf_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    max_len: usize,
) -> Result<String, FetchError> {
    let mut scratch = [0u8; 1024];
    loop {
        if let Some(pos) = find_subslice(buf, b"\r\n") {
            if pos > max_len {
                return Err(FetchError::InvalidResponse(
                    "chunk framing line exceeded length bound".into(),
                ));
            }
            let line_bytes = buf.split_to(pos);
            let _ = buf.split_to(2);
            let line = std::str::from_utf8(&line_bytes).map_err(|_| {
                FetchError::InvalidResponse("chunk framing line is not valid UTF-8".into())
            })?;
            return Ok(line.to_owned());
        }
        if buf.len() > max_len {
            return Err(FetchError::InvalidResponse(
                "chunk framing line exceeded length bound".into(),
            ));
        }
        let n = stream.read(&mut scratch).await?;
        if n == 0 {
            return Err(FetchError::InvalidResponse(
                "unexpected EOF inside chunked response".into(),
            ));
        }
        buf.extend_from_slice(&scratch[..n]);
    }
}

async fn read_exact_into<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    out: &mut BytesMut,
    mut remaining: usize,
) -> Result<(), FetchError> {
    if !buf.is_empty() {
        let take = buf.len().min(remaining);
        out.extend_from_slice(&buf.split_to(take));
        remaining -= take;
    }
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        let n = stream.read(&mut scratch[..to_read]).await?;
        if n == 0 {
            return Err(FetchError::InvalidResponse(
                "unexpected EOF inside chunk payload".into(),
            ));
        }
        out.extend_from_slice(&scratch[..n]);
        remaining -= n;
    }
    Ok(())
}

async fn read_exact_bytes<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut BytesMut,
    len: usize,
) -> Result<Vec<u8>, FetchError> {
    let mut out = BytesMut::with_capacity(len);
    read_exact_into(stream, buf, &mut out, len).await?;
    Ok(out.to_vec())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
