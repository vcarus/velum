//! Error types returned by policy-routed resource fetching and atomic disk caching (V001).

use std::fmt;
use std::io;

use velum_core_types::DialError;

/// Failure encountered while parsing a resource URL, fetching over a policy dialer, or reading and
/// writing the disk cache.
#[derive(Debug)]
pub enum FetchError {
    /// Target or redirect URL is syntactically invalid or uses an unsupported scheme.
    InvalidUrl(String),
    /// Cleartext `http://` was requested without explicit loopback-only opt-in.
    HttpNotAllowed(String),
    /// Server attempted an `https://` to `http://` redirect downgrade, which is rejected.
    SchemeDowngrade {
        /// Original `https://` URL.
        from: String,
        /// Rejected `http://` redirect target.
        to: String,
    },
    /// Redirect chain exceeded the configured hop ceiling.
    TooManyRedirects {
        /// Configured maximum redirect hops.
        limit: usize,
    },
    /// Outbound dialer failed to open a TCP tunnel to the resource host.
    Dial(DialError),
    /// TLS configuration or handshake failed.
    Tls(String),
    /// Underlying stream or filesystem I/O failed.
    Io(io::Error),
    /// Request exceeded the configured wall-clock timeout.
    Timeout,
    /// Server returned malformed HTTP/1.1 framing, status line, headers, or chunk encoding.
    InvalidResponse(String),
    /// Response payload exceeded the configured `max_body_bytes` ceiling.
    BodyTooLarge {
        /// Configured byte ceiling.
        limit: usize,
    },
    /// Server returned an unexpected non-200/non-304 HTTP status code.
    HttpStatus(u16),
    /// Cache key contains disallowed path-traversal or control characters.
    InvalidCacheKey(String),
    /// Cached payload on disk does not match its metadata sidecar.
    CacheCorrupt(String),
    /// Metadata JSON serialization or deserialization failed.
    Json(serde_json::Error),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::HttpNotAllowed(url) => write!(f, "cleartext HTTP is not allowed for {url}"),
            Self::SchemeDowngrade { from, to } => {
                write!(
                    f,
                    "rejected HTTPS-to-HTTP redirect downgrade from {from} to {to}"
                )
            }
            Self::TooManyRedirects { limit } => {
                write!(f, "redirect chain exceeded limit of {limit} hops")
            }
            Self::Dial(err) => write!(f, "outbound dial failed: {err}"),
            Self::Tls(msg) => write!(f, "TLS error: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Timeout => write!(f, "resource fetch timed out"),
            Self::InvalidResponse(msg) => write!(f, "malformed HTTP response: {msg}"),
            Self::BodyTooLarge { limit } => {
                write!(f, "response body exceeded limit of {limit} bytes")
            }
            Self::HttpStatus(code) => write!(f, "unexpected HTTP status {code}"),
            Self::InvalidCacheKey(key) => write!(f, "invalid cache key: {key}"),
            Self::CacheCorrupt(msg) => write!(f, "corrupt cache entry: {msg}"),
            Self::Json(err) => write!(f, "cache metadata JSON error: {err}"),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dial(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::InvalidUrl(_)
            | Self::HttpNotAllowed(_)
            | Self::SchemeDowngrade { .. }
            | Self::TooManyRedirects { .. }
            | Self::Tls(_)
            | Self::Timeout
            | Self::InvalidResponse(_)
            | Self::BodyTooLarge { .. }
            | Self::HttpStatus(_)
            | Self::InvalidCacheKey(_)
            | Self::CacheCorrupt(_) => None,
        }
    }
}

impl From<DialError> for FetchError {
    fn from(err: DialError) -> Self {
        Self::Dial(err)
    }
}

impl From<io::Error> for FetchError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for FetchError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}
