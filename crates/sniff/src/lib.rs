#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Bounded domain sniffer (`16 KiB` / `100 ms`) recovering TLS ClientHello SNI (including PQC
//! `X25519MLKEM768` multi-segment handshakes), HTTP `Host`, and QUIC v1/v2 Initial SNI (V001).

mod http;
mod quic;
mod tcp;
mod tls;

#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use velum_core_types::DomainSource;

pub use quic::{QuicInitialSniffer, sniff_quic_initial};
pub use tcp::{sniff_tcp_bytes, sniff_tcp_stream};

/// Maximum first-flight bytes buffered while sniffing a real-IP TCP or QUIC flow (V001).
pub const MAX_SNIFF_BYTES: usize = 16 * 1024;

/// Default time budget for bounded TCP stream sniffing before replaying early bytes (V001).
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(100);

/// Maximum UDP datagrams inspected for a single flow's QUIC Initial handshake (V001).
pub const MAX_QUIC_INITIAL_DATAGRAMS: usize = 6;

/// Validated domain name and extraction mechanism recovered by sniffing a flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SniffOutcome {
    /// Lowercase ASCII domain name without a trailing dot.
    pub domain: Arc<str>,
    /// Protocol sniffer stage that extracted `domain`.
    pub source: DomainSource,
}

impl SniffOutcome {
    /// Constructs a [`SniffOutcome`] from an already normalized domain and source.
    #[must_use]
    pub fn new(domain: Arc<str>, source: DomainSource) -> Self {
        Self { domain, source }
    }

    /// Consumes this outcome and returns its `(domain, source)` tuple.
    #[must_use]
    pub fn into_tuple(self) -> (Arc<str>, DomainSource) {
        (self.domain, self.source)
    }
}

/// Incremental verdict returned by TCP and QUIC sniffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffVerdict {
    /// A valid non-IP domain name was recovered.
    Matched {
        /// Normalized lowercase ASCII domain name without a trailing dot.
        domain: Arc<str>,
        /// Protocol stage that extracted the domain.
        source: DomainSource,
    },
    /// Input is a valid prefix of a supported handshake or request and needs additional bytes.
    NeedMore,
    /// Input is not a supported protocol, is malformed, or hit the byte/datagram cap without SNI.
    NoMatch,
}

/// Alias matching TCP stream sniffing callers.
pub type TcpSniffVerdict = SniffVerdict;

impl SniffVerdict {
    /// Extracts the matched [`SniffOutcome`] when this verdict is [`SniffVerdict::Matched`].
    #[must_use]
    pub fn outcome(&self) -> Option<SniffOutcome> {
        match self {
            Self::Matched { domain, source } => {
                Some(SniffOutcome::new(Arc::clone(domain), *source))
            }
            Self::NeedMore | Self::NoMatch => None,
        }
    }

    /// Converts [`SniffVerdict::Matched`] into its `(domain, source)` tuple.
    #[must_use]
    pub fn into_tuple(self) -> Option<(Arc<str>, DomainSource)> {
        match self {
            Self::Matched { domain, source } => Some((domain, source)),
            Self::NeedMore | Self::NoMatch => None,
        }
    }
}

/// Validates and normalizes a sniffed hostname to lowercase ASCII without a trailing dot.
///
/// Rejects empty strings, trailing-dot-only names, IPv4/IPv6 literals, labels longer than 63
/// bytes, names longer than 253 bytes, leading/trailing hyphens inside a label, and non-DNS
/// characters so malformed or IP-literal SNI/Host headers never pollute domain routing rules.
#[must_use]
pub fn normalize_domain(raw: &str) -> Option<Arc<str>> {
    // Strip at most one trailing DNS root dot; reject empty or dot-only names.
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() || stripped.len() > 253 || !stripped.is_ascii() {
        return None;
    }

    // Reject raw IPv4 and IPv6 literals because IP targets must stay on the IP routing path.
    if stripped.parse::<IpAddr>().is_ok() {
        return None;
    }

    // Validate each DNS label according to RFC 1035 / RFC 1123 length and character bounds.
    let mut saw_non_digit_in_last_label = false;
    let mut label_count = 0usize;
    for label in stripped.split('.') {
        label_count += 1;
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return None;
        }
        let mut label_has_non_digit = false;
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return None;
            }
            if !b.is_ascii_digit() {
                label_has_non_digit = true;
            }
        }
        saw_non_digit_in_last_label = label_has_non_digit;
    }

    // Reject all-numeric multi-label names (e.g. non-canonical dotted decimal IPv4 encodings).
    if label_count > 1 && !saw_non_digit_in_last_label {
        return None;
    }

    let lowered = stripped.to_ascii_lowercase();
    Some(Arc::<str>::from(lowered))
}
