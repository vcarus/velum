//! Minimal strict HTTP/HTTPS URL parser and redirect resolver with downgrade protection (V001).

use std::net::{IpAddr, Ipv6Addr};

use velum_core_types::{TargetAddr, TargetHost};

use crate::FetchError;

/// Transport scheme accepted by the resource fetcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Encrypted HTTP over TLS (`https://`).
    Https,
    /// Cleartext HTTP (`http://`), restricted to loopback fixtures when explicitly enabled.
    Http,
}

impl Scheme {
    /// Default TCP port for this scheme.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }

    /// Lowercase scheme name without `://`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

/// Validated URL components used for dialing, TLS SNI, and HTTP/1.1 request framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Parsed URL scheme.
    pub scheme: Scheme,
    /// Host string without IPv6 brackets (domain name or canonical IP literal).
    pub host: String,
    /// Target TCP port.
    pub port: u16,
    /// Request target starting with `/` (including optional `?query`, excluding `#fragment`).
    pub path_and_query: String,
}

impl ParsedUrl {
    /// Parses an absolute `https://` or `http://` URL, rejecting control characters, userinfo,
    /// empty hosts, and invalid ports so header injection is impossible.
    pub fn parse(raw: &str) -> Result<Self, FetchError> {
        let trimmed = raw.trim();
        if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(FetchError::InvalidUrl(
                "URL contains whitespace or control characters".into(),
            ));
        }
        // Strip any client-side fragment before parsing authority and path.
        let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
        let (scheme, rest) = if let Some(after) = strip_ascii_prefix(without_fragment, "https://") {
            (Scheme::Https, after)
        } else if let Some(after) = strip_ascii_prefix(without_fragment, "http://") {
            (Scheme::Http, after)
        } else {
            return Err(FetchError::InvalidUrl(format!(
                "unsupported or missing scheme in {}",
                redact_fetch_url(trimmed)
            )));
        };

        let (authority, path_and_query) = split_authority_and_path(rest);
        if authority.is_empty() {
            return Err(FetchError::InvalidUrl("URL authority is empty".into()));
        }
        if authority.contains('@') {
            return Err(FetchError::InvalidUrl(
                "embedded URL userinfo is not supported".into(),
            ));
        }

        let (host, port) = parse_authority(authority, scheme.default_port())?;
        Ok(Self {
            scheme,
            host,
            port,
            path_and_query,
        })
    }

    /// Resolves an HTTP `Location` header value against `self`, rejecting any `https://` to
    /// `http://` scheme downgrade.
    pub fn resolve_redirect(&self, location: &str) -> Result<Self, FetchError> {
        let loc = location.trim();
        if loc.is_empty() {
            return Err(FetchError::InvalidUrl("empty redirect Location".into()));
        }
        let next = if loc.contains("://") {
            Self::parse(loc)?
        } else if let Some(schemeless) = loc.strip_prefix("//") {
            Self::parse(&format!("{}://{schemeless}", self.scheme.as_str()))?
        } else if loc.starts_with('/') {
            let mut next = self.clone();
            let clean = loc.split('#').next().unwrap_or(loc);
            if clean.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(FetchError::InvalidUrl(
                    "redirect path contains control characters".into(),
                ));
            }
            next.path_and_query = clean.to_owned();
            next
        } else {
            // Resolve a path relative to the current directory segment.
            let clean = loc.split('#').next().unwrap_or(loc);
            if clean.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(FetchError::InvalidUrl(
                    "redirect path contains control characters".into(),
                ));
            }
            let base_path = self.path_and_query.split('?').next().unwrap_or("/");
            let dir = match base_path.rfind('/') {
                Some(idx) => &base_path[..=idx],
                None => "/",
            };
            let mut next = self.clone();
            next.path_and_query = format!("{dir}{clean}");
            next
        };

        if self.scheme == Scheme::Https && next.scheme == Scheme::Http {
            return Err(FetchError::SchemeDowngrade {
                from: self.redacted_url_string(),
                to: next.redacted_url_string(),
            });
        }
        Ok(next)
    }

    /// Returns `true` when `self.host` is a loopback IP (`127.0.0.0/8`, `::1`) or `localhost`.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        if self.host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Formats the HTTP/1.1 `Host` header value, bracketing IPv6 literals and omitting default
    /// scheme ports.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host_part = if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host_part
        } else {
            format!("{host_part}:{}", self.port)
        }
    }

    /// Converts the parsed host and port into a canonical [`TargetAddr`] for
    /// [`velum_core_types::OutboundDialer`].
    #[must_use]
    pub fn to_target_addr(&self) -> TargetAddr {
        let host = match self.host.parse::<IpAddr>() {
            Ok(ip) => TargetHost::from_ip(ip),
            Err(_) => TargetHost::from_domain(self.host.as_str()),
        };
        TargetAddr::new(host, self.port)
    }

    /// Reconstructs the normalized URL string.
    #[must_use]
    pub fn as_url_string(&self) -> String {
        format!(
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_header(),
            self.path_and_query
        )
    }

    /// Formats a secret-scrubbed URL (`scheme://host[:port]/[REDACTED]`) safe for logs and errors
    /// (V001).
    #[must_use]
    pub fn redacted_url_string(&self) -> String {
        format!(
            "{}://{}/[REDACTED]",
            self.scheme.as_str(),
            self.host_header()
        )
    }
}

/// Redacts sensitive path, query, fragment, and userinfo tokens from a raw URL string for error
/// messages and logs (V001).
#[must_use]
pub(crate) fn redact_fetch_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return "[REDACTED_URL]".to_owned();
    };
    let scheme = &trimmed[..scheme_pos + 3];
    let after_scheme = &trimmed[scheme_pos + 3..];
    let authority = after_scheme
        .find(['/', '?', '#'])
        .map_or(after_scheme, |idx| &after_scheme[..idx]);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.is_empty() {
        return "[REDACTED_URL]".to_owned();
    }
    format!("{scheme}{host}/[REDACTED]")
}

fn strip_ascii_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &input[prefix.len()..])
}

fn split_authority_and_path(rest: &str) -> (&str, String) {
    let slash_idx = rest.find('/');
    let query_idx = rest.find('?');
    let split_idx = match (slash_idx, query_idx) {
        (Some(s), Some(q)) => Some(s.min(q)),
        (Some(s), None) => Some(s),
        (None, Some(q)) => Some(q),
        (None, None) => None,
    };
    match split_idx {
        None => (rest, "/".to_owned()),
        Some(idx) => {
            let (authority, tail) = rest.split_at(idx);
            let path = if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            };
            (authority, path)
        }
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), FetchError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(FetchError::InvalidUrl(
                "unclosed IPv6 bracket in authority".into(),
            ));
        };
        let ip_str = &after_open[..close_idx];
        let v6: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| FetchError::InvalidUrl(format!("invalid IPv6 literal [{ip_str}]")))?;
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(FetchError::InvalidUrl(
                "unexpected characters after IPv6 authority".into(),
            ));
        };
        return Ok((v6.to_string(), port));
    }

    let (host_raw, port) = match authority.rfind(':') {
        Some(colon) => {
            let host_part = &authority[..colon];
            let port_part = &authority[colon + 1..];
            if host_part.contains(':') {
                return Err(FetchError::InvalidUrl(
                    "unbracketed IPv6 literal in URL authority".into(),
                ));
            }
            (host_part, parse_port(port_part)?)
        }
        None => (authority, default_port),
    };
    if host_raw.is_empty() {
        return Err(FetchError::InvalidUrl("URL host is empty".into()));
    }
    Ok((host_raw.to_ascii_lowercase(), port))
}

fn parse_port(port_str: &str) -> Result<u16, FetchError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| FetchError::InvalidUrl(format!("invalid port '{port_str}'")))?;
    if port == 0 {
        return Err(FetchError::InvalidUrl("port 0 is not valid".into()));
    }
    Ok(port)
}
