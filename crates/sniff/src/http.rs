//! HTTP/1.x request `Host` header extraction for real-IP flow domain recovery (V001).

use velum_core_types::DomainSource;

use crate::{SniffVerdict, normalize_domain};

const HTTP_METHODS: [&[u8]; 8] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

/// Sniffs an HTTP/1.x request prefix in `buf` for a valid non-IP `Host` header.
///
/// Rejects non-HTTP prefixes immediately so server-speaks-first protocols (SSH, SMTP) or binary
/// streams never stall waiting for `MAX_SNIFF_BYTES`.
pub(crate) fn sniff_http_tcp(buf: &[u8]) -> SniffVerdict {
    if buf.is_empty() {
        return SniffVerdict::NeedMore;
    }

    let mut matched_full_method = false;
    let mut matched_partial_method = false;
    for method in HTTP_METHODS {
        if buf.starts_with(method) {
            matched_full_method = true;
            break;
        }
        if buf.len() < method.len() && method.starts_with(buf) {
            matched_partial_method = true;
        }
    }
    if !matched_full_method {
        return if matched_partial_method {
            SniffVerdict::NeedMore
        } else {
            SniffVerdict::NoMatch
        };
    }

    // Parse the request line up to the first CRLF.
    let Some(req_line_end) = find_crlf(buf, 0) else {
        // Reject embedded control bytes before CRLF so binary data fails fast.
        return if is_valid_request_line_prefix(buf) {
            SniffVerdict::NeedMore
        } else {
            SniffVerdict::NoMatch
        };
    };

    let req_line = &buf[..req_line_end];
    if !is_valid_http1_request_line(req_line) {
        return SniffVerdict::NoMatch;
    }

    let mut pos = req_line_end + 2;
    while let Some(line_end) = find_crlf(buf, pos) {
        let line = &buf[pos..line_end];
        if line.is_empty() {
            // Reached the blank line terminating HTTP headers without seeing a valid Host header.
            return SniffVerdict::NoMatch;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"host") {
                return parse_host_header(&line[colon + 1..]);
            }
        }
        pos = line_end + 2;
    }

    SniffVerdict::NeedMore
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    let slice = buf.get(start..)?;
    slice
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|rel| start + rel)
}

fn is_valid_request_line_prefix(bytes: &[u8]) -> bool {
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\r' {
            // Only a trailing CR waiting for LF is valid in an incomplete request line.
            return idx + 1 == bytes.len();
        }
        if b < 0x20 || b == 0x7f {
            return false;
        }
    }
    true
}

fn is_valid_http1_request_line(line: &[u8]) -> bool {
    if !line.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        return false;
    }
    let Some(first_sp) = line.iter().position(|&b| b == b' ') else {
        return false;
    };
    let rest = &line[first_sp + 1..];
    let Some(last_sp) = rest.iter().rposition(|&b| b == b' ') else {
        return false;
    };
    if last_sp == 0 {
        return false;
    }
    let version = &rest[last_sp + 1..];
    version == b"HTTP/1.1" || version == b"HTTP/1.0"
}

fn parse_host_header(raw_value: &[u8]) -> SniffVerdict {
    let Ok(text) = std::str::from_utf8(raw_value) else {
        return SniffVerdict::NoMatch;
    };
    let trimmed = text.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() || trimmed.starts_with('[') {
        // Bracketed values are IPv6 literals per RFC 3986 and never yield a domain name.
        return SniffVerdict::NoMatch;
    }

    let host = match trimmed.split_once(':') {
        Some((host_part, port_part)) => {
            if port_part.is_empty() || port_part.parse::<u16>().is_err() {
                return SniffVerdict::NoMatch;
            }
            host_part
        }
        None => trimmed,
    };

    match normalize_domain(host) {
        Some(domain) => SniffVerdict::Matched {
            domain,
            source: DomainSource::SniffHttpHost,
        },
        None => SniffVerdict::NoMatch,
    }
}
