//! TLS ClientHello record reassembly and `server_name` (SNI) extraction (RFC 6066, RFC 8446).

use velum_core_types::DomainSource;

use crate::{MAX_SNIFF_BYTES, SniffVerdict, normalize_domain};

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
const TLS_MIN_CLIENT_HELLO_BODY: usize = 38;

/// Reassembles one or more TLS handshake records from `buf` and extracts the ClientHello SNI.
///
/// Multi-record ClientHellos (such as PQC `X25519MLKEM768` key shares spanning several TCP segments
/// or TLS records up to `MAX_SNIFF_BYTES`) are concatenated before parsing so SNI is recovered as
/// soon as contiguous bytes cover the `server_name` extension.
pub(crate) fn sniff_tls_tcp(buf: &[u8]) -> SniffVerdict {
    if buf.is_empty() {
        return SniffVerdict::NeedMore;
    }
    if buf[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return SniffVerdict::NoMatch;
    }

    let mut pos = 0usize;
    let mut handshake = Vec::new();
    let mut first_record = true;
    let mut saw_non_handshake_trailing = false;

    while pos < buf.len() && handshake.len() < MAX_SNIFF_BYTES {
        let remaining = buf.len() - pos;
        if remaining < TLS_RECORD_HEADER_LEN {
            // Validate partial header bytes eagerly on record 1; on trailing records keep prefix.
            if first_record {
                if buf[pos] != TLS_CONTENT_TYPE_HANDSHAKE {
                    return SniffVerdict::NoMatch;
                }
                if remaining >= 2 && buf[pos + 1] != 0x03 {
                    return SniffVerdict::NoMatch;
                }
                if remaining >= 3 && buf[pos + 2] > 0x04 {
                    return SniffVerdict::NoMatch;
                }
            }
            break;
        }

        let content_type = buf[pos];
        if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
            if first_record {
                return SniffVerdict::NoMatch;
            }
            // Coalesced ChangeCipherSpec (0x14) or TLS 1.3 0-RTT ApplicationData (0x17) ends
            // ClientHello handshake records without discarding already-buffered handshake bytes.
            saw_non_handshake_trailing = true;
            break;
        }
        let legacy_version = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
        if !(0x0300..=0x0304).contains(&legacy_version) {
            if first_record {
                return SniffVerdict::NoMatch;
            }
            saw_non_handshake_trailing = true;
            break;
        }
        let record_len = usize::from(u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]));
        if record_len == 0 || record_len > TLS_MAX_PLAINTEXT_RECORD {
            if first_record {
                return SniffVerdict::NoMatch;
            }
            saw_non_handshake_trailing = true;
            break;
        }

        pos += TLS_RECORD_HEADER_LEN;
        let available = (buf.len() - pos).min(record_len);
        let budget = MAX_SNIFF_BYTES - handshake.len();
        let take = available.min(budget);

        if first_record {
            // Fast path: evaluate the first record in place so single-record ClientHellos
            // (including those coalesced with ChangeCipherSpec or 0-RTT data) need no allocation.
            let verdict = parse_client_hello_sni(&buf[pos..pos + take], DomainSource::SniffTlsSni);
            if !matches!(verdict, SniffVerdict::NeedMore) || available < record_len {
                return verdict;
            }
            handshake.extend_from_slice(&buf[pos..pos + take]);
            first_record = false;
            pos += record_len;
            continue;
        }

        handshake.extend_from_slice(&buf[pos..pos + take]);
        let verdict = parse_client_hello_sni(&handshake, DomainSource::SniffTlsSni);
        if !matches!(verdict, SniffVerdict::NeedMore) {
            return verdict;
        }
        if available < record_len {
            break;
        }
        pos += record_len;
    }

    if handshake.is_empty() {
        return SniffVerdict::NeedMore;
    }
    match parse_client_hello_sni(&handshake, DomainSource::SniffTlsSni) {
        SniffVerdict::NeedMore if saw_non_handshake_trailing => SniffVerdict::NoMatch,
        other => other,
    }
}

/// Parses a contiguous TLS Handshake stream beginning at offset 0 for ClientHello `server_name`.
///
/// Used by both TCP TLS record reassembly and QUIC Initial `CRYPTO` stream reassembly. Returns
/// [`SniffVerdict::NeedMore`] when `hs` is a valid truncated prefix of a ClientHello whose SNI
/// extension has not yet arrived.
pub(crate) fn parse_client_hello_sni(hs: &[u8], source: DomainSource) -> SniffVerdict {
    if hs.is_empty() {
        return SniffVerdict::NeedMore;
    }
    if hs[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return SniffVerdict::NoMatch;
    }
    if hs.len() < 4 {
        return SniffVerdict::NeedMore;
    }

    let body_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    if body_len < TLS_MIN_CLIENT_HELLO_BODY {
        return SniffVerdict::NoMatch;
    }

    let body = &hs[4..hs.len().min(4usize.saturating_add(body_len))];
    let mut pos = 0usize;

    // Legacy client version (2 bytes): SSL 3.0 through TLS 1.3 legacy field (0x0300..=0x0304).
    let Some(ver_bytes) = read_slice(body, body_len, &mut pos, 2) else {
        return truncate_or_malformed(pos, 2, body_len);
    };
    let client_version = u16::from_be_bytes([ver_bytes[0], ver_bytes[1]]);
    if !(0x0300..=0x0304).contains(&client_version) {
        return SniffVerdict::NoMatch;
    }

    // Random (32 bytes).
    if let Some(verdict) = skip_bytes(body, body_len, &mut pos, 32) {
        return verdict;
    }

    // Legacy session ID (1-byte length <= 32).
    let Some(sid_len_slice) = read_slice(body, body_len, &mut pos, 1) else {
        return truncate_or_malformed(pos, 1, body_len);
    };
    let sid_len = usize::from(sid_len_slice[0]);
    if sid_len > 32 {
        return SniffVerdict::NoMatch;
    }
    if let Some(verdict) = skip_bytes(body, body_len, &mut pos, sid_len) {
        return verdict;
    }

    // Cipher suites (2-byte even non-zero length).
    let Some(cs_len_slice) = read_slice(body, body_len, &mut pos, 2) else {
        return truncate_or_malformed(pos, 2, body_len);
    };
    let cs_len = usize::from(u16::from_be_bytes([cs_len_slice[0], cs_len_slice[1]]));
    if cs_len < 2 || cs_len % 2 != 0 {
        return SniffVerdict::NoMatch;
    }
    if let Some(verdict) = skip_bytes(body, body_len, &mut pos, cs_len) {
        return verdict;
    }

    // Compression methods (1-byte non-zero length).
    let Some(comp_len_slice) = read_slice(body, body_len, &mut pos, 1) else {
        return truncate_or_malformed(pos, 1, body_len);
    };
    let comp_len = usize::from(comp_len_slice[0]);
    if comp_len == 0 {
        return SniffVerdict::NoMatch;
    }
    if let Some(verdict) = skip_bytes(body, body_len, &mut pos, comp_len) {
        return verdict;
    }

    // Extensions are optional in older ClientHellos; exact end of body means no SNI is present.
    if pos == body_len {
        return SniffVerdict::NoMatch;
    }
    let Some(ext_total_slice) = read_slice(body, body_len, &mut pos, 2) else {
        return truncate_or_malformed(pos, 2, body_len);
    };
    let ext_total_len = usize::from(u16::from_be_bytes([ext_total_slice[0], ext_total_slice[1]]));
    let Some(ext_end) = pos.checked_add(ext_total_len) else {
        return SniffVerdict::NoMatch;
    };
    if ext_end > body_len {
        return SniffVerdict::NoMatch;
    }

    while pos < ext_end {
        let Some(ext_hdr) = read_slice(body, ext_end, &mut pos, 4) else {
            return truncate_or_malformed(pos, 4, ext_end);
        };
        let ext_type = u16::from_be_bytes([ext_hdr[0], ext_hdr[1]]);
        let ext_len = usize::from(u16::from_be_bytes([ext_hdr[2], ext_hdr[3]]));
        let Some(next_pos) = pos.checked_add(ext_len) else {
            return SniffVerdict::NoMatch;
        };
        if next_pos > ext_end {
            return SniffVerdict::NoMatch;
        }
        if next_pos > body.len() {
            return SniffVerdict::NeedMore;
        }

        if ext_type == TLS_EXT_SERVER_NAME {
            return parse_sni_extension(&body[pos..next_pos], source);
        }
        pos = next_pos;
    }

    SniffVerdict::NoMatch
}

fn read_slice<'a>(body: &'a [u8], limit: usize, pos: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(n)?;
    if end > limit || end > body.len() {
        return None;
    }
    let slice = &body[*pos..end];
    *pos = end;
    Some(slice)
}

fn skip_bytes(body: &[u8], limit: usize, pos: &mut usize, n: usize) -> Option<SniffVerdict> {
    let Some(end) = pos.checked_add(n) else {
        return Some(SniffVerdict::NoMatch);
    };
    if end > limit {
        return Some(SniffVerdict::NoMatch);
    }
    if end > body.len() {
        return Some(SniffVerdict::NeedMore);
    }
    *pos = end;
    None
}

fn truncate_or_malformed(pos: usize, needed: usize, limit: usize) -> SniffVerdict {
    match pos.checked_add(needed) {
        Some(end) if end <= limit => SniffVerdict::NeedMore,
        _ => SniffVerdict::NoMatch,
    }
}

fn parse_sni_extension(ext: &[u8], source: DomainSource) -> SniffVerdict {
    if ext.len() < 2 {
        return SniffVerdict::NoMatch;
    }
    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
    if list_len + 2 != ext.len() {
        return SniffVerdict::NoMatch;
    }

    let mut pos = 2usize;
    while pos < ext.len() {
        if pos + 3 > ext.len() {
            return SniffVerdict::NoMatch;
        }
        let name_type = ext[pos];
        let name_len = usize::from(u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]));
        pos += 3;
        if pos + name_len > ext.len() {
            return SniffVerdict::NoMatch;
        }
        if name_type == TLS_SNI_HOST_NAME {
            let Ok(raw) = std::str::from_utf8(&ext[pos..pos + name_len]) else {
                return SniffVerdict::NoMatch;
            };
            return match normalize_domain(raw) {
                Some(domain) => SniffVerdict::Matched { domain, source },
                None => SniffVerdict::NoMatch,
            };
        }
        pos += name_len;
    }
    SniffVerdict::NoMatch
}
