//! RFC 5389 / RFC 5780 STUN wire encoding, bounds-checked response parsing, NAT behavior
//! classification, and async `OutboundDialer::dial_udp` probing (V009).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use velum_core_types::{OutboundDialer, PacketBuf, ProxyDatagram, TargetAddr};

/// RFC 5389 Section 6 fixed STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

const STUN_HEADER_LEN: usize = 20;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS_RESPONSE: u16 = 0x0101;

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_CHANGE_REQUEST: u16 = 0x0003;
const ATTR_SOURCE_ADDRESS: u16 = 0x0004;
const ATTR_CHANGED_ADDRESS: u16 = 0x0005;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
const ATTR_OTHER_ADDRESS: u16 = 0x802C;

const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

static FALLBACK_TX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RFC 5780 Section 7.2 `CHANGE-REQUEST` flags instructing a STUN server to reply from an
/// alternate IP address and/or UDP port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunChangeRequest {
    /// Request that the STUN server respond from its alternate IP address.
    pub change_ip: bool,
    /// Request that the STUN server respond from its alternate UDP port.
    pub change_port: bool,
}

/// Wire parsing failure returned by [`parse_stun_binding_response`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunParseError {
    /// Packet is shorter than the 20-byte STUN header or declared message length.
    TooShort,
    /// Header failed RFC 5389 framing checks (top two bits, Binding Success type, 4-byte length
    /// alignment, or magic cookie).
    InvalidHeader,
    /// Response transaction ID does not match the request transaction ID.
    TransactionMismatch,
    /// An attribute TLV was truncated, misaligned, or carried an invalid address family/length.
    MalformedAttribute,
    /// Response carried neither `XOR-MAPPED-ADDRESS` nor `MAPPED-ADDRESS`.
    MissingMappedAddress,
}

impl fmt::Display for StunParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("STUN packet is too short"),
            Self::InvalidHeader => f.write_str("invalid STUN Binding Success Response header"),
            Self::TransactionMismatch => f.write_str("STUN transaction ID mismatch"),
            Self::MalformedAttribute => f.write_str("malformed STUN TLV attribute"),
            Self::MissingMappedAddress => {
                f.write_str("STUN response missing XOR-MAPPED-ADDRESS and MAPPED-ADDRESS")
            }
        }
    }
}

impl std::error::Error for StunParseError {}

/// Decoded address attributes from an RFC 5389 / RFC 5780 STUN Binding Success Response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunBindingResponse {
    /// Public reflexive transport address (`XOR-MAPPED-ADDRESS` preferred over `MAPPED-ADDRESS`).
    pub mapped_addr: SocketAddr,
    /// Alternate server endpoint (`OTHER-ADDRESS` preferred over legacy `CHANGED-ADDRESS`).
    pub other_addr: Option<SocketAddr>,
    /// Server response origin (`RESPONSE-ORIGIN` preferred over legacy `SOURCE-ADDRESS`).
    pub response_origin: Option<SocketAddr>,
}

/// NAT mapping and filtering classification produced by [`classify_stun_nat`] and
/// [`probe_stun_nat`] (V009).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunNatClass {
    /// Reflexive mapped address matches the local socket address directly (no NAT).
    OpenInternet,
    /// Endpoint-Independent Mapping and Endpoint-Independent Filtering (Test II succeeded).
    FullCone,
    /// Endpoint-Independent Mapping with Address-Dependent Filtering (Test III succeeded).
    RestrictedCone,
    /// Endpoint-Independent Mapping with Address- and Port-Dependent Filtering.
    PortRestrictedCone,
    /// Endpoint-Dependent Mapping (different reflexive address across server endpoints).
    Symmetric,
    /// Primary STUN Binding succeeded, but no alternate endpoint or `CHANGE-REQUEST` reply was
    /// available to distinguish cone subtypes.
    UdpReachableConeOrUnknown,
    /// Primary (and optional secondary) UDP STUN Binding requests failed or timed out.
    UdpBlocked,
}

/// Diagnostic outcome returned by [`probe_stun_nat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunProbeOutcome {
    /// Classified NAT behavior.
    pub nat_class: StunNatClass,
    /// Reflexive public UDP address observed by the primary STUN server, if reachable.
    pub mapped_addr: Option<SocketAddr>,
    /// Round-trip latency of the initial STUN Binding exchange in milliseconds, if reachable.
    pub rtt_ms: Option<u64>,
    /// STUN server target string (`host:port`) that answered the initial Binding request.
    pub server_used: String,
    /// Human-readable error detail when UDP probing failed.
    pub error: Option<String>,
}

/// Encodes an RFC 5389 STUN Binding Request (`0x0001`) with an optional 8-byte RFC 5780
/// `CHANGE-REQUEST` (`0x0003`) attribute (V009).
#[must_use]
pub fn build_stun_binding_request(tx_id: [u8; 12], change: Option<StunChangeRequest>) -> Vec<u8> {
    let msg_len: u16 = if change.is_some() { 8 } else { 0 };
    let mut buf = Vec::with_capacity(STUN_HEADER_LEN + usize::from(msg_len));
    buf.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    buf.extend_from_slice(&msg_len.to_be_bytes());
    buf.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    buf.extend_from_slice(&tx_id);
    if let Some(req) = change {
        let mut flags = 0u8;
        if req.change_ip {
            flags |= 0x04;
        }
        if req.change_port {
            flags |= 0x02;
        }
        buf.extend_from_slice(&ATTR_CHANGE_REQUEST.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, flags]);
    }
    buf
}

/// Parses and validates an RFC 5389 / RFC 5780 STUN Binding Success Response (`0x0101`) without
/// heap allocations or formatting so CBMC/Kani verifies totality directly (V009).
pub fn parse_stun_binding_response(
    pkt: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<StunBindingResponse, StunParseError> {
    if pkt.len() < STUN_HEADER_LEN {
        return Err(StunParseError::TooShort);
    }
    // RFC 5389 Section 6: most significant two bits of every STUN message MUST be zero.
    if pkt[0] & 0xC0 != 0 {
        return Err(StunParseError::InvalidHeader);
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != STUN_BINDING_SUCCESS_RESPONSE {
        return Err(StunParseError::InvalidHeader);
    }
    let msg_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if msg_len % 4 != 0 {
        return Err(StunParseError::InvalidHeader);
    }
    let Some(end) = STUN_HEADER_LEN.checked_add(msg_len) else {
        return Err(StunParseError::InvalidHeader);
    };
    if end > pkt.len() {
        return Err(StunParseError::TooShort);
    }
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(StunParseError::InvalidHeader);
    }
    if !tx_id_eq(&pkt[8..20], expected_tx_id) {
        return Err(StunParseError::TransactionMismatch);
    }

    let mut xor_mapped: Option<SocketAddr> = None;
    let mut mapped: Option<SocketAddr> = None;
    let mut other_addr: Option<SocketAddr> = None;
    let mut changed_addr: Option<SocketAddr> = None;
    let mut response_origin: Option<SocketAddr> = None;
    let mut source_addr: Option<SocketAddr> = None;

    let mut offset = STUN_HEADER_LEN;
    while offset < end {
        if offset + 4 > end {
            return Err(StunParseError::MalformedAttribute);
        }
        let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]));
        let val_start = offset + 4;
        let Some(val_end) = val_start.checked_add(attr_len) else {
            return Err(StunParseError::MalformedAttribute);
        };
        if val_end > end {
            return Err(StunParseError::MalformedAttribute);
        }
        let Some(padded_len) = attr_len.checked_add(3).map(|n| n & !3) else {
            return Err(StunParseError::MalformedAttribute);
        };
        let Some(next_offset) = val_start.checked_add(padded_len) else {
            return Err(StunParseError::MalformedAttribute);
        };
        if next_offset > end {
            return Err(StunParseError::MalformedAttribute);
        }

        let value = &pkt[val_start..val_end];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                xor_mapped = Some(parse_xor_socket_addr(value, expected_tx_id)?);
            }
            ATTR_MAPPED_ADDRESS => {
                mapped = Some(parse_plain_socket_addr(value)?);
            }
            ATTR_OTHER_ADDRESS => {
                other_addr = Some(parse_plain_socket_addr(value)?);
            }
            ATTR_CHANGED_ADDRESS => {
                changed_addr = Some(parse_plain_socket_addr(value)?);
            }
            ATTR_RESPONSE_ORIGIN => {
                response_origin = Some(parse_plain_socket_addr(value)?);
            }
            ATTR_SOURCE_ADDRESS => {
                source_addr = Some(parse_plain_socket_addr(value)?);
            }
            _ => {}
        }
        offset = next_offset;
    }

    let mapped_addr = xor_mapped
        .or(mapped)
        .ok_or(StunParseError::MissingMappedAddress)?;

    Ok(StunBindingResponse {
        mapped_addr,
        other_addr: other_addr.or(changed_addr),
        response_origin: response_origin.or(source_addr),
    })
}

fn tx_id_eq(lhs: &[u8], rhs: &[u8; 12]) -> bool {
    let &[a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11] = lhs else {
        return false;
    };
    ((a0 ^ rhs[0])
        | (a1 ^ rhs[1])
        | (a2 ^ rhs[2])
        | (a3 ^ rhs[3])
        | (a4 ^ rhs[4])
        | (a5 ^ rhs[5])
        | (a6 ^ rhs[6])
        | (a7 ^ rhs[7])
        | (a8 ^ rhs[8])
        | (a9 ^ rhs[9])
        | (a10 ^ rhs[10])
        | (a11 ^ rhs[11]))
        == 0
}

fn parse_plain_socket_addr(val: &[u8]) -> Result<SocketAddr, StunParseError> {
    if val.len() < 4 {
        return Err(StunParseError::MalformedAttribute);
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);
    match family {
        FAMILY_IPV4 => {
            if val.len() != 8 {
                return Err(StunParseError::MalformedAttribute);
            }
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        FAMILY_IPV6 => {
            if val.len() != 20 {
                return Err(StunParseError::MalformedAttribute);
            }
            let octets = [
                val[4], val[5], val[6], val[7], val[8], val[9], val[10], val[11], val[12], val[13],
                val[14], val[15], val[16], val[17], val[18], val[19],
            ];
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(StunParseError::MalformedAttribute),
    }
}

fn parse_xor_socket_addr(val: &[u8], tx_id: &[u8; 12]) -> Result<SocketAddr, StunParseError> {
    if val.len() < 4 {
        return Err(StunParseError::MalformedAttribute);
    }
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let family = val[1];
    let port = u16::from_be_bytes([val[2] ^ cookie[0], val[3] ^ cookie[1]]);
    match family {
        FAMILY_IPV4 => {
            if val.len() != 8 {
                return Err(StunParseError::MalformedAttribute);
            }
            let ip = Ipv4Addr::new(
                val[4] ^ cookie[0],
                val[5] ^ cookie[1],
                val[6] ^ cookie[2],
                val[7] ^ cookie[3],
            );
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        FAMILY_IPV6 => {
            if val.len() != 20 {
                return Err(StunParseError::MalformedAttribute);
            }
            let octets = [
                val[4] ^ cookie[0],
                val[5] ^ cookie[1],
                val[6] ^ cookie[2],
                val[7] ^ cookie[3],
                val[8] ^ tx_id[0],
                val[9] ^ tx_id[1],
                val[10] ^ tx_id[2],
                val[11] ^ tx_id[3],
                val[12] ^ tx_id[4],
                val[13] ^ tx_id[5],
                val[14] ^ tx_id[6],
                val[15] ^ tx_id[7],
                val[16] ^ tx_id[8],
                val[17] ^ tx_id[9],
                val[18] ^ tx_id[10],
                val[19] ^ tx_id[11],
            ];
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(StunParseError::MalformedAttribute),
    }
}

/// Pure RFC 3489 / RFC 5780 NAT behavior classifier over observed STUN test results (V009).
#[must_use]
pub fn classify_stun_nat(
    test1_mapped: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    test2_change_ip_port_ok: bool,
    test1b_other_mapped: Option<SocketAddr>,
    test3_change_port_ok: bool,
) -> StunNatClass {
    let Some(mapped1) = test1_mapped else {
        return StunNatClass::UdpBlocked;
    };
    if local_addr == Some(mapped1) {
        return StunNatClass::OpenInternet;
    }
    if let Some(mapped2) = test1b_other_mapped
        && mapped2 != mapped1
    {
        return StunNatClass::Symmetric;
    }
    if test2_change_ip_port_ok {
        return StunNatClass::FullCone;
    }
    if test3_change_port_ok {
        return StunNatClass::RestrictedCone;
    }
    if test1b_other_mapped.is_some() {
        return StunNatClass::PortRestrictedCone;
    }
    StunNatClass::UdpReachableConeOrUnknown
}

/// Probes UDP NAT mapping and filtering behavior through `dialer` against `primary` (with
/// optional `secondary` fallback / alternate endpoint) using one shared UDP association (V009).
pub async fn probe_stun_nat(
    dialer: &dyn OutboundDialer,
    primary: &TargetAddr,
    secondary: Option<&TargetAddr>,
    step_timeout: Duration,
) -> StunProbeOutcome {
    let dgram = match tokio::time::timeout(step_timeout, dialer.dial_udp(primary)).await {
        Ok(Ok(d)) => d,
        Ok(Err(err)) => {
            return StunProbeOutcome {
                nat_class: StunNatClass::UdpBlocked,
                mapped_addr: None,
                rtt_ms: None,
                server_used: primary.to_string(),
                error: Some(err.to_string()),
            };
        }
        Err(_) => {
            return StunProbeOutcome {
                nat_class: StunNatClass::UdpBlocked,
                mapped_addr: None,
                rtt_ms: None,
                server_used: primary.to_string(),
                error: Some("UDP dial timed out".to_owned()),
            };
        }
    };

    // Test I: baseline Binding Request to primary (falling back to secondary if primary times out).
    let (active_primary, test1, rtt_ms) =
        match exchange_stun_step(dgram.as_ref(), primary, None, step_timeout).await {
            Ok((resp, rtt)) => (primary.clone(), resp, rtt),
            Err(primary_err) => {
                if let Some(sec) = secondary {
                    match exchange_stun_step(dgram.as_ref(), sec, None, step_timeout).await {
                        Ok((resp, rtt)) => (sec.clone(), resp, rtt),
                        Err(sec_err) => {
                            return StunProbeOutcome {
                                nat_class: StunNatClass::UdpBlocked,
                                mapped_addr: None,
                                rtt_ms: None,
                                server_used: primary.to_string(),
                                error: Some(format!(
                                    "primary failed ({primary_err}); secondary failed ({sec_err})"
                                )),
                            };
                        }
                    }
                } else {
                    return StunProbeOutcome {
                        nat_class: StunNatClass::UdpBlocked,
                        mapped_addr: None,
                        rtt_ms: None,
                        server_used: primary.to_string(),
                        error: Some(primary_err),
                    };
                }
            }
        };

    // Test I(b): send a normal Binding Request to the alternate endpoint (`OTHER-ADDRESS` or
    // `secondary`) over the same UDP association to detect Symmetric (Endpoint-Dependent) mapping.
    let other_target = test1
        .other_addr
        .map(TargetAddr::from_socket_addr)
        .or_else(|| secondary.filter(|sec| *sec != &active_primary).cloned());
    let test1b_other_mapped = if let Some(ref other) = other_target {
        exchange_stun_step(dgram.as_ref(), other, None, step_timeout)
            .await
            .ok()
            .map(|(resp, _)| resp.mapped_addr)
    } else {
        None
    };

    // Short-circuit immediately when Endpoint-Dependent Mapping is already proven.
    if let Some(mapped2) = test1b_other_mapped
        && mapped2 != test1.mapped_addr
    {
        return StunProbeOutcome {
            nat_class: StunNatClass::Symmetric,
            mapped_addr: Some(test1.mapped_addr),
            rtt_ms: Some(rtt_ms),
            server_used: active_primary.to_string(),
            error: None,
        };
    }

    // Test II: request reply from alternate IP and alternate port (Full Cone filtering test).
    let test2_ok = exchange_stun_step(
        dgram.as_ref(),
        &active_primary,
        Some(StunChangeRequest {
            change_ip: true,
            change_port: true,
        }),
        step_timeout,
    )
    .await
    .is_ok();

    // Test III: only needed when Test II failed; request reply from same IP, alternate port.
    let test3_ok = if test2_ok {
        false
    } else {
        exchange_stun_step(
            dgram.as_ref(),
            &active_primary,
            Some(StunChangeRequest {
                change_ip: false,
                change_port: true,
            }),
            step_timeout,
        )
        .await
        .is_ok()
    };

    let nat_class = classify_stun_nat(
        Some(test1.mapped_addr),
        None,
        test2_ok,
        test1b_other_mapped,
        test3_ok,
    );

    StunProbeOutcome {
        nat_class,
        mapped_addr: Some(test1.mapped_addr),
        rtt_ms: Some(rtt_ms),
        server_used: active_primary.to_string(),
        error: None,
    }
}

async fn exchange_stun_step(
    dgram: &dyn ProxyDatagram,
    target: &TargetAddr,
    change: Option<StunChangeRequest>,
    step_timeout: Duration,
) -> Result<(StunBindingResponse, u64), String> {
    let tx_id = generate_tx_id();
    let req = build_stun_binding_request(tx_id, change);
    let started = Instant::now();
    dgram
        .send(target, PacketBuf::from_payload(&req))
        .await
        .map_err(|err| format!("STUN send failed: {err}"))?;

    loop {
        let remaining = step_timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err("STUN response timed out".to_owned());
        }
        match tokio::time::timeout(remaining, dgram.recv()).await {
            Ok(Ok((_src, pkt))) => match parse_stun_binding_response(pkt.payload(), &tx_id) {
                Ok(resp) => {
                    let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    return Ok((resp, rtt_ms));
                }
                Err(StunParseError::TransactionMismatch) => {
                    // Ignore late or stray responses belonging to earlier probe steps.
                }
                Err(_) => {}
            },
            Ok(Err(err)) => return Err(format!("STUN recv failed: {err}")),
            Err(_) => return Err("STUN response timed out".to_owned()),
        }
    }
}

fn generate_tx_id() -> [u8; 12] {
    let mut tx_id = [0u8; 12];
    if aws_lc_rs::rand::fill(&mut tx_id).is_err() {
        let seq = FALLBACK_TX_COUNTER.fetch_add(1, Ordering::Relaxed);
        tx_id[..8].copy_from_slice(&seq.to_be_bytes());
        tx_id[8..12].copy_from_slice(&0x5645_4C4Du32.to_be_bytes());
    }
    tx_id
}

#[cfg(kani)]
mod kani_proofs {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::{
        ATTR_XOR_MAPPED_ADDRESS, FAMILY_IPV4, STUN_BINDING_SUCCESS_RESPONSE, STUN_MAGIC_COOKIE,
        parse_stun_binding_response,
    };

    // Proves parser totality over arbitrary 0..=40-byte packets and exact IPv4 XOR-MAPPED-ADDRESS
    // round-trip decoding over all symbolic IPv4 addresses, ports, and transaction IDs (V009).
    // Because the 20-byte STUN header leaves at most 20 attribute payload bytes and each TLV
    // advances `offset` by at least 4 bytes, the TLV loop executes at most 5 iterations (`unwind(6)`
    // passes CBMC's unwinding-completeness assertion with zero loop-truncation).
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_stun_parse_response_totality_and_xor_roundtrip() {
        let raw: [u8; 40] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let tx_id: [u8; 12] = kani::any();
        let _ = parse_stun_binding_response(&raw[..len], &tx_id);

        let ip_octets: [u8; 4] = kani::any();
        let port: u16 = kani::any();
        let tx_rt: [u8; 12] = kani::any();
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let port_be = port.to_be_bytes();
        let ty = STUN_BINDING_SUCCESS_RESPONSE.to_be_bytes();
        let attr_ty = ATTR_XOR_MAPPED_ADDRESS.to_be_bytes();

        let pkt: [u8; 32] = [
            ty[0],
            ty[1],
            0x00,
            12, // 4-byte TLV header + 8-byte IPv4 XOR-MAPPED-ADDRESS value.
            cookie[0],
            cookie[1],
            cookie[2],
            cookie[3],
            tx_rt[0],
            tx_rt[1],
            tx_rt[2],
            tx_rt[3],
            tx_rt[4],
            tx_rt[5],
            tx_rt[6],
            tx_rt[7],
            tx_rt[8],
            tx_rt[9],
            tx_rt[10],
            tx_rt[11],
            attr_ty[0],
            attr_ty[1],
            0x00,
            8,
            0x00,
            FAMILY_IPV4,
            port_be[0] ^ cookie[0],
            port_be[1] ^ cookie[1],
            ip_octets[0] ^ cookie[0],
            ip_octets[1] ^ cookie[1],
            ip_octets[2] ^ cookie[2],
            ip_octets[3] ^ cookie[3],
        ];

        let parsed = parse_stun_binding_response(&pkt, &tx_rt);
        assert!(parsed.is_ok());
        if let Ok(resp) = parsed {
            assert!(
                resp.mapped_addr == SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_octets)), port)
            );
        }
    }
}
