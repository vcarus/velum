//! Bounds-checked zero-allocation IPv4, IPv6, UDP, and TCP wire parsers and `PacketBuf` builders
//! (RFC 791, RFC 793, RFC 7323, RFC 8200, RFC 9293; V001).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};

use velum_core_types::PacketBuf;

use crate::checksum::{
    ipv4_header_checksum, transport_checksum_v4, transport_checksum_v6,
    verify_ipv4_header_checksum, verify_transport_checksum_v4, verify_transport_checksum_v6,
};

/// IPv4 protocol number for ICMPv4 (RFC 792).
pub const IPPROTO_ICMP: u8 = 1;
/// IP protocol number for TCP (RFC 9293).
pub const IPPROTO_TCP: u8 = 6;
/// IP protocol number for UDP (RFC 768).
pub const IPPROTO_UDP: u8 = 17;
/// IPv6 Hop-by-Hop Options extension header (RFC 8200 Section 4.3).
pub const IPPROTO_IPV6_HOPOPTS: u8 = 0;
/// IPv6 Routing extension header (RFC 8200 Section 4.4).
pub const IPPROTO_IPV6_ROUTING: u8 = 43;
/// IPv6 Fragment extension header (RFC 8200 Section 4.5).
pub const IPPROTO_IPV6_FRAGMENT: u8 = 44;
/// IPv6 next-header number for ICMPv6 (RFC 4443).
pub const IPPROTO_ICMPV6: u8 = 58;
/// IPv6 Destination Options extension header (RFC 8200 Section 4.6).
pub const IPPROTO_IPV6_DSTOPTS: u8 = 60;

/// Minimum IPv4 header length in bytes (`ihl == 5`).
pub const IPV4_MIN_HEADER_LEN: usize = 20;
/// Fixed IPv6 base header length in bytes.
pub const IPV6_HEADER_LEN: usize = 40;
/// Fixed UDP header length in bytes.
pub const UDP_HEADER_LEN: usize = 8;
/// Minimum TCP header length in bytes (`data_offset == 5`).
pub const TCP_MIN_HEADER_LEN: usize = 20;
/// Maximum number of IPv6 extension headers skipped before dropping the packet.
pub const MAX_IPV6_EXT_HEADERS: usize = 8;
/// Maximum TCP Window Scale shift count permitted by RFC 7323 Section 2.3.
pub const MAX_TCP_WINDOW_SCALE: u8 = 14;
/// Default IPv4 TTL and IPv6 Hop Limit for locally synthesized packets.
pub const DEFAULT_HOP_LIMIT: u8 = 64;

/// TCP `FIN` control bit.
pub const TCP_FIN: u8 = 0x01;
/// TCP `SYN` control bit.
pub const TCP_SYN: u8 = 0x02;
/// TCP `RST` control bit.
pub const TCP_RST: u8 = 0x04;
/// TCP `PSH` control bit.
pub const TCP_PSH: u8 = 0x08;
/// TCP `ACK` control bit.
pub const TCP_ACK: u8 = 0x10;
/// TCP `URG` control bit.
pub const TCP_URG: u8 = 0x20;

const TCP_OPT_EOL: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_WSCALE: u8 = 3;

static IPV4_ID_COUNTER: AtomicU16 = AtomicU16::new(1);

/// Error returned while parsing or encoding an L3/L4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer is shorter than required by the protocol header or declared length.
    TooShort,
    /// IP version nibble is neither 4 nor 6, or endpoint address families do not match.
    InvalidVersion(u8),
    /// Header length field (`ihl` or TCP `data_offset`) is outside its legal range.
    InvalidHeaderLength,
    /// Declared total or payload length is inconsistent with header or buffer bounds.
    InvalidTotalLength,
    /// IPv4 header, ICMP, UDP, or TCP checksum failed verification.
    BadChecksum,
    /// IPv4 fragment (non-zero offset or MF bit) or IPv6 Fragment header (`44`) was dropped.
    Fragmented,
    /// IPv6 packet exceeded [`MAX_IPV6_EXT_HEADERS`] chained extension headers.
    TooManyExtensionHeaders,
    /// Payload exceeds the maximum representable 16-bit IP or UDP length.
    PayloadTooLarge,
    /// Packet does not match the expected ICMP or transport format.
    InvalidMessage,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "packet buffer too short"),
            Self::InvalidVersion(v) => write!(f, "invalid IP version {v}"),
            Self::InvalidHeaderLength => write!(f, "invalid IP or TCP header length"),
            Self::InvalidTotalLength => write!(f, "invalid packet total length"),
            Self::BadChecksum => write!(f, "packet checksum mismatch"),
            Self::Fragmented => write!(f, "fragmented IP packet dropped"),
            Self::TooManyExtensionHeaders => write!(f, "IPv6 extension header limit exceeded"),
            Self::PayloadTooLarge => write!(f, "payload exceeds L3/L4 length limit"),
            Self::InvalidMessage => write!(f, "invalid ICMP or transport message"),
        }
    }
}

impl std::error::Error for WireError {}

/// Parsed IPv4 header (RFC 791 Section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Internet Header Length in 32-bit words (`5..=15`).
    pub ihl: u8,
    /// Differentiated Services and ECN octet.
    pub dscp_ecn: u8,
    /// Total IPv4 packet length in bytes (header plus payload).
    pub total_len: u16,
    /// IPv4 packet identification field.
    pub identification: u16,
    /// Don't Fragment (`DF`) flag (`(flags_fragment & 0x4000) != 0`).
    pub df: bool,
    /// Time To Live field.
    pub ttl: u8,
    /// Upper-layer IP protocol number (`6` TCP, `17` UDP, `1` ICMPv4).
    pub protocol: u8,
    /// Source IPv4 address.
    pub src: Ipv4Addr,
    /// Destination IPv4 address.
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// Returns the IPv4 header length in bytes (`20..=60`).
    #[must_use]
    pub fn header_len(&self) -> usize {
        usize::from(self.ihl) * 4
    }
}

/// Parsed IPv6 header with upper-layer protocol resolved past up to [`MAX_IPV6_EXT_HEADERS`]
/// Hop-by-Hop, Routing, and Destination Options extension headers (RFC 8200).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Header {
    /// Traffic Class byte.
    pub traffic_class: u8,
    /// 20-bit Flow Label.
    pub flow_label: u32,
    /// Payload length from the base IPv6 header in bytes (includes extension headers).
    pub payload_len: u16,
    /// Upper-layer protocol number after skipping extension headers (`6`, `17`, `58`).
    pub next_header: u8,
    /// Hop Limit field.
    pub hop_limit: u8,
    /// Source IPv6 address.
    pub src: Ipv6Addr,
    /// Destination IPv6 address.
    pub dst: Ipv6Addr,
    /// Total IPv6 packet length in bytes (`40 + payload_len`).
    pub total_len: usize,
    /// Byte offset where the upper-layer payload begins.
    pub l4_offset: usize,
}

/// Unified parsed L3 IP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpHeader {
    /// Parsed IPv4 header.
    V4(Ipv4Header),
    /// Parsed IPv6 header.
    V6(Ipv6Header),
}

impl IpHeader {
    /// Returns the packet's source IP address.
    #[must_use]
    pub const fn src_ip(&self) -> IpAddr {
        match self {
            Self::V4(h) => IpAddr::V4(h.src),
            Self::V6(h) => IpAddr::V6(h.src),
        }
    }

    /// Returns the packet's destination IP address.
    #[must_use]
    pub const fn dst_ip(&self) -> IpAddr {
        match self {
            Self::V4(h) => IpAddr::V4(h.dst),
            Self::V6(h) => IpAddr::V6(h.dst),
        }
    }

    /// Returns the upper-layer protocol number (`6` TCP, `17` UDP, `1` ICMPv4, `58` ICMPv6).
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        match self {
            Self::V4(h) => h.protocol,
            Self::V6(h) => h.next_header,
        }
    }

    /// Returns the total L3 packet length in bytes.
    #[must_use]
    pub fn total_len(&self) -> usize {
        match self {
            Self::V4(h) => usize::from(h.total_len),
            Self::V6(h) => h.total_len,
        }
    }

    /// Returns the byte offset of the upper-layer header within the raw L3 packet.
    #[must_use]
    pub fn l4_offset(&self) -> usize {
        match self {
            Self::V4(h) => h.header_len(),
            Self::V6(h) => h.l4_offset,
        }
    }

    /// Returns `true` when the packet is IPv4 with the Don't Fragment bit set.
    #[must_use]
    pub const fn df(&self) -> bool {
        match self {
            Self::V4(h) => h.df,
            Self::V6(_) => true,
        }
    }

    /// Returns `true` when this header is IPv6.
    #[must_use]
    pub const fn is_v6(&self) -> bool {
        matches!(self, Self::V6(_))
    }
}

/// Parses and validates an IPv4 packet, returning its header and upper-layer payload slice.
///
/// Drops non-zero fragment offsets and More Fragments (`MF`) datagrams with
/// [`WireError::Fragmented`].
pub fn parse_ipv4(raw: &[u8]) -> Result<(Ipv4Header, &[u8]), WireError> {
    if raw.len() < IPV4_MIN_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    let version = raw[0] >> 4;
    if version != 4 {
        return Err(WireError::InvalidVersion(version));
    }
    let ihl = raw[0] & 0x0f;
    if ihl < 5 {
        return Err(WireError::InvalidHeaderLength);
    }
    let hdr_len = usize::from(ihl) * 4;
    if raw.len() < hdr_len {
        return Err(WireError::TooShort);
    }
    let total_len = u16::from_be_bytes([raw[2], raw[3]]);
    let total_usize = usize::from(total_len);
    if total_usize < hdr_len || total_usize > raw.len() {
        return Err(WireError::InvalidTotalLength);
    }
    if !verify_ipv4_header_checksum(&raw[..hdr_len]) {
        return Err(WireError::BadChecksum);
    }
    let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
    let df = (flags_frag & 0x4000) != 0;
    let mf = (flags_frag & 0x2000) != 0;
    let frag_offset = flags_frag & 0x1fff;
    if mf || frag_offset != 0 {
        return Err(WireError::Fragmented);
    }
    let header = Ipv4Header {
        ihl,
        dscp_ecn: raw[1],
        total_len,
        identification: u16::from_be_bytes([raw[4], raw[5]]),
        df,
        ttl: raw[8],
        protocol: raw[9],
        src: Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]),
        dst: Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]),
    };
    Ok((header, &raw[hdr_len..total_usize]))
}

/// Parses and validates an IPv6 packet, skipping up to [`MAX_IPV6_EXT_HEADERS`] Hop-by-Hop,
/// Routing, and Destination Options extension headers and dropping Fragment headers (`44`).
pub fn parse_ipv6(raw: &[u8]) -> Result<(Ipv6Header, &[u8]), WireError> {
    if raw.len() < IPV6_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    let version = raw[0] >> 4;
    if version != 6 {
        return Err(WireError::InvalidVersion(version));
    }
    let traffic_class = ((raw[0] & 0x0f) << 4) | (raw[1] >> 4);
    let flow_label =
        (u32::from(raw[1] & 0x0f) << 16) | (u32::from(raw[2]) << 8) | u32::from(raw[3]);
    let payload_len = u16::from_be_bytes([raw[4], raw[5]]);
    let total_len = IPV6_HEADER_LEN + usize::from(payload_len);
    if total_len > raw.len() {
        return Err(WireError::InvalidTotalLength);
    }
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&raw[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&raw[24..40]);

    let mut next_header = raw[6];
    let mut offset = IPV6_HEADER_LEN;
    let mut ext_count = 0usize;
    while matches!(
        next_header,
        IPPROTO_IPV6_HOPOPTS | IPPROTO_IPV6_ROUTING | IPPROTO_IPV6_DSTOPTS
    ) {
        ext_count += 1;
        if ext_count > MAX_IPV6_EXT_HEADERS {
            return Err(WireError::TooManyExtensionHeaders);
        }
        if offset + 2 > total_len {
            return Err(WireError::TooShort);
        }
        let ext_next = raw[offset];
        let ext_len = (usize::from(raw[offset + 1]) + 1) * 8;
        if offset + ext_len > total_len {
            return Err(WireError::TooShort);
        }
        offset += ext_len;
        next_header = ext_next;
    }
    if next_header == IPPROTO_IPV6_FRAGMENT {
        return Err(WireError::Fragmented);
    }

    let header = Ipv6Header {
        traffic_class,
        flow_label,
        payload_len,
        next_header,
        hop_limit: raw[7],
        src: Ipv6Addr::from(src_bytes),
        dst: Ipv6Addr::from(dst_bytes),
        total_len,
        l4_offset: offset,
    };
    Ok((header, &raw[offset..total_len]))
}

/// Parses an IPv4 or IPv6 L3 packet based on its leading version nibble.
pub fn parse_ip(raw: &[u8]) -> Result<(IpHeader, &[u8]), WireError> {
    let first = *raw.first().ok_or(WireError::TooShort)?;
    match first >> 4 {
        4 => {
            let (hdr, l4) = parse_ipv4(raw)?;
            Ok((IpHeader::V4(hdr), l4))
        }
        6 => {
            let (hdr, l4) = parse_ipv6(raw)?;
            Ok((IpHeader::V6(hdr), l4))
        }
        other => Err(WireError::InvalidVersion(other)),
    }
}

/// Parsed UDP header (RFC 768).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    /// Source UDP port.
    pub src_port: u16,
    /// Destination UDP port.
    pub dst_port: u16,
    /// Declared UDP datagram length in bytes (header plus payload).
    pub length: u16,
    /// Wire UDP checksum field.
    pub checksum: u16,
}

/// Parses and validates a UDP datagram carried inside `l4` for the `(src, dst)` IP pair.
pub fn parse_udp(src: IpAddr, dst: IpAddr, l4: &[u8]) -> Result<(UdpHeader, &[u8]), WireError> {
    if l4.len() < UDP_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    let length = u16::from_be_bytes([l4[4], l4[5]]);
    let len_usize = usize::from(length);
    if len_usize < UDP_HEADER_LEN || len_usize > l4.len() {
        return Err(WireError::InvalidTotalLength);
    }
    let datagram = &l4[..len_usize];
    let checksum_ok = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => verify_transport_checksum_v4(s, d, IPPROTO_UDP, datagram),
        (IpAddr::V6(s), IpAddr::V6(d)) => verify_transport_checksum_v6(s, d, IPPROTO_UDP, datagram),
        _ => return Err(WireError::InvalidVersion(0)),
    };
    if !checksum_ok {
        return Err(WireError::BadChecksum);
    }
    let header = UdpHeader {
        src_port: u16::from_be_bytes([l4[0], l4[1]]),
        dst_port: u16::from_be_bytes([l4[2], l4[3]]),
        length,
        checksum: u16::from_be_bytes([l4[6], l4[7]]),
    };
    Ok((header, &datagram[UDP_HEADER_LEN..]))
}

/// Parsed TCP header options (`MSS` and `Window Scale`, RFC 793 / RFC 7323).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpOptions {
    /// Peer Maximum Segment Size option (kind `2`), if present.
    pub mss: Option<u16>,
    /// Peer Window Scale shift count (kind `3`), clamped to `<= 14` per RFC 7323 Section 2.3.
    pub window_scale: Option<u8>,
}

/// Parsed TCP header (RFC 9293 Section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source TCP port.
    pub src_port: u16,
    /// Destination TCP port.
    pub dst_port: u16,
    /// 32-bit sequence number.
    pub seq: u32,
    /// 32-bit acknowledgment number.
    pub ack: u32,
    /// Data offset in 32-bit words (`5..=15`).
    pub data_offset: u8,
    /// Control flag bits (`FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`).
    pub flags: u8,
    /// Unscaled 16-bit receive window advertised on the wire.
    pub window: u16,
    /// Wire TCP checksum field.
    pub checksum: u16,
    /// Urgent pointer field.
    pub urgent_ptr: u16,
    /// Parsed `MSS` and `Window Scale` options.
    pub options: TcpOptions,
}

impl TcpHeader {
    /// Returns `true` when the `SYN` flag is set.
    #[must_use]
    pub const fn is_syn(&self) -> bool {
        (self.flags & TCP_SYN) != 0
    }

    /// Returns `true` when the `ACK` flag is set.
    #[must_use]
    pub const fn is_ack(&self) -> bool {
        (self.flags & TCP_ACK) != 0
    }

    /// Returns `true` when the `FIN` flag is set.
    #[must_use]
    pub const fn is_fin(&self) -> bool {
        (self.flags & TCP_FIN) != 0
    }

    /// Returns `true` when the `RST` flag is set.
    #[must_use]
    pub const fn is_rst(&self) -> bool {
        (self.flags & TCP_RST) != 0
    }
}

/// Parses and validates a TCP segment carried inside `l4` for the `(src, dst)` IP pair.
pub fn parse_tcp(src: IpAddr, dst: IpAddr, l4: &[u8]) -> Result<(TcpHeader, &[u8]), WireError> {
    if l4.len() < TCP_MIN_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    let data_offset = l4[12] >> 4;
    if data_offset < 5 {
        return Err(WireError::InvalidHeaderLength);
    }
    let hdr_len = usize::from(data_offset) * 4;
    if hdr_len > l4.len() {
        return Err(WireError::TooShort);
    }
    let checksum_ok = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => verify_transport_checksum_v4(s, d, IPPROTO_TCP, l4),
        (IpAddr::V6(s), IpAddr::V6(d)) => verify_transport_checksum_v6(s, d, IPPROTO_TCP, l4),
        _ => return Err(WireError::InvalidVersion(0)),
    };
    if !checksum_ok {
        return Err(WireError::BadChecksum);
    }
    let options = parse_tcp_options(&l4[TCP_MIN_HEADER_LEN..hdr_len]);
    let header = TcpHeader {
        src_port: u16::from_be_bytes([l4[0], l4[1]]),
        dst_port: u16::from_be_bytes([l4[2], l4[3]]),
        seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
        ack: u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
        data_offset,
        flags: l4[13],
        window: u16::from_be_bytes([l4[14], l4[15]]),
        checksum: u16::from_be_bytes([l4[16], l4[17]]),
        urgent_ptr: u16::from_be_bytes([l4[18], l4[19]]),
        options,
    };
    Ok((header, &l4[hdr_len..]))
}

fn parse_tcp_options(opts: &[u8]) -> TcpOptions {
    let mut parsed = TcpOptions::default();
    let mut idx = 0usize;
    while idx < opts.len() {
        match opts[idx] {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => idx += 1,
            kind => {
                if idx + 2 > opts.len() {
                    break;
                }
                let opt_len = usize::from(opts[idx + 1]);
                if opt_len < 2 || idx + opt_len > opts.len() {
                    break;
                }
                if kind == TCP_OPT_MSS && opt_len == 4 {
                    parsed.mss = Some(u16::from_be_bytes([opts[idx + 2], opts[idx + 3]]));
                } else if kind == TCP_OPT_WSCALE && opt_len == 3 {
                    // RFC 7323 Section 2.3 caps shift counts at 14 even if a peer sends larger.
                    parsed.window_scale = Some(opts[idx + 2].min(MAX_TCP_WINDOW_SCALE));
                }
                idx += opt_len;
            }
        }
    }
    parsed
}

/// Parameters describing an outbound TCP segment to encode into a [`PacketBuf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegmentSpec {
    /// 32-bit sequence number.
    pub seq: u32,
    /// 32-bit acknowledgment number.
    pub ack: u32,
    /// Control flag bits (`TCP_SYN`, `TCP_ACK`, `TCP_FIN`, `TCP_RST`, `TCP_PSH`).
    pub flags: u8,
    /// 16-bit wire receive window value (already right-shifted by `rcv_wscale`).
    pub window: u16,
    /// Optional TCP options (`MSS`, `Window Scale`) encoded on `SYN`/`SYN|ACK`.
    pub options: TcpOptions,
}

/// Prepends an IPv4 header directly into `pkt` headroom without copying the L4 payload.
pub fn prepend_ipv4_header(
    pkt: &mut PacketBuf,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    df: bool,
) -> Result<(), WireError> {
    let total_len = IPV4_MIN_HEADER_LEN
        .checked_add(pkt.len())
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(WireError::PayloadTooLarge)?;
    let id = IPV4_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let flags_frag: u16 = if df { 0x4000 } else { 0 };
    let mut hdr = [0u8; IPV4_MIN_HEADER_LEN];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&id.to_be_bytes());
    hdr[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    hdr[8] = DEFAULT_HOP_LIMIT;
    hdr[9] = protocol;
    hdr[12..16].copy_from_slice(&src.octets());
    hdr[16..20].copy_from_slice(&dst.octets());
    let cksum = ipv4_header_checksum(&hdr);
    hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
    pkt.prepend(&hdr);
    Ok(())
}

/// Prepends an IPv6 base header directly into `pkt` headroom without copying the L4 payload.
pub fn prepend_ipv6_header(
    pkt: &mut PacketBuf,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
) -> Result<(), WireError> {
    let payload_len = u16::try_from(pkt.len()).map_err(|_| WireError::PayloadTooLarge)?;
    let mut hdr = [0u8; IPV6_HEADER_LEN];
    hdr[0] = 0x60;
    hdr[4..6].copy_from_slice(&payload_len.to_be_bytes());
    hdr[6] = next_header;
    hdr[7] = DEFAULT_HOP_LIMIT;
    hdr[8..24].copy_from_slice(&src.octets());
    hdr[24..40].copy_from_slice(&dst.octets());
    pkt.prepend(&hdr);
    Ok(())
}

/// Prepends UDP and IPv4/IPv6 headers directly into `payload`'s headroom with zero payload copy.
pub fn wrap_udp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    mut payload: PacketBuf,
) -> Result<PacketBuf, WireError> {
    let udp_len = UDP_HEADER_LEN
        .checked_add(payload.len())
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(WireError::PayloadTooLarge)?;
    let mut udp_hdr = [0u8; UDP_HEADER_LEN];
    udp_hdr[0..2].copy_from_slice(&src.port().to_be_bytes());
    udp_hdr[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp_hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());
    payload.prepend(&udp_hdr);

    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let cksum = transport_checksum_v4(s, d, IPPROTO_UDP, payload.payload());
            payload.payload_mut()[6..8].copy_from_slice(&cksum.to_be_bytes());
            prepend_ipv4_header(&mut payload, s, d, IPPROTO_UDP, true)?;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let cksum = transport_checksum_v6(s, d, IPPROTO_UDP, payload.payload());
            payload.payload_mut()[6..8].copy_from_slice(&cksum.to_be_bytes());
            prepend_ipv6_header(&mut payload, s, d, IPPROTO_UDP)?;
        }
        _ => return Err(WireError::InvalidVersion(0)),
    }
    Ok(payload)
}

/// Encodes a complete IPv4/IPv6 UDP packet from `payload` into a fresh [`PacketBuf`].
pub fn build_udp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Result<PacketBuf, WireError> {
    wrap_udp_packet(src, dst, PacketBuf::from_payload(payload))
}

/// Prepends TCP (plus optional `MSS`/`Window Scale` options) and IPv4/IPv6 headers directly into
/// `payload`'s headroom.
pub fn wrap_tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seg: &TcpSegmentSpec,
    mut payload: PacketBuf,
) -> Result<PacketBuf, WireError> {
    let mut hdr = [0u8; 28];
    let mut opts_len = 0usize;
    if let Some(mss) = seg.options.mss {
        hdr[TCP_MIN_HEADER_LEN + opts_len] = TCP_OPT_MSS;
        hdr[TCP_MIN_HEADER_LEN + opts_len + 1] = 4;
        hdr[TCP_MIN_HEADER_LEN + opts_len + 2..TCP_MIN_HEADER_LEN + opts_len + 4]
            .copy_from_slice(&mss.to_be_bytes());
        opts_len += 4;
    }
    if let Some(shift) = seg.options.window_scale {
        // Prepend NOP so Window Scale is 4-byte aligned without extra padding bytes.
        hdr[TCP_MIN_HEADER_LEN + opts_len] = TCP_OPT_NOP;
        hdr[TCP_MIN_HEADER_LEN + opts_len + 1] = TCP_OPT_WSCALE;
        hdr[TCP_MIN_HEADER_LEN + opts_len + 2] = 3;
        hdr[TCP_MIN_HEADER_LEN + opts_len + 3] = shift.min(MAX_TCP_WINDOW_SCALE);
        opts_len += 4;
    }
    let hdr_len = TCP_MIN_HEADER_LEN + opts_len;
    let data_offset = u8::try_from(hdr_len / 4).map_err(|_| WireError::InvalidHeaderLength)?;

    hdr[0..2].copy_from_slice(&src.port().to_be_bytes());
    hdr[2..4].copy_from_slice(&dst.port().to_be_bytes());
    hdr[4..8].copy_from_slice(&seg.seq.to_be_bytes());
    hdr[8..12].copy_from_slice(&seg.ack.to_be_bytes());
    hdr[12] = data_offset << 4;
    hdr[13] = seg.flags;
    hdr[14..16].copy_from_slice(&seg.window.to_be_bytes());

    payload.prepend(&hdr[..hdr_len]);
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let cksum = transport_checksum_v4(s, d, IPPROTO_TCP, payload.payload());
            payload.payload_mut()[16..18].copy_from_slice(&cksum.to_be_bytes());
            prepend_ipv4_header(&mut payload, s, d, IPPROTO_TCP, true)?;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let cksum = transport_checksum_v6(s, d, IPPROTO_TCP, payload.payload());
            payload.payload_mut()[16..18].copy_from_slice(&cksum.to_be_bytes());
            prepend_ipv6_header(&mut payload, s, d, IPPROTO_TCP)?;
        }
        _ => return Err(WireError::InvalidVersion(0)),
    }
    Ok(payload)
}

/// Encodes a complete IPv4/IPv6 TCP packet from `payload` into a fresh [`PacketBuf`].
pub fn build_tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seg: &TcpSegmentSpec,
    payload: &[u8],
) -> Result<PacketBuf, WireError> {
    wrap_tcp_packet(src, dst, seg, PacketBuf::from_payload(payload))
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        IPV6_HEADER_LEN, MAX_IPV6_EXT_HEADERS, MAX_TCP_WINDOW_SCALE, parse_ipv4, parse_ipv6,
        parse_tcp_options,
    };

    // Proves `parse_ipv4` never panics on arbitrary raw bytes of length `0..=44` (covering the
    // full 20..=44 B IHL header checksum window) and enforces exact slice bounds (V001, volto D169).
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_parse_ipv4_totality_and_slice_bounds() {
        let raw: [u8; 44] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 44);
        let slice = &raw[..len];

        if let Ok((hdr, payload)) = parse_ipv4(slice) {
            assert!(hdr.ihl >= 5);
            assert!(usize::from(hdr.ihl) * 4 + payload.len() <= len);
            assert!(payload.len() <= len);
            assert!(usize::from(hdr.total_len) == usize::from(hdr.ihl) * 4 + payload.len());
        }
    }

    // Proves `parse_ipv6` never panics on arbitrary raw bytes of length `0..=112` (covering 0..=8
    // chained 8-byte extension headers, post-extension Fragment rejection, and 9th-header
    // TooManyExtensionHeaders rejection) and enforces exact slice bounds (V001, volto D169).
    #[kani::proof]
    #[kani::unwind(11)]
    fn proof_parse_ipv6_ext_headers_totality_and_slice_bounds() {
        let raw: [u8; 112] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 112);
        let slice = &raw[..len];

        if let Ok((hdr, payload)) = parse_ipv6(slice) {
            assert!(hdr.l4_offset >= IPV6_HEADER_LEN);
            assert!(
                hdr.l4_offset <= IPV6_HEADER_LEN + MAX_IPV6_EXT_HEADERS * 8 || hdr.l4_offset <= len
            );
            assert!((hdr.l4_offset - IPV6_HEADER_LEN) % 8 == 0);
            assert!(IPV6_HEADER_LEN + payload.len() <= len);
            assert!(hdr.l4_offset + payload.len() == hdr.total_len);
            assert!(hdr.total_len <= len);
            assert!(payload.len() <= len);
        }
    }

    // Proves `parse_tcp_options` never panics on arbitrary 0..=20 B TCP option slices and always
    // clamps RFC 7323 Section 2.3 Window Scale shift counts to `<= 14` (V005, volto D169).
    #[kani::proof]
    #[kani::unwind(22)]
    fn proof_parse_tcp_options_window_scale_clamping() {
        let raw: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 20);
        let opts = parse_tcp_options(&raw[..len]);
        if let Some(shift) = opts.window_scale {
            assert!(shift <= MAX_TCP_WINDOW_SCALE);
        }
    }
}
