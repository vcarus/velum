//! ICMPv4 and ICMPv6 Echo Reply, Path MTU Discovery (Fragmentation Needed / Packet Too Big), and
//! Destination Unreachable synthesis (RFC 792, RFC 1191, RFC 4443; V001).

use std::net::{Ipv4Addr, Ipv6Addr};

use velum_core_types::PacketBuf;

use crate::checksum::{internet_checksum, transport_checksum_v6, verify_transport_checksum_v6};
use crate::wire::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IPV6_DSTOPTS, IPPROTO_IPV6_HOPOPTS, IPPROTO_IPV6_ROUTING,
    IPV4_MIN_HEADER_LEN, IPV6_HEADER_LEN, Ipv4Header, Ipv6Header, MAX_IPV6_EXT_HEADERS, WireError,
    prepend_ipv4_header, prepend_ipv6_header,
};

/// ICMPv4 Echo Reply type (RFC 792).
pub const ICMPV4_ECHO_REPLY: u8 = 0;
/// ICMPv4 Destination Unreachable type (RFC 792).
pub const ICMPV4_DEST_UNREACHABLE: u8 = 3;
/// ICMPv4 Destination Unreachable code for Port Unreachable (RFC 792).
pub const ICMPV4_CODE_PORT_UNREACHABLE: u8 = 3;
/// ICMPv4 Destination Unreachable code for Fragmentation Needed and DF Set (RFC 1191 Section 4).
pub const ICMPV4_CODE_FRAG_NEEDED: u8 = 4;
/// ICMPv4 Destination Unreachable code for Communication Administratively Prohibited (RFC 1812).
pub const ICMPV4_CODE_ADMIN_PROHIBITED: u8 = 13;
/// ICMPv4 Echo Request type (RFC 792).
pub const ICMPV4_ECHO_REQUEST: u8 = 8;

/// ICMPv6 Destination Unreachable type (RFC 4443 Section 3.1).
pub const ICMPV6_DEST_UNREACHABLE: u8 = 1;
/// ICMPv6 Destination Unreachable code for Administratively Prohibited (RFC 4443 Section 3.1).
pub const ICMPV6_CODE_ADMIN_PROHIBITED: u8 = 1;
/// ICMPv6 Destination Unreachable code for Port Unreachable (RFC 4443 Section 3.1).
pub const ICMPV6_CODE_PORT_UNREACHABLE: u8 = 4;
/// ICMPv6 Packet Too Big type (RFC 4443 Section 3.2).
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
/// ICMPv6 Echo Request type (RFC 4443 Section 4.1).
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
/// ICMPv6 Echo Reply type (RFC 4443 Section 4.2).
pub const ICMPV6_ECHO_REPLY: u8 = 129;
/// ICMPv6 Redirect Message type (RFC 4861 Section 4.5, suppressed per RFC 4443 Section 2.4(e.2)).
pub const ICMPV6_REDIRECT: u8 = 137;

/// Minimum IPv4 Path MTU floor used when computing effective tunnel L3 MTU (RFC 1191 Section 5).
pub const IPV4_MIN_PMTU: u16 = 576;
/// Minimum IPv6 link MTU and maximum synthesized ICMPv6 error packet size (RFC 4443 Section 3.2).
pub const IPV6_MIN_MTU: u16 = 1280;

const ICMP_HEADER_LEN: usize = 8;
const IPV4_ERROR_QUOTE_L4_BYTES: usize = 8;
const ICMPV6_MAX_QUOTE_LEN: usize = 1280 - IPV6_HEADER_LEN - ICMP_HEADER_LEN;

/// Synthesizes an ICMPv4 Echo Reply (`Type 0, Code 0`) answering an inbound ICMPv4 Echo Request
/// (`Type 8, Code 0`) addressed to a local `utun` or Fake-IP address (RFC 792).
pub fn build_icmpv4_echo_reply(
    orig_hdr: &Ipv4Header,
    icmp_req: &[u8],
) -> Result<PacketBuf, WireError> {
    if icmp_req.len() < ICMP_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    if icmp_req[0] != ICMPV4_ECHO_REQUEST || icmp_req[1] != 0 {
        return Err(WireError::InvalidMessage);
    }
    if internet_checksum(icmp_req) != 0 {
        return Err(WireError::BadChecksum);
    }
    let mut pkt = PacketBuf::from_payload(icmp_req);
    let body = pkt.payload_mut();
    body[0] = ICMPV4_ECHO_REPLY;
    body[1] = 0;
    body[2] = 0;
    body[3] = 0;
    let cksum = internet_checksum(body);
    body[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv4_header(&mut pkt, orig_hdr.dst, orig_hdr.src, IPPROTO_ICMP, true)?;
    Ok(pkt)
}

/// Synthesizes an ICMPv6 Echo Reply (`Type 129, Code 0`) answering an inbound ICMPv6 Echo Request
/// (`Type 128, Code 0`) addressed to a local `utun` or Fake-IP address (RFC 4443 Section 4.2).
pub fn build_icmpv6_echo_reply(
    orig_hdr: &Ipv6Header,
    icmp_req: &[u8],
) -> Result<PacketBuf, WireError> {
    if icmp_req.len() < ICMP_HEADER_LEN {
        return Err(WireError::TooShort);
    }
    if icmp_req[0] != ICMPV6_ECHO_REQUEST || icmp_req[1] != 0 {
        return Err(WireError::InvalidMessage);
    }
    if !verify_transport_checksum_v6(orig_hdr.src, orig_hdr.dst, IPPROTO_ICMPV6, icmp_req) {
        return Err(WireError::BadChecksum);
    }
    let reply_src = orig_hdr.dst;
    let reply_dst = orig_hdr.src;
    let mut pkt = PacketBuf::from_payload(icmp_req);
    let body = pkt.payload_mut();
    body[0] = ICMPV6_ECHO_REPLY;
    body[1] = 0;
    body[2] = 0;
    body[3] = 0;
    let cksum = transport_checksum_v6(reply_src, reply_dst, IPPROTO_ICMPV6, body);
    body[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv6_header(&mut pkt, reply_src, reply_dst, IPPROTO_ICMPV6)?;
    Ok(pkt)
}

/// Extracts the invoking IPv4 source address and RFC 792 quoted prefix (IPv4 header + up to 8 L4
/// bytes), suppressing error synthesis for forbidden source, destination, fragment, and inner
/// ICMPv4 error classes per RFC 1122 Section 3.2.2.
fn ipv4_error_quote(invoking_packet: &[u8]) -> Option<(Ipv4Addr, &[u8])> {
    if invoking_packet.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    if (invoking_packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = invoking_packet[0] & 0x0f;
    if ihl < 5 {
        return None;
    }
    let hdr_len = usize::from(ihl) * 4;
    if invoking_packet.len() < hdr_len {
        return None;
    }
    // RFC 1122 Section 3.2.2: never send an ICMPv4 error for a non-initial IPv4 fragment.
    let flags_fragment = u16::from_be_bytes([invoking_packet[6], invoking_packet[7]]);
    if (flags_fragment & 0x1fff) != 0 {
        return None;
    }
    let protocol = invoking_packet[9];
    let invoking_src = Ipv4Addr::new(
        invoking_packet[12],
        invoking_packet[13],
        invoking_packet[14],
        invoking_packet[15],
    );
    let invoking_dst = Ipv4Addr::new(
        invoking_packet[16],
        invoking_packet[17],
        invoking_packet[18],
        invoking_packet[19],
    );
    if invoking_src.is_unspecified()
        || invoking_src.is_multicast()
        || invoking_src == Ipv4Addr::BROADCAST
        || invoking_src.is_loopback()
        || invoking_dst.is_multicast()
        || invoking_dst == Ipv4Addr::BROADCAST
    {
        return None;
    }
    // RFC 1122 Section 3.2.2: suppress ICMPv4 errors about ICMPv4 error messages, allowing only
    // informational types (Echo, Timestamp, Information, Address Mask).
    if protocol == IPPROTO_ICMP {
        let icmp_type = *invoking_packet.get(hdr_len)?;
        if !matches!(icmp_type, 0 | 8 | 13 | 14 | 15 | 16 | 17 | 18) {
            return None;
        }
    }
    let quote_len = invoking_packet
        .len()
        .min(hdr_len + IPV4_ERROR_QUOTE_L4_BYTES);
    Some((invoking_src, &invoking_packet[..quote_len]))
}

/// Synthesizes an ICMPv4 Fragmentation Needed (`Type 3, Code 4`) packet carrying `next_hop_mtu`
/// in bytes `6..8` of the ICMPv4 header plus the original IPv4 header and up to 8 L4 bytes
/// (RFC 1191 Section 4), returning `None` when suppressed by RFC 1122 Section 3.2.2.
#[must_use]
pub fn build_icmpv4_frag_needed(
    router_ip: Ipv4Addr,
    invoking_packet: &[u8],
    next_hop_mtu: u16,
) -> Option<PacketBuf> {
    let (invoking_src, quote) = ipv4_error_quote(invoking_packet)?;
    let mut pkt = PacketBuf::from_payload(quote);
    let mut icmp_hdr = [0u8; ICMP_HEADER_LEN];
    icmp_hdr[0] = ICMPV4_DEST_UNREACHABLE;
    icmp_hdr[1] = ICMPV4_CODE_FRAG_NEEDED;
    icmp_hdr[6..8].copy_from_slice(&next_hop_mtu.to_be_bytes());
    pkt.prepend(&icmp_hdr);
    let cksum = internet_checksum(pkt.payload());
    pkt.payload_mut()[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv4_header(&mut pkt, router_ip, invoking_src, IPPROTO_ICMP, true).ok()?;
    Some(pkt)
}

/// Synthesizes an ICMPv4 Destination Unreachable (`Type 3`) packet with `code` (for example
/// [`ICMPV4_CODE_PORT_UNREACHABLE`] or [`ICMPV4_CODE_ADMIN_PROHIBITED`]) quoting the invoking IPv4
/// header plus up to 8 L4 bytes (RFC 792), returning `None` when suppressed by RFC 1122
/// Section 3.2.2.
#[must_use]
pub fn build_icmpv4_dest_unreachable(
    src_ip: Ipv4Addr,
    invoking_packet: &[u8],
    code: u8,
) -> Option<PacketBuf> {
    let (invoking_src, quote) = ipv4_error_quote(invoking_packet)?;
    let mut pkt = PacketBuf::from_payload(quote);
    let mut icmp_hdr = [0u8; ICMP_HEADER_LEN];
    icmp_hdr[0] = ICMPV4_DEST_UNREACHABLE;
    icmp_hdr[1] = code;
    pkt.prepend(&icmp_hdr);
    let cksum = internet_checksum(pkt.payload());
    pkt.payload_mut()[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv4_header(&mut pkt, src_ip, invoking_src, IPPROTO_ICMP, true).ok()?;
    Some(pkt)
}

/// Extracts the invoking IPv6 source address and RFC 4443 truncated prefix fitting inside 1280 B,
/// suppressing error synthesis per RFC 4443 Section 2.4(e).
fn ipv6_error_quote(
    invoking_packet: &[u8],
    allow_multicast_dst: bool,
) -> Option<(Ipv6Addr, &[u8])> {
    if invoking_packet.len() < IPV6_HEADER_LEN {
        return None;
    }
    if (invoking_packet[0] >> 4) != 6 {
        return None;
    }
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&invoking_packet[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&invoking_packet[24..40]);
    let invoking_src = Ipv6Addr::from(src_bytes);
    let invoking_dst = Ipv6Addr::from(dst_bytes);
    // RFC 4443 Section 2.4(e.3)-(e.6): suppress on unspecified or multicast source, and on
    // multicast destination except for Packet Too Big (`allow_multicast_dst == true`).
    if invoking_src.is_unspecified()
        || invoking_src.is_multicast()
        || (!allow_multicast_dst && invoking_dst.is_multicast())
    {
        return None;
    }
    // Walk extension headers bounded by `invoking_packet.len()` to locate an inner ICMPv6 header
    // and suppress errors about ICMPv6 errors (`type < 128`) or Redirect (`Type 137`) per
    // RFC 4443 Section 2.4(e.1)-(e.2).
    let mut next_header = invoking_packet[6];
    let mut l4_offset = IPV6_HEADER_LEN;
    let mut ext_count = 0usize;
    while matches!(
        next_header,
        IPPROTO_IPV6_HOPOPTS | IPPROTO_IPV6_ROUTING | IPPROTO_IPV6_DSTOPTS
    ) {
        ext_count += 1;
        if ext_count > MAX_IPV6_EXT_HEADERS || l4_offset + 2 > invoking_packet.len() {
            break;
        }
        let ext_next = invoking_packet[l4_offset];
        let ext_len = (usize::from(invoking_packet[l4_offset + 1]) + 1) * 8;
        if l4_offset + ext_len > invoking_packet.len() {
            break;
        }
        l4_offset += ext_len;
        next_header = ext_next;
    }
    if next_header == IPPROTO_ICMPV6 {
        let icmp6_type = *invoking_packet.get(l4_offset)?;
        if icmp6_type < 128 || icmp6_type == ICMPV6_REDIRECT {
            return None;
        }
    }
    let quote_len = invoking_packet.len().min(ICMPV6_MAX_QUOTE_LEN);
    Some((invoking_src, &invoking_packet[..quote_len]))
}

/// Synthesizes an ICMPv6 Packet Too Big (`Type 2, Code 0`) message carrying `mtu` clamped to at
/// least `1280`, with the invoking packet truncated so the total IPv6 packet never exceeds `1280`
/// bytes (RFC 4443 Section 3.2), returning `None` when suppressed by RFC 4443 Section 2.4(e).
#[must_use]
pub fn build_icmpv6_packet_too_big(
    router_ip: Ipv6Addr,
    invoking_packet: &[u8],
    mtu: u32,
) -> Option<PacketBuf> {
    // RFC 4443 Section 2.4(e.3) explicitly permits Packet Too Big for multicast destinations.
    let (invoking_src, quote) = ipv6_error_quote(invoking_packet, true)?;
    let clamped_mtu = mtu.max(u32::from(IPV6_MIN_MTU));
    let mut pkt = PacketBuf::from_payload(quote);
    let mut icmp_hdr = [0u8; ICMP_HEADER_LEN];
    icmp_hdr[0] = ICMPV6_PACKET_TOO_BIG;
    icmp_hdr[1] = 0;
    icmp_hdr[4..8].copy_from_slice(&clamped_mtu.to_be_bytes());
    pkt.prepend(&icmp_hdr);
    let cksum = transport_checksum_v6(router_ip, invoking_src, IPPROTO_ICMPV6, pkt.payload());
    pkt.payload_mut()[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv6_header(&mut pkt, router_ip, invoking_src, IPPROTO_ICMPV6).ok()?;
    Some(pkt)
}

/// Synthesizes an ICMPv6 Destination Unreachable (`Type 1`) message with `code` (for example
/// [`ICMPV6_CODE_ADMIN_PROHIBITED`] or [`ICMPV6_CODE_PORT_UNREACHABLE`]), truncated so the total
/// IPv6 packet never exceeds `1280` bytes (RFC 4443 Section 3.1), returning `None` when suppressed
/// by RFC 4443 Section 2.4(e).
#[must_use]
pub fn build_icmpv6_dest_unreachable(
    src_ip: Ipv6Addr,
    invoking_packet: &[u8],
    code: u8,
) -> Option<PacketBuf> {
    let (invoking_src, quote) = ipv6_error_quote(invoking_packet, false)?;
    let mut pkt = PacketBuf::from_payload(quote);
    let mut icmp_hdr = [0u8; ICMP_HEADER_LEN];
    icmp_hdr[0] = ICMPV6_DEST_UNREACHABLE;
    icmp_hdr[1] = code;
    pkt.prepend(&icmp_hdr);
    let cksum = transport_checksum_v6(src_ip, invoking_src, IPPROTO_ICMPV6, pkt.payload());
    pkt.payload_mut()[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv6_header(&mut pkt, src_ip, invoking_src, IPPROTO_ICMPV6).ok()?;
    Some(pkt)
}
