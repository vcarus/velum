#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Memory-safe (`#![forbid(unsafe_code)]`) userspace L3 fast path, ICMPv4 Fragmentation Needed /
//! ICMPv6 Packet Too Big synthesis, zero-copy UDP NAT, and `VirtualTcp` stack for Enhanced Mode
//! `utun` (V001).

/// RFC 1071 Internet checksums and RFC 793 32-bit modular sequence comparisons.
pub mod checksum;
/// ICMPv4 and ICMPv6 Echo Reply, PMTUD, and Destination Unreachable packet builders.
pub mod icmp;
/// Decoupled `TunFlowDispatcher` trait, `NetstackConfig`, and `NetstackEngine`.
pub mod stack;
/// Compact `VirtualTcp` Protocol Control Block and pure TCP state transition machine.
pub mod tcp_pcb;
/// Zero-copy UDP NAT flow table and tunnel PMTUD enforcement.
pub mod udp_nat;
/// Async `VirtualTcpStream` (`AsyncRead` + `AsyncWrite` + `ProxyStream`) implementation.
pub mod virtual_tcp;
/// Bounds-checked zero-allocation IPv4, IPv6, UDP, and TCP wire parsers and builders.
pub mod wire;

#[cfg(test)]
mod tests;

pub use checksum::{
    fold_checksum, internet_checksum, ipv4_header_checksum, seq_between, seq_ge, seq_gt, seq_le,
    seq_lt, transport_checksum_v4, transport_checksum_v6, verify_ipv4_header_checksum,
    verify_transport_checksum_v4, verify_transport_checksum_v6,
};
pub use icmp::{
    ICMPV4_CODE_ADMIN_PROHIBITED, ICMPV4_CODE_FRAG_NEEDED, ICMPV4_CODE_PORT_UNREACHABLE,
    ICMPV4_DEST_UNREACHABLE, ICMPV4_ECHO_REPLY, ICMPV4_ECHO_REQUEST, ICMPV6_CODE_ADMIN_PROHIBITED,
    ICMPV6_CODE_PORT_UNREACHABLE, ICMPV6_DEST_UNREACHABLE, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST,
    ICMPV6_PACKET_TOO_BIG, ICMPV6_REDIRECT, IPV4_MIN_PMTU, IPV6_MIN_MTU,
    build_icmpv4_dest_unreachable, build_icmpv4_echo_reply, build_icmpv4_frag_needed,
    build_icmpv6_dest_unreachable, build_icmpv6_echo_reply, build_icmpv6_packet_too_big,
};
pub use stack::{
    NetstackConfig, NetstackEngine, SynVerdict, TunFlowDispatcher, TunReject, TunUdpSession,
};
pub use tcp_pcb::{
    DEFAULT_TCP_RECV_WINDOW, DEFAULT_TCP_SEND_BUFFER, INITIAL_RTO, LOCAL_WINDOW_SCALE,
    MAX_OOO_BYTES, MAX_OOO_SEGMENTS, MAX_PERSIST_RTO, MAX_RETRANSMITS, MAX_RTO,
    SCALED_TCP_RECV_WINDOW, TIME_WAIT_DURATION, TcpEvent, TcpFlowKey, TcpPcb, TcpState, next_state,
};
pub use udp_nat::UdpFlowKey;
pub use virtual_tcp::VirtualTcpStream;
pub use wire::{
    DEFAULT_HOP_LIMIT, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IPV6_DSTOPTS, IPPROTO_IPV6_FRAGMENT,
    IPPROTO_IPV6_HOPOPTS, IPPROTO_IPV6_ROUTING, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN,
    IPV6_HEADER_LEN, MAX_IPV6_EXT_HEADERS, MAX_TCP_WINDOW_SCALE, TCP_ACK, TCP_FIN,
    TCP_MIN_HEADER_LEN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG, TcpHeader, TcpOptions, TcpSegmentSpec,
    UDP_HEADER_LEN, UdpHeader, WireError, build_tcp_packet, build_udp_packet, parse_ip, parse_ipv4,
    parse_ipv6, parse_tcp, parse_udp, prepend_ipv4_header, prepend_ipv6_header, wrap_tcp_packet,
    wrap_udp_packet,
};

/// Default `utun` MTU baseline before Milestone 2 macOS MTU sweep probes.
pub const DEFAULT_UTUN_MTU: u16 = 4064;
