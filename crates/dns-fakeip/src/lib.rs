#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Fake-IP allocator (`198.18.0.0/15` and `fd00:198:18::/48`), RFC 9250 DoQ client, two-tier DNS
//! router, `HTTPS`/`SVCB` `NODATA` synthesis, and DDR/DoH canary `NXDOMAIN` suppression (V001).

mod doq;
mod engine;
mod pool;
mod wire;

#[cfg(test)]
mod tests;

/// Default IPv4 Fake-IP DNS listener address published on the Velum `utun` service.
pub const DEFAULT_DNS_LISTEN_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 2);

pub use doq::{
    DEFAULT_DNS_TIMEOUT, DOQ_ALPN, DnsUpstream, DnsUpstreamError, DoqClient, MAX_DNS_MESSAGE_BYTES,
    PlainDnsUpstream, TcpSocketBinder, UdpSocketBinder, default_doq_tls_config,
};
pub use engine::{
    CachedUpstreamRecord, DnsEngine, DnsEngineConfig, HostRuleTarget, MAX_CONCURRENT_DNS_SERVE,
    PreMatchRejectFn, is_canary_domain, serve_tcp_listener, serve_udp_socket,
};
pub use pool::{
    DEFAULT_FAKE_IP_CAPACITY, FAKE_IP_SLOT_MAX, FAKE_IP_SLOT_MIN, FAKE_IP_TTL, FakeIpPair,
    FakeIpPool, MAX_FAKE_IP_CAPACITY, is_fake_ip,
};
pub use wire::{
    CLASS_IN, DNS_HEADER_LEN, DnsHeader, DnsMessage, DnsQuestion, DnsRdata, DnsRecord,
    DnsWireError, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, MAX_POINTER_HOPS, RecordType, ResponseCode,
    decode_name, encode_name, normalize_domain_name, rewrite_packet_id,
};
