#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Local proxy inbounds: HTTP (`CONNECT` and origin-form), SOCKS5 (`CONNECT` and `UDP ASSOCIATE`),
//! Telegram MTProto (`obfuscated2` with `dd`/`ee` Fake-TLS on `aws-lc-rs`), live flow tracking,
//! and unified TUN dispatch (V001).

pub mod http;
pub mod mtproto;
pub mod pipeline;
pub mod socks5;
pub mod tracker;

#[cfg(test)]
mod tests;

pub use http::{MAX_HTTP_HEADER_BYTES, handle_http_io, handle_http_stream, serve_http_listener};
pub use mtproto::{
    Aes256CtrDecryptor, Aes256CtrEncryptor, DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS, DcEndpointMap,
    FAKE_TLS_REPLAY_CACHE_CAPACITY, FakeTlsRecordStream, MAX_FAKE_TLS_RECORD_LEN, MTPROTO_KEY_LEN,
    MtProtoConfig, MtProtoError, MtProtoInboundSecret, MtProtoSecretMode, OBFUSCATED2_INIT_LEN,
    Obfuscated2ClientSession, Obfuscated2OutboundSession, PROTO_TAG_ABRIDGED,
    PROTO_TAG_INTERMEDIATE, PROTO_TAG_PADDED_INTERMEDIATE, ReplayCache, VerifiedFakeTlsHello,
    build_fake_tls_client_hello, build_fake_tls_server_response, build_obfuscated2_client_init,
    build_obfuscated2_outbound_init, decode_obfuscated2_init, handle_mtproto_io,
    handle_mtproto_stream, serve_mtproto_listener, verify_fake_tls_client_hello,
};
pub use pipeline::{
    AdaptiveQuicDetector, BlockQuicMode, EstablishedTcpFlow, EstablishedUdpFlow, InboundRouter,
    LocalHostOverrides, PolicyLookup, ProcessLookupFn, ProxyHostTarget, RouteError, RouterConfig,
    is_peer_allowed, relay_bidirectional,
};
pub use socks5::{
    MAX_SOCKS5_UDP_FLOWS, decode_socks5_udp_frame, encode_socks5_udp_header, handle_socks5_io,
    handle_socks5_stream, serve_socks5_listener,
};
pub use tracker::{
    FlowHandle, FlowInit, FlowSnapshot, FlowTracker, FlowTrafficDelta, FlowTrafficSink,
    RECENT_FLOWS_CAPACITY, TrafficTotalsSnapshot,
};

/// Default timeout bounding initial unauthenticated inbound handshake reads (HTTP headers, SOCKS5
/// greeting and target header, and MTProto Fake-TLS / `obfuscated2` init, volto D77).
pub const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Maximum concurrent client connections accepted per inbound listener (`volto D112`).
pub const MAX_INBOUND_CONCURRENT_CONNS: usize = 1024;

/// Configured listener kind exposed by `velum-inbound`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    /// Local HTTP proxy listener.
    Http,
    /// Local SOCKS5 proxy listener.
    Socks5,
    /// Local Telegram MTProto `obfuscated2` listener.
    MtProto,
}
