#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Bounded domain sniffer (`16 KiB` / `100 ms`) recovering TLS ClientHello SNI (including PQC
//! `X25519MLKEM768` multi-segment handshakes), HTTP `Host`, and QUIC v1/v2 Initial SNI (V001).

/// Maximum first-flight bytes buffered while sniffing a real-IP flow (V001).
pub const MAX_SNIFF_BYTES: usize = 16 * 1024;
