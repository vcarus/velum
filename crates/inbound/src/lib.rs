#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Local proxy inbounds: HTTP (`CONNECT` and origin-form), SOCKS5 (`CONNECT` and `UDP ASSOCIATE`),
//! Telegram MTProto (`obfuscated2` with `dd`/`ee` Fake-TLS on `aws-lc-rs`), and TUN dispatch
//! (V001).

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
