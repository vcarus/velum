#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Policy-routed HTTPS fetcher (`rustls` + `rustls-platform-verifier` on `aws-lc-rs`) with ETag
//! disk caching for `RULE-SET`, `DOMAIN-SET`, `policy-path`, and `Country.mmdb` (V001).

/// Cache metadata recorded alongside a fetched external resource.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CachedResourceMeta {
    /// Optional HTTP `ETag` validator stored on disk.
    pub etag: Option<String>,
}
