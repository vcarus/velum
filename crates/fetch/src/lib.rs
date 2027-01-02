#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Policy-routed HTTPS fetcher (`rustls` + `rustls-platform-verifier` on `aws-lc-rs`) with atomic
//! `ETag` disk caching for `RULE-SET`, `DOMAIN-SET`, `policy-path`, and `Country.mmdb` (V001).

mod cache;
mod client;
mod error;
mod url;

#[cfg(test)]
mod tests;

pub use cache::{
    CachedResource, CachedResourceMeta, LoadedResource, RefreshOutcome, ResourceCache,
};
pub use client::{
    DEFAULT_FETCH_TIMEOUT, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_REDIRECTS, DEFAULT_USER_AGENT,
    FetchOutcome, FetchedResource, HttpProbeOutcome, ResourceFetcher, SubscriptionUserInfo,
    parse_subscription_userinfo,
};
pub use error::FetchError;
pub use url::{ParsedUrl, Scheme};
