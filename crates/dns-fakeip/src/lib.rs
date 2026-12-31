#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Fake-IP allocator (`198.18.0.0/15` and `fd00:198:18::/48`), two-tier DoQ DNS router,
//! `HTTPS`/`SVCB` `NODATA` synthesis, and DDR/DoH canary `NXDOMAIN` suppression (V001).

/// Default IPv4 Fake-IP DNS listener address published on the Velum `utun` service.
pub const DEFAULT_DNS_LISTEN_V4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(198, 18, 0, 2);
