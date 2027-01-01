#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc(
    html_logo_url = "https://vcarus.github.io/velum/assets/logo.png",
    html_favicon_url = "https://vcarus.github.io/velum/favicon.png"
)]

//! Root workspace crate for Velum: a privilege-separated, memory-safe macOS proxy client in Rust
//! with lossless Surge-grammar CST profiles, userspace `utun` TCP/UDP networking, two-tier DoQ and
//! Fake-IP DNS, fail-closed `pf` `com.velum` `vif-lockdown`, and in-process `bauta`, `masque`, and
//! Shadowsocks outbounds.
//!
//! # Workspace library crates
//!
//! | Crate | Responsibility |
//! |---|---|
//! | [velum-core-types](../velum_core_types/index.html) | `PacketBuf` (128 B headroom / 32 B tailroom), canonical `TargetAddr`, `DialError`, and async transport traits. |
//! | [velum-config-surge](../velum_config_surge/index.html) | Lossless CST parser/writer for Surge-grammar profiles, `.sgmodule` overlays, and `bauta.toml` import. |
//! | [velum-fetch](../velum_fetch/index.html) | Policy-routed HTTPS resource fetcher and conditional ETag disk cache. |
//! | [velum-dns-fakeip](../velum_dns_fakeip/index.html) | Fake-IP allocator (`198.18.0.0/15`, `fd00:198:18::/48`), two-tier DoQ, canary suppression, and dual-clock sleep recovery. |
//! | [velum-sniff](../velum_sniff/index.html) | Bounded 16 KiB TCP TLS/HTTP and multi-datagram QUIC v1/v2 Initial SNI sniffer. |
//! | [velum-rule-engine](../velum_rule_engine/index.html) | Two-phase rule evaluator with `RuleSetAccelerator` (`DomainTrie` + disjoint CIDR intervals) under `ArcSwap`. |
//! | [velum-netstack-utun](../velum_netstack_utun/index.html) | Userspace L3 fast path, demand-driven timers, ICMP PTB synthesis, RFC 7323 `VirtualTcp`, and UDP NAT. |
//! | [velum-utun-ffi](../velum_utun_ffi/index.html) | Confined `unsafe` Apple `utun` fd creation, batch I/O, and MTU bounds. |
//! | [velum-outbound](../velum_outbound/index.html) | Direct, in-process `bauta` and `masque` (`volto`), Shadowsocks AEAD/SS-2022, and DAG `underlying-proxy` chains. |
//! | [velum-policy-group](../velum_policy_group/index.html) | `select` and `smart` EWMA groups with `PreConnect` early-byte failover and TCP/UDP probers. |
//! | [velum-inbound](../velum_inbound/index.html) | Local HTTP, SOCKS5, Telegram MTProto (`obfuscated2`), and Enhanced Mode `utun` dispatch. |
//! | [velum-control](../velum_control/index.html) | Transport-agnostic control RPC schema, redacted log ring buffer, and `doctor` diagnostics types. |
//! | [velum-platform-apple](../velum_platform_apple/index.html) | `PF_ROUTE` roaming watcher, `LOCAL_PEERTOKEN` Mach-O peer auth, `pcblist_n` burst cache, and `SCM_RIGHTS` helper IPC. |

/// Workspace version string exported for integration test assertions.
pub const WORKSPACE_VERSION: &str = env!("CARGO_PKG_VERSION");
