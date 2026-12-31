#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Memory-safe (`#![forbid(unsafe_code)]`) userspace L3 fast path, ICMPv4 Fragmentation Needed /
//! ICMPv6 Packet Too Big synthesis, and `VirtualTcp` stack for Enhanced Mode `utun` (V001).

/// Default `utun` MTU baseline before Milestone 2 macOS MTU sweep probes.
pub const DEFAULT_UTUN_MTU: u16 = 4064;
