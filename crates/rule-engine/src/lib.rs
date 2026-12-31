#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Two-phase Surge rule evaluator backed by an arena byte-trie, IPv4/IPv6 CIDR tables,
//! `maxminddb` `GEOIP`/`IP-ASN` lookup, and `ArcSwap` hot-reload snapshots (V001).

/// Policy action chosen by evaluating a compiled rule snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    /// Send traffic directly out the primary physical interface.
    Direct,
    /// Terminate the flow immediately (TCP `RST` or ICMP unreachable).
    Reject,
    /// Route traffic through the named proxy or policy group.
    Policy(String),
}
