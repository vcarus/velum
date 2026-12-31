#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Policy groups (`select` and `smart` with `PreConnect` failover) and HTTP/UDP latency probers
//! (V001).

/// Policy group selection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Operator-selected active member persisted across reloads.
    Select,
    /// Latency- and failure-aware selector with `PreConnect` failover.
    Smart,
}
