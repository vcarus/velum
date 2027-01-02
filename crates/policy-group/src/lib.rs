#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Policy groups (`select` and `smart` with `PreConnect` failover), HTTP/UDP latency probers, and
//! DAG policy registry (V001).

mod error;
mod probe;
mod registry;
mod select;
mod smart;
#[cfg(test)]
mod tests;

pub use error::{GroupError, ProbeError};
pub use probe::{DEFAULT_UDP_PROBE_DOMAIN, probe_tcp_http, probe_udp_dns, probe_udp_dns_domain};
pub use registry::{
    GroupProbeReport, GroupSnapshot, GroupSpec, MemberProbeOutcome, MemberScoreSnapshot,
    PolicyNode, PolicyRegistry, PriorityMultiplierFn, ProbeTarget,
};
pub use select::{SelectGroup, SelectionPersistence};
pub use smart::{
    MAX_SMART_DECISION_LOG, MemberStats, SmartConfig, SmartDecisionRecord, SmartGroup,
    SmartGroupState, SmartMemberState,
};

/// Policy group selection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    /// Operator-selected active member persisted across reloads.
    Select,
    /// Latency- and failure-aware selector with `PreConnect` failover.
    Smart,
}
