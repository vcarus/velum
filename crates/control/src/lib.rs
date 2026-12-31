#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Transport-agnostic control RPC contract shared by `velumd`, `velumctl`, and `Velum.app`
//! (telemetry, live connection snapshots, CST configuration edits, and rule/DNS dry-run testers)
//! (V001).

/// Default Unix domain socket path served by `velumd` for verified local clients.
pub const DEFAULT_CONTROL_SOCKET: &str = "/var/run/velum/velumd.sock";
