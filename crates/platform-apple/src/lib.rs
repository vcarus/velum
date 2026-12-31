#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Apple platform integration: primary physical interface tracking (`NWPathMonitor`), cross-UID
//! process lookup (`pcblist_n` + `proc_pidpath`), and `velum-helper` IPC client (V001).

/// Default Unix domain socket path exposed by `velum-helper` to verified `velumd` instances.
pub const HELPER_ENGINE_SOCKET: &str = "/var/run/velum/helper-engine.sock";

/// Default Unix domain socket path exposed by `velum-helper` for emergency admin lockdown disarm
/// and captive-portal bypass.
pub const HELPER_ADMIN_SOCKET: &str = "/var/run/velum/helper-admin.sock";
