#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

//! Apple platform integration: primary physical interface tracking, cross-UID local socket process
//! attribution (`pcblist_n` + `proc_pidpath`), hardened Unix peer verification (`LOCAL_PEERTOKEN`
//! + `csops_audittoken`), and typed `velum-helper` `SCM_RIGHTS` IPC (V001).

/// Sole module permitted to invoke macOS Darwin C syscalls lacking a safe std/rustix wrapper
/// (`LOCAL_PEERTOKEN`, `csops_audittoken`, `sysctlbyname` `pcblist_n`, `proc_pidpath`,
/// `getifaddrs`, BSD route query, and `SCM_RIGHTS` `sendmsg`/`recvmsg`, V001).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_ffi;

pub mod helper_ipc;
pub mod interface;
pub mod peer_auth;
pub mod process;

#[cfg(test)]
mod tests;

pub use helper_ipc::{
    AdminHelperRequest, AdminHelperResponse, EngineHelperRequest, EngineHelperResponse,
    HELPER_ADMIN_SOCKET, HELPER_ENGINE_SOCKET, HelperAdminClient, HelperEngineClient,
    HelperIpcError, LockdownModeState, MAX_CAPTIVE_BYPASS_SECS, MAX_HELPER_MTU,
    MAX_IPC_FRAME_BYTES, MIN_HELPER_MTU, ValidatedIfName, recv_frame_with_optional_fd,
    send_frame_with_optional_fd,
};
pub use interface::{
    ConnectedSubnet, NetworkChangeEvent, PhysicalInterfaceMonitor, PrimaryInterface, SocketBinder,
    bind_socket_to_interface, bind_std_udp_socket, bind_tokio_tcp_socket,
    detect_apple_coprocessor_interfaces, detect_connected_subnets,
    detect_local_vm_bridge_interfaces, detect_primary_physical_interface, interface_name_for_index,
    is_apple_coprocessor_ifname, is_apple_ibridge_ipv6, is_local_vm_bridge_ifname,
    is_virtual_bridge_interface_index, is_virtual_or_tunnel_interface,
    resolve_interface_index_by_name, select_primary_physical_candidate, udp_socket_binder,
};
pub use peer_auth::{
    CS_DEBUGGED, CS_HARD, CS_KILL, CS_RUNTIME, CS_VALID, PeerAuthError, PeerAuthPolicy,
    REQUIRED_HARDENED_CS_FLAGS, VerifiedPeer, verify_cdhash_constant_time, verify_unix_peer,
};
pub use process::{
    ProcessInfo, ProcessMemoryStats, current_process_memory_stats, lookup_local_socket_process,
};
