//! Typed `velum-helper` IPC schema, strict parameter validation, `SCM_RIGHTS` file-descriptor
//! framing, and async Unix-socket clients (V001).

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::Interest;
use tokio::net::UnixStream;
use tracing::debug;

/// Default Unix domain socket path exposed by `velum-helper` to verified `velumd` instances.
pub const HELPER_ENGINE_SOCKET: &str = "/var/run/velum/helper-engine.sock";

/// Default Unix domain socket path exposed by `velum-helper` for emergency admin lockdown disarm
/// and captive-portal bypass.
pub const HELPER_ADMIN_SOCKET: &str = "/var/run/velum/helper-admin.sock";

/// Minimum permitted `utun` MTU (RFC 8200 IPv6 minimum MTU, V001).
pub const MIN_HELPER_MTU: u16 = 1280;

/// Maximum permitted `utun` MTU accepted by `velum-helper` (V001).
pub const MAX_HELPER_MTU: u16 = 16_384;

/// Maximum duration in seconds permitted for a temporary captive-portal bypass (V001).
pub const MAX_CAPTIVE_BYPASS_SECS: u16 = 300;

/// Maximum JSON payload frame size accepted on `velum-helper` control sockets (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Maximum excluded CIDR prefixes accepted in one `SetRoutes` request.
const MAX_EXCLUDED_CIDRS: usize = 256;

/// Maximum DNS server addresses accepted in one `PublishDns` request.
const MAX_DNS_SERVERS: usize = 8;

/// Maximum bypass hosts accepted in one `SetSystemProxy` request.
const MAX_SKIP_HOSTS: usize = 256;

/// Error returned by `velum-helper` IPC validation, framing, serialization, or remote execution.
#[derive(Debug)]
pub enum HelperIpcError {
    /// Request parameter failed validation (invalid `utun` name, out-of-range MTU, malformed CIDR,
    /// invalid UUID, port 0, or bypass duration out of bounds).
    Validation(String),
    /// Frame exceeded [`MAX_IPC_FRAME_BYTES`], was empty, or ended prematurely.
    Framing(String),
    /// JSON encoding or decoding failed.
    Codec(serde_json::Error),
    /// Underlying Unix domain socket I/O error.
    Io(io::Error),
    /// `velum-helper` returned an explicit error response or omitted an expected file descriptor.
    Remote(String),
}

impl fmt::Display for HelperIpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(msg) => write!(f, "helper IPC validation error: {msg}"),
            Self::Framing(msg) => write!(f, "helper IPC framing error: {msg}"),
            Self::Codec(err) => write!(f, "helper IPC JSON codec error: {err}"),
            Self::Io(err) => write!(f, "helper IPC I/O error: {err}"),
            Self::Remote(msg) => write!(f, "velum-helper rejected request: {msg}"),
        }
    }
}

impl std::error::Error for HelperIpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Codec(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Validation(_) | Self::Framing(_) | Self::Remote(_) => None,
        }
    }
}

impl From<io::Error> for HelperIpcError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for HelperIpcError {
    fn from(err: serde_json::Error) -> Self {
        Self::Codec(err)
    }
}

/// Strictly validated `utun[0-9]{1,4}` interface name preventing `pf` rule injection (V001).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ValidatedIfName(String);

impl ValidatedIfName {
    /// Parses `name`, accepting only `utun` followed by 1 to 4 ASCII digits.
    pub fn parse(name: &str) -> Result<Self, HelperIpcError> {
        let Some(digits) = name.strip_prefix("utun") else {
            return Err(HelperIpcError::Validation(format!(
                "interface name '{name}' must match utun[0-9]{{1,4}}"
            )));
        };
        if !(1..=4).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HelperIpcError::Validation(format!(
                "interface name '{name}' must match utun[0-9]{{1,4}}"
            )));
        }
        Ok(Self(name.to_owned()))
    }

    /// Returns the validated interface name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ValidatedIfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ValidatedIfName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// State machine reported by `velum-helper` for `pf` anchor `com.velum` `vif-lockdown` (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LockdownModeState {
    /// `com.velum` anchor is not armed and normal host networking is active.
    Disarmed,
    /// Fail-closed `vif-lockdown` is armed with an active `utun` interface attached.
    ArmedLockdown {
        /// Active `utun` interface permitted by `pf` rule 2.
        utun_name: ValidatedIfName,
    },
    /// Fail-closed hold after unexpected `velumd` disconnect; `utun` rule removed so zero packets
    /// leak until `velumd` reconnects or an admin explicitly disarms lockdown.
    LockdownHold,
    /// Fail-open Enhanced Mode with non-`_velum` port `53`/`853` DNS leak guard only.
    ArmedFailOpen,
    /// Temporary time-bounded bypass allowing hotel/airport captive-portal login.
    CaptivePortalBypass {
        /// Seconds remaining before lockdown automatically re-arms.
        remaining_secs: u64,
    },
}

/// Validated verb sent by authenticated `velumd` to `velum-helper` over [`HELPER_ENGINE_SOCKET`]
/// (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum EngineHelperRequest {
    /// Liveness check.
    Ping,
    /// Queries current lockdown mode and `pf` anchor status from `velum-helper`.
    GetStatus,
    /// Temporarily relaxes `vif-lockdown` for `duration_secs` (`1..=300`) for captive-portal login.
    CaptivePortalBypass {
        /// Bypass duration in seconds, strictly bounded to `1..=300`.
        duration_secs: u16,
    },
    /// Creates and configures one `utun` interface and hands its descriptor back over `SCM_RIGHTS`.
    OpenUtun {
        /// Interface MTU in `1280..=16384`.
        mtu: u16,
        /// Whether to assign the IPv6 Fake-IP prefix (`fd00:198:18::1/64`) onto the `utun`.
        ipv6_vif: bool,
    },
    /// Installs split default routes onto `utun_name` plus optional `lo0` `RTF_REJECT` routes.
    SetRoutes {
        /// Active `utun` interface name.
        utun_name: ValidatedIfName,
        /// Whether IPv6 routes point to `utun_name` (`true`) or `lo0` `RTF_REJECT` (`false`).
        ipv6_vif: bool,
        /// Whether IPv4 fallback reject prefixes are installed under `vif-lockdown`.
        vif_lockdown: bool,
        /// Whether private RFC 1918 / link-local prefixes are captured into `utun`.
        include_local_networks: bool,
        /// Explicit CIDR exclusions (`tun-excluded-routes`).
        excluded_cidrs: Vec<String>,
    },
    /// Removes routes installed by Velum.
    ClearRoutes,
    /// Publishes temporary `SCDynamicStore` IPv4/IPv6/DNS primary override keys.
    PublishDns {
        /// Canonical UUID identifying the temporary `SCDynamicStore` service key.
        service_uuid: String,
        /// DNS server IP addresses advertised to `configd`.
        dns_servers: Vec<IpAddr>,
        /// Whether IPv6 VIF DNS is active.
        ipv6_vif: bool,
    },
    /// Removes temporary `SCDynamicStore` DNS keys published by Velum.
    UnpublishDns,
    /// Arms `pf` anchor `com.velum` according to `vif_lockdown` and `include_local_networks`.
    ArmPf {
        /// Enables fail-closed `vif-lockdown` catch-all block rule when `true`.
        vif_lockdown: bool,
        /// Controls whether private LAN / mDNS bypass rules are omitted (`true`) or included.
        include_local_networks: bool,
        /// Controls whether non-`_velum` IPv6 physical egress follows dual-stack VIF policy.
        ipv6_vif: bool,
        /// Active `utun` interface permitted by `pf` rule 2 (`None` enters `LockdownHold`).
        utun_name: Option<ValidatedIfName>,
    },
    /// Disarms `pf` anchor `com.velum` and releases the `pfctl -E` reference token.
    DisarmPf,
    /// Configures macOS system HTTP and/or SOCKS5 proxy settings pointing at local `velumd` ports.
    SetSystemProxy {
        /// Optional non-zero local HTTP proxy listen port.
        http_port: Option<u16>,
        /// Optional non-zero local SOCKS5 proxy listen port.
        socks_port: Option<u16>,
        /// Hostnames/patterns skipped by the macOS system proxy.
        skip_hosts: Vec<String>,
    },
    /// Clears macOS system proxy settings configured by Velum.
    ClearSystemProxy,
}

impl EngineHelperRequest {
    /// Validates every parameter bound before sending or executing the privileged verb (V001).
    pub fn validate(&self) -> Result<(), HelperIpcError> {
        match self {
            Self::Ping
            | Self::GetStatus
            | Self::ClearRoutes
            | Self::UnpublishDns
            | Self::DisarmPf
            | Self::ClearSystemProxy => Ok(()),
            Self::CaptivePortalBypass { duration_secs } => {
                if *duration_secs == 0 || *duration_secs > MAX_CAPTIVE_BYPASS_SECS {
                    return Err(HelperIpcError::Validation(format!(
                        "captive bypass duration {duration_secs}s outside permitted range 1..={MAX_CAPTIVE_BYPASS_SECS}s"
                    )));
                }
                Ok(())
            }
            Self::OpenUtun { mtu, .. } => {
                if !(MIN_HELPER_MTU..=MAX_HELPER_MTU).contains(mtu) {
                    return Err(HelperIpcError::Validation(format!(
                        "MTU {mtu} outside permitted range {MIN_HELPER_MTU}..={MAX_HELPER_MTU}"
                    )));
                }
                Ok(())
            }
            Self::SetRoutes {
                utun_name,
                excluded_cidrs,
                ..
            } => {
                let _ = ValidatedIfName::parse(utun_name.as_str())?;
                if excluded_cidrs.len() > MAX_EXCLUDED_CIDRS {
                    return Err(HelperIpcError::Validation(format!(
                        "excluded_cidrs length {} exceeds maximum {MAX_EXCLUDED_CIDRS}",
                        excluded_cidrs.len()
                    )));
                }
                for cidr in excluded_cidrs {
                    validate_cidr(cidr)?;
                }
                Ok(())
            }
            Self::PublishDns {
                service_uuid,
                dns_servers,
                ..
            } => {
                validate_uuid(service_uuid)?;
                if dns_servers.is_empty() || dns_servers.len() > MAX_DNS_SERVERS {
                    return Err(HelperIpcError::Validation(format!(
                        "dns_servers count must be in 1..={MAX_DNS_SERVERS}"
                    )));
                }
                Ok(())
            }
            Self::ArmPf { utun_name, .. } => {
                if let Some(name) = utun_name {
                    let _ = ValidatedIfName::parse(name.as_str())?;
                }
                Ok(())
            }
            Self::SetSystemProxy {
                http_port,
                socks_port,
                skip_hosts,
            } => {
                if http_port.is_none() && socks_port.is_none() {
                    return Err(HelperIpcError::Validation(
                        "SetSystemProxy requires at least one of http_port or socks_port".into(),
                    ));
                }
                if *http_port == Some(0) || *socks_port == Some(0) {
                    return Err(HelperIpcError::Validation(
                        "system proxy ports must be non-zero (1..=65535)".into(),
                    ));
                }
                if skip_hosts.len() > MAX_SKIP_HOSTS {
                    return Err(HelperIpcError::Validation(format!(
                        "skip_hosts length {} exceeds maximum {MAX_SKIP_HOSTS}",
                        skip_hosts.len()
                    )));
                }
                for host in skip_hosts {
                    if host.is_empty()
                        || host.len() > 255
                        || !host.bytes().all(|b| (0x21..=0x7E).contains(&b))
                    {
                        return Err(HelperIpcError::Validation(format!(
                            "invalid skip_host entry '{host}'"
                        )));
                    }
                }
                Ok(())
            }
        }
    }
}

/// Response returned by `velum-helper` on [`HELPER_ENGINE_SOCKET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EngineHelperResponse {
    /// Reply to [`EngineHelperRequest::Ping`].
    Pong,
    /// Reply to [`EngineHelperRequest::GetStatus`] and
    /// [`EngineHelperRequest::CaptivePortalBypass`].
    Status {
        /// Current lockdown state machine status.
        mode: LockdownModeState,
        /// `true` when `pf` anchor `com.velum` is loaded.
        pf_anchor_loaded: bool,
    },
    /// Reply to [`EngineHelperRequest::OpenUtun`], delivered alongside the `utun` `OwnedFd` via
    /// `SCM_RIGHTS`.
    UtunOpened {
        /// Validated name of the newly opened `utun` interface.
        utun_name: ValidatedIfName,
        /// Configured interface MTU.
        mtu: u16,
    },
    /// Generic success reply for state-mutating verbs.
    Ok,
    /// Explicit error message explaining why `velum-helper` refused or failed the verb.
    Error {
        /// Diagnostic error detail.
        message: String,
    },
}

/// Validated verb sent by an authenticated console admin (`velumctl` / `Velum.app`) over
/// [`HELPER_ADMIN_SOCKET`] (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case")]
pub enum AdminHelperRequest {
    /// Queries current lockdown mode, `pf` anchor status, and engine connection status.
    GetStatus,
    /// Immediately disarms `com.velum` lockdown and restores host networking even if `velumd` is
    /// dead or crash-looping.
    EmergencyDisarmLockdown,
    /// Temporarily relaxes `vif-lockdown` for `duration_secs` (`1..=300`) for captive-portal login.
    CaptivePortalBypass {
        /// Bypass duration in seconds, strictly bounded to `1..=300`.
        duration_secs: u16,
    },
}

impl AdminHelperRequest {
    /// Validates admin request parameter bounds before sending or executing (V001).
    pub fn validate(&self) -> Result<(), HelperIpcError> {
        match self {
            Self::GetStatus | Self::EmergencyDisarmLockdown => Ok(()),
            Self::CaptivePortalBypass { duration_secs } => {
                if *duration_secs == 0 || *duration_secs > MAX_CAPTIVE_BYPASS_SECS {
                    return Err(HelperIpcError::Validation(format!(
                        "captive bypass duration {duration_secs}s outside permitted range 1..={MAX_CAPTIVE_BYPASS_SECS}s"
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Response returned by `velum-helper` on [`HELPER_ADMIN_SOCKET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdminHelperResponse {
    /// Reply to [`AdminHelperRequest::GetStatus`].
    Status {
        /// Current lockdown state machine status.
        mode: LockdownModeState,
        /// `true` when `pf` anchor `com.velum` is loaded.
        pf_anchor_loaded: bool,
        /// `true` when an authenticated `velumd` engine is currently connected.
        engine_connected: bool,
    },
    /// Reply confirming a state transition on admin disarm or captive-portal bypass.
    Ok {
        /// Resulting lockdown state after applying the admin request.
        mode: LockdownModeState,
    },
    /// Explicit error response from `velum-helper`.
    Error {
        /// Diagnostic error detail.
        message: String,
    },
}

fn validate_cidr(raw: &str) -> Result<(), HelperIpcError> {
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(HelperIpcError::Validation(format!(
            "CIDR '{raw}' contains whitespace or control characters"
        )));
    }
    let Some((ip_part, prefix_part)) = raw.split_once('/') else {
        return Err(HelperIpcError::Validation(format!(
            "CIDR '{raw}' must include '/prefix'"
        )));
    };
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| HelperIpcError::Validation(format!("invalid CIDR prefix in '{raw}'")))?;
    if ip_part.parse::<Ipv4Addr>().is_ok() {
        if prefix <= 32 {
            return Ok(());
        }
    } else if ip_part.parse::<Ipv6Addr>().is_ok() && prefix <= 128 {
        return Ok(());
    }
    Err(HelperIpcError::Validation(format!(
        "invalid IP or prefix length in CIDR '{raw}'"
    )))
}

fn validate_uuid(raw: &str) -> Result<(), HelperIpcError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return Err(HelperIpcError::Validation(format!(
            "service_uuid '{raw}' must be a 36-character canonical UUID"
        )));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(HelperIpcError::Validation(format!(
                    "service_uuid '{raw}' missing hyphen separator"
                )));
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(HelperIpcError::Validation(format!(
                "service_uuid '{raw}' contains non-hex character"
            )));
        }
    }
    Ok(())
}

/// Sends a length-prefixed JSON payload frame over a Unix domain socket, optionally attaching one
/// file descriptor via `SCM_RIGHTS` on the first write segment (V001).
///
/// On Darwin/macOS, callers transferring a socket descriptor (`utun`, UDP, or Unix) should keep
/// their own copy open until the peer confirms receipt (for example on the next RPC verb) because
/// XNU's `unp_gc` can `sorflush` an in-flight socket whose last user-space fd closed before
/// `recvmsg`.
pub async fn send_frame_with_optional_fd(
    stream: &UnixStream,
    payload: &[u8],
    fd: Option<BorrowedFd<'_>>,
) -> Result<(), HelperIpcError> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(HelperIpcError::Framing(format!(
            "payload length {} outside 1..={MAX_IPC_FRAME_BYTES}",
            payload.len()
        )));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| HelperIpcError::Framing("payload length overflow".into()))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(payload);

    let mut written = 0usize;
    let mut pending_fd = fd;
    while written < frame.len() {
        let slice = &frame[written..];
        let fd_to_send = pending_fd;
        let n = stream
            .async_io(Interest::WRITABLE, || {
                sendmsg_nonblocking(stream.as_fd(), slice, fd_to_send)
            })
            .await?;
        if n == 0 {
            return Err(HelperIpcError::Framing(
                "Unix socket closed before frame write completed".into(),
            ));
        }
        // Once at least one payload byte has been accepted by the kernel, the `SCM_RIGHTS`
        // control message has been queued and must not be re-sent on subsequent partial writes.
        pending_fd = None;
        written += n;
    }
    Ok(())
}

/// Receives a length-prefixed payload frame and optional `SCM_RIGHTS` file descriptor (marked
/// `FD_CLOEXEC`) from a Unix domain socket (V001).
pub async fn recv_frame_with_optional_fd(
    stream: &UnixStream,
) -> Result<(Vec<u8>, Option<OwnedFd>), HelperIpcError> {
    let mut hdr = [0u8; 4];
    let mut hdr_read = 0usize;
    let mut received_fd: Option<OwnedFd> = None;

    while hdr_read < hdr.len() {
        let (n, maybe_fd) = stream
            .async_io(Interest::READABLE, || {
                recvmsg_nonblocking(stream.as_fd(), &mut hdr[hdr_read..])
            })
            .await?;
        if let Some(fd) = maybe_fd {
            if received_fd.is_some() {
                drop(received_fd);
                drop(fd);
                return Err(HelperIpcError::Framing(
                    "received more than one SCM_RIGHTS descriptor in a single IPC frame".into(),
                ));
            }
            received_fd = Some(fd);
        }
        if n == 0 {
            return Err(HelperIpcError::Framing(
                "unexpected EOF while reading IPC frame header".into(),
            ));
        }
        hdr_read += n;
    }

    let payload_len = usize::try_from(u32::from_be_bytes(hdr))
        .map_err(|_| HelperIpcError::Framing("frame length overflow".into()))?;
    if payload_len == 0 || payload_len > MAX_IPC_FRAME_BYTES {
        return Err(HelperIpcError::Framing(format!(
            "incoming frame length {payload_len} outside 1..={MAX_IPC_FRAME_BYTES}"
        )));
    }

    let mut payload = vec![0u8; payload_len];
    let mut body_read = 0usize;
    while body_read < payload_len {
        let (n, maybe_fd) = stream
            .async_io(Interest::READABLE, || {
                recvmsg_nonblocking(stream.as_fd(), &mut payload[body_read..])
            })
            .await?;
        if let Some(fd) = maybe_fd {
            if received_fd.is_some() {
                drop(received_fd);
                drop(fd);
                return Err(HelperIpcError::Framing(
                    "received more than one SCM_RIGHTS descriptor in a single IPC frame".into(),
                ));
            }
            received_fd = Some(fd);
        }
        if n == 0 {
            return Err(HelperIpcError::Framing(
                "unexpected EOF while reading IPC frame payload".into(),
            ));
        }
        body_read += n;
    }

    Ok((payload, received_fd))
}

#[cfg(target_os = "macos")]
fn sendmsg_nonblocking(
    sock: BorrowedFd<'_>,
    data: &[u8],
    attach_fd: Option<BorrowedFd<'_>>,
) -> io::Result<usize> {
    crate::macos_ffi::sendmsg_with_optional_fd(sock, data, attach_fd)
}

#[cfg(target_os = "macos")]
fn recvmsg_nonblocking(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, Option<OwnedFd>)> {
    crate::macos_ffi::recvmsg_with_optional_fd(sock, buf)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn sendmsg_nonblocking(
    sock: BorrowedFd<'_>,
    data: &[u8],
    attach_fd: Option<BorrowedFd<'_>>,
) -> io::Result<usize> {
    use rustix::io::IoSlice;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

    let iov = [IoSlice::new(data)];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds_storage = attach_fd.map(|fd| [fd]);
    if let Some(fds) = fds_storage.as_ref()
        && !control.push(SendAncillaryMessage::ScmRights(fds))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "failed to encode SCM_RIGHTS ancillary buffer",
        ));
    }
    sendmsg(sock, &iov, &mut control, SendFlags::empty()).map_err(io::Error::from)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn recvmsg_nonblocking(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, Option<OwnedFd>)> {
    use rustix::io::IoSliceMut;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};

    let mut iov = [IoSliceMut::new(buf)];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();

    let msg = recvmsg(sock, &mut iov, &mut control, flags).map_err(io::Error::from)?;
    let mut received_fds: Vec<OwnedFd> = Vec::new();
    for cmsg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = cmsg {
            for fd in fds {
                let _ = rustix::io::ioctl_fioclex(&fd);
                received_fds.push(fd);
            }
        }
    }
    if msg.flags.contains(ReturnFlags::CTRUNC) {
        drop(received_fds);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS control message truncated (MSG_CTRUNC)",
        ));
    }
    if received_fds.len() > 1 {
        let count = received_fds.len();
        drop(received_fds);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("received {count} SCM_RIGHTS descriptors in one message; maximum is 1"),
        ));
    }
    Ok((msg.bytes, received_fds.pop()))
}

/// Async IPC client used by `velumd` to invoke privileged verbs on `velum-helper` over
/// [`HELPER_ENGINE_SOCKET`] (V001).
pub struct HelperEngineClient {
    stream: UnixStream,
}

impl HelperEngineClient {
    /// Connects to `velum-helper` at `path` (typically [`HELPER_ENGINE_SOCKET`]).
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, HelperIpcError> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self { stream })
    }

    /// Wraps an already connected [`UnixStream`] (useful for in-process socketpair tests).
    #[must_use]
    pub const fn from_stream(stream: UnixStream) -> Self {
        Self { stream }
    }

    /// Validates, serializes, and sends `req`, returning the decoded [`EngineHelperResponse`] plus
    /// any `SCM_RIGHTS` file descriptor attached by `velum-helper`.
    pub async fn request(
        &mut self,
        req: &EngineHelperRequest,
    ) -> Result<(EngineHelperResponse, Option<OwnedFd>), HelperIpcError> {
        req.validate()?;
        let body = serde_json::to_vec(req)?;
        debug!(bytes = body.len(), "sending velum-helper engine request");
        send_frame_with_optional_fd(&self.stream, &body, None).await?;
        let (reply_bytes, fd) = recv_frame_with_optional_fd(&self.stream).await?;
        if fd.is_some() && !matches!(req, EngineHelperRequest::OpenUtun { .. }) {
            drop(fd);
            return Err(HelperIpcError::Framing(
                "unexpected SCM_RIGHTS file descriptor on non-OpenUtun helper reply".into(),
            ));
        }
        let resp: EngineHelperResponse = serde_json::from_slice(&reply_bytes)?;
        Ok((resp, fd))
    }

    /// Verifies liveness of `velum-helper`.
    pub async fn ping(&mut self) -> Result<(), HelperIpcError> {
        match self.request(&EngineHelperRequest::Ping).await? {
            (EngineHelperResponse::Pong, _) => Ok(()),
            (EngineHelperResponse::Error { message }, _) => Err(HelperIpcError::Remote(message)),
            (other, _) => Err(HelperIpcError::Remote(format!(
                "unexpected Ping reply: {other:?}"
            ))),
        }
    }

    /// Queries `velum-helper` for its active lockdown state machine mode and `pf` anchor state.
    pub async fn get_status(&mut self) -> Result<(LockdownModeState, bool), HelperIpcError> {
        match self.request(&EngineHelperRequest::GetStatus).await? {
            (
                EngineHelperResponse::Status {
                    mode,
                    pf_anchor_loaded,
                },
                _,
            ) => Ok((mode, pf_anchor_loaded)),
            (EngineHelperResponse::Error { message }, _) => Err(HelperIpcError::Remote(message)),
            (other, _) => Err(HelperIpcError::Remote(format!(
                "unexpected GetStatus reply: {other:?}"
            ))),
        }
    }

    /// Activates a time-bounded captive-portal bypass (`1..=300` seconds) over the engine socket.
    pub async fn captive_portal_bypass(
        &mut self,
        duration_secs: u16,
    ) -> Result<(LockdownModeState, bool), HelperIpcError> {
        match self
            .request(&EngineHelperRequest::CaptivePortalBypass { duration_secs })
            .await?
        {
            (
                EngineHelperResponse::Status {
                    mode,
                    pf_anchor_loaded,
                },
                _,
            ) => Ok((mode, pf_anchor_loaded)),
            (EngineHelperResponse::Error { message }, _) => Err(HelperIpcError::Remote(message)),
            (other, _) => Err(HelperIpcError::Remote(format!(
                "unexpected CaptivePortalBypass reply: {other:?}"
            ))),
        }
    }

    /// Requests a freshly configured `utun` interface and returns its validated name and `OwnedFd`.
    pub async fn open_utun(
        &mut self,
        mtu: u16,
        ipv6_vif: bool,
    ) -> Result<(ValidatedIfName, OwnedFd), HelperIpcError> {
        let req = EngineHelperRequest::OpenUtun { mtu, ipv6_vif };
        match self.request(&req).await? {
            (EngineHelperResponse::UtunOpened { utun_name, .. }, Some(fd)) => Ok((utun_name, fd)),
            (EngineHelperResponse::UtunOpened { .. }, None) => Err(HelperIpcError::Remote(
                "velum-helper returned UtunOpened without an SCM_RIGHTS file descriptor".into(),
            )),
            (EngineHelperResponse::Error { message }, _) => Err(HelperIpcError::Remote(message)),
            (other, _) => Err(HelperIpcError::Remote(format!(
                "unexpected OpenUtun reply: {other:?}"
            ))),
        }
    }

    /// Requests `velum-helper` to install routes onto `utun_name`.
    pub async fn set_routes(
        &mut self,
        utun_name: ValidatedIfName,
        ipv6_vif: bool,
        vif_lockdown: bool,
        include_local_networks: bool,
        excluded_cidrs: Vec<String>,
    ) -> Result<(), HelperIpcError> {
        expect_engine_ok(
            self.request(&EngineHelperRequest::SetRoutes {
                utun_name,
                ipv6_vif,
                vif_lockdown,
                include_local_networks,
                excluded_cidrs,
            })
            .await?,
        )
    }

    /// Requests `velum-helper` to clear routes installed by Velum.
    pub async fn clear_routes(&mut self) -> Result<(), HelperIpcError> {
        expect_engine_ok(self.request(&EngineHelperRequest::ClearRoutes).await?)
    }

    /// Requests `velum-helper` to publish temporary `SCDynamicStore` DNS keys.
    pub async fn publish_dns(
        &mut self,
        service_uuid: String,
        dns_servers: Vec<IpAddr>,
        ipv6_vif: bool,
    ) -> Result<(), HelperIpcError> {
        expect_engine_ok(
            self.request(&EngineHelperRequest::PublishDns {
                service_uuid,
                dns_servers,
                ipv6_vif,
            })
            .await?,
        )
    }

    /// Requests `velum-helper` to remove temporary `SCDynamicStore` DNS keys.
    pub async fn unpublish_dns(&mut self) -> Result<(), HelperIpcError> {
        expect_engine_ok(self.request(&EngineHelperRequest::UnpublishDns).await?)
    }

    /// Requests `velum-helper` to arm `pf` anchor `com.velum`.
    pub async fn arm_pf(
        &mut self,
        vif_lockdown: bool,
        include_local_networks: bool,
        ipv6_vif: bool,
        utun_name: Option<ValidatedIfName>,
    ) -> Result<(), HelperIpcError> {
        expect_engine_ok(
            self.request(&EngineHelperRequest::ArmPf {
                vif_lockdown,
                include_local_networks,
                ipv6_vif,
                utun_name,
            })
            .await?,
        )
    }

    /// Requests `velum-helper` to disarm `pf` anchor `com.velum`.
    pub async fn disarm_pf(&mut self) -> Result<(), HelperIpcError> {
        expect_engine_ok(self.request(&EngineHelperRequest::DisarmPf).await?)
    }

    /// Requests `velum-helper` to configure macOS system proxy settings.
    pub async fn set_system_proxy(
        &mut self,
        http_port: Option<u16>,
        socks_port: Option<u16>,
        skip_hosts: Vec<String>,
    ) -> Result<(), HelperIpcError> {
        expect_engine_ok(
            self.request(&EngineHelperRequest::SetSystemProxy {
                http_port,
                socks_port,
                skip_hosts,
            })
            .await?,
        )
    }

    /// Requests `velum-helper` to clear macOS system proxy settings.
    pub async fn clear_system_proxy(&mut self) -> Result<(), HelperIpcError> {
        expect_engine_ok(self.request(&EngineHelperRequest::ClearSystemProxy).await?)
    }
}

fn expect_engine_ok(reply: (EngineHelperResponse, Option<OwnedFd>)) -> Result<(), HelperIpcError> {
    if reply.1.is_some() {
        drop(reply.1);
        return Err(HelperIpcError::Framing(
            "unexpected SCM_RIGHTS file descriptor on helper Ok reply".into(),
        ));
    }
    match reply.0 {
        EngineHelperResponse::Ok => Ok(()),
        EngineHelperResponse::Error { message } => Err(HelperIpcError::Remote(message)),
        other => Err(HelperIpcError::Remote(format!(
            "unexpected helper reply: {other:?}"
        ))),
    }
}

/// Async IPC client used by `velumctl` and `Velum.app` to invoke admin lockdown verbs over
/// [`HELPER_ADMIN_SOCKET`] (V001).
pub struct HelperAdminClient {
    stream: UnixStream,
}

impl HelperAdminClient {
    /// Connects to `velum-helper` at `path` (typically [`HELPER_ADMIN_SOCKET`]).
    pub async fn connect(path: impl AsRef<Path>) -> Result<Self, HelperIpcError> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self { stream })
    }

    /// Wraps an already connected [`UnixStream`].
    #[must_use]
    pub const fn from_stream(stream: UnixStream) -> Self {
        Self { stream }
    }

    /// Validates, serializes, and sends `req`, returning the decoded [`AdminHelperResponse`].
    pub async fn request(
        &mut self,
        req: &AdminHelperRequest,
    ) -> Result<AdminHelperResponse, HelperIpcError> {
        req.validate()?;
        let body = serde_json::to_vec(req)?;
        send_frame_with_optional_fd(&self.stream, &body, None).await?;
        let (reply_bytes, fd) = recv_frame_with_optional_fd(&self.stream).await?;
        if fd.is_some() {
            drop(fd);
            return Err(HelperIpcError::Framing(
                "unexpected SCM_RIGHTS file descriptor on helper admin reply".into(),
            ));
        }
        let resp: AdminHelperResponse = serde_json::from_slice(&reply_bytes)?;
        Ok(resp)
    }

    /// Queries the helper's lockdown state machine status.
    pub async fn get_status(&mut self) -> Result<AdminHelperResponse, HelperIpcError> {
        self.request(&AdminHelperRequest::GetStatus).await
    }

    /// Disarms fail-closed `vif-lockdown` immediately.
    pub async fn emergency_disarm_lockdown(&mut self) -> Result<LockdownModeState, HelperIpcError> {
        match self
            .request(&AdminHelperRequest::EmergencyDisarmLockdown)
            .await?
        {
            AdminHelperResponse::Ok { mode } => Ok(mode),
            AdminHelperResponse::Error { message } => Err(HelperIpcError::Remote(message)),
            other => Err(HelperIpcError::Remote(format!(
                "unexpected EmergencyDisarmLockdown reply: {other:?}"
            ))),
        }
    }

    /// Activates a time-bounded captive-portal bypass (`1..=300` seconds).
    pub async fn captive_portal_bypass(
        &mut self,
        duration_secs: u16,
    ) -> Result<LockdownModeState, HelperIpcError> {
        match self
            .request(&AdminHelperRequest::CaptivePortalBypass { duration_secs })
            .await?
        {
            AdminHelperResponse::Ok { mode } => Ok(mode),
            AdminHelperResponse::Error { message } => Err(HelperIpcError::Remote(message)),
            other => Err(HelperIpcError::Remote(format!(
                "unexpected CaptivePortalBypass reply: {other:?}"
            ))),
        }
    }
}
