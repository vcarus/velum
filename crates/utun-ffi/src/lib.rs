#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

//! Isolated FFI boundary for Apple `utun` creation, 4-byte address-family framing, probed
//! `recvmsg_x`/`sendmsg_x` batch syscalls with automatic `read`/`write` fallback, and async
//! `AsyncTunDevice` I/O (V001).

use std::fmt;
use std::io;

pub mod batch;
pub mod device;
pub mod framing;
pub mod macos;

#[cfg(test)]
mod tests;

pub use batch::{
    AtomicBatchIoMode, BatchIoMode, probe_batch_io_mode, try_recv_batch, try_send_batch,
};
pub use device::AsyncTunDevice;
pub use framing::{
    AF_INET_FAMILY, DARWIN_AF_INET6_FAMILY, IPV4_MIN_HEADER_LEN, IPV6_MIN_HEADER_LEN, IpFamily,
    LINUX_AF_INET6_FAMILY, UTUN_HEADER_LEN, classify_l3_packet, prepend_utun_header,
    strip_utun_header,
};
pub use macos::{open_kernel_utun, query_utun_ifname, set_interface_mtu};

/// Minimum permitted `utun` MTU enforced by `velum-helper` and `utun-ffi` (V001).
pub const MIN_UTUN_MTU: u16 = 1280;

/// Maximum permitted `utun` MTU enforced by `velum-helper` and `utun-ffi` (V001).
pub const MAX_UTUN_MTU: u16 = 16384;

/// Default maximum number of packets transferred in a single `recvmsg_x`/`sendmsg_x` or fallback
/// batch call (V001).
pub const DEFAULT_BATCH_CAPACITY: usize = 32;

/// Errors returned by `utun` framing, device creation, MTU validation, and batch I/O.
#[derive(Debug)]
pub enum UtunError {
    /// Requested MTU falls outside the inclusive `[MIN_UTUN_MTU, MAX_UTUN_MTU]` range.
    InvalidMtu(u16),
    /// Frame or IP packet is shorter than its required header length.
    ShortFrame(usize),
    /// Address family header or IP version nibble is not IPv4 or IPv6.
    UnsupportedFamily(u32),
    /// 4-byte `utun` family header disagrees with the IP packet version nibble.
    VersionMismatch {
        /// Big-endian 32-bit address family decoded from the `utun` header.
        header_family: u32,
        /// 4-bit version nibble decoded from the first byte of the L3 packet.
        ip_version: u8,
    },
    /// Kernel `utun` control socket operations are only implemented on macOS.
    UnsupportedPlatform,
    /// Underlying operating system I/O failure.
    Io(io::Error),
}

impl fmt::Display for UtunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMtu(mtu) => write!(
                f,
                "invalid utun MTU {mtu}: expected {MIN_UTUN_MTU}..={MAX_UTUN_MTU}"
            ),
            Self::ShortFrame(len) => write!(f, "short utun/IP frame ({len} bytes)"),
            Self::UnsupportedFamily(family) => write!(f, "unsupported address family {family}"),
            Self::VersionMismatch {
                header_family,
                ip_version,
            } => write!(
                f,
                "utun family header {header_family} disagrees with IP version {ip_version}"
            ),
            Self::UnsupportedPlatform => write!(f, "kernel utun creation requires macOS"),
            Self::Io(err) => write!(f, "utun I/O error: {err}"),
        }
    }
}

impl std::error::Error for UtunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidMtu(_)
            | Self::ShortFrame(_)
            | Self::UnsupportedFamily(_)
            | Self::VersionMismatch { .. }
            | Self::UnsupportedPlatform => None,
        }
    }
}

impl From<io::Error> for UtunError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<UtunError> for io::Error {
    fn from(err: UtunError) -> Self {
        match err {
            UtunError::Io(io_err) => io_err,
            UtunError::UnsupportedPlatform => Self::new(io::ErrorKind::Unsupported, err),
            UtunError::InvalidMtu(_)
            | UtunError::ShortFrame(_)
            | UtunError::UnsupportedFamily(_)
            | UtunError::VersionMismatch { .. } => Self::new(io::ErrorKind::InvalidData, err),
        }
    }
}

/// Validates that `mtu` falls inside `[MIN_UTUN_MTU, MAX_UTUN_MTU]` and returns it unchanged.
pub fn validate_utun_mtu(mtu: u16) -> Result<u16, UtunError> {
    if (MIN_UTUN_MTU..=MAX_UTUN_MTU).contains(&mtu) {
        Ok(mtu)
    } else {
        Err(UtunError::InvalidMtu(mtu))
    }
}
