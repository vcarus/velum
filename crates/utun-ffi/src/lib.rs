#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

//! Isolated FFI boundary for Apple `utun` file descriptor batch I/O (`recvmsg_x`/`sendmsg_x`
//! probes and `read`/`write` fallback). This is the sole data-plane crate permitted to contain
//! `unsafe` blocks, each paired with a `SAFETY:` comment (V001).

/// Minimum permitted `utun` MTU enforced by `velum-helper` and `utun-ffi` (V001).
pub const MIN_UTUN_MTU: u16 = 1280;

/// Maximum permitted `utun` MTU enforced by `velum-helper` and `utun-ffi` (V001).
pub const MAX_UTUN_MTU: u16 = 16384;
