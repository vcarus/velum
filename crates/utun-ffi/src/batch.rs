//! Probed non-blocking batch syscall datapath (`recvmsg_x`/`sendmsg_x` on macOS with automatic
//! atomic downgrade to `rustix::io::read`/`write` fallback, V001).

use std::io::{self, IoSlice};
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicU8, Ordering};

use bytes::BytesMut;
use rustix::io::Errno;

use crate::DEFAULT_BATCH_CAPACITY;

/// Active batch I/O syscall mode for a `utun` or datagram socket file descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchIoMode {
    /// Darwin `recvmsg_x`/`sendmsg_x` batch syscalls (up to [`DEFAULT_BATCH_CAPACITY`] frames per
    /// syscall), downgrading automatically on `ENOTSUP`/`EOPNOTSUPP`/`ENOSYS`/`EINVAL`.
    SendRecvMsgX,
    /// Portable non-blocking `read`/`write` loop draining until `EAGAIN`/`WouldBlock` or batch
    /// limit.
    ReadWriteFallback,
}

const MODE_SEND_RECV_MSG_X: u8 = 0;
const MODE_READ_WRITE_FALLBACK: u8 = 1;

/// Atomic cell tracking the live [`BatchIoMode`] for one descriptor so concurrent readers and
/// writers share one-shot downgrade state without locks.
#[derive(Debug)]
pub struct AtomicBatchIoMode {
    raw: AtomicU8,
}

impl AtomicBatchIoMode {
    /// Creates an atomic mode cell initialized to `mode`.
    #[must_use]
    pub const fn new(mode: BatchIoMode) -> Self {
        let encoded = match mode {
            BatchIoMode::SendRecvMsgX => MODE_SEND_RECV_MSG_X,
            BatchIoMode::ReadWriteFallback => MODE_READ_WRITE_FALLBACK,
        };
        Self {
            raw: AtomicU8::new(encoded),
        }
    }

    /// Loads the current [`BatchIoMode`].
    #[must_use]
    pub fn load(&self) -> BatchIoMode {
        match self.raw.load(Ordering::Relaxed) {
            MODE_SEND_RECV_MSG_X => BatchIoMode::SendRecvMsgX,
            _ => BatchIoMode::ReadWriteFallback,
        }
    }

    /// Stores a new [`BatchIoMode`].
    pub fn store(&self, mode: BatchIoMode) {
        let encoded = match mode {
            BatchIoMode::SendRecvMsgX => MODE_SEND_RECV_MSG_X,
            BatchIoMode::ReadWriteFallback => MODE_READ_WRITE_FALLBACK,
        };
        self.raw.store(encoded, Ordering::Relaxed);
    }

    /// Atomically transitions from [`BatchIoMode::SendRecvMsgX`] to
    /// [`BatchIoMode::ReadWriteFallback`], returning `true` only on the first transition so
    /// callers can emit a single diagnostic log line.
    pub fn downgrade_to_fallback(&self) -> bool {
        self.raw.swap(MODE_READ_WRITE_FALLBACK, Ordering::Relaxed) == MODE_SEND_RECV_MSG_X
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod darwin_msgx {
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;
    use std::os::fd::{AsRawFd as _, BorrowedFd};
    use std::ptr;

    use super::{
        AtomicBatchIoMode, BatchIoMode, try_recv_batch_fallback_with_scratch,
        try_send_batch_fallback, try_send_l3_batch_fallback,
    };
    use crate::DEFAULT_BATCH_CAPACITY;

    /// Darwin XNU `struct msghdr_x` layout from `bsd/sys/socket_private.h` (matched against
    /// `volto/nwflow/shim.c` and `quinn-udp`, volto D145).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MsghdrX {
        pub msg_name: *mut c_void,
        pub msg_namelen: libc::socklen_t,
        pub msg_iov: *mut libc::iovec,
        pub msg_iovlen: c_int,
        pub msg_control: *mut c_void,
        pub msg_controllen: libc::socklen_t,
        pub msg_flags: c_int,
        pub msg_datalen: libc::size_t,
    }

    impl MsghdrX {
        const fn zeroed() -> Self {
            Self {
                msg_name: ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: ptr::null_mut(),
                msg_iovlen: 0,
                msg_control: ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                msg_datalen: 0,
            }
        }
    }

    unsafe extern "C" {
        /// Darwin `libSystem` batch receive syscall (`SYS_recvmsg_x = 480`).
        ///
        /// # Safety
        ///
        /// `msgp` must point to `cnt` valid, writable `MsghdrX` structs whose `msg_iov` pointers
        /// remain valid for the duration of the syscall.
        pub fn recvmsg_x(s: c_int, msgp: *mut MsghdrX, cnt: c_uint, flags: c_int) -> libc::ssize_t;

        /// Darwin `libSystem` batch send syscall (`SYS_sendmsg_x = 481`).
        ///
        /// # Safety
        ///
        /// `msgp` must point to `cnt` valid `MsghdrX` structs whose `msg_iov` buffers remain
        /// readable for the duration of the syscall.
        pub fn sendmsg_x(
            s: c_int,
            msgp: *const MsghdrX,
            cnt: c_uint,
            flags: c_int,
        ) -> libc::ssize_t;
    }

    /// Probes whether `fd` accepts Darwin `sendmsg_x` without sending or consuming any packet.
    ///
    /// XNU `sendmsg_x(fd, &zeroed, 0, 0)` returns `0` on supported sockets and fails with
    /// `ENOTSOCK`/`ENOTSUP`/`ENOSYS` on unsupported descriptors; if a connected `PF_SYSTEM` `utun`
    /// fd later rejects `recvmsg_x`/`sendmsg_x` with `ENOTSUP` or `ENOSYS`, runtime batch calls
    /// downgrade atomically to `ReadWriteFallback`.
    pub fn probe_batch_io_mode(fd: BorrowedFd<'_>) -> BatchIoMode {
        let probe = MsghdrX::zeroed();
        // SAFETY: `probe` is a valid zero-initialized `MsghdrX` and `cnt = 0` causes XNU to
        // validate the socket without dereferencing any iovec buffers or transmitting data.
        let rc = unsafe { sendmsg_x(fd.as_raw_fd(), &raw const probe, 0, 0) };
        if rc >= 0 {
            return BatchIoMode::SendRecvMsgX;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                BatchIoMode::SendRecvMsgX
            }
            _ => BatchIoMode::ReadWriteFallback,
        }
    }

    fn is_batch_unsupported(raw_os_error: Option<i32>) -> bool {
        matches!(
            raw_os_error,
            Some(code)
                if code == libc::ENOTSUP
                    || code == libc::EOPNOTSUPP
                    || code == libc::ENOSYS
                    || code == libc::EINVAL
        )
    }

    pub fn try_recv_batch_msgx_with_scratch<F: FnMut(&[u8])>(
        fd: BorrowedFd<'_>,
        mode: &AtomicBatchIoMode,
        batch_len: usize,
        max_frame_len: usize,
        scratch: &mut Vec<u8>,
        mut on_frame: F,
    ) -> io::Result<usize> {
        let total_bytes = batch_len.checked_mul(max_frame_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "batch receive size overflow")
        })?;
        // Size the reusable RX scratch buffer lazily so steady-state polls never re-zero a full
        // batch slab before observing `WouldBlock`/`EAGAIN`.
        if scratch.len() < total_bytes {
            scratch.resize(total_bytes, 0);
        }

        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; DEFAULT_BATCH_CAPACITY];
        let mut msgs = [MsghdrX::zeroed(); DEFAULT_BATCH_CAPACITY];

        let slab_base = scratch.as_mut_ptr();
        let iovs_base = iovs.as_mut_ptr();
        for i in 0..batch_len {
            let offset = i * max_frame_len;
            // SAFETY: `offset + max_frame_len <= total_bytes <= scratch.len()`, all slots are
            // disjoint, and `scratch` is not reallocated until after `recvmsg_x` returns.
            iovs[i].iov_base = unsafe { slab_base.add(offset).cast::<c_void>() };
            iovs[i].iov_len = max_frame_len;
            // SAFETY: `i < batch_len <= DEFAULT_BATCH_CAPACITY`, and `iovs` stays pinned on this
            // stack frame throughout the `recvmsg_x` syscall.
            msgs[i].msg_iov = unsafe { iovs_base.add(i) };
            msgs[i].msg_iovlen = 1;
        }

        let cnt = c_uint::try_from(batch_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "batch count exceeds c_uint")
        })?;

        loop {
            // SAFETY: `msgs[..batch_len]` and their `iovs` slices point to disjoint writable slots
            // inside `scratch`, and `fd` is a valid open descriptor for the duration of the call.
            let rc =
                unsafe { recvmsg_x(fd.as_raw_fd(), msgs.as_mut_ptr(), cnt, libc::MSG_DONTWAIT) };
            if rc >= 0 {
                let received = usize::try_from(rc).unwrap_or(0).min(batch_len);
                for (i, msg) in msgs.iter().take(received).enumerate() {
                    let offset = i * max_frame_len;
                    let datalen = msg.msg_datalen.min(max_frame_len);
                    on_frame(&scratch[offset..offset + datalen]);
                }
                return Ok(received);
            }

            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(libc::EINTR) {
                continue;
            }
            if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            if is_batch_unsupported(raw) {
                if mode.downgrade_to_fallback() {
                    tracing::debug!(
                        raw_os_error = raw,
                        "recvmsg_x unsupported on fd; downgrading to read/write fallback"
                    );
                }
                return try_recv_batch_fallback_with_scratch(
                    fd,
                    batch_len,
                    max_frame_len,
                    scratch,
                    on_frame,
                );
            }
            return Err(err);
        }
    }

    pub fn try_send_batch_msgx<T: AsRef<[u8]>>(
        fd: BorrowedFd<'_>,
        mode: &AtomicBatchIoMode,
        frames: &[T],
    ) -> io::Result<usize> {
        let batch_len = frames.len().min(DEFAULT_BATCH_CAPACITY);
        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; DEFAULT_BATCH_CAPACITY];
        let mut msgs = [MsghdrX::zeroed(); DEFAULT_BATCH_CAPACITY];

        let iovs_base = iovs.as_mut_ptr();
        for (i, frame) in frames.iter().take(batch_len).enumerate() {
            let bytes = frame.as_ref();
            // The kernel only reads from `iov_base` during `sendmsg_x`.
            iovs[i].iov_base = bytes.as_ptr().cast_mut().cast::<c_void>();
            iovs[i].iov_len = bytes.len();
            // SAFETY: `i < batch_len <= DEFAULT_BATCH_CAPACITY`, and `iovs` stays pinned on this
            // stack frame throughout the `sendmsg_x` syscall.
            msgs[i].msg_iov = unsafe { iovs_base.add(i) };
            msgs[i].msg_iovlen = 1;
        }

        let cnt = c_uint::try_from(batch_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "batch count exceeds c_uint")
        })?;

        loop {
            // SAFETY: `msgs[..batch_len]` reference valid `frames` slices and stack-pinned `iovs`
            // for the duration of `sendmsg_x`, and the kernel does not mutate send buffers.
            let rc = unsafe { sendmsg_x(fd.as_raw_fd(), msgs.as_ptr(), cnt, 0) };
            if rc >= 0 {
                return Ok(usize::try_from(rc).unwrap_or(0).min(batch_len));
            }

            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(libc::EINTR) {
                continue;
            }
            if raw == Some(libc::ENOBUFS) {
                // Transient kernel buffer exhaustion on the first frame: report 0 sent cleanly so
                // the caller applies backpressure without corrupting subsequent frames.
                return Ok(0);
            }
            if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            if is_batch_unsupported(raw) {
                if mode.downgrade_to_fallback() {
                    tracing::debug!(
                        raw_os_error = raw,
                        "sendmsg_x unsupported on fd; downgrading to read/write fallback"
                    );
                }
                return try_send_batch_fallback(fd, &frames[..batch_len]);
            }
            return Err(err);
        }
    }

    pub fn try_send_l3_batch_msgx(
        fd: BorrowedFd<'_>,
        mode: &AtomicBatchIoMode,
        frames: &[([u8; 4], &[u8])],
    ) -> io::Result<usize> {
        let batch_len = frames.len().min(DEFAULT_BATCH_CAPACITY);
        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; DEFAULT_BATCH_CAPACITY * 2];
        let mut msgs = [MsghdrX::zeroed(); DEFAULT_BATCH_CAPACITY];

        let iovs_base = iovs.as_mut_ptr();
        for (i, (header, payload)) in frames.iter().take(batch_len).enumerate() {
            let base = i * 2;
            // The kernel only reads from `iov_base` during `sendmsg_x`; two iovecs prepend the
            // 4-byte `utun` family header directly ahead of the L3 payload without copying.
            iovs[base].iov_base = header.as_ptr().cast_mut().cast::<c_void>();
            iovs[base].iov_len = header.len();
            iovs[base + 1].iov_base = payload.as_ptr().cast_mut().cast::<c_void>();
            iovs[base + 1].iov_len = payload.len();
            // SAFETY: `base + 1 < DEFAULT_BATCH_CAPACITY * 2`, and `iovs` stays pinned on this
            // stack frame throughout the `sendmsg_x` syscall.
            msgs[i].msg_iov = unsafe { iovs_base.add(base) };
            msgs[i].msg_iovlen = 2;
        }

        let cnt = c_uint::try_from(batch_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "batch count exceeds c_uint")
        })?;

        loop {
            // SAFETY: `msgs[..batch_len]` reference stack-pinned `iovs` and live `(header, payload)`
            // slices in `frames` for the duration of `sendmsg_x`; the kernel never writes to them.
            let rc = unsafe { sendmsg_x(fd.as_raw_fd(), msgs.as_ptr(), cnt, 0) };
            if rc >= 0 {
                return Ok(usize::try_from(rc).unwrap_or(0).min(batch_len));
            }

            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(libc::EINTR) {
                continue;
            }
            if raw == Some(libc::ENOBUFS) {
                // Transient kernel buffer exhaustion on the first frame: report 0 sent cleanly so
                // the caller applies backpressure without corrupting subsequent frames.
                return Ok(0);
            }
            if raw == Some(libc::EAGAIN) || raw == Some(libc::EWOULDBLOCK) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            if is_batch_unsupported(raw) {
                if mode.downgrade_to_fallback() {
                    tracing::debug!(
                        raw_os_error = raw,
                        "sendmsg_x unsupported on fd; downgrading to read/write fallback"
                    );
                }
                return try_send_l3_batch_fallback(fd, &frames[..batch_len]);
            }
            return Err(err);
        }
    }
}

/// Probes whether `fd` supports Darwin `recvmsg_x`/`sendmsg_x` batch I/O.
///
/// Always returns [`BatchIoMode::ReadWriteFallback`] on non-macOS platforms.
#[must_use]
pub fn probe_batch_io_mode(fd: BorrowedFd<'_>) -> BatchIoMode {
    #[cfg(target_os = "macos")]
    {
        darwin_msgx::probe_batch_io_mode(fd)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        BatchIoMode::ReadWriteFallback
    }
}

/// Performs a single non-blocking batch receive of up to `max_packets` raw frames (each capped at
/// `max_frame_len` bytes) into `out`.
///
/// In [`BatchIoMode::SendRecvMsgX`] mode on macOS, issues one `recvmsg_x` syscall for up to
/// [`DEFAULT_BATCH_CAPACITY`] frames and atomically downgrades `mode` to
/// [`BatchIoMode::ReadWriteFallback`] if the kernel reports `ENOTSUP`/`EOPNOTSUPP`/`ENOSYS`/
/// `EINVAL`. Returns `Err(WouldBlock)` when no frames are ready.
pub fn try_recv_batch(
    fd: BorrowedFd<'_>,
    mode: &AtomicBatchIoMode,
    max_packets: usize,
    max_frame_len: usize,
    out: &mut Vec<BytesMut>,
) -> io::Result<usize> {
    let mut scratch = Vec::new();
    try_recv_batch_with_scratch(
        fd,
        mode,
        max_packets,
        max_frame_len,
        &mut scratch,
        |frame| {
            out.push(BytesMut::from(frame));
        },
    )
}

/// Performs a single non-blocking batch receive reusing `scratch` across calls and invoking
/// `on_frame` for each received frame slice without intermediate slab reallocations.
pub(crate) fn try_recv_batch_with_scratch<F: FnMut(&[u8])>(
    fd: BorrowedFd<'_>,
    mode: &AtomicBatchIoMode,
    max_packets: usize,
    max_frame_len: usize,
    scratch: &mut Vec<u8>,
    on_frame: F,
) -> io::Result<usize> {
    let batch_len = max_packets.min(DEFAULT_BATCH_CAPACITY);
    if batch_len == 0 || max_frame_len == 0 {
        return Ok(0);
    }

    #[cfg(target_os = "macos")]
    if mode.load() == BatchIoMode::SendRecvMsgX {
        return darwin_msgx::try_recv_batch_msgx_with_scratch(
            fd,
            mode,
            batch_len,
            max_frame_len,
            scratch,
            on_frame,
        );
    }

    let _ = mode;
    try_recv_batch_fallback_with_scratch(fd, batch_len, max_frame_len, scratch, on_frame)
}

/// Performs a single non-blocking batch send of up to [`DEFAULT_BATCH_CAPACITY`] raw frames from
/// `frames`, returning how many leading frames the kernel accepted.
///
/// In [`BatchIoMode::SendRecvMsgX`] mode on macOS, issues one `sendmsg_x` syscall and atomically
/// downgrades `mode` to [`BatchIoMode::ReadWriteFallback`] on `ENOTSUP`/`EOPNOTSUPP`/`ENOSYS`/
/// `EINVAL`. On `ENOBUFS`, stops the current batch cleanly and returns the count already sent
/// (including `0` if the first frame encountered `ENOBUFS`) without corrupting remaining frames.
pub fn try_send_batch<T: AsRef<[u8]>>(
    fd: BorrowedFd<'_>,
    mode: &AtomicBatchIoMode,
    frames: &[T],
) -> io::Result<usize> {
    let batch_len = frames.len().min(DEFAULT_BATCH_CAPACITY);
    if batch_len == 0 {
        return Ok(0);
    }

    #[cfg(target_os = "macos")]
    if mode.load() == BatchIoMode::SendRecvMsgX {
        return darwin_msgx::try_send_batch_msgx(fd, mode, &frames[..batch_len]);
    }

    let _ = mode;
    try_send_batch_fallback(fd, &frames[..batch_len])
}

/// Writes one scatter-gather `(4-byte utun header, L3 payload)` pair as a single atomic datagram
/// via `writev` without copying the payload (V001).
pub(crate) fn write_single_l3_frame(
    fd: BorrowedFd<'_>,
    header: &[u8; 4],
    payload: &[u8],
) -> Result<usize, Errno> {
    rustix::io::writev(fd, &[IoSlice::new(header), IoSlice::new(payload)])
}

/// Performs a zero-copy, zero-allocation non-blocking batch send of up to
/// [`DEFAULT_BATCH_CAPACITY`] `(4-byte utun header, L3 payload)` pairs, using 2-iovec `sendmsg_x`
/// on macOS or `writev` in fallback mode (V001).
pub(crate) fn try_send_l3_batch(
    fd: BorrowedFd<'_>,
    mode: &AtomicBatchIoMode,
    frames: &[([u8; 4], &[u8])],
) -> io::Result<usize> {
    let batch_len = frames.len().min(DEFAULT_BATCH_CAPACITY);
    if batch_len == 0 {
        return Ok(0);
    }

    #[cfg(target_os = "macos")]
    if mode.load() == BatchIoMode::SendRecvMsgX {
        return darwin_msgx::try_send_l3_batch_msgx(fd, mode, &frames[..batch_len]);
    }

    let _ = mode;
    try_send_l3_batch_fallback(fd, &frames[..batch_len])
}

fn try_recv_batch_fallback_with_scratch<F: FnMut(&[u8])>(
    fd: BorrowedFd<'_>,
    batch_len: usize,
    max_frame_len: usize,
    scratch: &mut Vec<u8>,
    mut on_frame: F,
) -> io::Result<usize> {
    // Fallback drains one datagram per `read` syscall, so sizing `scratch` to a single frame
    // avoids allocating or zero-filling a 32-frame slab.
    if scratch.len() < max_frame_len {
        scratch.resize(max_frame_len, 0);
    }
    let frame_buf = &mut scratch[..max_frame_len];

    let mut received = 0usize;
    while received < batch_len {
        loop {
            match rustix::io::read(fd, &mut *frame_buf) {
                Ok(0) => return Ok(received),
                Ok(n) => {
                    on_frame(&frame_buf[..n]);
                    received += 1;
                    break;
                }
                Err(Errno::INTR) => continue,
                Err(err) if err == Errno::AGAIN || err == Errno::WOULDBLOCK => {
                    if received > 0 {
                        return Ok(received);
                    }
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(err) => {
                    if received > 0 {
                        return Ok(received);
                    }
                    return Err(io::Error::from(err));
                }
            }
        }
    }
    Ok(received)
}

fn try_send_batch_fallback<T: AsRef<[u8]>>(fd: BorrowedFd<'_>, frames: &[T]) -> io::Result<usize> {
    let mut sent = 0usize;
    for frame in frames {
        let bytes = frame.as_ref();
        loop {
            match rustix::io::write(fd, bytes) {
                Ok(_) => {
                    sent += 1;
                    break;
                }
                Err(Errno::INTR) => continue,
                Err(Errno::NOBUFS) => {
                    // Stop cleanly on ENOBUFS so already-accepted packets are accounted for and
                    // later frames remain intact for retry.
                    return Ok(sent);
                }
                Err(err) if err == Errno::AGAIN || err == Errno::WOULDBLOCK => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(err) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(io::Error::from(err));
                }
            }
        }
    }
    Ok(sent)
}

fn try_send_l3_batch_fallback(
    fd: BorrowedFd<'_>,
    frames: &[([u8; 4], &[u8])],
) -> io::Result<usize> {
    let mut sent = 0usize;
    for (header, payload) in frames {
        loop {
            match write_single_l3_frame(fd, header, payload) {
                Ok(_) => {
                    sent += 1;
                    break;
                }
                Err(Errno::INTR) => continue,
                Err(Errno::NOBUFS) => {
                    // Stop cleanly on ENOBUFS so already-accepted packets are accounted for and
                    // later frames remain intact for retry.
                    return Ok(sent);
                }
                Err(err) if err == Errno::AGAIN || err == Errno::WOULDBLOCK => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(err) => {
                    if sent > 0 {
                        return Ok(sent);
                    }
                    return Err(io::Error::from(err));
                }
            }
        }
    }
    Ok(sent)
}
