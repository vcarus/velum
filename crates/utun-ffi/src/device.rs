//! Async Tokio [`AsyncTunDevice`] wrapper and unprivileged `AF_UNIX` `SOCK_DGRAM` pair harness
//! (V001).

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Mutex;
use std::time::Duration;

use rustix::io::Errno;
use socket2::{Domain, Socket, Type};
use tokio::io::unix::AsyncFd;
use velum_core_types::{BoxFuture, PacketBuf, TunDevice};

use crate::batch::{
    AtomicBatchIoMode, BatchIoMode, probe_batch_io_mode, try_recv_batch_with_scratch,
    try_send_l3_batch, write_single_l3_frame,
};
use crate::framing::{UTUN_HEADER_LEN, classify_l3_packet, strip_utun_header};
use crate::macos::open_kernel_utun;
use crate::{DEFAULT_BATCH_CAPACITY, UtunError, validate_utun_mtu};

/// Upper bound on zero-progress `ENOBUFS` yield retries before `send_packets` returns `Ok(0)` to
/// its caller instead of spinning indefinitely when no peer is draining.
const MAX_ZERO_PROGRESS_ENOBUFS_RETRIES: usize = 16;

/// Async Tokio `utun` device wrapping an [`OwnedFd`] in [`AsyncFd`] with probed batch I/O.
#[derive(Debug)]
pub struct AsyncTunDevice {
    fd: AsyncFd<OwnedFd>,
    ifname: String,
    mtu: u16,
    mode: AtomicBatchIoMode,
    rx_scratch: Mutex<Vec<u8>>,
}

impl AsyncTunDevice {
    /// Wraps an existing `utun` or datagram socket descriptor, enables `FD_CLOEXEC` and
    /// non-blocking mode, validates `mtu`, and probes [`BatchIoMode`].
    ///
    /// Must be called from within an active Tokio runtime reactor context.
    pub fn from_owned_fd(fd: OwnedFd, ifname: String, mtu: u16) -> Result<Self, UtunError> {
        validate_utun_mtu(mtu)?;
        rustix::io::ioctl_fioclex(&fd).map_err(io::Error::from)?;
        rustix::io::ioctl_fionbio(&fd, true).map_err(io::Error::from)?;
        let mode = probe_batch_io_mode(fd.as_fd());
        let async_fd = register_owned_fd(fd)?;
        Ok(Self {
            fd: async_fd,
            ifname,
            mtu,
            mode: AtomicBatchIoMode::new(mode),
            rx_scratch: Mutex::new(Vec::new()),
        })
    }

    /// Opens a macOS kernel `utun` interface and wraps it in [`AsyncTunDevice`].
    ///
    /// Must be called from within an active Tokio runtime reactor context. On non-macOS targets,
    /// returns [`UtunError::UnsupportedPlatform`].
    pub fn open_macos(unit: Option<u32>, mtu: u16) -> Result<Self, UtunError> {
        let (fd, ifname) = open_kernel_utun(unit, mtu)?;
        Self::from_owned_fd(fd, ifname, mtu)
    }

    /// Creates a connected pair of non-blocking `AF_UNIX` `SOCK_DGRAM` [`AsyncTunDevice`]
    /// endpoints sized for `mtu`, enabling unprivileged end-to-end tests and batching benchmarks
    /// without root privileges on macOS and Linux.
    ///
    /// Must be called from within an active Tokio runtime reactor context.
    pub fn socket_pair(mtu: u16) -> Result<(Self, Self), UtunError> {
        validate_utun_mtu(mtu)?;
        let (sock_a, sock_b) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;

        let max_frame = usize::from(mtu).saturating_add(UTUN_HEADER_LEN);
        let preferred_buf = max_frame
            .saturating_mul(DEFAULT_BATCH_CAPACITY)
            .clamp(262_144, 1_048_576);
        let fallback_buf = max_frame.saturating_mul(4).max(65_536);

        for sock in [&sock_a, &sock_b] {
            configure_socket_pair_end(sock, preferred_buf, fallback_buf)?;
        }

        let dev_a = Self::from_owned_fd(OwnedFd::from(sock_a), "utun-pair0".to_owned(), mtu)?;
        let dev_b = Self::from_owned_fd(OwnedFd::from(sock_b), "utun-pair1".to_owned(), mtu)?;
        Ok((dev_a, dev_b))
    }

    /// Returns the assigned interface name (such as `"utun7"` or `"utun-pair0"`).
    #[must_use]
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    /// Returns the configured interface MTU in bytes.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Returns the current active [`BatchIoMode`] for this device.
    #[must_use]
    pub fn batch_io_mode(&self) -> BatchIoMode {
        self.mode.load()
    }

    /// Overrides the active [`BatchIoMode`] for testing or explicit fallback control.
    pub fn set_batch_io_mode(&self, mode: BatchIoMode) {
        self.mode.store(mode);
    }

    /// Borrows the underlying file descriptor.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.get_ref().as_fd()
    }

    /// Receives up to `max_packets` valid L3 IP packets into `out`, stripping the 4-byte `utun`
    /// family header into [`PacketBuf`]s with full reserved headroom intact.
    ///
    /// Malformed or short frames are logged at `tracing::trace!` and skipped without terminating
    /// the receive loop.
    pub async fn recv_packets(
        &self,
        out: &mut Vec<PacketBuf>,
        max_packets: usize,
    ) -> Result<usize, UtunError> {
        if max_packets == 0 {
            return Ok(0);
        }

        let batch_cap = max_packets.min(DEFAULT_BATCH_CAPACITY);
        let max_frame_len = usize::from(self.mtu).saturating_add(UTUN_HEADER_LEN);

        loop {
            let mut guard = self.fd.readable().await?;
            let mut accepted = 0usize;

            let res = {
                let mut scratch = self
                    .rx_scratch
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                try_recv_batch_with_scratch(
                    self.fd.get_ref().as_fd(),
                    &self.mode,
                    batch_cap,
                    max_frame_len,
                    &mut scratch,
                    |raw| {
                        // Construct `PacketBuf` directly from the received slice so `HEADROOM`
                        // bytes remain reserved ahead of the `utun` prefix; stripping advances
                        // `head` by 4, leaving `HEADROOM + 4` bytes of headroom intact.
                        let mut pkt = PacketBuf::from_payload(raw);
                        match strip_utun_header(&mut pkt) {
                            Ok(_) => {
                                out.push(pkt);
                                accepted += 1;
                            }
                            Err(err) => {
                                tracing::trace!(
                                    ifname = %self.ifname,
                                    error = %err,
                                    raw_len = raw.len(),
                                    "skipping malformed utun frame"
                                );
                            }
                        }
                    },
                )
            };

            match res {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    if accepted > 0 {
                        return Ok(accepted);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if guard.ready().is_read_closed() {
                        // Reactor reported peer EOF (`EV_EOF`/`EPOLLHUP`) and no buffered frames
                        // remain on the descriptor.
                        return Ok(0);
                    }
                    guard.clear_ready();
                }
                Err(err) => return Err(UtunError::Io(err)),
            }
        }
    }

    /// Frames each L3 IP packet in `packets` with its 4-byte big-endian `utun` address-family
    /// header via scatter-gather 2-iovec I/O without cloning packets or allocating on the heap,
    /// flushing them in batches using [`AsyncFd::writable`] (V001).
    ///
    /// Returns the number of leading packets accounted for (`<= packets.len()`). Oversized packets
    /// exceeding `self.mtu` or rejected by the kernel with `EMSGSIZE` are dropped individually with
    /// a debug log so sibling packets still deliver and the TUN pump stays alive. Under `ENOBUFS`
    /// backpressure, stops cleanly at the packet boundary after partial progress so no frame is
    /// dropped or corrupted.
    pub async fn send_packets(&self, packets: &[PacketBuf]) -> Result<usize, UtunError> {
        if packets.is_empty() {
            return Ok(0);
        }

        let mtu_limit = usize::from(self.mtu);
        // Validate all non-oversized packets up front so malformed inputs fail fast before any
        // datagram is transmitted, matching the pre-framing contract.
        for pkt in packets {
            if pkt.len() <= mtu_limit {
                classify_l3_packet(pkt.payload())?;
            }
        }

        let mut offset = 0usize;
        let mut enobufs_retries = 0usize;
        let mut stack_frames: [([u8; UTUN_HEADER_LEN], &[u8]); DEFAULT_BATCH_CAPACITY] =
            [([0u8; UTUN_HEADER_LEN], &[]); DEFAULT_BATCH_CAPACITY];

        while offset < packets.len() {
            while offset < packets.len() && packets[offset].len() > mtu_limit {
                tracing::debug!(
                    ifname = %self.ifname,
                    pkt_len = packets[offset].len(),
                    mtu = self.mtu,
                    "dropping oversized outbound packet exceeding utun MTU"
                );
                offset += 1;
            }
            if offset >= packets.len() {
                break;
            }

            let mut run_len = 0usize;
            while offset + run_len < packets.len()
                && run_len < DEFAULT_BATCH_CAPACITY
                && packets[offset + run_len].len() <= mtu_limit
            {
                let payload = packets[offset + run_len].payload();
                let family = classify_l3_packet(payload)?;
                stack_frames[run_len] = (family.to_utun_header(), payload);
                run_len += 1;
            }
            let window = &stack_frames[..run_len];

            let mut guard = self.fd.writable().await?;

            match try_send_l3_batch(self.fd.get_ref().as_fd(), &self.mode, window) {
                Ok(0) => {
                    // `ENOBUFS` on the first frame of this window: stop immediately if earlier
                    // windows made progress, otherwise yield briefly for a concurrent reader.
                    drop(guard);
                    if offset > 0 {
                        return Ok(offset);
                    }
                    enobufs_retries += 1;
                    if enobufs_retries > MAX_ZERO_PROGRESS_ENOBUFS_RETRIES {
                        return Ok(0);
                    }
                    if enobufs_retries <= 8 {
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(Duration::from_micros(250)).await;
                    }
                }
                Ok(sent) => {
                    offset += sent;
                    enobufs_retries = 0;
                    if sent < window.len() {
                        // Partial batch due to `ENOBUFS` or `WouldBlock` mid-batch: return the
                        // exact accepted count cleanly.
                        return Ok(offset);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if offset > 0 {
                        return Ok(offset);
                    }
                    guard.clear_ready();
                }
                Err(err) if is_emsgsize(&err) => {
                    // Multi-packet `sendmsg_x` or fallback write rejected a frame with `EMSGSIZE`:
                    // write each frame individually via 2-iovec `writev` so valid sibling packets
                    // still deliver and only oversized packets are dropped.
                    let mut hit_wouldblock = false;
                    let mut hit_enobufs = false;
                    for (header, payload) in window {
                        loop {
                            match write_single_l3_frame(self.fd.get_ref().as_fd(), header, payload)
                            {
                                Ok(_) => {
                                    offset += 1;
                                    enobufs_retries = 0;
                                    break;
                                }
                                Err(Errno::INTR) => continue,
                                Err(Errno::MSGSIZE) => {
                                    tracing::debug!(
                                        ifname = %self.ifname,
                                        frame_len = UTUN_HEADER_LEN + payload.len(),
                                        mtu = self.mtu,
                                        "dropping outbound packet rejected with EMSGSIZE"
                                    );
                                    offset += 1;
                                    enobufs_retries = 0;
                                    break;
                                }
                                Err(Errno::NOBUFS) => {
                                    hit_enobufs = true;
                                    break;
                                }
                                Err(e) if e == Errno::AGAIN || e == Errno::WOULDBLOCK => {
                                    hit_wouldblock = true;
                                    break;
                                }
                                Err(e) => {
                                    if offset > 0 {
                                        return Ok(offset);
                                    }
                                    return Err(UtunError::Io(io::Error::from(e)));
                                }
                            }
                        }
                        if hit_wouldblock || hit_enobufs {
                            break;
                        }
                    }
                    if hit_wouldblock {
                        if offset > 0 {
                            return Ok(offset);
                        }
                        guard.clear_ready();
                    } else if hit_enobufs {
                        drop(guard);
                        if offset > 0 {
                            return Ok(offset);
                        }
                        enobufs_retries += 1;
                        if enobufs_retries > MAX_ZERO_PROGRESS_ENOBUFS_RETRIES {
                            return Ok(0);
                        }
                        if enobufs_retries <= 8 {
                            tokio::task::yield_now().await;
                        } else {
                            tokio::time::sleep(Duration::from_micros(250)).await;
                        }
                    }
                }
                Err(err) => {
                    if offset > 0 {
                        return Ok(offset);
                    }
                    return Err(UtunError::Io(err));
                }
            }
        }

        Ok(offset)
    }
}

fn is_emsgsize(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EMSGSIZE)
}

impl TunDevice for AsyncTunDevice {
    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn recv_batch<'a>(&'a self, out: &'a mut Vec<PacketBuf>) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.recv_packets(out, DEFAULT_BATCH_CAPACITY)
                .await
                .map_err(io::Error::from)
        })
    }

    fn send_batch<'a>(&'a self, packets: &'a [PacketBuf]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.send_packets(packets).await.map_err(io::Error::from) })
    }
}

#[allow(unsafe_code)]
fn register_owned_fd(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: `OwnedFd` guarantees the descriptor is valid, open, uniquely owned, and refers to
    // the same underlying file description until `AsyncFd<OwnedFd>` drops or releases it.
    unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)
}

fn configure_socket_pair_end(
    sock: &Socket,
    preferred_buf: usize,
    fallback_buf: usize,
) -> Result<(), UtunError> {
    if sock.set_send_buffer_size(preferred_buf).is_err() {
        sock.set_send_buffer_size(fallback_buf)?;
    }
    if sock.set_recv_buffer_size(preferred_buf).is_err() {
        sock.set_recv_buffer_size(fallback_buf)?;
    }
    sock.set_nonblocking(true)?;
    Ok(())
}
