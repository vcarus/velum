//! Bounded zero-MITM `utun` `DLT_RAW` (linktype `101`) `.pcap` packet capturer (V009).
//!
//! Captures raw L3 IPv4 and IPv6 packets traversing `tun_bridge` into a `0600` classic libpcap
//! file under `<state_dir>/captures/`, enforcing hard byte, packet, and duration ceilings with an
//! `AtomicBool` fast-path gate so idle Enhanced Mode traffic incurs zero locking or I/O overhead.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use velum_control::{
    MAX_PCAP_CAPTURE_BYTES, MAX_PCAP_CAPTURE_PACKETS, MAX_PCAP_CAPTURE_SECS, PcapCaptureStatus,
};
use velum_core_types::{BoxFuture, PacketBuf, TunDevice};

use crate::engine::ensure_private_dir;

/// Default capture byte cap (`8 MiB`) when callers omit `max_bytes` (V009).
const DEFAULT_PCAP_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Minimum accepted capture byte cap (`1 KiB`) so at least the global header and packets fit.
const MIN_PCAP_MAX_BYTES: u64 = 1024;

/// Default capture packet cap (`10_000`) when callers omit `max_packets` (V009).
const DEFAULT_PCAP_MAX_PACKETS: u64 = 10_000;

/// Default capture duration cap (`60 s`) when callers omit `duration_secs` (V009).
const DEFAULT_PCAP_DURATION_SECS: u32 = 60;

/// Classic libpcap microsecond global header length in bytes.
const PCAP_GLOBAL_HEADER_LEN: u64 = 24;

/// Classic libpcap per-packet record header length in bytes.
const PCAP_RECORD_HEADER_LEN: u64 = 16;

/// Classic libpcap little-endian microsecond magic number (`0xA1B2C3D4`).
const PCAP_MAGIC_LE: u32 = 0xA1B2_C3D4;

/// Classic libpcap format major version (`2`).
const PCAP_VERSION_MAJOR: u16 = 2;

/// Classic libpcap format minor version (`4`).
const PCAP_VERSION_MINOR: u16 = 4;

/// Classic libpcap snapshot length (`65535` bytes).
const PCAP_SNAPLEN: u32 = 65_535;

/// `DLT_RAW` link-layer header type (`101`, raw IPv4/IPv6 with no L2 header).
const PCAP_LINKTYPE_RAW: u32 = 101;

/// Monotonic capture file sequence suffix avoiding filename collisions within the same millisecond.
static CAPTURE_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

struct ActiveCapture {
    generation: u64,
    writer: BufWriter<File>,
    file_path: PathBuf,
    packets_written: u64,
    bytes_written: u64,
    max_bytes: u64,
    max_packets: u64,
    max_duration_secs: u32,
    started_unix_ms: u64,
    deadline: Instant,
}

struct CaptureInner {
    generation: u64,
    active: Option<ActiveCapture>,
    last_status: PcapCaptureStatus,
}

/// Thread-safe bounded `utun` L3 `.pcap` capturer with lock-free idle fast path (V009).
pub struct UtunPcapCapturer {
    active: AtomicBool,
    inner: Mutex<CaptureInner>,
}

impl Default for UtunPcapCapturer {
    fn default() -> Self {
        Self::new()
    }
}

impl UtunPcapCapturer {
    /// Creates an idle [`UtunPcapCapturer`] with `is_active() == false`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            inner: Mutex::new(CaptureInner {
                generation: 0,
                active: None,
                last_status: PcapCaptureStatus {
                    active: false,
                    file_path: None,
                    packets_written: 0,
                    bytes_written: 0,
                    max_bytes: DEFAULT_PCAP_MAX_BYTES,
                    max_packets: DEFAULT_PCAP_MAX_PACKETS,
                    max_duration_secs: DEFAULT_PCAP_DURATION_SECS,
                    started_unix_ms: None,
                    remaining_secs: None,
                    stop_reason: None,
                },
            }),
        }
    }

    /// Lock-free check returning `true` only while a bounded capture session is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Starts a new bounded `DLT_RAW` `.pcap` capture session under `<state_dir>/captures/`,
    /// cleanly stopping any previously active capture first (V009).
    pub fn start(
        self: &Arc<Self>,
        state_dir: &Path,
        max_bytes: Option<u64>,
        max_packets: Option<u64>,
        duration_secs: Option<u32>,
    ) -> Result<PcapCaptureStatus, String> {
        let eff_max_bytes = max_bytes
            .unwrap_or(DEFAULT_PCAP_MAX_BYTES)
            .clamp(MIN_PCAP_MAX_BYTES, MAX_PCAP_CAPTURE_BYTES);
        let eff_max_packets = max_packets
            .unwrap_or(DEFAULT_PCAP_MAX_PACKETS)
            .clamp(1, MAX_PCAP_CAPTURE_PACKETS);
        let eff_duration_secs = duration_secs
            .unwrap_or(DEFAULT_PCAP_DURATION_SECS)
            .clamp(1, MAX_PCAP_CAPTURE_SECS);

        let captures_dir = state_dir.join("captures");
        ensure_private_dir(&captures_dir, true)
            .map_err(|err| format!("failed to prepare captures directory: {err}"))?;

        let started_unix_ms = now_unix_ms();
        let seq = CAPTURE_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_path = captures_dir.join(format!("utun-{started_unix_ms}-{seq}.pcap"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&file_path).map_err(|err| {
            format!(
                "failed to create pcap file '{}': {err}",
                file_path.display()
            )
        })?;

        let mut writer = BufWriter::new(file);
        write_global_header(&mut writer).map_err(|err| {
            let _ = std::fs::remove_file(&file_path);
            format!("failed to write pcap global header: {err}")
        })?;
        writer.flush().map_err(|err| {
            let _ = std::fs::remove_file(&file_path);
            format!("failed to flush pcap global header: {err}")
        })?;

        let deadline = Instant::now() + Duration::from_secs(u64::from(eff_duration_secs));
        let (generation, status) = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(prev) = guard.active.take() {
                let finished = finish_active(prev, "manual");
                guard.last_status = finished;
            }
            guard.generation = guard.generation.saturating_add(1);
            let generation = guard.generation;
            let active_cap = ActiveCapture {
                generation,
                writer,
                file_path,
                packets_written: 0,
                bytes_written: PCAP_GLOBAL_HEADER_LEN,
                max_bytes: eff_max_bytes,
                max_packets: eff_max_packets,
                max_duration_secs: eff_duration_secs,
                started_unix_ms,
                deadline,
            };
            let status = status_from_active(&active_cap, Instant::now());
            guard.active = Some(active_cap);
            self.active.store(true, Ordering::Release);
            (generation, status)
        };

        // Guard the async expiry timer with the monotonic session generation so stopping or
        // restarting a session never cancels a newer capture (V009).
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let capturer = Arc::clone(self);
            handle.spawn(async move {
                tokio::time::sleep(Duration::from_secs(u64::from(eff_duration_secs))).await;
                capturer.stop_if_generation(generation, "max_duration");
            });
        }

        Ok(status)
    }

    /// Appends one raw L3 IPv4 or IPv6 packet to the active `.pcap` file when capturing.
    pub fn record_l3_packet(&self, payload: &[u8]) {
        if !self.is_active() || payload.is_empty() {
            return;
        }
        let version = payload[0] >> 4;
        if version != 4 && version != 6 {
            return;
        }

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(mut cap) = guard.active.take() else {
            self.active.store(false, Ordering::Release);
            return;
        };

        let now = Instant::now();
        if now >= cap.deadline {
            guard.last_status = finish_active(cap, "max_duration");
            self.active.store(false, Ordering::Release);
            return;
        }

        let orig_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let incl_len = orig_len.min(PCAP_SNAPLEN);
        let incl_usize = usize::try_from(incl_len)
            .unwrap_or(payload.len())
            .min(payload.len());
        let next_bytes = cap
            .bytes_written
            .saturating_add(PCAP_RECORD_HEADER_LEN)
            .saturating_add(u64::from(incl_len));
        if next_bytes > cap.max_bytes {
            guard.last_status = finish_active(cap, "max_bytes");
            self.active.store(false, Ordering::Release);
            return;
        }

        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts_sec = u32::try_from(dur.as_secs()).unwrap_or(u32::MAX);
        let ts_usec = dur.subsec_micros();

        if write_packet_record(
            &mut cap.writer,
            ts_sec,
            ts_usec,
            incl_len,
            orig_len,
            &payload[..incl_usize],
        )
        .is_err()
        {
            guard.last_status = finish_active(cap, "io_error");
            self.active.store(false, Ordering::Release);
            return;
        }

        cap.packets_written = cap.packets_written.saturating_add(1);
        cap.bytes_written = next_bytes;

        if cap.packets_written >= cap.max_packets {
            guard.last_status = finish_active(cap, "max_packets");
            self.active.store(false, Ordering::Release);
        } else {
            guard.active = Some(cap);
        }
    }

    /// Stops any active capture session immediately, flushing and closing the `.pcap` writer.
    pub fn stop(&self, reason: &str) -> PcapCaptureStatus {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(cap) = guard.active.take() {
            guard.last_status = finish_active(cap, reason);
        }
        self.active.store(false, Ordering::Release);
        guard.last_status.clone()
    }

    /// Stops the active capture only if its session generation still matches `generation`.
    fn stop_if_generation(&self, generation: u64, reason: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard
            .active
            .as_ref()
            .is_some_and(|cap| cap.generation == generation)
            && let Some(cap) = guard.active.take()
        {
            guard.last_status = finish_active(cap, reason);
            self.active.store(false, Ordering::Release);
        }
    }

    /// Returns the live status of the active capture or the summary of the most recent capture.
    #[must_use]
    pub fn status(&self) -> PcapCaptureStatus {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        if let Some(cap) = guard.active.as_ref() {
            if now >= cap.deadline {
                let expired = guard.active.take().expect("active checked Some");
                guard.last_status = finish_active(expired, "max_duration");
                self.active.store(false, Ordering::Release);
                return guard.last_status.clone();
            }
            return status_from_active(cap, now);
        }
        guard.last_status.clone()
    }
}

/// [`TunDevice`] wrapper tapping raw L3 `utun` packets into [`UtunPcapCapturer`] only while
/// `capturer.is_active()` is `true` (V009).
pub struct PcapTapTunDevice {
    inner: Arc<dyn TunDevice>,
    capturer: Arc<UtunPcapCapturer>,
}

impl PcapTapTunDevice {
    /// Wraps `inner` with an optional zero-overhead capture tap backed by `capturer`.
    #[must_use]
    pub fn new(inner: Arc<dyn TunDevice>, capturer: Arc<UtunPcapCapturer>) -> Self {
        Self { inner, capturer }
    }
}

impl TunDevice for PcapTapTunDevice {
    fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    fn recv_batch<'a>(
        &'a self,
        out: &'a mut Vec<PacketBuf>,
    ) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            let before = out.len();
            let count = self.inner.recv_batch(out).await?;
            if self.capturer.is_active() {
                let end = before.saturating_add(count).min(out.len());
                for pkt in &out[before..end] {
                    self.capturer.record_l3_packet(pkt.payload());
                }
            }
            Ok(count)
        })
    }

    fn send_batch<'a>(&'a self, packets: &'a [PacketBuf]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            let count = self.inner.send_batch(packets).await?;
            if self.capturer.is_active() {
                for pkt in &packets[..count.min(packets.len())] {
                    self.capturer.record_l3_packet(pkt.payload());
                }
            }
            Ok(count)
        })
    }
}

fn write_global_header(writer: &mut BufWriter<File>) -> std::io::Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
    hdr[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    hdr[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    hdr[8..12].copy_from_slice(&0i32.to_le_bytes());
    hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
    hdr[16..20].copy_from_slice(&PCAP_SNAPLEN.to_le_bytes());
    hdr[20..24].copy_from_slice(&PCAP_LINKTYPE_RAW.to_le_bytes());
    writer.write_all(&hdr)
}

fn write_packet_record(
    writer: &mut BufWriter<File>,
    ts_sec: u32,
    ts_usec: u32,
    incl_len: u32,
    orig_len: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
    hdr[8..12].copy_from_slice(&incl_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&orig_len.to_le_bytes());
    writer.write_all(&hdr)?;
    writer.write_all(payload)
}

fn status_from_active(cap: &ActiveCapture, now: Instant) -> PcapCaptureStatus {
    let remaining =
        u32::try_from(cap.deadline.saturating_duration_since(now).as_secs()).unwrap_or(u32::MAX);
    PcapCaptureStatus {
        active: true,
        file_path: Some(cap.file_path.display().to_string()),
        packets_written: cap.packets_written,
        bytes_written: cap.bytes_written,
        max_bytes: cap.max_bytes,
        max_packets: cap.max_packets,
        max_duration_secs: cap.max_duration_secs,
        started_unix_ms: Some(cap.started_unix_ms),
        remaining_secs: Some(remaining),
        stop_reason: None,
    }
}

fn finish_active(mut cap: ActiveCapture, reason: &str) -> PcapCaptureStatus {
    let _ = cap.writer.flush();
    drop(cap.writer);
    PcapCaptureStatus {
        active: false,
        file_path: Some(cap.file_path.display().to_string()),
        packets_written: cap.packets_written,
        bytes_written: cap.bytes_written,
        max_bytes: cap.max_bytes,
        max_packets: cap.max_packets,
        max_duration_secs: cap.max_duration_secs,
        started_unix_ms: Some(cap.started_unix_ms),
        remaining_secs: None,
        stop_reason: Some(reason.to_owned()),
    }
}

fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}
