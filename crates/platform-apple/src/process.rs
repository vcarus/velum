//! Cross-UID local socket process attribution via Darwin `pcblist_n` + `proc_pidpath` (V001).

#[cfg(any(target_os = "macos", test))]
use std::collections::HashMap;
#[cfg(any(target_os = "macos", test))]
use std::io;
use std::net::SocketAddr;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;
#[cfg(any(target_os = "macos", test))]
use std::sync::{Mutex, RwLock};
#[cfg(any(target_os = "macos", test))]
use std::time::{Duration, Instant};

use velum_core_types::TransportProtocol;

/// Maximum age of a cached per-protocol `pcblist_n` snapshot before a fresh `sysctl` is fetched
/// on the fast path (V006).
#[cfg(any(target_os = "macos", test))]
pub(crate) const PCB_SNAPSHOT_TTL: Duration = Duration::from_millis(20);

/// Maximum age of a cached `pid -> (name, exe_path)` entry resolved from `proc_pidpath` (V006).
#[cfg(any(target_os = "macos", test))]
pub(crate) const PID_PATH_TTL: Duration = Duration::from_secs(5);

/// Hard upper bound on entries retained in the PID metadata cache so memory stays `O(1)` (V006).
#[cfg(any(target_os = "macos", test))]
pub(crate) const PID_CACHE_MAX_ENTRIES: usize = 512;

/// Resolved owning process metadata for a local TCP or UDP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Kernel process identifier (`so_last_pid`).
    pub pid: u32,
    /// Basename of the executable image (for example `curl` or `Velum`).
    pub name: Arc<str>,
    /// Full filesystem path returned by `proc_pidpath`.
    pub exe_path: Arc<str>,
}

/// Calling process memory footprint snapshot (`ri_phys_footprint` and `ri_resident_size` on macOS
/// via `proc_pid_rusage(RUSAGE_INFO_V2)`; `/proc/self/status` `VmRSS` on Linux, V009).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessMemoryStats {
    /// Kernel physical memory footprint in bytes (`ri_phys_footprint` on Darwin; `None` on Linux).
    pub phys_footprint_bytes: Option<u64>,
    /// Resident set size (RSS) in bytes (`ri_resident_size` on Darwin; VmRSS on Linux).
    pub resident_size_bytes: Option<u64>,
}

/// Parses Linux `/proc/self/status` `VmRSS: <KiB> kB` into bytes without page-size syscalls
/// (`V009`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_status_vm_rss_bytes(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return kib.checked_mul(1024);
        }
    }
    None
}

/// Queries the calling process's physical memory footprint and resident set size (`V009`).
#[must_use]
pub fn current_process_memory_stats() -> ProcessMemoryStats {
    #[cfg(target_os = "macos")]
    {
        if let Some((phys, rss)) = crate::macos_ffi::current_process_rusage_memory() {
            return ProcessMemoryStats {
                phys_footprint_bytes: Some(phys),
                resident_size_bytes: Some(rss),
            };
        }
        ProcessMemoryStats::default()
    }
    #[cfg(target_os = "linux")]
    {
        let rss = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|text| parse_proc_status_vm_rss_bytes(&text));
        ProcessMemoryStats {
            phys_footprint_bytes: None,
            resident_size_bytes: rss,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        ProcessMemoryStats::default()
    }
}

/// Resolves the local process owning the client socket identified by `(protocol, client_addr,
/// listener_addr)` (V001, V006).
///
/// On macOS this queries `net.inet.tcp.pcblist_n` or `net.inet.udp.pcblist_n` via `sysctlbyname`
/// behind a micro-burst snapshot coalescer (`PCB_SNAPSHOT_TTL = 20 ms`) with zero-false-negative
/// fallback refresh for brand-new sockets, parses `xinpgen` / `xinpcb_n` / `xsocket_n` records
/// using bounds-checked byte slicing, reads `so_last_pid`, and resolves the executable path via a
/// bounded `proc_pidpath` cache (`PID_PATH_TTL = 5 s`, max `512` entries). Returns `None` on
/// non-macOS targets.
#[must_use]
pub fn lookup_local_socket_process(
    protocol: TransportProtocol,
    client_addr: SocketAddr,
    listener_addr: SocketAddr,
) -> Option<ProcessInfo> {
    #[cfg(target_os = "macos")]
    {
        lookup_macos_socket_process(protocol, client_addr, listener_addr)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (protocol, client_addr, listener_addr);
        None
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone)]
struct CachedPcbSnapshot {
    captured_at: Instant,
    bytes: Arc<[u8]>,
}

#[cfg(any(target_os = "macos", test))]
struct ProtocolSnapshotSlot {
    cached: RwLock<Option<CachedPcbSnapshot>>,
    refresh_lock: Mutex<()>,
}

#[cfg(any(target_os = "macos", test))]
impl ProtocolSnapshotSlot {
    fn new() -> Self {
        Self {
            cached: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        }
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone)]
struct CachedPidEntry {
    captured_at: Instant,
    name: Arc<str>,
    exe_path: Arc<str>,
}

/// Micro-burst `pcblist_n` snapshot coalescer and bounded `proc_pidpath` cache (V006).
///
/// Lookup preserves zero false-negatives for newly opened sockets: a fresh snapshot hit avoids
/// `sysctl`, whereas a miss against an older cached snapshot acquires the per-protocol refresh
/// mutex, re-tests any newer snapshot published by a concurrent worker, and otherwise performs one
/// fallback `sysctl` refresh.
#[cfg(any(target_os = "macos", test))]
pub(crate) struct PcbProcessCache {
    tcp: ProtocolSnapshotSlot,
    udp: ProtocolSnapshotSlot,
    pid_cache: RwLock<HashMap<u32, CachedPidEntry>>,
}

#[cfg(any(target_os = "macos", test))]
impl PcbProcessCache {
    pub(crate) fn new() -> Self {
        Self {
            tcp: ProtocolSnapshotSlot::new(),
            udp: ProtocolSnapshotSlot::new(),
            pid_cache: RwLock::new(HashMap::new()),
        }
    }

    fn slot(&self, protocol: TransportProtocol) -> &ProtocolSnapshotSlot {
        match protocol {
            TransportProtocol::Tcp => &self.tcp,
            TransportProtocol::Udp => &self.udp,
        }
    }

    pub(crate) fn lookup_with<C, F, P>(
        &self,
        protocol: TransportProtocol,
        client_addr: SocketAddr,
        listener_addr: SocketAddr,
        mut clock: C,
        mut fetch_snapshot: F,
        fetch_pidpath: P,
    ) -> Option<ProcessInfo>
    where
        C: FnMut() -> Instant,
        F: FnMut(TransportProtocol) -> io::Result<Vec<u8>>,
        P: FnMut(u32) -> Option<String>,
    {
        let lookup_started = clock();
        let pid = self.lookup_pid_with(
            protocol,
            client_addr,
            listener_addr,
            lookup_started,
            &mut clock,
            &mut fetch_snapshot,
        )?;
        let pid_now = clock();
        self.resolve_pid_with(pid, pid_now, fetch_pidpath)
    }

    fn lookup_pid_with<C, F>(
        &self,
        protocol: TransportProtocol,
        client_addr: SocketAddr,
        listener_addr: SocketAddr,
        lookup_started: Instant,
        clock: &mut C,
        fetch_snapshot: &mut F,
    ) -> Option<u32>
    where
        C: FnMut() -> Instant,
        F: FnMut(TransportProtocol) -> io::Result<Vec<u8>>,
    {
        let slot = self.slot(protocol);

        // Fast path: reuse an in-TTL snapshot without holding the read lock while scanning bytes.
        let fast_snapshot: Option<CachedPcbSnapshot> = {
            let guard = slot
                .cached
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .as_ref()
                .filter(|snap| {
                    lookup_started.saturating_duration_since(snap.captured_at) <= PCB_SNAPSHOT_TTL
                })
                .cloned()
        };

        let mut seen_bytes: Option<Arc<[u8]>> = None;
        if let Some(snap) = fast_snapshot {
            if let Some(pid) = pcblist::parse_pcblist_n_for_socket(
                &snap.bytes,
                protocol,
                client_addr,
                listener_addr,
            ) {
                return Some(pid);
            }
            seen_bytes = Some(snap.bytes);
        }

        // Slow path: serialize refreshes per protocol so concurrent worker bursts share one fetch.
        let _refresh_guard = slot
            .refresh_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let rechecked = slot
            .cached
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();

        if let Some(latest) = rechecked {
            let is_newer_than_seen = match &seen_bytes {
                Some(prev) => !Arc::ptr_eq(&latest.bytes, prev),
                None => true,
            };
            if is_newer_than_seen
                && lookup_started.saturating_duration_since(latest.captured_at) <= PCB_SNAPSHOT_TTL
            {
                if let Some(pid) = pcblist::parse_pcblist_n_for_socket(
                    &latest.bytes,
                    protocol,
                    client_addr,
                    listener_addr,
                ) {
                    return Some(pid);
                }
                // A concurrent worker started this snapshot at or after our lookup began, so our
                // socket would already be present if it belonged to a live local PCB.
                if latest.captured_at >= lookup_started {
                    return None;
                }
            }
        }

        let fetch_started = clock();
        let raw = fetch_snapshot(protocol).ok()?;
        let fresh: Arc<[u8]> = Arc::from(raw);
        {
            let mut write_guard = slot
                .cached
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *write_guard = Some(CachedPcbSnapshot {
                captured_at: fetch_started,
                bytes: Arc::clone(&fresh),
            });
        }

        pcblist::parse_pcblist_n_for_socket(&fresh, protocol, client_addr, listener_addr)
    }

    fn resolve_pid_with<P>(
        &self,
        pid: u32,
        now: Instant,
        mut fetch_pidpath: P,
    ) -> Option<ProcessInfo>
    where
        P: FnMut(u32) -> Option<String>,
    {
        if pid == 0 {
            return None;
        }

        {
            let guard = self
                .pid_cache
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get(&pid)
                && now.saturating_duration_since(entry.captured_at) < PID_PATH_TTL
            {
                return Some(ProcessInfo {
                    pid,
                    name: Arc::clone(&entry.name),
                    exe_path: Arc::clone(&entry.exe_path),
                });
            }
        }

        let exe_path_str = fetch_pidpath(pid)?;
        let name_str = Path::new(&exe_path_str)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&exe_path_str);
        let name: Arc<str> = Arc::from(name_str);
        let exe_path: Arc<str> = Arc::from(exe_path_str);

        {
            let mut guard = self
                .pid_cache
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.contains_key(&pid) && guard.len() >= PID_CACHE_MAX_ENTRIES {
                guard.retain(|_, entry| {
                    now.saturating_duration_since(entry.captured_at) < PID_PATH_TTL
                });
                if guard.len() >= PID_CACHE_MAX_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(
                pid,
                CachedPidEntry {
                    captured_at: now,
                    name: Arc::clone(&name),
                    exe_path: Arc::clone(&exe_path),
                },
            );
        }

        Some(ProcessInfo {
            pid,
            name,
            exe_path,
        })
    }

    #[cfg(test)]
    pub(crate) fn pid_cache_len(&self) -> usize {
        self.pid_cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[cfg(target_os = "macos")]
fn global_pcb_process_cache() -> &'static PcbProcessCache {
    static CACHE: OnceLock<PcbProcessCache> = OnceLock::new();
    CACHE.get_or_init(PcbProcessCache::new)
}

#[cfg(target_os = "macos")]
fn lookup_macos_socket_process(
    protocol: TransportProtocol,
    client_addr: SocketAddr,
    listener_addr: SocketAddr,
) -> Option<ProcessInfo> {
    use std::ffi::CStr;

    global_pcb_process_cache().lookup_with(
        protocol,
        client_addr,
        listener_addr,
        Instant::now,
        |proto| {
            let mib: &CStr = match proto {
                TransportProtocol::Tcp => c"net.inet.tcp.pcblist_n",
                TransportProtocol::Udp => c"net.inet.udp.pcblist_n",
            };
            crate::macos_ffi::sysctl_pcblist_n(mib)
        },
        crate::macos_ffi::proc_pidpath_string,
    )
}

#[cfg(test)]
pub(crate) use pcblist::parse_pcblist_n_for_socket;

#[cfg(any(target_os = "macos", test))]
mod pcblist {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use velum_core_types::TransportProtocol;

    /// Minimum `xinpgen` header/trailer size in XNU `pcblist_n` snapshots.
    const XINPGEN_MIN_LEN: usize = 24;

    /// `xsocket_n` record discriminator (`XSO_SOCKET`).
    const XSO_SOCKET: u32 = 0x01;

    /// `xinpcb_n` record discriminator (`XSO_INPCB`).
    const XSO_INPCB: u32 = 0x10;

    /// Minimum `xinpcb_n` byte length covering ports (`16..20`), `inp_vflag` (`44`), and
    /// `inp_dependfaddr` / `inp_dependladdr` (`48..80`).
    const XINPCB_N_MIN_LEN: usize = 80;

    /// Minimum `xsocket_n` byte length covering `so_last_pid` (`68..72`).
    const XSOCKET_N_MIN_LEN: usize = 72;

    /// XNU `INP_IPV4` bit in `xinpcb_n.inp_vflag`.
    const INP_IPV4: u8 = 0x01;

    /// XNU `INP_IPV6` bit in `xinpcb_n.inp_vflag`.
    const INP_IPV6: u8 = 0x02;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MatchQuality {
        None,
        Wildcard,
        Exact,
    }

    /// Bounds-checked parser for Darwin `pcblist_n` snapshots returning `so_last_pid` for the
    /// client PCB matching `(client_addr, listener_addr)` without any unaligned pointer casts
    /// (V001).
    pub(crate) fn parse_pcblist_n_for_socket(
        buf: &[u8],
        protocol: TransportProtocol,
        client_addr: SocketAddr,
        listener_addr: SocketAddr,
    ) -> Option<u32> {
        if buf.len() < XINPGEN_MIN_LEN {
            return None;
        }
        let xig_len = usize::try_from(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])).ok()?;
        if xig_len < XINPGEN_MIN_LEN || xig_len > buf.len() {
            return None;
        }

        let client_ip = canonicalize_ip(client_addr.ip());
        let client_port = client_addr.port();
        let listener_ip = canonicalize_ip(listener_addr.ip());
        let listener_port = listener_addr.port();

        let mut offset = align8(xig_len);
        let mut pending_match = MatchQuality::None;
        let mut wildcard_pid: Option<u32> = None;

        while offset + 8 <= buf.len() {
            let rec_len = usize::try_from(u32::from_ne_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]))
            .ok()?;
            let rec_kind = u32::from_ne_bytes([
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            if rec_len < 8 || offset + rec_len > buf.len() {
                break;
            }
            // Trailing `xinpgen` trailer has length `xig_len` at the very end of the snapshot.
            if rec_len == xig_len && offset + rec_len == buf.len() {
                break;
            }

            let rec = &buf[offset..offset + rec_len];
            match rec_kind {
                XSO_INPCB => {
                    pending_match = match_xinpcb_n(
                        rec,
                        protocol,
                        client_ip,
                        client_port,
                        listener_ip,
                        listener_port,
                    );
                }
                XSO_SOCKET => {
                    if pending_match != MatchQuality::None && rec.len() >= XSOCKET_N_MIN_LEN {
                        let raw_pid = i32::from_ne_bytes([rec[68], rec[69], rec[70], rec[71]]);
                        if let Ok(pid) = u32::try_from(raw_pid)
                            && pid > 0
                        {
                            if pending_match == MatchQuality::Exact {
                                return Some(pid);
                            }
                            if wildcard_pid.is_none() {
                                wildcard_pid = Some(pid);
                            }
                        }
                    }
                    pending_match = MatchQuality::None;
                }
                _ => {}
            }

            let step = align8(rec_len);
            if step == 0 || offset.checked_add(step).is_none() {
                break;
            }
            offset += step;
        }

        wildcard_pid
    }

    fn match_xinpcb_n(
        rec: &[u8],
        protocol: TransportProtocol,
        client_ip: IpAddr,
        client_port: u16,
        listener_ip: IpAddr,
        listener_port: u16,
    ) -> MatchQuality {
        if rec.len() < XINPCB_N_MIN_LEN {
            return MatchQuality::None;
        }
        let fport = u16::from_be_bytes([rec[16], rec[17]]);
        let lport = u16::from_be_bytes([rec[18], rec[19]]);
        if lport != client_port {
            return MatchQuality::None;
        }

        // Check `INP_IPV4` before `INP_IPV6`: XNU marks dual-stack IPv6 sockets connected to an
        // IPv4 peer with `vflag = INP_IPV4 | INP_IPV6` (`0x03`) and writes the IPv4 address at
        // offsets `60..64` / `76..80` rather than a full IPv4-mapped IPv6 address.
        let vflag = rec[44];
        let (foreign_ip, local_ip) = if (vflag & INP_IPV4) != 0 {
            let f4 = Ipv4Addr::new(rec[60], rec[61], rec[62], rec[63]);
            let l4 = Ipv4Addr::new(rec[76], rec[77], rec[78], rec[79]);
            (IpAddr::V4(f4), IpAddr::V4(l4))
        } else if (vflag & INP_IPV6) != 0 {
            let f6 = read_ipv6(&rec[48..64]);
            let l6 = read_ipv6(&rec[64..80]);
            (
                canonicalize_ip(IpAddr::V6(f6)),
                canonicalize_ip(IpAddr::V6(l6)),
            )
        } else {
            return MatchQuality::None;
        };

        match protocol {
            TransportProtocol::Tcp => {
                if fport != listener_port {
                    return MatchQuality::None;
                }
                if local_ip == client_ip && foreign_ip == listener_ip {
                    MatchQuality::Exact
                } else {
                    MatchQuality::None
                }
            }
            TransportProtocol::Udp => {
                let local_exact = local_ip == client_ip;
                let local_ok = local_exact || local_ip.is_unspecified();
                if !local_ok {
                    return MatchQuality::None;
                }
                if fport == listener_port && foreign_ip == listener_ip && local_exact {
                    MatchQuality::Exact
                } else if fport == 0 || (fport == listener_port && foreign_ip.is_unspecified()) {
                    MatchQuality::Wildcard
                } else {
                    MatchQuality::None
                }
            }
        }
    }

    fn read_ipv6(slice: &[u8]) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&slice[..16]);
        Ipv6Addr::from(octets)
    }

    fn canonicalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 @ IpAddr::V4(_) => v4,
        }
    }

    const fn align8(n: usize) -> usize {
        (n.saturating_add(7)) & !7
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn match_xinpcb_n_handles_dual_stack_ipv4_socket() {
            let mut rec = [0u8; XINPCB_N_MIN_LEN];
            // Foreign port 6152, local port 54321 (network byte order).
            rec[16..18].copy_from_slice(&6152u16.to_be_bytes());
            rec[18..20].copy_from_slice(&54321u16.to_be_bytes());
            // Dual-stack socket: both `INP_IPV4` (0x01) and `INP_IPV6` (0x02) set.
            rec[44] = INP_IPV4 | INP_IPV6;
            // XNU stores IPv4 addresses at offsets `60..64` (foreign) and `76..80` (local)
            // without requiring `::ffff:` prefix bytes in `58..60` / `74..76`.
            rec[60..64].copy_from_slice(&[127, 0, 0, 1]);
            rec[76..80].copy_from_slice(&[127, 0, 0, 1]);

            let quality = match_xinpcb_n(
                &rec,
                TransportProtocol::Tcp,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                54321,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                6152,
            );
            assert_eq!(quality, MatchQuality::Exact);
        }
    }
}
