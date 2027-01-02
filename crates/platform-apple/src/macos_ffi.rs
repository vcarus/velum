//! Confined macOS Darwin C syscall wrappers (V001).
//!
//! Every `unsafe` block inside this module wraps a single Darwin kernel syscall or C ABI layout
//! that has no safe `std` or `rustix` equivalent, documents its memory-safety invariant, and
//! exposes a safe Rust interface to the rest of `velum-platform-apple`.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_void};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

/// Darwin `SOL_LOCAL` socket option level (`<sys/un.h>`).
const SOL_LOCAL: libc::c_int = 0;

/// Darwin `LOCAL_PEERCRED` socket option (`<sys/un.h>`).
const LOCAL_PEERCRED: libc::c_int = 0x001;

/// Darwin `LOCAL_PEERTOKEN` socket option returning a kernel `audit_token_t` (`<sys/un.h>`).
const LOCAL_PEERTOKEN: libc::c_int = 0x006;

/// XNU `CS_OPS_STATUS` operation retrieving the 32-bit code-signing flags (`<sys/codesign.h>`).
const CS_OPS_STATUS: u32 = 0;

/// XNU `CS_OPS_CDHASH` operation retrieving the 20-byte SHA-1/truncated SHA-256 CDHash.
const CS_OPS_CDHASH: u32 = 5;

/// XNU `PROC_PIDPATHINFO_MAXSIZE` (`4 * MAXPATHLEN`, `<sys/proc_info.h>`).
const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

/// Maximum extra headroom added to two-pass `sysctlbyname` sizing for concurrent socket churn.
const SYSCTL_HEADROOM_BYTES: usize = 8192;

/// Minimum `rt_msghdr` length on 64-bit Darwin (`sizeof(struct rt_msghdr) == 92`).
const DARWIN_RT_MSGHDR_LEN: usize = 92;

/// `RTA_DST` bitmask inside `rt_msghdr.rtm_addrs`.
const RTA_DST: i32 = 0x1;

/// `RTA_NETMASK` bitmask inside `rt_msghdr.rtm_addrs`.
const RTA_NETMASK: i32 = 0x4;

unsafe extern "C" {
    fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    fn csops_audittoken(
        pid: libc::pid_t,
        ops: u32,
        useraddr: *mut c_void,
        usersize: libc::size_t,
        token: *const AuditToken,
    ) -> libc::c_int;
}

/// Kernel-issued 32-byte `audit_token_t` (`[auid, euid, egid, ruid, rgid, pid, asid, pidversion]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AuditToken {
    pub(crate) val: [u32; 8],
}

impl AuditToken {
    pub(crate) const fn euid(&self) -> u32 {
        self.val[1]
    }

    pub(crate) const fn egid(&self) -> u32 {
        self.val[2]
    }

    pub(crate) const fn pid(&self) -> u32 {
        self.val[5]
    }
}

/// Single address entry harvested from `getifaddrs`.
#[derive(Debug, Clone)]
pub(crate) struct RawInterfaceEntry {
    pub(crate) name: String,
    pub(crate) index: NonZeroU32,
    pub(crate) flags: u32,
    pub(crate) addr: Option<IpAddr>,
    pub(crate) netmask: Option<IpAddr>,
}

struct IfAddrsGuard {
    head: *mut libc::ifaddrs,
}

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.head.is_null() {
            // SAFETY: `self.head` was returned by a successful `libc::getifaddrs` call and is
            // freed exactly once here when the guard drops.
            unsafe {
                libc::freeifaddrs(self.head);
            }
        }
    }
}

/// Enumerates interface addresses via `getifaddrs` and resolves each interface index via
/// `if_nametoindex`.
pub(crate) fn enumerate_interfaces() -> io::Result<Vec<RawInterfaceEntry>> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `head` is a valid aligned out-pointer; on success `IfAddrsGuard` owns freeing it.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = IfAddrsGuard { head };

    let mut entries = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` walks the valid `getifaddrs` singly-linked list owned by `_guard`.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa.ifa_name` is non-null and NUL-terminated by `getifaddrs`.
        let name_cstr = unsafe { CStr::from_ptr(ifa.ifa_name) };
        let Ok(name) = name_cstr.to_str() else {
            continue;
        };
        // SAFETY: `ifa.ifa_name` is a valid NUL-terminated C string.
        let raw_idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
        let Some(index) = NonZeroU32::new(raw_idx) else {
            continue;
        };

        // SAFETY: `ifa.ifa_addr` is null or points to a kernel-initialized `sockaddr`.
        let addr = unsafe { parse_sockaddr_ip(ifa.ifa_addr) };
        // SAFETY: `ifa.ifa_netmask` is null or points to a kernel-initialized `sockaddr`.
        let netmask = unsafe { parse_sockaddr_ip(ifa.ifa_netmask) };

        entries.push(RawInterfaceEntry {
            name: name.to_owned(),
            index,
            flags: ifa.ifa_flags,
            addr,
            netmask,
        });
    }

    Ok(entries)
}

/// Parses an `AF_INET` or `AF_INET6` `libc::sockaddr` pointer into an [`IpAddr`].
///
/// # Safety
///
/// `sa` must be null or point to a valid, initialized kernel `libc::sockaddr` whose backing layout
/// matches `sockaddr_in` when `sa_family == AF_INET` and `sockaddr_in6` when
/// `sa_family == AF_INET6`.
unsafe fn parse_sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `sa` points to a readable `libc::sockaddr`.
    let sa_family = unsafe { libc::c_int::from((*sa).sa_family) };
    match sa_family {
        libc::AF_INET => {
            // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in` layout; `read_unaligned`
            // avoids any alignment assumption on the returned buffer.
            let sin = unsafe { ptr::read_unaligned(sa.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(IpAddr::V4(ip))
        }
        libc::AF_INET6 => {
            // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6` layout; `read_unaligned`
            // avoids alignment assumptions.
            let sin6 = unsafe { ptr::read_unaligned(sa.cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(IpAddr::V6(ip))
        }
        _ => None,
    }
}

/// Queries the BSD IPv4 routing table via `sysctl` (`CTL_NET / PF_ROUTE / NET_RT_FLAGS`) to
/// identify the current default gateway interface name, if any.
pub(crate) fn default_route_interface_name() -> Option<String> {
    let mut mib: [libc::c_int; 6] = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_FLAGS,
        libc::RTF_GATEWAY,
    ];
    let mut needed: libc::size_t = 0;
    // SAFETY: Pass null output pointer to query the required routing-table snapshot byte length.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            u32::try_from(mib.len()).ok()?,
            ptr::null_mut(),
            &mut needed,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || needed == 0 {
        return None;
    }

    let mut buf = vec![0u8; needed.saturating_add(4096)];
    let mut len = buf.len();
    // SAFETY: `buf` has capacity `len` writable bytes for the kernel routing-table snapshot.
    let rc2 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            u32::try_from(mib.len()).ok()?,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 || len == 0 {
        return None;
    }
    buf.truncate(len);

    let if_index = parse_default_route_ifindex(&buf)?;
    ifindex_to_name(if_index)
}

/// Walks a Darwin `NET_RT_FLAGS` byte buffer with bounds-checked slicing to find the interface
/// index of the IPv4 default route (`0.0.0.0/0`).
fn parse_default_route_ifindex(buf: &[u8]) -> Option<u32> {
    let mut off = 0usize;
    while off + DARWIN_RT_MSGHDR_LEN <= buf.len() {
        let msg_len = usize::from(u16::from_ne_bytes([buf[off], buf[off + 1]]));
        if msg_len < DARWIN_RT_MSGHDR_LEN || off + msg_len > buf.len() {
            break;
        }
        let rec = &buf[off..off + msg_len];
        let rtm_index = u16::from_ne_bytes([rec[4], rec[5]]);
        let rtm_addrs = i32::from_ne_bytes([rec[12], rec[13], rec[14], rec[15]]);
        if rtm_index != 0 && (rtm_addrs & RTA_DST) != 0 && (rtm_addrs & RTA_NETMASK) != 0 {
            let mut sa_off = DARWIN_RT_MSGHDR_LEN;
            let mut dst_is_default = false;
            let mut mask_is_default = false;
            for bit in 0..8 {
                let mask = 1i32 << bit;
                if (rtm_addrs & mask) == 0 {
                    continue;
                }
                if sa_off + 2 > rec.len() {
                    break;
                }
                let sa_len = usize::from(rec[sa_off]);
                let sa_family = libc::c_int::from(rec[sa_off + 1]);
                let step = if sa_len == 0 { 4 } else { (sa_len + 3) & !3 };
                if sa_off + step > rec.len() {
                    break;
                }
                let sa_slice = &rec[sa_off..sa_off + sa_len.min(rec.len() - sa_off)];
                if mask == RTA_DST && sa_family == libc::AF_INET && sa_slice.len() >= 8 {
                    dst_is_default = sa_slice[4..8] == [0, 0, 0, 0];
                } else if mask == RTA_NETMASK {
                    mask_is_default = sa_len == 0
                        || (sa_slice.len() >= 8 && sa_slice[4..8] == [0, 0, 0, 0])
                        || sa_slice.iter().skip(2).all(|&b| b == 0);
                }
                sa_off += step;
            }
            if dst_is_default && mask_is_default {
                return Some(u32::from(rtm_index));
            }
        }
        off += msg_len;
    }
    None
}

pub(crate) fn ifindex_to_name(index: u32) -> Option<String> {
    let mut name_buf: [libc::c_char; libc::IFNAMSIZ] = [0; libc::IFNAMSIZ];
    // SAFETY: `name_buf` has `IFNAMSIZ` bytes as required by POSIX `if_indextoname`.
    let ptr = unsafe { libc::if_indextoname(index, name_buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Non-null return guarantees `name_buf` contains a NUL-terminated ASCII interface name.
    let cstr = unsafe { CStr::from_ptr(name_buf.as_ptr()) };
    cstr.to_str().ok().map(str::to_owned)
}

/// Resolves a BSD interface name (such as `"en0"` or `"bridge101"`) to its non-zero kernel
/// interface index via POSIX `if_nametoindex`.
pub(crate) fn nametoindex(name: &str) -> Option<NonZeroU32> {
    let c_name = CString::new(name).ok()?;
    // SAFETY: `c_name.as_ptr()` points to a valid NUL-terminated C string.
    let raw_idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    NonZeroU32::new(raw_idx)
}

/// Decodes a Darwin BSD routing `RTA_NETMASK` sockaddr slice into a contiguous CIDR prefix length,
/// handling BSD radix-tree trailing-zero truncation (`sa_len` of `0`, `5`, `6`, `7`, `8` for IPv4
/// and `9..=24` for IPv6, V005).
pub(crate) fn parse_darwin_route_netmask_prefix_len(sa_slice: &[u8], is_ipv6: bool) -> Option<u8> {
    if sa_slice.is_empty() || sa_slice[0] == 0 {
        return Some(0);
    }
    let declared_len = usize::from(sa_slice[0]).min(sa_slice.len());
    if is_ipv6 {
        let mut octets = [0u8; 16];
        if declared_len > 8 {
            let copy_len = (declared_len - 8).min(16);
            octets[..copy_len].copy_from_slice(&sa_slice[8..8 + copy_len]);
        }
        let mask = u128::from_be_bytes(octets);
        if mask.leading_ones() + mask.trailing_zeros() != 128 {
            return None;
        }
        u8::try_from(mask.leading_ones()).ok()
    } else {
        let mut octets = [0u8; 4];
        if declared_len > 4 {
            let copy_len = (declared_len - 4).min(4);
            octets[..copy_len].copy_from_slice(&sa_slice[4..4 + copy_len]);
        }
        let mask = u32::from_be_bytes(octets);
        if mask.leading_ones() + mask.trailing_zeros() != 32 {
            return None;
        }
        u8::try_from(mask.leading_ones()).ok()
    }
}

/// Walks a Darwin `NET_RT_DUMP` routing-table snapshot buffer with bounds-checked slicing,
/// returning `(if_index, dst_ip, prefix_len)` tuples for active non-default IPv4/IPv6 routes
/// (`prefix_len >= 8` for IPv4, `>= 16` for IPv6, V005).
pub(crate) fn parse_routed_subnets_from_dump(buf: &[u8]) -> Vec<(NonZeroU32, IpAddr, u8)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + DARWIN_RT_MSGHDR_LEN <= buf.len() {
        let msg_len = usize::from(u16::from_ne_bytes([buf[off], buf[off + 1]]));
        if msg_len < DARWIN_RT_MSGHDR_LEN || off + msg_len > buf.len() {
            break;
        }
        let rec = &buf[off..off + msg_len];
        let rtm_index = u16::from_ne_bytes([rec[4], rec[5]]);
        let rtm_flags = i32::from_ne_bytes([rec[8], rec[9], rec[10], rec[11]]);
        let rtm_addrs = i32::from_ne_bytes([rec[12], rec[13], rec[14], rec[15]]);

        if let Some(index) = NonZeroU32::new(u32::from(rtm_index))
            && (rtm_flags & libc::RTF_UP) != 0
            && (rtm_flags & (libc::RTF_WASCLONED | libc::RTF_LLINFO)) == 0
            && (rtm_addrs & RTA_DST) != 0
        {
            let mut sa_off = DARWIN_RT_MSGHDR_LEN;
            let mut dst: Option<IpAddr> = None;
            let mut parsed_mask: Option<u8> = None;
            let mut parse_failed = false;

            for bit in 0..8 {
                let mask = 1i32 << bit;
                if (rtm_addrs & mask) == 0 {
                    continue;
                }
                if sa_off + 2 > rec.len() {
                    parse_failed = true;
                    break;
                }
                let sa_len = usize::from(rec[sa_off]);
                let step = if sa_len == 0 { 4 } else { (sa_len + 3) & !3 };
                if sa_off + step > rec.len() {
                    parse_failed = true;
                    break;
                }
                let sa_end = sa_off + sa_len.min(rec.len() - sa_off);
                let sa_slice = &rec[sa_off..sa_end];
                if mask == RTA_DST {
                    let sa_family = libc::c_int::from(rec[sa_off + 1]);
                    if sa_family == libc::AF_INET && sa_slice.len() >= 8 {
                        dst = Some(IpAddr::V4(Ipv4Addr::new(
                            sa_slice[4],
                            sa_slice[5],
                            sa_slice[6],
                            sa_slice[7],
                        )));
                    } else if sa_family == libc::AF_INET6 && sa_slice.len() >= 24 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&sa_slice[8..24]);
                        dst = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                    }
                } else if mask == RTA_NETMASK
                    && let Some(dst_ip) = dst
                {
                    parsed_mask = parse_darwin_route_netmask_prefix_len(sa_slice, dst_ip.is_ipv6());
                }
                sa_off += step;
            }

            if !parse_failed && let Some(dst_ip) = dst {
                let prefix_len = if (rtm_flags & libc::RTF_HOST) != 0 {
                    Some(if dst_ip.is_ipv6() { 128 } else { 32 })
                } else if (rtm_addrs & RTA_NETMASK) == 0 {
                    // BSD omits RTA_NETMASK on host routes without an explicit mask.
                    Some(if dst_ip.is_ipv6() { 128 } else { 32 })
                } else {
                    parsed_mask
                };

                if let Some(plen) = prefix_len {
                    let min_prefix = if dst_ip.is_ipv6() { 16 } else { 8 };
                    if plen >= min_prefix {
                        out.push((index, dst_ip, plen));
                    }
                }
            }
        }

        off += msg_len;
    }
    out
}

/// Enumerates active non-default IPv4/IPv6 routes from the macOS BSD routing table via
/// `sysctl([CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0])` so routed local container/VM subnets
/// (such as OrbStack networks behind `bridge*`) are discovered alongside `getifaddrs` (V005).
pub(crate) fn enumerate_routed_subnets() -> Vec<(String, NonZeroU32, IpAddr, u8)> {
    let mut mib: [libc::c_int; 6] = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
    let Some(mib_len) = u32::try_from(mib.len()).ok() else {
        return Vec::new();
    };

    let mut buf = Vec::new();
    let mut got_snapshot = false;
    for _ in 0..2 {
        let mut needed: libc::size_t = 0;
        // SAFETY: Passing a null output buffer queries the required `NET_RT_DUMP` snapshot size.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib_len,
                ptr::null_mut(),
                &mut needed,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || needed == 0 {
            return Vec::new();
        }
        let alloc = needed.saturating_add(SYSCTL_HEADROOM_BYTES);
        buf.resize(alloc, 0);
        let mut actual = alloc;
        // SAFETY: `buf` provides `actual` writable bytes for the kernel routing-table snapshot.
        let rc2 = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib_len,
                buf.as_mut_ptr().cast::<c_void>(),
                &mut actual,
                ptr::null_mut(),
                0,
            )
        };
        if rc2 == 0 {
            buf.truncate(actual);
            got_snapshot = true;
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENOMEM) {
            return Vec::new();
        }
    }
    if !got_snapshot {
        return Vec::new();
    }

    let raw_routes = parse_routed_subnets_from_dump(&buf);
    let mut name_cache: HashMap<u32, Option<String>> = HashMap::new();
    let mut resolved = Vec::with_capacity(raw_routes.len());
    for (index, dst_ip, prefix_len) in raw_routes {
        let ifname = name_cache
            .entry(index.get())
            .or_insert_with(|| ifindex_to_name(index.get()))
            .clone();
        if let Some(name) = ifname {
            resolved.push((name, index, dst_ip, prefix_len));
        }
    }
    resolved
}

/// Maximum `PF_ROUTE` datagrams drained per kqueue wakeup so a routing storm never starves the
/// Tokio executor (V006).
const MAX_PF_ROUTE_READS_PER_WAKEUP: usize = 256;

/// Stack buffer size for one Darwin `PF_ROUTE` notification datagram (`rt_msghdr` + `RTAX_MAX`
/// `sockaddr_storage` payloads fit well under 4 KiB, V006).
const PF_ROUTE_READ_BUF_BYTES: usize = 4096;

pub(crate) use crate::interface::is_relevant_pf_route_message;

/// Opens a non-blocking, close-on-exec Darwin `PF_ROUTE` raw socket for zero-polling interface,
/// address, and route change notifications (V006).
pub(crate) fn open_pf_route_socket() -> io::Result<OwnedFd> {
    // SAFETY: `libc::socket` with valid `PF_ROUTE`/`SOCK_RAW`/`AF_UNSPEC` arguments either returns
    // a new descriptor or `-1` with `errno` set.
    let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is a newly created descriptor returned by `libc::socket` and is wrapped
    // immediately so any subsequent setup error closes it without leaking.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    rustix::io::ioctl_fioclex(&fd).map_err(io::Error::from)?;
    let flags = rustix::fs::fcntl_getfl(&fd).map_err(io::Error::from)?;
    rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK).map_err(io::Error::from)?;

    // Best-effort suppression of self-originated route echoes on this socket.
    let disable: libc::c_int = 0;
    if let Ok(optlen) = libc::socklen_t::try_from(size_of::<libc::c_int>()) {
        // SAFETY: `disable` is an initialized `c_int` of length `optlen` for `SO_USELOOPBACK`.
        let _ = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_USELOOPBACK,
                ptr::addr_of!(disable).cast::<c_void>(),
                optlen,
            )
        };
    }

    Ok(fd)
}

/// Registers an exclusively owned non-blocking descriptor with the Tokio reactor using
/// `AsyncFd::register` (I/O-safe replacement for deprecated `AsyncFd::new`, V006).
pub(crate) fn register_owned_async_fd(
    fd: OwnedFd,
) -> io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    // SAFETY: `OwnedFd` guarantees the descriptor is valid, open, uniquely owned, and refers to
    // the same underlying file description until `AsyncFd<OwnedFd>` drops or releases it.
    unsafe { tokio::io::unix::AsyncFd::register(fd) }.map_err(io::Error::from)
}

/// Drains pending `PF_ROUTE` datagrams from a non-blocking socket until `EAGAIN`/`EWOULDBLOCK` or
/// `MAX_PF_ROUTE_READS_PER_WAKEUP`, returning `(relevant_seen, drained_to_would_block)` (V006).
pub(crate) fn drain_pf_route_socket_status(fd: BorrowedFd<'_>) -> io::Result<(bool, bool)> {
    let mut buf = [0u8; PF_ROUTE_READ_BUF_BYTES];
    let mut relevant = false;
    let mut reads = 0usize;

    while reads < MAX_PF_ROUTE_READS_PER_WAKEUP {
        match rustix::io::read(fd, &mut buf) {
            Ok(0) => return Ok((relevant, true)),
            Ok(n) => {
                reads += 1;
                if is_relevant_pf_route_message(&buf[..n]) {
                    relevant = true;
                }
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) if err == rustix::io::Errno::AGAIN || err == rustix::io::Errno::WOULDBLOCK => {
                return Ok((relevant, true));
            }
            Err(rustix::io::Errno::NOBUFS) => {
                // Kernel dropped route messages under burst pressure, so force a host refresh.
                return Ok((true, true));
            }
            Err(err) => return Err(io::Error::from(err)),
        }
    }

    Ok((relevant, false))
}

/// Drains pending `PF_ROUTE` datagrams until `WouldBlock`/`EAGAIN` (capped at
/// `MAX_PF_ROUTE_READS_PER_WAKEUP` frames) and returns `Ok(true)` if at least one relevant
/// interface, address, or routing transition message was observed (V006).
pub(crate) fn drain_pf_route_socket(fd: BorrowedFd<'_>) -> io::Result<bool> {
    drain_pf_route_socket_status(fd).map(|(relevant, _)| relevant)
}

/// Fetches a raw `pcblist_n` byte snapshot via two-pass `sysctlbyname` with retry on `ENOMEM`.
pub(crate) fn sysctl_pcblist_n(mib_name: &CStr) -> io::Result<Vec<u8>> {
    for _ in 0..2 {
        let mut size: libc::size_t = 0;
        // SAFETY: Querying size with a null output pointer is defined by Darwin `sysctlbyname`.
        let rc = unsafe {
            libc::sysctlbyname(
                mib_name.as_ptr(),
                ptr::null_mut(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        let alloc = size.saturating_add(SYSCTL_HEADROOM_BYTES);
        let mut buf = vec![0u8; alloc];
        let mut actual = alloc;
        // SAFETY: `buf` provides `actual` writable bytes for the kernel PCB table snapshot.
        let rc2 = unsafe {
            libc::sysctlbyname(
                mib_name.as_ptr(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut actual,
                ptr::null_mut(),
                0,
            )
        };
        if rc2 == 0 {
            buf.truncate(actual);
            return Ok(buf);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOMEM) {
            return Err(err);
        }
    }
    Err(io::Error::from_raw_os_error(libc::ENOMEM))
}

/// Resolves the absolute executable path for `pid` via Darwin `proc_pidpath`.
pub(crate) fn proc_pidpath_string(pid: u32) -> Option<String> {
    let pid_i32 = libc::c_int::try_from(pid).ok()?;
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let buf_len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `buf` has `buf_len` writable bytes; `proc_pidpath` returns bytes written or <= 0.
    let written = unsafe { proc_pidpath(pid_i32, buf.as_mut_ptr().cast::<c_void>(), buf_len) };
    if written <= 0 {
        return None;
    }
    let len = usize::try_from(written).ok()?;
    let slice = buf.get(..len)?;
    std::str::from_utf8(slice).ok().map(str::to_owned)
}

/// Queries the kernel `audit_token_t` of a connected Unix domain socket peer via
/// `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)`.
pub(crate) fn local_peertoken(fd: BorrowedFd<'_>) -> io::Result<AuditToken> {
    let mut token = AuditToken::default();
    let expected = libc::socklen_t::try_from(size_of::<AuditToken>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "audit_token_t size overflow"))?;
    let mut len = expected;
    // SAFETY: `token` is an aligned writable `AuditToken` buffer of length `expected`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            ptr::addr_of_mut!(token).cast::<c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected LOCAL_PEERTOKEN length {len}"),
        ));
    }
    Ok(token)
}

/// Queries `(euid, group_list)` of a Unix domain socket peer via `LOCAL_PEERCRED` (`xucred`).
pub(crate) fn local_peercred(fd: BorrowedFd<'_>) -> io::Result<(u32, Vec<u32>)> {
    let mut cred = MaybeUninit::<libc::xucred>::zeroed();
    let expected = libc::socklen_t::try_from(size_of::<libc::xucred>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "xucred size overflow"))?;
    let mut len = expected;
    // SAFETY: `cred` is zeroed writable storage for `libc::xucred` with matching `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERCRED,
            cred.as_mut_ptr().cast::<c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getsockopt` succeeded and initialized `xucred`.
    let cred = unsafe { cred.assume_init() };
    let count = usize::try_from(cred.cr_ngroups)
        .unwrap_or(0)
        .min(cred.cr_groups.len());
    let groups = cred.cr_groups[..count].to_vec();
    Ok((cred.cr_uid, groups))
}

/// Queries code-signing status flags (`CS_OPS_STATUS`) bound to `token` via `csops_audittoken`.
pub(crate) fn csops_status(pid: u32, token: &AuditToken) -> io::Result<u32> {
    let pid_t = libc::pid_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid out of range"))?;
    let mut flags: u32 = 0;
    // SAFETY: `flags` is 4 writable bytes and `token` points to a valid `AuditToken`.
    let rc = unsafe {
        csops_audittoken(
            pid_t,
            CS_OPS_STATUS,
            ptr::addr_of_mut!(flags).cast::<c_void>(),
            size_of::<u32>(),
            ptr::addr_of!(*token),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

/// Queries the 20-byte Mach-O CDHash (`CS_OPS_CDHASH`) bound to `token` via `csops_audittoken`.
pub(crate) fn csops_cdhash(pid: u32, token: &AuditToken) -> io::Result<[u8; 20]> {
    let pid_t = libc::pid_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid out of range"))?;
    let mut cdhash = [0u8; 20];
    // SAFETY: `cdhash` provides 20 writable bytes and `token` points to a valid `AuditToken`.
    let rc = unsafe {
        csops_audittoken(
            pid_t,
            CS_OPS_CDHASH,
            cdhash.as_mut_ptr().cast::<c_void>(),
            cdhash.len(),
            ptr::addr_of!(*token),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cdhash)
}

/// Sends bytes over a Unix domain socket with an optional `SCM_RIGHTS` file descriptor attached.
pub(crate) fn sendmsg_with_optional_fd(
    sock: BorrowedFd<'_>,
    data: &[u8],
    attach_fd: Option<BorrowedFd<'_>>,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast::<c_void>(),
        iov_len: data.len(),
    };

    // Align control buffer to `cmsghdr` by storing `usize` words sized via `CMSG_SPACE`.
    let raw_fd_size = u32::try_from(size_of::<RawFd>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "RawFd size overflow"))?;
    // SAFETY: `CMSG_SPACE` is a pure size calculation macro for one `RawFd`.
    let cmsg_space = usize::try_from(unsafe { libc::CMSG_SPACE(raw_fd_size) })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "CMSG_SPACE overflow"))?;
    let word_count = cmsg_space.div_ceil(size_of::<usize>());
    let mut cmsg_buf = vec![0usize; word_count];

    let mut msg: libc::msghdr = libc::msghdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: ptr::addr_of_mut!(iov),
        msg_iovlen: 1,
        msg_control: ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };

    if let Some(fd) = attach_fd {
        let ctrl_len = libc::socklen_t::try_from(cmsg_space)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "control length overflow"))?;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = ctrl_len;

        // SAFETY: `msg_control` is zeroed, aligned to `usize`, and sized to `CMSG_SPACE(RawFd)`.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "failed to initialize SCM_RIGHTS control header",
            ));
        }
        // SAFETY: `cmsg` points within `cmsg_buf`; `CMSG_DATA` yields space for one `RawFd`.
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(raw_fd_size);
            let data_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
            ptr::write_unaligned(data_ptr, fd.as_raw_fd());
        }
    }

    // SAFETY: `msg` references live `iov` and `cmsg_buf` for the duration of `sendmsg`.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(n)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative sendmsg byte count"))
}

/// Receives bytes from a Unix domain socket and extracts at most one `SCM_RIGHTS` file descriptor,
/// immediately setting `FD_CLOEXEC` (`FIOCLEX`) so received descriptors never leak across `exec`.
pub(crate) fn recvmsg_with_optional_fd(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: buf.len(),
    };

    // Reserve space for up to 4 descriptors so any unexpected extras are received and closed
    // cleanly rather than triggering `MSG_CTRUNC` leaks.
    let max_fds_bytes = u32::try_from(4 * size_of::<RawFd>()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS buffer size overflow",
        )
    })?;
    // SAFETY: `CMSG_SPACE` is a pure size calculation for 4 `RawFd` entries.
    let cmsg_space = usize::try_from(unsafe { libc::CMSG_SPACE(max_fds_bytes) })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "CMSG_SPACE overflow"))?;
    let word_count = cmsg_space.div_ceil(size_of::<usize>());
    let mut cmsg_buf = vec![0usize; word_count];

    let ctrl_len = libc::socklen_t::try_from(cmsg_space)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "control length overflow"))?;
    let mut msg = libc::msghdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: ptr::addr_of_mut!(iov),
        msg_iovlen: 1,
        msg_control: cmsg_buf.as_mut_ptr().cast::<c_void>(),
        msg_controllen: ctrl_len,
        msg_flags: 0,
    };

    // SAFETY: `msg` references live writable `buf` and `cmsg_buf` for the duration of `recvmsg`.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes_read = usize::try_from(n)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative recvmsg byte count"))?;

    let mut received_fds: Vec<OwnedFd> = Vec::new();

    // SAFETY: Walk control headers populated by the kernel within `cmsg_buf`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is valid within `msg_control` as returned by `CMSG_FIRSTHDR`/`CMSG_NXTHDR`.
        let hdr = unsafe { *cmsg };
        // SAFETY: `CMSG_LEN(0)` computes the fixed header offset before `CMSG_DATA`.
        let hdr_len = usize::try_from(unsafe { libc::CMSG_LEN(0) }).unwrap_or(0);
        let total_len = usize::try_from(hdr.cmsg_len).unwrap_or(0);
        // Guard against malformed zero or under-sized control headers that could stall or
        // underflow `CMSG_NXTHDR` traversal.
        if total_len < hdr_len {
            break;
        }
        if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SCM_RIGHTS {
            let payload_bytes = total_len - hdr_len;
            let fd_count = payload_bytes / size_of::<RawFd>();
            // SAFETY: `CMSG_DATA` points to `fd_count` kernel-installed `RawFd` values.
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            for i in 0..fd_count {
                // SAFETY: `i * size_of::<RawFd>()` stays within `payload_bytes` of `cmsg`.
                let raw_fd = unsafe {
                    ptr::read_unaligned(data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>())
                };
                if raw_fd < 0 {
                    continue;
                }
                // SAFETY: `raw_fd` is a brand-new descriptor installed into this process by
                // `recvmsg(SCM_RIGHTS)` and not yet owned by any other `OwnedFd`.
                let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                // Immediately mark FD_CLOEXEC (`FIOCLEX`) so passed `utun` fds cannot leak to
                // child processes (V001).
                let _ = rustix::io::ioctl_fioclex(&owned);
                received_fds.push(owned);
            }
        }
        // SAFETY: Advance to the next control header within `msg`.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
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

    Ok((bytes_read, received_fds.pop()))
}

/// Queries `(phys_footprint_bytes, resident_size_bytes)` of the calling process via Darwin
/// `proc_pid_rusage(getpid(), RUSAGE_INFO_V2)` so desktop diagnostics and Milestone 4 jetsam checks
/// observe the exact kernel physical footprint metric (`V009`).
pub(crate) fn current_process_rusage_memory() -> Option<(u64, u64)> {
    let mut info = MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: `libc::getpid()` returns the calling process ID, and `info` provides zeroed, aligned
    // writable storage for `rusage_info_v2` matching `RUSAGE_INFO_V2`.
    let rc = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            info.as_mut_ptr().cast::<libc::rusage_info_t>(),
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: `proc_pid_rusage` returned 0, guaranteeing `info` was initialized by XNU.
    let info = unsafe { info.assume_init() };
    Some((info.ri_phys_footprint, info.ri_resident_size))
}
