//! Cross-UID local socket process attribution via Darwin `pcblist_n` + `proc_pidpath` (V001).

use std::net::SocketAddr;
use std::sync::Arc;

use velum_core_types::TransportProtocol;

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

/// Resolves the local process owning the client socket identified by `(protocol, client_addr,
/// listener_addr)` (V001).
///
/// On macOS this queries `net.inet.tcp.pcblist_n` or `net.inet.udp.pcblist_n` via `sysctlbyname`,
/// parses `xinpgen` / `xinpcb_n` / `xsocket_n` records using bounds-checked byte slicing, reads
/// `so_last_pid`, and resolves the executable path via `proc_pidpath`. Returns `None` on non-macOS
/// targets.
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

#[cfg(target_os = "macos")]
fn lookup_macos_socket_process(
    protocol: TransportProtocol,
    client_addr: SocketAddr,
    listener_addr: SocketAddr,
) -> Option<ProcessInfo> {
    use std::ffi::CStr;
    use std::path::Path;

    let mib: &CStr = match protocol {
        TransportProtocol::Tcp => c"net.inet.tcp.pcblist_n",
        TransportProtocol::Udp => c"net.inet.udp.pcblist_n",
    };
    let raw = crate::macos_ffi::sysctl_pcblist_n(mib).ok()?;
    let pid = pcblist::parse_pcblist_n_for_socket(&raw, protocol, client_addr, listener_addr)?;
    let exe_path = crate::macos_ffi::proc_pidpath_string(pid)?;
    let name = Path::new(&exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&exe_path);
    Some(ProcessInfo {
        pid,
        name: Arc::from(name),
        exe_path: Arc::from(exe_path),
    })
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

    #[derive(Clone, Copy, PartialEq, Eq)]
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

        let vflag = rec[44];
        let (foreign_ip, local_ip) = if (vflag & INP_IPV6) != 0 {
            let f6 = read_ipv6(&rec[48..64]);
            let l6 = read_ipv6(&rec[64..80]);
            (
                canonicalize_ip(IpAddr::V6(f6)),
                canonicalize_ip(IpAddr::V6(l6)),
            )
        } else if (vflag & INP_IPV4) != 0 {
            let f4 = Ipv4Addr::new(rec[60], rec[61], rec[62], rec[63]);
            let l4 = Ipv4Addr::new(rec[76], rec[77], rec[78], rec[79]);
            (IpAddr::V4(f4), IpAddr::V4(l4))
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
}
