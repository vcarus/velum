//! macOS kernel `utun` control socket creation, interface name query, and MTU configuration
//! (`PF_SYSTEM`/`SYSPROTO_CONTROL`, `CTLIOCGINFO`, `UTUN_OPT_IFNAME`, `SIOCSIFMTU`, V001).

use std::os::fd::{BorrowedFd, OwnedFd};

use crate::UtunError;
#[cfg(not(target_os = "macos"))]
use crate::validate_utun_mtu;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::{c_char, c_int, c_ulong};
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

    use crate::{UtunError, validate_utun_mtu};

    /// Kernel control name registered by XNU's `utun` driver (`<net/if_utun.h>`).
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

    /// Maximum length of `ctl_info.ctl_name` including NUL terminator (`<sys/kern_control.h>`).
    const MAX_KCTL_NAME: usize = 96;

    /// `CTLIOCGINFO = _IOWR('N', 3, struct ctl_info)` from macOS `<sys/kern_control.h>`.
    const CTLIOCGINFO: c_ulong = 0xc064_4e03;

    /// `SIOCSIFMTU = _IOW('i', 52, struct ifreq)` from macOS `<sys/sockio.h>`.
    const SIOCSIFMTU: c_ulong = 0x8020_6934;

    /// `AF_SYS_CONTROL` sub-address family for `PF_SYSTEM` sockets (`<sys/sys_domain.h>`).
    const AF_SYS_CONTROL: u16 = 2;

    /// `UTUN_OPT_IFNAME` socket option returning the assigned `utunN` name (`<net/if_utun.h>`).
    const UTUN_OPT_IFNAME: c_int = 2;

    /// Mirror of macOS `struct ctl_info` (`<sys/kern_control.h>`).
    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [c_char; MAX_KCTL_NAME],
    }

    /// Mirror of macOS `struct sockaddr_ctl` (`<sys/kern_control.h>`).
    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    /// Opens a macOS kernel `utun` device, marks it `FD_CLOEXEC` and non-blocking, queries its
    /// assigned `utunN` interface name, and configures `mtu` via `SIOCSIFMTU`.
    ///
    /// Passing `unit = None` requests kernel auto-assignment (`sc_unit = 0`). Passing `Some(n)`
    /// requests `utun<n>` (`sc_unit = n.saturating_add(1)`). Opening a kernel `utun` requires root
    /// privileges (`velum-helper`).
    pub fn open_kernel_utun(unit: Option<u32>, mtu: u16) -> Result<(OwnedFd, String), UtunError> {
        validate_utun_mtu(mtu)?;

        // SAFETY: `libc::socket` takes integer constants only and returns a new fd or `-1`.
        let raw_fd =
            unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
        if raw_fd < 0 {
            return Err(UtunError::Io(io::Error::last_os_error()));
        }

        // SAFETY: `raw_fd >= 0` was freshly created by `libc::socket` and is uniquely owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        rustix::io::ioctl_fioclex(&fd).map_err(io::Error::from)?;
        rustix::io::ioctl_fionbio(&fd, true).map_err(io::Error::from)?;

        let mut ctl = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; MAX_KCTL_NAME],
        };
        for (dst, &byte) in ctl.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
            *dst = c_char::try_from(byte).map_err(|_| {
                UtunError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "utun control name contains non-ASCII byte",
                ))
            })?;
        }

        // SAFETY: `fd` is a valid `PF_SYSTEM`/`SYSPROTO_CONTROL` socket and `ctl` matches macOS
        // `struct ctl_info` expected by `CTLIOCGINFO` (100 bytes).
        let ioctl_rc = unsafe { libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, &raw mut ctl) };
        if ioctl_rc < 0 {
            return Err(UtunError::Io(io::Error::last_os_error()));
        }

        let sc_len = u8::try_from(size_of::<SockaddrCtl>()).map_err(|_| {
            UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sockaddr_ctl length overflow",
            ))
        })?;
        let sc_family = u8::try_from(libc::AF_SYSTEM).map_err(|_| {
            UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AF_SYSTEM overflow",
            ))
        })?;
        let addr = SockaddrCtl {
            sc_len,
            sc_family,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: ctl.ctl_id,
            sc_unit: unit.map_or(0, |u| u.saturating_add(1)),
            sc_reserved: [0; 5],
        };
        let addr_len = libc::socklen_t::try_from(size_of::<SockaddrCtl>()).map_err(|_| {
            UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sockaddr_ctl socklen overflow",
            ))
        })?;

        // SAFETY: `fd` is a live `PF_SYSTEM` socket and `addr` is a valid initialized
        // `sockaddr_ctl` of length `addr_len` (`sizeof(struct sockaddr_ctl) == 32`).
        let connect_rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if connect_rc < 0 {
            return Err(UtunError::Io(io::Error::last_os_error()));
        }

        let ifname = query_utun_ifname(fd.as_fd())?;
        set_interface_mtu(&ifname, mtu)?;
        Ok((fd, ifname))
    }

    /// Queries the assigned interface name (such as `"utun7"`) from a connected `utun` control
    /// socket via `getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)`.
    pub fn query_utun_ifname(fd: BorrowedFd<'_>) -> Result<String, UtunError> {
        let mut name_buf = [0u8; 32];
        let mut name_len = libc::socklen_t::try_from(name_buf.len()).map_err(|_| {
            UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ifname buffer length overflow",
            ))
        })?;

        // SAFETY: `name_buf` is a writable 32-byte buffer and `name_len` holds its exact capacity.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name_buf.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut name_len,
            )
        };
        if rc < 0 {
            return Err(UtunError::Io(io::Error::last_os_error()));
        }

        let written = usize::try_from(name_len).unwrap_or(0).min(name_buf.len());
        let slice = &name_buf[..written];
        let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let ifname = std::str::from_utf8(&slice[..nul_pos]).map_err(|_| {
            UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned non-UTF-8 utun interface name",
            ))
        })?;
        if ifname.is_empty() {
            return Err(UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned empty utun interface name",
            )));
        }
        Ok(ifname.to_owned())
    }

    /// Configures the MTU of network interface `ifname` via an `AF_INET` `SIOCSIFMTU` ioctl.
    pub fn set_interface_mtu(ifname: &str, mtu: u16) -> Result<(), UtunError> {
        validate_utun_mtu(mtu)?;

        if ifname.is_empty()
            || !ifname.is_ascii()
            || ifname.as_bytes().contains(&0)
            || ifname.len() >= libc::IFNAMSIZ
        {
            return Err(UtunError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid interface name: {ifname:?}"),
            )));
        }

        // SAFETY: `libc::socket` creates an unbound `AF_INET` ioctl control descriptor.
        let ctrl_raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if ctrl_raw < 0 {
            return Err(UtunError::Io(io::Error::last_os_error()));
        }

        // SAFETY: `ctrl_raw >= 0` was freshly created and is uniquely owned by `ctrl_fd`.
        let ctrl_fd = unsafe { OwnedFd::from_raw_fd(ctrl_raw) };
        rustix::io::ioctl_fioclex(&ctrl_fd).map_err(io::Error::from)?;

        // SAFETY: `libc::ifreq` is a plain C struct/union where all-zero initialization is valid.
        let mut ifr: libc::ifreq = unsafe { zeroed() };
        for (dst, &byte) in ifr.ifr_name.iter_mut().zip(ifname.as_bytes().iter()) {
            *dst = c_char::try_from(byte).map_err(|_| {
                UtunError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "interface name contains non-ASCII byte",
                ))
            })?;
        }
        ifr.ifr_ifru.ifru_mtu = c_int::from(mtu);

        // SAFETY: `ctrl_fd` is a valid `AF_INET` socket and `ifr` is a fully initialized
        // `libc::ifreq` matching macOS `SIOCSIFMTU` (32 bytes).
        let rc = unsafe { libc::ioctl(ctrl_fd.as_raw_fd(), SIOCSIFMTU, &raw const ifr) };
        if rc < 0 {
            return Err(UtunError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

/// Opens a macOS kernel `utun` interface and configures its MTU.
///
/// On non-macOS targets, validates `mtu` and returns [`UtunError::UnsupportedPlatform`].
pub fn open_kernel_utun(unit: Option<u32>, mtu: u16) -> Result<(OwnedFd, String), UtunError> {
    #[cfg(target_os = "macos")]
    {
        imp::open_kernel_utun(unit, mtu)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = unit;
        validate_utun_mtu(mtu)?;
        Err(UtunError::UnsupportedPlatform)
    }
}

/// Queries the assigned interface name from a connected macOS `utun` control socket.
///
/// On non-macOS targets, returns [`UtunError::UnsupportedPlatform`].
pub fn query_utun_ifname(fd: BorrowedFd<'_>) -> Result<String, UtunError> {
    #[cfg(target_os = "macos")]
    {
        imp::query_utun_ifname(fd)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        Err(UtunError::UnsupportedPlatform)
    }
}

/// Sets the MTU of a macOS network interface via `SIOCSIFMTU`.
///
/// On non-macOS targets, validates `mtu` and returns [`UtunError::UnsupportedPlatform`].
pub fn set_interface_mtu(ifname: &str, mtu: u16) -> Result<(), UtunError> {
    #[cfg(target_os = "macos")]
    {
        imp::set_interface_mtu(ifname, mtu)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = ifname;
        validate_utun_mtu(mtu)?;
        Err(UtunError::UnsupportedPlatform)
    }
}
