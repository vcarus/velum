//! Hardened Unix domain socket peer verification using Darwin `LOCAL_PEERTOKEN` +
//! `csops_audittoken` and Linux `SO_PEERCRED` (V001).

use std::fmt;
use std::io;
use std::path::PathBuf;

use tokio::net::UnixStream;

/// Mach-O code signature is currently valid (`CS_VALID`).
pub const CS_VALID: u32 = 0x0000_0001;

/// Process refuses to load invalid code pages (`CS_HARD`).
pub const CS_HARD: u32 = 0x0000_0100;

/// Kernel terminates process on code-signing page violation (`CS_KILL`).
pub const CS_KILL: u32 = 0x0000_0200;

/// Hardened Runtime enabled (`CS_RUNTIME`).
pub const CS_RUNTIME: u32 = 0x0001_0000;

/// Debugger attached or `get-task-allow` debugging active (`CS_DEBUGGED`).
pub const CS_DEBUGGED: u32 = 0x1000_0000;

/// Mandatory code-signing flag mask enforced on `velumd` connecting to `velum-helper` (V001).
pub const REQUIRED_HARDENED_CS_FLAGS: u32 = CS_VALID | CS_HARD | CS_KILL | CS_RUNTIME;

/// macOS `admin` group identifier (`dscl . -read /Groups/admin PrimaryGroupID`).
#[cfg(target_os = "macos")]
const MACOS_ADMIN_GID: u32 = 80;

/// Verified identity attributes recovered from a connected Unix domain socket peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// Effective user ID of the connecting process.
    pub uid: u32,
    /// Effective primary group ID of the connecting process.
    pub gid: u32,
    /// Effective primary and supplementary group IDs (`xucred.cr_groups` on macOS, or `[gid]` on
    /// platforms that expose only a primary group ID).
    pub groups: Vec<u32>,
    /// Kernel process ID when exposed by the OS.
    pub pid: Option<u32>,
    /// Absolute executable image path when available (`proc_pidpath` on macOS).
    pub exe_path: Option<String>,
    /// 20-byte Mach-O code directory hash (`CS_OPS_CDHASH`) when available.
    pub cdhash: Option<[u8; 20]>,
    /// Raw Darwin code-signing status flags (`CS_OPS_STATUS`), or `0` on non-macOS targets.
    pub cs_flags: u32,
}

/// Authorization policy evaluated against a Unix domain socket peer (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAuthPolicy {
    /// Hardened Mach-O verification required on `/var/run/velum/helper-engine.sock`: requires
    /// kernel `LOCAL_PEERTOKEN` (`euid == expected_uid`), `csops_audittoken` hardened flags without
    /// `CS_DEBUGGED`, and optional installed executable path and 20-byte CDHash checks.
    HardenedMachO {
        /// Required effective UID (such as `_velum`).
        expected_uid: u32,
        /// Optional required canonical executable path.
        expected_exe_path: Option<PathBuf>,
        /// Optional required 20-byte Mach-O CDHash.
        expected_cdhash: Option<[u8; 20]>,
        /// When `true`, enforces [`REQUIRED_HARDENED_CS_FLAGS`] and rejects [`CS_DEBUGGED`].
        require_hardened_flags: bool,
    },
    /// Allowlist for local console operators connecting to `helper-admin.sock` or `velumd.sock`.
    UidAllowlist {
        /// Explicitly permitted effective UIDs.
        allowed_uids: Vec<u32>,
        /// When `true`, also permits peers with `gid == 0` (wheel/root) or macOS `admin` (`80`).
        allow_admin_gid: bool,
    },
    /// Default unprivileged local check allowing `euid == geteuid()` or `root` (`0`).
    SameUid,
}

/// Error returned when a Unix domain socket peer fails verification.
#[derive(Debug)]
pub enum PeerAuthError {
    /// Failed to query kernel peer credentials on the Unix socket.
    CredentialQuery(io::Error),
    /// Peer UID did not match the policy allowlist or expected UID.
    UidMismatch {
        /// Permitted UIDs under the evaluated policy.
        expected: Vec<u32>,
        /// Actual peer effective UID.
        actual: u32,
    },
    /// Failed to query Darwin `csops_audittoken` code-signing status.
    CodeSignQuery(io::Error),
    /// Peer lacked one or more required hardened code-signing flags.
    HardenedFlagsMissing {
        /// Observed `CS_OPS_STATUS` flags.
        actual: u32,
        /// Required flag mask.
        required: u32,
    },
    /// Peer has `CS_DEBUGGED` set and is rejected under hardened verification.
    PeerDebugged {
        /// Observed `CS_OPS_STATUS` flags.
        flags: u32,
    },
    /// Executable path could not be resolved for the peer PID.
    ExePathUnavailable,
    /// Peer executable path did not match the expected installed binary path.
    ExePathMismatch {
        /// Expected installed executable path.
        expected: PathBuf,
        /// Observed executable path.
        actual: String,
    },
    /// Peer 20-byte CDHash was not available from `csops_audittoken`.
    CdHashUnavailable,
    /// Peer 20-byte CDHash did not match the expected installed binary CDHash.
    CdHashMismatch,
    /// Requested verification policy is not supported on this target OS.
    UnsupportedPlatform(&'static str),
}

impl fmt::Display for PeerAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CredentialQuery(err) => write!(f, "failed to query Unix peer credentials: {err}"),
            Self::UidMismatch { expected, actual } => {
                write!(f, "peer UID {actual} not in expected set {expected:?}")
            }
            Self::CodeSignQuery(err) => write!(f, "failed to query peer code signature: {err}"),
            Self::HardenedFlagsMissing { actual, required } => write!(
                f,
                "peer missing hardened code-signing flags: actual=0x{actual:08x}, required=0x{required:08x}"
            ),
            Self::PeerDebugged { flags } => {
                write!(
                    f,
                    "peer rejected because CS_DEBUGGED is set (0x{flags:08x})"
                )
            }
            Self::ExePathUnavailable => write!(f, "unable to resolve peer executable path"),
            Self::ExePathMismatch { expected, actual } => write!(
                f,
                "peer executable path '{actual}' does not match expected '{}'",
                expected.display()
            ),
            Self::CdHashUnavailable => write!(f, "peer CDHash unavailable"),
            Self::CdHashMismatch => write!(f, "peer CDHash does not match expected binary"),
            Self::UnsupportedPlatform(msg) => {
                write!(f, "unsupported platform for peer auth: {msg}")
            }
        }
    }
}

impl std::error::Error for PeerAuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CredentialQuery(err) | Self::CodeSignQuery(err) => Some(err),
            Self::UidMismatch { .. }
            | Self::HardenedFlagsMissing { .. }
            | Self::PeerDebugged { .. }
            | Self::ExePathUnavailable
            | Self::ExePathMismatch { .. }
            | Self::CdHashUnavailable
            | Self::CdHashMismatch
            | Self::UnsupportedPlatform(_) => None,
        }
    }
}

/// Compares two 20-byte Mach-O CDHashes in constant time using `aws-lc-rs` (V001).
#[must_use]
pub fn verify_cdhash_constant_time(expected: &[u8; 20], actual: &[u8; 20]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(expected, actual).is_ok()
}

/// Verifies the connecting peer on `stream` against `policy` and returns its [`VerifiedPeer`]
/// attributes on success (V001).
pub fn verify_unix_peer(
    stream: &UnixStream,
    policy: &PeerAuthPolicy,
) -> Result<VerifiedPeer, PeerAuthError> {
    let peer = extract_peer_credentials(
        stream,
        matches!(policy, PeerAuthPolicy::HardenedMachO { .. }),
    )?;
    evaluate_peer_policy(peer, policy)
}

/// Evaluates `policy` against an already-extracted [`VerifiedPeer`].
pub(crate) fn evaluate_peer_policy(
    peer: VerifiedPeer,
    policy: &PeerAuthPolicy,
) -> Result<VerifiedPeer, PeerAuthError> {
    match policy {
        PeerAuthPolicy::SameUid => {
            let my_uid = current_euid();
            if peer.uid == my_uid || peer.uid == 0 {
                Ok(peer)
            } else {
                Err(PeerAuthError::UidMismatch {
                    expected: vec![my_uid, 0],
                    actual: peer.uid,
                })
            }
        }
        PeerAuthPolicy::UidAllowlist {
            allowed_uids,
            allow_admin_gid,
        } => {
            let uid_ok = allowed_uids.contains(&peer.uid);
            // Console admin users on macOS have primary `egid == 20` (`staff`) and `admin`
            // (`gid == 80`) in their supplementary `xucred.cr_groups` list (V001).
            let gid_ok = *allow_admin_gid
                && (is_admin_gid(peer.gid) || peer.groups.iter().copied().any(is_admin_gid));
            if uid_ok || gid_ok {
                Ok(peer)
            } else {
                Err(PeerAuthError::UidMismatch {
                    expected: allowed_uids.clone(),
                    actual: peer.uid,
                })
            }
        }
        PeerAuthPolicy::HardenedMachO {
            expected_uid,
            expected_exe_path,
            expected_cdhash,
            require_hardened_flags,
        } => {
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (
                    expected_uid,
                    expected_exe_path,
                    expected_cdhash,
                    require_hardened_flags,
                );
                return Err(PeerAuthError::UnsupportedPlatform(
                    "HardenedMachO peer verification requires macOS LOCAL_PEERTOKEN and csops_audittoken",
                ));
            }
            #[cfg(target_os = "macos")]
            {
                if peer.uid != *expected_uid {
                    return Err(PeerAuthError::UidMismatch {
                        expected: vec![*expected_uid],
                        actual: peer.uid,
                    });
                }
                if *require_hardened_flags {
                    if (peer.cs_flags & CS_DEBUGGED) != 0 {
                        return Err(PeerAuthError::PeerDebugged {
                            flags: peer.cs_flags,
                        });
                    }
                    if (peer.cs_flags & REQUIRED_HARDENED_CS_FLAGS) != REQUIRED_HARDENED_CS_FLAGS {
                        return Err(PeerAuthError::HardenedFlagsMissing {
                            actual: peer.cs_flags,
                            required: REQUIRED_HARDENED_CS_FLAGS,
                        });
                    }
                }
                if let Some(expected_path) = expected_exe_path {
                    let actual = peer
                        .exe_path
                        .as_deref()
                        .ok_or(PeerAuthError::ExePathUnavailable)?;
                    if !paths_match(expected_path, actual) {
                        return Err(PeerAuthError::ExePathMismatch {
                            expected: expected_path.clone(),
                            actual: actual.to_owned(),
                        });
                    }
                }
                if let Some(expected_hash) = expected_cdhash {
                    let actual_hash = peer.cdhash.ok_or(PeerAuthError::CdHashUnavailable)?;
                    if !verify_cdhash_constant_time(expected_hash, &actual_hash) {
                        return Err(PeerAuthError::CdHashMismatch);
                    }
                }
                Ok(peer)
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn paths_match(expected: &std::path::Path, actual: &str) -> bool {
    let actual_path = std::path::Path::new(actual);
    if expected == actual_path {
        return true;
    }
    match (
        std::fs::canonicalize(expected),
        std::fs::canonicalize(actual_path),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn is_admin_gid(gid: u32) -> bool {
    #[cfg(target_os = "macos")]
    {
        gid == 0 || gid == MACOS_ADMIN_GID
    }
    #[cfg(not(target_os = "macos"))]
    {
        gid == 0
    }
}

#[cfg(target_os = "macos")]
fn extract_peer_credentials(
    stream: &UnixStream,
    require_token_and_csops: bool,
) -> Result<VerifiedPeer, PeerAuthError> {
    use std::os::fd::AsFd;

    match crate::macos_ffi::local_peertoken(stream.as_fd()) {
        Ok(token) => {
            let pid = token.pid();
            let egid = token.egid();
            let groups = match crate::macos_ffi::local_peercred(stream.as_fd()) {
                Ok((_cred_uid, cred_groups)) if !cred_groups.is_empty() => cred_groups,
                _ => vec![egid],
            };
            let exe_path = crate::macos_ffi::proc_pidpath_string(pid);
            let cs_flags = match crate::macos_ffi::csops_status(pid, &token) {
                Ok(flags) => flags,
                Err(err) if require_token_and_csops => {
                    return Err(PeerAuthError::CodeSignQuery(err));
                }
                Err(_) => 0,
            };
            let cdhash = crate::macos_ffi::csops_cdhash(pid, &token).ok();
            Ok(VerifiedPeer {
                uid: token.euid(),
                gid: egid,
                groups,
                pid: Some(pid),
                exe_path,
                cdhash,
                cs_flags,
            })
        }
        Err(err) if require_token_and_csops => Err(PeerAuthError::CredentialQuery(err)),
        Err(_) => {
            let (uid, groups) = crate::macos_ffi::local_peercred(stream.as_fd())
                .map_err(PeerAuthError::CredentialQuery)?;
            let gid = groups.first().copied().unwrap_or(u32::MAX);
            Ok(VerifiedPeer {
                uid,
                gid,
                groups,
                pid: None,
                exe_path: None,
                cdhash: None,
                cs_flags: 0,
            })
        }
    }
}

#[cfg(target_os = "linux")]
fn extract_peer_credentials(
    stream: &UnixStream,
    _require_token_and_csops: bool,
) -> Result<VerifiedPeer, PeerAuthError> {
    let cred = rustix::net::sockopt::socket_peercred(stream)
        .map_err(|errno| PeerAuthError::CredentialQuery(io::Error::from(errno)))?;
    let gid = cred.gid.as_raw();
    let pid = u32::try_from(cred.pid.as_raw_nonzero().get()).ok();
    Ok(VerifiedPeer {
        uid: cred.uid.as_raw(),
        gid,
        groups: vec![gid],
        pid,
        exe_path: None,
        cdhash: None,
        cs_flags: 0,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn extract_peer_credentials(
    stream: &UnixStream,
    _require_token_and_csops: bool,
) -> Result<VerifiedPeer, PeerAuthError> {
    let cred = stream.peer_cred().map_err(PeerAuthError::CredentialQuery)?;
    let gid = cred.gid();
    let pid = cred.pid().and_then(|p| u32::try_from(p).ok());
    Ok(VerifiedPeer {
        uid: cred.uid(),
        gid,
        groups: vec![gid],
        pid,
        exe_path: None,
        cdhash: None,
        cs_flags: 0,
    })
}
