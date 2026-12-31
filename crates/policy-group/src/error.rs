//! Error types for policy group construction, selection persistence, and health probing (V001).

use std::fmt;
use std::io;

use velum_core_types::DialError;

/// Error returned by policy group construction, selection updates, registry resolution, or
/// selection persistence.
#[derive(Debug)]
pub enum GroupError {
    /// A policy group was constructed or reloaded with zero members.
    EmptyGroup {
        /// Name of the empty policy group.
        group: String,
    },
    /// Selection targeted a member name not present in the group.
    UnknownMember {
        /// Name of the policy group.
        group: String,
        /// Requested member name.
        member: String,
    },
    /// A group specification referenced a leaf policy or group that does not exist.
    UnknownPolicy(String),
    /// Group membership or `include-other-group` references formed a cycle.
    CycleDetected {
        /// Ordered chain of group names forming the cycle.
        chain: Vec<String>,
    },
    /// Two leaf policies or groups declared the same policy name.
    DuplicatePolicy(String),
    /// Filesystem I/O failed while reading or atomically writing persisted group selections.
    PersistenceIo(io::Error),
    /// Persisted selection file did not match the expected JSON object format.
    PersistenceFormat(String),
}

impl fmt::Display for GroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGroup { group } => write!(f, "policy group '{group}' has no members"),
            Self::UnknownMember { group, member } => {
                write!(
                    f,
                    "policy group '{group}' does not contain member '{member}'"
                )
            }
            Self::UnknownPolicy(name) => write!(f, "referenced policy '{name}' does not exist"),
            Self::CycleDetected { chain } => {
                write!(f, "policy group cycle detected: {}", chain.join(" -> "))
            }
            Self::DuplicatePolicy(name) => write!(f, "duplicate policy name '{name}'"),
            Self::PersistenceIo(err) => write!(f, "selection persistence I/O error: {err}"),
            Self::PersistenceFormat(msg) => write!(f, "invalid selection persistence file: {msg}"),
        }
    }
}

impl std::error::Error for GroupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PersistenceIo(err) => Some(err),
            Self::EmptyGroup { .. }
            | Self::UnknownMember { .. }
            | Self::UnknownPolicy(_)
            | Self::CycleDetected { .. }
            | Self::DuplicatePolicy(_)
            | Self::PersistenceFormat(_) => None,
        }
    }
}

impl From<io::Error> for GroupError {
    fn from(err: io::Error) -> Self {
        Self::PersistenceIo(err)
    }
}

/// Error returned by TCP/HTTP or UDP DNS outbound health probes.
#[derive(Debug)]
pub enum ProbeError {
    /// Test URL could not be parsed as an `http://` or `https://` target.
    InvalidUrl(String),
    /// Probe exceeded its allotted wall-clock timeout.
    Timeout,
    /// Underlying outbound dialer failed to establish or use the probe transport.
    Dial(DialError),
    /// Stream read or write failed during the probe handshake.
    Io(io::Error),
    /// Peer returned a malformed or unexpected protocol response.
    Protocol(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid probe URL: {msg}"),
            Self::Timeout => write!(f, "health probe timed out"),
            Self::Dial(err) => write!(f, "probe dial failed: {err}"),
            Self::Io(err) => write!(f, "probe I/O failed: {err}"),
            Self::Protocol(msg) => write!(f, "probe protocol error: {msg}"),
        }
    }
}

impl std::error::Error for ProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Dial(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::InvalidUrl(_) | Self::Timeout | Self::Protocol(_) => None,
        }
    }
}

impl From<DialError> for ProbeError {
    fn from(err: DialError) -> Self {
        Self::Dial(err)
    }
}

impl From<io::Error> for ProbeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
