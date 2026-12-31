//! Error and warning types for Surge-grammar profile parsing, compilation, CST mutation, and
//! migration (V001).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Structured error returned when compiling, mutating, or migrating a Surge-grammar profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Optional 1-based line number in the profile text where the error occurred.
    pub line: Option<usize>,
    /// Optional section name (such as `"General"` or `"Proxy"`) associated with the error.
    pub section: Option<String>,
    /// Human-readable description of the failure.
    pub message: String,
}

impl ConfigError {
    /// Creates an error with no line or section location.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            line: None,
            section: None,
            message: message.into(),
        }
    }

    /// Creates an error tied to a specific 1-based line and section name.
    #[must_use]
    pub fn at(line: usize, section: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            section: Some(section.into()),
            message: message.into(),
        }
    }

    /// Creates an error tied to a section name without a specific line number.
    #[must_use]
    pub fn in_section(section: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            line: None,
            section: Some(section.into()),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.section, self.line) {
            (Some(section), Some(line)) => {
                write!(f, "[{section}] line {line}: {}", self.message)
            }
            (Some(section), None) => write!(f, "[{section}]: {}", self.message),
            (None, Some(line)) => write!(f, "line {line}: {}", self.message),
            (None, None) => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Machine-readable category for a non-fatal [`ProfileWarning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WarningCode {
    /// Known v1-ignored `[General]` key (for example `http-api` or `wifi-assist`).
    IgnoredGeneralKey,
    /// Unrecognized `[General]` key preserved in the CST and skipped at compile time.
    UnknownGeneralKey,
    /// Extra listen address beyond the primary listener in `http-listen` or `socks5-listen`.
    ExtraListenAddress,
    /// Incomplete MTProto configuration (only one of `mtproto-listen` or `mtproto-secret` set).
    IncompleteMtProtoConfig,
    /// Unsupported Surge-only section (such as `[MITM]` or `[Script]`) kept inert in the CST.
    UnsupportedSection,
    /// Unsupported proxy protocol (such as `snell`, `shadow-tls`, or `external`) kept inert.
    UnsupportedProxyType,
    /// Unrecognized option key on an otherwise supported proxy line.
    UnknownProxyOption,
    /// Unsupported proxy group strategy (such as `url-test` or `fallback`) kept inert.
    UnsupportedProxyGroupType,
    /// Unrecognized option key on an otherwise supported proxy group line.
    UnknownProxyGroupOption,
    /// Unsupported rule type (such as `URL-REGEX` or `USER-AGENT`) kept inert.
    UnsupportedRuleType,
    /// Unrecognized option flag on a supported rule line.
    UnknownRuleOption,
    /// External `bauta` proxy could not be converted because its TOML summary was not supplied.
    MissingBautaToml,
    /// External `bauta` proxy referenced a `socks5_proxy` that matched no `IN-PORT` rule or proxy.
    UnresolvedUnderlyingProxy,
}

/// Non-fatal diagnostic emitted when compiling or importing a Surge-grammar profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileWarning {
    /// Optional 1-based line number in the profile text.
    pub line: Option<usize>,
    /// Optional section name where the warning originated.
    pub section: Option<String>,
    /// Categorized warning code for programmatic UI and CLI handling.
    pub code: WarningCode,
    /// Human-readable warning explanation.
    pub message: String,
}

impl ProfileWarning {
    /// Constructs a [`ProfileWarning`] with optional section and line location.
    #[must_use]
    pub fn new(
        line: Option<usize>,
        section: Option<String>,
        code: WarningCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            line,
            section,
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ProfileWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.section, self.line) {
            (Some(section), Some(line)) => {
                write!(f, "[{section}] line {line}: {}", self.message)
            }
            (Some(section), None) => write!(f, "[{section}]: {}", self.message),
            (None, Some(line)) => write!(f, "line {line}: {}", self.message),
            (None, None) => f.write_str(&self.message),
        }
    }
}
