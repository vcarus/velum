//! Machine-local daemon settings persisted at `<state_dir>/daemon-settings.json` (`0600`, atomic
//! temp-file rename) so workstation preferences (custom profile folder, active profile, file
//! watcher auto-reload, runtime log verbosity override, and GeoIP MMDB URL/schedule) stay out of
//! synced `.conf` profile files (V001).

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::warn;
use velum_config_surge::VelumProfile;
use velum_control::{DEFAULT_GEOIP_MMDB_URL, LogLevel};

use crate::engine::atomic_write_private_file;

/// Filename inside `<state_dir>` storing machine-local daemon preferences.
pub const DAEMON_SETTINGS_FILENAME: &str = "daemon-settings.json";

/// Filename inside `<state_dir>` storing the downloaded MaxMind Country MMDB database.
pub const GEOIP_MMDB_FILENAME: &str = "Country.mmdb";

/// Weekly automatic GeoIP refresh cadence in milliseconds (7 days).
pub const GEOIP_WEEKLY_REFRESH_MS: u64 = 7 * 24 * 60 * 60 * 1000;

const fn default_true() -> bool {
    true
}

/// Persisted machine-local settings loaded from `<state_dir>/daemon-settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedDaemonSettings {
    /// Optional user-selected custom profile directory overriding `--profile-dir`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_profile_dir: Option<PathBuf>,
    /// Last active profile display name (filename stem without `.conf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_name: Option<String>,
    /// Whether external file edits trigger debounced live profile auto-reload (default `true`).
    #[serde(default = "default_true")]
    pub auto_reload_profile: bool,
    /// Optional machine-local runtime log verbosity override (`None` follows `[General] loglevel`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level_override: Option<LogLevel>,
    /// Optional machine-local GeoIP MMDB download URL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_custom_url: Option<String>,
    /// Whether GeoIP `Country.mmdb` refreshes automatically every 7 days (default `true`).
    #[serde(default = "default_true")]
    pub auto_update_geoip_weekly: bool,
    /// Timestamp of the last successful GeoIP refresh in Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_last_updated_unix_ms: Option<u64>,
}

impl Default for PersistedDaemonSettings {
    fn default() -> Self {
        Self {
            custom_profile_dir: None,
            active_profile_name: None,
            auto_reload_profile: true,
            log_level_override: None,
            geoip_custom_url: None,
            auto_update_geoip_weekly: true,
            geoip_last_updated_unix_ms: None,
        }
    }
}

/// Returns `<state_dir>/daemon-settings.json`.
#[must_use]
pub fn daemon_settings_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DAEMON_SETTINGS_FILENAME)
}

/// Returns `<state_dir>/Country.mmdb`.
#[must_use]
pub fn geoip_mmdb_path(state_dir: &Path) -> PathBuf {
    state_dir.join(GEOIP_MMDB_FILENAME)
}

/// Loads [`PersistedDaemonSettings`] from `<state_dir>/daemon-settings.json`, falling back to
/// defaults when missing or unreadable so startup never fails on corrupt local preferences.
#[must_use]
pub fn load_daemon_settings(state_dir: &Path) -> PersistedDaemonSettings {
    let path = daemon_settings_path(state_dir);
    let raw = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return PersistedDaemonSettings::default();
        }
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to read daemon-settings.json; using defaults");
            return PersistedDaemonSettings::default();
        }
    };
    match serde_json::from_str::<PersistedDaemonSettings>(&raw) {
        Ok(settings) => settings,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to parse daemon-settings.json; using defaults");
            PersistedDaemonSettings::default()
        }
    }
}

/// Atomically persists [`PersistedDaemonSettings`] to `<state_dir>/daemon-settings.json` with
/// `0o600` permissions.
pub fn save_daemon_settings(state_dir: &Path, settings: &PersistedDaemonSettings) -> Result<()> {
    let path = daemon_settings_path(state_dir);
    let bytes = serde_json::to_vec_pretty(settings)?;
    atomic_write_private_file(&path, &bytes)
}

/// Resolves the effective GeoIP MMDB URL using precedence:
/// `daemon_settings.geoip_custom_url` -> `profile.general.geoip_maxmind_url` ->
/// [`DEFAULT_GEOIP_MMDB_URL`].
#[must_use]
pub fn effective_geoip_url(settings: &PersistedDaemonSettings, profile: &VelumProfile) -> String {
    if let Some(custom) = settings
        .geoip_custom_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return custom.to_owned();
    }
    if let Some(from_profile) = profile
        .general
        .geoip_maxmind_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return from_profile.to_owned();
    }
    DEFAULT_GEOIP_MMDB_URL.to_owned()
}

/// Resolves the profile's `[General] loglevel` into [`LogLevel`], defaulting to [`LogLevel::Info`].
#[must_use]
pub fn profile_log_level(profile: &VelumProfile) -> LogLevel {
    profile
        .general
        .loglevel
        .as_deref()
        .and_then(LogLevel::parse)
        .unwrap_or(LogLevel::Info)
}

/// Resolves the effective runtime [`LogLevel`] (`log_level_override` or profile default).
#[must_use]
pub fn effective_log_level(settings: &PersistedDaemonSettings, profile: &VelumProfile) -> LogLevel {
    settings
        .log_level_override
        .unwrap_or_else(|| profile_log_level(profile))
}

/// Returns the current Unix epoch timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
