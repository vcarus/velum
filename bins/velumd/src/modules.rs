//! Runtime `.sgmodule` overlay persistence (`<profile_dir>/modules/<id>.sgmodule` +
//! `<state_dir>/modules.json`), redacted [`ModuleView`] projection, and remote HTTPS module
//! conditional refresh (`V001`, `V003`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;
use velum_config_surge::{SgModuleOverlayReport, parse_sgmodule_meta, unescape_sgmodule_desc};
use velum_control::{ModuleView, redact_secrets, redact_url_token};
use velum_core_types::OutboundDialer;
use velum_fetch::{RefreshOutcome, ResourceCache, ResourceFetcher};

use crate::engine::{atomic_write_private_file, ensure_private_dir};
use crate::resources::{cache_key_for, is_http_url};

/// Persisted metadata for one installed `.sgmodule` overlay stored in `<state_dir>/modules.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRecord {
    /// Stable filesystem identifier (`<profile_dir>/modules/<id>.sgmodule`).
    pub id: String,
    /// Display name from `#!name` (or fallback `id`).
    pub name: String,
    /// Optional description from `#!desc`.
    pub description: Option<String>,
    /// Whether this module overlay is active during runtime profile compilation.
    pub enabled: bool,
    /// Optional remote HTTPS source URL for periodic/manual updates.
    pub source_url: Option<String>,
    /// Optional user argument overrides for `{{{arg}}}` template substitution.
    #[serde(default)]
    pub arguments: BTreeMap<String, String>,
    /// Last install or remote update timestamp in Unix epoch seconds.
    pub updated_unix_secs: Option<u64>,
}

/// On-disk registry schema persisted atomically to `<state_dir>/modules.json` (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRegistryFile {
    /// Ordered list of installed modules (applied in declaration order).
    #[serde(default)]
    pub modules: Vec<ModuleRecord>,
}

/// Enabled module record paired with its raw `.sgmodule` text loaded from disk.
#[derive(Debug, Clone)]
pub struct LoadedModuleOverlay {
    /// Module registry metadata.
    pub record: ModuleRecord,
    /// Raw `.sgmodule` file contents.
    pub content: String,
}

/// Validates that `id` is a safe single-component ASCII identifier suitable for `<id>.sgmodule`.
#[must_use]
pub fn is_safe_module_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Converts an arbitrary module display name, filename stem, or URL segment into a safe ASCII
/// module identifier slug. When `raw` has no ASCII alphanumeric characters, falls back to a
/// deterministic `module-<8hex>` FNV-1a hash so non-ASCII module names never collide.
#[must_use]
pub fn slugify_module_id(raw: &str) -> String {
    if let Some(slug) = slugify_ascii_only(raw) {
        return slug;
    }
    if raw.trim().is_empty() {
        return "module".to_owned();
    }
    format!("module-{:08x}", fnv1a32(raw.as_bytes()))
}

/// Derives a collision-resistant ASCII module identifier from optional `#!name`, URL segment, or
/// label: prefers ASCII `#!name`, then URL filename stem when `#!name` has no ASCII alphanumerics,
/// and finally a deterministic FNV-1a hash of the non-ASCII name (`module-<8hex>`).
#[must_use]
pub fn derive_module_id(meta_name: Option<&str>, url_or_stem: Option<&str>) -> String {
    if let Some(name) = meta_name
        && let Some(slug) = slugify_ascii_only(name)
    {
        return slug;
    }
    if let Some(fallback) = url_or_stem
        && let Some(slug) = slugify_ascii_only(fallback)
    {
        return slug;
    }
    slugify_module_id(meta_name.or(url_or_stem).unwrap_or("module"))
}

fn slugify_ascii_only(raw: &str) -> Option<String> {
    let mut slug = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch == '.') && !slug.is_empty() && !prev_dash {
            slug.push(if ch == '_' { '_' } else { '-' });
            prev_dash = true;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches(['-', '_', '.']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(96).collect())
    }
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Returns the on-disk path `<profile_dir>/modules/<id>.sgmodule`.
#[must_use]
pub fn module_file_path(profile_dir: &Path, id: &str) -> PathBuf {
    profile_dir.join("modules").join(format!("{id}.sgmodule"))
}

/// Returns the on-disk path `<state_dir>/modules.json`.
#[must_use]
pub fn registry_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("modules.json")
}

/// Loads `<state_dir>/modules.json`, returning an empty registry if the file does not exist.
#[must_use]
pub fn load_module_registry(state_dir: &Path) -> ModuleRegistryFile {
    let path = registry_file_path(state_dir);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return ModuleRegistryFile::default();
        }
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to read modules.json");
            return ModuleRegistryFile::default();
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(reg) => reg,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "ignoring corrupt modules.json");
            ModuleRegistryFile::default()
        }
    }
}

/// Persists `registry` atomically to `<state_dir>/modules.json` with `0o600` permissions.
pub fn save_module_registry(state_dir: &Path, registry: &ModuleRegistryFile) -> Result<()> {
    let path = registry_file_path(state_dir);
    let json = serde_json::to_vec_pretty(registry).context("failed to serialize modules.json")?;
    atomic_write_private_file(&path, &json)
}

/// Atomically writes `<profile_dir>/modules/<id>.sgmodule` with `0o600` permissions inside a
/// `0o700` `modules/` directory, rejecting symlinked `modules/` directories (`V001`, `V011`).
pub fn write_module_file(profile_dir: &Path, id: &str, content: &str) -> Result<()> {
    if !is_safe_module_id(id) {
        bail!("invalid module id '{id}'");
    }
    let modules_dir = profile_dir.join("modules");
    if let Ok(meta) = std::fs::symlink_metadata(&modules_dir)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write inside symlinked modules directory '{}'",
            modules_dir.display()
        );
    }
    ensure_private_dir(&modules_dir, true).with_context(|| {
        format!(
            "failed to secure modules directory '{}'",
            modules_dir.display()
        )
    })?;
    let dest = module_file_path(profile_dir, id);
    atomic_write_private_file(&dest, content.as_bytes())
}

/// Reads `<profile_dir>/modules/<id>.sgmodule` after validating `id` and rejecting symlinks.
pub fn read_module_file(profile_dir: &Path, id: &str) -> std::io::Result<String> {
    if !is_safe_module_id(id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid module id '{id}'"),
        ));
    }
    let path = module_file_path(profile_dir, id);
    let meta = std::fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to read non-regular module file '{}'",
                path.display()
            ),
        ));
    }
    std::fs::read_to_string(&path)
}

/// Removes `<profile_dir>/modules/<id>.sgmodule` if present.
pub fn remove_module_file(profile_dir: &Path, id: &str) -> Result<()> {
    if !is_safe_module_id(id) {
        bail!("invalid module id '{id}'");
    }
    let path = module_file_path(profile_dir, id);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("failed to remove '{}'", path.display())),
    }
}

/// Loads every enabled module from `<state_dir>/modules.json` whose `.sgmodule` file exists under
/// `<profile_dir>/modules/` in declared order.
#[must_use]
pub fn load_enabled_modules(profile_dir: &Path, state_dir: &Path) -> Vec<LoadedModuleOverlay> {
    let registry = load_module_registry(state_dir);
    let mut out = Vec::new();
    for record in registry.modules {
        if !record.enabled || !is_safe_module_id(&record.id) {
            continue;
        }
        match read_module_file(profile_dir, &record.id) {
            Ok(content) => out.push(LoadedModuleOverlay { record, content }),
            Err(err) => {
                let path = module_file_path(profile_dir, &record.id);
                warn!(
                    module = %record.id,
                    path = %path.display(),
                    error = %err,
                    "skipping enabled module whose .sgmodule file could not be read"
                );
            }
        }
    }
    out
}

/// Projects persisted [`ModuleRecord`]s and the latest compilation [`SgModuleOverlayReport`]s into
/// secret-redacted [`ModuleView`]s for control RPC responses (`V001`, `V010`).
#[must_use]
pub fn build_module_views(
    profile_dir: &Path,
    records: &[ModuleRecord],
    reports: &[SgModuleOverlayReport],
) -> Vec<ModuleView> {
    let report_map: HashMap<&str, &SgModuleOverlayReport> =
        reports.iter().map(|r| (r.id.as_str(), r)).collect();

    records
        .iter()
        .map(|rec| {
            let report = report_map.get(rec.id.as_str()).copied();
            let default_arguments = if is_safe_module_id(&rec.id) {
                read_module_file(profile_dir, &rec.id)
                    .ok()
                    .map(|raw| parse_sgmodule_meta(&raw).default_arguments)
                    .unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            ModuleView {
                id: rec.id.clone(),
                name: rec.name.clone(),
                description: rec.description.as_deref().map(unescape_sgmodule_desc),
                enabled: rec.enabled,
                url_redacted: rec.source_url.as_deref().map(redact_url_token),
                arguments: rec.arguments.clone(),
                default_arguments,
                updated_unix_secs: rec.updated_unix_secs,
                applied: rec.enabled && report.is_some_and(|r| r.applied),
                skipped_reason: if !rec.enabled {
                    Some("disabled".to_owned())
                } else {
                    report.and_then(|r| r.skipped_reason.clone())
                },
                general_keys_applied: report.map_or(0, |r| r.general_keys_applied),
                hosts_added: report.map_or(0, |r| r.hosts_added),
                rules_added: report.map_or(0, |r| r.rules_added),
                ignored_sections: report.map_or_else(Vec::new, |r| r.ignored_sections.clone()),
            }
        })
        .collect()
}

/// Conditionally refreshes all remote HTTP(S) modules in `<state_dir>/modules.json` (or the one
/// matching `filter_name`), coordinating registry mutations under `module_lock` without holding
/// the lock across network fetches so concurrent RPC installs/removals are never overwritten.
/// Returns `(updated_count, errors)`.
pub async fn refresh_remote_modules(
    profile_dir: &Path,
    state_dir: &Path,
    filter_name: Option<&str>,
    module_lock: &AsyncMutex<()>,
    cache: &ResourceCache,
    fetcher: &ResourceFetcher,
    dialer: &dyn OutboundDialer,
) -> (usize, Vec<String>) {
    let targets: Vec<(String, String)> = {
        let _guard = module_lock.lock().await;
        let registry = load_module_registry(state_dir);
        registry
            .modules
            .into_iter()
            .filter_map(|rec| {
                let url = rec.source_url?;
                if !is_http_url(&url) {
                    return None;
                }
                if let Some(wanted) = filter_name
                    && rec.id != wanted
                    && rec.name != wanted
                    && url != wanted
                {
                    return None;
                }
                Some((rec.id, url))
            })
            .collect()
    };

    enum FetchResult {
        Updated {
            id: String,
            url: String,
            text: String,
        },
        NotModified {
            id: String,
            url: String,
        },
    }

    let mut results = Vec::new();
    let mut errors = Vec::new();
    for (id, url) in targets {
        let key = cache_key_for("sgmodule", &url);
        match cache.refresh(&key, &url, fetcher, dialer).await {
            Ok(RefreshOutcome::Updated(cached)) => {
                let text = String::from_utf8_lossy(&cached.body).into_owned();
                results.push(FetchResult::Updated { id, url, text });
            }
            Ok(RefreshOutcome::NotModified(_)) => {
                results.push(FetchResult::NotModified { id, url });
            }
            Err(err) => {
                let redacted = redact_url_token(&url);
                let redacted_err = redact_secrets(&err.to_string());
                warn!(
                    module = %id,
                    url = %redacted,
                    error = %redacted_err,
                    "failed to refresh remote .sgmodule"
                );
                errors.push(format!("module '{id}': {redacted_err}"));
            }
        }
    }

    if results.is_empty() {
        return (0, errors);
    }

    let _guard = module_lock.lock().await;
    let mut registry = load_module_registry(state_dir);
    let mut updated_count = 0usize;
    let mut registry_dirty = false;
    let now = now_unix_secs();

    for res in results {
        match res {
            FetchResult::Updated { id, url, text } => {
                let Some(rec) = registry
                    .modules
                    .iter_mut()
                    .find(|m| m.id == id && m.source_url.as_deref() == Some(url.as_str()))
                else {
                    continue;
                };
                if let Err(err) = write_module_file(profile_dir, &rec.id, &text) {
                    errors.push(format!("module '{}': {err}", rec.id));
                    continue;
                }
                let meta = parse_sgmodule_meta(&text);
                if let Some(name) = meta.name {
                    rec.name = name;
                }
                if meta.description.is_some() {
                    rec.description = meta.description;
                }
                rec.updated_unix_secs = Some(now);
                updated_count += 1;
                registry_dirty = true;
            }
            FetchResult::NotModified { id, url } => {
                if let Some(rec) = registry
                    .modules
                    .iter_mut()
                    .find(|m| m.id == id && m.source_url.as_deref() == Some(url.as_str()))
                {
                    rec.updated_unix_secs = Some(now);
                    registry_dirty = true;
                }
            }
        }
    }

    if registry_dirty && let Err(err) = save_module_registry(state_dir, &registry) {
        errors.push(format!("modules.json save failed: {err}"));
    }

    (updated_count, errors)
}

/// Returns the current Unix epoch timestamp in seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugify_and_derive_module_id_avoid_non_ascii_collisions() {
        let a = slugify_module_id("\u{00e9}\u{00f6}");
        let b = slugify_module_id("\u{00fc}\u{00df}");
        assert!(a.starts_with("module-"));
        assert!(b.starts_with("module-"));
        assert_ne!(a, b);
        assert!(is_safe_module_id(&a));
        assert!(is_safe_module_id(&b));

        // When `#!name` has no ASCII alphanumerics, fall back to the URL filename stem first.
        assert_eq!(
            derive_module_id(Some("\u{00e9}\u{00f6}"), Some("adblock-dns")),
            "adblock-dns"
        );
    }

    #[cfg(unix)]
    #[test]
    fn module_io_rejects_symlinked_files_and_directories() {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = std::env::temp_dir().join(format!(
            "velum-modules-symlink-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&root).expect("mkdir temp root");
        let dir = TempDir(root);
        let profile_dir = dir.0.join("profiles");
        let state_dir = dir.0.join("state");
        std::fs::create_dir_all(profile_dir.join("modules")).expect("mkdir modules");
        std::fs::create_dir_all(&state_dir).expect("mkdir state");

        let outside = dir.0.join("outside.sgmodule");
        std::fs::write(&outside, "#!name=Outside\n#!arguments=k:secret\n").expect("write outside");
        std::os::unix::fs::symlink(&outside, profile_dir.join("modules/linked.sgmodule"))
            .expect("symlink module file");

        assert!(read_module_file(&profile_dir, "linked").is_err());
        let rec = ModuleRecord {
            id: "linked".to_owned(),
            name: "Linked".to_owned(),
            description: None,
            enabled: true,
            source_url: None,
            arguments: BTreeMap::new(),
            updated_unix_secs: None,
        };
        save_module_registry(
            &state_dir,
            &ModuleRegistryFile {
                modules: vec![rec.clone()],
            },
        )
        .expect("save registry");
        assert!(load_enabled_modules(&profile_dir, &state_dir).is_empty());
        let views = build_module_views(&profile_dir, &[rec], &[]);
        assert!(views[0].default_arguments.is_empty());

        let symlinked_profile_dir = dir.0.join("profiles-sym");
        std::fs::create_dir_all(&symlinked_profile_dir).expect("mkdir profiles-sym");
        std::os::unix::fs::symlink(&dir.0, symlinked_profile_dir.join("modules"))
            .expect("symlink modules dir");
        assert!(write_module_file(&symlinked_profile_dir, "clean", "#!name=Clean\n").is_err());
    }
}
