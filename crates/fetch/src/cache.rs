//! Atomic on-disk ETag cache supporting cache-first startup and conditional refresh (V001).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};
use velum_core_types::OutboundDialer;

use crate::{FetchError, FetchOutcome, ResourceFetcher, SubscriptionUserInfo};

/// Monotonic suffix ensuring concurrent atomic temp-file writes never collide in the same process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Cache metadata recorded alongside a fetched external resource in `<key>.meta.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedResourceMeta {
    /// Canonical resource URL that produced the cached payload.
    pub url: String,
    /// Optional HTTP `ETag` validator stored on disk.
    pub etag: Option<String>,
    /// Optional HTTP `Last-Modified` validator stored on disk.
    pub last_modified: Option<String>,
    /// Unix timestamp in seconds when the resource was last fetched or revalidated.
    pub fetched_unix_secs: u64,
    /// Exact payload length in bytes, verified on load to detect torn or truncated cache files.
    pub byte_len: u64,
    /// Optional parsed `Subscription-Userinfo` header metadata persisted across refreshes (V009).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_userinfo: Option<SubscriptionUserInfo>,
}

/// Cached resource payload and metadata pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResource {
    /// Raw cached payload bytes.
    pub body: Bytes,
    /// Associated cache metadata sidecar.
    pub meta: CachedResourceMeta,
}

/// Result returned by [`ResourceCache::load_cache_first`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedResource {
    /// Loaded resource payload and metadata.
    pub resource: CachedResource,
    /// `true` when served directly from disk without hitting the network.
    pub from_cache: bool,
}

/// Result returned by [`ResourceCache::refresh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Server answered `304 Not Modified`; metadata timestamp was refreshed atomically on disk.
    NotModified(CachedResourceMeta),
    /// Server answered `200 OK`; cached payload and metadata were replaced atomically on disk.
    Updated(CachedResource),
}

/// Atomic on-disk store pairing `<key>.bin` payloads with `<key>.meta.json` sidecars (V001).
#[derive(Debug, Clone)]
pub struct ResourceCache {
    dir: PathBuf,
}

impl ResourceCache {
    /// Creates a cache rooted at `dir`. The directory is created lazily on write.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Returns the root cache directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads a cached resource from disk, returning `Ok(None)` when either file is absent.
    pub async fn read_cached(&self, key: &str) -> Result<Option<CachedResource>, FetchError> {
        let (bin_path, meta_path) = self.entry_paths(key)?;
        let meta_bytes = match fs::read(&meta_path).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(FetchError::Io(err)),
        };
        let meta: CachedResourceMeta = serde_json::from_slice(&meta_bytes)?;
        let body = match fs::read(&bin_path).await {
            Ok(bytes) => Bytes::from(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(FetchError::Io(err)),
        };
        let actual_len = u64::try_from(body.len()).unwrap_or(u64::MAX);
        if actual_len != meta.byte_len {
            return Err(FetchError::CacheCorrupt(format!(
                "cached payload length {actual_len} disagrees with metadata byte_len {}",
                meta.byte_len
            )));
        }
        Ok(Some(CachedResource { body, meta }))
    }

    /// Atomically writes both `<key>.bin` and `<key>.meta.json` via sibling temp files and rename.
    pub async fn store(
        &self,
        key: &str,
        body: &[u8],
        meta: &CachedResourceMeta,
    ) -> Result<(), FetchError> {
        let (bin_path, meta_path) = self.entry_paths(key)?;
        create_private_dir_all(&self.dir).await?;
        let meta_json = serde_json::to_vec_pretty(meta)?;
        // Write payload before metadata so readers never see metadata pointing at a missing body.
        atomic_write(&self.dir, &bin_path, key, body).await?;
        atomic_write(&self.dir, &meta_path, key, &meta_json).await?;
        Ok(())
    }

    /// Loads `key` from disk immediately on startup if present and matching `url`, falling back to
    /// a live fetch over `dialer` only on a cache miss or corrupt entry (V001).
    pub async fn load_cache_first(
        &self,
        key: &str,
        url: &str,
        fetcher: &ResourceFetcher,
        dialer: &dyn OutboundDialer,
    ) -> Result<LoadedResource, FetchError> {
        match self.read_cached(key).await {
            Ok(Some(cached)) if cached.meta.url == url => {
                debug!(key, url, "served external resource from disk cache");
                return Ok(LoadedResource {
                    resource: cached,
                    from_cache: true,
                });
            }
            Ok(Some(cached)) => {
                debug!(
                    key,
                    cached_url = %cached.meta.url,
                    requested_url = url,
                    "cache URL changed; fetching fresh resource"
                );
            }
            Ok(None) => {}
            Err(err) => {
                warn!(key, error = %err, "ignoring corrupt cached resource; fetching fresh copy");
            }
        }

        let outcome = fetcher.fetch(url, None, dialer).await?;
        let fetched = match outcome {
            FetchOutcome::Ok(resource) => resource,
            FetchOutcome::NotModified { .. } => {
                return Err(FetchError::InvalidResponse(
                    "server returned 304 Not Modified to unconditional request".into(),
                ));
            }
        };
        let meta = CachedResourceMeta {
            url: url.to_owned(),
            etag: fetched.etag,
            last_modified: fetched.last_modified,
            fetched_unix_secs: now_unix_secs(),
            byte_len: u64::try_from(fetched.body.len()).unwrap_or(u64::MAX),
            subscription_userinfo: fetched.subscription_userinfo,
        };
        self.store(key, &fetched.body, &meta).await?;
        Ok(LoadedResource {
            resource: CachedResource {
                body: fetched.body,
                meta,
            },
            from_cache: false,
        })
    }

    /// Revalidates `key` against `url` using cached `ETag` / `Last-Modified` validators, updating
    /// the disk cache atomically on `200 OK` or refreshing the timestamp on `304 Not Modified`.
    pub async fn refresh(
        &self,
        key: &str,
        url: &str,
        fetcher: &ResourceFetcher,
        dialer: &dyn OutboundDialer,
    ) -> Result<RefreshOutcome, FetchError> {
        let existing = match self.read_cached(key).await {
            Ok(Some(cached)) if cached.meta.url == url => Some(cached),
            Ok(_) => None,
            Err(err) => {
                warn!(key, error = %err, "ignoring corrupt cached resource during refresh");
                None
            }
        };
        let cond_meta = existing.as_ref().map(|entry| &entry.meta);
        match fetcher.fetch(url, cond_meta, dialer).await? {
            FetchOutcome::NotModified {
                etag,
                last_modified,
                subscription_userinfo,
                ..
            } => {
                let mut updated = existing.map(|entry| entry.meta).ok_or_else(|| {
                    FetchError::InvalidResponse(
                        "server returned 304 Not Modified without local cache".into(),
                    )
                })?;
                if etag.is_some() {
                    updated.etag = etag;
                }
                if last_modified.is_some() {
                    updated.last_modified = last_modified;
                }
                if subscription_userinfo.is_some() {
                    updated.subscription_userinfo = subscription_userinfo;
                }
                updated.fetched_unix_secs = now_unix_secs();
                let (_, meta_path) = self.entry_paths(key)?;
                let meta_json = serde_json::to_vec_pretty(&updated)?;
                atomic_write(&self.dir, &meta_path, key, &meta_json).await?;
                Ok(RefreshOutcome::NotModified(updated))
            }
            FetchOutcome::Ok(fetched) => {
                let meta = CachedResourceMeta {
                    url: url.to_owned(),
                    etag: fetched.etag,
                    last_modified: fetched.last_modified,
                    fetched_unix_secs: now_unix_secs(),
                    byte_len: u64::try_from(fetched.body.len()).unwrap_or(u64::MAX),
                    subscription_userinfo: fetched.subscription_userinfo,
                };
                self.store(key, &fetched.body, &meta).await?;
                Ok(RefreshOutcome::Updated(CachedResource {
                    body: fetched.body,
                    meta,
                }))
            }
        }
    }

    fn entry_paths(&self, key: &str) -> Result<(PathBuf, PathBuf), FetchError> {
        validate_cache_key(key)?;
        Ok((
            self.dir.join(format!("{key}.bin")),
            self.dir.join(format!("{key}.meta.json")),
        ))
    }
}

fn validate_cache_key(key: &str) -> Result<(), FetchError> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || key.starts_with('.')
        || key.contains("..")
    {
        return Err(FetchError::InvalidCacheKey(key.to_owned()));
    }
    Ok(())
}

#[cfg(unix)]
async fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir).await
}

#[cfg(not(unix))]
async fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir).await
}

async fn open_private_temp_file(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    // Restrict cached subscription bodies and metadata URLs to owner-only access (`0o600`, V001).
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path).await
}

async fn atomic_write(
    dir: &Path,
    dest: &Path,
    key: &str,
    contents: &[u8],
) -> Result<(), FetchError> {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{key}.{}.{seq}.tmp", std::process::id()));
    let write_res = async {
        let mut file = open_private_temp_file(&tmp_path).await?;
        file.write_all(contents).await?;
        file.sync_all().await?;
        drop(file);
        fs::rename(&tmp_path, dest).await?;
        Ok::<(), io::Error>(())
    }
    .await;

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path).await;
        return Err(FetchError::Io(err));
    }
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
