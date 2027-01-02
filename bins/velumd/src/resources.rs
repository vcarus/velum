//! External resource (`RULE-SET`, `DOMAIN-SET`, `policy-path`, `geoip-maxmind-url`) cache-first
//! loader, subscription parser, bounded `policy-regex-filter` matcher, and refresh tracker (V001).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use tracing::warn;
pub use velum_config_surge::matches_policy_filter;
use velum_config_surge::{
    IpVersionPref, NamedProxy, ProxyConfig, RuleExpr, RuleKind, ShadowsocksProxyConfig,
    VelumProfile, compile_proxy_line, parse_ss_cipher,
};
use velum_control::{
    DEFAULT_GEOIP_MMDB_URL, ExternalResourceKind, ExternalResourceStatus, SubscriptionUsage,
    redact_url_token,
};
use velum_core_types::{OutboundDialer, TargetHost};
use velum_fetch::{
    CachedResourceMeta, FetchOutcome, RefreshOutcome, ResourceCache, ResourceFetcher,
    SubscriptionUserInfo,
};
use velum_rule_engine::{EmptyGeoAsn, GeoAsnLookup, MaxMindGeoAsn, RuleResources};
use zeroize::Zeroizing;

use crate::engine::atomic_write_private_file;
use crate::settings::{geoip_mmdb_path, now_unix_ms};

/// Default periodic refresh interval (12 hours) when a group or resource omits `update-interval`.
pub const DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS: u64 = 43_200;

/// Maximum accepted GeoIP MMDB payload size (`64 MiB`) when downloading `Country.mmdb`.
pub const MAX_GEOIP_MMDB_BYTES: usize = 64 * 1024 * 1024;

/// Maximum concurrent remote resource HTTPS fetches in flight during one refresh pass so 25+
/// `RULE-SET` and `DOMAIN-SET` URLs complete in parallel without exhausting descriptors.
const MAX_CONCURRENT_RESOURCE_FETCHES: usize = 6;

/// Collected external resources ready for compiling [`velum_rule_engine::RouterSnapshot`] and
/// expanding `policy-path` proxy groups.
pub struct LoadedExternalResources {
    /// Compiled `RULE-SET` and `DOMAIN-SET` payloads for `velum-rule-engine`.
    pub rule_resources: RuleResources,
    /// Loaded GeoIP/ASN database backend (`MaxMindGeoAsn` or [`EmptyGeoAsn`]).
    pub geo_asn: Arc<dyn GeoAsnLookup>,
    /// Subscription proxies parsed from `policy-path` URLs keyed by group name.
    pub group_subscription_proxies: HashMap<String, Vec<NamedProxy>>,
    /// Redacted status rows exported by `ListExternalResources` and diagnostics bundles.
    pub statuses: Vec<ExternalResourceStatus>,
}

/// Declarative descriptor of one external resource referenced by a [`VelumProfile`].
#[derive(Debug, Clone)]
pub struct ResourceDescriptor {
    /// Logical resource name (group name, `"Country.mmdb"`, or rule-set identifier).
    pub name: String,
    /// Resource kind.
    pub kind: ExternalResourceKind,
    /// Source URL or local filesystem path.
    pub url: String,
    /// Deterministic cache key under [`ResourceCache`].
    pub cache_key: String,
    /// Optional `policy-regex-filter` applied when `kind == PolicyPath`.
    pub regex_filter: Option<String>,
    /// Optional refresh interval in seconds (`update-interval`, defaulting to `43_200 s`).
    pub update_interval_secs: Option<u64>,
}

/// Collects every remote or file-backed external resource referenced by `profile`, using
/// `effective_geoip_url_override` (when supplied) for the `Country.mmdb` entry.
#[must_use]
pub fn collect_resource_descriptors_with_geoip(
    profile: &VelumProfile,
    effective_geoip_url_override: Option<&str>,
) -> Vec<ResourceDescriptor> {
    let mut out = Vec::new();
    let mut seen_rule_sets = BTreeSet::new();
    let mut seen_domain_sets = BTreeSet::new();

    for rule in &profile.rules {
        if !rule.enabled {
            continue;
        }
        collect_expr_resources(&rule.expr, &mut seen_rule_sets, &mut seen_domain_sets);
    }

    for url in seen_rule_sets {
        if velum_rule_engine::builtin_rule_set_text(&url).is_some() {
            continue;
        }
        out.push(ResourceDescriptor {
            name: resource_display_name(&url),
            kind: ExternalResourceKind::RuleSet,
            cache_key: cache_key_for("ruleset", &url),
            url,
            regex_filter: None,
            update_interval_secs: None,
        });
    }

    for url in seen_domain_sets {
        out.push(ResourceDescriptor {
            name: resource_display_name(&url),
            kind: ExternalResourceKind::DomainSet,
            cache_key: cache_key_for("domainset", &url),
            url,
            regex_filter: None,
            update_interval_secs: None,
        });
    }

    for group in &profile.proxy_groups {
        for url in &group.policy_paths {
            out.push(ResourceDescriptor {
                name: group.name.clone(),
                kind: ExternalResourceKind::PolicyPath,
                cache_key: cache_key_for("policypath", url),
                url: url.clone(),
                regex_filter: group.policy_regex_filter.clone(),
                update_interval_secs: group.update_interval_secs,
            });
        }
    }

    let mmdb_url = effective_geoip_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            profile
                .general
                .geoip_maxmind_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(mmdb_url) = mmdb_url {
        out.push(ResourceDescriptor {
            name: "Country.mmdb".to_owned(),
            kind: ExternalResourceKind::GeoIpMmdb,
            cache_key: cache_key_for("mmdb", mmdb_url),
            url: mmdb_url.to_owned(),
            regex_filter: None,
            update_interval_secs: None,
        });
    }

    out
}

/// Collects every remote or file-backed external resource referenced by `profile`.
#[must_use]
pub fn collect_resource_descriptors(profile: &VelumProfile) -> Vec<ResourceDescriptor> {
    collect_resource_descriptors_with_geoip(profile, None)
}

/// Loads all external resources for `profile` strictly cache-first (or from local files when a
/// non-HTTP path is configured), ensuring offline startup never blocks on network fetches (V001).
pub async fn load_external_resources_cache_first(
    profile: &VelumProfile,
    cache: &ResourceCache,
    profile_dir: &Path,
    state_dir: &Path,
    effective_geoip_url: &str,
) -> LoadedExternalResources {
    let descriptors = collect_resource_descriptors_with_geoip(
        profile,
        Some(if effective_geoip_url.trim().is_empty() {
            DEFAULT_GEOIP_MMDB_URL
        } else {
            effective_geoip_url
        }),
    );
    let mut rule_resources = RuleResources::new();
    let mut group_subscription_proxies: HashMap<String, Vec<NamedProxy>> = HashMap::new();
    let mut statuses = Vec::with_capacity(descriptors.len());
    let mut mmdb_bytes: Option<Vec<u8>> = None;

    for desc in descriptors {
        let loaded = if desc.kind == ExternalResourceKind::GeoIpMmdb {
            load_geoip_cached_or_local(&desc, cache, profile_dir, state_dir).await
        } else {
            load_single_cached_or_local(&desc, cache, profile_dir).await
        };
        let (entry_count, fetched_unix_secs, etag, subscription_usage) = match loaded {
            Some(payload) => {
                let count = ingest_resource_payload(
                    &desc,
                    payload.bytes,
                    &mut rule_resources,
                    &mut group_subscription_proxies,
                    &mut mmdb_bytes,
                );
                (
                    count,
                    payload.fetched_unix_secs,
                    payload.etag,
                    payload.subscription_userinfo.map(map_subscription_usage),
                )
            }
            None => (0, None, None, None),
        };

        statuses.push(ExternalResourceStatus {
            name: desc.name,
            kind: desc.kind,
            url_redacted: redact_resource_locator(&desc.url),
            entry_count,
            fetched_unix_secs,
            etag,
            subscription_usage,
        });
    }

    let geo_asn = build_geo_asn(mmdb_bytes);

    LoadedExternalResources {
        rule_resources,
        geo_asn,
        group_subscription_proxies,
        statuses,
    }
}

/// Returns `true` when `name` targets the MaxMind GeoIP MMDB database (`mmdb`, `geoip`, or
/// `Country.mmdb`, case-insensitive).
#[must_use]
pub fn is_geoip_resource_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("mmdb")
        || trimmed.eq_ignore_ascii_case("geoip")
        || trimmed.eq_ignore_ascii_case("country.mmdb")
}

/// Downloads `url` via `fetcher` over `dialer` (bounded to [`MAX_GEOIP_MMDB_BYTES`]), validates it
/// as a readable MaxMind Country/Combined MMDB via [`MaxMindGeoAsn`], atomically writes
/// `<state_dir>/Country.mmdb` (`0600`), and returns the updated Unix timestamp in milliseconds.
pub async fn download_and_install_geoip_mmdb(
    url: &str,
    state_dir: &Path,
    fetcher: &ResourceFetcher,
    dialer: &dyn OutboundDialer,
) -> Result<u64> {
    if !is_http_url(url) {
        bail!("GeoIP refresh URL must use https:// (or loopback http:// in tests)");
    }
    let outcome = fetcher
        .fetch(url, None, dialer)
        .await
        .map_err(|err| anyhow::anyhow!("failed to download GeoIP MMDB: {err}"))?;
    let bytes = match outcome {
        FetchOutcome::Ok(res) => res.body,
        FetchOutcome::NotModified { .. } => {
            bail!("unexpected 304 Not Modified during unconditional GeoIP fetch");
        }
    };
    if bytes.is_empty() || bytes.len() > MAX_GEOIP_MMDB_BYTES {
        bail!(
            "GeoIP MMDB payload size {} bytes is outside allowed bounds (1..={MAX_GEOIP_MMDB_BYTES})",
            bytes.len()
        );
    }
    let shared = Arc::new(bytes.to_vec());
    validate_mmdb_bytes(&shared)?;

    let dest = geoip_mmdb_path(state_dir);
    atomic_write_private_file(&dest, &shared)?;
    Ok(now_unix_ms())
}

fn validate_mmdb_bytes(bytes: &Arc<Vec<u8>>) -> Result<()> {
    if MaxMindGeoAsn::from_combined_bytes(Arc::clone(bytes)).is_ok()
        || MaxMindGeoAsn::from_country_bytes(Arc::clone(bytes)).is_ok()
    {
        return Ok(());
    }
    bail!("downloaded GeoIP file is not a valid MaxMind MMDB database")
}

struct CachedPayload {
    bytes: Vec<u8>,
    fetched_unix_secs: Option<u64>,
    etag: Option<String>,
    subscription_userinfo: Option<SubscriptionUserInfo>,
}

/// Converts a fetched `Subscription-Userinfo` record into `velum-control`'s [`SubscriptionUsage`]
/// view (V009).
#[must_use]
pub(crate) fn map_subscription_usage(info: SubscriptionUserInfo) -> SubscriptionUsage {
    SubscriptionUsage {
        upload_bytes: info.upload_bytes,
        download_bytes: info.download_bytes,
        total_bytes: info.total_bytes,
        expire_unix_secs: info.expire_unix_secs,
    }
}

async fn load_geoip_cached_or_local(
    desc: &ResourceDescriptor,
    cache: &ResourceCache,
    profile_dir: &Path,
    state_dir: &Path,
) -> Option<CachedPayload> {
    if !is_http_url(&desc.url) {
        return load_single_cached_or_local(desc, cache, profile_dir).await;
    }
    let mmdb_file = geoip_mmdb_path(state_dir);
    if let Ok(bytes) = tokio::fs::read(&mmdb_file).await {
        let mtime = tokio::fs::metadata(&mmdb_file)
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        return Some(CachedPayload {
            bytes,
            fetched_unix_secs: mtime,
            etag: None,
            subscription_userinfo: None,
        });
    }
    load_single_cached_or_local(desc, cache, profile_dir).await
}

/// Refreshes deduplicated remote HTTP(S) external resources matching `filter_name` (or all remote
/// resources when `filter_name` is `None`) via `fetcher` over `dialer`, updating [`ResourceCache`]
/// atomically on disk (V001).
pub async fn refresh_remote_resources(
    profile: &VelumProfile,
    filter_name: Option<&str>,
    cache: &ResourceCache,
    fetcher: &ResourceFetcher,
    dialer: &dyn OutboundDialer,
) -> Vec<String> {
    let (_, errors) =
        refresh_remote_resources_matching(profile, filter_name, |_| true, cache, fetcher, dialer)
            .await;
    errors
}

/// Refreshes deduplicated remote HTTP(S) external resources matching `filter_name` and `predicate`,
/// returning `(updated_count, errors)`. Multiple groups sharing one `policy-path` URL only hit the
/// network once per refresh pass.
pub async fn refresh_remote_resources_matching<F>(
    profile: &VelumProfile,
    filter_name: Option<&str>,
    predicate: F,
    cache: &ResourceCache,
    fetcher: &ResourceFetcher,
    dialer: &dyn OutboundDialer,
) -> (usize, Vec<String>)
where
    F: FnMut(&ResourceDescriptor) -> bool,
{
    let (updated, _not_modified, errors) = refresh_remote_resources_matching_detailed(
        profile,
        filter_name,
        predicate,
        cache,
        fetcher,
        dialer,
    )
    .await;
    (updated, errors)
}

/// Refreshes deduplicated remote HTTP(S) external resources matching `filter_name` and `predicate`,
/// returning `(updated_count, not_modified_metas_by_url, errors)` so callers can synchronize
/// `ETag`, `fetched_unix_secs`, and `Subscription-Userinfo` after `304 Not Modified` without a
/// full profile rebuild (V009).
pub(crate) async fn refresh_remote_resources_matching_detailed<F>(
    profile: &VelumProfile,
    filter_name: Option<&str>,
    mut predicate: F,
    cache: &ResourceCache,
    fetcher: &ResourceFetcher,
    dialer: &dyn OutboundDialer,
) -> (usize, HashMap<String, CachedResourceMeta>, Vec<String>)
where
    F: FnMut(&ResourceDescriptor) -> bool,
{
    let descriptors = collect_resource_descriptors(profile);
    let mut seen_keys = HashSet::new();
    let mut due_descriptors = Vec::new();

    for desc in descriptors {
        if let Some(wanted) = filter_name
            && desc.name != wanted
            && desc.url != wanted
        {
            continue;
        }
        if !is_http_url(&desc.url) || !predicate(&desc) {
            continue;
        }
        // Deduplicate fetches by cache_key so groups sharing one policy-path URL fetch only once.
        if !seen_keys.insert(desc.cache_key.clone()) {
            continue;
        }
        due_descriptors.push(desc);
    }

    if due_descriptors.is_empty() {
        return (0, HashMap::new(), Vec::new());
    }

    type FetchSlot<'a> = std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = (
                        usize,
                        ResourceDescriptor,
                        Result<RefreshOutcome, velum_fetch::FetchError>,
                    ),
                > + Send
                + 'a,
        >,
    >;

    let total = due_descriptors.len();
    let mut outcomes: Vec<
        Option<(
            ResourceDescriptor,
            Result<RefreshOutcome, velum_fetch::FetchError>,
        )>,
    > = (0..total).map(|_| None).collect();
    let mut pending_iter = due_descriptors.into_iter().enumerate();
    let mut in_flight: Vec<FetchSlot<'_>> =
        Vec::with_capacity(MAX_CONCURRENT_RESOURCE_FETCHES.min(total));

    let make_fut = |idx: usize, desc: ResourceDescriptor| -> FetchSlot<'_> {
        Box::pin(async move {
            let res = cache
                .refresh(&desc.cache_key, &desc.url, fetcher, dialer)
                .await;
            (idx, desc, res)
        })
    };

    for _ in 0..MAX_CONCURRENT_RESOURCE_FETCHES {
        if let Some((idx, desc)) = pending_iter.next() {
            in_flight.push(make_fut(idx, desc));
        } else {
            break;
        }
    }

    while !in_flight.is_empty() {
        let (done_pos, output) = std::future::poll_fn(|cx| {
            for (pos, fut) in in_flight.iter_mut().enumerate() {
                if let std::task::Poll::Ready(out) = fut.as_mut().poll(cx) {
                    return std::task::Poll::Ready((pos, out));
                }
            }
            std::task::Poll::Pending
        })
        .await;
        drop(in_flight.swap_remove(done_pos));
        let (idx, desc, res) = output;
        outcomes[idx] = Some((desc, res));
        if let Some((next_idx, next_desc)) = pending_iter.next() {
            in_flight.push(make_fut(next_idx, next_desc));
        }
    }

    let mut updated_count = 0usize;
    let mut not_modified = HashMap::new();
    let mut errors = Vec::new();
    for (desc, res) in outcomes.into_iter().flatten() {
        match res {
            Ok(RefreshOutcome::Updated(_)) => {
                updated_count += 1;
            }
            Ok(RefreshOutcome::NotModified(meta)) => {
                not_modified.insert(desc.url, meta);
            }
            Err(err) => {
                let redacted = redact_resource_locator(&desc.url);
                warn!(
                    resource = %desc.name,
                    url = %redacted,
                    error = %err,
                    "failed to refresh external resource"
                );
                errors.push(format!("{}: {err}", desc.name));
            }
        }
    }

    (updated_count, not_modified, errors)
}

async fn load_single_cached_or_local(
    desc: &ResourceDescriptor,
    cache: &ResourceCache,
    profile_dir: &Path,
) -> Option<CachedPayload> {
    if is_http_url(&desc.url) {
        match cache.read_cached(&desc.cache_key).await {
            Ok(Some(cached)) if cached.meta.url == desc.url => {
                return Some(CachedPayload {
                    bytes: cached.body.to_vec(),
                    fetched_unix_secs: Some(cached.meta.fetched_unix_secs),
                    etag: cached.meta.etag,
                    subscription_userinfo: cached.meta.subscription_userinfo,
                });
            }
            Ok(_) => return None,
            Err(err) => {
                warn!(
                    resource = %desc.name,
                    error = %err,
                    "ignoring corrupt cached external resource"
                );
                return None;
            }
        }
    }

    // Local file path support for offline profiles and deterministic integration tests.
    let path = resolve_local_resource_path(&desc.url, profile_dir);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let mtime = tokio::fs::metadata(&path)
                .await
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            Some(CachedPayload {
                bytes,
                fetched_unix_secs: mtime,
                etag: None,
                subscription_userinfo: None,
            })
        }
        Err(err) => {
            warn!(
                resource = %desc.name,
                path = %path.display(),
                error = %err,
                "local external resource file could not be read"
            );
            None
        }
    }
}

fn ingest_resource_payload(
    desc: &ResourceDescriptor,
    bytes: Vec<u8>,
    rule_resources: &mut RuleResources,
    group_subscription_proxies: &mut HashMap<String, Vec<NamedProxy>>,
    mmdb_bytes: &mut Option<Vec<u8>>,
) -> usize {
    match desc.kind {
        ExternalResourceKind::RuleSet => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let count = count_non_comment_lines(&text);
            rule_resources.insert_rule_set_text(desc.url.clone(), text);
            count
        }
        ExternalResourceKind::DomainSet => {
            let text = String::from_utf8_lossy(&bytes);
            let count = count_non_comment_lines(&text);
            rule_resources.insert_domain_set_text(desc.url.clone(), &text);
            count
        }
        ExternalResourceKind::PolicyPath => {
            let text = String::from_utf8_lossy(&bytes);
            let parsed = parse_subscription_proxies(&text, desc.regex_filter.as_deref());
            let count = parsed.len();
            group_subscription_proxies
                .entry(desc.name.clone())
                .or_default()
                .extend(parsed);
            count
        }
        ExternalResourceKind::GeoIpMmdb => {
            let len = bytes.len();
            *mmdb_bytes = Some(bytes);
            len
        }
    }
}

fn build_geo_asn(mmdb_bytes: Option<Vec<u8>>) -> Arc<dyn GeoAsnLookup> {
    let Some(bytes) = mmdb_bytes else {
        return Arc::new(EmptyGeoAsn);
    };
    let shared = Arc::new(bytes);
    match MaxMindGeoAsn::from_combined_bytes(Arc::clone(&shared)) {
        Ok(reader) => Arc::new(reader),
        Err(_) => match MaxMindGeoAsn::from_country_bytes(shared) {
            Ok(reader) => Arc::new(reader),
            Err(err) => {
                warn!(error = %err, "failed to open cached GeoIP MMDB; falling back to empty GeoIP");
                Arc::new(EmptyGeoAsn)
            }
        },
    }
}

/// Parses a Surge `policy-path` subscription payload fault-tolerantly: auto-detects Base64-encoded
/// subscriptions (standard or URL-safe, optional `=` padding), parses SIP002 and legacy `ss://`
/// URIs (skipping any `plugin=` obfs/v2ray-plugin URIs per V001), and parses Surge `[Proxy]` or
/// raw `Name = type, ...` lines individually so malformed, unsupported, or duplicate lines never
/// abort the rest of the subscription. Filters surviving proxies via `policy_regex_filter`.
#[must_use]
pub fn parse_subscription_proxies(
    text: &str,
    policy_regex_filter: Option<&str>,
) -> Vec<NamedProxy> {
    let decoded_owned = maybe_decode_base64_subscription(text);
    let effective = decoded_owned.as_deref().unwrap_or(text);

    let has_section = effective.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with('[') && trimmed.ends_with(']')
    });

    let mut in_proxy_section = !has_section;
    let mut seen_names = HashSet::new();
    let mut proxies = Vec::new();

    for (idx, raw_line) in effective.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        if has_section && trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            let sec_name = trimmed[1..trimmed.len() - 1].trim();
            in_proxy_section = sec_name.eq_ignore_ascii_case("Proxy");
            continue;
        }
        if !in_proxy_section {
            continue;
        }

        let parsed = if trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("ss://"))
        {
            parse_ss_uri_line(trimmed, line_no)
        } else {
            match compile_proxy_line(trimmed) {
                Ok(Some(mut proxy)) => {
                    proxy.line = line_no;
                    Some(proxy)
                }
                Ok(None) => None,
                Err(err) => {
                    warn!(line = line_no, error = %err, "skipping malformed subscription proxy line");
                    None
                }
            }
        };

        let Some(proxy) = parsed else {
            continue;
        };
        if !seen_names.insert(proxy.name.clone()) {
            warn!(
                name = %proxy.name,
                line = line_no,
                "skipping duplicate proxy name in policy-path subscription"
            );
            continue;
        }
        let matches_filter = match policy_regex_filter {
            Some(pattern) if !pattern.trim().is_empty() => {
                matches_policy_filter(&proxy.name, pattern)
            }
            _ => true,
        };
        if matches_filter {
            proxies.push(proxy);
        }
    }

    proxies
}

fn maybe_decode_base64_subscription(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Skip decoding if payload already looks like Surge INI sections, key-value proxy lines, or
    // raw `ss://` URI lines.
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') || l.starts_with("//") {
            continue;
        }
        if (l.starts_with('[') && l.ends_with(']'))
            || l.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ss://"))
        {
            return None;
        }
        if let Some((_, rhs)) = l.split_once('=')
            && rhs.contains(',')
        {
            return None;
        }
    }

    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty()
        || !compact
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
    {
        return None;
    }
    let decoded = decode_base64_tolerant(&compact)?;
    let text = String::from_utf8(decoded).ok()?;
    let looks_like_subscription = text.lines().any(|line| {
        let l = line.trim();
        l.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ss://"))
            || (l.starts_with('[') && l.ends_with(']'))
            || l.split_once('=').is_some_and(|(_, rhs)| rhs.contains(','))
    });
    looks_like_subscription.then_some(text)
}

fn decode_base64_tolerant(input: &str) -> Option<Vec<u8>> {
    let stripped = input.trim().trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(stripped)
        .or_else(|_| URL_SAFE_NO_PAD.decode(stripped))
        .ok()
}

fn parse_ss_uri_line(uri: &str, line_no: usize) -> Option<NamedProxy> {
    let rest = uri.get(5..)?;
    let (without_frag, raw_tag) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (rest, None),
    };
    let (authority_part, query_opt) = match without_frag.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (without_frag, None),
    };

    // Skip SIP002 URIs specifying out-of-scope SIP003 plugins (obfs-local, v2ray-plugin, V001).
    if let Some(query) = query_opt {
        for pair in query.split('&') {
            let key = pair.split('=').next().unwrap_or("").trim();
            if key.eq_ignore_ascii_case("plugin")
                && pair
                    .split_once('=')
                    .is_some_and(|(_, v)| !v.trim().is_empty())
            {
                warn!(
                    line = line_no,
                    "skipping ss:// URI with out-of-scope plugin= option"
                );
                return None;
            }
        }
    }

    let (method_raw, password_raw, host_port_raw) =
        if let Some((userinfo, host_part)) = authority_part.rsplit_once('@') {
            let host_clean = host_part.trim_end_matches('/');
            let decoded_userinfo = percent_decode(userinfo);
            let creds = if decoded_userinfo.contains(':') {
                decoded_userinfo
            } else {
                let decoded = decode_base64_tolerant(&decoded_userinfo)?;
                String::from_utf8(decoded).ok()?
            };
            let (method, password) = creds.split_once(':')?;
            (
                method.to_owned(),
                password.to_owned(),
                host_clean.to_owned(),
            )
        } else {
            let decoded = decode_base64_tolerant(authority_part.trim_end_matches('/'))?;
            let text = String::from_utf8(decoded).ok()?;
            let (creds, host_clean) = text.rsplit_once('@')?;
            let (method, password) = creds.split_once(':')?;
            (
                method.to_owned(),
                password.to_owned(),
                host_clean.to_owned(),
            )
        };

    let cipher = parse_ss_cipher(&method_raw)?;
    if password_raw.is_empty() {
        return None;
    }
    let (host, port) = parse_ss_host_port(&host_port_raw)?;
    let name = raw_tag
        .map(percent_decode)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ss-{host_port_raw}"));

    Some(NamedProxy {
        name,
        line: line_no,
        config: ProxyConfig::Shadowsocks(ShadowsocksProxyConfig {
            host,
            port,
            cipher,
            password: Zeroizing::new(password_raw),
            udp_relay: true,
            eih: Vec::new(),
            ip_version: IpVersionPref::Dual,
            block_quic: velum_config_surge::ProxyBlockQuic::Adaptive,
            interface: None,
            underlying_proxy: None,
        }),
    })
}

fn parse_ss_host_port(raw: &str) -> Option<(TargetHost, u16)> {
    let trimmed = raw.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return (sa.port() > 0).then(|| (TargetHost::from_ip(sa.ip()), sa.port()));
    }
    let (host_str, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str)
        .trim();
    if unbracketed.is_empty() {
        return None;
    }
    let host = if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        TargetHost::from_ip(ip)
    } else if unbracketed.contains(['[', ']', ':']) {
        return None;
    } else {
        TargetHost::from_domain(unbracketed.to_ascii_lowercase())
    };
    Some((host, port))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn collect_expr_resources(
    expr: &RuleExpr,
    rule_sets: &mut BTreeSet<String>,
    domain_sets: &mut BTreeSet<String>,
) {
    match expr {
        RuleExpr::Leaf {
            kind: RuleKind::RuleSet,
            pattern: Some(url),
            ..
        } => {
            rule_sets.insert(url.clone());
        }
        RuleExpr::Leaf {
            kind: RuleKind::DomainSet,
            pattern: Some(url),
            ..
        } => {
            domain_sets.insert(url.clone());
        }
        RuleExpr::Leaf { .. } => {}
        RuleExpr::And(children) | RuleExpr::Or(children) => {
            for child in children {
                collect_expr_resources(child, rule_sets, domain_sets);
            }
        }
        RuleExpr::Not(child) => collect_expr_resources(child, rule_sets, domain_sets),
    }
}

/// Returns `true` when `locator` is an HTTP or HTTPS URL.
#[must_use]
pub fn is_http_url(locator: &str) -> bool {
    let trimmed = locator.trim();
    (trimmed.len() > 7
        && trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://")))
        || (trimmed.len() > 8
            && trimmed
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://")))
}

fn resolve_local_resource_path(locator: &str, profile_dir: &Path) -> PathBuf {
    let p = Path::new(locator.trim());
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        profile_dir.join(p)
    }
}

fn redact_resource_locator(locator: &str) -> String {
    if is_http_url(locator) {
        redact_url_token(locator)
    } else {
        Path::new(locator)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| format!("file://{n}"))
            .unwrap_or_else(|| "file://[LOCAL]".to_owned())
    }
}

fn resource_display_name(locator: &str) -> String {
    if let Some(last) = locator.trim().rsplit('/').next() {
        let base = last.split('?').next().unwrap_or(last);
        if !base.is_empty() {
            return base.to_owned();
        }
    }
    redact_resource_locator(locator)
}

fn count_non_comment_lines(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with('#')
                && !line.starts_with("//")
                && !line.starts_with(';')
        })
        .count()
}

/// Computes a deterministic ASCII-safe cache key (`<prefix>-<fnv1a64>`) matching `velum-fetch`'s
/// filename validation rules.
#[must_use]
pub fn cache_key_for(prefix: &str, url: &str) -> String {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for byte in url.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{prefix}-{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    #[test]
    fn parse_subscription_proxies_handles_surge_fault_tolerance_duplicates_and_regex() {
        let payload = "\
[Proxy]
HK-01 = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=pw1, udp-relay=true, tfo=true
BrokenLine = ss, not-enough-args
ObfsSkip = ss, 198.51.100.2, 443, encrypt-method=aes-256-gcm, password=pw2, obfs=http
ShadowTlsSkip = ss, 198.51.100.3, 443, encrypt-method=aes-256-gcm, password=pw3, shadow-tls-password=x
HK-01 = ss, 198.51.100.99, 8443, encrypt-method=aes-256-gcm, password=dup
JP-01 = ss, 198.51.100.4, 443, encrypt-method=chacha20-ietf-poly1305, password=pw4, udp-relay=true
";
        let all = parse_subscription_proxies(payload, None);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "HK-01");
        assert_eq!(all[1].name, "JP-01");
        let ProxyConfig::Shadowsocks(ss) = &all[0].config else {
            panic!("expected ss");
        };
        assert_eq!(ss.port, 443);

        let hk_only = parse_subscription_proxies(payload, Some("HK"));
        assert_eq!(hk_only.len(), 1);
        assert_eq!(hk_only[0].name, "HK-01");
    }

    #[test]
    fn parse_subscription_proxies_decodes_base64_sip002_and_legacy_ss_uris() {
        let sip002_userinfo = URL_SAFE_NO_PAD.encode("aes-256-gcm:secret-pass");
        let legacy_body = STANDARD.encode("chacha20-ietf-poly1305:legacy-pw@198.51.100.20:8388");
        let raw_list = format!(
            "ss://{sip002_userinfo}@198.51.100.10:443/#HK%20Alpha\n\
             ss://{sip002_userinfo}@198.51.100.11:443/?plugin=obfs-local%3Bobfs%3Dhttp#HK%20ObfsSkip\n\
             ss://{legacy_body}#JP%20Legacy\n"
        );
        // Strip padding to verify optional `=` padding tolerance.
        let b64_no_pad = STANDARD.encode(&raw_list).trim_end_matches('=').to_owned();
        let parsed = parse_subscription_proxies(&b64_no_pad, None);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "HK Alpha");
        assert_eq!(parsed[1].name, "JP Legacy");
        let ProxyConfig::Shadowsocks(first) = &parsed[0].config else {
            panic!("expected ss");
        };
        assert!(first.udp_relay);
        assert_eq!(first.port, 443);

        // [M2] Percent-encoded Base64 userinfo (`=` -> `%3D`) decodes cleanly, while malformed
        // unclosed IPv6 host `[::1` is rejected cleanly.
        let pct_b64 = STANDARD.encode("aes-128-gcm:pw").replace('=', "%3D");
        let edge_list = format!(
            "ss://{pct_b64}@198.51.100.30:8443/#PctEncoded\n\
             ss://{sip002_userinfo}@[::1:443/#BadV6\n"
        );
        let edge_parsed = parse_subscription_proxies(&edge_list, None);
        assert_eq!(edge_parsed.len(), 1);
        assert_eq!(edge_parsed[0].name, "PctEncoded");

        // Multi-byte UTF-8 flag emojis at byte offsets 4..8 must never panic char-boundary checks.
        let emoji_payload = "\
🇭🇰 HK01 Alpha = ss, 198.51.100.40, 443, encrypt-method=aes-256-gcm, password=pw1, udp-relay=true
🇹🇼 TW01 Beta = ss, 198.51.100.41, 443, encrypt-method=aes-256-gcm, password=pw2, udp-relay=true
";
        let emoji_parsed = parse_subscription_proxies(emoji_payload, Some("HK"));
        assert_eq!(emoji_parsed.len(), 1);
        assert_eq!(emoji_parsed[0].name, "🇭🇰 HK01 Alpha");
        assert!(!is_http_url("🇭🇰/local-ruleset.conf"));
        assert!(is_http_url("https://example.com/list.conf"));
    }
}
