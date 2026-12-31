//! External resource (`RULE-SET`, `DOMAIN-SET`, `policy-path`, `geoip-maxmind-url`) cache-first
//! loader, subscription parser, bounded `policy-regex-filter` matcher, and refresh tracker (V001).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tracing::warn;
use velum_config_surge::{NamedProxy, ProfileDocument, RuleExpr, RuleKind, VelumProfile};
use velum_control::{ExternalResourceKind, ExternalResourceStatus, redact_url_token};
use velum_core_types::OutboundDialer;
use velum_fetch::{RefreshOutcome, ResourceCache, ResourceFetcher};
use velum_rule_engine::{EmptyGeoAsn, GeoAsnLookup, MaxMindGeoAsn, RuleResources};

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
}

/// Collects every remote or file-backed external resource referenced by `profile`.
#[must_use]
pub fn collect_resource_descriptors(profile: &VelumProfile) -> Vec<ResourceDescriptor> {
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
        out.push(ResourceDescriptor {
            name: resource_display_name(&url),
            kind: ExternalResourceKind::RuleSet,
            cache_key: cache_key_for("ruleset", &url),
            url,
            regex_filter: None,
        });
    }

    for url in seen_domain_sets {
        out.push(ResourceDescriptor {
            name: resource_display_name(&url),
            kind: ExternalResourceKind::DomainSet,
            cache_key: cache_key_for("domainset", &url),
            url,
            regex_filter: None,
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
            });
        }
    }

    if let Some(mmdb_url) = &profile.general.geoip_maxmind_url {
        out.push(ResourceDescriptor {
            name: "Country.mmdb".to_owned(),
            kind: ExternalResourceKind::GeoIpMmdb,
            cache_key: cache_key_for("mmdb", mmdb_url),
            url: mmdb_url.clone(),
            regex_filter: None,
        });
    }

    out
}

/// Loads all external resources for `profile` strictly cache-first (or from local files when a
/// non-HTTP path is configured), ensuring offline startup never blocks on network fetches (V001).
pub async fn load_external_resources_cache_first(
    profile: &VelumProfile,
    cache: &ResourceCache,
    profile_dir: &Path,
) -> LoadedExternalResources {
    let descriptors = collect_resource_descriptors(profile);
    let mut rule_resources = RuleResources::new();
    let mut group_subscription_proxies: HashMap<String, Vec<NamedProxy>> = HashMap::new();
    let mut statuses = Vec::with_capacity(descriptors.len());
    let mut mmdb_bytes: Option<Vec<u8>> = None;

    for desc in descriptors {
        let loaded = load_single_cached_or_local(&desc, cache, profile_dir).await;
        let (entry_count, fetched_unix_secs, etag) = match loaded {
            Some((bytes, fetched, etag)) => {
                let count = ingest_resource_payload(
                    &desc,
                    bytes,
                    &mut rule_resources,
                    &mut group_subscription_proxies,
                    &mut mmdb_bytes,
                );
                (count, fetched, etag)
            }
            None => (0, None, None),
        };

        statuses.push(ExternalResourceStatus {
            name: desc.name,
            kind: desc.kind,
            url_redacted: redact_resource_locator(&desc.url),
            entry_count,
            fetched_unix_secs,
            etag,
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

/// Refreshes remote HTTP(S) external resources matching `filter_name` (or all remote resources
/// when `filter_name` is `None`) via `fetcher` over `dialer`, updating [`ResourceCache`]
/// atomically on disk (V001).
pub async fn refresh_remote_resources(
    profile: &VelumProfile,
    filter_name: Option<&str>,
    cache: &ResourceCache,
    fetcher: &ResourceFetcher,
    dialer: &dyn OutboundDialer,
) -> Vec<String> {
    let descriptors = collect_resource_descriptors(profile);
    let mut errors = Vec::new();

    for desc in descriptors {
        if let Some(wanted) = filter_name
            && desc.name != wanted
            && desc.url != wanted
        {
            continue;
        }
        if !is_http_url(&desc.url) {
            continue;
        }
        match cache
            .refresh(&desc.cache_key, &desc.url, fetcher, dialer)
            .await
        {
            Ok(RefreshOutcome::Updated(_)) | Ok(RefreshOutcome::NotModified(_)) => {}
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

    errors
}

async fn load_single_cached_or_local(
    desc: &ResourceDescriptor,
    cache: &ResourceCache,
    profile_dir: &Path,
) -> Option<(Vec<u8>, Option<u64>, Option<String>)> {
    if is_http_url(&desc.url) {
        match cache.read_cached(&desc.cache_key).await {
            Ok(Some(cached)) if cached.meta.url == desc.url => {
                return Some((
                    cached.body.to_vec(),
                    Some(cached.meta.fetched_unix_secs),
                    cached.meta.etag,
                ));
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
            Some((bytes, mtime, None))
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

/// Parses a Surge `policy-path` subscription payload (either a full `.conf` containing `[Proxy]`
/// or raw `Name = type, ...` proxy lines) and filters entries using `policy_regex_filter`.
#[must_use]
pub fn parse_subscription_proxies(
    text: &str,
    policy_regex_filter: Option<&str>,
) -> Vec<NamedProxy> {
    let has_section = text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with('[') && trimmed.ends_with(']')
    });
    let wrapped = if has_section {
        text.to_owned()
    } else {
        format!("[Proxy]\n{text}\n")
    };

    let Ok(doc) = ProfileDocument::parse(&wrapped) else {
        return Vec::new();
    };
    let Ok(compiled) = doc.compile() else {
        return Vec::new();
    };

    compiled
        .proxies
        .into_iter()
        .filter(|proxy| match policy_regex_filter {
            Some(pattern) if !pattern.trim().is_empty() => {
                matches_policy_filter(&proxy.name, pattern)
            }
            _ => true,
        })
        .collect()
}

/// Evaluates a Surge `policy-regex-filter` pattern against `candidate` without an external regex
/// crate, supporting `|` alternation, `^`/`$` anchors, `(?i)` case-insensitive flag, `.`/`.*`/`.+`
/// wildcards, `?` optional atoms, and bounded backtracking.
#[must_use]
pub fn matches_policy_filter(candidate: &str, pattern: &str) -> bool {
    let (case_insensitive, raw_pat) = if let Some(rest) = pattern.strip_prefix("(?i)") {
        (true, rest)
    } else {
        (false, pattern)
    };
    let hay = if case_insensitive {
        candidate.to_ascii_lowercase()
    } else {
        candidate.to_owned()
    };

    for alt in raw_pat.split('|') {
        let alt_norm = if case_insensitive {
            alt.to_ascii_lowercase()
        } else {
            alt.to_owned()
        };
        if match_single_branch(&hay, &alt_norm) {
            return true;
        }
    }
    false
}

fn match_single_branch(hay: &str, pat: &str) -> bool {
    let anchored_start = pat.starts_with('^');
    let anchored_end = pat.ends_with('$') && !pat.ends_with("\\$");
    let inner = pat
        .strip_prefix('^')
        .unwrap_or(pat)
        .strip_suffix('$')
        .filter(|_| anchored_end)
        .unwrap_or_else(|| pat.strip_prefix('^').unwrap_or(pat));

    let tokens = tokenize_simple_regex(inner);
    let hay_chars: Vec<char> = hay.chars().collect();
    let start_positions: std::ops::RangeInclusive<usize> = if anchored_start {
        0..=0
    } else {
        0..=hay_chars.len()
    };

    for start in start_positions {
        let mut budget = 10_000usize;
        if eval_tokens(&hay_chars, start, &tokens, 0, anchored_end, &mut budget) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
enum Atom {
    Any,
    Literal(char),
}

#[derive(Debug, Clone, Copy)]
enum Quant {
    One,
    ZeroOrMore,
    OneOrMore,
    Optional,
}

fn tokenize_simple_regex(pat: &str) -> Vec<(Atom, Quant)> {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let atom = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            Atom::Literal(chars[i])
        } else if chars[i] == '.' {
            Atom::Any
        } else {
            Atom::Literal(chars[i])
        };
        i += 1;
        let quant = if i < chars.len() {
            match chars[i] {
                '*' => {
                    i += 1;
                    Quant::ZeroOrMore
                }
                '+' => {
                    i += 1;
                    Quant::OneOrMore
                }
                '?' => {
                    i += 1;
                    Quant::Optional
                }
                _ => Quant::One,
            }
        } else {
            Quant::One
        };
        out.push((atom, quant));
    }
    out
}

fn atom_matches(atom: Atom, ch: char) -> bool {
    match atom {
        Atom::Any => true,
        Atom::Literal(lit) => lit == ch,
    }
}

fn eval_tokens(
    hay: &[char],
    h_idx: usize,
    tokens: &[(Atom, Quant)],
    t_idx: usize,
    anchored_end: bool,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;

    if t_idx == tokens.len() {
        return !anchored_end || h_idx == hay.len();
    }
    let (atom, quant) = tokens[t_idx];
    match quant {
        Quant::One => {
            h_idx < hay.len()
                && atom_matches(atom, hay[h_idx])
                && eval_tokens(hay, h_idx + 1, tokens, t_idx + 1, anchored_end, budget)
        }
        Quant::Optional => {
            (h_idx < hay.len()
                && atom_matches(atom, hay[h_idx])
                && eval_tokens(hay, h_idx + 1, tokens, t_idx + 1, anchored_end, budget))
                || eval_tokens(hay, h_idx, tokens, t_idx + 1, anchored_end, budget)
        }
        Quant::ZeroOrMore => {
            let mut end = h_idx;
            while end < hay.len() && atom_matches(atom, hay[end]) {
                end += 1;
            }
            for pos in (h_idx..=end).rev() {
                if eval_tokens(hay, pos, tokens, t_idx + 1, anchored_end, budget) {
                    return true;
                }
            }
            false
        }
        Quant::OneOrMore => {
            if h_idx >= hay.len() || !atom_matches(atom, hay[h_idx]) {
                return false;
            }
            let mut end = h_idx + 1;
            while end < hay.len() && atom_matches(atom, hay[end]) {
                end += 1;
            }
            for pos in (h_idx + 1..=end).rev() {
                if eval_tokens(hay, pos, tokens, t_idx + 1, anchored_end, budget) {
                    return true;
                }
            }
            false
        }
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

fn is_http_url(locator: &str) -> bool {
    let trimmed = locator.trim();
    trimmed.len() >= 8
        && (trimmed[..7].eq_ignore_ascii_case("http://")
            || trimmed[..8].eq_ignore_ascii_case("https://"))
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
