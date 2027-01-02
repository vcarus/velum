//! Bounded redacted log ring buffer automatically scrubbing passwords, obfuscation keys,
//! MTProto secrets, subscription URLs, and long hex/base64 tokens before storage (V001).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Maximum redacted log entries retained in memory for the Logs view and diagnostics export.
pub const MAX_LOG_ENTRIES: usize = 2048;

/// Structured log severity level ordered from most severe (`Error`) to most verbose (`Trace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Unrecoverable or high-severity failure.
    Error,
    /// Recoverable anomaly or security guard notice.
    Warn,
    /// High-level lifecycle or routing milestone.
    Info,
    /// Detailed operational telemetry.
    Debug,
    /// High-frequency wire-level trace.
    Trace,
}

impl LogLevel {
    /// Parses a case-insensitive log level string (`error`, `warn`, `warning`, `info`, `notify`,
    /// `debug`, `verbose`, `trace`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" | "notify" => Some(Self::Info),
            "debug" | "verbose" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    /// Returns the canonical lowercase string for this log level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// Encodes severity into a compact `u8` for lock-free atomic threshold filtering without `as`
    /// casts.
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warn => 1,
            Self::Info => 2,
            Self::Debug => 3,
            Self::Trace => 4,
        }
    }

    /// Decodes a stored atomic severity byte back into [`LogLevel`].
    #[must_use]
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Error,
            1 => Self::Warn,
            2 => Self::Info,
            3 => Self::Debug,
            _ => Self::Trace,
        }
    }
}

/// Single redacted structured log entry stored inside [`RedactedLogBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Monotonic sequence number assigned at insertion.
    pub seq: u64,
    /// Timestamp in Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
    /// Severity level.
    pub level: LogLevel,
    /// Logical daemon subsystem (for example `"inbound.mtproto"` or `"dns"`).
    pub subsystem: String,
    /// Secret-scrubbed human-readable message.
    pub message: String,
}

struct LogBufferInner {
    next_seq: u64,
    entries: VecDeque<LogEntry>,
    capacity: usize,
}

/// Thread-safe bounded ring buffer (`2,048` entries) scrubbing secrets before retaining logs
/// (V001).
pub struct RedactedLogBuffer {
    max_level: AtomicU8,
    inner: Mutex<LogBufferInner>,
}

impl Default for RedactedLogBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RedactedLogBuffer {
    /// Creates an empty [`RedactedLogBuffer`] with the default [`MAX_LOG_ENTRIES`] capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(MAX_LOG_ENTRIES)
    }

    /// Creates an empty [`RedactedLogBuffer`] bounded to `capacity` entries (at least 1).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            max_level: AtomicU8::new(LogLevel::Trace.to_u8()),
            inner: Mutex::new(LogBufferInner {
                next_seq: 1,
                entries: VecDeque::with_capacity(cap),
                capacity: cap,
            }),
        }
    }

    /// Returns the current runtime maximum verbosity captured by [`Self::push`].
    #[must_use]
    pub fn max_level(&self) -> LogLevel {
        LogLevel::from_u8(self.max_level.load(Ordering::Relaxed))
    }

    /// Updates the runtime maximum verbosity captured by [`Self::push`] lock-free without
    /// modifying profile files.
    pub fn set_max_level(&self, level: LogLevel) {
        self.max_level.store(level.to_u8(), Ordering::Relaxed);
    }

    /// Scrubs secrets from `message`, stores the redacted [`LogEntry`], and returns its sequence
    /// number (returning `0` without locking when `level` exceeds [`Self::max_level`]).
    pub fn push(&self, level: LogLevel, subsystem: impl Into<String>, message: &str) -> u64 {
        if level > self.max_level() {
            return 0;
        }
        let redacted = redact_secrets(message);
        let mut guard = self.lock();
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        if guard.entries.len() >= guard.capacity {
            guard.entries.pop_front();
        }
        guard.entries.push_back(LogEntry {
            seq,
            timestamp_unix_ms: now_unix_ms(),
            level,
            subsystem: subsystem.into(),
            message: redacted,
        });
        seq
    }

    /// Queries buffered log entries filtered by optional minimum severity (`Error <= ... <= Trace`),
    /// optional case-insensitive subsystem prefix, optional exclusive `after_seq` cursor, and
    /// `limit`.
    ///
    /// When `after_seq` is `None` and `limit > 0`, returns the most recent `limit` matching
    /// entries in ascending `seq` order so CLI `--limit`, diagnostics bundles, and initial UI
    /// loads surface recent events instead of the oldest buffered entries.
    #[must_use]
    pub fn query(
        &self,
        min_level: Option<LogLevel>,
        subsystem: Option<&str>,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Vec<LogEntry> {
        let guard = self.lock();
        let sub_filter = subsystem.map(str::trim);
        let cap = if limit == 0 {
            guard.entries.len()
        } else {
            limit.min(guard.entries.len())
        };
        let mut out = Vec::with_capacity(cap);

        let matches_entry = |entry: &LogEntry| -> bool {
            if let Some(after) = after_seq
                && entry.seq <= after
            {
                return false;
            }
            if let Some(max_verbose) = min_level
                && entry.level > max_verbose
            {
                return false;
            }
            if let Some(prefix) = sub_filter
                && !entry
                    .subsystem
                    .get(..prefix.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
            {
                return false;
            }
            true
        };

        if after_seq.is_none() && limit > 0 {
            for entry in guard.entries.iter().rev() {
                if !matches_entry(entry) {
                    continue;
                }
                out.push(entry.clone());
                if out.len() >= limit {
                    break;
                }
            }
            out.reverse();
        } else {
            for entry in &guard.entries {
                if !matches_entry(entry) {
                    continue;
                }
                out.push(entry.clone());
                if limit > 0 && out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    /// Returns the number of entries currently stored in the ring buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Returns `true` when the ring buffer contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().entries.is_empty()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogBufferInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Redacts sensitive URL path and query credentials while preserving scheme and host for UI
/// status cards (for example `https://example.com/[REDACTED]`).
#[must_use]
pub fn redact_url_token(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return "[REDACTED_URL]".to_owned();
    };
    let scheme = &trimmed[..scheme_pos + 3];
    let after_scheme = &trimmed[scheme_pos + 3..];

    // Strip any `user:pass@` userinfo and any path/query/fragment (`/` `?` `#`) from authority.
    let authority_and_rest = after_scheme
        .find(['/', '?', '#'])
        .map_or(after_scheme, |idx| &after_scheme[..idx]);
    let host_part = authority_and_rest
        .rsplit_once('@')
        .map_or(authority_and_rest, |(_, host)| host);

    if host_part.is_empty() {
        return "[REDACTED_URL]".to_owned();
    }
    format!("{scheme}{host_part}/[REDACTED]")
}

/// Sensitive key names whose following `=` or `:` values are scrubbed in [`redact_secrets`].
const SENSITIVE_KV_KEYS: &[&str] = &[
    "password",
    "obfuscation-key",
    "obfuscation_key",
    "mtproto-secret",
    "mtproto_secret",
    "secret",
    "eih",
    "token",
    "api-key",
    "apikey",
];

/// Scrubs `password=`, `obfuscation-key=`, `mtproto-secret`, `secret=`, `policy-path=http(s)://`,
/// HTTP auth headers, and standalone high-entropy hex/base64 tokens from a log string (V001).
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let pass1 = redact_key_values_and_headers(input);
    redact_standalone_tokens(&pass1)
}

fn redact_key_values_and_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Redact `policy-path=<url>` while keeping scheme + host visible for diagnostics.
        if let Some(key_len) = match_prefix_ci(input, i, "policy-path")
            && is_key_boundary(bytes, i)
            && let Some((val_start, val_end)) = scan_kv_value(input, i + key_len, true)
        {
            out.push_str(&input[i..val_start]);
            let raw_val = &input[val_start..val_end];
            let unquoted = raw_val.trim_matches(|c| c == '"' || c == '\'');
            out.push_str(&redact_url_token(unquoted));
            i = val_end;
            continue;
        }

        // Redact HTTP `Authorization:` / `Proxy-Authorization:` header values.
        if let Some(hdr_len) = match_prefix_ci(input, i, "proxy-authorization:")
            .or_else(|| match_prefix_ci(input, i, "authorization:"))
            && is_key_boundary(bytes, i)
        {
            out.push_str(&input[i..i + hdr_len]);
            let mut p = i + hdr_len;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() && bytes[p] != b'\n' {
                out.push(char::from(bytes[p]));
                p += 1;
            }
            // Preserve auth scheme word (for example `Basic ` or `Bearer `) if present.
            let word_start = p;
            while p < bytes.len() && bytes[p].is_ascii_alphabetic() {
                p += 1;
            }
            if p > word_start && p < bytes.len() && bytes[p] == b' ' {
                out.push_str(&input[word_start..=p]);
                p += 1;
            } else {
                p = word_start;
            }
            while p < bytes.len()
                && !matches!(bytes[p], b'\r' | b'\n' | b',' | b';' | b'"' | b'\'')
                && !bytes[p].is_ascii_whitespace()
            {
                p += 1;
            }
            out.push_str("[REDACTED]");
            i = p;
            continue;
        }

        // Redact any embedded `http://` or `https://` URL path/query tokens (V001).
        if (match_prefix_ci(input, i, "https://").is_some()
            || match_prefix_ci(input, i, "http://").is_some())
            && is_key_boundary(bytes, i)
        {
            let mut end = i;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b',' | b';' | b')' | b']' | b'>')
            {
                end += 1;
            }
            let raw_url = &input[i..end];
            if raw_url.ends_with("/[REDACTED]") {
                out.push_str(raw_url);
            } else {
                out.push_str(&redact_url_token(raw_url));
            }
            i = end;
            continue;
        }

        // Redact `key = value` / `key=value` / `key: value` for sensitive key names.
        let mut matched_kv = false;
        if is_key_boundary(bytes, i) {
            for &key in SENSITIVE_KV_KEYS {
                if let Some(key_len) = match_prefix_ci(input, i, key)
                    && let Some((val_start, val_end)) = scan_kv_value(input, i + key_len, false)
                {
                    out.push_str(&input[i..val_start]);
                    out.push_str("[REDACTED]");
                    i = val_end;
                    matched_kv = true;
                    break;
                }
            }
        }
        if matched_kv {
            continue;
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_standalone_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while pos < input.len() {
        let ch = input[pos..].chars().next().unwrap_or('\0');
        if !is_token_char(ch) {
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        }

        let start = pos;
        while pos < input.len() {
            let c = input[pos..].chars().next().unwrap_or('\0');
            if is_token_char(c) {
                pos += c.len_utf8();
            } else {
                break;
            }
        }
        let token = &input[start..pos];

        // Preserve already-redacted placeholders and sentence-trailing periods cleanly. Because
        // `:` is not a token character, colon-separated Base64 PSKs (such as SS-2022 EIH pairs)
        // split naturally and each secret segment is evaluated independently.
        let trimmed_dots = token.trim_end_matches('.');
        let trailing_dots = &token[trimmed_dots.len()..];
        if trimmed_dots == "[REDACTED]" || trimmed_dots == "[REDACTED_URL]" {
            out.push_str(token);
        } else if looks_like_secret_token(trimmed_dots) {
            out.push_str("[REDACTED]");
            out.push_str(trailing_dots);
        } else {
            out.push_str(token);
        }
    }

    out
}

fn looks_like_secret_token(token: &str) -> bool {
    if token.len() < 22 || token.contains("://") || token.contains('.') {
        return false;
    }
    // Check 22+ char Base64 tokens carrying valid `=`/`==` padding (including 16-byte SS-2022
    // AES-128-GCM PSKs of 24 chars and `key=<padded_b64>` forms).
    let padded_candidate = token
        .split_once('=')
        .and_then(|(lhs, rhs)| (!lhs.is_empty() && rhs.len() >= 22).then_some(rhs))
        .unwrap_or(token);
    if is_padded_b64_secret(padded_candidate) {
        return true;
    }

    if token.len() < 32 {
        return false;
    }
    // Pure hex string of >= 32 chars (128+ bits, such as MTProto secrets or SHA-256 keys).
    if token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Base64 / base64url token of >= 32 chars carrying digits and mixed case or base64 symbols.
    let all_b64 = token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    if !all_b64 {
        return false;
    }
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_b64_sym = token.bytes().any(|b| matches!(b, b'+' | b'/' | b'='));
    // Avoid scrubbing snake_case / kebab-case English identifiers without digits or base64 padding.
    (has_digit && has_upper && has_lower)
        || (has_b64_sym && (has_digit || (has_upper && has_lower)))
}

fn is_padded_b64_secret(s: &str) -> bool {
    if s.len() < 22 {
        return false;
    }
    let body = s.trim_end_matches('=');
    let pad_len = s.len() - body.len();
    if (pad_len != 1 && pad_len != 2) || body.is_empty() || body.contains('=') {
        return false;
    }
    let all_std_b64 = body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'));
    if !all_std_b64 {
        return false;
    }
    let has_upper = body.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = body.bytes().any(|b| b.is_ascii_digit());
    let has_plus_slash = body.bytes().any(|b| matches!(b, b'+' | b'/'));
    has_upper || has_digit || has_plus_slash
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_' | '.')
}

fn is_key_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn match_prefix_ci(s: &str, idx: usize, needle: &str) -> Option<usize> {
    let end = idx.checked_add(needle.len())?;
    let slice = s.get(idx..end)?;
    if slice.eq_ignore_ascii_case(needle) {
        Some(needle.len())
    } else {
        None
    }
}

/// Scans past an optional closing quote, optional horizontal whitespace, and `=` (or `:` when
/// `equals_only == false`), returning `(value_start, value_end)` within `input`.
fn scan_kv_value(input: &str, after_key: usize, equals_only: bool) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut p = after_key;
    if matches!(bytes.get(p), Some(b'"' | b'\'')) {
        p += 1;
    }
    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
        p += 1;
    }
    let sep = *bytes.get(p)?;
    if sep != b'=' && (equals_only || sep != b':') {
        return None;
    }
    p += 1;
    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
        p += 1;
    }
    let val_start = p;
    if p >= bytes.len() {
        return None;
    }
    if bytes[p] == b'"' || bytes[p] == b'\'' {
        let quote = bytes[p];
        p += 1;
        while p < bytes.len() && bytes[p] != quote && bytes[p] != b'\n' {
            p += 1;
        }
        if p < bytes.len() && bytes[p] == quote {
            p += 1;
        }
        return Some((val_start, p));
    }
    while p < bytes.len()
        && !bytes[p].is_ascii_whitespace()
        && !matches!(
            bytes[p],
            b',' | b';' | b'&' | b')' | b']' | b'}' | b'"' | b'\''
        )
    {
        p += 1;
    }
    if p > val_start {
        Some((val_start, p))
    } else {
        None
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
