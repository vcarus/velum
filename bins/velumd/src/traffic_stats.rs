//! Persistent Surge-style traffic statistics store (`<state_dir>/traffic-stats.json`) with
//! zero-hot-path-lock ingestion via [`FlowTrafficSink`], pure-safe-Rust TZif local-time bucketing,
//! calendar day/month rollover, and bounded dimension cardinality (`V010`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;
use velum_control::{
    HourlyTrafficBucket, TrafficDimensionEntry, TrafficPeriodSummary, TrafficStatPeriod,
    TrafficStatsReport,
};
use velum_inbound::{FlowTrafficDelta, FlowTrafficSink};

use crate::engine::atomic_write_private_file;

/// Filename persisted atomically inside `<state_dir>` (`0600`).
const TRAFFIC_STATS_FILENAME: &str = "traffic-stats.json";

/// Maximum retained keys in `by_host` after pruning (`511` regular keys plus `"(other)"`).
const HOST_CAP: usize = 512;
/// High-water mark triggering `by_host` pruning.
const HOST_PRUNE_THRESHOLD: usize = 576;

/// Maximum retained keys in `by_policy` and `by_process` after pruning (`255` + `"(other)"`).
const POLICY_PROCESS_CAP: usize = 256;
/// High-water mark triggering `by_policy` and `by_process` pruning.
const POLICY_PROCESS_PRUNE_THRESHOLD: usize = 288;

/// Maximum rows returned per dimension in [`TrafficStatsReport`].
const REPORT_TOP_N: usize = 100;

/// Synthetic key absorbing evicted long-tail entries during bounded cardinality pruning.
const OTHER_BUCKET_KEY: &str = "(other)";

/// Synthetic process label used when process attribution is unavailable.
const UNKNOWN_PROCESS_KEY: &str = "(unknown)";

/// Minimal pure-safe-Rust TZif v1/v2/v3 local timezone table loaded once from `/etc/localtime`
/// (`V010`). Falls back cleanly to UTC (`0` offset) if `/etc/localtime` is absent or malformed.
#[derive(Debug, Clone)]
pub(crate) struct LocalTimeZone {
    default_offset_secs: i32,
    transitions: Vec<(i64, i32)>,
}

impl Default for LocalTimeZone {
    fn default() -> Self {
        Self::utc()
    }
}

impl LocalTimeZone {
    /// Returns a fixed UTC (`+00:00`) timezone.
    #[must_use]
    pub(crate) fn utc() -> Self {
        Self {
            default_offset_secs: 0,
            transitions: Vec::new(),
        }
    }

    /// Returns a fixed-offset timezone (used in deterministic unit tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn fixed_offset(offset_secs: i32) -> Self {
        Self {
            default_offset_secs: offset_secs,
            transitions: Vec::new(),
        }
    }

    /// Loads `/etc/localtime`, falling back to UTC on any I/O or format error.
    #[must_use]
    pub(crate) fn load_system() -> Self {
        match std::fs::read("/etc/localtime") {
            Ok(bytes) => Self::parse_tzif(&bytes).unwrap_or_else(Self::utc),
            Err(_) => Self::utc(),
        }
    }

    /// Parses an RFC 8536 TZif v1, v2, or v3 binary payload into sorted `(unix_secs, utoff)`
    /// transitions.
    pub(crate) fn parse_tzif(data: &[u8]) -> Option<Self> {
        let (v1_ver, v1_hdr) = parse_tzif_header(data, 0)?;
        let v1_body_start = 44usize;
        let v1_body_len = tzif_body_len(&v1_hdr, false)?;
        let v2_start = v1_body_start.checked_add(v1_body_len)?;

        if matches!(v1_ver, b'2' | b'3')
            && v2_start < data.len()
            && let Some((_, v2_hdr)) = parse_tzif_header(data, v2_start)
            && let Some(parsed) = parse_tzif_block(data, v2_start + 44, &v2_hdr, true)
        {
            return Some(parsed);
        }

        parse_tzif_block(data, v1_body_start, &v1_hdr, false)
    }

    /// Returns the local UTC offset in seconds applicable at `unix_secs`.
    #[must_use]
    pub(crate) fn offset_secs(&self, unix_secs: i64) -> i32 {
        if self.transitions.is_empty() {
            return self.default_offset_secs;
        }
        let idx = self.transitions.partition_point(|&(ts, _)| ts <= unix_secs);
        if idx == 0 {
            self.default_offset_secs
        } else {
            self.transitions[idx - 1].1
        }
    }

    /// Converts `unix_secs` into local `(year, month, day, hour)` using Howard Hinnant's
    /// `civil_from_days` algorithm (`V010`).
    #[must_use]
    pub(crate) fn local_ymdh(&self, unix_secs: u64) -> (i32, u8, u8, u8) {
        let unix_i64 = i64::try_from(unix_secs).unwrap_or(i64::MAX);
        let offset = i64::from(self.offset_secs(unix_i64));
        let local_secs = unix_i64.saturating_add(offset);
        let days = local_secs.div_euclid(86_400);
        let rem_secs = local_secs.rem_euclid(86_400);
        let hour = u8::try_from(rem_secs / 3_600).unwrap_or(0);
        let (year, month, day) = civil_from_days(days);
        (year, month, day, hour)
    }
}

struct TzifHeader {
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_i32(data: &[u8], offset: usize) -> Option<i32> {
    let slice = data.get(offset..offset.checked_add(4)?)?;
    Some(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_i64(data: &[u8], offset: usize) -> Option<i64> {
    let slice = data.get(offset..offset.checked_add(8)?)?;
    Some(i64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn parse_tzif_header(data: &[u8], offset: usize) -> Option<(u8, TzifHeader)> {
    let magic = data.get(offset..offset.checked_add(4)?)?;
    if magic != b"TZif" {
        return None;
    }
    let version = *data.get(offset.checked_add(4)?)?;
    let isutcnt = usize::try_from(read_be_u32(data, offset.checked_add(20)?)?).ok()?;
    let isstdcnt = usize::try_from(read_be_u32(data, offset.checked_add(24)?)?).ok()?;
    let leapcnt = usize::try_from(read_be_u32(data, offset.checked_add(28)?)?).ok()?;
    let timecnt = usize::try_from(read_be_u32(data, offset.checked_add(32)?)?).ok()?;
    let typecnt = usize::try_from(read_be_u32(data, offset.checked_add(36)?)?).ok()?;
    let charcnt = usize::try_from(read_be_u32(data, offset.checked_add(40)?)?).ok()?;
    if typecnt == 0 {
        return None;
    }
    Some((
        version,
        TzifHeader {
            isutcnt,
            isstdcnt,
            leapcnt,
            timecnt,
            typecnt,
            charcnt,
        },
    ))
}

fn tzif_body_len(hdr: &TzifHeader, is_64bit: bool) -> Option<usize> {
    let time_size = if is_64bit { 8usize } else { 4usize };
    let leap_size = if is_64bit { 12usize } else { 8usize };
    let times = hdr.timecnt.checked_mul(time_size)?;
    let types = hdr.typecnt.checked_mul(6)?;
    let leaps = hdr.leapcnt.checked_mul(leap_size)?;
    times
        .checked_add(hdr.timecnt)?
        .checked_add(types)?
        .checked_add(hdr.charcnt)?
        .checked_add(leaps)?
        .checked_add(hdr.isstdcnt)?
        .checked_add(hdr.isutcnt)
}

fn parse_tzif_block(
    data: &[u8],
    body_start: usize,
    hdr: &TzifHeader,
    is_64bit: bool,
) -> Option<LocalTimeZone> {
    let time_size = if is_64bit { 8usize } else { 4usize };
    let times_bytes = hdr.timecnt.checked_mul(time_size)?;
    let type_idx_start = body_start.checked_add(times_bytes)?;
    let ttinfo_start = type_idx_start.checked_add(hdr.timecnt)?;
    let ttinfo_end = ttinfo_start.checked_add(hdr.typecnt.checked_mul(6)?)?;
    if ttinfo_end > data.len() {
        return None;
    }

    let mut ttinfos: Vec<(i32, bool)> = Vec::with_capacity(hdr.typecnt);
    for i in 0..hdr.typecnt {
        let base = ttinfo_start.checked_add(i.checked_mul(6)?)?;
        let utoff = read_be_i32(data, base)?;
        let is_dst = *data.get(base.checked_add(4)?)? != 0;
        ttinfos.push((utoff, is_dst));
    }

    // Prefer the first standard-time entry for timestamps preceding the first transition.
    let default_offset_secs = ttinfos
        .iter()
        .find(|&&(_, is_dst)| !is_dst)
        .or_else(|| ttinfos.first())
        .map_or(0, |&(off, _)| off);

    let mut transitions = Vec::with_capacity(hdr.timecnt);
    for i in 0..hdr.timecnt {
        let t_off = body_start.checked_add(i.checked_mul(time_size)?)?;
        let ts = if is_64bit {
            read_be_i64(data, t_off)?
        } else {
            i64::from(read_be_i32(data, t_off)?)
        };
        let type_idx = usize::from(*data.get(type_idx_start.checked_add(i)?)?);
        let &(utoff, _) = ttinfos.get(type_idx)?;
        transitions.push((ts, utoff));
    }

    Some(LocalTimeZone {
        default_offset_secs,
        transitions,
    })
}

/// Converts days since `1970-01-01` into proleptic Gregorian `(year, month, day)` using Howard
/// Hinnant's `civil_from_days` algorithm (`V010`).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        i32::try_from(year).unwrap_or(1970),
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

fn format_ymd(year: i32, month: u8, day: u8) -> String {
    format!("{year:04}-{month:02}-{day:02}")
}

fn format_ym(year: i32, month: u8) -> String {
    format!("{year:04}-{month:02}")
}

fn prev_calendar_ym(year: i32, month: u8) -> String {
    if month <= 1 {
        format_ym(year.saturating_sub(1), 12)
    } else {
        format_ym(year, month - 1)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DimensionCounter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    tx_bytes: u64,
    rx_bytes: u64,
    requests: u64,
}

impl DimensionCounter {
    fn add(&mut self, tx: u64, rx: u64, requests: u64, path: Option<&str>) {
        self.tx_bytes = self.tx_bytes.saturating_add(tx);
        self.rx_bytes = self.rx_bytes.saturating_add(rx);
        self.requests = self.requests.saturating_add(requests);
        if self.path.is_none()
            && let Some(p) = path
        {
            self.path = Some(p.to_owned());
        }
    }

    fn total_bytes(&self) -> u64 {
        self.tx_bytes.saturating_add(self.rx_bytes)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HourlyBucket {
    direct_tx: u64,
    direct_rx: u64,
    proxy_tx: u64,
    proxy_rx: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DayBucket {
    date_ymd: String,
    hourly: Vec<HourlyBucket>,
    direct_tx: u64,
    direct_rx: u64,
    proxy_tx: u64,
    proxy_rx: u64,
    requests: u64,
    #[serde(default)]
    by_policy: HashMap<String, DimensionCounter>,
    #[serde(default)]
    by_process: HashMap<String, DimensionCounter>,
    #[serde(default)]
    by_host: HashMap<String, DimensionCounter>,
}

impl DayBucket {
    fn new(date_ymd: String) -> Self {
        Self {
            date_ymd,
            hourly: vec![HourlyBucket::default(); 24],
            direct_tx: 0,
            direct_rx: 0,
            proxy_tx: 0,
            proxy_rx: 0,
            requests: 0,
            by_policy: HashMap::new(),
            by_process: HashMap::new(),
            by_host: HashMap::new(),
        }
    }

    fn ensure_hourly_len(&mut self) {
        if self.hourly.len() != 24 {
            self.hourly.resize_with(24, HourlyBucket::default);
        }
    }

    fn record(&mut self, hour: u8, delta: &FlowTrafficDelta) {
        self.ensure_hourly_len();
        let h_idx = usize::from(hour.min(23));
        if delta.is_direct {
            self.direct_tx = self.direct_tx.saturating_add(delta.tx_bytes);
            self.direct_rx = self.direct_rx.saturating_add(delta.rx_bytes);
            self.hourly[h_idx].direct_tx =
                self.hourly[h_idx].direct_tx.saturating_add(delta.tx_bytes);
            self.hourly[h_idx].direct_rx =
                self.hourly[h_idx].direct_rx.saturating_add(delta.rx_bytes);
        } else {
            self.proxy_tx = self.proxy_tx.saturating_add(delta.tx_bytes);
            self.proxy_rx = self.proxy_rx.saturating_add(delta.rx_bytes);
            self.hourly[h_idx].proxy_tx =
                self.hourly[h_idx].proxy_tx.saturating_add(delta.tx_bytes);
            self.hourly[h_idx].proxy_rx =
                self.hourly[h_idx].proxy_rx.saturating_add(delta.rx_bytes);
        }
        self.requests = self.requests.saturating_add(delta.requests);
        record_dimensions(
            &mut self.by_policy,
            &mut self.by_process,
            &mut self.by_host,
            delta,
        );
    }

    fn summary(&self) -> TrafficPeriodSummary {
        TrafficPeriodSummary {
            label: self.date_ymd.clone(),
            direct_tx: self.direct_tx,
            direct_rx: self.direct_rx,
            proxy_tx: self.proxy_tx,
            proxy_rx: self.proxy_rx,
            requests: self.requests,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MonthBucket {
    month_ym: String,
    direct_tx: u64,
    direct_rx: u64,
    proxy_tx: u64,
    proxy_rx: u64,
    requests: u64,
    #[serde(default)]
    by_policy: HashMap<String, DimensionCounter>,
    #[serde(default)]
    by_process: HashMap<String, DimensionCounter>,
    #[serde(default)]
    by_host: HashMap<String, DimensionCounter>,
}

impl MonthBucket {
    fn new(month_ym: String) -> Self {
        Self {
            month_ym,
            direct_tx: 0,
            direct_rx: 0,
            proxy_tx: 0,
            proxy_rx: 0,
            requests: 0,
            by_policy: HashMap::new(),
            by_process: HashMap::new(),
            by_host: HashMap::new(),
        }
    }

    fn record(&mut self, delta: &FlowTrafficDelta) {
        if delta.is_direct {
            self.direct_tx = self.direct_tx.saturating_add(delta.tx_bytes);
            self.direct_rx = self.direct_rx.saturating_add(delta.rx_bytes);
        } else {
            self.proxy_tx = self.proxy_tx.saturating_add(delta.tx_bytes);
            self.proxy_rx = self.proxy_rx.saturating_add(delta.rx_bytes);
        }
        self.requests = self.requests.saturating_add(delta.requests);
        record_dimensions(
            &mut self.by_policy,
            &mut self.by_process,
            &mut self.by_host,
            delta,
        );
    }

    fn summary(&self) -> TrafficPeriodSummary {
        TrafficPeriodSummary {
            label: self.month_ym.clone(),
            direct_tx: self.direct_tx,
            direct_rx: self.direct_rx,
            proxy_tx: self.proxy_tx,
            proxy_rx: self.proxy_rx,
            requests: self.requests,
        }
    }
}

fn record_dimensions(
    by_policy: &mut HashMap<String, DimensionCounter>,
    by_process: &mut HashMap<String, DimensionCounter>,
    by_host: &mut HashMap<String, DimensionCounter>,
    delta: &FlowTrafficDelta,
) {
    by_policy.entry(delta.leaf_policy.clone()).or_default().add(
        delta.tx_bytes,
        delta.rx_bytes,
        delta.requests,
        None,
    );
    if by_policy.len() > POLICY_PROCESS_PRUNE_THRESHOLD {
        prune_dimension_map(by_policy, POLICY_PROCESS_CAP);
    }

    let proc_key = delta
        .process_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(UNKNOWN_PROCESS_KEY)
        .to_owned();
    by_process.entry(proc_key).or_default().add(
        delta.tx_bytes,
        delta.rx_bytes,
        delta.requests,
        delta.process_path.as_deref(),
    );
    if by_process.len() > POLICY_PROCESS_PRUNE_THRESHOLD {
        prune_dimension_map(by_process, POLICY_PROCESS_CAP);
    }

    by_host.entry(delta.target_host.clone()).or_default().add(
        delta.tx_bytes,
        delta.rx_bytes,
        delta.requests,
        None,
    );
    if by_host.len() > HOST_PRUNE_THRESHOLD {
        prune_dimension_map(by_host, HOST_CAP);
    }
}

/// Prunes `map` down to at most `cap` keys by keeping the top `cap - 1` entries ranked by
/// `tx_bytes + rx_bytes` and folding all evicted entries into `"(other)"` (`V010`).
fn prune_dimension_map(map: &mut HashMap<String, DimensionCounter>, cap: usize) {
    let keep = cap.saturating_sub(1);
    let mut other = map.remove(OTHER_BUCKET_KEY).unwrap_or_default();
    let mut entries: Vec<(String, DimensionCounter)> = map.drain().collect();
    entries.sort_by(|a, b| {
        b.1.total_bytes()
            .cmp(&a.1.total_bytes())
            .then_with(|| a.0.cmp(&b.0))
    });

    for (idx, (key, counter)) in entries.into_iter().enumerate() {
        if idx < keep {
            map.insert(key, counter);
        } else {
            other.tx_bytes = other.tx_bytes.saturating_add(counter.tx_bytes);
            other.rx_bytes = other.rx_bytes.saturating_add(counter.rx_bytes);
            other.requests = other.requests.saturating_add(counter.requests);
        }
    }

    if other.tx_bytes > 0 || other.rx_bytes > 0 || other.requests > 0 {
        map.insert(OTHER_BUCKET_KEY.to_owned(), other);
    }
}

fn project_top_entries(map: &HashMap<String, DimensionCounter>) -> Vec<TrafficDimensionEntry> {
    let mut rows: Vec<TrafficDimensionEntry> = map
        .iter()
        .map(|(name, c)| TrafficDimensionEntry {
            name: name.clone(),
            path: c.path.clone(),
            tx_bytes: c.tx_bytes,
            rx_bytes: c.rx_bytes,
            requests: c.requests,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.tx_bytes
            .saturating_add(b.rx_bytes)
            .cmp(&a.tx_bytes.saturating_add(a.rx_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    rows.truncate(REPORT_TOP_N);
    rows
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTrafficStats {
    today: DayBucket,
    this_month: MonthBucket,
    #[serde(default)]
    last_month: Option<MonthBucket>,
}

impl PersistedTrafficStats {
    fn new_at(tz: &LocalTimeZone, now_secs: u64) -> Self {
        let (year, month, day, _) = tz.local_ymdh(now_secs);
        Self {
            today: DayBucket::new(format_ymd(year, month, day)),
            this_month: MonthBucket::new(format_ym(year, month)),
            last_month: None,
        }
    }

    /// Rolls calendar day and month buckets forward to `now_secs`, returning `(hour, changed)`.
    fn rollover_at(&mut self, tz: &LocalTimeZone, now_secs: u64) -> (u8, bool) {
        let (year, month, day, hour) = tz.local_ymdh(now_secs);
        let cur_ymd = format_ymd(year, month, day);
        let cur_ym = format_ym(year, month);
        let prev_ym = prev_calendar_ym(year, month);
        let mut changed = false;

        if self.today.date_ymd != cur_ymd {
            self.today = DayBucket::new(cur_ymd);
            changed = true;
        } else {
            self.today.ensure_hourly_len();
        }

        if self.this_month.month_ym != cur_ym {
            if self.this_month.month_ym == prev_ym {
                let prev_bucket = std::mem::replace(&mut self.this_month, MonthBucket::new(cur_ym));
                self.last_month = Some(prev_bucket);
            } else {
                if self
                    .last_month
                    .as_ref()
                    .is_some_and(|m| m.month_ym != prev_ym)
                {
                    self.last_month = None;
                }
                self.this_month = MonthBucket::new(cur_ym);
            }
            changed = true;
        }

        (hour, changed)
    }

    fn build_report(
        &self,
        period: TrafficStatPeriod,
        tz: &LocalTimeZone,
        now_secs: u64,
    ) -> TrafficStatsReport {
        let (year, month, _, _) = tz.local_ymdh(now_secs);
        let prev_ym = prev_calendar_ym(year, month);

        let today_summary = self.today.summary();
        let this_month_summary = self.this_month.summary();
        let last_month_summary = self.last_month.as_ref().map_or(
            TrafficPeriodSummary {
                label: prev_ym,
                direct_tx: 0,
                direct_rx: 0,
                proxy_tx: 0,
                proxy_rx: 0,
                requests: 0,
            },
            MonthBucket::summary,
        );

        let today_hourly = (0u8..24u8)
            .map(|h| {
                let b = self.today.hourly.get(usize::from(h));
                HourlyTrafficBucket {
                    hour: h,
                    direct_tx: b.map_or(0, |x| x.direct_tx),
                    direct_rx: b.map_or(0, |x| x.direct_rx),
                    proxy_tx: b.map_or(0, |x| x.proxy_tx),
                    proxy_rx: b.map_or(0, |x| x.proxy_rx),
                }
            })
            .collect();

        let (by_policy, by_process, by_host) = match period {
            TrafficStatPeriod::Today => (
                project_top_entries(&self.today.by_policy),
                project_top_entries(&self.today.by_process),
                project_top_entries(&self.today.by_host),
            ),
            TrafficStatPeriod::ThisMonth => (
                project_top_entries(&self.this_month.by_policy),
                project_top_entries(&self.this_month.by_process),
                project_top_entries(&self.this_month.by_host),
            ),
            TrafficStatPeriod::LastMonth => match &self.last_month {
                Some(last) => (
                    project_top_entries(&last.by_policy),
                    project_top_entries(&last.by_process),
                    project_top_entries(&last.by_host),
                ),
                None => (Vec::new(), Vec::new(), Vec::new()),
            },
        };

        TrafficStatsReport {
            period,
            today_summary,
            this_month_summary,
            last_month_summary,
            today_hourly,
            by_policy,
            by_process,
            by_host,
        }
    }
}

struct StoreInner {
    data: PersistedTrafficStats,
    dirty: bool,
}

/// Thread-safe persistent Surge-style traffic statistics store attached to
/// [`velum_inbound::FlowTracker`] (`V010`).
pub(crate) struct TrafficStatsStore {
    file_path: PathBuf,
    tz: LocalTimeZone,
    inner: Mutex<StoreInner>,
}

impl TrafficStatsStore {
    /// Loads `<state_dir>/traffic-stats.json` (or initializes fresh empty buckets) using the
    /// host's `/etc/localtime` timezone.
    #[must_use]
    pub(crate) fn load_or_new(state_dir: &Path) -> Self {
        Self::load_or_new_with_tz(state_dir, LocalTimeZone::load_system(), now_unix_secs())
    }

    pub(crate) fn load_or_new_with_tz(state_dir: &Path, tz: LocalTimeZone, now_secs: u64) -> Self {
        let file_path = state_dir.join(TRAFFIC_STATS_FILENAME);
        let (mut data, mut dirty) = match std::fs::read(&file_path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedTrafficStats>(&bytes) {
                Ok(parsed) => (parsed, false),
                Err(err) => {
                    warn!(
                        path = %file_path.display(),
                        error = %err,
                        "ignoring corrupt traffic-stats.json; starting fresh"
                    );
                    (PersistedTrafficStats::new_at(&tz, now_secs), true)
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                (PersistedTrafficStats::new_at(&tz, now_secs), false)
            }
            Err(err) => {
                warn!(
                    path = %file_path.display(),
                    error = %err,
                    "failed to read traffic-stats.json; starting fresh"
                );
                (PersistedTrafficStats::new_at(&tz, now_secs), false)
            }
        };
        let (_, rolled) = data.rollover_at(&tz, now_secs);
        if rolled {
            dirty = true;
        }
        Self {
            file_path,
            tz,
            inner: Mutex::new(StoreInner { data, dirty }),
        }
    }

    /// Records a batch of [`FlowTrafficDelta`] items at an explicit Unix timestamp `now_secs`.
    pub(crate) fn record_deltas_at(&self, deltas: &[FlowTrafficDelta], now_secs: u64) {
        if deltas.is_empty() {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (hour, _) = guard.data.rollover_at(&self.tz, now_secs);
        for delta in deltas {
            guard.data.today.record(hour, delta);
            guard.data.this_month.record(delta);
        }
        guard.dirty = true;
    }

    /// Builds a [`TrafficStatsReport`] for `period` at the current system time.
    #[must_use]
    pub(crate) fn build_report(&self, period: TrafficStatPeriod) -> TrafficStatsReport {
        self.build_report_at(period, now_unix_secs())
    }

    /// Builds a [`TrafficStatsReport`] for `period` at an explicit Unix timestamp `now_secs`.
    #[must_use]
    pub(crate) fn build_report_at(
        &self,
        period: TrafficStatPeriod,
        now_secs: u64,
    ) -> TrafficStatsReport {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_, rolled) = guard.data.rollover_at(&self.tz, now_secs);
        if rolled {
            guard.dirty = true;
        }
        guard.data.build_report(period, &self.tz, now_secs)
    }

    /// Clears all accumulated traffic statistics, persists the empty state immediately, and
    /// returns the fresh [`TrafficStatsReport`] for `Today`.
    pub(crate) fn reset(&self) -> Result<TrafficStatsReport> {
        let now = now_unix_secs();
        let (json, report) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.data = PersistedTrafficStats::new_at(&self.tz, now);
            let json = serde_json::to_vec(&guard.data)
                .context("failed to serialize reset traffic-stats.json")?;
            let report = guard
                .data
                .build_report(TrafficStatPeriod::Today, &self.tz, now);
            guard.dirty = false;
            (json, report)
        };
        if let Err(err) = atomic_write_private_file(&self.file_path, &json) {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.dirty = true;
            return Err(err);
        }
        Ok(report)
    }

    /// Atomically persists `<state_dir>/traffic-stats.json` when unsaved deltas exist.
    pub(crate) fn save_if_dirty(&self) -> Result<()> {
        let maybe_json = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.dirty {
                return Ok(());
            }
            let json = serde_json::to_vec(&guard.data)
                .context("failed to serialize traffic-stats.json")?;
            guard.dirty = false;
            Some(json)
        };
        if let Some(json) = maybe_json
            && let Err(err) = atomic_write_private_file(&self.file_path, &json)
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.dirty = true;
            return Err(err);
        }
        Ok(())
    }
}

impl FlowTrafficSink for TrafficStatsStore {
    fn record_deltas(&self, deltas: &[FlowTrafficDelta]) {
        self.record_deltas_at(deltas, now_unix_secs());
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "velumd-traffic-stats-{label}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn make_delta(host: &str, policy: &str, is_direct: bool, tx: u64, rx: u64) -> FlowTrafficDelta {
        FlowTrafficDelta {
            target_host: host.to_owned(),
            leaf_policy: policy.to_owned(),
            rule_action: policy.to_owned(),
            process_name: Some(Arc::from("curl")),
            process_path: Some(Arc::from("/usr/bin/curl")),
            is_direct,
            tx_bytes: tx,
            rx_bytes: rx,
            requests: 1,
        }
    }

    #[test]
    fn tzif_v2_parser_and_civil_date_conversion() {
        // Synthesize a minimal TZif v2 payload with a single +08:00 (28800 s) offset.
        let mut buf = Vec::new();
        // v1 header (44 bytes): 0 transitions, 1 ttinfo, 4 charcnt ("CST\0").
        buf.extend_from_slice(b"TZif2");
        buf.extend_from_slice(&[0u8; 15]);
        buf.extend_from_slice(&0u32.to_be_bytes()); // isutcnt
        buf.extend_from_slice(&0u32.to_be_bytes()); // isstdcnt
        buf.extend_from_slice(&0u32.to_be_bytes()); // leapcnt
        buf.extend_from_slice(&0u32.to_be_bytes()); // timecnt
        buf.extend_from_slice(&1u32.to_be_bytes()); // typecnt
        buf.extend_from_slice(&4u32.to_be_bytes()); // charcnt
        // v1 body: 1 ttinfo (+28800, dst=0, idx=0) + "CST\0".
        buf.extend_from_slice(&28_800i32.to_be_bytes());
        buf.extend_from_slice(&[0u8, 0u8]);
        buf.extend_from_slice(b"CST\0");
        // v2 header (44 bytes): 1 transition at t=1_700_000_000 switching to +28800.
        buf.extend_from_slice(b"TZif2");
        buf.extend_from_slice(&[0u8; 15]);
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes()); // timecnt = 1
        buf.extend_from_slice(&2u32.to_be_bytes()); // typecnt = 2
        buf.extend_from_slice(&4u32.to_be_bytes()); // charcnt = 4
        // v2 body: transition time (8 bytes), type idx (1 byte), 2 ttinfos (12 bytes), abbrev (4).
        buf.extend_from_slice(&1_700_000_000i64.to_be_bytes());
        buf.push(1u8);
        buf.extend_from_slice(&0i32.to_be_bytes()); // type 0: UTC
        buf.extend_from_slice(&[0u8, 0u8]);
        buf.extend_from_slice(&28_800i32.to_be_bytes()); // type 1: +08:00
        buf.extend_from_slice(&[0u8, 0u8]);
        buf.extend_from_slice(b"CST\0");

        let tz = LocalTimeZone::parse_tzif(&buf).expect("parse v2 tzif");
        assert_eq!(tz.offset_secs(1_699_999_999), 0);
        assert_eq!(tz.offset_secs(1_700_000_000), 28_800);

        // 2026-04-12 20:00:00 UTC -> 2026-04-13 04:00:00 +08:00.
        let ts_utc: u64 = 1_776_024_000;
        assert_eq!(LocalTimeZone::utc().local_ymdh(ts_utc), (2026, 4, 12, 20));
        assert_eq!(tz.local_ymdh(ts_utc), (2026, 4, 13, 4));
    }

    #[test]
    fn day_and_month_rollover_and_persistence_round_trip() {
        let dir = make_temp_dir("rollover");
        let tz = LocalTimeZone::fixed_offset(0);

        // 2026-03-31 23:30:00 UTC.
        let mar_31: u64 = 1_774_999_800;
        let store = TrafficStatsStore::load_or_new_with_tz(&dir, tz.clone(), mar_31);
        store.record_deltas_at(
            &[make_delta("mar.example.com", "EdgeHK", false, 100, 400)],
            mar_31,
        );
        store.save_if_dirty().expect("save march");

        // Reload on 2026-04-01 01:00:00 UTC: March moves to last_month, today resets.
        let apr_01: u64 = 1_775_005_200;
        let reloaded = TrafficStatsStore::load_or_new_with_tz(&dir, tz, apr_01);
        reloaded.record_deltas_at(
            &[make_delta("apr.example.com", "DIRECT", true, 50, 75)],
            apr_01,
        );

        let today = reloaded.build_report_at(TrafficStatPeriod::Today, apr_01);
        assert_eq!(today.today_summary.label, "2026-04-01");
        assert_eq!(today.today_summary.direct_tx, 50);
        assert_eq!(today.today_summary.direct_rx, 75);
        assert_eq!(today.today_summary.proxy_tx, 0);
        assert_eq!(today.today_hourly[1].direct_tx, 50);
        assert_eq!(today.this_month_summary.label, "2026-04");
        assert_eq!(today.last_month_summary.label, "2026-03");
        assert_eq!(today.last_month_summary.proxy_tx, 100);
        assert_eq!(today.last_month_summary.proxy_rx, 400);

        let last = reloaded.build_report_at(TrafficStatPeriod::LastMonth, apr_01);
        assert_eq!(last.by_host.len(), 1);
        assert_eq!(last.by_host[0].name, "mar.example.com");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_cardinality_pruning_folds_evicted_tail_into_other() {
        let dir = make_temp_dir("prune");
        let tz = LocalTimeZone::utc();
        let ts: u64 = 1_776_024_000;
        let store = TrafficStatsStore::load_or_new_with_tz(&dir, tz, ts);

        // Insert 600 distinct hosts with ascending byte weights so pruning fires above 576.
        let mut batch = Vec::with_capacity(600);
        let mut total_tx = 0u64;
        let mut total_rx = 0u64;
        for i in 1u64..=600u64 {
            batch.push(make_delta(
                &format!("h{i:04}.example.com"),
                "EdgeHK",
                false,
                i,
                i * 2,
            ));
            total_tx += i;
            total_rx += i * 2;
        }
        store.record_deltas_at(&batch, ts);

        let report = store.build_report_at(TrafficStatPeriod::Today, ts);
        assert_eq!(report.today_summary.proxy_tx, total_tx);
        assert_eq!(report.today_summary.proxy_rx, total_rx);
        assert_eq!(report.by_host.len(), REPORT_TOP_N);
        let top_named = report
            .by_host
            .iter()
            .find(|row| row.name != OTHER_BUCKET_KEY)
            .expect("top named host");
        assert_eq!(top_named.name, "h0600.example.com");

        // Underlying map stays bounded at <= HOST_PRUNE_THRESHOLD (pruned at > 576 back to <= 512)
        // and preserves exact total bytes in "(other)".
        let guard = store.inner.lock().expect("lock");
        assert!(guard.data.today.by_host.len() <= HOST_PRUNE_THRESHOLD);
        assert!(guard.data.today.by_host.contains_key(OTHER_BUCKET_KEY));
        let map_tx: u64 = guard.data.today.by_host.values().map(|c| c.tx_bytes).sum();
        let map_rx: u64 = guard.data.today.by_host.values().map(|c| c.rx_bytes).sum();
        assert_eq!(map_tx, total_tx);
        assert_eq!(map_rx, total_rx);
        drop(guard);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
