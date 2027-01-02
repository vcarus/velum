//! Latency- and failure-aware `smart` policy group with `PreConnect` failover (V001, volto D170).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio::task::JoinSet;
use tracing::debug;
use velum_core_types::{
    BoxFuture, DialError, OutboundDialer, ProxyDatagram, ProxyStream, TargetAddr,
};

use crate::{GroupError, ProbeTarget, probe_tcp_http, probe_udp_dns_domain};

/// Maximum backoff ceiling between consecutive failed background half-open recovery probes (`5 m`).
const MAX_RECOVERY_PROBE_BACKOFF: Duration = Duration::from_secs(300);

/// Upper bound on per-attempt TCP dial timeout for unprobed candidates (`ewma_rtt_ms.is_none()`)
/// so cold-start failover across unreachable nodes does not stall `N * 4 s`.
const UNPROBED_DIAL_TIMEOUT_CAP: Duration = Duration::from_millis(1500);

/// Lower bound for a `policy-priority` scoring multiplier.
const MIN_PRIORITY_MULTIPLIER: f64 = 0.05;

/// Upper bound for a `policy-priority` scoring multiplier.
const MAX_PRIORITY_MULTIPLIER: f64 = 20.0;

fn sanitize_priority(mult: f64) -> f64 {
    if mult.is_finite() {
        mult.clamp(MIN_PRIORITY_MULTIPLIER, MAX_PRIORITY_MULTIPLIER)
    } else {
        1.0
    }
}

#[derive(Debug, Clone)]
struct RecoveryProbeConfig {
    target: ProbeTarget,
    timeout: Duration,
    stale_interval: Duration,
}

struct InFlightResetGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for InFlightResetGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Configuration knobs governing EWMA smoothing, incumbent stickiness, and failure backoff inside
/// [`SmartGroup`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SmartConfig {
    /// Exponential moving average smoothing factor in `(0.0, 1.0]`.
    pub ewma_alpha: f64,
    /// Hysteresis margin in milliseconds granted to the incumbent sticky member to suppress noise
    /// flapping between similarly fast outbounds.
    pub tolerance_ms: f64,
    /// Latency penalty in milliseconds added per consecutive failure.
    pub failure_penalty_ms: f64,
    /// Initial failure cooldown duration applied after the first failure; doubles per consecutive
    /// failure up to `max_cooldown`.
    pub base_cooldown: Duration,
    /// Upper bound on per-member exponential failure cooldown duration.
    pub max_cooldown: Duration,
    /// Baseline score in milliseconds assigned to members that have not yet recorded an RTT sample.
    pub unknown_rtt_ms: f64,
    /// Maximum pre-connect dial wait per candidate before penalizing the member and failing over
    /// to the next candidate (`4 s` default, well below outer fetch and client connect ceilings).
    pub per_attempt_dial_timeout: Duration,
}

impl Default for SmartConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.3,
            tolerance_ms: 100.0,
            failure_penalty_ms: 250.0,
            base_cooldown: Duration::from_secs(5),
            max_cooldown: Duration::from_secs(60),
            unknown_rtt_ms: 500.0,
            per_attempt_dial_timeout: Duration::from_secs(4),
        }
    }
}

impl SmartConfig {
    fn sanitized(mut self) -> Self {
        if !self.ewma_alpha.is_finite() || self.ewma_alpha <= 0.0 || self.ewma_alpha > 1.0 {
            self.ewma_alpha = 0.3;
        }
        if !self.tolerance_ms.is_finite() || self.tolerance_ms < 0.0 {
            self.tolerance_ms = 0.0;
        }
        if !self.failure_penalty_ms.is_finite() || self.failure_penalty_ms < 0.0 {
            self.failure_penalty_ms = 250.0;
        }
        if !self.unknown_rtt_ms.is_finite() || self.unknown_rtt_ms < 0.0 {
            self.unknown_rtt_ms = 500.0;
        }
        if self.max_cooldown < self.base_cooldown {
            self.max_cooldown = self.base_cooldown;
        }
        if self.per_attempt_dial_timeout < Duration::from_millis(20) {
            self.per_attempt_dial_timeout = Duration::from_millis(20);
        }
        self
    }
}

/// Maximum number of `SmartGroup` selection records retained in the shared decision ring (V009).
pub const MAX_SMART_DECISION_LOG: usize = 200;

/// Diagnostic record of a `SmartGroup` candidate selection on a successful TCP or UDP dial (V009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmartDecisionRecord {
    /// Selection timestamp in Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
    /// Name of the `SmartGroup` that made the decision.
    pub group: Arc<str>,
    /// Target host string of the dialed flow.
    pub target_host: String,
    /// Previous dialed incumbent policy name before this dial succeeded, if any.
    pub previous_policy: Option<Arc<str>>,
    /// Policy name that succeeded and became the active incumbent.
    pub chosen_policy: Arc<str>,
    /// Static reason tag (`"failover_cooldown"`, `"initial"`, `"avoided_deprioritized"`,
    /// `"faster_candidate"`, or `"sticky"`).
    pub reason: &'static str,
    /// Chosen member's updated EWMA RTT rounded to milliseconds, if available.
    pub chosen_ewma_ms: Option<u64>,
}

/// Snapshot of per-member health and latency telemetry exposed by [`SmartGroup`].
#[derive(Debug, Clone, PartialEq)]
pub struct MemberStats {
    /// Policy name of this member.
    pub name: Arc<str>,
    /// Exponentially weighted moving average round-trip time in milliseconds, if measured.
    pub ewma_rtt_ms: Option<f64>,
    /// Most recently observed round-trip time in milliseconds, if measured.
    pub last_rtt_ms: Option<u64>,
    /// Priority scoring multiplier configured via `policy-priority` (`1.0` default).
    pub priority_multiplier: f64,
    /// Effective ranking score combining EWMA RTT (or unknown baseline), failure penalty, and
    /// `priority_multiplier`.
    pub effective_score_ms: f64,
    /// Number of consecutive dial or probe failures since the last success.
    pub consecutive_failures: u32,
    /// `true` while the member is inside an active failure cooldown window.
    pub in_cooldown: bool,
    /// `true` when the operator has deprioritized this member via runtime policy avoidance (V009).
    pub avoided: bool,
    /// Total successful dials and probes recorded on this member.
    pub total_successes: u64,
    /// Total failed dials and probes recorded on this member.
    pub total_failures: u64,
}

#[derive(Debug, Clone)]
struct MemberTelemetry {
    ewma_rtt_ms: Option<f64>,
    last_rtt_ms: Option<u64>,
    priority_multiplier: f64,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    last_probe_at: Option<Instant>,
    reprobe_failures: u32,
    total_successes: u64,
    total_failures: u64,
}

impl Default for MemberTelemetry {
    fn default() -> Self {
        Self {
            ewma_rtt_ms: None,
            last_rtt_ms: None,
            priority_multiplier: 1.0,
            consecutive_failures: 0,
            cooldown_until: None,
            last_probe_at: None,
            reprobe_failures: 0,
            total_successes: 0,
            total_failures: 0,
        }
    }
}

impl MemberTelemetry {
    fn effective_score(&self, config: &SmartConfig) -> f64 {
        let base = self.ewma_rtt_ms.unwrap_or(config.unknown_rtt_ms);
        let penalty = f64::from(self.consecutive_failures) * config.failure_penalty_ms;
        (base + penalty) * self.priority_multiplier
    }

    fn is_cooling(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| until > now)
    }

    fn reprobe_backoff(&self, config: &SmartConfig) -> Duration {
        let shift = self.reprobe_failures.min(6);
        let factor = 1u32 << shift;
        config
            .base_cooldown
            .saturating_mul(factor)
            .min(MAX_RECOVERY_PROBE_BACKOFF)
    }

    fn is_eligible_for_reprobe(&self, now: Instant, config: &SmartConfig, stale: Duration) -> bool {
        if self.is_cooling(now) {
            return false;
        }
        let needs_probe = self.consecutive_failures > 0
            || self.ewma_rtt_ms.is_none()
            || self
                .last_probe_at
                .is_none_or(|t| now.saturating_duration_since(t) >= stale);
        if !needs_probe {
            return false;
        }
        match self.last_probe_at {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.reprobe_backoff(config),
        }
    }

    fn record_rtt(&mut self, rtt: Duration, alpha: f64) {
        let sample_ms = rtt.as_secs_f64() * 1000.0;
        let updated = match self.ewma_rtt_ms {
            Some(prev) => alpha * sample_ms + (1.0 - alpha) * prev,
            None => sample_ms,
        };
        self.ewma_rtt_ms = Some(updated);
        self.last_rtt_ms = Some(u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX));
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.reprobe_failures = 0;
        self.total_successes = self.total_successes.saturating_add(1);
    }

    fn record_udp_dial_success(&mut self) {
        // UDP socket/flow open is local (< 0.05 ms, zero network RTT); clear failures and count
        // success without decaying `ewma_rtt_ms` toward 0 ms.
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.reprobe_failures = 0;
        self.total_successes = self.total_successes.saturating_add(1);
    }

    fn record_probe_success(&mut self, rtt: Duration, now: Instant, alpha: f64) {
        self.record_rtt(rtt, alpha);
        self.last_probe_at = Some(now);
    }

    fn record_failure(&mut self, now: Instant, config: &SmartConfig) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.total_failures = self.total_failures.saturating_add(1);
        // Cap the exponent at 16 so bit shifts never overflow even under long failure streaks.
        let shift = self.consecutive_failures.saturating_sub(1).min(16);
        let multiplier = 1u32 << shift;
        let backoff = config
            .base_cooldown
            .saturating_mul(multiplier)
            .min(config.max_cooldown);
        self.cooldown_until = if backoff.is_zero() {
            None
        } else {
            Some(now + backoff)
        };
    }

    fn record_probe_failure(&mut self, now: Instant, config: &SmartConfig) {
        self.reprobe_failures = self.reprobe_failures.saturating_add(1);
        self.last_probe_at = Some(now);
        self.record_failure(now, config);
    }
}

/// Exported per-member telemetry snapshot preserved across `SmartGroup` hot reloads.
#[derive(Debug, Clone)]
pub struct SmartMemberState {
    /// Exponentially weighted moving average RTT in milliseconds, if measured.
    pub ewma_rtt_ms: Option<f64>,
    /// Most recently observed RTT in milliseconds, if measured.
    pub last_rtt_ms: Option<u64>,
    /// Configured `policy-priority` scoring multiplier.
    pub priority_multiplier: f64,
    /// Consecutive failures recorded since the last success.
    pub consecutive_failures: u32,
    /// Active failure cooldown deadline, if cooling down.
    pub cooldown_until: Option<Instant>,
    /// Timestamp of the last completed background or manual health probe.
    pub last_probe_at: Option<Instant>,
    /// Consecutive background recovery probe failures for exponential reprobe backoff.
    pub reprobe_failures: u32,
    /// Total successful dials and probes recorded.
    pub total_successes: u64,
    /// Total failed dials and probes recorded.
    pub total_failures: u64,
}

/// Exported incumbency and member telemetry snapshot of a [`SmartGroup`] used to preserve learned
/// EWMA scores and cooldowns across `PolicyRegistry` hot reloads (V001).
#[derive(Debug, Clone, Default)]
pub struct SmartGroupState {
    /// Sticky incumbent member name, if set.
    pub incumbent: Option<Arc<str>>,
    /// Saved member telemetry keyed by member policy name.
    pub members: HashMap<String, SmartMemberState>,
}

struct SmartState {
    incumbent: Option<Arc<str>>,
    last_dialed: Option<Arc<str>>,
    telemetry: HashMap<Arc<str>, MemberTelemetry>,
}

/// Latency- and failure-aware policy group that ranks candidates by EWMA score, applies
/// `tolerance_ms` hysteresis to the incumbent sticky member, and safely fails over across
/// [`DialError::PreConnect`] and [`DialError::Refused`] errors while replaying client early bytes
/// (V001, volto D170).
pub struct SmartGroup {
    name: Arc<str>,
    config: SmartConfig,
    members: Arc<ArcSwap<Vec<Arc<dyn OutboundDialer>>>>,
    state: Arc<Mutex<SmartState>>,
    avoided: Arc<RwLock<HashSet<String>>>,
    decisions: Arc<Mutex<VecDeque<SmartDecisionRecord>>>,
    recovery_probe: Option<RecoveryProbeConfig>,
    reprobe_in_flight: Arc<AtomicBool>,
}

impl SmartGroup {
    /// Creates a new `smart` group from non-empty `members` using `config`.
    pub fn new(
        name: impl Into<Arc<str>>,
        members: Vec<Arc<dyn OutboundDialer>>,
        config: SmartConfig,
    ) -> Result<Self, GroupError> {
        let name = name.into();
        if members.is_empty() {
            return Err(GroupError::EmptyGroup {
                group: name.to_string(),
            });
        }
        let incumbent = Some(Arc::from(members[0].name()));
        let mut telemetry = HashMap::with_capacity(members.len());
        for member in &members {
            telemetry.insert(Arc::from(member.name()), MemberTelemetry::default());
        }
        Ok(Self {
            name,
            config: config.sanitized(),
            members: Arc::new(ArcSwap::from_pointee(members)),
            state: Arc::new(Mutex::new(SmartState {
                incumbent,
                last_dialed: None,
                telemetry,
            })),
            avoided: Arc::new(RwLock::new(HashSet::new())),
            decisions: Arc::new(Mutex::new(VecDeque::new())),
            recovery_probe: None,
            reprobe_in_flight: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Attaches registry-shared avoided-policy and decision-log handles so runtime policy
    /// avoidance and decision inspection work uniformly across all `SmartGroup`s (V009).
    #[must_use]
    pub fn with_shared_avoid_and_decisions(
        mut self,
        avoided: Arc<RwLock<HashSet<String>>>,
        decisions: Arc<Mutex<VecDeque<SmartDecisionRecord>>>,
    ) -> Self {
        self.avoided = avoided;
        self.decisions = decisions;
        self
    }

    /// Configures per-member `policy-priority` scoring multipliers (clamped to `[0.05, 20.0]`).
    #[must_use]
    pub fn with_member_priorities(self, priorities: HashMap<String, f64>) -> Self {
        {
            let mut state = self.lock_state();
            for (name, tel) in &mut state.telemetry {
                if let Some(&mult) = priorities.get(name.as_ref()) {
                    tel.priority_multiplier = sanitize_priority(mult);
                }
            }
        }
        self
    }

    /// Enables traffic-driven single-flight half-open recovery and staleness probing without any
    /// idle background timers (V001).
    #[must_use]
    pub fn with_recovery_probe(
        mut self,
        target: ProbeTarget,
        timeout: Duration,
        stale_interval: Duration,
    ) -> Self {
        self.recovery_probe = Some(RecoveryProbeConfig {
            target,
            timeout: timeout.max(Duration::from_millis(50)),
            stale_interval,
        });
        self
    }

    /// Returns the sanitized configuration governing this group.
    #[must_use]
    pub const fn config(&self) -> SmartConfig {
        self.config
    }

    /// Returns the ordered list of member names in this group.
    #[must_use]
    pub fn members(&self) -> Vec<Arc<str>> {
        self.members
            .load()
            .iter()
            .map(|m| Arc::from(m.name()))
            .collect()
    }

    /// Returns a snapshot of member dialers in declaration order.
    #[must_use]
    pub fn member_dialers(&self) -> Vec<Arc<dyn OutboundDialer>> {
        self.members.load().as_ref().clone()
    }

    /// Returns the currently highest-ranked member name (honoring incumbent hysteresis).
    #[must_use]
    pub fn selected_name(&self) -> Arc<str> {
        let ranked = self.rank_candidates_at(Instant::now());
        ranked
            .first()
            .map(|m| Arc::from(m.name()))
            .unwrap_or_else(|| Arc::from(""))
    }

    /// Replaces the member list while preserving telemetry and incumbency for surviving member
    /// names.
    pub fn reload_members(
        &self,
        new_members: Vec<Arc<dyn OutboundDialer>>,
    ) -> Result<(), GroupError> {
        if new_members.is_empty() {
            return Err(GroupError::EmptyGroup {
                group: self.name.to_string(),
            });
        }
        let mut state = self.lock_state();
        let mut next_telemetry = HashMap::with_capacity(new_members.len());
        for member in &new_members {
            let key: Arc<str> = Arc::from(member.name());
            let entry = state.telemetry.remove(&key).unwrap_or_default();
            next_telemetry.insert(key, entry);
        }
        if !state
            .incumbent
            .as_ref()
            .is_some_and(|inc| next_telemetry.contains_key(inc))
        {
            state.incumbent = Some(Arc::from(new_members[0].name()));
        }
        state.telemetry = next_telemetry;
        drop(state);
        self.members.store(Arc::new(new_members));
        Ok(())
    }

    /// Exports current incumbency and per-member EWMA/cooldown telemetry so a rebuilt
    /// [`SmartGroup`] after a profile hot reload preserves learned scores for surviving members.
    #[must_use]
    pub fn export_state(&self) -> SmartGroupState {
        let state = self.lock_state();
        let members = state
            .telemetry
            .iter()
            .map(|(name, tel)| {
                (
                    name.to_string(),
                    SmartMemberState {
                        ewma_rtt_ms: tel.ewma_rtt_ms,
                        last_rtt_ms: tel.last_rtt_ms,
                        priority_multiplier: tel.priority_multiplier,
                        consecutive_failures: tel.consecutive_failures,
                        cooldown_until: tel.cooldown_until,
                        last_probe_at: tel.last_probe_at,
                        reprobe_failures: tel.reprobe_failures,
                        total_successes: tel.total_successes,
                        total_failures: tel.total_failures,
                    },
                )
            })
            .collect();
        SmartGroupState {
            incumbent: state.incumbent.clone(),
            members,
        }
    }

    /// Restores previously exported EWMA/cooldown telemetry and incumbency for surviving members.
    pub fn import_state(&self, saved: &SmartGroupState) {
        let mut state = self.lock_state();
        for (name, tel) in &mut state.telemetry {
            if let Some(prev) = saved.members.get(name.as_ref()) {
                tel.ewma_rtt_ms = prev.ewma_rtt_ms;
                tel.last_rtt_ms = prev.last_rtt_ms;
                tel.consecutive_failures = prev.consecutive_failures;
                tel.cooldown_until = prev.cooldown_until;
                tel.last_probe_at = prev.last_probe_at;
                tel.reprobe_failures = prev.reprobe_failures;
                tel.total_successes = prev.total_successes;
                tel.total_failures = prev.total_failures;
            }
        }
        if let Some(prev_inc) = &saved.incumbent
            && state.telemetry.contains_key(prev_inc)
        {
            state.incumbent = Some(Arc::clone(prev_inc));
        }
    }

    /// Records a measured handshake or probe RTT for `member_name` and clears any active failure
    /// streak or cooldown.
    pub fn record_probe_rtt(&self, member_name: &str, rtt: Duration) {
        let now = Instant::now();
        let mut state = self.lock_state();
        if let Some(entry) = state.telemetry.get_mut(member_name) {
            entry.record_probe_success(rtt, now, self.config.ewma_alpha);
        }
    }

    /// Records a failure on `member_name`, incrementing its failure penalty and applying
    /// exponential cooldown backoff.
    pub fn record_failure(&self, member_name: &str) {
        self.record_failure_at(member_name, Instant::now());
    }

    /// Returns a diagnostic snapshot of every member's current EWMA score, failure counters, and
    /// cooldown state in declaration order.
    #[must_use]
    pub fn stats(&self) -> Vec<MemberStats> {
        let now = Instant::now();
        let members = self.members.load();
        let avoided_set = self
            .avoided
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self.lock_state();
        members
            .iter()
            .map(|member| {
                let name: Arc<str> = Arc::from(member.name());
                let is_avoided = avoided_set.contains(name.as_ref());
                let tel = state.telemetry.get(&name);
                match tel {
                    Some(t) => MemberStats {
                        name,
                        ewma_rtt_ms: t.ewma_rtt_ms,
                        last_rtt_ms: t.last_rtt_ms,
                        priority_multiplier: t.priority_multiplier,
                        effective_score_ms: t.effective_score(&self.config),
                        consecutive_failures: t.consecutive_failures,
                        in_cooldown: t.is_cooling(now),
                        avoided: is_avoided,
                        total_successes: t.total_successes,
                        total_failures: t.total_failures,
                    },
                    None => MemberStats {
                        name,
                        ewma_rtt_ms: None,
                        last_rtt_ms: None,
                        priority_multiplier: 1.0,
                        effective_score_ms: self.config.unknown_rtt_ms,
                        consecutive_failures: 0,
                        in_cooldown: false,
                        avoided: is_avoided,
                        total_successes: 0,
                        total_failures: 0,
                    },
                }
            })
            .collect()
    }

    /// Returns the members ordered for the next dial attempt at `now`.
    ///
    /// Ranking uses three tiers (V009): Tier 1 holds healthy non-avoided members sorted by
    /// effective score (with `tolerance_ms` hysteresis keeping the sticky incumbent at index 0
    /// only when it is in Tier 1); Tier 2 holds healthy avoided members sorted by effective score;
    /// Tier 3 holds cooling members sorted by `(cooldown_until, effective_score, idx)` so traffic
    /// is never permanently blackholed.
    #[must_use]
    pub fn rank_candidates(&self) -> Vec<Arc<dyn OutboundDialer>> {
        self.rank_candidates_at(Instant::now())
    }

    pub(crate) fn rank_candidates_at(&self, now: Instant) -> Vec<Arc<dyn OutboundDialer>> {
        let members = self.members.load();
        let avoided_set = self
            .avoided
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = self.lock_state();

        let mut healthy: Vec<(usize, f64, Arc<dyn OutboundDialer>)> =
            Vec::with_capacity(members.len());
        let mut avoided_healthy: Vec<(usize, f64, Arc<dyn OutboundDialer>)> = Vec::new();
        let mut cooling: Vec<(usize, Instant, f64, Arc<dyn OutboundDialer>)> = Vec::new();

        for (idx, member) in members.iter().enumerate() {
            let tel = state.telemetry.get(member.name());
            let score = tel
                .map(|t| t.effective_score(&self.config))
                .unwrap_or(self.config.unknown_rtt_ms);
            if let Some(until) = tel.and_then(|t| t.cooldown_until).filter(|&u| u > now) {
                cooling.push((idx, until, score, Arc::clone(member)));
            } else if avoided_set.contains(member.name()) {
                avoided_healthy.push((idx, score, Arc::clone(member)));
            } else {
                healthy.push((idx, score, Arc::clone(member)));
            }
        }

        healthy.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        // Keep the incumbent at the front of Tier 1 healthy candidates when within `tolerance_ms`
        // of the best score; never pin an avoided incumbent ahead of non-avoided healthy members.
        if let Some(incumbent_name) = state.incumbent.as_deref()
            && let Some(best_score) = healthy.first().map(|item| item.1)
            && let Some(pos) = healthy
                .iter()
                .position(|item| item.2.name() == incumbent_name)
            && pos > 0
            && healthy[pos].1 <= best_score + self.config.tolerance_ms
        {
            let incumbent = healthy.remove(pos);
            healthy.insert(0, incumbent);
        }

        avoided_healthy.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        cooling.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.total_cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut ordered = Vec::with_capacity(members.len());
        ordered.extend(healthy.into_iter().map(|(_, _, m)| m));
        ordered.extend(avoided_healthy.into_iter().map(|(_, _, m)| m));
        ordered.extend(cooling.into_iter().map(|(_, _, _, m)| m));
        ordered
    }

    fn record_dial_success(
        &self,
        member_name: &str,
        rtt: Duration,
        target: &TargetAddr,
        attempt_idx: usize,
    ) {
        let (previous_incumbent, chosen_ewma_ms) = {
            let mut state = self.lock_state();
            let prev = state.last_dialed.clone();
            let ewma_ms = if let Some(entry) = state.telemetry.get_mut(member_name) {
                entry.record_rtt(rtt, self.config.ewma_alpha);
                entry.ewma_rtt_ms.and_then(f64_ms_to_u64)
            } else {
                None
            };
            let chosen_arc: Arc<str> = Arc::from(member_name);
            state.incumbent = Some(Arc::clone(&chosen_arc));
            state.last_dialed = Some(chosen_arc);
            (prev, ewma_ms)
        };
        self.append_decision_record(
            member_name,
            previous_incumbent,
            chosen_ewma_ms,
            target,
            attempt_idx,
        );
    }

    fn record_udp_dial_success(&self, member_name: &str, target: &TargetAddr, attempt_idx: usize) {
        let (previous_incumbent, chosen_ewma_ms) = {
            let mut state = self.lock_state();
            let prev = state.last_dialed.clone();
            let ewma_ms = if let Some(entry) = state.telemetry.get_mut(member_name) {
                entry.record_udp_dial_success();
                entry.ewma_rtt_ms.and_then(f64_ms_to_u64)
            } else {
                None
            };
            let chosen_arc: Arc<str> = Arc::from(member_name);
            state.incumbent = Some(Arc::clone(&chosen_arc));
            state.last_dialed = Some(chosen_arc);
            (prev, ewma_ms)
        };
        self.append_decision_record(
            member_name,
            previous_incumbent,
            chosen_ewma_ms,
            target,
            attempt_idx,
        );
    }

    fn append_decision_record(
        &self,
        member_name: &str,
        previous_incumbent: Option<Arc<str>>,
        chosen_ewma_ms: Option<u64>,
        target: &TargetAddr,
        attempt_idx: usize,
    ) {
        let prev_avoided = previous_incumbent.as_deref().is_some_and(|prev| {
            prev != member_name
                && self
                    .avoided
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(prev)
        });
        let reason = if attempt_idx > 0 {
            "failover_cooldown"
        } else if previous_incumbent.is_none() {
            "initial"
        } else if prev_avoided {
            "avoided_deprioritized"
        } else if previous_incumbent.as_deref() != Some(member_name) {
            "faster_candidate"
        } else {
            "sticky"
        };

        let target_host = match &target.host {
            velum_core_types::TargetHost::Domain(domain) => domain.to_string(),
            velum_core_types::TargetHost::Ip(ip) => ip.to_string(),
        };
        let record = SmartDecisionRecord {
            timestamp_unix_ms: now_unix_ms(),
            group: Arc::clone(&self.name),
            target_host,
            previous_policy: previous_incumbent,
            chosen_policy: Arc::from(member_name),
            reason,
            chosen_ewma_ms,
        };
        let mut log = self
            .decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while log.len() >= MAX_SMART_DECISION_LOG {
            log.pop_front();
        }
        log.push_back(record);
    }

    fn tcp_attempt_timeout(&self, member_name: &str) -> Duration {
        let unprobed = self
            .lock_state()
            .telemetry
            .get(member_name)
            .is_none_or(|t| t.ewma_rtt_ms.is_none());
        if unprobed {
            self.config
                .per_attempt_dial_timeout
                .min(UNPROBED_DIAL_TIMEOUT_CAP)
        } else {
            self.config.per_attempt_dial_timeout
        }
    }

    #[cfg(test)]
    pub(crate) fn set_incumbent_for_test(&self, member_name: &str) {
        let mut state = self.lock_state();
        state.incumbent = Some(Arc::from(member_name));
    }

    pub(crate) fn record_failure_at(&self, member_name: &str, now: Instant) {
        let mut state = self.lock_state();
        if let Some(entry) = state.telemetry.get_mut(member_name) {
            entry.record_failure(now, &self.config);
        }
    }

    fn maybe_trigger_recovery_probe(&self) {
        let Some(probe_cfg) = self.recovery_probe.as_ref() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let now = Instant::now();
        let members = self.members.load();
        let to_probe: Vec<Arc<dyn OutboundDialer>> = {
            let state = self.lock_state();
            let mut list: Vec<Arc<dyn OutboundDialer>> = Vec::new();
            for m in members.iter() {
                if let Some(tel) = state.telemetry.get(m.name())
                    && tel.is_eligible_for_reprobe(now, &self.config, probe_cfg.stale_interval)
                {
                    list.push(Arc::clone(m));
                }
            }
            if list.is_empty() {
                return;
            }
            // Include the incumbent if its probe sample is stale so rankings stay balanced.
            if let Some(inc) = state.incumbent.as_deref()
                && !list.iter().any(|m| m.name() == inc)
                && let Some(tel) = state.telemetry.get(inc)
                && tel
                    .last_probe_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= probe_cfg.stale_interval)
                && let Some(inc_dialer) = members.iter().find(|m| m.name() == inc)
            {
                list.push(Arc::clone(inc_dialer));
            }
            list
        };

        if self
            .reprobe_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let guard = InFlightResetGuard {
            flag: Arc::clone(&self.reprobe_in_flight),
        };
        let state_arc = Arc::clone(&self.state);
        let config = self.config;
        let group_name = Arc::clone(&self.name);
        let target = probe_cfg.target.clone();
        let timeout = probe_cfg.timeout;

        handle.spawn(async move {
            let _reset_guard = guard;
            let mut join_set = JoinSet::new();
            for dialer in to_probe {
                let probe_target = target.clone();
                join_set.spawn(async move {
                    let member_name: Arc<str> = Arc::from(dialer.name());
                    let res = match &probe_target {
                        ProbeTarget::TcpHttp { url } => {
                            probe_tcp_http(dialer.as_ref(), url, timeout).await
                        }
                        ProbeTarget::UdpDns {
                            target,
                            query_domain,
                        } => {
                            probe_udp_dns_domain(
                                dialer.as_ref(),
                                target,
                                query_domain.as_deref(),
                                timeout,
                            )
                            .await
                        }
                    };
                    (member_name, res)
                });
            }

            while let Some(joined) = join_set.join_next().await {
                let Ok((member_name, outcome)) = joined else {
                    continue;
                };
                let finished_at = Instant::now();
                let mut state = state_arc
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let Some(entry) = state.telemetry.get_mut(member_name.as_ref()) else {
                    continue;
                };
                match outcome {
                    Ok(rtt) => {
                        entry.record_probe_success(rtt, finished_at, config.ewma_alpha);
                        debug!(
                            group = %group_name,
                            member = %member_name,
                            rtt_ms = rtt.as_millis(),
                            "smart group half-open recovery probe succeeded"
                        );
                    }
                    Err(err) => {
                        entry.record_probe_failure(finished_at, &config);
                        debug!(
                            group = %group_name,
                            member = %member_name,
                            error = %err,
                            "smart group half-open recovery probe failed; backing off"
                        );
                    }
                }
            }
        });
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, SmartState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl OutboundDialer for SmartGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            self.maybe_trigger_recovery_probe();
            let candidates = self.rank_candidates();
            let mut last_err = None;

            for (attempt_idx, member) in candidates.into_iter().enumerate() {
                let start = Instant::now();
                let attempt_timeout = self.tcp_attempt_timeout(member.name());
                let dial_outcome =
                    match tokio::time::timeout(attempt_timeout, member.dial_tcp(target, early))
                        .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(DialError::PreConnect(format!(
                            "smart group '{}' dial via '{}' timed out after {} ms",
                            self.name,
                            member.name(),
                            attempt_timeout.as_millis()
                        ))),
                    };
                match dial_outcome {
                    Ok(stream) => {
                        self.record_dial_success(
                            member.name(),
                            start.elapsed(),
                            target,
                            attempt_idx,
                        );
                        return Ok(stream);
                    }
                    Err(err) if err.is_failover_safe() => {
                        // Zero target bytes were delivered (V001, volto D170); penalize this member
                        // and replay the exact `early` first-flight slice on the next candidate.
                        self.record_failure(member.name());
                        debug!(
                            group = %self.name,
                            member = %member.name(),
                            target = %target,
                            error = %err,
                            "smart group failover on pre-connect TCP error"
                        );
                        last_err = Some(err);
                    }
                    Err(err) => {
                        // Post-connect failure: target bytes may already have been delivered, so
                        // stop immediately rather than duplicating a non-idempotent TCP write.
                        self.record_failure(member.name());
                        debug!(
                            group = %self.name,
                            member = %member.name(),
                            target = %target,
                            error = %err,
                            "smart group halting failover on post-connect TCP error"
                        );
                        return Err(err);
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                DialError::PreConnect(format!("smart group '{}' has no members", self.name))
            }))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            self.maybe_trigger_recovery_probe();
            let candidates = self.rank_candidates();
            let mut last_err = None;

            for (attempt_idx, member) in candidates.into_iter().enumerate() {
                let dial_outcome = match tokio::time::timeout(
                    self.config.per_attempt_dial_timeout,
                    member.dial_udp(target),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(DialError::PreConnect(format!(
                        "smart group '{}' UDP dial via '{}' timed out after {} ms",
                        self.name,
                        member.name(),
                        self.config.per_attempt_dial_timeout.as_millis()
                    ))),
                };
                match dial_outcome {
                    Ok(datagram) => {
                        self.record_udp_dial_success(member.name(), target, attempt_idx);
                        return Ok(datagram);
                    }
                    Err(err) if err.is_failover_safe() => {
                        self.record_failure(member.name());
                        debug!(
                            group = %self.name,
                            member = %member.name(),
                            target = %target,
                            error = %err,
                            "smart group failover on pre-connect UDP error"
                        );
                        last_err = Some(err);
                    }
                    Err(err) => {
                        self.record_failure(member.name());
                        return Err(err);
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                DialError::PreConnect(format!("smart group '{}' has no members", self.name))
            }))
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn f64_ms_to_u64(ms: f64) -> Option<u64> {
    if !ms.is_finite() || ms < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(ms.round() / 1000.0)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}
