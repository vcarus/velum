//! DAG policy registry, cycle detection, concurrent group probing, and control-plane snapshots
//! (V001).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;
use velum_core_types::{OutboundDialer, TargetAddr};

/// Maximum number of concurrent member probes spawned by [`PolicyRegistry::probe_group`] so
/// large groups do not self-congest local sockets.
const MAX_CONCURRENT_GROUP_PROBES: usize = 16;

use crate::{
    GroupError, GroupKind, MAX_SMART_DECISION_LOG, SelectGroup, SmartConfig, SmartDecisionRecord,
    SmartGroup, SmartGroupState, probe_tcp_http, probe_udp_dns_domain,
};

/// Callback computing a `smart` priority multiplier for a flattened member name (including members
/// pulled in via `include-other-group`).
pub type PriorityMultiplierFn = Arc<dyn Fn(&str) -> f64 + Send + Sync>;

/// Declarative specification for constructing a `select` or `smart` policy group inside
/// [`PolicyRegistry`].
#[derive(Clone)]
pub struct GroupSpec {
    /// Policy group name referenced by rules and parent groups.
    pub name: String,
    /// Selection mode (`Select` or `Smart`).
    pub kind: GroupKind,
    /// Direct member names (leaf outbounds or other policy groups).
    pub members: Vec<String>,
    /// Other policy groups whose resolved member lists are flattened into this group (Surge
    /// `include-other-group`).
    pub include_other_groups: Vec<String>,
    /// Optional scoring configuration when `kind == GroupKind::Smart`.
    pub smart_config: Option<SmartConfig>,
    /// Optional per-member `policy-priority` scoring multipliers (`member_name -> factor`).
    pub member_priorities: HashMap<String, f64>,
    /// Optional dynamic `policy-priority` multiplier resolver evaluated AFTER flattening
    /// `include_other_groups` so included group members inherit `policy-priority` rules.
    pub priority_resolver: Option<PriorityMultiplierFn>,
    /// Optional traffic-driven half-open recovery probe `(target, timeout, stale_interval)` for
    /// `SmartGroup`.
    pub recovery_probe: Option<(ProbeTarget, Duration, Duration)>,
    /// Whether the group should be hidden in compact UI policy menus.
    pub hidden: bool,
    /// Optional default HTTP/HTTPS probe URL configured on this group.
    pub test_url: Option<String>,
    /// Optional default UDP DNS probe target configured on this group.
    pub test_udp: Option<TargetAddr>,
    /// Optional custom DNS query domain for `test_udp` (`domain@server` syntax).
    pub test_udp_domain: Option<String>,
}

impl std::fmt::Debug for GroupSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSpec")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("members", &self.members)
            .field("include_other_groups", &self.include_other_groups)
            .field("smart_config", &self.smart_config)
            .field("member_priorities", &self.member_priorities)
            .field("has_priority_resolver", &self.priority_resolver.is_some())
            .field("recovery_probe", &self.recovery_probe)
            .field("hidden", &self.hidden)
            .field("test_url", &self.test_url)
            .field("test_udp", &self.test_udp)
            .field("test_udp_domain", &self.test_udp_domain)
            .finish()
    }
}

/// Registered policy entry stored inside [`PolicyRegistry`].
#[derive(Clone)]
pub enum PolicyNode {
    /// Leaf outbound dialer (`DIRECT`, `REJECT`, `bauta`, `masque`, Shadowsocks, etc.).
    Leaf(Arc<dyn OutboundDialer>),
    /// Operator-controlled `select` policy group.
    Select(Arc<SelectGroup>),
    /// Telemetry-driven `smart` policy group.
    Smart(Arc<SmartGroup>),
}

impl PolicyNode {
    /// Returns this node as a trait object [`OutboundDialer`].
    #[must_use]
    pub fn as_dialer(&self) -> Arc<dyn OutboundDialer> {
        match self {
            Self::Leaf(d) => Arc::clone(d),
            Self::Select(g) => {
                let cloned = Arc::clone(g);
                let dialer: Arc<dyn OutboundDialer> = cloned;
                dialer
            }
            Self::Smart(g) => {
                let cloned = Arc::clone(g);
                let dialer: Arc<dyn OutboundDialer> = cloned;
                dialer
            }
        }
    }
}

/// Health probe endpoint used by [`PolicyRegistry::probe_group`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeTarget {
    /// TCP HTTP/HTTPS latency probe against `url`.
    TcpHttp {
        /// `http://` or `https://` endpoint URL.
        url: String,
    },
    /// UDP DNS `A` query probe against `target`.
    UdpDns {
        /// DNS server IP or domain and port (typically port 53).
        target: TargetAddr,
        /// Optional custom DNS query domain (`domain@server`; defaults to `example.com`).
        query_domain: Option<String>,
    },
}

/// Outcome of probing one group member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberProbeOutcome {
    /// Name of the probed member.
    pub member: Arc<str>,
    /// Measured round-trip latency in milliseconds when the probe succeeded.
    pub rtt_ms: Option<u64>,
    /// Human-readable error message when the probe failed.
    pub error: Option<String>,
}

/// Aggregated result of concurrently probing every member of a policy group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupProbeReport {
    /// Name of the probed policy group.
    pub group: Arc<str>,
    /// Per-member probe outcomes in the group's declaration order.
    pub results: Vec<MemberProbeOutcome>,
}

/// Per-member latency and scoring snapshot exported for `velum-control` and UI dashboards (V001).
#[derive(Debug, Clone, PartialEq)]
pub struct MemberScoreSnapshot {
    /// Member policy name.
    pub name: Arc<str>,
    /// Smoothed EWMA RTT in milliseconds for `smart` groups, when available.
    pub ewma_rtt_ms: Option<f64>,
    /// Most recent measured RTT in milliseconds from either probing or live dials.
    pub last_rtt_ms: Option<u64>,
    /// Effective ranking score in milliseconds for `smart` groups.
    pub effective_score_ms: Option<f64>,
    /// Consecutive failures recorded since the last success.
    pub consecutive_failures: u32,
    /// `true` when the member is currently inside a failure cooldown window.
    pub in_cooldown: bool,
    /// `true` when the member is currently deprioritized via runtime policy avoidance (V009).
    pub avoided: bool,
    /// Total successful dials and probes recorded.
    pub total_successes: u64,
    /// Total failed dials and probes recorded.
    pub total_failures: u64,
}

/// Typed policy-group status snapshot exported for `velum-control` and UI dashboards (V001).
#[derive(Debug, Clone, PartialEq)]
pub struct GroupSnapshot {
    /// Policy group name.
    pub name: Arc<str>,
    /// Group mode (`Select` or `Smart`).
    pub kind: GroupKind,
    /// Whether this group is marked hidden in the profile.
    pub hidden: bool,
    /// Currently active or highest-ranked member name.
    pub selected: Arc<str>,
    /// Member telemetry snapshots in declaration order.
    pub members: Vec<MemberScoreSnapshot>,
}

struct GroupMeta {
    kind: GroupKind,
    hidden: bool,
    test_url: Option<String>,
    test_udp: Option<TargetAddr>,
    test_udp_domain: Option<String>,
}

/// Resolved acyclic graph of leaf outbounds, `SelectGroup`s, and `SmartGroup`s (V001).
pub struct PolicyRegistry {
    nodes: HashMap<String, PolicyNode>,
    group_order: Vec<String>,
    group_meta: HashMap<String, GroupMeta>,
    /// Latest manual probe latencies `(group, member) -> rtt_ms` so `SelectGroup` snapshots expose
    /// measured RTT badges alongside `SmartGroup` EWMA telemetry.
    probe_latencies: RwLock<HashMap<(String, String), Option<u64>>>,
    /// Shared runtime set of avoided policy names deprioritized to Tier 2 in `SmartGroup`s (V009).
    avoided: Arc<RwLock<HashSet<String>>>,
    /// Shared bounded ring of recent `SmartGroup` selection decisions across all groups (V009).
    decisions: Arc<Mutex<VecDeque<SmartDecisionRecord>>>,
}

impl PolicyRegistry {
    /// Builds a validated DAG of leaf outbounds and policy groups, detecting cycles across nested
    /// group members and `include-other-group` expansions before instantiating any group.
    pub fn build(
        leaves: Vec<Arc<dyn OutboundDialer>>,
        specs: Vec<GroupSpec>,
        persisted_selections: &BTreeMap<String, String>,
    ) -> Result<Self, GroupError> {
        let mut nodes: HashMap<String, PolicyNode> =
            HashMap::with_capacity(leaves.len() + specs.len());
        for leaf in leaves {
            let name = leaf.name().to_owned();
            if nodes.contains_key(&name) {
                return Err(GroupError::DuplicatePolicy(name));
            }
            nodes.insert(name, PolicyNode::Leaf(leaf));
        }

        let mut spec_map: HashMap<&str, &GroupSpec> = HashMap::with_capacity(specs.len());
        let mut group_order = Vec::with_capacity(specs.len());
        for spec in &specs {
            if nodes.contains_key(&spec.name) || spec_map.contains_key(spec.name.as_str()) {
                return Err(GroupError::DuplicatePolicy(spec.name.clone()));
            }
            spec_map.insert(spec.name.as_str(), spec);
            group_order.push(spec.name.clone());
        }

        // Validate every referenced leaf/group exists before running cycle detection.
        for spec in &specs {
            for inc in &spec.include_other_groups {
                if !spec_map.contains_key(inc.as_str()) {
                    return Err(GroupError::UnknownPolicy(inc.clone()));
                }
            }
            for member in &spec.members {
                if !nodes.contains_key(member) && !spec_map.contains_key(member.as_str()) {
                    return Err(GroupError::UnknownPolicy(member.clone()));
                }
            }
        }

        // Topological sort with 3-color DFS detects cycles across both direct members and
        // `include-other-group` edges.
        let topo_order = topological_sort_groups(&specs, &spec_map)?;

        // Track expanded member name lists for groups so parent `include-other-group` clauses can
        // flatten referenced groups in topological order without recursion.
        let mut expanded_members: HashMap<String, Vec<String>> =
            HashMap::with_capacity(specs.len());
        let mut group_meta: HashMap<String, GroupMeta> = HashMap::with_capacity(specs.len());
        let avoided = Arc::new(RwLock::new(HashSet::new()));
        let decisions = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_SMART_DECISION_LOG)));

        for group_name in topo_order {
            let spec = spec_map[group_name.as_str()];
            let mut seen = HashSet::new();
            let mut member_names = Vec::new();

            for member in &spec.members {
                if seen.insert(member.clone()) {
                    member_names.push(member.clone());
                }
            }
            for inc in &spec.include_other_groups {
                if let Some(inc_members) = expanded_members.get(inc) {
                    for member in inc_members {
                        if seen.insert(member.clone()) {
                            member_names.push(member.clone());
                        }
                    }
                }
            }

            let mut dialers = Vec::with_capacity(member_names.len());
            for member_name in &member_names {
                let node = nodes
                    .get(member_name)
                    .ok_or_else(|| GroupError::UnknownPolicy(member_name.clone()))?;
                dialers.push(node.as_dialer());
            }

            let node = match spec.kind {
                GroupKind::Select => {
                    let preferred = persisted_selections.get(&spec.name).map(String::as_str);
                    let group = SelectGroup::new(spec.name.as_str(), dialers, preferred)?;
                    PolicyNode::Select(Arc::new(group))
                }
                GroupKind::Smart => {
                    let cfg = spec.smart_config.unwrap_or_default();
                    let mut group = SmartGroup::new(spec.name.as_str(), dialers, cfg)?
                        .with_shared_avoid_and_decisions(
                            Arc::clone(&avoided),
                            Arc::clone(&decisions),
                        );
                    let mut merged_priorities = spec.member_priorities.clone();
                    if let Some(resolver) = &spec.priority_resolver {
                        for m in &member_names {
                            let mult = resolver(m);
                            if (mult - 1.0).abs() > f64::EPSILON {
                                merged_priorities.entry(m.clone()).or_insert(mult);
                            }
                        }
                    }
                    if !merged_priorities.is_empty() {
                        group = group.with_member_priorities(merged_priorities);
                    }
                    if let Some((ref target, timeout, stale_interval)) = spec.recovery_probe {
                        group = group.with_recovery_probe(target.clone(), timeout, stale_interval);
                    }
                    PolicyNode::Smart(Arc::new(group))
                }
            };

            nodes.insert(spec.name.clone(), node);
            expanded_members.insert(spec.name.clone(), member_names);
            group_meta.insert(
                spec.name.clone(),
                GroupMeta {
                    kind: spec.kind,
                    hidden: spec.hidden,
                    test_url: spec.test_url.clone(),
                    test_udp: spec.test_udp.clone(),
                    test_udp_domain: spec.test_udp_domain.clone(),
                },
            );
        }

        Ok(Self {
            nodes,
            group_order,
            group_meta,
            probe_latencies: RwLock::new(HashMap::new()),
            avoided,
            decisions,
        })
    }

    /// Resolves any leaf policy or group by name as an [`OutboundDialer`].
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn OutboundDialer>> {
        self.nodes.get(name).map(PolicyNode::as_dialer)
    }

    /// Returns the raw [`PolicyNode`] registered under `name`.
    #[must_use]
    pub fn get_node(&self, name: &str) -> Option<&PolicyNode> {
        self.nodes.get(name)
    }

    /// Returns a handle to a `select` group if `name` refers to one.
    #[must_use]
    pub fn get_select(&self, name: &str) -> Option<Arc<SelectGroup>> {
        match self.nodes.get(name) {
            Some(PolicyNode::Select(group)) => Some(Arc::clone(group)),
            _ => None,
        }
    }

    /// Returns a handle to a `smart` group if `name` refers to one.
    #[must_use]
    pub fn get_smart(&self, name: &str) -> Option<Arc<SmartGroup>> {
        match self.nodes.get(name) {
            Some(PolicyNode::Smart(group)) => Some(Arc::clone(group)),
            _ => None,
        }
    }

    /// Switches the active member of `select` group `group_name`.
    pub fn select_member(&self, group_name: &str, member_name: &str) -> Result<(), GroupError> {
        let group = self
            .get_select(group_name)
            .ok_or_else(|| GroupError::UnknownPolicy(group_name.to_owned()))?;
        group.select(member_name)
    }

    /// Collects the active selection of every `select` group for atomic persistence.
    #[must_use]
    pub fn current_selections(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for name in &self.group_order {
            if let Some(PolicyNode::Select(group)) = self.nodes.get(name) {
                out.insert(name.clone(), group.selected_name().to_string());
            }
        }
        out
    }

    /// Exports EWMA RTT, failure counts, cooldown deadlines, and incumbency for every `smart`
    /// group so profile hot reloads preserve learned scores across surviving members (V001).
    #[must_use]
    pub fn export_smart_states(&self) -> HashMap<String, SmartGroupState> {
        let mut out = HashMap::new();
        for name in &self.group_order {
            if let Some(PolicyNode::Smart(group)) = self.nodes.get(name) {
                out.insert(name.clone(), group.export_state());
            }
        }
        out
    }

    /// Restores previously exported `smart` group telemetry onto surviving `(group, member)` pairs.
    pub fn import_smart_states(&self, states: &HashMap<String, SmartGroupState>) {
        for (name, saved) in states {
            if let Some(PolicyNode::Smart(group)) = self.nodes.get(name) {
                group.import_state(saved);
            }
        }
    }

    /// Marks or unmarks `policy` as avoided in `SmartGroup` 3-tier ranking and returns the sorted
    /// list of currently avoided policy names (V009).
    pub fn set_policy_avoided(&self, policy: &str, avoided: bool) -> Vec<String> {
        let mut set = self
            .avoided
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if avoided {
            set.insert(policy.to_owned());
        } else {
            set.remove(policy);
        }
        let mut out: Vec<String> = set.iter().cloned().collect();
        out.sort();
        out
    }

    /// Clears all avoided policies and returns the resulting empty sorted list (V009).
    pub fn clear_avoided_policies(&self) -> Vec<String> {
        self.avoided
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        Vec::new()
    }

    /// Returns the sorted list of currently avoided policy names (V009).
    #[must_use]
    pub fn avoided_policies(&self) -> Vec<String> {
        let set = self
            .avoided
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<String> = set.iter().cloned().collect();
        out.sort();
        out
    }

    /// Returns `true` when `policy` is currently marked as avoided (V009).
    #[must_use]
    pub fn is_policy_avoided(&self, policy: &str) -> bool {
        self.avoided
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(policy)
    }

    /// Imports avoided policy names (typically preserved across profile hot reloads, V009).
    pub fn import_avoided_policies(&self, policies: &[String]) {
        let mut set = self
            .avoided
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.clear();
        for name in policies {
            set.insert(name.clone());
        }
    }

    /// Returns up to `limit` most recent `SmartGroup` decisions ordered newest-first, optionally
    /// filtered to a single `group` name (V009).
    #[must_use]
    pub fn recent_smart_decisions(
        &self,
        group: Option<&str>,
        limit: usize,
    ) -> Vec<SmartDecisionRecord> {
        let log = self
            .decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.iter()
            .rev()
            .filter(|rec| group.is_none_or(|g| rec.group.as_ref() == g))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Returns the current number of entries stored in the shared `SmartGroup` decision ring
    /// (V009).
    #[must_use]
    pub fn smart_decision_count(&self) -> usize {
        self.decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Exports all stored `SmartGroup` decision records in oldest-to-newest order for reload
    /// preservation (V009).
    #[must_use]
    pub fn export_smart_decisions(&self) -> Vec<SmartDecisionRecord> {
        self.decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Imports previously exported oldest-to-newest `SmartGroup` decision records, truncating from
    /// the oldest end if `records.len() > MAX_SMART_DECISION_LOG` (V009).
    pub fn import_smart_decisions(&self, records: Vec<SmartDecisionRecord>) {
        let mut log = self
            .decisions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.clear();
        let skip = records.len().saturating_sub(MAX_SMART_DECISION_LOG);
        log.extend(records.into_iter().skip(skip));
    }

    /// Fans out concurrent health probes across every member of `group_name`, feeding measured RTTs
    /// or failures back into `SmartGroup` EWMA telemetry and caching latest latencies for
    /// [`Self::group_snapshot`].
    pub async fn probe_group(
        &self,
        group_name: &str,
        target: &ProbeTarget,
        timeout: Duration,
    ) -> Result<GroupProbeReport, GroupError> {
        let (dialers, smart_opt) = match self.nodes.get(group_name) {
            Some(PolicyNode::Select(group)) => (group.member_dialers(), None),
            Some(PolicyNode::Smart(group)) => (group.member_dialers(), Some(Arc::clone(group))),
            _ => return Err(GroupError::UnknownPolicy(group_name.to_owned())),
        };

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_GROUP_PROBES));
        let mut join_set = JoinSet::new();
        for (idx, dialer) in dialers.into_iter().enumerate() {
            let probe_target = target.clone();
            let semaphore = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let _permit = semaphore.acquire_owned().await.ok();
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
                (idx, member_name, res)
            });
        }

        let mut indexed = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok((idx, member_name, outcome)) = joined {
                let (rtt_ms, error) = match outcome {
                    Ok(dur) => {
                        if let Some(smart) = &smart_opt {
                            smart.record_probe_rtt(&member_name, dur);
                        }
                        let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
                        (Some(ms), None)
                    }
                    Err(err) => {
                        if let Some(smart) = &smart_opt {
                            smart.record_failure(&member_name);
                        }
                        (None, Some(err.to_string()))
                    }
                };
                {
                    let mut cache = self
                        .probe_latencies
                        .write()
                        .unwrap_or_else(|p| p.into_inner());
                    cache.insert((group_name.to_owned(), member_name.to_string()), rtt_ms);
                }
                debug!(
                    group = %group_name,
                    member = %member_name,
                    rtt_ms = ?rtt_ms,
                    error = ?error,
                    "policy group member probe completed"
                );
                indexed.push((
                    idx,
                    MemberProbeOutcome {
                        member: member_name,
                        rtt_ms,
                        error,
                    },
                ));
            }
        }

        indexed.sort_by_key(|(idx, _)| *idx);
        Ok(GroupProbeReport {
            group: Arc::from(group_name),
            results: indexed.into_iter().map(|(_, outcome)| outcome).collect(),
        })
    }

    /// Returns the configured TCP HTTP/HTTPS probe URL for `group`, if specified.
    #[must_use]
    pub fn group_test_url(&self, group: &str) -> Option<&str> {
        self.group_meta.get(group)?.test_url.as_deref()
    }

    /// Returns the configured UDP DNS probe target and optional query domain for `group`, if
    /// specified.
    #[must_use]
    pub fn group_test_udp(&self, group: &str) -> Option<(&TargetAddr, Option<&str>)> {
        let meta = self.group_meta.get(group)?;
        let target = meta.test_udp.as_ref()?;
        Some((target, meta.test_udp_domain.as_deref()))
    }

    /// Returns the default configured [`ProbeTarget`] for `group_name`, if either `test_url` or
    /// `test_udp` was specified in its [`GroupSpec`].
    #[must_use]
    pub fn default_probe_target(&self, group_name: &str) -> Option<ProbeTarget> {
        let meta = self.group_meta.get(group_name)?;
        if let Some(url) = &meta.test_url {
            return Some(ProbeTarget::TcpHttp { url: url.clone() });
        }
        meta.test_udp.as_ref().map(|target| ProbeTarget::UdpDns {
            target: target.clone(),
            query_domain: meta.test_udp_domain.clone(),
        })
    }

    /// Exports a typed status snapshot for `group_name` suitable for `velum-control` RPC responses.
    #[must_use]
    pub fn group_snapshot(&self, group_name: &str) -> Option<GroupSnapshot> {
        let meta = self.group_meta.get(group_name)?;
        let node = self.nodes.get(group_name)?;
        let cache = self
            .probe_latencies
            .read()
            .unwrap_or_else(|p| p.into_inner());

        match node {
            PolicyNode::Select(group) => {
                let avoided_set = self
                    .avoided
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let members = group
                    .members()
                    .into_iter()
                    .map(|member| {
                        let last_rtt_ms = cache
                            .get(&(group_name.to_owned(), member.to_string()))
                            .copied()
                            .flatten();
                        let avoided = avoided_set.contains(member.as_ref());
                        MemberScoreSnapshot {
                            name: member,
                            ewma_rtt_ms: None,
                            last_rtt_ms,
                            effective_score_ms: None,
                            consecutive_failures: 0,
                            in_cooldown: false,
                            avoided,
                            total_successes: 0,
                            total_failures: 0,
                        }
                    })
                    .collect();
                Some(GroupSnapshot {
                    name: Arc::from(group_name),
                    kind: meta.kind,
                    hidden: meta.hidden,
                    selected: group.selected_name(),
                    members,
                })
            }
            PolicyNode::Smart(group) => {
                let members = group
                    .stats()
                    .into_iter()
                    .map(|stat| MemberScoreSnapshot {
                        name: stat.name,
                        ewma_rtt_ms: stat.ewma_rtt_ms,
                        last_rtt_ms: stat.last_rtt_ms,
                        effective_score_ms: Some(stat.effective_score_ms),
                        consecutive_failures: stat.consecutive_failures,
                        in_cooldown: stat.in_cooldown,
                        avoided: stat.avoided,
                        total_successes: stat.total_successes,
                        total_failures: stat.total_failures,
                    })
                    .collect();
                Some(GroupSnapshot {
                    name: Arc::from(group_name),
                    kind: meta.kind,
                    hidden: meta.hidden,
                    selected: group.selected_name(),
                    members,
                })
            }
            PolicyNode::Leaf(_) => None,
        }
    }

    /// Exports typed snapshots for all registered policy groups in declaration order.
    #[must_use]
    pub fn all_group_snapshots(&self) -> Vec<GroupSnapshot> {
        self.group_order
            .iter()
            .filter_map(|name| self.group_snapshot(name))
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitColor {
    Visiting,
    Visited,
}

fn topological_sort_groups(
    specs: &[GroupSpec],
    spec_map: &HashMap<&str, &GroupSpec>,
) -> Result<Vec<String>, GroupError> {
    let mut colors: HashMap<&str, VisitColor> = HashMap::with_capacity(specs.len());
    let mut stack: Vec<String> = Vec::new();
    let mut order: Vec<String> = Vec::with_capacity(specs.len());

    fn dfs<'a>(
        name: &'a str,
        spec_map: &HashMap<&'a str, &'a GroupSpec>,
        colors: &mut HashMap<&'a str, VisitColor>,
        stack: &mut Vec<String>,
        order: &mut Vec<String>,
    ) -> Result<(), GroupError> {
        if let Some(&color) = colors.get(name) {
            if color == VisitColor::Visited {
                return Ok(());
            }
            let cycle_start = stack.iter().position(|item| item == name).unwrap_or(0);
            let mut chain = stack[cycle_start..].to_vec();
            chain.push(name.to_owned());
            return Err(GroupError::CycleDetected { chain });
        }

        colors.insert(name, VisitColor::Visiting);
        stack.push(name.to_owned());

        let spec = spec_map[name];
        for dep in spec.members.iter().chain(spec.include_other_groups.iter()) {
            if let Some((&dep_key, _)) = spec_map.get_key_value(dep.as_str()) {
                dfs(dep_key, spec_map, colors, stack, order)?;
            }
        }

        stack.pop();
        colors.insert(name, VisitColor::Visited);
        order.push(name.to_owned());
        Ok(())
    }

    for spec in specs {
        dfs(
            spec.name.as_str(),
            spec_map,
            &mut colors,
            &mut stack,
            &mut order,
        )?;
    }
    Ok(order)
}
