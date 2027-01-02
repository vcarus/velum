//! Live active-flow registry, bounded closed-flow ring buffer, per-flow cancellation, and atomic
//! traffic counters shared across all inbounds (V001).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use velum_core_types::{DomainSource, InboundSource, TargetAddr, TransportProtocol};

/// Maximum number of recently closed flows retained for the Activity Inspector (V001).
pub const RECENT_FLOWS_CAPACITY: usize = 512;

/// Incremental per-flow byte and request delta emitted on periodic active flushes and flow
/// close (`V010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowTrafficDelta {
    /// Canonical destination domain or IP string.
    pub target_host: String,
    /// Terminal leaf policy name (`"DIRECT"` or final hop of `outbound_chain`, falling back to
    /// `rule_action`).
    pub leaf_policy: String,
    /// Matched top-level rule action or group name.
    pub rule_action: String,
    /// Originating local process short name (`None` when unknown).
    pub process_name: Option<Arc<str>>,
    /// Originating local process executable path (`None` when unknown).
    pub process_path: Option<Arc<str>>,
    /// `true` when traffic exited directly without a proxy outbound.
    pub is_direct: bool,
    /// Newly transmitted bytes since the last flush for this flow.
    pub tx_bytes: u64,
    /// Newly received bytes since the last flush for this flow.
    pub rx_bytes: u64,
    /// Newly completed request count (`1` on flow close, `0` on periodic active flush).
    pub requests: u64,
}

/// Non-blocking sink notified of completed and periodically flushed active flow byte deltas
/// (`V010`).
pub trait FlowTrafficSink: Send + Sync {
    /// Records an incremental batch of flow byte and request deltas.
    fn record_deltas(&self, deltas: &[FlowTrafficDelta]);
}

/// Snapshot of cumulative daemon traffic counters across all active and closed flows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficTotalsSnapshot {
    /// Cumulative bytes sent over `DIRECT` outbounds.
    pub direct_tx: u64,
    /// Cumulative bytes received over `DIRECT` outbounds.
    pub direct_rx: u64,
    /// Cumulative bytes sent over proxied outbounds.
    pub proxy_tx: u64,
    /// Cumulative bytes received over proxied outbounds.
    pub proxy_rx: u64,
    /// Total flows terminated by `REJECT`, `block-quic`, or unsupported UDP rejection.
    pub rejected_count: u64,
    /// Cumulative TCP bytes sent across all flows.
    pub tcp_tx: u64,
    /// Cumulative TCP bytes received across all flows.
    pub tcp_rx: u64,
    /// Cumulative UDP bytes sent across all flows.
    pub udp_tx: u64,
    /// Cumulative UDP bytes received across all flows.
    pub udp_rx: u64,
    /// Cumulative DNS queries recorded by the engine.
    pub dns_queries: u64,
}

/// Immutable decision and endpoint metadata supplied when registering a flow in [`FlowTracker`].
#[derive(Debug, Clone)]
pub struct FlowInit {
    /// Layer-4 transport protocol (`Tcp` or `Udp`).
    pub protocol: TransportProtocol,
    /// Inbound listener or `utun` origin.
    pub inbound: InboundSource,
    /// Client source socket address when known.
    pub src_addr: Option<SocketAddr>,
    /// Resolved owning process identifier.
    pub process_pid: Option<u32>,
    /// Resolved owning process short name.
    pub process_name: Option<Arc<str>>,
    /// Resolved owning process executable path.
    pub process_path: Option<Arc<str>>,
    /// Canonicalized destination target (with Fake-IP or sniffed domain recovered when available).
    pub target: TargetAddr,
    /// Mechanism that recovered the domain name, if any.
    pub domain_source: Option<DomainSource>,
    /// Matched policy or action label (`DIRECT`, `REJECT`, or policy/group name).
    pub rule_action: String,
    /// Human-readable matched rule summary.
    pub rule_summary: Arc<str>,
    /// Zero-based rule index in the active snapshot.
    pub rule_index: usize,
    /// One-based profile line number of the matched rule.
    pub rule_line: u32,
    /// Remote `RULE-SET` name when matched inside an external rule-set.
    pub rule_set_name: Option<Arc<str>>,
    /// One-based line number inside the matched `RULE-SET`.
    pub rule_set_line: Option<u32>,
    /// Rule evaluation latency in microseconds.
    pub eval_micros: u64,
    /// Resolved outbound policy chain labels (for example `["SMART", "edge-bauta", "RelayNode"]`).
    pub outbound_chain: Vec<String>,
    /// Measured outbound dial handshake duration in milliseconds.
    pub handshake_ms: Option<u64>,
    /// `true` when traffic exits via `DIRECT` rather than a proxy outbound.
    pub is_direct: bool,
}

/// Serializable point-in-time snapshot of an active or recently closed flow for Activity views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSnapshot {
    /// Monotonic flow identifier assigned by [`FlowTracker`].
    pub flow_id: u64,
    /// `true` while the flow relay is currently running.
    pub active: bool,
    /// Layer-4 transport protocol.
    pub protocol: TransportProtocol,
    /// Inbound listener or `utun` origin.
    pub inbound: InboundSource,
    /// Client socket address when known.
    pub src_addr: Option<SocketAddr>,
    /// Resolved owning process PID.
    pub process_pid: Option<u32>,
    /// Resolved owning process name.
    pub process_name: Option<Arc<str>>,
    /// Resolved owning process executable path.
    pub process_path: Option<Arc<str>>,
    /// Canonicalized destination address or domain.
    pub target: TargetAddr,
    /// Domain recovery mechanism when a domain was recovered.
    pub domain_source: Option<DomainSource>,
    /// Matched rule action label.
    pub rule_action: String,
    /// Human-readable matched rule summary.
    pub rule_summary: Arc<str>,
    /// Zero-based rule index in the rule snapshot.
    pub rule_index: usize,
    /// One-based line number in the profile.
    pub rule_line: u32,
    /// External `RULE-SET` identifier if applicable.
    pub rule_set_name: Option<Arc<str>>,
    /// One-based line number inside the `RULE-SET` if applicable.
    pub rule_set_line: Option<u32>,
    /// Rule evaluation time in microseconds.
    pub eval_micros: u64,
    /// Resolved outbound chain labels.
    pub outbound_chain: Vec<String>,
    /// Measured outbound dial handshake latency in milliseconds.
    pub handshake_ms: Option<u64>,
    /// Resolved concrete destination IP address, when known (V009).
    pub dst_ip: Option<IpAddr>,
    /// Phase-2 DNS resolution duration in milliseconds when DNS was invoked during routing (V009).
    pub dns_resolve_ms: Option<u64>,
    /// Time from flow registration (dial completion) to first received byte in milliseconds (V009).
    pub first_byte_ms: Option<u64>,
    /// Cumulative bytes transmitted from client to outbound.
    pub tx_bytes: u64,
    /// Cumulative bytes received from outbound to client.
    pub rx_bytes: u64,
    /// Flow creation timestamp in Unix epoch milliseconds.
    pub started_unix_ms: u64,
    /// Flow close timestamp in Unix epoch milliseconds when `active == false`.
    pub closed_unix_ms: Option<u64>,
}

struct ActiveFlowEntry {
    flow_id: u64,
    protocol: TransportProtocol,
    inbound: InboundSource,
    src_addr: Option<SocketAddr>,
    process_pid: Option<u32>,
    process_name: Option<Arc<str>>,
    process_path: Option<Arc<str>>,
    target: TargetAddr,
    domain_source: Option<DomainSource>,
    rule_action: String,
    rule_summary: Arc<str>,
    rule_index: usize,
    rule_line: u32,
    rule_set_name: Option<Arc<str>>,
    rule_set_line: Option<u32>,
    eval_micros: u64,
    outbound_chain: Vec<String>,
    handshake_ms: AtomicU64,
    dst_ip: Mutex<Option<IpAddr>>,
    dns_resolve_ms: AtomicU64,
    dial_ready_at: Instant,
    first_byte_ms: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    flushed_tx: AtomicU64,
    flushed_rx: AtomicU64,
    started_unix_ms: u64,
    is_direct: bool,
    cancel_tx: watch::Sender<bool>,
}

/// Sentinel stored in optional millisecond timing atomics when not yet recorded.
const NO_TIMING_MS: u64 = u64::MAX;

impl ActiveFlowEntry {
    fn snapshot(&self, active: bool, closed_unix_ms: Option<u64>) -> FlowSnapshot {
        let raw_hs = self.handshake_ms.load(Ordering::Relaxed);
        let handshake_ms = (raw_hs != NO_TIMING_MS).then_some(raw_hs);
        let raw_dns = self.dns_resolve_ms.load(Ordering::Relaxed);
        let dns_resolve_ms = (raw_dns != NO_TIMING_MS).then_some(raw_dns);
        let raw_fb = self.first_byte_ms.load(Ordering::Relaxed);
        let first_byte_ms = (raw_fb != NO_TIMING_MS).then_some(raw_fb);
        let dst_ip = *self
            .dst_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        FlowSnapshot {
            flow_id: self.flow_id,
            active,
            protocol: self.protocol,
            inbound: self.inbound,
            src_addr: self.src_addr,
            process_pid: self.process_pid,
            process_name: self.process_name.clone(),
            process_path: self.process_path.clone(),
            target: self.target.clone(),
            domain_source: self.domain_source,
            rule_action: self.rule_action.clone(),
            rule_summary: Arc::clone(&self.rule_summary),
            rule_index: self.rule_index,
            rule_line: self.rule_line,
            rule_set_name: self.rule_set_name.clone(),
            rule_set_line: self.rule_set_line,
            eval_micros: self.eval_micros,
            outbound_chain: self.outbound_chain.clone(),
            handshake_ms,
            dst_ip,
            dns_resolve_ms,
            first_byte_ms,
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            started_unix_ms: self.started_unix_ms,
            closed_unix_ms,
        }
    }

    fn matches_policy(&self, policy_name: &str) -> bool {
        self.rule_action == policy_name || self.outbound_chain.iter().any(|p| p == policy_name)
    }

    fn drain_delta(&self, requests: u64) -> Option<FlowTrafficDelta> {
        let tx_delta = drain_atomic_delta(&self.tx_bytes, &self.flushed_tx);
        let rx_delta = drain_atomic_delta(&self.rx_bytes, &self.flushed_rx);
        if tx_delta == 0 && rx_delta == 0 && requests == 0 {
            return None;
        }
        let target_host = match &self.target.host {
            velum_core_types::TargetHost::Ip(ip) => ip.to_string(),
            velum_core_types::TargetHost::Domain(domain) => domain.to_string(),
        };
        let leaf_policy = if self.is_direct {
            "DIRECT".to_owned()
        } else {
            self.outbound_chain
                .last()
                .cloned()
                .unwrap_or_else(|| self.rule_action.clone())
        };
        Some(FlowTrafficDelta {
            target_host,
            leaf_policy,
            rule_action: self.rule_action.clone(),
            process_name: self.process_name.clone(),
            process_path: self.process_path.clone(),
            is_direct: self.is_direct,
            tx_bytes: tx_delta,
            rx_bytes: rx_delta,
            requests,
        })
    }
}

/// Atomically advances `flushed` up to `total` via a lock-free CAS loop and returns the drained
/// byte increment (`V010`).
fn drain_atomic_delta(total: &AtomicU64, flushed: &AtomicU64) -> u64 {
    loop {
        let prev = flushed.load(Ordering::Relaxed);
        let cur = total.load(Ordering::Relaxed);
        if cur <= prev {
            return 0;
        }
        if flushed
            .compare_exchange_weak(prev, cur, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return cur - prev;
        }
    }
}

struct TotalsCounters {
    direct_tx: AtomicU64,
    direct_rx: AtomicU64,
    proxy_tx: AtomicU64,
    proxy_rx: AtomicU64,
    rejected_count: AtomicU64,
    tcp_tx: AtomicU64,
    tcp_rx: AtomicU64,
    udp_tx: AtomicU64,
    udp_rx: AtomicU64,
    dns_queries: AtomicU64,
}

impl Default for TotalsCounters {
    fn default() -> Self {
        Self {
            direct_tx: AtomicU64::new(0),
            direct_rx: AtomicU64::new(0),
            proxy_tx: AtomicU64::new(0),
            proxy_rx: AtomicU64::new(0),
            rejected_count: AtomicU64::new(0),
            tcp_tx: AtomicU64::new(0),
            tcp_rx: AtomicU64::new(0),
            udp_tx: AtomicU64::new(0),
            udp_rx: AtomicU64::new(0),
            dns_queries: AtomicU64::new(0),
        }
    }
}

struct FlowRegistryState {
    active: HashMap<u64, Arc<ActiveFlowEntry>>,
    recent_closed: VecDeque<FlowSnapshot>,
}

/// Thread-safe live flow registry, bounded recent-history ring buffer, and atomic traffic counter
/// bank (V001).
pub struct FlowTracker {
    next_flow_id: AtomicU64,
    state: Mutex<FlowRegistryState>,
    totals: TotalsCounters,
    traffic_sink: Mutex<Option<Arc<dyn FlowTrafficSink>>>,
}

impl Default for FlowTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTracker {
    /// Creates an empty [`FlowTracker`] with zeroed counters and a 512-entry closed-flow ring.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_flow_id: AtomicU64::new(1),
            state: Mutex::new(FlowRegistryState {
                active: HashMap::new(),
                recent_closed: VecDeque::with_capacity(RECENT_FLOWS_CAPACITY),
            }),
            totals: TotalsCounters::default(),
            traffic_sink: Mutex::new(None),
        }
    }

    /// Attaches or clears the [`FlowTrafficSink`] receiving incremental active and close-time
    /// flow byte deltas (`V010`).
    pub fn set_traffic_sink(&self, sink: Option<Arc<dyn FlowTrafficSink>>) {
        *self
            .traffic_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = sink;
    }

    /// Drains incremental byte deltas across all currently active flows and forwards any non-empty
    /// batch to the attached [`FlowTrafficSink`] after releasing the registry lock (`V010`).
    pub fn flush_active_traffic(&self) {
        let deltas: Vec<FlowTrafficDelta> = {
            let guard = self.lock_state();
            guard
                .active
                .values()
                .filter_map(|entry| entry.drain_delta(0))
                .collect()
        };
        if deltas.is_empty() {
            return;
        }
        let sink = self
            .traffic_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sink) = sink {
            sink.record_deltas(&deltas);
        }
    }

    /// Registers an active flow and returns its accounting handle plus a cancellation receiver.
    ///
    /// Dropping the returned [`FlowHandle`] automatically moves the flow from the active table
    /// into the bounded 512-entry closed-flow ring buffer so cancelled or panicking tasks never
    /// leak stale active entries.
    #[must_use]
    pub fn register_flow(self: &Arc<Self>, init: FlowInit) -> (FlowHandle, watch::Receiver<bool>) {
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let initial_dst_ip = init.target.host.as_ip();
        let entry = Arc::new(ActiveFlowEntry {
            flow_id,
            protocol: init.protocol,
            inbound: init.inbound,
            src_addr: init.src_addr,
            process_pid: init.process_pid,
            process_name: init.process_name,
            process_path: init.process_path,
            target: init.target,
            domain_source: init.domain_source,
            rule_action: init.rule_action,
            rule_summary: init.rule_summary,
            rule_index: init.rule_index,
            rule_line: init.rule_line,
            rule_set_name: init.rule_set_name,
            rule_set_line: init.rule_set_line,
            eval_micros: init.eval_micros,
            outbound_chain: init.outbound_chain,
            handshake_ms: AtomicU64::new(init.handshake_ms.unwrap_or(NO_TIMING_MS)),
            dst_ip: Mutex::new(initial_dst_ip),
            dns_resolve_ms: AtomicU64::new(NO_TIMING_MS),
            dial_ready_at: Instant::now(),
            first_byte_ms: AtomicU64::new(NO_TIMING_MS),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            flushed_tx: AtomicU64::new(0),
            flushed_rx: AtomicU64::new(0),
            started_unix_ms: now_unix_ms(),
            is_direct: init.is_direct,
            cancel_tx,
        });

        let mut guard = self.lock_state();
        guard.active.insert(flow_id, Arc::clone(&entry));
        drop(guard);

        let handle = FlowHandle {
            tracker: Arc::clone(self),
            entry,
        };
        (handle, cancel_rx)
    }

    /// Records a flow that was immediately rejected (by `REJECT`, `block-quic`, or unsupported
    /// UDP rejection) directly into the closed-flow history and increments `rejected_count`.
    pub fn record_rejected(&self, init: FlowInit) -> u64 {
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        self.totals.rejected_count.fetch_add(1, Ordering::Relaxed);
        let now = now_unix_ms();
        let dst_ip = init.target.host.as_ip();
        let snapshot = FlowSnapshot {
            flow_id,
            active: false,
            protocol: init.protocol,
            inbound: init.inbound,
            src_addr: init.src_addr,
            process_pid: init.process_pid,
            process_name: init.process_name,
            process_path: init.process_path,
            target: init.target,
            domain_source: init.domain_source,
            rule_action: init.rule_action,
            rule_summary: init.rule_summary,
            rule_index: init.rule_index,
            rule_line: init.rule_line,
            rule_set_name: init.rule_set_name,
            rule_set_line: init.rule_set_line,
            eval_micros: init.eval_micros,
            outbound_chain: init.outbound_chain,
            handshake_ms: None,
            dst_ip,
            dns_resolve_ms: None,
            first_byte_ms: None,
            tx_bytes: 0,
            rx_bytes: 0,
            started_unix_ms: now,
            closed_unix_ms: Some(now),
        };
        let mut guard = self.lock_state();
        push_recent(&mut guard.recent_closed, snapshot);
        flow_id
    }

    /// Increments the cumulative DNS query counter.
    pub fn record_dns_query(&self) {
        self.totals.dns_queries.fetch_add(1, Ordering::Relaxed);
    }

    /// Signals cancellation for a single active flow by `flow_id`.
    ///
    /// Returns `true` if `flow_id` was active and signaled.
    pub fn kill_flow(&self, flow_id: u64) -> bool {
        let guard = self.lock_state();
        if let Some(entry) = guard.active.get(&flow_id) {
            let _ = entry.cancel_tx.send(true);
            true
        } else {
            false
        }
    }

    /// Signals cancellation for every active flow whose matched action or outbound chain contains
    /// `policy_name`, returning the number of flows signaled.
    pub fn drain_policy(&self, policy_name: &str) -> usize {
        let guard = self.lock_state();
        let mut killed = 0usize;
        for entry in guard.active.values() {
            if entry.matches_policy(policy_name) {
                let _ = entry.cancel_tx.send(true);
                killed += 1;
            }
        }
        killed
    }

    /// Signals cancellation for every currently active flow, returning the count signaled.
    pub fn kill_all(&self) -> usize {
        let guard = self.lock_state();
        let mut killed = 0usize;
        for entry in guard.active.values() {
            let _ = entry.cancel_tx.send(true);
            killed += 1;
        }
        killed
    }

    /// Returns `(active_tcp_flows, active_udp_flows)`.
    #[must_use]
    pub fn active_counts(&self) -> (usize, usize) {
        let (tcp, udp, _) = self.flow_table_counts();
        (tcp, udp)
    }

    /// Returns `(active_tcp_flows, active_udp_flows, recent_closed_len)` atomically under one lock
    /// acquisition (V009).
    #[must_use]
    pub fn flow_table_counts(&self) -> (usize, usize, usize) {
        let guard = self.lock_state();
        let mut tcp = 0usize;
        let mut udp = 0usize;
        for entry in guard.active.values() {
            match entry.protocol {
                TransportProtocol::Tcp => tcp += 1,
                TransportProtocol::Udp => udp += 1,
            }
        }
        (tcp, udp, guard.recent_closed.len())
    }

    /// Returns snapshots of all active flows plus optionally the bounded recent closed-flow ring,
    /// sorted newest-first by `flow_id`.
    #[must_use]
    pub fn snapshot_flows(&self, include_closed: bool) -> Vec<FlowSnapshot> {
        let guard = self.lock_state();
        let cap = guard.active.len()
            + if include_closed {
                guard.recent_closed.len()
            } else {
                0
            };
        let mut out = Vec::with_capacity(cap);
        for entry in guard.active.values() {
            out.push(entry.snapshot(true, None));
        }
        if include_closed {
            out.extend(guard.recent_closed.iter().cloned());
        }
        out.sort_unstable_by_key(|a| std::cmp::Reverse(a.flow_id));
        out
    }

    /// Returns a snapshot of cumulative atomic traffic counters.
    #[must_use]
    pub fn totals(&self) -> TrafficTotalsSnapshot {
        TrafficTotalsSnapshot {
            direct_tx: self.totals.direct_tx.load(Ordering::Relaxed),
            direct_rx: self.totals.direct_rx.load(Ordering::Relaxed),
            proxy_tx: self.totals.proxy_tx.load(Ordering::Relaxed),
            proxy_rx: self.totals.proxy_rx.load(Ordering::Relaxed),
            rejected_count: self.totals.rejected_count.load(Ordering::Relaxed),
            tcp_tx: self.totals.tcp_tx.load(Ordering::Relaxed),
            tcp_rx: self.totals.tcp_rx.load(Ordering::Relaxed),
            udp_tx: self.totals.udp_tx.load(Ordering::Relaxed),
            udp_rx: self.totals.udp_rx.load(Ordering::Relaxed),
            dns_queries: self.totals.dns_queries.load(Ordering::Relaxed),
        }
    }

    fn close_flow(&self, flow_id: u64) {
        let delta = {
            let mut guard = self.lock_state();
            if let Some(entry) = guard.active.remove(&flow_id) {
                let d = entry.drain_delta(1);
                let snap = entry.snapshot(false, Some(now_unix_ms()));
                push_recent(&mut guard.recent_closed, snap);
                d
            } else {
                None
            }
        };
        if let Some(delta) = delta {
            let sink = self
                .traffic_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(sink) = sink {
                sink.record_deltas(&[delta]);
            }
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, FlowRegistryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// RAII accounting handle for a single live flow inside [`FlowTracker`].
///
/// Updates per-flow and cumulative atomic byte counters lock-free and records the final closed
/// snapshot into the bounded history ring on drop.
pub struct FlowHandle {
    tracker: Arc<FlowTracker>,
    entry: Arc<ActiveFlowEntry>,
}

impl FlowHandle {
    /// Returns this flow's unique monotonic identifier.
    #[must_use]
    pub fn flow_id(&self) -> u64 {
        self.entry.flow_id
    }

    /// Records `bytes` transmitted from the client to the outbound.
    pub fn add_tx(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.entry.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        if self.entry.is_direct {
            self.tracker
                .totals
                .direct_tx
                .fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.tracker
                .totals
                .proxy_tx
                .fetch_add(bytes, Ordering::Relaxed);
        }
        match self.entry.protocol {
            TransportProtocol::Tcp => {
                self.tracker
                    .totals
                    .tcp_tx
                    .fetch_add(bytes, Ordering::Relaxed);
            }
            TransportProtocol::Udp => {
                self.tracker
                    .totals
                    .udp_tx
                    .fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    /// Records `bytes` received from the outbound and delivered to the client, latching
    /// `first_byte_ms` on the first non-zero receive (V009).
    pub fn add_rx(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if self.entry.first_byte_ms.load(Ordering::Relaxed) == NO_TIMING_MS {
            let elapsed_ms = u64::try_from(self.entry.dial_ready_at.elapsed().as_millis())
                .unwrap_or(u64::MAX - 1)
                .min(u64::MAX - 1);
            let _ = self.entry.first_byte_ms.compare_exchange(
                NO_TIMING_MS,
                elapsed_ms,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        self.entry.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        if self.entry.is_direct {
            self.tracker
                .totals
                .direct_rx
                .fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.tracker
                .totals
                .proxy_rx
                .fetch_add(bytes, Ordering::Relaxed);
        }
        match self.entry.protocol {
            TransportProtocol::Tcp => {
                self.tracker
                    .totals
                    .tcp_rx
                    .fetch_add(bytes, Ordering::Relaxed);
            }
            TransportProtocol::Udp => {
                self.tracker
                    .totals
                    .udp_rx
                    .fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    /// Updates the recorded outbound dial handshake duration in milliseconds.
    pub fn set_handshake_ms(&self, ms: u64) {
        self.entry
            .handshake_ms
            .store(ms.min(u64::MAX - 1), Ordering::Relaxed);
    }

    /// Records the resolved concrete destination IP address for this flow (V009).
    pub fn set_dst_ip(&self, ip: IpAddr) {
        *self
            .entry
            .dst_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ip);
    }

    /// Records the Phase-2 DNS resolution duration in milliseconds for this flow (V009).
    pub fn set_dns_resolve_ms(&self, ms: u64) {
        self.entry
            .dns_resolve_ms
            .store(ms.min(u64::MAX - 1), Ordering::Relaxed);
    }

    /// Returns a live [`FlowSnapshot`] of this flow.
    #[must_use]
    pub fn snapshot(&self) -> FlowSnapshot {
        self.entry.snapshot(true, None)
    }
}

impl Drop for FlowHandle {
    fn drop(&mut self) {
        self.tracker.close_flow(self.entry.flow_id);
    }
}

fn push_recent(ring: &mut VecDeque<FlowSnapshot>, snapshot: FlowSnapshot) {
    if ring.len() >= RECENT_FLOWS_CAPACITY {
        ring.pop_front();
    }
    ring.push_back(snapshot);
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
