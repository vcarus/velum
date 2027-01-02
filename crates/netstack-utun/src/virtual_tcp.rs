//! Connection table, async [`VirtualTcpStream`] (`AsyncRead` + `AsyncWrite` + `ProxyStream`), and
//! packet driver for the userspace `VirtualTcp` stack (V001).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tracing::trace;
use velum_core_types::{PacketBuf, TargetAddr};

use crate::stack::{NetstackConfig, SynVerdict, TunFlowDispatcher};
use crate::tcp_pcb::{DEFAULT_TCP_SEND_BUFFER, TcpFlowKey, TcpPcb, TcpState};
use crate::wire::{TCP_ACK, TCP_RST, TcpHeader, TcpOptions, TcpSegmentSpec, build_tcp_packet};

struct TcpTable {
    flows: HashMap<TcpFlowKey, TcpPcb>,
}

/// Shared userspace TCP stack owning the bounded 4-tuple PCB table and TUN egress channel.
pub(crate) struct VirtualTcpStack {
    config: NetstackConfig,
    outbound_tx: mpsc::Sender<PacketBuf>,
    timer_notify: Arc<Notify>,
    table: Mutex<TcpTable>,
    next_gen: AtomicU64,
    isn_counter: AtomicU64,
}

impl VirtualTcpStack {
    pub(crate) fn new(
        config: NetstackConfig,
        outbound_tx: mpsc::Sender<PacketBuf>,
        timer_notify: Arc<Notify>,
    ) -> Self {
        Self {
            config,
            outbound_tx,
            timer_notify,
            table: Mutex::new(TcpTable {
                flows: HashMap::new(),
            }),
            next_gen: AtomicU64::new(1),
            isn_counter: AtomicU64::new(0x1234_5678),
        }
    }

    /// Returns the earliest armed RTO/persist or `TIME_WAIT` deadline across all PCBs, or `None`
    /// when every tracked connection has no active timer (V005).
    pub(crate) fn next_timer_deadline(&self) -> Option<Instant> {
        let guard = self.table.lock().ok()?;
        guard
            .flows
            .values()
            .filter_map(TcpPcb::next_timer_deadline)
            .min()
    }

    /// Returns `true` when `after` arms a new timer or shortens an existing timer compared to
    /// `before`, requiring the demand-driven timer loop to wake and reschedule.
    fn should_notify_timer(before: Option<Instant>, after: Option<Instant>) -> bool {
        match (before, after) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(old), Some(new)) => new < old,
        }
    }

    /// Returns the number of tracked TCP PCBs (including `TIME_WAIT`).
    pub(crate) fn flow_count(&self) -> usize {
        self.table.lock().map_or(0, |guard| guard.flows.len())
    }

    /// Returns total heap bytes allocated across all active PCB payload queues (for telemetry and
    /// memory-footprint verification).
    pub(crate) fn total_pcb_heap_bytes(&self) -> usize {
        self.table.lock().map_or(0, |guard| {
            guard.flows.values().map(TcpPcb::idle_heap_bytes).sum()
        })
    }

    fn next_isn(&self, key: TcpFlowKey) -> u32 {
        let step = self.isn_counter.fetch_add(65_537, Ordering::Relaxed);
        let port_mix = (u64::from(key.client.port()) << 16) ^ u64::from(key.server.port());
        let mut x = step
            .wrapping_add(port_mix)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        let bytes = x.to_be_bytes();
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
    }

    fn send_packets(&self, packets: Vec<PacketBuf>) {
        for pkt in packets {
            if self.outbound_tx.try_send(pkt).is_err() {
                trace!("dropping outbound TCP packet due to full TUN egress queue");
            }
        }
    }

    fn emit_syn_reject_rst(key: TcpFlowKey, syn_seq: u32, out: &mut Vec<PacketBuf>) {
        let spec = TcpSegmentSpec {
            seq: 0,
            ack: syn_seq.wrapping_add(1),
            flags: TCP_RST | TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
        };
        if let Ok(pkt) = build_tcp_packet(key.server, key.client, &spec, &[]) {
            out.push(pkt);
        }
    }

    fn emit_unknown_flow_rst(
        key: TcpFlowKey,
        hdr: &TcpHeader,
        payload_len: usize,
        out: &mut Vec<PacketBuf>,
    ) {
        if hdr.is_rst() {
            return;
        }
        let spec = if hdr.is_ack() {
            TcpSegmentSpec {
                seq: hdr.ack,
                ack: 0,
                flags: TCP_RST,
                window: 0,
                options: TcpOptions::default(),
            }
        } else {
            let seg_len = u32::try_from(payload_len)
                .unwrap_or(u32::MAX)
                .wrapping_add(u32::from(hdr.is_syn()))
                .wrapping_add(u32::from(hdr.is_fin()));
            TcpSegmentSpec {
                seq: 0,
                ack: hdr.seq.wrapping_add(seg_len),
                flags: TCP_RST | TCP_ACK,
                window: 0,
                options: TcpOptions::default(),
            }
        };
        if let Ok(pkt) = build_tcp_packet(key.server, key.client, &spec, &[]) {
            out.push(pkt);
        }
    }

    /// Ingests one validated TCP segment from `utun`.
    pub(crate) fn on_tcp_segment(
        self: &Arc<Self>,
        client: SocketAddr,
        server: SocketAddr,
        hdr: &TcpHeader,
        payload: &[u8],
        now: Instant,
        dispatcher: &dyn TunFlowDispatcher,
    ) {
        let key = TcpFlowKey { client, server };
        let mut out = Vec::new();
        let mut wakers = Vec::new();
        let mut spawn_info: Option<(VirtualTcpStream, bool)> = None;

        let is_fresh_syn = hdr.is_syn() && !hdr.is_ack() && !hdr.is_rst();
        let is_dns_hijack = self.config.is_dns_hijack_target(server);

        if is_fresh_syn {
            // Decide precheck outside the table lock only when needed (no PCB exists or TIME_WAIT
            // reopen). Check existing state first so retransmitted SYNs never re-run precheck.
            let action = {
                let mut guard = self.table.lock().expect("tcp table lock poisoned");
                match guard.flows.get_mut(&key) {
                    Some(pcb) if pcb.state == TcpState::TimeWait => Some(pcb.snd_nxt),
                    Some(pcb) if pcb.state == TcpState::Closed => {
                        let old = pcb.snd_nxt;
                        guard.flows.remove(&key);
                        Some(old)
                    }
                    Some(pcb) => {
                        // Existing active PCB: delegate retransmitted SYN or unexpected SYN.
                        let before_dl = pcb.next_timer_deadline();
                        let outcome = pcb.on_segment(hdr, payload, now, &mut out);
                        let after_dl = if outcome.remove_pcb {
                            None
                        } else {
                            pcb.next_timer_deadline()
                        };
                        wakers = outcome.wakers;
                        if outcome.remove_pcb {
                            guard.flows.remove(&key);
                        }
                        drop(guard);
                        if Self::should_notify_timer(before_dl, after_dl) {
                            self.timer_notify.notify_one();
                        }
                        self.send_packets(out);
                        for w in wakers {
                            w.wake();
                        }
                        return;
                    }
                    None => Some(0),
                }
            };

            if let Some(prev_snd_nxt) = action {
                if !is_dns_hijack {
                    let target = TargetAddr::from_socket_addr(server);
                    if dispatcher.precheck_tcp_syn(client, target) == SynVerdict::RejectRst {
                        // Zero PCB allocated on RejectRst; also clear any replaced TIME_WAIT entry.
                        if let Ok(mut guard) = self.table.lock()
                            && guard
                                .flows
                                .get(&key)
                                .is_some_and(|p| p.state == TcpState::TimeWait)
                        {
                            guard.flows.remove(&key);
                        }
                        Self::emit_syn_reject_rst(key, hdr.seq, &mut out);
                        self.send_packets(out);
                        return;
                    }
                }

                let mut guard = self.table.lock().expect("tcp table lock poisoned");
                let is_reopen = guard
                    .flows
                    .get(&key)
                    .is_some_and(|p| p.state == TcpState::TimeWait);
                if is_reopen {
                    guard.flows.remove(&key);
                }
                // Cap half-open `SynReceived` PCBs at `(max_tcp_flows / 4).max(1)` by LRU-evicting
                // the oldest `SynReceived` entry so SYN floods cannot crowd out new host flows.
                let max_half_open = (self.config.max_tcp_flows / 4).max(1);
                let half_open_count = guard
                    .flows
                    .values()
                    .filter(|p| p.state == TcpState::SynReceived)
                    .count();
                if half_open_count >= max_half_open
                    && let Some(victim) = guard
                        .flows
                        .iter()
                        .filter(|(_, p)| p.state == TcpState::SynReceived)
                        .min_by_key(|(_, p)| p.generation)
                        .map(|(k, _)| *k)
                {
                    guard.flows.remove(&victim);
                }
                if guard.flows.len() >= self.config.max_tcp_flows {
                    // Evict oldest TIME_WAIT entry first, falling back to oldest SynReceived, then
                    // oldest FinWait2 before rejecting at capacity.
                    let victim = guard
                        .flows
                        .iter()
                        .filter(|(_, p)| p.state == TcpState::TimeWait)
                        .min_by_key(|(_, p)| p.time_wait_deadline)
                        .map(|(k, _)| *k)
                        .or_else(|| {
                            guard
                                .flows
                                .iter()
                                .filter(|(_, p)| p.state == TcpState::SynReceived)
                                .min_by_key(|(_, p)| p.generation)
                                .map(|(k, _)| *k)
                        })
                        .or_else(|| {
                            guard
                                .flows
                                .iter()
                                .filter(|(_, p)| p.state == TcpState::FinWait2)
                                .min_by_key(|(_, p)| p.time_wait_deadline)
                                .map(|(k, _)| *k)
                        });
                    if let Some(v) = victim {
                        if let Some(mut removed) = guard.flows.remove(&v) {
                            removed.collect_wakers(&mut wakers);
                        }
                    } else {
                        drop(guard);
                        Self::emit_syn_reject_rst(key, hdr.seq, &mut out);
                        self.send_packets(out);
                        return;
                    }
                }

                // RFC 1122 Section 4.2.2.13: reopened TIME_WAIT connection advances ISN strictly
                // past the previous connection's SND.NXT.
                let isn = if is_reopen {
                    prev_snd_nxt.wrapping_add(65_536)
                } else {
                    self.next_isn(key)
                };
                let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
                let pcb = TcpPcb::from_syn(
                    key,
                    generation,
                    is_dns_hijack,
                    hdr,
                    isn,
                    self.config.utun_mtu,
                    now,
                    &mut out,
                );
                guard.flows.insert(key, pcb);
                drop(guard);
                for w in wakers {
                    w.wake();
                }
                self.timer_notify.notify_one();
                self.send_packets(out);
                return;
            }
        }

        let mut notify_timer = false;
        {
            let mut guard = self.table.lock().expect("tcp table lock poisoned");
            if let Some(pcb) = guard.flows.get_mut(&key) {
                let before_dl = pcb.next_timer_deadline();
                let outcome = pcb.on_segment(hdr, payload, now, &mut out);
                let after_dl = if outcome.remove_pcb {
                    None
                } else {
                    pcb.next_timer_deadline()
                };
                notify_timer = Self::should_notify_timer(before_dl, after_dl);
                wakers = outcome.wakers;
                if outcome.just_established {
                    let stream = VirtualTcpStream {
                        stack: Arc::clone(self),
                        key,
                        generation: pcb.generation,
                    };
                    spawn_info = Some((stream, pcb.is_dns_hijack));
                }
                if outcome.remove_pcb {
                    guard.flows.remove(&key);
                }
            } else {
                Self::emit_unknown_flow_rst(key, hdr, payload.len(), &mut out);
            }
        }

        if notify_timer {
            self.timer_notify.notify_one();
        }

        self.send_packets(out);
        for w in wakers {
            w.wake();
        }
        if let Some((stream, dns_hijack)) = spawn_info {
            if dns_hijack {
                dispatcher.spawn_dns_tcp(stream, client, server);
            } else {
                dispatcher.spawn_tcp_flow(stream, client, TargetAddr::from_socket_addr(server));
            }
        }
    }

    /// Advances RTO retransmission and `TIME_WAIT` expiration timers for all PCBs at `now`.
    pub(crate) fn tick(&self, now: Instant) {
        let mut out = Vec::new();
        let mut wakers = Vec::new();
        {
            let mut guard = self.table.lock().expect("tcp table lock poisoned");
            guard
                .flows
                .retain(|_, pcb| !pcb.on_tick(now, &mut out, &mut wakers));
        }
        self.send_packets(out);
        for w in wakers {
            w.wake();
        }
    }
}

/// Async bidirectional byte stream backed by a userspace [`TcpPcb`] implementing [`AsyncRead`],
/// [`AsyncWrite`], and [`velum_core_types::ProxyStream`].
pub struct VirtualTcpStream {
    stack: Arc<VirtualTcpStack>,
    key: TcpFlowKey,
    generation: u64,
}

impl VirtualTcpStream {
    /// Returns the local client socket address observed on `utun`.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.key.client
    }

    /// Returns the destination (or Fake-IP) socket address observed on `utun`.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.key.server
    }

    /// Immediately aborts the virtual TCP connection by emitting `TCP RST|ACK` to the local socket
    /// and removing its PCB (used for late policy `REJECT` or outbound connection-refused errors).
    pub fn abort_with_rst(&self) {
        let mut out = Vec::new();
        let mut wakers = Vec::new();
        {
            let mut guard = self.stack.table.lock().expect("tcp table lock poisoned");
            if let Some(pcb) = guard.flows.get_mut(&self.key)
                && pcb.generation == self.generation
            {
                wakers = pcb.abort_with_rst(&mut out);
                guard.flows.remove(&self.key);
            }
        }
        self.stack.send_packets(out);
        for w in wakers {
            w.wake();
        }
    }

    /// Alias for [`Self::abort_with_rst`] that immediately sends a `TCP RST|ACK` to the peer.
    pub fn send_rst(&self) {
        self.abort_with_rst();
    }
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut out = Vec::new();
        let result = {
            let mut guard = self.stack.table.lock().expect("tcp table lock poisoned");
            let Some(pcb) = guard.flows.get_mut(&self.key) else {
                return Poll::Ready(Ok(()));
            };
            if pcb.generation != self.generation {
                return Poll::Ready(Ok(()));
            }
            if !pcb.recv_queue.is_empty() {
                let prev_wnd = pcb.last_advertised_wnd;
                let mut copied = 0usize;
                while buf.remaining() > 0 {
                    let Some(front) = pcb.recv_queue.front_mut() else {
                        break;
                    };
                    let n = buf.remaining().min(front.len());
                    buf.put_slice(&front[..n]);
                    if n == front.len() {
                        pcb.recv_queue.pop_front();
                    } else {
                        let _ = front.split_to(n);
                    }
                    pcb.recv_queued_bytes = pcb.recv_queued_bytes.saturating_sub(n);
                    copied += n;
                }
                pcb.reclaim_empty_buffers();
                // Emit an immediate window-update ACK when leaving zero-window or opening by >= 1/2
                // the receive buffer budget so a stalled sender resumes without waiting for probe.
                let new_wnd = pcb.advertised_window();
                let half_scaled =
                    u16::try_from((pcb.recv_buf_cap / 2) >> usize::from(pcb.rcv_wscale))
                        .unwrap_or(u16::MAX);
                if copied > 0
                    && ((prev_wnd == 0 && new_wnd > 0)
                        || new_wnd.saturating_sub(prev_wnd) >= half_scaled.max(1))
                {
                    pcb.emit_pure_ack(&mut out);
                }
                Poll::Ready(Ok(()))
            } else if pcb.aborted_with_rst {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "virtual TCP connection reset by peer",
                )))
            } else if pcb.peer_fin_consumed
                || matches!(
                    pcb.state,
                    TcpState::CloseWait
                        | TcpState::Closing
                        | TcpState::LastAck
                        | TcpState::TimeWait
                        | TcpState::Closed
                )
            {
                Poll::Ready(Ok(()))
            } else {
                pcb.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if !out.is_empty() {
            self.stack.send_packets(out);
        }
        result
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut out = Vec::new();
        let now = Instant::now();
        let (result, notify_timer) = {
            let mut guard = self.stack.table.lock().expect("tcp table lock poisoned");
            let Some(pcb) = guard.flows.get_mut(&self.key) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "virtual TCP flow closed",
                )));
            };
            if pcb.generation != self.generation || pcb.aborted_with_rst {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "virtual TCP connection reset",
                )));
            }
            if pcb.local_fin_requested
                || matches!(
                    pcb.state,
                    TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::Closing
                        | TcpState::LastAck
                        | TcpState::TimeWait
                        | TcpState::Closed
                )
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "virtual TCP write half already closed",
                )));
            }
            let used = pcb.send_unsent_bytes.saturating_add(pcb.send_unacked_bytes);
            if used >= DEFAULT_TCP_SEND_BUFFER {
                pcb.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let before_dl = pcb.next_timer_deadline();
            let take = (DEFAULT_TCP_SEND_BUFFER - used).min(buf.len());
            pcb.send_unsent
                .push_back(Bytes::copy_from_slice(&buf[..take]));
            pcb.send_unsent_bytes += take;
            pcb.flush_send_queue(now, &mut out);
            let notify = VirtualTcpStack::should_notify_timer(before_dl, pcb.next_timer_deadline());
            (Poll::Ready(Ok(take)), notify)
        };
        if notify_timer {
            self.stack.timer_notify.notify_one();
        }
        if !out.is_empty() {
            self.stack.send_packets(out);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut out = Vec::new();
        let mut notify_timer = false;
        {
            let mut guard = self.stack.table.lock().expect("tcp table lock poisoned");
            if let Some(pcb) = guard.flows.get_mut(&self.key)
                && pcb.generation == self.generation
            {
                let before_dl = pcb.next_timer_deadline();
                pcb.flush_send_queue(Instant::now(), &mut out);
                notify_timer =
                    VirtualTcpStack::should_notify_timer(before_dl, pcb.next_timer_deadline());
            }
        }
        if notify_timer {
            self.stack.timer_notify.notify_one();
        }
        if !out.is_empty() {
            self.stack.send_packets(out);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut out = Vec::new();
        let mut notify_timer = false;
        {
            let mut guard = self.stack.table.lock().expect("tcp table lock poisoned");
            if let Some(pcb) = guard.flows.get_mut(&self.key)
                && pcb.generation == self.generation
            {
                let before_dl = pcb.next_timer_deadline();
                pcb.initiate_local_close(Instant::now(), &mut out);
                notify_timer =
                    VirtualTcpStack::should_notify_timer(before_dl, pcb.next_timer_deadline());
            }
        }
        if notify_timer {
            self.stack.timer_notify.notify_one();
        }
        if !out.is_empty() {
            self.stack.send_packets(out);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        let mut out = Vec::new();
        let mut wakers = Vec::new();
        let mut notify_timer = false;
        {
            let Ok(mut guard) = self.stack.table.lock() else {
                return;
            };
            if let Some(pcb) = guard.flows.get_mut(&self.key)
                && pcb.generation == self.generation
            {
                if pcb.recv_queued_bytes > 0 {
                    // RFC 1122 Section 4.2.2.13: closing with unread bytes emits RST.
                    wakers = pcb.abort_with_rst(&mut out);
                    guard.flows.remove(&self.key);
                } else if matches!(
                    pcb.state,
                    TcpState::SynReceived | TcpState::Established | TcpState::CloseWait
                ) {
                    let before_dl = pcb.next_timer_deadline();
                    pcb.initiate_local_close(Instant::now(), &mut out);
                    notify_timer =
                        VirtualTcpStack::should_notify_timer(before_dl, pcb.next_timer_deadline());
                }
            }
        }
        if notify_timer {
            self.stack.timer_notify.notify_one();
        }
        self.stack.send_packets(out);
        for w in wakers {
            w.wake();
        }
    }
}
