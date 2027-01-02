//! Compact `VirtualTcp` Protocol Control Block (PCB), pure RFC 793/1122/7323/9293 state
//! transitions, bounded out-of-order reassembly, outbound-coupled `rwnd` backpressure, and
//! exponential-backoff RTO retransmission (V001).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::task::Waker;
use std::time::{Duration, Instant};

use bytes::Bytes;
use velum_core_types::PacketBuf;

use crate::checksum::{seq_between, seq_ge, seq_gt, seq_le, seq_lt};
use crate::wire::{
    MAX_TCP_WINDOW_SCALE, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader, TcpOptions,
    TcpSegmentSpec, build_tcp_packet,
};

/// Unscaled RFC 793 per-connection receive window budget in bytes (`65,535 B`) used when the peer
/// omits RFC 7323 Window Scale on `SYN`.
pub const DEFAULT_TCP_RECV_WINDOW: usize = 65_535;
/// Scaled per-connection receive window budget in bytes (`256 KiB`) enabled when RFC 7323 Window
/// Scale is negotiated on `SYN` (V005).
pub const SCALED_TCP_RECV_WINDOW: usize = 262_144;
/// Default per-connection outbound send buffer budget in bytes (`512 KiB`, lazily queued so idle
/// PCBs retain `0 B` of heap payload, V005).
pub const DEFAULT_TCP_SEND_BUFFER: usize = 512 * 1024;
/// Maximum number of buffered out-of-order TCP segments per flow.
pub const MAX_OOO_SEGMENTS: usize = 16;
/// Maximum total out-of-order bytes buffered per flow (`64 KiB`).
pub const MAX_OOO_BYTES: usize = 64 * 1024;
/// Local TCP Window Scale shift count advertised when the peer enables RFC 7323 Window Scale
/// (`262_144 >> 3 == 32_768` fits cleanly in the 16-bit wire window field, V005).
pub const LOCAL_WINDOW_SCALE: u8 = 3;
/// Initial TCP retransmission timeout (`200 ms`).
pub const INITIAL_RTO: Duration = Duration::from_millis(200);
/// Maximum exponential-backoff TCP retransmission timeout (`10 s`).
pub const MAX_RTO: Duration = Duration::from_secs(10);
/// Maximum zero-window persist probe backoff interval (`60 s`, RFC 9293 Section 3.8.6.1).
pub const MAX_PERSIST_RTO: Duration = Duration::from_secs(60);
/// Maximum retransmission attempts before aborting an unresponsive TCP flow.
pub const MAX_RETRANSMITS: u8 = 8;
/// Duration a closed TCP flow remains in `TIME_WAIT` before removal (`30 s`).
pub const TIME_WAIT_DURATION: Duration = Duration::from_secs(30);
/// Duration in milliseconds an orphaned `FIN_WAIT_2` flow waits for peer `FIN` before closing.
pub const FIN_WAIT2_TIMEOUT_MS: u64 = 60_000;
/// Duration an orphaned `FIN_WAIT_2` flow waits for a peer `FIN` before expiring (`60 s`).
pub const FIN_WAIT2_DURATION: Duration = Duration::from_millis(FIN_WAIT2_TIMEOUT_MS);

const MIN_IPV4_MSS: u16 = 536;
const MIN_IPV6_MSS: u16 = 1220;
const MIN_EFFECTIVE_MSS: u16 = 256;

/// Canonical 4-tuple identifying a virtual TCP flow (`client` on `utun`, `server` destination).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    /// Local application socket address observed on `utun`.
    pub client: SocketAddr,
    /// Remote (or Fake-IP) destination socket address observed on `utun`.
    pub server: SocketAddr,
}

/// TCP connection state machine states (RFC 9293 Section 3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpState {
    /// Received `SYN` and emitted `SYN|ACK`; awaiting the peer's final handshake `ACK`.
    SynReceived,
    /// Three-way handshake complete; bidirectional data transfer is active.
    Established,
    /// Local stream shut down and queued `FIN`; awaiting peer `ACK` and `FIN`.
    FinWait1,
    /// Local `FIN` was acknowledged; awaiting peer `FIN`.
    FinWait2,
    /// Peer `FIN` consumed; local side may continue writing until local shutdown.
    CloseWait,
    /// Both endpoints sent `FIN` simultaneously; awaiting `ACK` of local `FIN`.
    Closing,
    /// Peer `FIN` consumed first and local `FIN` queued; awaiting final `ACK`.
    LastAck,
    /// Both `FIN`s acknowledged; waiting for `TIME_WAIT` expiry (reopenable on fresh `SYN`).
    TimeWait,
    /// Connection closed cleanly or aborted via `RST`.
    Closed,
}

/// Pure transition events consumed by [`next_state`] for model checking and runtime PCB updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpEvent {
    /// Fresh `SYN` received (reopens a `TIME_WAIT` connection per RFC 1122 Section 4.2.2.13).
    RecvSyn,
    /// Valid `ACK` received; `acks_fin` is `true` when `SND.UNA` advances past our local `FIN`.
    RecvAck {
        /// Whether this `ACK` acknowledges our transmitted `FIN`.
        acks_fin: bool,
    },
    /// Peer `FIN` consumed in order; `acks_fin` is `true` when our local `FIN` is also acked.
    RecvFin {
        /// Whether our transmitted `FIN` has been acknowledged.
        acks_fin: bool,
    },
    /// Valid `RST` segment received from peer.
    RecvRst,
    /// Local stream initiated half-close (`AsyncWrite::poll_shutdown`).
    LocalClose,
    /// Local proxy aborted the stream with `RST`.
    LocalAbort,
    /// `TIME_WAIT` timer expired.
    TimeWaitExpire,
    /// Retransmission retry budget exhausted.
    RetransmitTimeout,
}

/// Pure, allocation-free TCP state transition function (RFC 9293 Section 3.3.2 and RFC 1122
/// Section 4.2.2.13), exported directly for exhaustive BFS state-space verification.
#[must_use]
pub const fn next_state(state: TcpState, event: TcpEvent) -> TcpState {
    match (state, event) {
        (TcpState::Closed, _) => TcpState::Closed,
        (_, TcpEvent::RecvRst | TcpEvent::LocalAbort | TcpEvent::RetransmitTimeout) => {
            TcpState::Closed
        }
        (TcpState::SynReceived, TcpEvent::RecvAck { .. }) => TcpState::Established,
        (TcpState::SynReceived, TcpEvent::RecvFin { .. }) => TcpState::CloseWait,
        (TcpState::SynReceived, TcpEvent::LocalClose) => TcpState::FinWait1,
        (TcpState::Established, TcpEvent::RecvFin { .. }) => TcpState::CloseWait,
        (TcpState::Established, TcpEvent::LocalClose) => TcpState::FinWait1,
        (TcpState::FinWait1, TcpEvent::RecvAck { acks_fin: true }) => TcpState::FinWait2,
        (TcpState::FinWait1, TcpEvent::RecvFin { acks_fin: true }) => TcpState::TimeWait,
        (TcpState::FinWait1, TcpEvent::RecvFin { acks_fin: false }) => TcpState::Closing,
        (TcpState::FinWait2, TcpEvent::RecvFin { .. }) => TcpState::TimeWait,
        (TcpState::CloseWait, TcpEvent::LocalClose) => TcpState::LastAck,
        (TcpState::Closing, TcpEvent::RecvAck { acks_fin: true }) => TcpState::TimeWait,
        (TcpState::LastAck, TcpEvent::RecvAck { acks_fin: true }) => TcpState::Closed,
        (TcpState::TimeWait, TcpEvent::RecvSyn) => TcpState::SynReceived,
        (TcpState::TimeWait, TcpEvent::TimeWaitExpire) => TcpState::Closed,
        (current, _) => current,
    }
}

/// One unacknowledged outbound TCP segment held for RTO retransmission.
#[derive(Debug, Clone)]
pub(crate) struct UnackedSegment {
    pub(crate) seq: u32,
    pub(crate) flags: u8,
    pub(crate) payload: Bytes,
}

impl UnackedSegment {
    fn seq_len(&self) -> u32 {
        let payload_len = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        let syn = u32::from((self.flags & TCP_SYN) != 0);
        let fin = u32::from((self.flags & TCP_FIN) != 0);
        payload_len.wrapping_add(syn).wrapping_add(fin)
    }

    fn end_seq(&self) -> u32 {
        self.seq.wrapping_add(self.seq_len())
    }
}

/// Result of feeding one inbound TCP segment into [`TcpPcb::on_segment`].
#[derive(Debug, Default)]
pub(crate) struct SegmentOutcome {
    /// `true` when this segment completed the 3-way handshake (`SynReceived -> Established`).
    pub(crate) just_established: bool,
    /// `true` when the PCB reached [`TcpState::Closed`] and should be removed from the table.
    pub(crate) remove_pcb: bool,
    /// Wakers to notify after releasing the connection table lock.
    pub(crate) wakers: Vec<Waker>,
}

/// Compact per-connection TCP Protocol Control Block keeping `0 B` heap payload buffers when idle.
#[derive(Debug)]
pub struct TcpPcb {
    /// Current TCP connection state.
    pub state: TcpState,
    /// Connection 4-tuple (`client`, `server`).
    pub key: TcpFlowKey,
    /// Monotonic generation id separating a reopened `TIME_WAIT` connection from stale handles.
    pub generation: u64,
    /// Whether this flow targets intercepted TCP DNS (`spawn_dns_tcp`).
    pub is_dns_hijack: bool,
    /// Oldest unacknowledged local sequence number (`SND.UNA`).
    pub snd_una: u32,
    /// Next local sequence number to transmit (`SND.NXT`).
    pub snd_nxt: u32,
    /// Peer advertised receive window in bytes (scaled by `snd_wscale`).
    pub snd_wnd: u32,
    /// Window scale shift count advertised by the peer (`0..=14`).
    pub snd_wscale: u8,
    /// Next expected peer sequence number (`RCV.NXT`).
    pub rcv_nxt: u32,
    /// Window scale shift count advertised by us (`0` or [`LOCAL_WINDOW_SCALE`]).
    pub rcv_wscale: u8,
    /// Effective outbound payload MSS negotiated with the peer.
    pub mss: u16,
    /// Local MSS advertised in `SYN|ACK`.
    pub local_mss: u16,
    /// Most recent 16-bit wire window advertised to the peer.
    pub last_advertised_wnd: u16,
    /// Whether the local stream requested `FIN` via shutdown or clean drop.
    pub local_fin_requested: bool,
    /// Sequence number assigned to our transmitted `FIN`, once emitted.
    pub local_fin_seq: Option<u32>,
    /// Sequence number of a received peer `FIN` waiting behind out-of-order data.
    pub peer_fin_seq: Option<u32>,
    /// Whether the peer's `FIN` has been consumed into `RCV.NXT`.
    pub peer_fin_consumed: bool,
    /// Whether the flow was aborted by peer or local `RST`.
    pub aborted_with_rst: bool,
    /// Maximum receive queue byte budget coupling `rwnd` to downstream consumption.
    pub recv_buf_cap: usize,
    /// Number of bytes currently buffered in `recv_queue`.
    pub recv_queued_bytes: usize,
    pub(crate) recv_queue: VecDeque<Bytes>,
    /// Number of bytes currently buffered in `ooo_queue`.
    pub ooo_bytes: usize,
    pub(crate) ooo_queue: Vec<(u32, Bytes)>,
    /// Number of unsent bytes waiting in `send_unsent`.
    pub send_unsent_bytes: usize,
    pub(crate) send_unsent: VecDeque<Bytes>,
    /// Number of transmitted but unacknowledged bytes in `send_unacked`.
    pub send_unacked_bytes: usize,
    pub(crate) send_unacked: VecDeque<UnackedSegment>,
    /// Current RTO backoff duration (`INITIAL_RTO..=MAX_RTO`).
    pub rto: Duration,
    /// Next RTO retransmission or zero-window persist deadline.
    pub rto_deadline: Option<Instant>,
    /// Number of consecutive RTO retransmissions without forward progress.
    pub retransmit_count: u8,
    /// Exponential backoff shift (`0..=6`) for zero-window persist probes, isolated from
    /// `retransmit_count` so healthy zero-window flows never abort (RFC 1122 Section 4.2.2.17).
    pub persist_shift: u32,
    /// Deadline at which `TIME_WAIT` or orphaned `FIN_WAIT_2` expires and the PCB can be reclaimed.
    pub time_wait_deadline: Option<Instant>,
    pub(crate) read_waker: Option<Waker>,
    pub(crate) write_waker: Option<Waker>,
}

impl TcpPcb {
    /// Creates a new compact PCB in [`TcpState::SynReceived`] for an accepted `SYN`, emitting
    /// `SYN|ACK` into `out`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_syn(
        key: TcpFlowKey,
        generation: u64,
        is_dns_hijack: bool,
        syn_hdr: &TcpHeader,
        isn: u32,
        utun_mtu: u16,
        now: Instant,
        out: &mut Vec<PacketBuf>,
    ) -> Self {
        let (local_mss, default_peer_mss) = if key.client.is_ipv6() {
            (utun_mtu.saturating_sub(60).max(MIN_IPV6_MSS), MIN_IPV6_MSS)
        } else {
            (utun_mtu.saturating_sub(40).max(MIN_IPV4_MSS), MIN_IPV4_MSS)
        };
        let effective_mss = syn_hdr
            .options
            .mss
            .unwrap_or(default_peer_mss)
            .min(local_mss)
            .max(MIN_EFFECTIVE_MSS);

        // RFC 7323 Section 2.2: enable Window Scale and the 256 KiB receive budget only when the
        // incoming SYN carries a Window Scale option; otherwise stay unscaled at 65,535 B.
        let (snd_wscale, rcv_wscale, recv_buf_cap) = match syn_hdr.options.window_scale {
            Some(peer_shift) => (
                peer_shift.min(MAX_TCP_WINDOW_SCALE),
                LOCAL_WINDOW_SCALE,
                SCALED_TCP_RECV_WINDOW,
            ),
            None => (0, 0, DEFAULT_TCP_RECV_WINDOW),
        };

        let mut pcb = Self {
            state: TcpState::SynReceived,
            key,
            generation,
            is_dns_hijack,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            // RFC 7323 Section 2.2: the window field inside SYN itself is never scaled.
            snd_wnd: u32::from(syn_hdr.window),
            snd_wscale,
            rcv_nxt: syn_hdr.seq.wrapping_add(1),
            rcv_wscale,
            mss: effective_mss,
            local_mss,
            last_advertised_wnd: 0,
            local_fin_requested: false,
            local_fin_seq: None,
            peer_fin_seq: None,
            peer_fin_consumed: false,
            aborted_with_rst: false,
            recv_buf_cap,
            recv_queued_bytes: 0,
            recv_queue: VecDeque::new(),
            ooo_bytes: 0,
            ooo_queue: Vec::new(),
            send_unsent_bytes: 0,
            send_unsent: VecDeque::new(),
            send_unacked_bytes: 0,
            send_unacked: VecDeque::new(),
            rto: INITIAL_RTO,
            rto_deadline: Some(now + INITIAL_RTO),
            retransmit_count: 0,
            persist_shift: 0,
            time_wait_deadline: None,
            read_waker: None,
            write_waker: None,
        };
        pcb.emit_syn_ack(out);
        pcb
    }

    /// Returns the currently available receive buffer space in bytes.
    #[must_use]
    pub fn recv_window_bytes(&self) -> usize {
        self.recv_buf_cap.saturating_sub(self.recv_queued_bytes)
    }

    /// Returns the usable peer send window after subtracting unacknowledged bytes in flight.
    #[must_use]
    fn effective_send_window(&self) -> u32 {
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
        self.snd_wnd.saturating_sub(in_flight)
    }

    /// Computes the current zero-window persist probe interval capped at [`MAX_PERSIST_RTO`].
    #[must_use]
    fn persist_interval(&self) -> Duration {
        let shift = self.persist_shift.min(6);
        INITIAL_RTO
            .saturating_mul(1u32 << shift)
            .min(MAX_PERSIST_RTO)
    }

    /// Returns the scaled 16-bit wire receive window advertised on non-`SYN` segments.
    #[must_use]
    pub fn advertised_window(&self) -> u16 {
        let scaled = self.recv_window_bytes() >> usize::from(self.rcv_wscale);
        u16::try_from(scaled.min(usize::from(u16::MAX))).unwrap_or(u16::MAX)
    }

    /// Returns the unscaled 16-bit wire receive window used on `SYN|ACK` per RFC 7323 Section 2.2.
    #[must_use]
    fn syn_ack_window(&self) -> u16 {
        u16::try_from(self.recv_window_bytes().min(usize::from(u16::MAX))).unwrap_or(u16::MAX)
    }

    /// Returns total heap capacity currently allocated across payload queues (zero when idle).
    #[must_use]
    pub fn idle_heap_bytes(&self) -> usize {
        self.recv_queue.capacity() * std::mem::size_of::<Bytes>()
            + self.ooo_queue.capacity() * std::mem::size_of::<(u32, Bytes)>()
            + self.send_unsent.capacity() * std::mem::size_of::<Bytes>()
            + self.send_unacked.capacity() * std::mem::size_of::<UnackedSegment>()
            + self.recv_queued_bytes
            + self.ooo_bytes
            + self.send_unsent_bytes
            + self.send_unacked_bytes
    }

    /// Returns the next armed RTO/persist, `FIN_WAIT_2`, or `TIME_WAIT` deadline for this PCB, or
    /// `None` when idle (such as an `ESTABLISHED` connection with empty unacked and unsent TX
    /// queues, V005).
    #[must_use]
    pub(crate) fn next_timer_deadline(&self) -> Option<Instant> {
        match self.state {
            TcpState::Closed => None,
            TcpState::TimeWait | TcpState::FinWait2 => self.time_wait_deadline,
            _ => self.rto_deadline,
        }
    }

    /// Releases empty buffer backing storage so idle connections hold `0 B` of heap payload.
    pub(crate) fn reclaim_empty_buffers(&mut self) {
        if self.recv_queue.is_empty() && self.recv_queue.capacity() > 0 {
            self.recv_queue = VecDeque::new();
        }
        if self.ooo_queue.is_empty() && self.ooo_queue.capacity() > 0 {
            self.ooo_queue = Vec::new();
        }
        if self.send_unsent.is_empty() && self.send_unsent.capacity() > 0 {
            self.send_unsent = VecDeque::new();
        }
        if self.send_unacked.is_empty() && self.send_unacked.capacity() > 0 {
            self.send_unacked = VecDeque::new();
        }
    }

    fn clear_all_buffers(&mut self) {
        self.recv_queued_bytes = 0;
        self.recv_queue = VecDeque::new();
        self.ooo_bytes = 0;
        self.ooo_queue = Vec::new();
        self.send_unsent_bytes = 0;
        self.send_unsent = VecDeque::new();
        self.send_unacked_bytes = 0;
        self.send_unacked = VecDeque::new();
    }

    pub(crate) fn collect_wakers(&mut self, wakers: &mut Vec<Waker>) {
        if let Some(w) = self.read_waker.take() {
            wakers.push(w);
        }
        if let Some(w) = self.write_waker.take() {
            wakers.push(w);
        }
    }

    fn emit_syn_ack(&mut self, out: &mut Vec<PacketBuf>) {
        let wnd = self.syn_ack_window();
        self.last_advertised_wnd = self.advertised_window();
        let options = TcpOptions {
            mss: Some(self.local_mss),
            window_scale: (self.rcv_wscale > 0).then_some(self.rcv_wscale),
        };
        let spec = TcpSegmentSpec {
            seq: self.snd_una,
            ack: self.rcv_nxt,
            flags: TCP_SYN | TCP_ACK,
            window: wnd,
            options,
        };
        if let Ok(pkt) = build_tcp_packet(self.key.server, self.key.client, &spec, &[]) {
            out.push(pkt);
        }
    }

    pub(crate) fn emit_pure_ack(&mut self, out: &mut Vec<PacketBuf>) {
        let wnd = self.advertised_window();
        self.last_advertised_wnd = wnd;
        let spec = TcpSegmentSpec {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: TCP_ACK,
            window: wnd,
            options: TcpOptions::default(),
        };
        if let Ok(pkt) = build_tcp_packet(self.key.server, self.key.client, &spec, &[]) {
            out.push(pkt);
        }
    }

    pub(crate) fn emit_rst_ack(&mut self, out: &mut Vec<PacketBuf>) {
        let spec = TcpSegmentSpec {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: TCP_RST | TCP_ACK,
            window: 0,
            options: TcpOptions::default(),
        };
        if let Ok(pkt) = build_tcp_packet(self.key.server, self.key.client, &spec, &[]) {
            out.push(pkt);
        }
    }

    fn emit_rst_seq(key: TcpFlowKey, seq: u32, out: &mut Vec<PacketBuf>) {
        let spec = TcpSegmentSpec {
            seq,
            ack: 0,
            flags: TCP_RST,
            window: 0,
            options: TcpOptions::default(),
        };
        if let Ok(pkt) = build_tcp_packet(key.server, key.client, &spec, &[]) {
            out.push(pkt);
        }
    }

    /// Processes an inbound TCP segment for this PCB and appends any response packets to `out`.
    pub(crate) fn on_segment(
        &mut self,
        hdr: &TcpHeader,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<PacketBuf>,
    ) -> SegmentOutcome {
        let mut outcome = SegmentOutcome::default();

        if self.state == TcpState::Closed {
            outcome.remove_pcb = true;
            return outcome;
        }

        if self.state == TcpState::TimeWait {
            if hdr.is_rst() {
                // RFC 9293 Section 3.10.7.4: ignore blind off-sequence RST packets in TIME_WAIT.
                if hdr.seq == self.rcv_nxt {
                    self.state = next_state(self.state, TcpEvent::RecvRst);
                    self.aborted_with_rst = true;
                    self.clear_all_buffers();
                    self.collect_wakers(&mut outcome.wakers);
                    outcome.remove_pcb = true;
                }
            } else if hdr.is_fin() || !payload.is_empty() {
                self.time_wait_deadline = Some(now + TIME_WAIT_DURATION);
                self.emit_pure_ack(out);
            }
            return outcome;
        }

        if self.state == TcpState::SynReceived {
            if hdr.is_rst() {
                if hdr.seq == self.rcv_nxt || (hdr.is_ack() && hdr.ack == self.snd_nxt) {
                    self.state = next_state(self.state, TcpEvent::RecvRst);
                    self.aborted_with_rst = true;
                    self.clear_all_buffers();
                    self.collect_wakers(&mut outcome.wakers);
                    outcome.remove_pcb = true;
                }
                return outcome;
            }
            if hdr.is_syn() && !hdr.is_ack() {
                // Retransmitted SYN while SYN|ACK was in flight.
                if hdr.seq == self.rcv_nxt.wrapping_sub(1) {
                    self.emit_syn_ack(out);
                }
                return outcome;
            }
            if !hdr.is_ack() {
                return outcome;
            }
            // RFC 9293 Section 3.10.7.4: verify segment sequence acceptability before advancing
            // out of SynReceived; off-sequence ACKs elicit a challenge ACK and stay in SynReceived.
            if !self.is_seq_acceptable(hdr, payload.len()) {
                self.emit_pure_ack(out);
                return outcome;
            }
            if hdr.ack != self.snd_nxt {
                Self::emit_rst_seq(self.key, hdr.ack, out);
                return outcome;
            }
            self.snd_una = hdr.ack;
            self.snd_wnd = u32::from(hdr.window) << u32::from(self.snd_wscale);
            self.rto = INITIAL_RTO;
            self.retransmit_count = 0;
            self.persist_shift = 0;
            self.rto_deadline = None;
            self.state = next_state(self.state, TcpEvent::RecvAck { acks_fin: false });
            outcome.just_established = true;
            // Fall through to consume any payload or FIN piggybacked on the third handshake ACK.
        } else {
            if hdr.is_rst() {
                let win_end = self.rcv_nxt.wrapping_add(
                    u32::try_from(self.recv_window_bytes().max(1)).unwrap_or(u32::MAX),
                );
                if seq_between(self.rcv_nxt, hdr.seq, win_end) {
                    self.state = next_state(self.state, TcpEvent::RecvRst);
                    self.aborted_with_rst = true;
                    self.clear_all_buffers();
                    self.collect_wakers(&mut outcome.wakers);
                    outcome.remove_pcb = true;
                }
                return outcome;
            }
            if hdr.is_syn() {
                // RFC 9293 Section 3.10.7.4: unexpected SYN in synchronized state triggers ACK.
                self.emit_pure_ack(out);
                return outcome;
            }
            if hdr.is_ack() {
                if seq_gt(hdr.ack, self.snd_nxt) {
                    // RFC 9293 Section 3.10.7.4: ACK for unsent sequence emits a challenge ACK and
                    // drops the segment before payload or FIN processing.
                    self.emit_pure_ack(out);
                    return outcome;
                }
                self.process_ack(hdr, now, &mut outcome);
            }
        }

        if self.state == TcpState::Closed {
            self.clear_all_buffers();
            self.collect_wakers(&mut outcome.wakers);
            outcome.remove_pcb = true;
            return outcome;
        }

        let before_out_len = out.len();
        self.flush_send_queue(now, out);

        let needs_ack = self.process_incoming_data_and_fin(hdr, payload, now, &mut outcome);
        if needs_ack && out.len() == before_out_len {
            self.emit_pure_ack(out);
        }

        if self.state == TcpState::Closed {
            self.clear_all_buffers();
            self.collect_wakers(&mut outcome.wakers);
            outcome.remove_pcb = true;
        }
        outcome
    }

    fn is_seq_acceptable(&self, hdr: &TcpHeader, payload_len: usize) -> bool {
        let avail = u32::try_from(self.recv_window_bytes()).unwrap_or(u32::MAX);
        let seg_len = u32::try_from(payload_len)
            .unwrap_or(u32::MAX)
            .wrapping_add(u32::from(hdr.is_fin()));
        if avail == 0 {
            return seg_len == 0 && hdr.seq == self.rcv_nxt;
        }
        let win_last = self.rcv_nxt.wrapping_add(avail.saturating_sub(1));
        if seg_len == 0 {
            seq_between(self.rcv_nxt, hdr.seq, win_last)
        } else {
            let seg_last = hdr.seq.wrapping_add(seg_len.wrapping_sub(1));
            seq_between(self.rcv_nxt, hdr.seq, win_last)
                || seq_between(self.rcv_nxt, seg_last, win_last)
        }
    }

    fn process_ack(&mut self, hdr: &TcpHeader, now: Instant, outcome: &mut SegmentOutcome) {
        if !seq_between(self.snd_una, hdr.ack, self.snd_nxt) {
            return;
        }
        self.snd_wnd = u32::from(hdr.window) << u32::from(self.snd_wscale);
        if self.effective_send_window() > 0 {
            self.persist_shift = 0;
            if self.send_unacked.is_empty() {
                self.rto_deadline = None;
            }
        }
        if seq_gt(hdr.ack, self.snd_una) {
            self.snd_una = hdr.ack;
            while let Some(front) = self.send_unacked.front_mut() {
                let end = front.end_seq();
                if seq_le(end, self.snd_una) {
                    self.send_unacked_bytes =
                        self.send_unacked_bytes.saturating_sub(front.payload.len());
                    self.send_unacked.pop_front();
                } else if seq_lt(front.seq, self.snd_una) {
                    let acked = usize::try_from(self.snd_una.wrapping_sub(front.seq)).unwrap_or(0);
                    let trim = acked.min(front.payload.len());
                    let _ = front.payload.split_to(trim);
                    front.seq = self.snd_una;
                    self.send_unacked_bytes = self.send_unacked_bytes.saturating_sub(trim);
                    break;
                } else {
                    break;
                }
            }
            self.rto = INITIAL_RTO;
            self.retransmit_count = 0;
            if self.send_unacked.is_empty() {
                self.rto_deadline = None;
                self.reclaim_empty_buffers();
            } else {
                self.rto_deadline = Some(now + self.rto);
            }

            let acks_fin = self
                .local_fin_seq
                .is_some_and(|fs| seq_gt(self.snd_una, fs));
            let prev_state = self.state;
            self.state = next_state(self.state, TcpEvent::RecvAck { acks_fin });
            if prev_state != TcpState::TimeWait && self.state == TcpState::TimeWait {
                self.rto_deadline = None;
                self.time_wait_deadline = Some(now + TIME_WAIT_DURATION);
            } else if prev_state != TcpState::FinWait2 && self.state == TcpState::FinWait2 {
                self.rto_deadline = None;
                self.time_wait_deadline = Some(now + FIN_WAIT2_DURATION);
            }
            if let Some(w) = self.write_waker.take() {
                outcome.wakers.push(w);
            }
        }
    }

    fn process_incoming_data_and_fin(
        &mut self,
        hdr: &TcpHeader,
        payload: &[u8],
        now: Instant,
        outcome: &mut SegmentOutcome,
    ) -> bool {
        if payload.is_empty() && !hdr.is_fin() {
            return false;
        }
        if self.peer_fin_consumed {
            // Peer FIN was already consumed; ignore any post-FIN payload or duplicate FIN so
            // CloseWait/Closing/LastAck never accumulate unread bytes, while acknowledging RCV.NXT.
            return true;
        }
        let avail = self.recv_window_bytes();
        // Zero-window probe or completely full receive buffer: answer with current ACK and rwnd=0.
        if avail == 0 && !payload.is_empty() {
            return true;
        }

        let seg_seq = hdr.seq;
        let payload_len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let seg_end_no_fin = seg_seq.wrapping_add(payload_len_u32);

        // Entirely old duplicate segment before RCV.NXT: answer with current ACK.
        if seq_le(seg_end_no_fin, self.rcv_nxt)
            && (!hdr.is_fin() || seq_lt(seg_end_no_fin, self.rcv_nxt))
        {
            return true;
        }

        let avail_u32 = u32::try_from(avail).unwrap_or(u32::MAX);
        let win_end = self.rcv_nxt.wrapping_add(avail_u32);

        // Trim leading bytes that precede RCV.NXT.
        let (eff_seq, mut eff_slice) = if seq_lt(seg_seq, self.rcv_nxt) {
            let skip = usize::try_from(self.rcv_nxt.wrapping_sub(seg_seq)).unwrap_or(payload.len());
            if skip >= payload.len() {
                (self.rcv_nxt, &payload[payload.len()..])
            } else {
                (self.rcv_nxt, &payload[skip..])
            }
        } else {
            (seg_seq, payload)
        };

        // Segment starts completely beyond our advertised receive window: reply with ACK.
        if !eff_slice.is_empty() && seq_ge(eff_seq, win_end) {
            return true;
        }

        // Trim trailing bytes exceeding win_end; drop FIN if it falls beyond win_end.
        let mut fin_in_window = hdr.is_fin();
        let eff_len_u32 = u32::try_from(eff_slice.len()).unwrap_or(u32::MAX);
        let eff_end = eff_seq.wrapping_add(eff_len_u32);
        if !eff_slice.is_empty() && seq_gt(eff_end, win_end) {
            let keep = usize::try_from(win_end.wrapping_sub(eff_seq)).unwrap_or(0);
            eff_slice = &eff_slice[..keep.min(eff_slice.len())];
            fin_in_window = false;
        } else if eff_slice.is_empty() && fin_in_window && seq_gt(eff_seq, win_end) {
            fin_in_window = false;
        }

        if eff_seq == self.rcv_nxt {
            if !eff_slice.is_empty() {
                self.recv_queue.push_back(Bytes::copy_from_slice(eff_slice));
                self.recv_queued_bytes += eff_slice.len();
                let adv = u32::try_from(eff_slice.len()).unwrap_or(u32::MAX);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(adv);
                if self.state == TcpState::FinWait2 {
                    // Refresh idle deadline while the half-open peer continues uploading data.
                    self.time_wait_deadline = Some(now + FIN_WAIT2_DURATION);
                }
                if let Some(w) = self.read_waker.take() {
                    outcome.wakers.push(w);
                }
            }
            if fin_in_window && !self.peer_fin_consumed {
                self.peer_fin_seq = Some(self.rcv_nxt);
            }
            self.drain_ooo_queue(outcome);
            self.consume_pending_peer_fin(now, outcome);
            true
        } else if seq_gt(eff_seq, self.rcv_nxt) {
            if !eff_slice.is_empty() {
                self.insert_ooo_segment(eff_seq, eff_slice);
            }
            if fin_in_window && !self.peer_fin_consumed {
                let fin_seq =
                    eff_seq.wrapping_add(u32::try_from(eff_slice.len()).unwrap_or(u32::MAX));
                self.peer_fin_seq = Some(fin_seq);
            }
            // Send immediate duplicate ACK for out-of-order arrival.
            true
        } else {
            true
        }
    }

    fn insert_ooo_segment(&mut self, seq: u32, slice: &[u8]) {
        if self.ooo_queue.len() >= MAX_OOO_SEGMENTS
            || self.ooo_bytes.saturating_add(slice.len()) > MAX_OOO_BYTES
        {
            return;
        }
        // Keep `ooo_queue` sorted by modular `seq_lt` so draining is O(k) from index 0.
        let mut insert_pos = self.ooo_queue.len();
        for (idx, (existing_seq, existing_bytes)) in self.ooo_queue.iter().enumerate() {
            if *existing_seq == seq {
                if slice.len() > existing_bytes.len() {
                    let delta = slice.len() - existing_bytes.len();
                    if self.ooo_bytes.saturating_add(delta) <= MAX_OOO_BYTES {
                        self.ooo_bytes += delta;
                        self.ooo_queue[idx].1 = Bytes::copy_from_slice(slice);
                    }
                }
                return;
            }
            if seq_lt(seq, *existing_seq) {
                insert_pos = idx;
                break;
            }
        }
        self.ooo_bytes += slice.len();
        self.ooo_queue
            .insert(insert_pos, (seq, Bytes::copy_from_slice(slice)));
    }

    fn drain_ooo_queue(&mut self, outcome: &mut SegmentOutcome) {
        let mut drained_any = false;
        while let Some((seg_seq, _)) = self.ooo_queue.first() {
            if seq_gt(*seg_seq, self.rcv_nxt) {
                break;
            }
            let (seg_seq, mut bytes) = self.ooo_queue.remove(0);
            self.ooo_bytes = self.ooo_bytes.saturating_sub(bytes.len());
            if seq_lt(seg_seq, self.rcv_nxt) {
                let skip =
                    usize::try_from(self.rcv_nxt.wrapping_sub(seg_seq)).unwrap_or(bytes.len());
                if skip >= bytes.len() {
                    continue;
                }
                let _ = bytes.split_to(skip);
            }
            let avail = self.recv_window_bytes();
            if avail == 0 {
                // Re-insert trimmed remainder if downstream filled the window mid-drain.
                self.ooo_bytes += bytes.len();
                self.ooo_queue.insert(0, (self.rcv_nxt, bytes));
                break;
            }
            if bytes.len() > avail {
                let tail = bytes.split_off(avail);
                let tail_seq = self
                    .rcv_nxt
                    .wrapping_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
                self.ooo_bytes += tail.len();
                self.ooo_queue.insert(0, (tail_seq, tail));
            }
            if !bytes.is_empty() {
                let adv = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                self.recv_queued_bytes += bytes.len();
                self.recv_queue.push_back(bytes);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(adv);
                drained_any = true;
            }
        }
        if drained_any && let Some(w) = self.read_waker.take() {
            outcome.wakers.push(w);
        }
        self.reclaim_empty_buffers();
    }

    fn consume_pending_peer_fin(&mut self, now: Instant, outcome: &mut SegmentOutcome) {
        if self.peer_fin_consumed || self.peer_fin_seq != Some(self.rcv_nxt) {
            return;
        }
        self.peer_fin_consumed = true;
        self.peer_fin_seq = None;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        let acks_fin = self
            .local_fin_seq
            .is_some_and(|fs| seq_gt(self.snd_una, fs));
        let prev_state = self.state;
        self.state = next_state(self.state, TcpEvent::RecvFin { acks_fin });
        if prev_state != TcpState::TimeWait && self.state == TcpState::TimeWait {
            self.rto_deadline = None;
            self.time_wait_deadline = Some(now + TIME_WAIT_DURATION);
        }
        if let Some(w) = self.read_waker.take() {
            outcome.wakers.push(w);
        }
    }

    /// Segments unsent outbound payload up to the peer's send window and queues a pending `FIN`.
    pub(crate) fn flush_send_queue(&mut self, now: Instant, out: &mut Vec<PacketBuf>) {
        if !matches!(
            self.state,
            TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::LastAck
        ) {
            return;
        }

        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
        let mut usable_wnd = self.snd_wnd.saturating_sub(in_flight);
        let mss = usize::from(self.mss.max(MIN_EFFECTIVE_MSS));

        while usable_wnd > 0 {
            let Some(front) = self.send_unsent.front_mut() else {
                break;
            };
            let cap = usize::try_from(usable_wnd).unwrap_or(usize::MAX).min(mss);
            let take = cap.min(front.len());
            if take == 0 {
                self.send_unsent.pop_front();
                continue;
            }
            let chunk = front.split_to(take);
            if front.is_empty() {
                self.send_unsent.pop_front();
            }
            self.send_unsent_bytes = self.send_unsent_bytes.saturating_sub(chunk.len());
            let flags = if self.send_unsent.is_empty() {
                TCP_ACK | TCP_PSH
            } else {
                TCP_ACK
            };
            let wnd = self.advertised_window();
            self.last_advertised_wnd = wnd;
            let spec = TcpSegmentSpec {
                seq: self.snd_nxt,
                ack: self.rcv_nxt,
                flags,
                window: wnd,
                options: TcpOptions::default(),
            };
            if let Ok(pkt) = build_tcp_packet(self.key.server, self.key.client, &spec, &chunk) {
                out.push(pkt);
            }
            let adv = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            self.send_unacked_bytes += chunk.len();
            self.send_unacked.push_back(UnackedSegment {
                seq: self.snd_nxt,
                flags,
                payload: chunk,
            });
            self.snd_nxt = self.snd_nxt.wrapping_add(adv);
            usable_wnd = usable_wnd.saturating_sub(adv);
            if self.rto_deadline.is_none() {
                self.rto_deadline = Some(now + self.rto);
            }
        }

        if self.send_unsent.is_empty() {
            self.reclaim_empty_buffers();
            if self.local_fin_requested && self.local_fin_seq.is_none() {
                let wnd = self.advertised_window();
                self.last_advertised_wnd = wnd;
                let spec = TcpSegmentSpec {
                    seq: self.snd_nxt,
                    ack: self.rcv_nxt,
                    flags: TCP_FIN | TCP_ACK,
                    window: wnd,
                    options: TcpOptions::default(),
                };
                if let Ok(pkt) = build_tcp_packet(self.key.server, self.key.client, &spec, &[]) {
                    out.push(pkt);
                }
                self.local_fin_seq = Some(self.snd_nxt);
                self.send_unacked.push_back(UnackedSegment {
                    seq: self.snd_nxt,
                    flags: TCP_FIN | TCP_ACK,
                    payload: Bytes::new(),
                });
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                if self.rto_deadline.is_none() {
                    self.rto_deadline = Some(now + self.rto);
                }
            }
        } else if self.send_unacked.is_empty()
            && self.effective_send_window() == 0
            && self.rto_deadline.is_none()
        {
            // Peer advertised zero receive window while outbound bytes wait: arm persist probe.
            self.rto_deadline = Some(now + self.persist_interval());
        }
    }

    /// Initiates a local half-close (`FIN`) and flushes any queued outbound bytes before `FIN`.
    pub(crate) fn initiate_local_close(&mut self, now: Instant, out: &mut Vec<PacketBuf>) {
        if self.local_fin_requested || matches!(self.state, TcpState::TimeWait | TcpState::Closed) {
            return;
        }
        self.local_fin_requested = true;
        self.state = next_state(self.state, TcpEvent::LocalClose);
        self.flush_send_queue(now, out);
    }

    /// Aborts the connection immediately with a `RST|ACK`, clearing all buffers.
    pub(crate) fn abort_with_rst(&mut self, out: &mut Vec<PacketBuf>) -> Vec<Waker> {
        let mut wakers = Vec::new();
        if self.state != TcpState::Closed {
            self.emit_rst_ack(out);
            self.state = next_state(self.state, TcpEvent::LocalAbort);
            self.aborted_with_rst = true;
            self.clear_all_buffers();
            self.collect_wakers(&mut wakers);
        }
        wakers
    }

    /// Advances RTO retransmission and `TIME_WAIT` expiry timers for this PCB at `now`.
    pub(crate) fn on_tick(
        &mut self,
        now: Instant,
        out: &mut Vec<PacketBuf>,
        wakers: &mut Vec<Waker>,
    ) -> bool {
        if self.state == TcpState::Closed {
            return true;
        }
        if self.state == TcpState::TimeWait {
            if self.time_wait_deadline.is_some_and(|dl| now >= dl) {
                self.state = next_state(self.state, TcpEvent::TimeWaitExpire);
                self.clear_all_buffers();
                self.collect_wakers(wakers);
                return true;
            }
            return false;
        }
        if self.state == TcpState::FinWait2 {
            if self.time_wait_deadline.is_some_and(|dl| now >= dl) && self.recv_queued_bytes == 0 {
                self.state = TcpState::Closed;
                self.clear_all_buffers();
                self.collect_wakers(wakers);
                return true;
            }
            return false;
        }
        if self.rto_deadline.is_some_and(|dl| now >= dl) {
            // Handle zero-window persist probing independently from unacked RTO retransmissions so
            // healthy zero-window receivers never trigger `MAX_RETRANSMITS` aborts (RFC 1122
            // Section 4.2.2.17, RFC 9293 Section 3.8.6.1).
            if matches!(
                self.state,
                TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::FinWait1
                    | TcpState::LastAck
            ) && self.send_unacked.is_empty()
                && !self.send_unsent.is_empty()
                && self.effective_send_window() == 0
            {
                self.persist_shift = self.persist_shift.saturating_add(1).min(6);
                self.rto_deadline = Some(now + self.persist_interval());

                let wnd = self.advertised_window();
                self.last_advertised_wnd = wnd;
                // Classic 0-byte probe at `SND.UNA - 1`: elicits an immediate peer ACK carrying
                // `ack = SND.NXT` and the updated window without advancing peer `RCV.NXT`.
                let spec = TcpSegmentSpec {
                    seq: self.snd_una.wrapping_sub(1),
                    ack: self.rcv_nxt,
                    flags: TCP_ACK,
                    window: wnd,
                    options: TcpOptions::default(),
                };
                if let Ok(pkt) = build_tcp_packet(self.key.server, self.key.client, &spec, &[]) {
                    out.push(pkt);
                }
                return false;
            }

            if self.retransmit_count >= MAX_RETRANSMITS {
                self.emit_rst_ack(out);
                self.state = next_state(self.state, TcpEvent::RetransmitTimeout);
                self.aborted_with_rst = true;
                self.clear_all_buffers();
                self.collect_wakers(wakers);
                return true;
            }
            self.retransmit_count += 1;
            self.rto = self.rto.saturating_mul(2).min(MAX_RTO);
            self.rto_deadline = Some(now + self.rto);

            if self.state == TcpState::SynReceived {
                self.emit_syn_ack(out);
            } else if let Some(seg) = self.send_unacked.front().cloned() {
                let wnd = self.advertised_window();
                self.last_advertised_wnd = wnd;
                let spec = TcpSegmentSpec {
                    seq: seg.seq,
                    ack: self.rcv_nxt,
                    flags: seg.flags,
                    window: wnd,
                    options: TcpOptions::default(),
                };
                if let Ok(pkt) =
                    build_tcp_packet(self.key.server, self.key.client, &spec, &seg.payload)
                {
                    out.push(pkt);
                }
            } else {
                self.rto_deadline = None;
            }
        }
        false
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{TcpEvent, TcpState, next_state};
    use crate::checksum::{seq_between, seq_ge, seq_gt, seq_le, seq_lt};

    // Proves RFC 793 32-bit modular sequence-number irreflexivity, asymmetry, antipode neutrality,
    // duality outside the antipode, and closed modular interval membership across all 2^32 values
    // (V001, volto D169).
    #[kani::proof]
    fn proof_rfc793_modular_seq_algebra() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let d: u32 = kani::any();
        let w: u32 = kani::any();

        assert!(!seq_lt(a, a));
        assert!(seq_le(a, a));
        assert!(seq_ge(a, a));
        assert!(!(seq_lt(a, b) && seq_lt(b, a)));
        assert!(seq_gt(a, b) == seq_lt(b, a));
        assert!(seq_le(a, b) == (a == b || seq_lt(a, b)));
        assert!(seq_ge(a, b) == (a == b || seq_gt(a, b)));

        // Exact 2^31 antipode is strictly incomparable; away from it, `le`/`gt` and `ge`/`lt` are
        // exact Boolean complements.
        let antipode = a.wrapping_add(0x8000_0000);
        assert!(!seq_lt(a, antipode) && !seq_lt(antipode, a));
        assert!(!seq_le(a, antipode) && !seq_ge(a, antipode));
        if b != antipode {
            assert!(seq_le(a, b) == !seq_gt(a, b));
            assert!(seq_ge(a, b) == !seq_lt(a, b));
        }

        if w < 0x8000_0000 {
            let x = a.wrapping_add(d);
            let hi = a.wrapping_add(w);
            if d <= w {
                assert!(seq_between(a, x, hi));
            } else if d < 0x8000_0000 {
                assert!(!seq_between(a, x, hi));
            }
        }
    }

    // Proves `next_state` is total across all 9 `TcpState` variants and all 10 `TcpEvent`
    // combinations, and that `LocalAbort`, `RecvRst`, and `RetransmitTimeout` always close the PCB
    // while `Closed` stays absorbing (V001, volto D169).
    #[kani::proof]
    fn proof_tcp_next_state_totality_and_abort_closure() {
        let state_idx: u8 = kani::any();
        let event_idx: u8 = kani::any();
        kani::assume(state_idx < 9);
        kani::assume(event_idx < 10);

        let state = match state_idx {
            0 => TcpState::SynReceived,
            1 => TcpState::Established,
            2 => TcpState::FinWait1,
            3 => TcpState::FinWait2,
            4 => TcpState::CloseWait,
            5 => TcpState::Closing,
            6 => TcpState::LastAck,
            7 => TcpState::TimeWait,
            _ => TcpState::Closed,
        };
        let event = match event_idx {
            0 => TcpEvent::RecvSyn,
            1 => TcpEvent::RecvAck { acks_fin: false },
            2 => TcpEvent::RecvAck { acks_fin: true },
            3 => TcpEvent::RecvFin { acks_fin: false },
            4 => TcpEvent::RecvFin { acks_fin: true },
            5 => TcpEvent::RecvRst,
            6 => TcpEvent::LocalClose,
            7 => TcpEvent::LocalAbort,
            8 => TcpEvent::TimeWaitExpire,
            _ => TcpEvent::RetransmitTimeout,
        };

        let next = next_state(state, event);
        assert!(matches!(
            next_state(state, TcpEvent::LocalAbort),
            TcpState::Closed
        ));
        assert!(matches!(
            next_state(state, TcpEvent::RecvRst),
            TcpState::Closed
        ));
        assert!(matches!(
            next_state(state, TcpEvent::RetransmitTimeout),
            TcpState::Closed
        ));
        assert!(matches!(
            next_state(TcpState::Closed, event),
            TcpState::Closed
        ));
        if matches!(state, TcpState::TimeWait) {
            assert!(matches!(
                next,
                TcpState::TimeWait | TcpState::Closed | TcpState::SynReceived
            ));
        }
    }
}
