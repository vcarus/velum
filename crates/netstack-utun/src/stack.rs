//! Decoupled [`TunFlowDispatcher`] trait, [`NetstackConfig`], and [`NetstackEngine`] routing L3
//! `utun` packets across ICMP synthesis, UDP NAT, and `VirtualTcp` (V001).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Notify, mpsc, watch};
use tracing::trace;
use velum_core_types::{BoxFuture, PacketBuf, ProxyDatagram, TargetAddr, TunDevice};

use crate::DEFAULT_UTUN_MTU;
use crate::icmp::{
    ICMPV6_CODE_ADMIN_PROHIBITED, build_icmpv4_echo_reply, build_icmpv6_dest_unreachable,
    build_icmpv6_echo_reply,
};
use crate::udp_nat::UdpNatTable;
use crate::virtual_tcp::{VirtualTcpStack, VirtualTcpStream};
use crate::wire::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IpHeader, parse_ip, parse_tcp,
    parse_udp,
};

const OUTBOUND_CHANNEL_CAP: usize = 4096;
const TUN_BATCH_MAX: usize = 64;
const MIN_TIMER_SLEEP_FLOOR: Duration = Duration::from_millis(10);
const UDP_TIMER_MIN_QUANTUM: Duration = Duration::from_millis(250);

/// Configuration parameters for [`NetstackEngine`].
#[derive(Debug, Clone)]
pub struct NetstackConfig {
    /// Local `utun` interface MTU in bytes (default `4064`).
    pub utun_mtu: u16,
    /// Physical WAN link MTU ceiling in bytes used for tunnel PMTUD (default `1500`).
    pub link_mtu: u16,
    /// Whether IPv6 Enhanced Mode is enabled; when `false`, unexpected IPv6 packets receive
    /// ICMPv6 Destination Unreachable (`Administratively Prohibited`, Type 1 Code 1).
    pub ipv6_vif: bool,
    /// Local `utun` IPv4 gateway address (default `198.18.0.1`).
    pub utun_ipv4: Ipv4Addr,
    /// Virtual IPv4 DNS listener address (default `198.18.0.2`).
    pub dns_ipv4: Ipv4Addr,
    /// Local `utun` IPv6 gateway address (default `fd00:198:18::1`).
    pub utun_ipv6: Ipv6Addr,
    /// Additional DNS socket endpoints to hijack into `handle_dns_udp` / `spawn_dns_tcp`.
    pub hijack_dns: Vec<SocketAddr>,
    /// When `true` (default), hijack all UDP and TCP packets destined to port `53`.
    pub hijack_all_port_53: bool,
    /// Maximum concurrent UDP NAT sessions before LRU eviction (default `2048`).
    pub max_udp_flows: usize,
    /// Idle timeout after which inactive UDP NAT sessions are evicted (default `120 s`).
    pub udp_idle_timeout: Duration,
    /// Maximum concurrent TCP PCBs (default `4096`).
    pub max_tcp_flows: usize,
}

impl Default for NetstackConfig {
    fn default() -> Self {
        Self {
            utun_mtu: DEFAULT_UTUN_MTU,
            link_mtu: 1500,
            ipv6_vif: false,
            utun_ipv4: Ipv4Addr::new(198, 18, 0, 1),
            dns_ipv4: Ipv4Addr::new(198, 18, 0, 2),
            utun_ipv6: Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1),
            hijack_dns: Vec::new(),
            hijack_all_port_53: true,
            max_udp_flows: 2048,
            udp_idle_timeout: Duration::from_secs(120),
            max_tcp_flows: 4096,
        }
    }
}

impl NetstackConfig {
    /// Returns `true` when `dst` matches local DNS interception rules (`hijack_all_port_53`,
    /// `dns_ipv4:53`, or any entry in `hijack_dns`).
    #[must_use]
    pub fn is_dns_hijack_target(&self, dst: SocketAddr) -> bool {
        if self.hijack_all_port_53 && dst.port() == 53 {
            return true;
        }
        if dst == SocketAddr::new(IpAddr::V4(self.dns_ipv4), 53) {
            return true;
        }
        self.hijack_dns
            .iter()
            .any(|entry| *entry == dst || (entry.port() == 0 && entry.ip() == dst.ip()))
    }
}

/// Synchronous admission verdict returned by [`TunFlowDispatcher::precheck_tcp_syn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynVerdict {
    /// Accept the `SYN`, allocate a compact PCB, and send `SYN|ACK`.
    Accept,
    /// Immediately emit `TCP RST|ACK` without allocating a PCB.
    RejectRst,
}

/// Rejection reason returned by [`TunFlowDispatcher::open_udp_flow`] driving ICMP error synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunReject {
    /// QUIC blocked (`block-quic`); emits ICMPv4/ICMPv6 Port Unreachable.
    BlockQuic,
    /// Explicit policy `REJECT`; emits ICMPv4/ICMPv6 Administratively Prohibited.
    PolicyReject,
    /// Destination or protocol unreachable (for example `udp-policy-not-supported-behaviour = REJECT`).
    Unreachable,
}

/// Opened outbound UDP session handed back from [`TunFlowDispatcher::open_udp_flow`].
pub struct TunUdpSession {
    /// Active outbound datagram tunnel.
    pub datagram: Box<dyn ProxyDatagram>,
    /// Canonical destination address passed to `datagram.send`.
    pub target: TargetAddr,
    /// Optional cancellation signal that tears down the NAT session when set to `true`.
    pub cancel_rx: Option<watch::Receiver<bool>>,
    /// Optional client-to-remote byte counter callback.
    pub on_tx: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    /// Optional remote-to-client byte counter callback.
    pub on_rx: Option<Arc<dyn Fn(u64) + Send + Sync>>,
}

/// Decoupled host callback trait connecting [`NetstackEngine`] to Fake-IP DNS, rule evaluation,
/// and outbound proxy dialers without circular crate dependencies (V001).
pub trait TunFlowDispatcher: Send + Sync + 'static {
    /// Returns `true` when `ip` belongs to the local Fake-IP pool so ICMP Echo Requests receive
    /// immediate local Echo Replies.
    fn is_fake_ip(&self, ip: IpAddr) -> bool;

    /// Handles an intercepted UDP DNS wire query and returns the raw DNS reply if any.
    fn handle_dns_udp<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Option<Vec<u8>>>;

    /// Spawns a handler for an intercepted TCP DNS stream (port `53` or `hijack_dns`).
    fn spawn_dns_tcp(&self, stream: VirtualTcpStream, src: SocketAddr, dst: SocketAddr);

    /// Synchronously evaluates an inbound TCP `SYN` before a PCB is allocated.
    fn precheck_tcp_syn(&self, src: SocketAddr, dst: TargetAddr) -> SynVerdict;

    /// Spawns a handler for an established virtual TCP flow.
    fn spawn_tcp_flow(&self, stream: VirtualTcpStream, src: SocketAddr, dst: TargetAddr);

    /// Opens an outbound UDP flow for `(src, dst)` carrying `first_payload` for QUIC sniffing and
    /// rule evaluation.
    fn open_udp_flow<'a>(
        &'a self,
        src: SocketAddr,
        dst: TargetAddr,
        first_payload: &'a [u8],
    ) -> BoxFuture<'a, Result<TunUdpSession, TunReject>>;
}

/// Userspace L3/L4 packet engine driving ICMP synthesis, zero-copy UDP NAT + PMTUD, and
/// `VirtualTcp` over any `utun` packet stream.
pub struct NetstackEngine {
    config: NetstackConfig,
    dispatcher: Arc<dyn TunFlowDispatcher>,
    outbound_tx: mpsc::Sender<PacketBuf>,
    timer_notify: Arc<Notify>,
    udp_nat: Arc<UdpNatTable>,
    tcp_stack: Arc<VirtualTcpStack>,
}

impl NetstackEngine {
    /// Creates a new [`NetstackEngine`] together with the outbound L3 packet channel feeding
    /// `utun`.
    #[must_use]
    pub fn new(
        config: NetstackConfig,
        dispatcher: Arc<dyn TunFlowDispatcher>,
    ) -> (Self, mpsc::Receiver<PacketBuf>) {
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAP);
        let timer_notify = Arc::new(Notify::new());
        let udp_nat = Arc::new(UdpNatTable::new(
            config.clone(),
            outbound_tx.clone(),
            Arc::clone(&timer_notify),
        ));
        let tcp_stack = Arc::new(VirtualTcpStack::new(
            config.clone(),
            outbound_tx.clone(),
            Arc::clone(&timer_notify),
        ));
        let engine = Self {
            config,
            dispatcher,
            outbound_tx,
            timer_notify,
            udp_nat,
            tcp_stack,
        };
        (engine, outbound_rx)
    }

    /// Returns a reference to the active [`NetstackConfig`].
    #[must_use]
    pub const fn config(&self) -> &NetstackConfig {
        &self.config
    }

    /// Returns the number of tracked TCP PCBs (including `TIME_WAIT`).
    #[must_use]
    pub fn tcp_flow_count(&self) -> usize {
        self.tcp_stack.flow_count()
    }

    /// Returns the number of tracked UDP NAT sessions.
    #[must_use]
    pub fn udp_flow_count(&self) -> usize {
        self.udp_nat.flow_count()
    }

    /// Returns total heap bytes currently allocated across all TCP PCB payload queues.
    #[must_use]
    pub fn tcp_pcb_heap_bytes(&self) -> usize {
        self.tcp_stack.total_pcb_heap_bytes()
    }

    /// Ingests one raw L3 IPv4 or IPv6 packet from `utun`, dispatching ICMP, UDP, or TCP.
    pub fn ingest_packet(&self, pkt: PacketBuf) {
        self.ingest_packet_at(pkt, Instant::now());
    }

    /// Ingests one raw L3 IPv4 or IPv6 packet using an explicit timestamp `now` (useful for
    /// deterministic timer tests).
    pub fn ingest_packet_at(&self, pkt: PacketBuf, now: Instant) {
        let raw = pkt.payload();
        let (ip_hdr, l4) = match parse_ip(raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                trace!(%err, len = raw.len(), "dropped malformed inbound L3 packet");
                return;
            }
        };

        // Fail-closed IPv6 gate: when `ipv6_vif == false`, reject unexpected IPv6 packets with
        // ICMPv6 Destination Unreachable (Administratively Prohibited, Type 1 Code 1), relying on
        // `build_icmpv6_dest_unreachable` for RFC 4443 Section 2.4(e) suppression.
        if matches!(ip_hdr, IpHeader::V6(_)) && !self.config.ipv6_vif {
            if let Some(unreach) = build_icmpv6_dest_unreachable(
                self.config.utun_ipv6,
                raw,
                ICMPV6_CODE_ADMIN_PROHIBITED,
            ) {
                let _ = self.outbound_tx.try_send(unreach);
            }
            return;
        }

        match ip_hdr {
            IpHeader::V4(v4) if v4.protocol == IPPROTO_ICMP => {
                let local_target = v4.dst == self.config.utun_ipv4
                    || v4.dst == self.config.dns_ipv4
                    || self.dispatcher.is_fake_ip(IpAddr::V4(v4.dst));
                if local_target && let Ok(reply) = build_icmpv4_echo_reply(&v4, l4) {
                    let _ = self.outbound_tx.try_send(reply);
                }
            }
            IpHeader::V6(v6) if v6.next_header == IPPROTO_ICMPV6 => {
                let local_target = v6.dst == self.config.utun_ipv6
                    || self.dispatcher.is_fake_ip(IpAddr::V6(v6.dst));
                if local_target && let Ok(reply) = build_icmpv6_echo_reply(&v6, l4) {
                    let _ = self.outbound_tx.try_send(reply);
                }
            }
            _ => match ip_hdr.protocol() {
                IPPROTO_UDP => {
                    let Ok((udp_hdr, udp_payload)) =
                        parse_udp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4)
                    else {
                        return;
                    };
                    let src = SocketAddr::new(ip_hdr.src_ip(), udp_hdr.src_port);
                    let dst = SocketAddr::new(ip_hdr.dst_ip(), udp_hdr.dst_port);
                    let ip_total_len = u16::try_from(ip_hdr.total_len()).unwrap_or(u16::MAX);
                    let udp_payload_offset = ip_hdr.l4_offset() + 8;
                    let udp_payload_len = udp_payload.len();
                    self.udp_nat.on_udp_packet(
                        src,
                        dst,
                        ip_total_len,
                        ip_hdr.df(),
                        udp_payload_offset,
                        udp_payload_len,
                        pkt,
                        now,
                        &self.dispatcher,
                    );
                }
                IPPROTO_TCP => {
                    let Ok((tcp_hdr, tcp_payload)) =
                        parse_tcp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4)
                    else {
                        return;
                    };
                    let src = SocketAddr::new(ip_hdr.src_ip(), tcp_hdr.src_port);
                    let dst = SocketAddr::new(ip_hdr.dst_ip(), tcp_hdr.dst_port);
                    self.tcp_stack.on_tcp_segment(
                        src,
                        dst,
                        &tcp_hdr,
                        tcp_payload,
                        now,
                        self.dispatcher.as_ref(),
                    );
                }
                _ => {}
            },
        }
    }

    /// Advances TCP RTO retransmission, `TIME_WAIT` expiration, and UDP idle eviction at `now`.
    pub fn tick(&self, now: Instant) {
        self.tcp_stack.tick(now);
        self.udp_nat.evict_idle(now);
    }

    /// Computes the delay until the earliest armed TCP RTO/persist/`TIME_WAIT` or UDP NAT idle
    /// expiry timer relative to `now`, returning `None` when no timer is active so `run_tun_pump`
    /// sleeps with zero idle wakeups (V005).
    #[must_use]
    pub fn next_timer_delay(&self, now: Instant) -> Option<Duration> {
        let tcp_delay = self
            .tcp_stack
            .next_timer_deadline()
            .map(|dl| dl.saturating_duration_since(now));
        let udp_delay = self.udp_nat.next_expiry_deadline().map(|dl| {
            let min_quantum = UDP_TIMER_MIN_QUANTUM.min(self.config.udp_idle_timeout);
            dl.saturating_duration_since(now)
                .max(min_quantum)
                .min(self.config.udp_idle_timeout)
        });
        match (tcp_delay, udp_delay) {
            (Some(t), Some(u)) => Some(t.min(u)),
            (Some(t), None) => Some(t),
            (None, Some(u)) => Some(u),
            (None, None) => None,
        }
    }

    /// Runs the async `utun` packet pump driving `tun` batch recv/send and periodic TCP/UDP timers
    /// until `shutdown` signals `true` or `tun` returns a fatal I/O error.
    pub async fn run_tun_pump(
        self: Arc<Self>,
        tun: Arc<dyn TunDevice>,
        mut outbound_rx: mpsc::Receiver<PacketBuf>,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut rx_shutdown = shutdown.clone();
        let rx_engine = Arc::clone(&self);
        let rx_tun = Arc::clone(&tun);
        let rx_task = tokio::spawn(async move {
            let mut batch = Vec::with_capacity(TUN_BATCH_MAX);
            loop {
                batch.clear();
                tokio::select! {
                    _ = rx_shutdown.changed() => {
                        if *rx_shutdown.borrow() {
                            return Ok::<(), io::Error>(());
                        }
                    }
                    res = rx_tun.recv_batch(&mut batch) => {
                        let n = res?;
                        if n == 0 {
                            // Descriptor reached EOF; exit cleanly instead of busy-spinning.
                            return Ok::<(), io::Error>(());
                        }
                        let now = Instant::now();
                        for pkt in batch.drain(..) {
                            rx_engine.ingest_packet_at(pkt, now);
                        }
                    }
                }
            }
        });

        let mut tx_shutdown = shutdown.clone();
        let tx_tun = Arc::clone(&tun);
        let tx_task = tokio::spawn(async move {
            let mut batch = Vec::with_capacity(TUN_BATCH_MAX);
            loop {
                batch.clear();
                tokio::select! {
                    _ = tx_shutdown.changed() => {
                        if *tx_shutdown.borrow() {
                            return Ok::<(), io::Error>(());
                        }
                    }
                    maybe_pkt = outbound_rx.recv() => {
                        let Some(first) = maybe_pkt else {
                            return Ok::<(), io::Error>(());
                        };
                        batch.push(first);
                        while batch.len() < TUN_BATCH_MAX {
                            match outbound_rx.try_recv() {
                                Ok(pkt) => batch.push(pkt),
                                Err(_) => break,
                            }
                        }
                        let mut sent = 0usize;
                        while sent < batch.len() {
                            let written = tx_tun.send_batch(&batch[sent..]).await?;
                            if written == 0 {
                                break;
                            }
                            sent += written;
                        }
                    }
                }
            }
        });

        let timer_engine = Arc::clone(&self);
        let timer_loop = async move {
            loop {
                // Enable the waiter before inspecting table deadlines so any concurrent timer
                // arming on TX, FIN, SYN-ACK, or new UDP NAT insert cannot miss waking this loop.
                let notified = timer_engine.timer_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                match timer_engine.next_timer_delay(Instant::now()) {
                    Some(delay) => {
                        let sleep_dur = delay.max(MIN_TIMER_SLEEP_FLOOR);
                        tokio::select! {
                            _ = shutdown.changed() => {
                                if *shutdown.borrow() {
                                    break;
                                }
                            }
                            () = &mut notified => {}
                            () = tokio::time::sleep(sleep_dur) => {
                                timer_engine.tick(Instant::now());
                            }
                        }
                    }
                    None => {
                        tokio::select! {
                            _ = shutdown.changed() => {
                                if *shutdown.borrow() {
                                    break;
                                }
                            }
                            () = &mut notified => {}
                        }
                    }
                }
            }
        };

        tokio::pin!(rx_task);
        tokio::pin!(tx_task);
        tokio::pin!(timer_loop);

        let res = tokio::select! {
            r = &mut rx_task => r.unwrap_or_else(|e| Err(io::Error::other(e))),
            t = &mut tx_task => t.unwrap_or_else(|e| Err(io::Error::other(e))),
            () = &mut timer_loop => Ok(()),
        };
        rx_task.abort();
        tx_task.abort();
        res
    }
}
