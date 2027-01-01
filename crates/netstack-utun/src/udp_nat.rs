//! Zero-copy UDP NAT session table, port-53 / `hijack-dns` interception, instant ICMP error
//! synthesis on policy/QUIC rejection, and Tunnel Path MTU Discovery (V001).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tracing::{debug, trace};
use velum_core_types::{PacketBuf, ProxyDatagram, TargetAddr};

use crate::icmp::{
    ICMPV4_CODE_ADMIN_PROHIBITED, ICMPV4_CODE_PORT_UNREACHABLE, ICMPV6_CODE_ADMIN_PROHIBITED,
    ICMPV6_CODE_PORT_UNREACHABLE, IPV4_MIN_PMTU, IPV6_MIN_MTU, build_icmpv4_dest_unreachable,
    build_icmpv4_frag_needed, build_icmpv6_dest_unreachable, build_icmpv6_packet_too_big,
};
use crate::stack::{NetstackConfig, TunFlowDispatcher, TunReject};
use crate::wire::{build_udp_packet, wrap_udp_packet};

const MAX_PENDING_PACKETS: usize = 8;
const FLOW_SEND_QUEUE_CAP: usize = 256;
const MAX_CONCURRENT_DNS_TASKS: usize = 256;
const MAX_CONCURRENT_OPEN_TASKS: usize = 256;

/// Canonical 4-tuple identifying an active or pending UDP NAT session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpFlowKey {
    /// Local client socket address observed on `utun`.
    pub src: SocketAddr,
    /// Destination (or Fake-IP) socket address observed on `utun`.
    pub dst: SocketAddr,
}

struct QueuedUdpPacket {
    ip_total_len: u16,
    ip_df: bool,
    raw_ip_prefix: Vec<u8>,
    payload: PacketBuf,
}

enum UdpEntryState {
    Pending {
        queued: Vec<QueuedUdpPacket>,
    },
    Active {
        effective_l3_mtu: u16,
        send_tx: mpsc::Sender<PacketBuf>,
        cancel_tx: watch::Sender<bool>,
    },
}

struct UdpNatEntry {
    generation: u64,
    state: UdpEntryState,
    /// Milliseconds since `UdpNatTable::table_epoch`, updated lock-free on both TX and RX paths.
    last_active_ms: Arc<AtomicU64>,
    lru_seq: u64,
}

struct UdpNatInner {
    flows: HashMap<UdpFlowKey, UdpNatEntry>,
    lru_clock: u64,
    next_generation: u64,
}

/// Bounded LRU UDP NAT table handling DNS hijacking, tunnel PMTUD synthesis, and async datagram
/// forwarding.
pub(crate) struct UdpNatTable {
    config: NetstackConfig,
    outbound_tx: mpsc::Sender<PacketBuf>,
    timer_notify: Arc<Notify>,
    table_epoch: Instant,
    inner: Mutex<UdpNatInner>,
    dns_permits: Arc<Semaphore>,
    open_permits: Arc<Semaphore>,
}

impl UdpNatTable {
    pub(crate) fn new(
        config: NetstackConfig,
        outbound_tx: mpsc::Sender<PacketBuf>,
        timer_notify: Arc<Notify>,
    ) -> Self {
        Self {
            config,
            outbound_tx,
            timer_notify,
            table_epoch: Instant::now(),
            inner: Mutex::new(UdpNatInner {
                flows: HashMap::new(),
                lru_clock: 0,
                next_generation: 0,
            }),
            dns_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_TASKS)),
            open_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_OPEN_TASKS)),
        }
    }

    fn elapsed_ms(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.table_epoch).as_millis())
            .unwrap_or(u64::MAX)
    }

    /// Returns the earliest idle-eviction deadline across tracked UDP NAT flows, or `None` when
    /// the NAT table is empty (V005).
    pub(crate) fn next_expiry_deadline(&self) -> Option<Instant> {
        let guard = self.inner.lock().ok()?;
        let min_ms = guard
            .flows
            .values()
            .map(|entry| entry.last_active_ms.load(Ordering::Relaxed))
            .min()?;
        Some(self.table_epoch + Duration::from_millis(min_ms) + self.config.udp_idle_timeout)
    }

    pub(crate) fn flow_count(&self) -> usize {
        self.inner.lock().map_or(0, |guard| guard.flows.len())
    }

    /// Computes the effective L3 MTU ceiling for a tunnel with `mtu_overhead` encapsulation bytes.
    #[must_use]
    pub(crate) fn compute_effective_l3_mtu(&self, is_v6: bool, mtu_overhead: u16) -> u16 {
        let raw = self.config.link_mtu.saturating_sub(mtu_overhead);
        if is_v6 {
            raw.max(IPV6_MIN_MTU)
        } else {
            raw.max(IPV4_MIN_PMTU)
        }
    }

    fn emit_outbound(&self, pkt: PacketBuf) {
        if self.outbound_tx.try_send(pkt).is_err() {
            trace!("dropping outbound UDP/ICMP packet due to full TUN egress queue");
        }
    }

    fn maybe_emit_pmtud(
        &self,
        dst_ip: IpAddr,
        ip_total_len: u16,
        ip_df: bool,
        effective_l3_mtu: u16,
        raw_ip: &[u8],
    ) -> bool {
        match dst_ip {
            IpAddr::V6(_) => {
                if ip_total_len > effective_l3_mtu {
                    let mtu = u32::from(effective_l3_mtu.max(IPV6_MIN_MTU));
                    if let Some(ptb) =
                        build_icmpv6_packet_too_big(self.config.utun_ipv6, raw_ip, mtu)
                    {
                        self.emit_outbound(ptb);
                    }
                    return true;
                }
            }
            IpAddr::V4(v4_dst) => {
                if ip_df && ip_total_len > effective_l3_mtu {
                    if !v4_dst.is_multicast()
                        && v4_dst != Ipv4Addr::BROADCAST
                        && let Some(fn_pkt) = build_icmpv4_frag_needed(
                            self.config.utun_ipv4,
                            raw_ip,
                            effective_l3_mtu,
                        )
                    {
                        self.emit_outbound(fn_pkt);
                    }
                    return true;
                }
            }
        }
        false
    }

    fn emit_reject_icmp(&self, dst_ip: IpAddr, reject: TunReject, raw_ip: &[u8]) {
        match dst_ip {
            IpAddr::V4(v4_dst) => {
                if v4_dst.is_multicast() || v4_dst == Ipv4Addr::BROADCAST {
                    return;
                }
                let (src_ip, code) = match reject {
                    TunReject::BlockQuic | TunReject::Unreachable => {
                        let src = if !v4_dst.is_unspecified() {
                            v4_dst
                        } else {
                            self.config.utun_ipv4
                        };
                        (src, ICMPV4_CODE_PORT_UNREACHABLE)
                    }
                    TunReject::PolicyReject => {
                        (self.config.utun_ipv4, ICMPV4_CODE_ADMIN_PROHIBITED)
                    }
                };
                if let Some(pkt) = build_icmpv4_dest_unreachable(src_ip, raw_ip, code) {
                    self.emit_outbound(pkt);
                }
            }
            IpAddr::V6(v6_dst) => {
                if v6_dst.is_multicast() {
                    return;
                }
                let (src_ip, code) = match reject {
                    TunReject::BlockQuic | TunReject::Unreachable => {
                        let src = if !v6_dst.is_unspecified() {
                            v6_dst
                        } else {
                            self.config.utun_ipv6
                        };
                        (src, ICMPV6_CODE_PORT_UNREACHABLE)
                    }
                    TunReject::PolicyReject => {
                        (self.config.utun_ipv6, ICMPV6_CODE_ADMIN_PROHIBITED)
                    }
                };
                if let Some(pkt) = build_icmpv6_dest_unreachable(src_ip, raw_ip, code) {
                    self.emit_outbound(pkt);
                }
            }
        }
    }

    /// Processes an inbound UDP datagram. `raw_pkt` still contains the full L3+UDP header so ICMP
    /// errors quote it directly; the L3+UDP prefix is trimmed in place before zero-copy send.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_udp_packet(
        self: &Arc<Self>,
        src: SocketAddr,
        dst: SocketAddr,
        ip_total_len: u16,
        ip_df: bool,
        udp_payload_offset: usize,
        udp_payload_len: usize,
        raw_pkt: PacketBuf,
        now: Instant,
        dispatcher: &Arc<dyn TunFlowDispatcher>,
    ) {
        let is_v6 = src.is_ipv6();
        let raw_end = udp_payload_offset.saturating_add(udp_payload_len);
        if raw_end > raw_pkt.len() {
            return;
        }

        // Intercept local DNS queries (port 53 or `hijack_dns`) directly without creating a NAT
        // entry, bounded by `dns_permits` so query floods cannot spawn unbounded tasks.
        if self.config.is_dns_hijack_target(dst) {
            let Ok(permit) = Arc::clone(&self.dns_permits).try_acquire_owned() else {
                trace!(
                    ?dst,
                    "TUN UDP DNS concurrency limit reached; dropping query"
                );
                return;
            };
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let query = raw_pkt.payload()[udp_payload_offset..raw_end].to_vec();
            let dispatcher = Arc::clone(dispatcher);
            let outbound_tx = self.outbound_tx.clone();
            handle.spawn(async move {
                let _permit = permit;
                if let Some(reply) = dispatcher.handle_dns_udp(&query).await
                    && let Ok(pkt) = build_udp_packet(dst, src, &reply)
                {
                    let _ = outbound_tx.try_send(pkt);
                }
            });
            return;
        }

        let key = UdpFlowKey { src, dst };
        let now_ms = self.elapsed_ms(now);
        let mut active_send: Option<(u16, mpsc::Sender<PacketBuf>)> = None;
        let mut open_gen: Option<u64> = None;
        let mut inserted_into_empty = false;

        {
            let mut guard = self.inner.lock().expect("udp nat lock poisoned");
            guard.lru_clock = guard.lru_clock.wrapping_add(1);
            let lru_seq = guard.lru_clock;

            if let Some(entry) = guard.flows.get_mut(&key) {
                entry.last_active_ms.store(now_ms, Ordering::Relaxed);
                entry.lru_seq = lru_seq;
                match &mut entry.state {
                    UdpEntryState::Active {
                        effective_l3_mtu,
                        send_tx,
                        ..
                    } => {
                        active_send = Some((*effective_l3_mtu, send_tx.clone()));
                    }
                    UdpEntryState::Pending { queued } => {
                        if queued.len() < MAX_PENDING_PACKETS {
                            let prefix_cap = if is_v6 { 1232 } else { 68 };
                            let raw_ip_prefix =
                                raw_pkt.payload()[..raw_pkt.len().min(prefix_cap)].to_vec();
                            let payload =
                                trim_udp_payload(raw_pkt, udp_payload_offset, udp_payload_len);
                            queued.push(QueuedUdpPacket {
                                ip_total_len,
                                ip_df,
                                raw_ip_prefix,
                                payload,
                            });
                        }
                        return;
                    }
                }
            } else {
                inserted_into_empty = guard.flows.is_empty();
                if guard.flows.len() >= self.config.max_udp_flows
                    && let Some((evict_key, cancel)) = find_lru_victim(&guard.flows)
                {
                    guard.flows.remove(&evict_key);
                    if let Some(tx) = cancel {
                        let _ = tx.send(true);
                    }
                }
                guard.next_generation = guard.next_generation.wrapping_add(1);
                let generation = guard.next_generation;
                guard.flows.insert(
                    key,
                    UdpNatEntry {
                        generation,
                        state: UdpEntryState::Pending { queued: Vec::new() },
                        last_active_ms: Arc::new(AtomicU64::new(now_ms)),
                        lru_seq,
                    },
                );
                open_gen = Some(generation);
            }
        }

        if inserted_into_empty {
            self.timer_notify.notify_one();
        }

        if let Some((effective_l3_mtu, send_tx)) = active_send {
            if self.maybe_emit_pmtud(
                dst.ip(),
                ip_total_len,
                ip_df,
                effective_l3_mtu,
                raw_pkt.payload(),
            ) {
                return;
            }
            let payload_buf = trim_udp_payload(raw_pkt, udp_payload_offset, udp_payload_len);
            if send_tx.try_send(payload_buf).is_err() {
                trace!(?key, "UDP flow send queue saturated; dropping datagram");
            }
            return;
        }

        let Some(my_gen) = open_gen else {
            return;
        };

        let Ok(open_permit) = Arc::clone(&self.open_permits).try_acquire_owned() else {
            if let Ok(mut guard) = self.inner.lock()
                && guard
                    .flows
                    .get(&key)
                    .is_some_and(|entry| entry.generation == my_gen)
            {
                guard.flows.remove(&key);
            }
            trace!(
                ?key,
                "UDP open task concurrency limit reached; dropping datagram"
            );
            return;
        };

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            if let Ok(mut guard) = self.inner.lock()
                && guard
                    .flows
                    .get(&key)
                    .is_some_and(|entry| entry.generation == my_gen)
            {
                guard.flows.remove(&key);
            }
            return;
        };

        let prefix_cap = if is_v6 { 1232 } else { 68 };
        let first_raw_prefix = raw_pkt.payload()[..raw_pkt.len().min(prefix_cap)].to_vec();
        let first_payload_slice = raw_pkt.payload()[udp_payload_offset..raw_end].to_vec();
        let first_payload_buf = trim_udp_payload(raw_pkt, udp_payload_offset, udp_payload_len);
        let first_queued = QueuedUdpPacket {
            ip_total_len,
            ip_df,
            raw_ip_prefix: first_raw_prefix,
            payload: first_payload_buf,
        };

        let nat = Arc::clone(self);
        let dispatcher = Arc::clone(dispatcher);
        handle.spawn(async move {
            let _open_permit = open_permit;
            let target = TargetAddr::from_socket_addr(dst);
            match dispatcher
                .open_udp_flow(src, target, &first_payload_slice)
                .await
            {
                Err(reject) => {
                    if let Ok(mut guard) = nat.inner.lock()
                        && guard
                            .flows
                            .get(&key)
                            .is_some_and(|entry| entry.generation == my_gen)
                    {
                        guard.flows.remove(&key);
                    }
                    nat.emit_reject_icmp(dst.ip(), reject, &first_queued.raw_ip_prefix);
                }
                Ok(session) => {
                    let overhead = session.datagram.mtu_overhead();
                    let effective_l3_mtu = nat.compute_effective_l3_mtu(is_v6, overhead);
                    let (send_tx, mut send_rx) = mpsc::channel::<PacketBuf>(FLOW_SEND_QUEUE_CAP);
                    let (cancel_tx, mut local_cancel_rx) = watch::channel(false);

                    let (pending_extra, flow_last_active_ms) = {
                        let mut guard = nat.inner.lock().expect("udp nat lock poisoned");
                        let Some(entry) = guard.flows.get_mut(&key) else {
                            return;
                        };
                        // Drop the newly opened session if this Pending slot was evicted or
                        // replaced by a newer generation on the same 4-tuple.
                        if entry.generation != my_gen {
                            return;
                        }
                        let UdpEntryState::Pending { queued } = &mut entry.state else {
                            return;
                        };
                        let extra = std::mem::take(queued);
                        entry.state = UdpEntryState::Active {
                            effective_l3_mtu,
                            send_tx: send_tx.clone(),
                            cancel_tx,
                        };
                        entry
                            .last_active_ms
                            .store(nat.elapsed_ms(Instant::now()), Ordering::Relaxed);
                        (extra, Arc::clone(&entry.last_active_ms))
                    };

                    let datagram: Arc<dyn ProxyDatagram> = Arc::from(session.datagram);
                    let target = session.target;
                    let on_tx = session.on_tx;
                    let on_rx = session.on_rx;
                    let mut ext_cancel_rx = session.cancel_rx;

                    // Spawn the per-flow outbound sender loop so packet ordering is preserved.
                    let send_dgram = Arc::clone(&datagram);
                    let send_target = target.clone();
                    let send_on_tx = on_tx.clone();
                    let mut send_cancel_rx = local_cancel_rx.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = send_cancel_rx.changed() => break,
                                maybe_pkt = send_rx.recv() => {
                                    let Some(pkt) = maybe_pkt else { break; };
                                    let bytes = u64::try_from(pkt.len()).unwrap_or(u64::MAX);
                                    if let Err(err) = send_dgram.send(&send_target, pkt).await {
                                        debug!(?key, %err, "outbound UDP send failed");
                                        break;
                                    }
                                    if let Some(cb) = &send_on_tx {
                                        cb(bytes);
                                    }
                                }
                            }
                        }
                    });

                    // Process the first packet and any packets queued while `open_udp_flow` ran.
                    for pkt in std::iter::once(first_queued).chain(pending_extra) {
                        if nat.maybe_emit_pmtud(
                            dst.ip(),
                            pkt.ip_total_len,
                            pkt.ip_df,
                            effective_l3_mtu,
                            &pkt.raw_ip_prefix,
                        ) {
                            continue;
                        }
                        if send_tx.try_send(pkt.payload).is_err() {
                            break;
                        }
                    }

                    // Run the inbound proxy-to-TUN receive loop until cancelled or closed.
                    let recv_nat = Arc::clone(&nat);
                    tokio::spawn(async move {
                        loop {
                            let recv_res = if let Some(ext_rx) = ext_cancel_rx.as_mut() {
                                tokio::select! {
                                    _ = local_cancel_rx.changed() => break,
                                    _ = ext_rx.changed() => {
                                        if *ext_rx.borrow() {
                                            break;
                                        }
                                        continue;
                                    }
                                    res = datagram.recv() => res,
                                }
                            } else {
                                tokio::select! {
                                    _ = local_cancel_rx.changed() => break,
                                    res = datagram.recv() => res,
                                }
                            };

                            match recv_res {
                                Ok((_remote, rx_payload)) => {
                                    let rx_bytes =
                                        u64::try_from(rx_payload.len()).unwrap_or(u64::MAX);
                                    if let Some(cb) = &on_rx {
                                        cb(rx_bytes);
                                    }
                                    flow_last_active_ms.store(
                                        recv_nat.elapsed_ms(Instant::now()),
                                        Ordering::Relaxed,
                                    );
                                    if let Ok(pkt) = wrap_udp_packet(dst, src, rx_payload) {
                                        recv_nat.emit_outbound(pkt);
                                    }
                                }
                                Err(err) => {
                                    debug!(?key, %err, "outbound UDP recv closed");
                                    break;
                                }
                            }
                        }

                        // Remove the table slot only if it still belongs to `my_gen` so a
                        // replaced newer flow on the same 4-tuple is never deleted.
                        if let Ok(mut guard) = recv_nat.inner.lock()
                            && guard
                                .flows
                                .get(&key)
                                .is_some_and(|entry| entry.generation == my_gen)
                            && let Some(entry) = guard.flows.remove(&key)
                            && let UdpEntryState::Active { cancel_tx, .. } = entry.state
                        {
                            let _ = cancel_tx.send(true);
                        }
                    });
                }
            }
        });
    }

    /// Evicts UDP flows idle for at least `config.udp_idle_timeout`.
    pub(crate) fn evict_idle(&self, now: Instant) {
        let now_ms = self.elapsed_ms(now);
        let timeout_ms =
            u64::try_from(self.config.udp_idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let mut cancels = Vec::new();
        {
            let mut guard = self.inner.lock().expect("udp nat lock poisoned");
            guard.flows.retain(|_, entry| {
                let last_ms = entry.last_active_ms.load(Ordering::Relaxed);
                let expired = now_ms.saturating_sub(last_ms) >= timeout_ms;
                if expired && let UdpEntryState::Active { cancel_tx, .. } = &entry.state {
                    cancels.push(cancel_tx.clone());
                }
                !expired
            });
        }
        for tx in cancels {
            let _ = tx.send(true);
        }
    }
}

fn trim_udp_payload(mut pkt: PacketBuf, offset: usize, payload_len: usize) -> PacketBuf {
    let trailing = pkt.len().saturating_sub(offset.saturating_add(payload_len));
    if trailing == 0 {
        pkt.trim_front(offset);
        pkt
    } else {
        // Rare case where trailing L3 padding bytes follow the UDP payload.
        PacketBuf::from_payload(&pkt.payload()[offset..offset + payload_len])
    }
}

fn find_lru_victim(
    flows: &HashMap<UdpFlowKey, UdpNatEntry>,
) -> Option<(UdpFlowKey, Option<watch::Sender<bool>>)> {
    flows
        .iter()
        .min_by_key(|(_, entry)| entry.lru_seq)
        .map(|(k, entry)| {
            let cancel = match &entry.state {
                UdpEntryState::Active { cancel_tx, .. } => Some(cancel_tx.clone()),
                UdpEntryState::Pending { .. } => None,
            };
            (*k, cancel)
        })
}
