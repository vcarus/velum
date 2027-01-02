//! Comprehensive unit, integration, and `proptest` fuzz tests for `velum-netstack-utun` (V001).

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use velum_core_types::{
    BoxFuture, DialError, PacketBuf, ProxyDatagram, ProxyStream, TargetAddr, TunDevice,
};

use crate::checksum::{
    internet_checksum, ipv4_header_checksum, seq_between, seq_ge, seq_gt, seq_le, seq_lt,
    transport_checksum_v4, transport_checksum_v6, verify_ipv4_header_checksum,
    verify_transport_checksum_v4, verify_transport_checksum_v6,
};
use crate::icmp::{
    ICMPV4_CODE_ADMIN_PROHIBITED, ICMPV4_CODE_FRAG_NEEDED, ICMPV4_CODE_PORT_UNREACHABLE,
    ICMPV4_DEST_UNREACHABLE, ICMPV4_ECHO_REPLY, ICMPV4_ECHO_REQUEST, ICMPV6_CODE_ADMIN_PROHIBITED,
    ICMPV6_CODE_PORT_UNREACHABLE, ICMPV6_DEST_UNREACHABLE, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST,
    ICMPV6_PACKET_TOO_BIG, ICMPV6_REDIRECT, IPV6_MIN_MTU, build_icmpv4_dest_unreachable,
    build_icmpv4_frag_needed, build_icmpv6_dest_unreachable, build_icmpv6_packet_too_big,
};
use crate::stack::{
    NetstackConfig, NetstackEngine, SynVerdict, TunFlowDispatcher, TunReject, TunUdpSession,
};
use crate::tcp_pcb::{
    DEFAULT_TCP_RECV_WINDOW, DEFAULT_TCP_SEND_BUFFER, INITIAL_RTO, LOCAL_WINDOW_SCALE,
    SCALED_TCP_RECV_WINDOW, TIME_WAIT_DURATION, TcpEvent, TcpPcb, TcpState, next_state,
};
use crate::virtual_tcp::VirtualTcpStream;
use crate::wire::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IPV6_DSTOPTS, IPPROTO_IPV6_FRAGMENT,
    IPPROTO_IPV6_HOPOPTS, IPPROTO_IPV6_ROUTING, IPPROTO_TCP, IPPROTO_UDP, IpHeader,
    MAX_TCP_WINDOW_SCALE, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpHeader, TcpOptions,
    TcpSegmentSpec, WireError, build_tcp_packet, build_udp_packet, parse_ip, parse_ipv4,
    parse_ipv6, parse_tcp, parse_udp, prepend_ipv4_header, prepend_ipv6_header,
};

fn _assert_proxy_stream<T: ProxyStream>() {}

#[test]
fn virtual_tcp_stream_implements_proxy_stream() {
    _assert_proxy_stream::<VirtualTcpStream>();
}

// ---------------------------------------------------------------------------
// Mock dispatcher, datagram, and TUN helpers
// ---------------------------------------------------------------------------

struct EchoDatagram {
    overhead: u16,
    sent_count: Arc<AtomicUsize>,
    tx: mpsc::Sender<(TargetAddr, PacketBuf)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(TargetAddr, PacketBuf)>>,
}

impl EchoDatagram {
    fn new(overhead: u16) -> (Self, Arc<AtomicUsize>) {
        let (tx, rx) = mpsc::channel(64);
        let sent_count = Arc::new(AtomicUsize::new(0));
        (
            Self {
                overhead,
                sent_count: Arc::clone(&sent_count),
                tx,
                rx: tokio::sync::Mutex::new(rx),
            },
            sent_count,
        )
    }
}

impl ProxyDatagram for EchoDatagram {
    fn mtu_overhead(&self) -> u16 {
        self.overhead
    }

    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        let target = target.clone();
        Box::pin(async move {
            self.sent_count.fetch_add(1, Ordering::SeqCst);
            self.tx
                .send((target, payload))
                .await
                .map_err(|_| DialError::PreConnect("closed".into()))
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            guard
                .recv()
                .await
                .ok_or_else(|| DialError::PreConnect("closed".into()))
        })
    }
}

type TcpFlowCallback = Box<dyn Fn(VirtualTcpStream, SocketAddr, TargetAddr) + Send + Sync>;
type DnsTcpCallback = Box<dyn Fn(VirtualTcpStream, SocketAddr, SocketAddr) + Send + Sync>;

struct TestDispatcher {
    fake_v4_prefix: [u8; 2],
    syn_verdict: SynVerdict,
    udp_reject: Option<TunReject>,
    udp_overhead: u16,
    udp_sent_counter: Mutex<Option<Arc<AtomicUsize>>>,
    on_tcp: Option<TcpFlowCallback>,
    on_dns_tcp: Option<DnsTcpCallback>,
}

impl Default for TestDispatcher {
    fn default() -> Self {
        Self {
            fake_v4_prefix: [198, 18],
            syn_verdict: SynVerdict::Accept,
            udp_reject: None,
            udp_overhead: 0,
            udp_sent_counter: Mutex::new(None),
            on_tcp: None,
            on_dns_tcp: None,
        }
    }
}

impl TestDispatcher {
    fn last_udp_sent_counter(&self) -> Option<Arc<AtomicUsize>> {
        self.udp_sent_counter.lock().expect("lock").clone()
    }
}

impl TunFlowDispatcher for TestDispatcher {
    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                oct[0] == self.fake_v4_prefix[0] && (oct[1] & 0xfe) == self.fake_v4_prefix[1]
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                segs[0] == 0xfd00 && segs[1] == 0x0198 && segs[2] == 0x0018
            }
        }
    }

    fn handle_dns_udp<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Option<Vec<u8>>> {
        let mut reply = query.to_vec();
        if reply.len() >= 3 {
            // Flip QR bit to indicate a DNS response.
            reply[2] |= 0x80;
        }
        Box::pin(async move { Some(reply) })
    }

    fn spawn_dns_tcp(&self, stream: VirtualTcpStream, src: SocketAddr, dst: SocketAddr) {
        if let Some(cb) = &self.on_dns_tcp {
            cb(stream, src, dst);
        } else {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_ok() {
                    let qlen = usize::from(u16::from_be_bytes(len_buf));
                    let mut body = vec![0u8; qlen];
                    if stream.read_exact(&mut body).await.is_ok() {
                        if body.len() >= 3 {
                            body[2] |= 0x80;
                        }
                        let _ = stream.write_all(&len_buf).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.shutdown().await;
                    }
                }
            });
        }
    }

    fn precheck_tcp_syn(&self, _src: SocketAddr, _dst: TargetAddr) -> SynVerdict {
        self.syn_verdict
    }

    fn spawn_tcp_flow(&self, stream: VirtualTcpStream, src: SocketAddr, dst: TargetAddr) {
        if let Some(cb) = &self.on_tcp {
            cb(stream, src, dst);
        }
    }

    fn open_udp_flow<'a>(
        &'a self,
        _src: SocketAddr,
        dst: TargetAddr,
        _first_payload: &'a [u8],
    ) -> BoxFuture<'a, Result<TunUdpSession, TunReject>> {
        let reject = self.udp_reject;
        let overhead = self.udp_overhead;
        let (dgram, counter) = EchoDatagram::new(overhead);
        *self.udp_sent_counter.lock().expect("lock") = Some(counter);
        Box::pin(async move {
            if let Some(r) = reject {
                return Err(r);
            }
            Ok(TunUdpSession {
                datagram: Box::new(dgram),
                target: dst,
                cancel_rx: None,
                on_tx: None,
                on_rx: None,
            })
        })
    }
}

fn build_icmpv4_echo_request(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> PacketBuf {
    let mut pkt = PacketBuf::from_payload(payload);
    let mut hdr = [0u8; 8];
    hdr[0] = ICMPV4_ECHO_REQUEST;
    hdr[1] = 0;
    hdr[4..6].copy_from_slice(&id.to_be_bytes());
    hdr[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt.prepend(&hdr);
    let cksum = internet_checksum(pkt.payload());
    pkt.payload_mut()[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv4_header(&mut pkt, src, dst, IPPROTO_ICMP, true).expect("ipv4 header");
    pkt
}

fn build_icmpv6_echo_request(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> PacketBuf {
    let mut pkt = PacketBuf::from_payload(payload);
    let mut hdr = [0u8; 8];
    hdr[0] = ICMPV6_ECHO_REQUEST;
    hdr[1] = 0;
    hdr[4..6].copy_from_slice(&id.to_be_bytes());
    hdr[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt.prepend(&hdr);
    let cksum = transport_checksum_v6(src, dst, IPPROTO_ICMPV6, pkt.payload());
    pkt.payload_mut()[2..4].copy_from_slice(&cksum.to_be_bytes());
    prepend_ipv6_header(&mut pkt, src, dst, IPPROTO_ICMPV6).expect("ipv6 header");
    pkt
}

fn parse_outbound_tcp(pkt: &PacketBuf) -> (IpHeader, TcpHeader, Vec<u8>) {
    let (ip, l4) = parse_ip(pkt.payload()).expect("valid outbound IP");
    assert_eq!(ip.protocol(), IPPROTO_TCP);
    let (tcp, body) = parse_tcp(ip.src_ip(), ip.dst_ip(), l4).expect("valid outbound TCP");
    (ip, tcp, body.to_vec())
}

// ---------------------------------------------------------------------------
// 1. Checksum, sequence arithmetic, wire codec, and pure state machine tests
// ---------------------------------------------------------------------------

#[test]
fn checksum_udp_zero_maps_to_ffff_and_ipv6_rejects_zero() {
    let src_v4 = Ipv4Addr::new(198, 18, 0, 1);
    let dst_v4 = Ipv4Addr::new(198, 18, 0, 2);
    // Construct a 10-byte UDP datagram whose one's-complement checksum naturally folds to 0x0000.
    let mut seg = [0u8; 10];
    seg[0..2].copy_from_slice(&1234u16.to_be_bytes());
    seg[2..4].copy_from_slice(&5678u16.to_be_bytes());
    seg[4..6].copy_from_slice(&10u16.to_be_bytes());
    // Compute raw checksum with payload [0, 0], then set payload = raw checksum so total sum = 0xffff -> ~sum = 0x0000.
    let base = transport_checksum_v4(src_v4, dst_v4, IPPROTO_UDP, &seg);
    seg[8..10].copy_from_slice(&base.to_be_bytes());
    let mapped = transport_checksum_v4(src_v4, dst_v4, IPPROTO_UDP, &seg);
    assert_eq!(
        mapped, 0xffff,
        "RFC 768 requires UDP checksum 0x0000 -> 0xffff"
    );
    seg[6..8].copy_from_slice(&mapped.to_be_bytes());
    assert!(verify_transport_checksum_v4(
        src_v4,
        dst_v4,
        IPPROTO_UDP,
        &seg
    ));

    // Zero wire checksum is permitted on IPv4 UDP but forbidden on IPv6 UDP (RFC 8200 Section 8.1).
    seg[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert!(verify_transport_checksum_v4(
        src_v4,
        dst_v4,
        IPPROTO_UDP,
        &seg
    ));
    let src_v6 = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);
    let dst_v6 = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 2);
    assert!(!verify_transport_checksum_v6(
        src_v6,
        dst_v6,
        IPPROTO_UDP,
        &seg
    ));
}

#[test]
fn ipv4_header_checksum_and_fragment_drop() {
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&20u16.to_be_bytes());
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
    hdr[8] = 64;
    hdr[9] = IPPROTO_UDP;
    hdr[12..16].copy_from_slice(&[198, 18, 0, 1]);
    hdr[16..20].copy_from_slice(&[198, 18, 0, 2]);
    let cksum = ipv4_header_checksum(&hdr);
    hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
    assert!(verify_ipv4_header_checksum(&hdr));
    let (parsed, payload) = parse_ipv4(&hdr).expect("valid ipv4");
    assert!(parsed.df);
    assert!(payload.is_empty());

    // Set MF bit -> must drop with WireError::Fragmented.
    hdr[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    hdr[10..12].copy_from_slice(&0u16.to_be_bytes());
    let cksum = ipv4_header_checksum(&hdr);
    hdr[10..12].copy_from_slice(&cksum.to_be_bytes());
    assert_eq!(parse_ipv4(&hdr), Err(WireError::Fragmented));
}

#[test]
fn ipv6_extension_header_skip_limit_and_fragment_drop() {
    let src = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 2);

    // 8 chained extension headers (maximum permitted) followed by UDP.
    let mut body = Vec::new();
    let chain = [
        IPPROTO_IPV6_HOPOPTS,
        IPPROTO_IPV6_ROUTING,
        IPPROTO_IPV6_DSTOPTS,
        IPPROTO_IPV6_HOPOPTS,
        IPPROTO_IPV6_ROUTING,
        IPPROTO_IPV6_DSTOPTS,
        IPPROTO_IPV6_HOPOPTS,
        IPPROTO_IPV6_DSTOPTS,
    ];
    for idx in 0..chain.len() {
        let next = if idx + 1 < chain.len() {
            chain[idx + 1]
        } else {
            IPPROTO_UDP
        };
        body.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
    }
    body.extend_from_slice(&[0, 53, 0, 53, 0, 8, 0, 0]);
    let mut pkt = PacketBuf::from_payload(&body);
    prepend_ipv6_header(&mut pkt, src, dst, chain[0]).expect("ipv6");
    let (hdr, l4) = parse_ipv6(pkt.payload()).expect("8 ext headers allowed");
    assert_eq!(hdr.next_header, IPPROTO_UDP);
    assert_eq!(l4.len(), 8);

    // 9 chained extension headers must be rejected cleanly.
    let mut body9 = vec![IPPROTO_IPV6_HOPOPTS, 0, 0, 0, 0, 0, 0, 0];
    body9.extend_from_slice(&body);
    let mut pkt9 = PacketBuf::from_payload(&body9);
    prepend_ipv6_header(&mut pkt9, src, dst, IPPROTO_IPV6_HOPOPTS).expect("ipv6");
    assert_eq!(
        parse_ipv6(pkt9.payload()),
        Err(WireError::TooManyExtensionHeaders)
    );

    // Fragment header (44) must be dropped cleanly.
    let mut frag_pkt = PacketBuf::from_payload(&[IPPROTO_UDP, 0, 0, 0, 0, 0, 0, 1]);
    prepend_ipv6_header(&mut frag_pkt, src, dst, IPPROTO_IPV6_FRAGMENT).expect("ipv6");
    assert_eq!(parse_ipv6(frag_pkt.payload()), Err(WireError::Fragmented));
}

#[test]
fn tcp_window_scale_option_clamped_to_14() {
    let client: SocketAddr = "198.18.0.10:50000".parse().unwrap();
    let server: SocketAddr = "198.18.0.20:443".parse().unwrap();
    // Build a raw TCP SYN carrying window scale = 25 (> 14) to verify RFC 7323 clamping on parse.
    let mut tcp = [0u8; 24];
    tcp[0..2].copy_from_slice(&client.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&server.port().to_be_bytes());
    tcp[12] = 6 << 4; // 24 bytes
    tcp[13] = TCP_SYN;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[20..24].copy_from_slice(&[1, 3, 3, 25]); // NOP + WScale(25)
    let cksum = match (client.ip(), server.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => transport_checksum_v4(s, d, IPPROTO_TCP, &tcp),
        _ => unreachable!(),
    };
    tcp[16..18].copy_from_slice(&cksum.to_be_bytes());
    let (hdr, body) = parse_tcp(client.ip(), server.ip(), &tcp).expect("valid tcp");
    assert!(body.is_empty());
    assert_eq!(hdr.options.window_scale, Some(MAX_TCP_WINDOW_SCALE));
}

#[test]
fn tcp_state_machine_bfs_reaches_all_states_and_reopens_time_wait() {
    let events = [
        TcpEvent::RecvSyn,
        TcpEvent::RecvAck { acks_fin: false },
        TcpEvent::RecvAck { acks_fin: true },
        TcpEvent::RecvFin { acks_fin: false },
        TcpEvent::RecvFin { acks_fin: true },
        TcpEvent::RecvRst,
        TcpEvent::LocalClose,
        TcpEvent::LocalAbort,
        TcpEvent::TimeWaitExpire,
        TcpEvent::RetransmitTimeout,
    ];
    let mut visited = HashSet::new();
    let mut queue = vec![TcpState::SynReceived];
    visited.insert(TcpState::SynReceived);
    while let Some(st) = queue.pop() {
        for ev in events {
            let nxt = next_state(st, ev);
            if visited.insert(nxt) {
                queue.push(nxt);
            }
        }
    }
    assert_eq!(
        visited.len(),
        9,
        "all 9 TcpState variants must be reachable"
    );
    assert_eq!(
        next_state(TcpState::TimeWait, TcpEvent::RecvSyn),
        TcpState::SynReceived
    );
}

#[test]
fn modular_sequence_wraparound_and_antipode() {
    assert!(seq_lt(u32::MAX, 0));
    assert!(seq_gt(0, u32::MAX));
    assert!(!seq_lt(0, 0x8000_0000));
    assert!(!seq_lt(0x8000_0000, 0));
    assert!(seq_between(u32::MAX - 2, 1, 3));
    assert!(!seq_between(10, 0x8000_0007, 5));
}

// ---------------------------------------------------------------------------
// 2. Proptest fuzzing: arbitrary & structured packets never panic
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn fuzz_ingest_arbitrary_bytes_never_panics(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
        let (engine, _rx) = NetstackEngine::new(NetstackConfig { ipv6_vif: true, ..NetstackConfig::default() }, dispatcher);
        engine.ingest_packet(PacketBuf::from_payload(&raw));
    }

    #[test]
    fn fuzz_structured_ipv4_tcp_udp_never_panics(
        proto_sel in 0u8..3u8,
        flags in any::<u8>(),
        seq in any::<u32>(),
        ack in any::<u32>(),
        window in any::<u16>(),
        src_port in any::<u16>(),
        dst_port in any::<u16>(),
        payload in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
        let (engine, _rx) = NetstackEngine::new(NetstackConfig::default(), dispatcher);
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)), src_port);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 20)), dst_port);
        let pkt = match proto_sel {
            0 => build_udp_packet(src, dst, &payload).unwrap(),
            1 => {
                let spec = TcpSegmentSpec {
                    seq,
                    ack,
                    flags,
                    window,
                    options: TcpOptions { mss: Some(1460), window_scale: Some(7) },
                };
                build_tcp_packet(src, dst, &spec, &payload).unwrap()
            }
            _ => build_icmpv4_echo_request(
                Ipv4Addr::new(198, 18, 0, 10),
                Ipv4Addr::new(198, 18, 0, 1),
                src_port,
                dst_port,
                &payload,
            ),
        };
        engine.ingest_packet(pkt);
    }

    #[test]
    fn fuzz_seq_arithmetic_invariants(a in any::<u32>(), b in any::<u32>(), x in any::<u32>()) {
        prop_assert!(!(seq_lt(a, b) && seq_lt(b, a)));
        prop_assert_eq!(seq_lt(a, b), seq_gt(b, a));
        prop_assert_eq!(seq_le(a, b), a == b || seq_lt(a, b));
        prop_assert_eq!(seq_ge(a, b), a == b || seq_gt(a, b));
        if seq_between(a, x, b) {
            prop_assert!(seq_le(a, x));
            prop_assert!(seq_le(x, b));
        }
    }
}

// ---------------------------------------------------------------------------
// 3. ICMPv4 & ICMPv6 Fake-IP Echo Reply & ipv6_vif gating
// ---------------------------------------------------------------------------

#[tokio::test]
async fn icmpv4_and_icmpv6_fake_ip_echo_reply() {
    let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
    let cfg = NetstackConfig {
        ipv6_vif: true,
        ..NetstackConfig::default()
    };
    let (engine, mut rx) = NetstackEngine::new(cfg, dispatcher);

    // IPv4 Fake-IP ping.
    let req4 = build_icmpv4_echo_request(
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 18, 0, 99),
        0x1234,
        7,
        b"velum-ping-v4",
    );
    engine.ingest_packet(req4);
    let rep4 = rx.try_recv().expect("icmpv4 echo reply");
    let (ip4, l4) = parse_ip(rep4.payload()).expect("valid ipv4");
    assert_eq!(ip4.src_ip(), IpAddr::V4(Ipv4Addr::new(198, 18, 0, 99)));
    assert_eq!(ip4.dst_ip(), IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));
    assert_eq!(l4[0], ICMPV4_ECHO_REPLY);
    assert_eq!(l4[1], 0);
    assert_eq!(internet_checksum(l4), 0);
    assert_eq!(&l4[8..], b"velum-ping-v4");

    // IPv6 Fake-IP ping.
    let client6 = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);
    let fake6 = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 0x42);
    let req6 = build_icmpv6_echo_request(client6, fake6, 0xbeef, 3, b"velum-ping-v6");
    engine.ingest_packet(req6);
    let rep6 = rx.try_recv().expect("icmpv6 echo reply");
    let (ip6, l4_6) = parse_ip(rep6.payload()).expect("valid ipv6");
    assert_eq!(ip6.src_ip(), IpAddr::V6(fake6));
    assert_eq!(ip6.dst_ip(), IpAddr::V6(client6));
    assert_eq!(l4_6[0], ICMPV6_ECHO_REPLY);
    assert_eq!(l4_6[1], 0);
    assert!(verify_transport_checksum_v6(
        fake6,
        client6,
        IPPROTO_ICMPV6,
        l4_6
    ));
    assert_eq!(&l4_6[8..], b"velum-ping-v6");
}

#[tokio::test]
async fn unexpected_ipv6_rejected_when_ipv6_vif_false_and_works_when_true() {
    let client6: SocketAddr = "[fd00:198:18::1]:40000".parse().unwrap();
    let server6: SocketAddr = "[2001:db8::53]:443".parse().unwrap();

    // Case 1: ipv6_vif = false -> immediate ICMPv6 Dest Unreachable (Admin Prohibited, Type 1 Code 1).
    let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
    let (engine_off, mut rx_off) = NetstackEngine::new(
        NetstackConfig {
            ipv6_vif: false,
            ..NetstackConfig::default()
        },
        dispatcher,
    );
    let udp6 = build_udp_packet(client6, server6, b"hello-v6").unwrap();
    engine_off.ingest_packet(udp6);
    let unreach = rx_off.try_recv().expect("icmpv6 unreachable");
    assert!(unreach.len() <= usize::from(IPV6_MIN_MTU));
    let (ip, l4) = parse_ip(unreach.payload()).expect("valid ipv6");
    assert_eq!(ip.protocol(), IPPROTO_ICMPV6);
    assert_eq!(l4[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(l4[1], ICMPV6_CODE_ADMIN_PROHIBITED);
    assert_eq!(engine_off.udp_flow_count(), 0);

    // Case 2: ipv6_vif = true -> full IPv6 UDP and TCP flow round-trips succeed.
    let disp_on = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(|mut stream, _, _| {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        })),
        ..TestDispatcher::default()
    });
    let (engine_on, mut rx_on) = NetstackEngine::new(
        NetstackConfig {
            ipv6_vif: true,
            ..NetstackConfig::default()
        },
        disp_on,
    );

    // IPv6 UDP round-trip.
    engine_on.ingest_packet(build_udp_packet(client6, server6, b"udp-v6-echo").unwrap());
    let reply_udp = tokio::time::timeout(Duration::from_secs(2), rx_on.recv())
        .await
        .expect("timeout")
        .expect("reply");
    let (rip, rl4) = parse_ip(reply_udp.payload()).unwrap();
    let (ru, rbody) = parse_udp(rip.src_ip(), rip.dst_ip(), rl4).unwrap();
    assert_eq!(ru.src_port, server6.port());
    assert_eq!(ru.dst_port, client6.port());
    assert_eq!(rbody, b"udp-v6-echo");

    // IPv6 TCP handshake + echo.
    let syn = build_tcp_packet(
        client6,
        server6,
        &TcpSegmentSpec {
            seq: 1000,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            options: TcpOptions {
                mss: Some(1440),
                window_scale: Some(2),
            },
        },
        &[],
    )
    .unwrap();
    engine_on.ingest_packet(syn);
    let syn_ack_pkt = rx_on.recv().await.unwrap();
    let (_, syn_ack, _) = parse_outbound_tcp(&syn_ack_pkt);
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
    assert_eq!(syn_ack.ack, 1001);

    let ack_data = build_tcp_packet(
        client6,
        server6,
        &TcpSegmentSpec {
            seq: 1001,
            ack: syn_ack.seq.wrapping_add(1),
            flags: TCP_ACK | TCP_PSH,
            window: 65535,
            options: TcpOptions::default(),
        },
        b"tcp-v6-echo",
    )
    .unwrap();
    engine_on.ingest_packet(ack_data);

    let mut echoed = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while echoed.len() < b"tcp-v6-echo".len() {
        let pkt = tokio::time::timeout_at(deadline, rx_on.recv())
            .await
            .expect("echo timeout")
            .unwrap();
        let (_, _, body) = parse_outbound_tcp(&pkt);
        echoed.extend_from_slice(&body);
    }
    assert_eq!(echoed, b"tcp-v6-echo");
}

// ---------------------------------------------------------------------------
// 4. UDP & TCP Port-53 DNS Hijack
// ---------------------------------------------------------------------------

#[tokio::test]
async fn udp_and_tcp_port_53_dns_hijack() {
    let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), dispatcher);

    // UDP port 53 hijack.
    let client: SocketAddr = "198.18.0.1:51000".parse().unwrap();
    let dns_dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let query = [0xab, 0xcd, 0x01, 0x00, 0x00, 0x01];
    engine.ingest_packet(build_udp_packet(client, dns_dst, &query).unwrap());
    let resp_pkt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("dns udp timeout")
        .unwrap();
    let (ip, l4) = parse_ip(resp_pkt.payload()).unwrap();
    let (uh, body) = parse_udp(ip.src_ip(), ip.dst_ip(), l4).unwrap();
    assert_eq!(ip.src_ip(), dns_dst.ip());
    assert_eq!(uh.src_port, 53);
    assert_eq!(body[2] & 0x80, 0x80);
    assert_eq!(engine.udp_flow_count(), 0);

    // TCP port 53 hijack.
    let client_tcp: SocketAddr = "198.18.0.1:51001".parse().unwrap();
    let syn = build_tcp_packet(
        client_tcp,
        dns_dst,
        &TcpSegmentSpec {
            seq: 500,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            options: TcpOptions::default(),
        },
        &[],
    )
    .unwrap();
    engine.ingest_packet(syn);
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query);
    let req = build_tcp_packet(
        client_tcp,
        dns_dst,
        &TcpSegmentSpec {
            seq: 501,
            ack: syn_ack.seq.wrapping_add(1),
            flags: TCP_ACK | TCP_PSH,
            window: 65535,
            options: TcpOptions::default(),
        },
        &framed,
    )
    .unwrap();
    engine.ingest_packet(req);

    let mut dns_reply = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while dns_reply.len() < framed.len() {
        let pkt = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("dns tcp timeout")
            .unwrap();
        let (_, _, body) = parse_outbound_tcp(&pkt);
        dns_reply.extend_from_slice(&body);
    }
    assert_eq!(&dns_reply[..2], &framed[..2]);
    assert_eq!(dns_reply[4] & 0x80, 0x80);
}

// ---------------------------------------------------------------------------
// 5. block-quic & policy REJECT instant ICMP Port Unreachable / Admin Prohibited
// ---------------------------------------------------------------------------

#[tokio::test]
async fn block_quic_and_policy_reject_emit_instant_icmp() {
    let client4: SocketAddr = "198.18.0.1:52000".parse().unwrap();
    let quic4: SocketAddr = "198.18.0.77:443".parse().unwrap();

    // BlockQuic -> ICMPv4 Type 3 Code 3 (Port Unreachable).
    let disp_quic: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher {
        udp_reject: Some(TunReject::BlockQuic),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp_quic);
    engine.ingest_packet(build_udp_packet(client4, quic4, b"quic-initial").unwrap());
    let icmp_pkt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timeout")
        .unwrap();
    let (ip, l4) = parse_ip(icmp_pkt.payload()).unwrap();
    assert_eq!(ip.protocol(), IPPROTO_ICMP);
    assert_eq!(l4[0], ICMPV4_DEST_UNREACHABLE);
    assert_eq!(l4[1], ICMPV4_CODE_PORT_UNREACHABLE);
    assert_eq!(internet_checksum(l4), 0);

    // PolicyReject on IPv6 -> ICMPv6 Type 1 Code 1 (Admin Prohibited).
    let disp_rej: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher {
        udp_reject: Some(TunReject::PolicyReject),
        ..TestDispatcher::default()
    });
    let (engine6, mut rx6) = NetstackEngine::new(
        NetstackConfig {
            ipv6_vif: true,
            ..NetstackConfig::default()
        },
        disp_rej,
    );
    let client6: SocketAddr = "[fd00:198:18::1]:52001".parse().unwrap();
    let dst6: SocketAddr = "[fd00:198:18::88]:443".parse().unwrap();
    engine6.ingest_packet(build_udp_packet(client6, dst6, b"blocked").unwrap());
    let icmp6_pkt = tokio::time::timeout(Duration::from_secs(2), rx6.recv())
        .await
        .expect("timeout")
        .unwrap();
    let (ip6, l4_6) = parse_ip(icmp6_pkt.payload()).unwrap();
    assert_eq!(ip6.protocol(), IPPROTO_ICMPV6);
    assert_eq!(l4_6[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(l4_6[1], ICMPV6_CODE_ADMIN_PROHIBITED);

    // PolicyReject on IPv4 -> ICMPv4 Type 3 Code 13 (Admin Prohibited).
    let disp_rej4: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher {
        udp_reject: Some(TunReject::PolicyReject),
        ..TestDispatcher::default()
    });
    let (engine4, mut rx4) = NetstackEngine::new(NetstackConfig::default(), disp_rej4);
    engine4.ingest_packet(build_udp_packet(client4, quic4, b"blocked4").unwrap());
    let icmp4_pkt = tokio::time::timeout(Duration::from_secs(2), rx4.recv())
        .await
        .expect("timeout")
        .unwrap();
    let (_, l4_4) = parse_ip(icmp4_pkt.payload()).unwrap();
    assert_eq!(l4_4[0], ICMPV4_DEST_UNREACHABLE);
    assert_eq!(l4_4[1], ICMPV4_CODE_ADMIN_PROHIBITED);

    // BlockQuic on IPv6 -> ICMPv6 Type 1 Code 4 (Port Unreachable).
    let disp_q6: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher {
        udp_reject: Some(TunReject::BlockQuic),
        ..TestDispatcher::default()
    });
    let (engine_q6, mut rx_q6) = NetstackEngine::new(
        NetstackConfig {
            ipv6_vif: true,
            ..NetstackConfig::default()
        },
        disp_q6,
    );
    engine_q6.ingest_packet(build_udp_packet(client6, dst6, b"quic6").unwrap());
    let q6_pkt = tokio::time::timeout(Duration::from_secs(2), rx_q6.recv())
        .await
        .expect("timeout")
        .unwrap();
    let (_, l4_q6) = parse_ip(q6_pkt.payload()).unwrap();
    assert_eq!(l4_q6[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(l4_q6[1], ICMPV6_CODE_PORT_UNREACHABLE);
}

// ---------------------------------------------------------------------------
// 6. Tunnel PMTUD: ICMPv4 Fragmentation Needed & ICMPv6 Packet Too Big
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tunnel_pmtud_ipv4_frag_needed_and_ipv6_packet_too_big() {
    let overhead = 78u16; // link_mtu 1500 - 78 = 1422
    let expected_mtu = 1500u16 - overhead;

    // IPv4 DF oversized UDP packet -> ICMPv4 Type 3 Code 4 carrying Next-Hop MTU 1422.
    let disp4 = Arc::new(TestDispatcher {
        udp_overhead: overhead,
        ..TestDispatcher::default()
    });
    let (engine4, mut rx4) = NetstackEngine::new(NetstackConfig::default(), disp4.clone());
    let client4: SocketAddr = "198.18.0.1:53000".parse().unwrap();
    let dst4: SocketAddr = "198.18.0.50:443".parse().unwrap();
    // IPv4(20) + UDP(8) + 1432 = 1460 > 1422.
    let big_v4 = build_udp_packet(client4, dst4, &vec![0x5a; 1432]).unwrap();
    assert_eq!(big_v4.len(), 1460);
    engine4.ingest_packet(big_v4);

    let icmp4 = tokio::time::timeout(Duration::from_secs(2), rx4.recv())
        .await
        .expect("icmpv4 pmtud timeout")
        .unwrap();
    let (ip, l4) = parse_ip(icmp4.payload()).unwrap();
    assert_eq!(ip.protocol(), IPPROTO_ICMP);
    assert_eq!(l4[0], ICMPV4_DEST_UNREACHABLE);
    assert_eq!(l4[1], ICMPV4_CODE_FRAG_NEEDED);
    assert_eq!(u16::from_be_bytes([l4[6], l4[7]]), expected_mtu);
    assert_eq!(internet_checksum(l4), 0);
    // Original IPv4 header (20 B) + 8 L4 bytes quoted = 28 B after 8 B ICMP header.
    assert_eq!(l4.len(), 8 + 20 + 8);
    // Oversized packet must NOT be forwarded to datagram.send.
    assert_eq!(
        disp4
            .last_udp_sent_counter()
            .unwrap()
            .load(Ordering::SeqCst),
        0
    );

    // Subsequent packet within 1422 bytes IS forwarded and echoed back.
    let ok_v4 = build_udp_packet(client4, dst4, &vec![0x33; 1300]).unwrap();
    engine4.ingest_packet(ok_v4);
    let echo4 = tokio::time::timeout(Duration::from_secs(2), rx4.recv())
        .await
        .expect("echo timeout")
        .unwrap();
    let (eip, el4) = parse_ip(echo4.payload()).unwrap();
    let (_, ebody) = parse_udp(eip.src_ip(), eip.dst_ip(), el4).unwrap();
    assert_eq!(ebody.len(), 1300);
    assert_eq!(
        disp4
            .last_udp_sent_counter()
            .unwrap()
            .load(Ordering::SeqCst),
        1
    );

    // IPv6 oversized UDP packet with large overhead clamping MTU to >= 1280.
    let disp6 = Arc::new(TestDispatcher {
        udp_overhead: 300, // 1500 - 300 = 1200 -> clamped to 1280
        ..TestDispatcher::default()
    });
    let (engine6, mut rx6) = NetstackEngine::new(
        NetstackConfig {
            ipv6_vif: true,
            ..NetstackConfig::default()
        },
        disp6.clone(),
    );
    let client6: SocketAddr = "[fd00:198:18::1]:53001".parse().unwrap();
    let dst6: SocketAddr = "[fd00:198:18::50]:443".parse().unwrap();
    // IPv6(40) + UDP(8) + 1400 = 1448 > 1280.
    let big_v6 = build_udp_packet(client6, dst6, &vec![0x7c; 1400]).unwrap();
    engine6.ingest_packet(big_v6);
    let ptb = tokio::time::timeout(Duration::from_secs(2), rx6.recv())
        .await
        .expect("icmpv6 ptb timeout")
        .unwrap();
    assert!(
        ptb.len() <= usize::from(IPV6_MIN_MTU),
        "RFC 4443 Section 3.2 requires ICMPv6 PTB <= 1280 bytes"
    );
    let (ip6, l4_6) = parse_ip(ptb.payload()).unwrap();
    assert_eq!(ip6.protocol(), IPPROTO_ICMPV6);
    assert_eq!(l4_6[0], ICMPV6_PACKET_TOO_BIG);
    assert_eq!(l4_6[1], 0);
    let reported_mtu = u32::from_be_bytes([l4_6[4], l4_6[5], l4_6[6], l4_6[7]]);
    assert_eq!(reported_mtu, 1280);
    assert_eq!(
        disp6
            .last_udp_sent_counter()
            .unwrap()
            .load(Ordering::SeqCst),
        0
    );
}

// ---------------------------------------------------------------------------
// 7. VirtualTcp: 512 KiB bidirectional transfer, OOO, RTO, zero-window, half-close,
//    TIME_WAIT SYN reopen, SYN -> RST, late abort_with_rst, and 500 idle PCBs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn virtual_tcp_512kib_bidirectional_transfer_with_window_scale() {
    const TOTAL: usize = 512 * 1024;
    let payload: Vec<u8> = (0..TOTAL).map(|i| u8::try_from(i % 251).unwrap()).collect();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let done_tx = Arc::new(Mutex::new(Some(done_tx)));
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |mut stream, _, _| {
            let done_tx = Arc::clone(&done_tx);
            tokio::spawn(async move {
                // Echo everything received from the client straight back.
                let mut recvd = Vec::with_capacity(TOTAL);
                let mut buf = [0u8; 8192];
                while recvd.len() < TOTAL {
                    let n = stream.read(&mut buf).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    recvd.extend_from_slice(&buf[..n]);
                    stream.write_all(&buf[..n]).await.expect("write");
                }
                let _ = stream.shutdown().await;
                if let Some(tx) = done_tx.lock().unwrap().take() {
                    let _ = tx.send(recvd);
                }
            });
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);

    let client: SocketAddr = "198.18.0.1:60000".parse().unwrap();
    let server: SocketAddr = "198.18.0.99:443".parse().unwrap();
    let mut client_seq: u32 = 10_000;
    let peer_wscale: u8 = 4;

    // 1. SYN with MSS 1460 and Window Scale 4.
    let syn = build_tcp_packet(
        client,
        server,
        &TcpSegmentSpec {
            seq: client_seq,
            ack: 0,
            flags: TCP_SYN,
            window: 65535,
            options: TcpOptions {
                mss: Some(1460),
                window_scale: Some(peer_wscale),
            },
        },
        &[],
    )
    .unwrap();
    engine.ingest_packet(syn);
    client_seq = client_seq.wrapping_add(1);

    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
    assert_eq!(syn_ack.ack, client_seq);
    assert!(syn_ack.options.window_scale.is_some());
    let mut server_next_seq = syn_ack.seq.wrapping_add(1);

    // 2. Final handshake ACK advertising 256 KiB window (16384 << 4).
    let ack = build_tcp_packet(
        client,
        server,
        &TcpSegmentSpec {
            seq: client_seq,
            ack: server_next_seq,
            flags: TCP_ACK,
            window: 16384,
            options: TcpOptions::default(),
        },
        &[],
    )
    .unwrap();
    engine.ingest_packet(ack);

    // 3. Stream 512 KiB in 1460-byte chunks while draining echoed segments and ACKing them.
    let mut offset = 0usize;
    let mut echoed = Vec::with_capacity(TOTAL);
    while offset < TOTAL || echoed.len() < TOTAL {
        // Feed up to 4 segments per iteration to let the async echo task drain & open rwnd.
        for _ in 0..4 {
            if offset >= TOTAL {
                break;
            }
            let end = (offset + 1460).min(TOTAL);
            let seg = build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: client_seq,
                    ack: server_next_seq,
                    flags: TCP_ACK,
                    window: 16384,
                    options: TcpOptions::default(),
                },
                &payload[offset..end],
            )
            .unwrap();
            engine.ingest_packet(seg);
            client_seq = client_seq.wrapping_add(u32::try_from(end - offset).unwrap());
            offset = end;
        }
        tokio::task::yield_now().await;

        let mut ack_needed = false;
        while let Ok(pkt) = rx.try_recv() {
            let (_, th, body) = parse_outbound_tcp(&pkt);
            if !body.is_empty() && th.seq == server_next_seq {
                echoed.extend_from_slice(&body);
                server_next_seq = server_next_seq.wrapping_add(u32::try_from(body.len()).unwrap());
                ack_needed = true;
            }
            if th.is_fin()
                && th.seq.wrapping_add(u32::try_from(body.len()).unwrap()) == server_next_seq
            {
                server_next_seq = server_next_seq.wrapping_add(1);
                ack_needed = true;
            }
        }
        if ack_needed {
            let ack_pkt = build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: client_seq,
                    ack: server_next_seq,
                    flags: TCP_ACK,
                    window: 16384,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap();
            engine.ingest_packet(ack_pkt);
        } else if echoed.len() < TOTAL {
            let pkt = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("512 KiB echo timeout")
                .unwrap();
            let (_, th, body) = parse_outbound_tcp(&pkt);
            if !body.is_empty() && th.seq == server_next_seq {
                echoed.extend_from_slice(&body);
                server_next_seq = server_next_seq.wrapping_add(u32::try_from(body.len()).unwrap());
                let ack_pkt = build_tcp_packet(
                    client,
                    server,
                    &TcpSegmentSpec {
                        seq: client_seq,
                        ack: server_next_seq,
                        flags: TCP_ACK,
                        window: 16384,
                        options: TcpOptions::default(),
                    },
                    &[],
                )
                .unwrap();
                engine.ingest_packet(ack_pkt);
            }
        }
    }

    let server_recvd = tokio::time::timeout(Duration::from_secs(2), done_rx)
        .await
        .expect("server done timeout")
        .unwrap();
    assert_eq!(server_recvd, payload);
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn virtual_tcp_out_of_order_reassembly() {
    let (res_tx, res_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let res_tx = Arc::new(Mutex::new(Some(res_tx)));
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |mut stream, _, _| {
            let res_tx = Arc::clone(&res_tx);
            tokio::spawn(async move {
                let mut out = vec![0u8; 15];
                stream.read_exact(&mut out).await.unwrap();
                if let Some(tx) = res_tx.lock().unwrap().take() {
                    let _ = tx.send(out);
                }
            });
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let client: SocketAddr = "198.18.0.1:60100".parse().unwrap();
    let server: SocketAddr = "198.18.0.99:80".parse().unwrap();

    // Handshake.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 100,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    let s_ack = syn_ack.seq.wrapping_add(1);
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 101,
                ack: s_ack,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );

    // Send segments 3 ("CCCCC"), 2 ("BBBBB"), then 1 ("AAAAA") out of order.
    for (seq, chunk) in [(111u32, b"CCCCC"), (106u32, b"BBBBB")] {
        engine.ingest_packet(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq,
                    ack: s_ack,
                    flags: TCP_ACK,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                chunk,
            )
            .unwrap(),
        );
        let (_, dup_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
        assert_eq!(
            dup_ack.ack, 101,
            "OOO segment must elicit dup ACK at RCV.NXT"
        );
    }

    // Now deliver missing segment 1 -> RCV.NXT jumps straight to 116.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 101,
                ack: s_ack,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            b"AAAAA",
        )
        .unwrap(),
    );
    let (_, cum_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(cum_ack.ack, 116);

    let reassembled = tokio::time::timeout(Duration::from_secs(2), res_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reassembled, b"AAAAABBBBBCCCCC");
}

#[tokio::test]
async fn virtual_tcp_rto_exponential_backoff_recovery() {
    let (keep_tx, _keep_rx) = mpsc::unbounded_channel::<VirtualTcpStream>();
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |mut stream, _, _| {
            let keep_tx = keep_tx.clone();
            tokio::spawn(async move {
                let _ = stream.write_all(b"retransmit-me").await;
                // Keep stream alive so Drop does not enqueue FIN during the RTO test.
                let _ = keep_tx.send(stream);
            });
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let client: SocketAddr = "198.18.0.1:60200".parse().unwrap();
    let server: SocketAddr = "198.18.0.99:80".parse().unwrap();

    let t0 = Instant::now();
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    let s_seq = syn_ack.seq.wrapping_add(1);
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: s_seq,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );

    // Receive initial transmission and simulate loss by NOT ACKing it.
    let first_pkt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let (_, first_hdr, first_body) = parse_outbound_tcp(&first_pkt);
    assert_eq!(first_body, b"retransmit-me");

    // Advance clock past INITIAL_RTO (200 ms) -> first retransmission fires.
    let t1 = Instant::now() + INITIAL_RTO + Duration::from_millis(50);
    engine.tick(t1);
    let rtx1 = rx.try_recv().expect("first RTO retransmit");
    let (_, rtx1_hdr, rtx1_body) = parse_outbound_tcp(&rtx1);
    assert_eq!(rtx1_hdr.seq, first_hdr.seq);
    assert_eq!(rtx1_body, b"retransmit-me");

    // Only 250 ms after t1 (less than doubled 400 ms RTO) -> no premature retransmit.
    engine.tick(t1 + Duration::from_millis(250));
    assert!(
        rx.try_recv().is_err(),
        "exponential backoff must wait 400 ms"
    );

    // Past 400 ms -> second retransmission fires.
    engine.tick(t1 + Duration::from_millis(450));
    let rtx2 = rx.try_recv().expect("second RTO retransmit");
    let (_, rtx2_hdr, rtx2_body) = parse_outbound_tcp(&rtx2);
    assert_eq!(rtx2_hdr.seq, first_hdr.seq);
    assert_eq!(rtx2_body, b"retransmit-me");

    // Client ACKs the retransmitted segment -> timer clears cleanly.
    let ack_end = first_hdr
        .seq
        .wrapping_add(u32::try_from(first_body.len()).unwrap());
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: ack_end,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t1 + Duration::from_millis(500),
    );
    engine.tick(t1 + Duration::from_secs(5));
    assert!(rx.try_recv().is_err(), "no retransmit after ACK");
}

#[tokio::test]
async fn virtual_tcp_zero_window_backpressure_and_probe() {
    let (stream_tx, stream_rx) = tokio::sync::oneshot::channel::<VirtualTcpStream>();
    let stream_tx = Arc::new(Mutex::new(Some(stream_tx)));
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            if let Some(tx) = stream_tx.lock().unwrap().take() {
                let _ = tx.send(stream);
            }
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let client: SocketAddr = "198.18.0.1:60300".parse().unwrap();
    let server: SocketAddr = "198.18.0.99:443".parse().unwrap();

    // Handshake without Window Scale so wire window == exact remaining bytes.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    let s_ack = syn_ack.seq.wrapping_add(1);
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 2,
                ack: s_ack,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let mut stream = stream_rx.await.unwrap();

    // Fill the entire 64 KiB receive buffer without reading from `stream`.
    let mut cseq = 2u32;
    let mut remaining = DEFAULT_TCP_RECV_WINDOW;
    let mut last_wnd = u16::MAX;
    while remaining > 0 {
        let chunk_len = remaining.min(1024);
        engine.ingest_packet(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: cseq,
                    ack: s_ack,
                    flags: TCP_ACK,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                &vec![0x41; chunk_len],
            )
            .unwrap(),
        );
        cseq = cseq.wrapping_add(u32::try_from(chunk_len).unwrap());
        remaining -= chunk_len;
        let (_, ack_hdr, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
        last_wnd = ack_hdr.window;
    }
    assert_eq!(
        last_wnd, 0,
        "advertised rwnd must drop to 0 when stream queue is full"
    );

    // Send a 1-byte zero-window probe: must answer with ACK at unchanged RCV.NXT and window=0.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: cseq,
                ack: s_ack,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            b"Z",
        )
        .unwrap(),
    );
    let (_, probe_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(probe_ack.ack, cseq);
    assert_eq!(probe_ack.window, 0);

    // Drain the stream -> VirtualTcp must immediately emit a window-update ACK with window > 0.
    let mut drained = vec![0u8; DEFAULT_TCP_RECV_WINDOW];
    stream.read_exact(&mut drained).await.unwrap();
    let (_, reopen_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert!(
        reopen_ack.window > 0,
        "draining recv_queue must emit window update"
    );

    // Now the probed byte succeeds and is delivered cleanly.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: cseq,
                ack: s_ack,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            b"Z",
        )
        .unwrap(),
    );
    let mut z = [0u8; 1];
    stream.read_exact(&mut z).await.unwrap();
    assert_eq!(&z, b"Z");
}

#[tokio::test]
async fn virtual_tcp_half_close_time_wait_syn_reopen_reject_rst_and_abort() {
    let client: SocketAddr = "198.18.0.1:60400".parse().unwrap();
    let server: SocketAddr = "198.18.0.99:443".parse().unwrap();

    // 1. SynVerdict::RejectRst emits immediate RST|ACK with 0 PCBs allocated.
    let disp_rej: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher {
        syn_verdict: SynVerdict::RejectRst,
        ..TestDispatcher::default()
    });
    let (engine_rej, mut rx_rej) = NetstackEngine::new(NetstackConfig::default(), disp_rej);
    engine_rej.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 777,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, rst_hdr, _) = parse_outbound_tcp(&rx_rej.recv().await.unwrap());
    assert_eq!(rst_hdr.flags, TCP_RST | TCP_ACK);
    assert_eq!(rst_hdr.ack, 778);
    assert_eq!(engine_rej.tcp_flow_count(), 0);

    // 2. Half-close FIN + 4-way close into TIME_WAIT + RFC 1122 Section 4.2.2.13 SYN reopening + late RST.
    let (tx_streams, mut rx_streams) = mpsc::unbounded_channel::<VirtualTcpStream>();
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            let _ = tx_streams.send(stream);
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let t0 = Instant::now();

    // First connection handshake.
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let (_, syn_ack1, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    let s1_seq = syn_ack1.seq.wrapping_add(1);
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: s1_seq,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let mut stream1 = rx_streams.recv().await.unwrap();

    // Local half-close sends FIN|ACK while peer can still send bytes before its own FIN.
    stream1.shutdown().await.unwrap();
    let (_, fin_hdr, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert!(fin_hdr.is_fin() && fin_hdr.is_ack());
    let s1_after_fin = fin_hdr.seq.wrapping_add(1);

    // Client ACKs our FIN and sends trailing data + its own FIN -> transitions to TimeWait.
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: s1_after_fin,
                flags: TCP_ACK | TCP_FIN,
                window: 65535,
                options: TcpOptions::default(),
            },
            b"tail",
        )
        .unwrap(),
        t0,
    );
    let (_, tw_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(tw_ack.ack, 1001 + 4 + 1);
    let mut tail = Vec::new();
    stream1.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"tail");
    assert_eq!(engine.tcp_flow_count(), 1, "flow must now sit in TIME_WAIT");

    // RFC 1122 Section 4.2.2.13: fresh SYN on the exact same 4-tuple reopens TIME_WAIT immediately.
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 50_000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0 + Duration::from_secs(1),
    );
    let (_, syn_ack2, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(syn_ack2.flags, TCP_SYN | TCP_ACK);
    assert_eq!(syn_ack2.ack, 50_001);
    assert!(
        seq_gt(syn_ack2.seq, s1_after_fin),
        "reopened ISN must advance past old SND.NXT"
    );

    // Complete handshake for reopened flow and drop stale stream1 handle (must NOT disturb flow 2).
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 50_001,
                ack: syn_ack2.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0 + Duration::from_secs(1),
    );
    let stream2 = rx_streams.recv().await.unwrap();
    drop(stream1);
    assert_eq!(engine.tcp_flow_count(), 1);

    // Late proxy REJECT calls `abort_with_rst()` -> immediate RST|ACK and PCB removed.
    stream2.abort_with_rst();
    let (_, late_rst, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(late_rst.flags, TCP_RST | TCP_ACK);
    assert_eq!(engine.tcp_flow_count(), 0);

    // Verify TIME_WAIT expiration removes PCB after TIME_WAIT_DURATION.
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 90_000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let (_, sa3, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 90_001,
                ack: sa3.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let mut stream3 = rx_streams.recv().await.unwrap();
    stream3.shutdown().await.unwrap();
    let (_, fin3, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 90_001,
                ack: fin3.seq.wrapping_add(1),
                flags: TCP_ACK | TCP_FIN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let _ = rx.recv().await.unwrap();
    assert_eq!(engine.tcp_flow_count(), 1);
    engine.tick(t0 + TIME_WAIT_DURATION + Duration::from_secs(1));
    assert_eq!(engine.tcp_flow_count(), 0);
}

#[tokio::test]
async fn five_hundred_idle_pcbs_stay_under_4mb_with_zero_payload_heap() {
    let streams = Arc::new(Mutex::new(Vec::with_capacity(500)));
    let streams_cb = Arc::clone(&streams);
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            streams_cb.lock().unwrap().push(stream);
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let server: SocketAddr = "198.18.0.99:443".parse().unwrap();

    for i in 0u16..500u16 {
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 20_000 + i);
        engine.ingest_packet(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: 1000,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
        );
        let (_, sa, _) = parse_outbound_tcp(&rx.try_recv().unwrap());
        engine.ingest_packet(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: 1001,
                    ack: sa.seq.wrapping_add(1),
                    flags: TCP_ACK,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
        );
    }

    assert_eq!(engine.tcp_flow_count(), 500);
    assert_eq!(
        engine.tcp_pcb_heap_bytes(),
        0,
        "idle TCP PCBs must allocate 0 B in payload queues"
    );
    let inline_bytes = 500 * std::mem::size_of::<TcpPcb>();
    assert!(
        inline_bytes < 4 * 1024 * 1024,
        "500 idle PCBs inline footprint {inline_bytes} B must be well under 4 MB"
    );
}

// ---------------------------------------------------------------------------
// 8. NetstackEngine::run_tun_pump integration test with mock TunDevice
// ---------------------------------------------------------------------------

struct MockTun {
    in_rx: tokio::sync::Mutex<mpsc::Receiver<PacketBuf>>,
    out_tx: mpsc::Sender<PacketBuf>,
}

impl TunDevice for MockTun {
    fn mtu(&self) -> u16 {
        crate::DEFAULT_UTUN_MTU
    }

    fn recv_batch<'a>(&'a self, out: &'a mut Vec<PacketBuf>) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut guard = self.in_rx.lock().await;
            match guard.recv().await {
                Some(pkt) => {
                    out.push(pkt);
                    Ok(1)
                }
                None => Ok(0),
            }
        })
    }

    fn send_batch<'a>(&'a self, packets: &'a [PacketBuf]) -> BoxFuture<'a, io::Result<usize>> {
        let owned = packets.to_vec();
        Box::pin(async move {
            for pkt in &owned {
                self.out_tx
                    .send(pkt.clone())
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mock tun closed"))?;
            }
            Ok(owned.len())
        })
    }
}

#[tokio::test]
async fn run_tun_pump_drives_batch_io_and_shuts_down_cleanly() {
    let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
    let (engine, outbound_rx) = NetstackEngine::new(NetstackConfig::default(), dispatcher);
    let engine = Arc::new(engine);

    let (tun_in_tx, tun_in_rx) = mpsc::channel(16);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel(16);
    let tun: Arc<dyn TunDevice> = Arc::new(MockTun {
        in_rx: tokio::sync::Mutex::new(tun_in_rx),
        out_tx: tun_out_tx,
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let pump = tokio::spawn(Arc::clone(&engine).run_tun_pump(tun, outbound_rx, shutdown_rx));

    let req = build_icmpv4_echo_request(
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 18, 0, 5),
        42,
        1,
        b"pump-ok",
    );
    tun_in_tx.send(req).await.unwrap();

    let rep = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
        .await
        .expect("pump reply timeout")
        .unwrap();
    let (_, l4) = parse_ip(rep.payload()).unwrap();
    assert_eq!(l4[0], ICMPV4_ECHO_REPLY);
    assert_eq!(&l4[8..], b"pump-ok");

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("pump shutdown timeout")
        .unwrap()
        .unwrap();
}

// ---------------------------------------------------------------------------
// 9. Wave 3 audit regression tests (P0-5, P1-4, P1-6, P1-7, P1-9, P2-2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn virtual_tcp_zero_window_persist_probe_survives_twelve_probes_and_flushes() {
    let (stream_tx, stream_rx) = tokio::sync::oneshot::channel::<VirtualTcpStream>();
    let stream_tx = Arc::new(Mutex::new(Some(stream_tx)));
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            if let Some(tx) = stream_tx.lock().unwrap().take() {
                let _ = tx.send(stream);
            }
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let client: SocketAddr = "198.18.0.1:61000".parse().unwrap();
    let server: SocketAddr = "198.18.0.99:443".parse().unwrap();

    let t0 = Instant::now();
    // 3-way handshake where the peer advertises window = 0 on the final ACK.
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 5000,
                ack: 0,
                flags: TCP_SYN,
                window: 16384,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    let server_seq = syn_ack.seq.wrapping_add(1);
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 5001,
                ack: server_seq,
                flags: TCP_ACK,
                window: 0,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );

    let mut stream = stream_rx.await.unwrap();
    let payload = b"flush-after-12-zero-window-probes";
    stream.write_all(payload).await.unwrap();
    stream.shutdown().await.unwrap();

    // No data may be transmitted while peer window is 0.
    assert!(rx.try_recv().is_err());

    // Advance time across 12 consecutive persist probes (> MAX_RETRANSMITS = 8) while the peer
    // replies `ack = server_seq, window = 0` to each probe.
    let mut now = Instant::now();
    for probe_idx in 0u32..12 {
        let step = INITIAL_RTO.saturating_mul(1u32 << probe_idx.min(6)) + Duration::from_millis(50);
        now += step;
        engine.tick(now);

        let pkt = rx
            .try_recv()
            .unwrap_or_else(|_| panic!("expected persist probe #{probe_idx}"));
        let (_, hdr, body) = parse_outbound_tcp(&pkt);
        assert!(
            !hdr.is_rst(),
            "persist probe #{probe_idx} must never abort with RST"
        );
        assert!(hdr.is_ack());
        assert!(
            body.is_empty(),
            "RFC 9293 zero-window probe must be 0-byte at SND.UNA - 1"
        );
        assert_eq!(hdr.seq, server_seq.wrapping_sub(1));
        assert_eq!(hdr.ack, 5001);

        // Peer replies with unchanged ACK and window = 0.
        engine.ingest_packet_at(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: 5001,
                    ack: server_seq,
                    flags: TCP_ACK,
                    window: 0,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
            now,
        );
    }
    assert_eq!(engine.tcp_flow_count(), 1);

    // Peer opens its window to 16384 -> queued payload and FIN must flush immediately.
    now += Duration::from_millis(10);
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 5001,
                ack: server_seq,
                flags: TCP_ACK,
                window: 16384,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        now,
    );

    let mut received = Vec::new();
    let mut saw_fin = false;
    let mut expected_seq = server_seq;
    while let Ok(pkt) = rx.try_recv() {
        let (_, hdr, body) = parse_outbound_tcp(&pkt);
        assert!(!hdr.is_rst(), "must not emit RST after window reopens");
        if !body.is_empty() {
            assert_eq!(hdr.seq, expected_seq);
            received.extend_from_slice(&body);
            expected_seq = expected_seq.wrapping_add(u32::try_from(body.len()).unwrap());
        }
        if hdr.is_fin() {
            assert_eq!(
                hdr.seq.wrapping_add(u32::try_from(body.len()).unwrap()),
                expected_seq
            );
            expected_seq = expected_seq.wrapping_add(1);
            saw_fin = true;
        }
    }
    assert_eq!(received.as_slice(), payload);
    assert!(
        saw_fin,
        "local shutdown FIN must flush once send_unsent drains"
    );

    // Peer ACKs payload + FIN and sends its own FIN -> clean close into TIME_WAIT.
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 5001,
                ack: expected_seq,
                flags: TCP_ACK | TCP_FIN,
                window: 16384,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        now + Duration::from_millis(10),
    );
    let (_, final_ack, _) = parse_outbound_tcp(&rx.try_recv().expect("ACK for peer FIN"));
    assert!(!final_ack.is_rst());
    assert_eq!(final_ack.ack, 5002);
}

#[tokio::test]
async fn run_tun_pump_exits_cleanly_on_eof_within_one_second() {
    let dispatcher: Arc<dyn TunFlowDispatcher> = Arc::new(TestDispatcher::default());
    let (engine, outbound_rx) = NetstackEngine::new(NetstackConfig::default(), dispatcher);
    let engine = Arc::new(engine);

    let (tun_in_tx, tun_in_rx) = mpsc::channel(4);
    let (tun_out_tx, _tun_out_rx) = mpsc::channel(4);
    let tun: Arc<dyn TunDevice> = Arc::new(MockTun {
        in_rx: tokio::sync::Mutex::new(tun_in_rx),
        out_tx: tun_out_tx,
    });
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    let pump = tokio::spawn(Arc::clone(&engine).run_tun_pump(tun, outbound_rx, shutdown_rx));
    // Dropping `tun_in_tx` makes `MockTun::recv_batch` return `Ok(0)` (EOF).
    drop(tun_in_tx);

    tokio::time::timeout(Duration::from_secs(1), pump)
        .await
        .expect("run_tun_pump must exit within 1 s on Ok(0) EOF")
        .expect("pump task join")
        .expect("EOF exit must be Ok(())");
}

#[test]
fn icmp_error_suppression_enforces_rfc1122_and_rfc4443() {
    let router_v4 = Ipv4Addr::new(198, 18, 0, 1);
    let unicast_v4_src = Ipv4Addr::new(198, 18, 0, 10);
    let unicast_v4_dst = Ipv4Addr::new(198, 18, 0, 20);
    let router_v6 = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 1);
    let unicast_v6_src = Ipv6Addr::new(0xfd00, 0x0198, 0x0018, 0, 0, 0, 0, 0x10);
    let multicast_v6_dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let unicast_v6_dst = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);

    // IPv4 multicast dst -> suppressed.
    let v4_mcast_dst = build_udp_packet(
        SocketAddr::new(IpAddr::V4(unicast_v4_src), 1234),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353),
        b"mdns",
    )
    .unwrap();
    assert!(
        build_icmpv4_dest_unreachable(
            router_v4,
            v4_mcast_dst.payload(),
            ICMPV4_CODE_PORT_UNREACHABLE
        )
        .is_none()
    );
    assert!(build_icmpv4_frag_needed(router_v4, v4_mcast_dst.payload(), 1400).is_none());

    // IPv4 broadcast dst -> suppressed.
    let v4_bcast_dst = build_udp_packet(
        SocketAddr::new(IpAddr::V4(unicast_v4_src), 68),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 67),
        b"dhcp",
    )
    .unwrap();
    assert!(
        build_icmpv4_dest_unreachable(
            router_v4,
            v4_bcast_dst.payload(),
            ICMPV4_CODE_PORT_UNREACHABLE
        )
        .is_none()
    );
    assert!(build_icmpv4_frag_needed(router_v4, v4_bcast_dst.payload(), 1400).is_none());

    // IPv4 unspecified src (0.0.0.0) and loopback src (127.0.0.1) -> suppressed.
    for bad_src in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST] {
        let pkt = build_udp_packet(
            SocketAddr::new(IpAddr::V4(bad_src), 1000),
            SocketAddr::new(IpAddr::V4(unicast_v4_dst), 2000),
            b"bad-src",
        )
        .unwrap();
        assert!(
            build_icmpv4_dest_unreachable(router_v4, pkt.payload(), ICMPV4_CODE_PORT_UNREACHABLE)
                .is_none()
        );
        assert!(build_icmpv4_frag_needed(router_v4, pkt.payload(), 1400).is_none());
    }

    // IPv4 non-initial fragment -> suppressed.
    let mut non_initial_frag = build_udp_packet(
        SocketAddr::new(IpAddr::V4(unicast_v4_src), 1000),
        SocketAddr::new(IpAddr::V4(unicast_v4_dst), 2000),
        b"frag",
    )
    .unwrap()
    .payload()
    .to_vec();
    non_initial_frag[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    assert!(
        build_icmpv4_dest_unreachable(router_v4, &non_initial_frag, ICMPV4_CODE_PORT_UNREACHABLE)
            .is_none()
    );

    // IPv4 inner ICMPv4 error (Type 3) -> suppressed; Echo Request (Type 8) -> permitted.
    let mut icmp4_err = PacketBuf::from_payload(&[ICMPV4_DEST_UNREACHABLE, 3, 0, 0, 0, 0, 0, 0]);
    prepend_ipv4_header(
        &mut icmp4_err,
        unicast_v4_src,
        unicast_v4_dst,
        IPPROTO_ICMP,
        true,
    )
    .unwrap();
    assert!(
        build_icmpv4_dest_unreachable(router_v4, icmp4_err.payload(), ICMPV4_CODE_ADMIN_PROHIBITED)
            .is_none()
    );
    let icmp4_echo = build_icmpv4_echo_request(unicast_v4_src, unicast_v4_dst, 1, 1, b"ok");
    assert!(
        build_icmpv4_dest_unreachable(
            router_v4,
            icmp4_echo.payload(),
            ICMPV4_CODE_ADMIN_PROHIBITED
        )
        .is_some()
    );

    // IPv6 unspecified `::` src -> suppressed for both Dest Unreachable and Packet Too Big.
    let v6_unspec_src = build_udp_packet(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1234),
        SocketAddr::new(IpAddr::V6(unicast_v6_dst), 443),
        b"v6-unspec",
    )
    .unwrap();
    assert!(
        build_icmpv6_dest_unreachable(
            router_v6,
            v6_unspec_src.payload(),
            ICMPV6_CODE_ADMIN_PROHIBITED
        )
        .is_none()
    );
    assert!(build_icmpv6_packet_too_big(router_v6, v6_unspec_src.payload(), 1280).is_none());

    // ICMPv6 Redirect (Type 137) -> suppressed per RFC 4443 Section 2.4(e.2).
    let mut icmp6_redirect = PacketBuf::from_payload(&[ICMPV6_REDIRECT, 0, 0, 0, 0, 0, 0, 0]);
    prepend_ipv6_header(
        &mut icmp6_redirect,
        unicast_v6_src,
        unicast_v6_dst,
        IPPROTO_ICMPV6,
    )
    .unwrap();
    assert!(
        build_icmpv6_dest_unreachable(
            router_v6,
            icmp6_redirect.payload(),
            ICMPV6_CODE_ADMIN_PROHIBITED
        )
        .is_none()
    );
    assert!(build_icmpv6_packet_too_big(router_v6, icmp6_redirect.payload(), 1280).is_none());

    // IPv6 multicast dst with unicast src: Dest Unreachable suppressed, Packet Too Big allowed
    // per RFC 4443 Section 2.4(e.3).
    let v6_mcast_dst = build_udp_packet(
        SocketAddr::new(IpAddr::V6(unicast_v6_src), 5353),
        SocketAddr::new(IpAddr::V6(multicast_v6_dst), 5353),
        &[0xaa; 1300],
    )
    .unwrap();
    assert!(
        build_icmpv6_dest_unreachable(
            router_v6,
            v6_mcast_dst.payload(),
            ICMPV6_CODE_ADMIN_PROHIBITED
        )
        .is_none()
    );
    let ptb = build_icmpv6_packet_too_big(router_v6, v6_mcast_dst.payload(), 1280)
        .expect("RFC 4443 Section 2.4(e.3) allows ICMPv6 PTB for multicast dst");
    let (_, l4) = parse_ip(ptb.payload()).unwrap();
    assert_eq!(l4[0], ICMPV6_PACKET_TOO_BIG);
}

struct TaggedEchoDatagram {
    tag: u8,
    tx: mpsc::Sender<(TargetAddr, PacketBuf)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(TargetAddr, PacketBuf)>>,
}

impl TaggedEchoDatagram {
    fn new(tag: u8) -> Self {
        let (tx, rx) = mpsc::channel(32);
        Self {
            tag,
            tx,
            rx: tokio::sync::Mutex::new(rx),
        }
    }
}

impl ProxyDatagram for TaggedEchoDatagram {
    fn mtu_overhead(&self) -> u16 {
        0
    }

    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        let target = target.clone();
        let mut tagged = vec![self.tag];
        tagged.extend_from_slice(payload.payload());
        Box::pin(async move {
            self.tx
                .send((target, PacketBuf::from_payload(&tagged)))
                .await
                .map_err(|_| DialError::PreConnect("closed".into()))
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            guard
                .recv()
                .await
                .ok_or_else(|| DialError::PreConnect("closed".into()))
        })
    }
}

struct StaleOpenDispatcher {
    slow_key: SocketAddr,
    slow_call_count: AtomicUsize,
    gate_rx: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

impl TunFlowDispatcher for StaleOpenDispatcher {
    fn is_fake_ip(&self, _ip: IpAddr) -> bool {
        false
    }
    fn handle_dns_udp<'a>(&'a self, _query: &'a [u8]) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async { None })
    }
    fn spawn_dns_tcp(&self, _stream: VirtualTcpStream, _src: SocketAddr, _dst: SocketAddr) {}
    fn precheck_tcp_syn(&self, _src: SocketAddr, _dst: TargetAddr) -> SynVerdict {
        SynVerdict::Accept
    }
    fn spawn_tcp_flow(&self, _stream: VirtualTcpStream, _src: SocketAddr, _dst: TargetAddr) {}
    fn open_udp_flow<'a>(
        &'a self,
        src: SocketAddr,
        dst: TargetAddr,
        _first_payload: &'a [u8],
    ) -> BoxFuture<'a, Result<TunUdpSession, TunReject>> {
        if src == self.slow_key {
            let idx = self.slow_call_count.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                let gate = self.gate_rx.lock().unwrap().take();
                return Box::pin(async move {
                    if let Some(rx) = gate {
                        let _ = rx.await;
                    }
                    // Stale generation-1 session tagged with 0x11.
                    Ok(TunUdpSession {
                        datagram: Box::new(TaggedEchoDatagram::new(0x11)),
                        target: dst,
                        cancel_rx: None,
                        on_tx: None,
                        on_rx: None,
                    })
                });
            }
            // Newer generation session tagged with 0x22.
            return Box::pin(async move {
                Ok(TunUdpSession {
                    datagram: Box::new(TaggedEchoDatagram::new(0x22)),
                    target: dst,
                    cancel_rx: None,
                    on_tx: None,
                    on_rx: None,
                })
            });
        }
        Box::pin(async move {
            Ok(TunUdpSession {
                datagram: Box::new(TaggedEchoDatagram::new(0x33)),
                target: dst,
                cancel_rx: None,
                on_tx: None,
                on_rx: None,
            })
        })
    }
}

#[tokio::test]
async fn udp_nat_stale_open_generation_cannot_overwrite_or_delete_newer_entry() {
    let client_a: SocketAddr = "198.18.0.1:62001".parse().unwrap();
    let client_b: SocketAddr = "198.18.0.1:62002".parse().unwrap();
    let client_c: SocketAddr = "198.18.0.1:62003".parse().unwrap();
    let dst: SocketAddr = "198.18.0.50:443".parse().unwrap();

    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let disp = Arc::new(StaleOpenDispatcher {
        slow_key: client_a,
        slow_call_count: AtomicUsize::new(0),
        gate_rx: Mutex::new(Some(gate_rx)),
    });
    let cfg = NetstackConfig {
        max_udp_flows: 2,
        ..NetstackConfig::default()
    };
    let (engine, mut rx) = NetstackEngine::new(cfg, disp);

    // 1. Insert Pending flow for `client_a` (generation 1) whose `open_udp_flow` stalls on `gate`.
    engine.ingest_packet(build_udp_packet(client_a, dst, b"gen1").unwrap());
    assert_eq!(engine.udp_flow_count(), 1);

    // 2. Evict `client_a` (gen 1) via LRU capacity pressure from `client_b` and `client_c`.
    engine.ingest_packet(build_udp_packet(client_b, dst, b"flow-b").unwrap());
    engine.ingest_packet(build_udp_packet(client_c, dst, b"flow-c").unwrap());
    assert_eq!(engine.udp_flow_count(), 2);

    // Drain replies from flow-b and flow-c.
    for _ in 0..2 {
        let _ = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
    }

    // 3. Re-create `client_a` (newer generation) which opens immediately with tag 0x22.
    engine.ingest_packet(build_udp_packet(client_a, dst, b"gen2-first").unwrap());
    let first_reply = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("gen2 first reply")
        .unwrap();
    let (ip, l4) = parse_ip(first_reply.payload()).unwrap();
    let (_, body) = parse_udp(ip.src_ip(), ip.dst_ip(), l4).unwrap();
    assert_eq!(body, b"\x22gen2-first");

    // 4. Release the stale generation-1 `open_udp_flow` and let it resolve and finish.
    gate_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 5. Verify `client_a` is still live with tag 0x22 (neither overwritten nor deleted by gen 1).
    engine.ingest_packet(build_udp_packet(client_a, dst, b"gen2-after").unwrap());
    let after_reply = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("gen2 after stale open")
        .unwrap();
    let (ip2, l4_2) = parse_ip(after_reply.payload()).unwrap();
    let (_, body2) = parse_udp(ip2.src_ip(), ip2.dst_ip(), l4_2).unwrap();
    assert_eq!(body2, b"\x22gen2-after");
}

#[tokio::test]
async fn virtual_tcp_syn_flood_eviction_and_rfc9293_state_checks() {
    // 1. SYN flood cap: max_tcp_flows = 8 -> max half-open SynReceived = (8 / 4).max(1) = 2.
    let (tx_streams, mut rx_streams) = mpsc::unbounded_channel::<VirtualTcpStream>();
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            let _ = tx_streams.send(stream);
        })),
        ..TestDispatcher::default()
    });
    let cfg = NetstackConfig {
        max_tcp_flows: 8,
        ..NetstackConfig::default()
    };
    let (engine, mut rx) = NetstackEngine::new(cfg, disp);
    let server: SocketAddr = "198.18.0.99:443".parse().unwrap();

    for port in 30_000u16..30_010u16 {
        let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), port);
        engine.ingest_packet(
            build_tcp_packet(
                attacker,
                server,
                &TcpSegmentSpec {
                    seq: 100,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
        );
        let _ = rx.try_recv().unwrap();
    }
    assert_eq!(
        engine.tcp_flow_count(),
        2,
        "half-open SynReceived PCBs must be capped at (max_tcp_flows / 4).max(1)"
    );

    // Legitimate client still succeeds despite the SYN flood.
    let client: SocketAddr = "198.18.0.1:40000".parse().unwrap();
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.try_recv().unwrap());
    let server_snd_nxt = syn_ack.seq.wrapping_add(1);

    // 2. SynReceived with valid ack == SND.NXT but unacceptable seq -> challenge ACK, stays
    //    in SynReceived (stream NOT spawned yet).
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001u32.wrapping_sub(500),
                ack: server_snd_nxt,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, challenge_syn, _) = parse_outbound_tcp(&rx.try_recv().expect("challenge ACK"));
    assert_eq!(challenge_syn.flags, TCP_ACK);
    assert_eq!(challenge_syn.seq, server_snd_nxt);
    assert_eq!(challenge_syn.ack, 1001);
    assert!(
        rx_streams.try_recv().is_err(),
        "off-sequence ACK must not transition SynReceived -> Established"
    );

    // Valid third handshake ACK completes handshake.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: server_snd_nxt,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let mut stream = rx_streams.recv().await.expect("established stream");

    // 3. RFC 9293 Section 3.10.7.4: ACK > SND.NXT in Established emits challenge ACK and drops
    //    payload + FIN without touching stream data or state.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: server_snd_nxt.wrapping_add(999),
                flags: TCP_ACK | TCP_FIN,
                window: 65535,
                options: TcpOptions::default(),
            },
            b"poison-data",
        )
        .unwrap(),
    );
    let (_, challenge_est, _) = parse_outbound_tcp(&rx.try_recv().expect("challenge ACK"));
    assert_eq!(challenge_est.flags, TCP_ACK);
    assert_eq!(challenge_est.seq, server_snd_nxt);
    assert_eq!(challenge_est.ack, 1001);

    // 4. Peer sends valid FIN -> CloseWait. Post-FIN payload and duplicate FIN must be ignored
    //    so dropping the stream emits a clean FIN|ACK instead of a spurious RST.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1001,
                ack: server_snd_nxt,
                flags: TCP_ACK | TCP_FIN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, fin_ack, _) = parse_outbound_tcp(&rx.try_recv().unwrap());
    assert_eq!(fin_ack.ack, 1002);

    // Drain EOF on stream (confirms "poison-data" was NOT queued).
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert!(buf.is_empty());

    // Spurious post-FIN data + duplicate FIN must NOT queue unread bytes or advance RCV.NXT.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1002,
                ack: server_snd_nxt,
                flags: TCP_ACK | TCP_FIN,
                window: 65535,
                options: TcpOptions::default(),
            },
            b"post-fin-junk",
        )
        .unwrap(),
    );
    let (_, dup_fin_ack, _) = parse_outbound_tcp(&rx.try_recv().expect("ACK after post-FIN"));
    assert_eq!(dup_fin_ack.ack, 1002);

    // Dropping `stream` with 0 unread bytes must emit clean FIN|ACK (LastAck), NOT RST.
    drop(stream);
    let (_, local_fin, _) = parse_outbound_tcp(&rx.try_recv().expect("clean FIN on drop"));
    assert!(local_fin.is_fin() && local_fin.is_ack() && !local_fin.is_rst());
    // ACK our FIN to close out LastAck.
    engine.ingest_packet(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 1002,
                ack: local_fin.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );

    // 5. TimeWait ignores blind off-sequence RST and honors exact `hdr.seq == rcv_nxt`.
    let tw_client: SocketAddr = "198.18.0.1:51234".parse().unwrap();
    engine.ingest_packet(
        build_tcp_packet(
            tw_client,
            server,
            &TcpSegmentSpec {
                seq: 2000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, sa_tw, _) = parse_outbound_tcp(&rx.try_recv().unwrap());
    engine.ingest_packet(
        build_tcp_packet(
            tw_client,
            server,
            &TcpSegmentSpec {
                seq: 2001,
                ack: sa_tw.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let mut tw_stream = rx_streams.recv().await.unwrap();
    tw_stream.shutdown().await.unwrap();
    let (_, tw_fin, _) = parse_outbound_tcp(&rx.try_recv().unwrap());
    engine.ingest_packet(
        build_tcp_packet(
            tw_client,
            server,
            &TcpSegmentSpec {
                seq: 2001,
                ack: tw_fin.seq.wrapping_add(1),
                flags: TCP_ACK | TCP_FIN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let _ = rx.try_recv().unwrap();
    let count_in_tw = engine.tcp_flow_count();

    // Off-sequence blind RST in TimeWait must be ignored.
    engine.ingest_packet(
        build_tcp_packet(
            tw_client,
            server,
            &TcpSegmentSpec {
                seq: 2002u32.wrapping_add(77),
                ack: 0,
                flags: TCP_RST,
                window: 0,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    assert_eq!(engine.tcp_flow_count(), count_in_tw);

    // Exact-sequence RST (`seq == rcv_nxt == 2002`) closes TimeWait immediately.
    engine.ingest_packet(
        build_tcp_packet(
            tw_client,
            server,
            &TcpSegmentSpec {
                seq: 2002,
                ack: 0,
                flags: TCP_RST,
                window: 0,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    assert_eq!(engine.tcp_flow_count(), count_in_tw - 1);

    // 6. Capacity fallback: when `max_tcp_flows` slots are full with Established + 1 SynReceived
    //    (and 0 TimeWait), a new SYN evicts the oldest SynReceived instead of locking out.
    let (cap_tx, mut cap_rx) = mpsc::unbounded_channel::<VirtualTcpStream>();
    let cap_disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            let _ = cap_tx.send(stream);
        })),
        ..TestDispatcher::default()
    });
    let (cap_engine, mut cap_out) = NetstackEngine::new(
        NetstackConfig {
            max_tcp_flows: 4,
            ..NetstackConfig::default()
        },
        cap_disp,
    );
    let mut keep_alive = Vec::new();
    for port in 41_000u16..41_003u16 {
        let c = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), port);
        cap_engine.ingest_packet(
            build_tcp_packet(
                c,
                server,
                &TcpSegmentSpec {
                    seq: 10,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
        );
        let (_, sa, _) = parse_outbound_tcp(&cap_out.try_recv().unwrap());
        cap_engine.ingest_packet(
            build_tcp_packet(
                c,
                server,
                &TcpSegmentSpec {
                    seq: 11,
                    ack: sa.seq.wrapping_add(1),
                    flags: TCP_ACK,
                    window: 65535,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
        );
        keep_alive.push(cap_rx.recv().await.unwrap());
    }
    // 4th slot holds 1 half-open SynReceived (max_half_open = 1).
    let half_open: SocketAddr = "198.18.0.1:41010".parse().unwrap();
    cap_engine.ingest_packet(
        build_tcp_packet(
            half_open,
            server,
            &TcpSegmentSpec {
                seq: 50,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let _ = cap_out.try_recv().unwrap();
    assert_eq!(cap_engine.tcp_flow_count(), 4);

    // Legitimate SYN evicts the half-open slot and establishes cleanly.
    let legit: SocketAddr = "198.18.0.1:41011".parse().unwrap();
    cap_engine.ingest_packet(
        build_tcp_packet(
            legit,
            server,
            &TcpSegmentSpec {
                seq: 60,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, legit_sa, _) = parse_outbound_tcp(&cap_out.try_recv().unwrap());
    assert_eq!(legit_sa.flags, TCP_SYN | TCP_ACK);
    assert_eq!(cap_engine.tcp_flow_count(), 4);
    drop(keep_alive);
}

#[test]
fn checksum_64bit_preserves_carries_on_200k_bytes() {
    // 100,000 words of 0xffff sum to 0x1_869e_7960 (> 2^32); 32-bit accumulation would drop the
    // high carry and return 0x0001 instead of 0x0000.
    let all_ff = vec![0xffu8; 200_000];
    assert_eq!(internet_checksum(&all_ff), 0x0000);

    // Cross-check a varied 200,000-byte payload against a reference fold-every-word accumulator.
    let mut varied = vec![0xffu8; 200_000];
    for (idx, b) in varied.iter_mut().enumerate().step_by(97) {
        *b = u8::try_from((idx * 31) & 0xff).unwrap();
    }
    let mut expected: u32 = 0;
    let (chunks, rem) = varied.as_chunks::<2>();
    for chunk in chunks {
        expected += u32::from(u16::from_be_bytes(*chunk));
        expected = (expected & 0xffff) + (expected >> 16);
    }
    if let [last] = rem {
        expected += u32::from(u16::from_be_bytes([*last, 0]));
        expected = (expected & 0xffff) + (expected >> 16);
    }
    let bytes = expected.to_be_bytes();
    let expected_u16 = !u16::from_be_bytes([bytes[2], bytes[3]]);
    assert_eq!(internet_checksum(&varied), expected_u16);
}

#[test]
fn model_check_tcp_pcb_state_machine_closure_and_no_trap_states() {
    use std::collections::{HashMap, VecDeque};

    const ALL_STATES: [TcpState; 9] = [
        TcpState::SynReceived,
        TcpState::Established,
        TcpState::FinWait1,
        TcpState::FinWait2,
        TcpState::CloseWait,
        TcpState::Closing,
        TcpState::LastAck,
        TcpState::TimeWait,
        TcpState::Closed,
    ];
    const ALL_EVENTS: [TcpEvent; 10] = [
        TcpEvent::RecvSyn,
        TcpEvent::RecvAck { acks_fin: false },
        TcpEvent::RecvAck { acks_fin: true },
        TcpEvent::RecvFin { acks_fin: false },
        TcpEvent::RecvFin { acks_fin: true },
        TcpEvent::RecvRst,
        TcpEvent::LocalClose,
        TcpEvent::LocalAbort,
        TcpEvent::TimeWaitExpire,
        TcpEvent::RetransmitTimeout,
    ];
    const GRACEFUL_EVENTS: [TcpEvent; 7] = [
        TcpEvent::RecvSyn,
        TcpEvent::RecvAck { acks_fin: false },
        TcpEvent::RecvAck { acks_fin: true },
        TcpEvent::RecvFin { acks_fin: false },
        TcpEvent::RecvFin { acks_fin: true },
        TcpEvent::LocalClose,
        TcpEvent::TimeWaitExpire,
    ];

    // 1. Forward BFS from `SynReceived` must reach every `TcpState` variant.
    let mut reachable = HashSet::new();
    let mut fwd = VecDeque::new();
    reachable.insert(TcpState::SynReceived);
    fwd.push_back(TcpState::SynReceived);
    while let Some(st) = fwd.pop_front() {
        for ev in ALL_EVENTS {
            let nxt = next_state(st, ev);
            if reachable.insert(nxt) {
                fwd.push_back(nxt);
            }
        }
    }
    assert_eq!(reachable.len(), ALL_STATES.len());

    // 2. Reverse BFS over graceful events only proves every state reaches `Closed` in <= 4 steps
    // without needing abort, RST, or retransmit timeout (zero trap or deadlocked states).
    let mut dist_to_closed: HashMap<TcpState, usize> = HashMap::new();
    dist_to_closed.insert(TcpState::Closed, 0);
    let mut rev = VecDeque::new();
    rev.push_back(TcpState::Closed);
    while let Some(target) = rev.pop_front() {
        let d = dist_to_closed[&target];
        for st in ALL_STATES {
            if dist_to_closed.contains_key(&st) {
                continue;
            }
            if GRACEFUL_EVENTS
                .iter()
                .any(|&ev| next_state(st, ev) == target)
            {
                dist_to_closed.insert(st, d + 1);
                rev.push_back(st);
            }
        }
    }
    for st in ALL_STATES {
        let d = dist_to_closed
            .get(&st)
            .copied()
            .unwrap_or_else(|| panic!("{st:?} has no graceful path to Closed"));
        assert!(
            d <= 4,
            "{st:?} requires {d} graceful transitions to reach Closed (limit 4)"
        );
    }

    // 3. Direct abort, RST, and retransmit-timeout closure plus `Closed` absorption and
    // `TimeWait` transition restriction.
    for st in ALL_STATES {
        assert_eq!(next_state(st, TcpEvent::LocalAbort), TcpState::Closed);
        assert_eq!(next_state(st, TcpEvent::RecvRst), TcpState::Closed);
        assert_eq!(
            next_state(st, TcpEvent::RetransmitTimeout),
            TcpState::Closed
        );
    }
    for ev in ALL_EVENTS {
        assert_eq!(next_state(TcpState::Closed, ev), TcpState::Closed);
        let tw_next = next_state(TcpState::TimeWait, ev);
        assert!(
            matches!(
                tw_next,
                TcpState::TimeWait | TcpState::Closed | TcpState::SynReceived
            ),
            "unexpected TimeWait transition on {ev:?} -> {tw_next:?}"
        );
        if matches!(ev, TcpEvent::RecvSyn) {
            assert_eq!(tw_next, TcpState::SynReceived);
        }
    }
}

#[test]
fn wide_checksum_sum_matches_byte_pair_reference_across_all_lengths_and_patterns() {
    use crate::checksum::checksum_sum;

    fn reference_checksum_sum(data: &[u8]) -> u64 {
        let mut sum: u64 = 0;
        let mut idx = 0usize;
        while idx + 1 < data.len() {
            sum = sum.wrapping_add(u64::from(u16::from_be_bytes([data[idx], data[idx + 1]])));
            idx += 2;
        }
        if idx < data.len() {
            sum = sum.wrapping_add(u64::from(u16::from_be_bytes([data[idx], 0])));
        }
        sum
    }

    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_byte = || -> u8 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        u8::try_from((val >> 56) & 0xff).expect("masked u8")
    };

    for len in 0..=257usize {
        let prng_buf: Vec<u8> = (0..len).map(|_| next_byte()).collect();
        assert_eq!(
            checksum_sum(&prng_buf),
            reference_checksum_sum(&prng_buf),
            "checksum_sum mismatch on prng len={len}"
        );
        assert_eq!(
            internet_checksum(&prng_buf),
            crate::checksum::fold_checksum(reference_checksum_sum(&prng_buf)),
            "internet_checksum mismatch on prng len={len}"
        );

        let ff_buf = vec![0xffu8; len];
        assert_eq!(
            checksum_sum(&ff_buf),
            reference_checksum_sum(&ff_buf),
            "checksum_sum mismatch on 0xff len={len}"
        );
        assert_eq!(
            internet_checksum(&ff_buf),
            crate::checksum::fold_checksum(reference_checksum_sum(&ff_buf)),
            "internet_checksum mismatch on 0xff len={len}"
        );
    }
}

#[tokio::test]
async fn demand_driven_timer_delay_is_none_when_empty_or_idle_established_and_wakes_on_timers() {
    let streams: Arc<Mutex<Vec<VirtualTcpStream>>> = Arc::new(Mutex::new(Vec::new()));
    let streams_clone = Arc::clone(&streams);
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            streams_clone.lock().unwrap().push(stream);
        })),
        ..TestDispatcher::default()
    });
    let cfg = NetstackConfig {
        udp_idle_timeout: Duration::from_secs(30),
        ..NetstackConfig::default()
    };
    let (engine, mut rx) = NetstackEngine::new(cfg, disp);
    let t0 = Instant::now();

    // Empty engine has zero armed timers so `run_tun_pump` sleeps with 0.00 wakeups/s.
    assert_eq!(engine.next_timer_delay(t0), None);

    // Establish 16 idle TCP connections with empty TX queues.
    let mut seq_state: Vec<(SocketAddr, SocketAddr, u32, u32)> = Vec::new();
    for i in 0u16..16 {
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 42000 + i);
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 1, 10)), 443);
        let c_isn = 10_000 + u32::from(i) * 100;
        engine.ingest_packet_at(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: c_isn,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 65535,
                    options: TcpOptions {
                        mss: Some(1460),
                        window_scale: Some(6),
                    },
                },
                &[],
            )
            .unwrap(),
            t0,
        );
        // Half-open SynReceived arms an RTO deadline bounded by INITIAL_RTO.
        let syn_delay = engine
            .next_timer_delay(t0)
            .expect("SynReceived must arm RTO timer");
        assert!(syn_delay <= INITIAL_RTO);

        let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
        let s_ack = syn_ack.seq.wrapping_add(1);
        engine.ingest_packet_at(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: c_isn + 1,
                    ack: s_ack,
                    flags: TCP_ACK,
                    window: 4096,
                    options: TcpOptions::default(),
                },
                &[],
            )
            .unwrap(),
            t0,
        );
        seq_state.push((client, server, c_isn + 1, s_ack));
    }

    assert_eq!(engine.tcp_flow_count(), 16);
    assert_eq!(engine.tcp_pcb_heap_bytes(), 0);
    // All 16 ESTABLISHED connections are idle with empty unacked TX queues -> NO timer armed.
    assert_eq!(
        engine.next_timer_delay(t0),
        None,
        "16 idle ESTABLISHED TCP connections must arm zero timers"
    );

    // Writing outbound payload on stream 0 arms RTO promptly.
    let mut s0 = streams.lock().unwrap().remove(0);
    s0.write_all(b"hello-rto").await.unwrap();
    let (_, data_hdr, data_payload) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(data_payload, b"hello-rto");
    let rto_delay = engine
        .next_timer_delay(Instant::now())
        .expect("unacked TX data must arm RTO timer");
    assert!(rto_delay <= INITIAL_RTO);

    // Acknowledging the transmitted bytes clears RTO back to None.
    let (c0, srv0, c0_seq, _) = seq_state[0];
    let acked_seq = data_hdr
        .seq
        .wrapping_add(u32::try_from(data_payload.len()).unwrap());
    engine.ingest_packet_at(
        build_tcp_packet(
            c0,
            srv0,
            &TcpSegmentSpec {
                seq: c0_seq,
                ack: acked_seq,
                flags: TCP_ACK,
                window: 4096,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        Instant::now(),
    );
    assert_eq!(
        engine.next_timer_delay(Instant::now()),
        None,
        "acknowledging all unacked TX data must return timer delay to None"
    );

    // Closing stream 0 cleanly into TIME_WAIT arms a TIME_WAIT deadline bounded by TIME_WAIT_DURATION.
    s0.shutdown().await.unwrap();
    let (_, fin_hdr, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert!(fin_hdr.is_fin());
    let t_close = Instant::now();
    engine.ingest_packet_at(
        build_tcp_packet(
            c0,
            srv0,
            &TcpSegmentSpec {
                seq: c0_seq,
                ack: fin_hdr.seq.wrapping_add(1),
                flags: TCP_FIN | TCP_ACK,
                window: 4096,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t_close,
    );
    let _ = rx.recv().await.unwrap(); // final ACK for peer FIN
    let tw_delay = engine
        .next_timer_delay(t_close)
        .expect("TIME_WAIT must arm expiry timer");
    assert!(tw_delay <= TIME_WAIT_DURATION);

    // Expire TIME_WAIT -> back to None.
    engine.tick(t_close + TIME_WAIT_DURATION + Duration::from_secs(1));
    assert_eq!(engine.tcp_flow_count(), 15);
    assert_eq!(engine.next_timer_delay(t_close + TIME_WAIT_DURATION), None);

    // Inserting a UDP NAT entry arms a delay bounded by udp_idle_timeout and quantized >= 250ms.
    let udp_src: SocketAddr = "198.18.0.1:53001".parse().unwrap();
    let udp_dst: SocketAddr = "198.18.1.20:4444".parse().unwrap();
    let t_udp = Instant::now();
    engine.ingest_packet_at(build_udp_packet(udp_src, udp_dst, b"ping").unwrap(), t_udp);
    assert_eq!(engine.udp_flow_count(), 1);
    let udp_delay = engine
        .next_timer_delay(t_udp)
        .expect("active UDP NAT flow must arm idle expiry timer");
    assert!(udp_delay >= Duration::from_millis(250));
    assert!(udp_delay <= Duration::from_secs(30));

    // Evicting idle UDP flow clears the timer back to None.
    engine.tick(t_udp + Duration::from_secs(31));
    assert_eq!(engine.udp_flow_count(), 0);
    assert_eq!(
        engine.next_timer_delay(t_udp + Duration::from_secs(31)),
        None
    );
}

#[tokio::test]
async fn run_tun_pump_demand_driven_timer_wakes_and_retransmits_syn_ack() {
    let disp = Arc::new(TestDispatcher::default());
    let (engine, outbound_rx) = NetstackEngine::new(NetstackConfig::default(), disp);
    let engine = Arc::new(engine);

    let (tun_in_tx, tun_in_rx) = mpsc::channel(16);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel(16);
    let tun: Arc<dyn TunDevice> = Arc::new(MockTun {
        in_rx: tokio::sync::Mutex::new(tun_in_rx),
        out_tx: tun_out_tx,
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pump = tokio::spawn(Arc::clone(&engine).run_tun_pump(tun, outbound_rx, shutdown_rx));

    // Give the timer loop a moment to settle into its 0-wakeup Notify wait while idle.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(engine.next_timer_delay(Instant::now()), None);

    // Inject a SYN and do not ACK: timer_notify must wake the sleeping timer loop and trigger
    // an RTO SYN|ACK retransmission shortly after INITIAL_RTO (200 ms).
    let client: SocketAddr = "198.18.0.1:45555".parse().unwrap();
    let server: SocketAddr = "198.18.1.55:443".parse().unwrap();
    tun_in_tx
        .send(
            build_tcp_packet(
                client,
                server,
                &TcpSegmentSpec {
                    seq: 700,
                    ack: 0,
                    flags: TCP_SYN,
                    window: 65535,
                    options: TcpOptions {
                        mss: Some(1460),
                        window_scale: Some(3),
                    },
                },
                &[],
            )
            .unwrap(),
        )
        .await
        .unwrap();

    let first = tokio::time::timeout(Duration::from_secs(1), tun_out_rx.recv())
        .await
        .expect("initial SYN|ACK timeout")
        .unwrap();
    let (_, first_hdr, _) = parse_outbound_tcp(&first);
    assert!(first_hdr.is_syn() && first_hdr.is_ack());

    let retransmit = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
        .await
        .expect("demand-driven timer must wake and retransmit SYN|ACK")
        .unwrap();
    let (_, rex_hdr, _) = parse_outbound_tcp(&retransmit);
    assert!(rex_hdr.is_syn() && rex_hdr.is_ack());
    assert_eq!(rex_hdr.seq, first_hdr.seq);

    let _ = shutdown_tx.send(true);
    pump.await.unwrap().unwrap();
}

#[tokio::test]
async fn virtual_tcp_rfc7323_window_scale_handshake_unscaled_fallback_and_burst() {
    let streams: Arc<Mutex<Vec<VirtualTcpStream>>> = Arc::new(Mutex::new(Vec::new()));
    let streams_clone = Arc::clone(&streams);
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            streams_clone.lock().unwrap().push(stream);
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut rx) = NetstackEngine::new(NetstackConfig::default(), disp);

    // 1) Handshake WITH Window Scale (`peer_ws = 20`, clamped to 14 per RFC 7323 Section 2.3):
    //    SYN|ACK advertises `window_scale = Some(LOCAL_WINDOW_SCALE)` (3) with unscaled window
    //    65,535, and subsequent ACKs scale the 256 KiB receive buffer by >> 3.
    let client_ws: SocketAddr = "198.18.0.1:46001".parse().unwrap();
    let server_ws: SocketAddr = "198.18.1.60:443".parse().unwrap();
    engine.ingest_packet(
        build_tcp_packet(
            client_ws,
            server_ws,
            &TcpSegmentSpec {
                seq: 1000,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions {
                    mss: Some(4000),
                    window_scale: Some(20),
                },
            },
            &[],
        )
        .unwrap(),
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(syn_ack.options.window_scale, Some(LOCAL_WINDOW_SCALE));
    assert_eq!(
        syn_ack.window, 65_535,
        "RFC 7323 Section 2.2: SYN|ACK window must never be scaled"
    );
    let s_ack = syn_ack.seq.wrapping_add(1);
    // Non-SYN ACK advertises window = 16 -> scaled by 14 = 262,144 B peer send window.
    engine.ingest_packet(
        build_tcp_packet(
            client_ws,
            server_ws,
            &TcpSegmentSpec {
                seq: 1001,
                ack: s_ack,
                flags: TCP_ACK,
                window: 16,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let mut stream_ws = streams.lock().unwrap().remove(0);

    // Burst 192 KiB (> 64 KiB!) in one flight without reading from `stream_ws`: must fit inside
    // the 256 KiB scaled receive window with remaining scaled window > 0.
    let burst_len = 192 * 1024usize;
    let payload_chunk = vec![0x5Au8; 4000];
    let mut cseq = 1001u32;
    let mut sent = 0usize;
    let mut last_ack_hdr = None;
    while sent < burst_len {
        let n = (burst_len - sent).min(payload_chunk.len());
        engine.ingest_packet(
            build_tcp_packet(
                client_ws,
                server_ws,
                &TcpSegmentSpec {
                    seq: cseq,
                    ack: s_ack,
                    flags: TCP_ACK,
                    window: 16,
                    options: TcpOptions::default(),
                },
                &payload_chunk[..n],
            )
            .unwrap(),
        );
        cseq = cseq.wrapping_add(u32::try_from(n).unwrap());
        sent += n;
        let (_, ack_hdr, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
        last_ack_hdr = Some(ack_hdr);
    }
    let last_ack = last_ack_hdr.unwrap();
    assert_eq!(last_ack.ack, cseq);
    let expected_rem = (SCALED_TCP_RECV_WINDOW - burst_len) >> usize::from(LOCAL_WINDOW_SCALE);
    assert_eq!(usize::from(last_ack.window), expected_rem);
    assert!(last_ack.window > 0);

    // Drain all 192 KiB from the virtual stream and verify zero idle heap bytes afterwards.
    let mut drained = vec![0u8; burst_len];
    stream_ws.read_exact(&mut drained).await.unwrap();
    assert!(drained.iter().all(|&b| b == 0x5A));
    let (_, reopen_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(
        usize::from(reopen_ack.window),
        SCALED_TCP_RECV_WINDOW >> usize::from(LOCAL_WINDOW_SCALE)
    );
    assert_eq!(engine.tcp_pcb_heap_bytes(), 0);

    // Server -> client single-flight burst of 128 KiB (> 64 KiB!) succeeds without waiting for
    // intermediate ACKs because peer window = 16 << 14 = 256 KiB and send buffer = 512 KiB.
    assert_eq!(DEFAULT_TCP_SEND_BUFFER, 512 * 1024);
    let tx_burst = vec![0xA5u8; 128 * 1024];
    stream_ws.write_all(&tx_burst).await.unwrap();
    let mut received_tx = 0usize;
    let mut max_seq = s_ack;
    while received_tx < tx_burst.len() {
        let (_, hdr, seg) = parse_outbound_tcp(&rx.recv().await.unwrap());
        received_tx += seg.len();
        max_seq = hdr.seq.wrapping_add(u32::try_from(seg.len()).unwrap());
    }
    assert_eq!(received_tx, tx_burst.len());
    // ACK all 128 KiB -> heap returns to 0 B.
    engine.ingest_packet(
        build_tcp_packet(
            client_ws,
            server_ws,
            &TcpSegmentSpec {
                seq: cseq,
                ack: max_seq,
                flags: TCP_ACK,
                window: 16,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    assert_eq!(engine.tcp_pcb_heap_bytes(), 0);

    // 2) Handshake WITHOUT Window Scale: SYN|ACK omits window_scale and caps rwnd at 65,535 B.
    let client_no_ws: SocketAddr = "198.18.0.1:46002".parse().unwrap();
    let server_no_ws: SocketAddr = "198.18.1.61:443".parse().unwrap();
    engine.ingest_packet(
        build_tcp_packet(
            client_no_ws,
            server_no_ws,
            &TcpSegmentSpec {
                seq: 500,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions {
                    mss: Some(1460),
                    window_scale: None,
                },
            },
            &[],
        )
        .unwrap(),
    );
    let (_, no_ws_syn_ack, _) = parse_outbound_tcp(&rx.recv().await.unwrap());
    assert_eq!(no_ws_syn_ack.options.window_scale, None);
    assert_eq!(usize::from(no_ws_syn_ack.window), DEFAULT_TCP_RECV_WINDOW);
}

#[tokio::test]
async fn virtual_tcp_fin_wait2_expires_after_60s_and_evicts_at_table_capacity() {
    use crate::tcp_pcb::{FIN_WAIT2_DURATION, FIN_WAIT2_TIMEOUT_MS};

    assert_eq!(FIN_WAIT2_TIMEOUT_MS, 60_000);

    // 1. Orphaned FinWait2 (peer ACKs local FIN but never sends its own FIN) arms a 60 s timer
    //    and expires cleanly to Closed on tick.
    let (stream_tx, mut stream_rx) = mpsc::unbounded_channel::<VirtualTcpStream>();
    let disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            let _ = stream_tx.send(stream);
        })),
        ..TestDispatcher::default()
    });
    let (engine, mut out_rx) = NetstackEngine::new(NetstackConfig::default(), disp);

    let client: SocketAddr = "198.18.0.1:47001".parse().unwrap();
    let server: SocketAddr = "198.18.1.70:443".parse().unwrap();
    let t0 = Instant::now();
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 100,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let (_, syn_ack, _) = parse_outbound_tcp(&out_rx.recv().await.unwrap());
    let s_ack = syn_ack.seq.wrapping_add(1);
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 101,
                ack: s_ack,
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t0,
    );
    let mut stream = stream_rx.recv().await.unwrap();
    stream.shutdown().await.unwrap();
    let (_, fin_hdr, _) = parse_outbound_tcp(&out_rx.recv().await.unwrap());
    assert!(fin_hdr.is_fin());

    // Peer ACKs our FIN without sending FIN -> FinWait2.
    let t_fw2 = Instant::now();
    engine.ingest_packet_at(
        build_tcp_packet(
            client,
            server,
            &TcpSegmentSpec {
                seq: 101,
                ack: fin_hdr.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
        t_fw2,
    );
    assert_eq!(engine.tcp_flow_count(), 1);
    let delay = engine
        .next_timer_delay(t_fw2)
        .expect("FinWait2 must arm 60 s expiry timer");
    assert_eq!(delay, FIN_WAIT2_DURATION);

    // Just before 60_000 ms, the PCB is still alive.
    engine.tick(t_fw2 + Duration::from_millis(FIN_WAIT2_TIMEOUT_MS - 1));
    assert_eq!(engine.tcp_flow_count(), 1);

    // At 60_000 ms, the orphaned FinWait2 PCB expires cleanly and leaves zero armed timers.
    engine.tick(t_fw2 + FIN_WAIT2_DURATION);
    assert_eq!(engine.tcp_flow_count(), 0);
    assert_eq!(engine.next_timer_delay(t_fw2 + FIN_WAIT2_DURATION), None);

    // 2. Capacity eviction: when table is full of Established + FinWait2 (no TimeWait or
    //    SynReceived), a fresh SYN evicts the oldest FinWait2 slot instead of rejecting.
    let (cap_tx, mut cap_rx) = mpsc::unbounded_channel::<VirtualTcpStream>();
    let cap_disp = Arc::new(TestDispatcher {
        on_tcp: Some(Box::new(move |stream, _, _| {
            let _ = cap_tx.send(stream);
        })),
        ..TestDispatcher::default()
    });
    let (cap_engine, mut cap_out) = NetstackEngine::new(
        NetstackConfig {
            max_tcp_flows: 2,
            ..NetstackConfig::default()
        },
        cap_disp,
    );

    // Flow 1 stays Established.
    let c1: SocketAddr = "198.18.0.1:47101".parse().unwrap();
    cap_engine.ingest_packet(
        build_tcp_packet(
            c1,
            server,
            &TcpSegmentSpec {
                seq: 10,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, sa1, _) = parse_outbound_tcp(&cap_out.recv().await.unwrap());
    cap_engine.ingest_packet(
        build_tcp_packet(
            c1,
            server,
            &TcpSegmentSpec {
                seq: 11,
                ack: sa1.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let _keep_alive = cap_rx.recv().await.unwrap();

    // Flow 2 enters orphaned FinWait2.
    let c2: SocketAddr = "198.18.0.1:47102".parse().unwrap();
    cap_engine.ingest_packet(
        build_tcp_packet(
            c2,
            server,
            &TcpSegmentSpec {
                seq: 20,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, sa2, _) = parse_outbound_tcp(&cap_out.recv().await.unwrap());
    cap_engine.ingest_packet(
        build_tcp_packet(
            c2,
            server,
            &TcpSegmentSpec {
                seq: 21,
                ack: sa2.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let mut s2 = cap_rx.recv().await.unwrap();
    s2.shutdown().await.unwrap();
    let (_, fin2, _) = parse_outbound_tcp(&cap_out.recv().await.unwrap());
    cap_engine.ingest_packet(
        build_tcp_packet(
            c2,
            server,
            &TcpSegmentSpec {
                seq: 21,
                ack: fin2.seq.wrapping_add(1),
                flags: TCP_ACK,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    assert_eq!(cap_engine.tcp_flow_count(), 2);

    // Flow 3 SYN must evict orphaned FinWait2 Flow 2 and reply with SYN|ACK.
    let c3: SocketAddr = "198.18.0.1:47103".parse().unwrap();
    cap_engine.ingest_packet(
        build_tcp_packet(
            c3,
            server,
            &TcpSegmentSpec {
                seq: 30,
                ack: 0,
                flags: TCP_SYN,
                window: 65535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .unwrap(),
    );
    let (_, sa3, _) = parse_outbound_tcp(&cap_out.recv().await.unwrap());
    assert_eq!(sa3.flags, TCP_SYN | TCP_ACK);
    assert_eq!(cap_engine.tcp_flow_count(), 2);
}
