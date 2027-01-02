use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use velum_core_types::{
    BoxFuture, DialError, OutboundDialer, PacketBuf, ProxyDatagram, ProxyStream, TargetAddr,
    TargetHost,
};

use crate::{
    GroupError, GroupKind, GroupSpec, PolicyRegistry, ProbeError, ProbeTarget, SelectGroup,
    SelectionPersistence, SmartConfig, SmartGroup, probe_tcp_http, probe_udp_dns,
};

#[derive(Clone)]
enum TcpBehavior {
    EchoStream {
        delay: Duration,
    },
    HttpResponder {
        status_line: &'static str,
        delay: Duration,
    },
    RawResponder {
        bytes: &'static [u8],
    },
    TlsResponder {
        header: [u8; 5],
        delay: Duration,
    },
    FailPreConnect(&'static str),
    FailRefused(u16),
    FailPostConnect(&'static str),
}

#[derive(Clone)]
enum UdpBehavior {
    DnsResponder {
        delay: Duration,
        inject_wrong_txid_first: bool,
        set_qr_bit: bool,
    },
    FailPreConnect(&'static str),
    FailPostConnect(&'static str),
}

struct MockDialer {
    name: String,
    tcp: TcpBehavior,
    udp: UdpBehavior,
    tcp_calls: AtomicUsize,
    udp_calls: AtomicUsize,
    recorded_early: Mutex<Vec<Vec<u8>>>,
}

impl MockDialer {
    fn new(name: &str, tcp: TcpBehavior, udp: UdpBehavior) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_owned(),
            tcp,
            udp,
            tcp_calls: AtomicUsize::new(0),
            udp_calls: AtomicUsize::new(0),
            recorded_early: Mutex::new(Vec::new()),
        })
    }

    fn tcp_call_count(&self) -> usize {
        self.tcp_calls.load(Ordering::SeqCst)
    }

    fn udp_call_count(&self) -> usize {
        self.udp_calls.load(Ordering::SeqCst)
    }

    fn early_slices(&self) -> Vec<Vec<u8>> {
        self.recorded_early.lock().expect("mock lock").clone()
    }
}

impl OutboundDialer for MockDialer {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        self.tcp_calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_early
            .lock()
            .expect("mock lock")
            .push(early.to_vec());
        let behavior = self.tcp.clone();
        let early_copy = early.to_vec();
        let name = self.name.clone();
        Box::pin(async move {
            match behavior {
                TcpBehavior::EchoStream { delay } => {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let (client, mut server) = tokio::io::duplex(32 * 1024);
                    tokio::spawn(async move {
                        let _ = server.write_all(name.as_bytes()).await;
                        let _ = server.write_all(b":").await;
                        let _ = server.write_all(&early_copy).await;
                        let _ = server.shutdown().await;
                    });
                    let stream: Box<dyn ProxyStream> = Box::new(client);
                    Ok(stream)
                }
                TcpBehavior::HttpResponder { status_line, delay } => {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let (client, mut server) = tokio::io::duplex(8192);
                    tokio::spawn(async move {
                        let mut req = vec![0u8; 1024];
                        let n = server.read(&mut req).await.unwrap_or(0);
                        let req_text = String::from_utf8_lossy(&req[..n]);
                        if req_text.starts_with("HEAD ") && req_text.contains("Host: ") {
                            let resp = format!("{status_line}\r\nConnection: close\r\n\r\n");
                            let _ = server.write_all(resp.as_bytes()).await;
                        } else {
                            let _ = server.write_all(b"GARBAGE\r\n").await;
                        }
                        let _ = server.shutdown().await;
                    });
                    let stream: Box<dyn ProxyStream> = Box::new(client);
                    Ok(stream)
                }
                TcpBehavior::RawResponder { bytes } => {
                    let (client, mut server) = tokio::io::duplex(8192);
                    tokio::spawn(async move {
                        let mut req = vec![0u8; 1024];
                        let _ = server.read(&mut req).await;
                        let _ = server.write_all(bytes).await;
                        let _ = server.shutdown().await;
                    });
                    let stream: Box<dyn ProxyStream> = Box::new(client);
                    Ok(stream)
                }
                TcpBehavior::TlsResponder { header, delay } => {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let (client, mut server) = tokio::io::duplex(8192);
                    tokio::spawn(async move {
                        let mut hello = vec![0u8; 512];
                        let n = server.read(&mut hello).await.unwrap_or(0);
                        // Verify TLS Handshake record + ClientHello message type.
                        if n >= 6 && hello[0] == 0x16 && hello[5] == 0x01 {
                            let _ = server.write_all(&header).await;
                        }
                        let _ = server.shutdown().await;
                    });
                    let stream: Box<dyn ProxyStream> = Box::new(client);
                    Ok(stream)
                }
                TcpBehavior::FailPreConnect(msg) => Err(DialError::PreConnect(msg.to_owned())),
                TcpBehavior::FailRefused(code) => Err(DialError::Refused(code)),
                TcpBehavior::FailPostConnect(msg) => Err(DialError::PostConnect(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    msg,
                ))),
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        self.udp_calls.fetch_add(1, Ordering::SeqCst);
        let behavior = self.udp.clone();
        let target_copy = target.clone();
        Box::pin(async move {
            match behavior {
                UdpBehavior::DnsResponder {
                    delay,
                    inject_wrong_txid_first,
                    set_qr_bit,
                } => {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let datagram: Box<dyn ProxyDatagram> = Box::new(MockDnsDatagram {
                        target: target_copy,
                        inject_wrong_txid_first,
                        set_qr_bit,
                        queue: AsyncMutex::new(Vec::new()),
                    });
                    Ok(datagram)
                }
                UdpBehavior::FailPreConnect(msg) => Err(DialError::PreConnect(msg.to_owned())),
                UdpBehavior::FailPostConnect(msg) => Err(DialError::PostConnect(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    msg,
                ))),
            }
        })
    }
}

struct MockDnsDatagram {
    target: TargetAddr,
    inject_wrong_txid_first: bool,
    set_qr_bit: bool,
    queue: AsyncMutex<Vec<PacketBuf>>,
}

impl ProxyDatagram for MockDnsDatagram {
    fn mtu_overhead(&self) -> u16 {
        0
    }

    fn send<'a>(
        &'a self,
        _target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        Box::pin(async move {
            let wire = payload.payload();
            assert_eq!(
                wire.len(),
                29,
                "RFC 1035 example.com A query must be 29 bytes"
            );
            assert_ne!(&wire[0..2], &[0, 0], "DNS probe TXID must be non-zero");
            let mut q = self.queue.lock().await;
            if self.inject_wrong_txid_first {
                let mut stale = vec![0u8; 12];
                stale[0] = wire[0] ^ 0xFF;
                stale[1] = wire[1];
                stale[2] = 0x81;
                q.push(PacketBuf::from_payload(&stale));
            }
            let mut reply = vec![0u8; 12];
            reply[0] = wire[0];
            reply[1] = wire[1];
            reply[2] = if self.set_qr_bit { 0x81 } else { 0x01 };
            reply[3] = 0x80;
            q.push(PacketBuf::from_payload(&reply));
            Ok(())
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut q = self.queue.lock().await;
            if q.is_empty() {
                drop(q);
                tokio::time::sleep(Duration::from_secs(5)).await;
                return Err(DialError::PreConnect("timeout".into()));
            }
            let pkt = q.remove(0);
            Ok((self.target.clone(), pkt))
        })
    }
}

fn dialers(list: &[&Arc<MockDialer>]) -> Vec<Arc<dyn OutboundDialer>> {
    list.iter()
        .map(|d| {
            let cloned = Arc::clone(d);
            let coerced: Arc<dyn OutboundDialer> = cloned;
            coerced
        })
        .collect()
}

fn example_target() -> TargetAddr {
    TargetAddr::from_domain("example.com", 443)
}

fn dns_target() -> TargetAddr {
    TargetAddr::new(
        TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))),
        53,
    )
}

#[tokio::test]
async fn select_group_delegates_switches_and_preserves_reload_selection() {
    let a = MockDialer::new(
        "NodeA",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );
    let b = MockDialer::new(
        "NodeB",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );
    let c = MockDialer::new(
        "NodeC",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );

    assert!(matches!(
        SelectGroup::new("Empty", Vec::new(), None),
        Err(GroupError::EmptyGroup { .. })
    ));

    let group = SelectGroup::new("Proxy", dialers(&[&a, &b]), Some("NodeB")).expect("valid group");
    assert_eq!(group.selected_name().as_ref(), "NodeB");

    let mut stream = group
        .dial_tcp(&example_target(), b"hi")
        .await
        .expect("dial");
    let mut out = String::new();
    stream.read_to_string(&mut out).await.expect("read");
    assert_eq!(out, "NodeB:hi");

    assert!(matches!(
        group.select("Missing"),
        Err(GroupError::UnknownMember { .. })
    ));

    group.select("NodeA").expect("switch to NodeA");
    assert_eq!(group.selected_name().as_ref(), "NodeA");

    // Reload preserving NodeA.
    let active = group.reload_members(dialers(&[&c, &a])).expect("reload");
    assert_eq!(active.as_ref(), "NodeA");
    assert_eq!(group.selected_name().as_ref(), "NodeA");

    // Reload removing NodeA falls back to the first member (NodeC).
    let active2 = group
        .reload_members(dialers(&[&c, &b]))
        .expect("reload fallback");
    assert_eq!(active2.as_ref(), "NodeC");
    assert_eq!(group.selected_name().as_ref(), "NodeC");
}

#[test]
fn selection_persistence_round_trips_atomically() {
    let dir = std::env::temp_dir().join(format!("velum-policy-group-test-{}", std::process::id()));
    let file = dir.join("selections.json");
    let _ = std::fs::remove_dir_all(&dir);

    let store = SelectionPersistence::new(&file);
    assert!(store.load().expect("missing file is empty").is_empty());

    let mut map = BTreeMap::new();
    map.insert("Proxy".into(), "Node \"Alpha\" \\ 1".into());
    map.insert("Media\tGroup".into(), "Node\nBeta".into());
    store.save(&map).expect("atomic save");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let dir_mode = std::fs::metadata(&dir)
            .expect("state dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "selection state dir must be 0o700");

        let file_mode = std::fs::metadata(&file)
            .expect("selection file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "selection state file must be 0o600");
    }

    let loaded = store.load().expect("reload");
    assert_eq!(loaded, map);

    store
        .save_single("Streaming", "NodeGamma")
        .expect("save single");
    let loaded2 = store.load().expect("reload 2");
    assert_eq!(
        loaded2.get("Streaming").map(String::as_str),
        Some("NodeGamma")
    );
    assert_eq!(
        loaded2.get("Proxy").map(String::as_str),
        Some("Node \"Alpha\" \\ 1")
    );

    std::fs::write(&file, "{ invalid json").expect("corrupt write");
    assert!(matches!(
        store.load(),
        Err(GroupError::PersistenceFormat(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn smart_group_fails_over_on_preconnect_and_replays_exact_early_bytes() {
    let bad_pre = MockDialer::new(
        "BadPre",
        TcpBehavior::FailPreConnect("quic timeout"),
        UdpBehavior::FailPreConnect("udp timeout"),
    );
    let bad_refused = MockDialer::new(
        "BadRefused",
        TcpBehavior::FailRefused(502),
        UdpBehavior::FailPreConnect("udp refused"),
    );
    let healthy = MockDialer::new(
        "Healthy",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );

    let smart = SmartGroup::new(
        "Auto",
        dialers(&[&bad_pre, &bad_refused, &healthy]),
        SmartConfig::default(),
    )
    .expect("smart group");

    // 16 KiB early payload verifies large PQC ClientHello first-flight replay intact.
    let early_payload = vec![0x42u8; 16 * 1024];
    let mut stream = smart
        .dial_tcp(&example_target(), &early_payload)
        .await
        .expect("failover succeeds on Healthy");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    assert!(response.starts_with(b"Healthy:"));
    assert_eq!(&response[b"Healthy:".len()..], early_payload.as_slice());

    assert_eq!(bad_pre.tcp_call_count(), 1);
    assert_eq!(bad_refused.tcp_call_count(), 1);
    assert_eq!(healthy.tcp_call_count(), 1);
    assert_eq!(bad_pre.early_slices()[0], early_payload);
    assert_eq!(bad_refused.early_slices()[0], early_payload);
    assert_eq!(healthy.early_slices()[0], early_payload);

    // UDP failover also skips PreConnect failures and reaches Healthy.
    let _dgram = smart
        .dial_udp(&dns_target())
        .await
        .expect("udp failover succeeds");
    assert_eq!(healthy.udp_call_count(), 1);

    let stats = smart.stats();
    let bad_stat = stats
        .iter()
        .find(|s| s.name.as_ref() == "BadPre")
        .expect("stat");
    assert!(bad_stat.in_cooldown);
    assert_eq!(bad_stat.consecutive_failures, 1);
    let good_stat = stats
        .iter()
        .find(|s| s.name.as_ref() == "Healthy")
        .expect("stat");
    assert!(!good_stat.in_cooldown);
    assert_eq!(good_stat.total_successes, 2);
}

#[tokio::test]
async fn smart_group_never_retries_post_connect_error() {
    let post_fail = MockDialer::new(
        "PostFail",
        TcpBehavior::FailPostConnect("reset after 200"),
        UdpBehavior::FailPostConnect("reset after open"),
    );
    let backup = MockDialer::new(
        "Backup",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );

    let smart = SmartGroup::new(
        "StrictPost",
        dialers(&[&post_fail, &backup]),
        SmartConfig::default(),
    )
    .expect("smart");

    let err = match smart.dial_tcp(&example_target(), b"POST /charge").await {
        Ok(_) => panic!("PostConnect must return Err"),
        Err(err) => err,
    };
    assert!(matches!(err, DialError::PostConnect(_)));
    assert_eq!(post_fail.tcp_call_count(), 1);
    assert_eq!(
        backup.tcp_call_count(),
        0,
        "backup must never be dialed after PostConnect"
    );
}

#[tokio::test]
async fn smart_group_hysteresis_and_all_cooldown_fallback() {
    let n1 = MockDialer::new(
        "N1",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let n2 = MockDialer::new(
        "N2",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );

    let cfg = SmartConfig {
        ewma_alpha: 1.0,
        tolerance_ms: 50.0,
        base_cooldown: Duration::from_secs(30),
        max_cooldown: Duration::from_secs(60),
        ..SmartConfig::default()
    };
    let smart = SmartGroup::new("Hysteresis", dialers(&[&n1, &n2]), cfg).expect("smart");

    // Incumbent N1 is 120ms, N2 is 90ms (difference 30ms <= 50ms tolerance): N1 stays first.
    smart.record_probe_rtt("N1", Duration::from_millis(120));
    smart.record_probe_rtt("N2", Duration::from_millis(90));
    assert_eq!(smart.selected_name().as_ref(), "N1");

    // N2 improves to 50ms (difference 70ms > 50ms tolerance): N2 overtakes N1.
    smart.record_probe_rtt("N2", Duration::from_millis(50));
    assert_eq!(smart.selected_name().as_ref(), "N2");

    // Mark BOTH members in cooldown: SmartGroup still returns both as last-resort fallback rather
    // than blackholing traffic.
    smart.record_failure("N1");
    smart.record_failure("N2");
    assert_eq!(smart.rank_candidates().len(), 2);
    let mut stream = smart
        .dial_tcp(&example_target(), b"ok")
        .await
        .expect("fallback");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).await.expect("read");
    assert!(buf.ends_with(":ok"));
}

#[tokio::test]
async fn tcp_http_https_and_udp_dns_probes_validate_wire_protocols() {
    let http_ok = MockDialer::new(
        "HttpOk",
        TcpBehavior::HttpResponder {
            status_line: "HTTP/1.1 204 No Content",
            delay: Duration::from_millis(5),
        },
        UdpBehavior::DnsResponder {
            delay: Duration::from_millis(5),
            inject_wrong_txid_first: true,
            set_qr_bit: true,
        },
    );
    let rtt = probe_tcp_http(
        http_ok.as_ref(),
        "http://example.com/generate_204",
        Duration::from_secs(2),
    )
    .await
    .expect("http probe");
    assert!(rtt >= Duration::from_millis(4));

    let udp_rtt = probe_udp_dns(http_ok.as_ref(), &dns_target(), Duration::from_secs(2))
        .await
        .expect("udp dns probe ignores wrong txid and accepts matching QR=1");
    assert!(udp_rtt >= Duration::from_millis(4));

    // HTTPS minimal TLS ClientHello probe accepts TLS Handshake ServerHello record header.
    let tls_ok = MockDialer::new(
        "TlsOk",
        TcpBehavior::TlsResponder {
            header: [0x16, 0x03, 0x03, 0x00, 0x40],
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: false,
        },
    );
    probe_tcp_http(
        tls_ok.as_ref(),
        "https://example.com/status",
        Duration::from_secs(2),
    )
    .await
    .expect("https tls record probe");

    // DNS reply with QR=0 times out because it is not a response.
    assert!(matches!(
        probe_udp_dns(tls_ok.as_ref(), &dns_target(), Duration::from_millis(60)).await,
        Err(ProbeError::Timeout)
    ));

    // Invalid probe URLs are rejected before dialing.
    assert!(matches!(
        probe_tcp_http(
            http_ok.as_ref(),
            "ftp://example.com/",
            Duration::from_secs(1)
        )
        .await,
        Err(ProbeError::InvalidUrl(_))
    ));
    assert!(matches!(
        probe_tcp_http(
            http_ok.as_ref(),
            "http://example.com:0/",
            Duration::from_secs(1)
        )
        .await,
        Err(ProbeError::InvalidUrl(_))
    ));

    // Truncated HTTP status line without CRLF terminator at EOF must be rejected.
    let truncated_http = MockDialer::new(
        "TruncatedHttp",
        TcpBehavior::RawResponder {
            bytes: b"HTTP/1.1 200",
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    assert!(matches!(
        probe_tcp_http(
            truncated_http.as_ref(),
            "http://example.com/generate_204",
            Duration::from_secs(1)
        )
        .await,
        Err(ProbeError::Protocol(_))
    ));
}

#[tokio::test]
async fn policy_registry_resolves_dag_detects_cycles_and_probes_group() {
    let fast = MockDialer::new(
        "Fast",
        TcpBehavior::HttpResponder {
            status_line: "HTTP/1.1 200 OK",
            delay: Duration::from_millis(5),
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );
    let slow = MockDialer::new(
        "Slow",
        TcpBehavior::HttpResponder {
            status_line: "HTTP/1.1 200 OK",
            delay: Duration::from_millis(45),
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );

    // Cycle detection across include-other-group.
    let cyclic = PolicyRegistry::build(
        dialers(&[&fast]),
        vec![
            GroupSpec {
                name: "G1".into(),
                kind: GroupKind::Select,
                members: vec!["Fast".into()],
                include_other_groups: vec!["G2".into()],
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: None,
                test_udp: None,
                test_udp_domain: None,
            },
            GroupSpec {
                name: "G2".into(),
                kind: GroupKind::Select,
                members: vec!["G1".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: None,
                test_udp: None,
                test_udp_domain: None,
            },
        ],
        &BTreeMap::new(),
    );
    assert!(matches!(cyclic, Err(GroupError::CycleDetected { .. })));

    // Valid DAG: SmartPool (Smart) + AllNodes (Select with include-other-group) + Main (Select).
    let mut persisted = BTreeMap::new();
    persisted.insert("Main".into(), "SmartPool".into());
    let reg = PolicyRegistry::build(
        dialers(&[&fast, &slow]),
        vec![
            GroupSpec {
                name: "SmartPool".into(),
                kind: GroupKind::Smart,
                members: vec!["Slow".into(), "Fast".into()],
                include_other_groups: Vec::new(),
                smart_config: Some(SmartConfig {
                    ewma_alpha: 1.0,
                    tolerance_ms: 5.0,
                    ..SmartConfig::default()
                }),
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: Some("http://example.com/generate_204".into()),
                test_udp: None,
                test_udp_domain: None,
            },
            GroupSpec {
                name: "AllNodes".into(),
                kind: GroupKind::Select,
                members: vec!["Fast".into()],
                include_other_groups: vec!["SmartPool".into()],
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: true,
                test_url: None,
                test_udp: None,
                test_udp_domain: None,
            },
            GroupSpec {
                name: "Main".into(),
                kind: GroupKind::Select,
                members: vec!["AllNodes".into(), "SmartPool".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: None,
                test_udp: None,
                test_udp_domain: None,
            },
        ],
        &persisted,
    )
    .expect("valid DAG");

    let main_snap = reg.group_snapshot("Main").expect("Main snapshot");
    assert_eq!(main_snap.selected.as_ref(), "SmartPool");
    let all_snap = reg.group_snapshot("AllNodes").expect("AllNodes snapshot");
    assert!(all_snap.hidden);
    // Deduplicated include-other-group expansion preserves order: Fast, Slow.
    let all_names: Vec<&str> = all_snap.members.iter().map(|m| m.name.as_ref()).collect();
    assert_eq!(all_names, vec!["Fast", "Slow"]);

    let target = reg
        .default_probe_target("SmartPool")
        .expect("default test_url");
    assert!(matches!(target, ProbeTarget::TcpHttp { .. }));
    let report = reg
        .probe_group("SmartPool", &target, Duration::from_secs(2))
        .await
        .expect("probe SmartPool");
    assert_eq!(report.results.len(), 2);
    assert!(report.results.iter().all(|r| r.error.is_none()));

    // SmartPool EWMA telemetry now ranks Fast ahead of Slow.
    let smart_snap = reg.group_snapshot("SmartPool").expect("SmartPool snapshot");
    assert_eq!(smart_snap.selected.as_ref(), "Fast");
    assert_eq!(reg.all_group_snapshots().len(), 3);
}

#[tokio::test]
async fn model_check_smart_group_preconnect_failover_vs_postconnect_non_replay() {
    use std::collections::{HashSet, VecDeque};
    use std::time::Instant;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Outcome {
        Ok,
        PreConnect,
        Refused503,
        PostConnectReset,
        PostConnectInvalidTarget,
    }

    impl Outcome {
        const ALL: [Self; 5] = [
            Self::Ok,
            Self::PreConnect,
            Self::Refused503,
            Self::PostConnectReset,
            Self::PostConnectInvalidTarget,
        ];

        fn is_failover_safe(self) -> bool {
            matches!(self, Self::PreConnect | Self::Refused503)
        }
    }

    type AttemptLog = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    struct TracingDialer {
        name: String,
        outcome: Outcome,
        log: AttemptLog,
    }

    impl OutboundDialer for TracingDialer {
        fn name(&self) -> &str {
            &self.name
        }

        fn dial_tcp<'a>(
            &'a self,
            _target: &'a TargetAddr,
            early: &'a [u8],
        ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
            self.log
                .lock()
                .expect("log lock")
                .push((self.name.clone(), early.to_vec()));
            let outcome = self.outcome;
            Box::pin(async move {
                match outcome {
                    Outcome::Ok => {
                        let (client, _server) = tokio::io::duplex(64);
                        let stream: Box<dyn ProxyStream> = Box::new(client);
                        Ok(stream)
                    }
                    Outcome::PreConnect => Err(DialError::PreConnect("connect timeout".to_owned())),
                    Outcome::Refused503 => Err(DialError::Refused(503)),
                    Outcome::PostConnectReset => Err(DialError::PostConnect(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "reset after connect",
                    ))),
                    Outcome::PostConnectInvalidTarget => Err(DialError::PostConnect(
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid target after open"),
                    )),
                }
            })
        }

        fn dial_udp<'a>(
            &'a self,
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
            self.log
                .lock()
                .expect("log lock")
                .push((self.name.clone(), Vec::new()));
            let outcome = self.outcome;
            let target_copy = target.clone();
            Box::pin(async move {
                match outcome {
                    Outcome::Ok => {
                        let dgram: Box<dyn ProxyDatagram> = Box::new(MockDnsDatagram {
                            target: target_copy,
                            inject_wrong_txid_first: false,
                            set_qr_bit: true,
                            queue: AsyncMutex::new(Vec::new()),
                        });
                        Ok(dgram)
                    }
                    Outcome::PreConnect => Err(DialError::PreConnect("udp timeout".to_owned())),
                    Outcome::Refused503 => Err(DialError::Refused(503)),
                    Outcome::PostConnectReset => Err(DialError::PostConnect(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "udp post-connect reset",
                    ))),
                    Outcome::PostConnectInvalidTarget => Err(DialError::PostConnect(
                        io::Error::new(io::ErrorKind::InvalidInput, "udp invalid target"),
                    )),
                }
            })
        }
    }

    // Part 1: Exhaustively verify all 5^3 = 125 3-member outcome vectors on TCP and UDP.
    let early_payload = b"CLIENT-FIRST-FLIGHT-BYTES".as_slice();
    let mut vectors_checked = 0usize;
    for &o0 in &Outcome::ALL {
        for &o1 in &Outcome::ALL {
            for &o2 in &Outcome::ALL {
                let outcomes = [o0, o1, o2];
                let names = ["M0", "M1", "M2"];

                for is_tcp in [true, false] {
                    let log: AttemptLog = Arc::new(Mutex::new(Vec::new()));
                    let members: Vec<Arc<dyn OutboundDialer>> = (0..3)
                        .map(|i| {
                            let d: Arc<dyn OutboundDialer> = Arc::new(TracingDialer {
                                name: names[i].to_owned(),
                                outcome: outcomes[i],
                                log: Arc::clone(&log),
                            });
                            d
                        })
                        .collect();

                    let smart = SmartGroup::new("MC", members, SmartConfig::default())
                        .expect("valid smart group");
                    let expected_order: Vec<String> = smart
                        .rank_candidates()
                        .into_iter()
                        .map(|m| m.name().to_owned())
                        .collect();
                    assert_eq!(expected_order, vec!["M0", "M1", "M2"]);

                    let res_ok = if is_tcp {
                        smart
                            .dial_tcp(&example_target(), early_payload)
                            .await
                            .is_ok()
                    } else {
                        smart.dial_udp(&dns_target()).await.is_ok()
                    };

                    let attempts = log.lock().expect("log lock").clone();
                    let expected_early = if is_tcp {
                        early_payload
                    } else {
                        b"".as_slice()
                    };

                    let mut expected_attempts: Vec<usize> = Vec::new();
                    let mut expected_winner: Option<usize> = None;
                    for (idx, &out) in outcomes.iter().enumerate() {
                        expected_attempts.push(idx);
                        match out {
                            Outcome::Ok => {
                                expected_winner = Some(idx);
                                break;
                            }
                            other if other.is_failover_safe() => {}
                            _ => break,
                        }
                    }

                    // Invariant 1: PostConnect/InvalidTarget on first candidate dials strictly 1.
                    if matches!(
                        outcomes[0],
                        Outcome::PostConnectReset | Outcome::PostConnectInvalidTarget
                    ) {
                        assert_eq!(attempts.len(), 1);
                        assert!(!res_ok);
                    }

                    // Invariant 2: Exact candidate order, exact early replay, and winner accounting.
                    assert_eq!(attempts.len(), expected_attempts.len());
                    for (attempt, &idx) in attempts.iter().zip(&expected_attempts) {
                        assert_eq!(attempt.0, names[idx]);
                        assert_eq!(attempt.1.as_slice(), expected_early);
                    }

                    assert_eq!(res_ok, expected_winner.is_some());
                    let stats = smart.stats();
                    if let Some(winner) = expected_winner {
                        assert_eq!(stats[winner].consecutive_failures, 0);
                        assert!(!stats[winner].in_cooldown);
                        assert_eq!(stats[winner].total_successes, 1);
                        assert_eq!(smart.selected_name().as_ref(), names[winner]);
                    }
                    for &idx in &expected_attempts {
                        if Some(idx) != expected_winner {
                            assert_eq!(stats[idx].consecutive_failures, 1);
                            assert!(stats[idx].in_cooldown);
                        }
                    }
                }
                vectors_checked += 1;
            }
        }
    }
    assert_eq!(vectors_checked, 125);

    // Part 2: Exhaustive BFS over discrete EWMA/incumbent/cooldown transitions using exact
    // synthetic timestamps (`rank_candidates_at` / `record_failure_at`).
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct MemberModel {
        rtt_ms: Option<u16>,
        failures: u8,
        cooldown_until_sec: Option<u16>,
    }

    #[derive(Clone, PartialEq, Eq, Hash)]
    struct SmartModelState {
        incumbent: usize,
        now_sec: u16,
        members: [MemberModel; 3],
    }

    let cfg = SmartConfig {
        ewma_alpha: 1.0,
        tolerance_ms: 50.0,
        failure_penalty_ms: 250.0,
        base_cooldown: Duration::from_secs(10),
        max_cooldown: Duration::from_secs(40),
        unknown_rtt_ms: 500.0,
        ..SmartConfig::default()
    };
    let t0 = Instant::now();
    let names = ["M0", "M1", "M2"];

    let build_group_from_model = |state: &SmartModelState| -> SmartGroup {
        let log: AttemptLog = Arc::new(Mutex::new(Vec::new()));
        let dialers: Vec<Arc<dyn OutboundDialer>> = (0..3)
            .map(|i| {
                let d: Arc<dyn OutboundDialer> = Arc::new(TracingDialer {
                    name: names[i].to_owned(),
                    outcome: Outcome::Ok,
                    log: Arc::clone(&log),
                });
                d
            })
            .collect();
        let group = SmartGroup::new("BfsSmart", dialers, cfg).expect("valid group");
        group.set_incumbent_for_test(names[state.incumbent]);
        for (i, m) in state.members.iter().enumerate() {
            if let Some(rtt) = m.rtt_ms {
                group.record_probe_rtt(names[i], Duration::from_millis(u64::from(rtt)));
            }
        }
        for (i, m) in state.members.iter().enumerate() {
            if let Some(until) = m.cooldown_until_sec {
                // Reconstruct exact failure streak ending at `cooldown_until = t0 + until`.
                let failures = u32::from(m.failures.max(1));
                let shift = failures.saturating_sub(1).min(16);
                let backoff_secs = (10u64.saturating_mul(1u64 << shift)).min(40);
                let fail_sec = u64::from(until).saturating_sub(backoff_secs);
                for _ in 0..failures {
                    group.record_failure_at(names[i], t0 + Duration::from_secs(fail_sec));
                }
            }
        }
        group
    };

    // Exhaustive fixed-point BFS over RTT, incumbent (`M0`/`M1`/`M2`), and staggered cooldown
    // quotient states with zero depth truncation.
    let init = SmartModelState {
        incumbent: 0,
        now_sec: 100,
        members: [
            MemberModel {
                rtt_ms: Some(120),
                failures: 0,
                cooldown_until_sec: None,
            },
            MemberModel {
                rtt_ms: Some(70),
                failures: 0,
                cooldown_until_sec: None,
            },
            MemberModel {
                rtt_ms: Some(69),
                failures: 0,
                cooldown_until_sec: None,
            },
        ],
    };

    let mut visited: HashSet<SmartModelState> = HashSet::new();
    let mut queue: VecDeque<SmartModelState> = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    let mut states_checked = 0usize;
    let mut saw_non_zero_incumbent_stickiness = false;
    while let Some(st) = queue.pop_front() {
        let group = build_group_from_model(&st);
        let now = t0 + Duration::from_secs(u64::from(st.now_sec));
        let ranked = group.rank_candidates_at(now);
        let ranked_names: Vec<&str> = ranked.iter().map(|m| m.name()).collect();

        // All 3 members are ALWAYS returned (never blackholed).
        assert_eq!(ranked_names.len(), 3);

        let effective_score = |i: usize| -> f64 {
            let base = st.members[i].rtt_ms.map_or(500.0, f64::from);
            base + f64::from(st.members[i].failures) * 250.0
        };
        let is_cooling = |i: usize| -> bool {
            st.members[i]
                .cooldown_until_sec
                .is_some_and(|u| u > st.now_sec)
        };

        let healthy: Vec<usize> = (0..3).filter(|&i| !is_cooling(i)).collect();
        if !healthy.is_empty() {
            // Invariant 3: Incumbent stickiness iff incumbent_score <= best_score + tolerance_ms
            // across every incumbent (`M0`, `M1`, and `M2`).
            let best_idx = *healthy
                .iter()
                .min_by(|&&a, &&b| {
                    effective_score(a)
                        .total_cmp(&effective_score(b))
                        .then(a.cmp(&b))
                })
                .expect("non-empty healthy");
            let best_score = effective_score(best_idx);
            let inc = st.incumbent;
            let expected_first = if healthy.contains(&inc)
                && effective_score(inc) <= best_score + cfg.tolerance_ms
            {
                if inc != 0 && inc != best_idx {
                    saw_non_zero_incumbent_stickiness = true;
                }
                inc
            } else {
                best_idx
            };
            assert_eq!(ranked_names[0], names[expected_first]);
        } else {
            // Invariant 4: When all 3 members are cooling, order by earliest cooldown expiry.
            let mut expected_cooling = [0usize, 1, 2];
            expected_cooling.sort_by(|&a, &b| {
                st.members[a]
                    .cooldown_until_sec
                    .cmp(&st.members[b].cooldown_until_sec)
                    .then_with(|| effective_score(a).total_cmp(&effective_score(b)))
                    .then_with(|| a.cmp(&b))
            });
            let expected_names: Vec<&str> = expected_cooling.iter().map(|&i| names[i]).collect();
            assert_eq!(ranked_names, expected_names);
        }

        states_checked += 1;

        // Branch 1: Probe RTT updates around the exact 50 ms tolerance boundary (70 ms vs 69 ms).
        for idx in 0..3 {
            for rtt in [69u16, 70, 120] {
                let mut next = st.clone();
                next.members[idx].rtt_ms = Some(rtt);
                next.members[idx].failures = 0;
                next.members[idx].cooldown_until_sec = None;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Branch 2: Dial-success handoff promoting any healthy member to incumbent.
        for idx in 0..3 {
            if !is_cooling(idx) && st.incumbent != idx {
                let mut next = st.clone();
                next.incumbent = idx;
                next.members[idx].failures = 0;
                next.members[idx].cooldown_until_sec = None;
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Branch 3: Staggered failures entering cooldown windows (`110`, `111`, `112`).
        for idx in 0..3 {
            if st.members[idx].failures == 0 {
                let mut next = st.clone();
                let fail_time = 100u16 + u16::try_from(idx).expect("idx fits u16");
                next.members[idx].failures = 1;
                next.members[idx].cooldown_until_sec = Some(fail_time + 10);
                if visited.insert(next.clone()) {
                    queue.push_back(next);
                }
            }
        }

        // Branch 4: Advance clock across partial (`t = 111`) cooldown expiry boundary.
        if st.now_sec < 111 {
            let mut next = st.clone();
            next.now_sec = 111;
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
    assert_eq!(states_checked, 1296);
    assert!(saw_non_zero_incumbent_stickiness);

    // Explicit multi-step all-cooldown non-blackhole verification with staggered expiries:
    // M0 fails at t+0 (expires t+10), M1 fails twice at t+1 (expires t+21), M2 fails at t+2
    // (expires t+12). At t+3 all 3 are cooling and MUST rank [M0, M2, M1].
    let log: AttemptLog = Arc::new(Mutex::new(Vec::new()));
    let all_cool_members: Vec<Arc<dyn OutboundDialer>> = ["M0", "M1", "M2"]
        .into_iter()
        .map(|n| {
            let d: Arc<dyn OutboundDialer> = Arc::new(TracingDialer {
                name: n.to_owned(),
                outcome: if n == "M1" {
                    Outcome::Ok
                } else {
                    Outcome::PreConnect
                },
                log: Arc::clone(&log),
            });
            d
        })
        .collect();
    let cool_group = SmartGroup::new("AllCool", all_cool_members, cfg).expect("valid");
    cool_group.record_failure_at("M0", t0);
    cool_group.record_failure_at("M1", t0 + Duration::from_secs(1));
    cool_group.record_failure_at("M1", t0 + Duration::from_secs(1));
    cool_group.record_failure_at("M2", t0 + Duration::from_secs(2));
    let ranked_cool: Vec<String> = cool_group
        .rank_candidates_at(t0 + Duration::from_secs(3))
        .into_iter()
        .map(|m| m.name().to_owned())
        .collect();
    assert_eq!(ranked_cool, vec!["M0", "M2", "M1"]);
    // Live dial_tcp also tries cooling candidates rather than blackholing, succeeding on M1.
    assert!(
        cool_group
            .dial_tcp(&example_target(), b"recover")
            .await
            .is_ok()
    );
    let stats = cool_group.stats();
    assert_eq!(stats[1].consecutive_failures, 0);
    assert!(!stats[1].in_cooldown);
}

#[tokio::test]
async fn probe_udp_dns_domain_sends_custom_qname_and_smart_state_persists_across_reload() {
    let custom_wire = crate::probe::build_udp_dns_query(0x1234, Some("probe.custom.test."));
    assert!(
        custom_wire
            .windows(b"\x05probe\x06custom\x04test\x00".len())
            .any(|w| w == b"\x05probe\x06custom\x04test\x00")
    );
    let fallback_wire = crate::probe::build_udp_dns_query(0x1234, Some("bad..domain"));
    assert!(
        fallback_wire
            .windows(b"\x07example\x03com\x00".len())
            .any(|w| w == b"\x07example\x03com\x00")
    );

    // Export and import SmartGroup telemetry across rebuilt PolicyRegistry instances.
    let fast = MockDialer::new(
        "Fast",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let slow = MockDialer::new(
        "Slow",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let added = MockDialer::new(
        "Added",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );

    let reg1 = PolicyRegistry::build(
        dialers(&[&fast, &slow]),
        vec![GroupSpec {
            name: "SMART".into(),
            kind: GroupKind::Smart,
            members: vec!["Slow".into(), "Fast".into()],
            include_other_groups: Vec::new(),
            smart_config: Some(SmartConfig::default()),
            member_priorities: HashMap::new(),
            priority_resolver: None,
            recovery_probe: None,
            hidden: false,
            test_url: None,
            test_udp: None,
            test_udp_domain: None,
        }],
        &BTreeMap::new(),
    )
    .expect("reg1");

    let smart1 = reg1.get_smart("SMART").expect("smart1");
    smart1.record_probe_rtt("Fast", Duration::from_millis(25));
    smart1.record_probe_rtt("Slow", Duration::from_millis(250));
    smart1.record_failure("Slow");
    let exported = reg1.export_smart_states();

    let reg2 = PolicyRegistry::build(
        dialers(&[&fast, &slow, &added]),
        vec![GroupSpec {
            name: "SMART".into(),
            kind: GroupKind::Smart,
            members: vec!["Slow".into(), "Fast".into(), "Added".into()],
            include_other_groups: Vec::new(),
            smart_config: Some(SmartConfig::default()),
            member_priorities: HashMap::new(),
            priority_resolver: None,
            recovery_probe: None,
            hidden: false,
            test_url: None,
            test_udp: None,
            test_udp_domain: None,
        }],
        &BTreeMap::new(),
    )
    .expect("reg2");
    reg2.import_smart_states(&exported);

    let snap2 = reg2.group_snapshot("SMART").expect("snap2");
    assert_eq!(snap2.selected.as_ref(), "Fast");
    let fast_stat = snap2
        .members
        .iter()
        .find(|m| m.name.as_ref() == "Fast")
        .expect("Fast stat");
    assert_eq!(fast_stat.last_rtt_ms, Some(25));
    let slow_stat = snap2
        .members
        .iter()
        .find(|m| m.name.as_ref() == "Slow")
        .expect("Slow stat");
    assert_eq!(slow_stat.consecutive_failures, 1);
    assert!(slow_stat.in_cooldown);
}

#[tokio::test]
async fn smart_group_policy_priority_and_traffic_driven_half_open_recovery() {
    use std::sync::atomic::AtomicBool;

    // 1. `policy-priority` multiplies effective score so preferred node wins even with slightly
    //    higher raw RTT.
    let hk = MockDialer::new(
        "HK-01",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let us = MockDialer::new(
        "US-01",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let mut prios = HashMap::new();
    prios.insert("HK-01".to_owned(), 0.5);
    prios.insert("US-01".to_owned(), 1.2);
    let prio_group = SmartGroup::new(
        "PRIO",
        dialers(&[&us, &hk]),
        SmartConfig {
            ewma_alpha: 1.0,
            tolerance_ms: 5.0,
            ..SmartConfig::default()
        },
    )
    .expect("prio group")
    .with_member_priorities(prios);
    prio_group.record_probe_rtt("US-01", Duration::from_millis(80));
    prio_group.record_probe_rtt("HK-01", Duration::from_millis(100));
    // Effective scores: HK-01 = 100 * 0.5 = 50 ms vs US-01 = 80 * 1.2 = 96 ms.
    assert_eq!(prio_group.selected_name().as_ref(), "HK-01");

    // 2. Traffic-driven half-open recovery probing: failed primary `A` fails over to `B`, zero
    //    probes fire while idle, and once `A` recovers + cooldown elapses, a live dial through `B`
    //    triggers a single-flight background probe that restores `A` to rank 0.
    struct SwitchableDialer {
        name: &'static str,
        healthy: Arc<AtomicBool>,
        delay: Duration,
        dials: Arc<AtomicUsize>,
    }

    impl OutboundDialer for SwitchableDialer {
        fn name(&self) -> &str {
            self.name
        }

        fn dial_tcp<'a>(
            &'a self,
            _target: &'a TargetAddr,
            _early: &'a [u8],
        ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let ok = self.healthy.load(Ordering::SeqCst);
            let delay = self.delay;
            Box::pin(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if !ok {
                    return Err(DialError::PreConnect("node temporarily down".into()));
                }
                let (client, mut server) = tokio::io::duplex(256);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = server.read(&mut buf).await
                        && n > 0
                    {
                        let _ = server
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
                let stream: Box<dyn ProxyStream> = Box::new(client);
                Ok(stream)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
            Box::pin(async { Err(DialError::PreConnect("unused".into())) })
        }
    }

    let a_healthy = Arc::new(AtomicBool::new(false));
    let a_dials = Arc::new(AtomicUsize::new(0));
    let b_dials = Arc::new(AtomicUsize::new(0));
    let dialer_a: Arc<dyn OutboundDialer> = Arc::new(SwitchableDialer {
        name: "PrimaryA",
        healthy: Arc::clone(&a_healthy),
        delay: Duration::from_millis(2),
        dials: Arc::clone(&a_dials),
    });
    let dialer_b: Arc<dyn OutboundDialer> = Arc::new(SwitchableDialer {
        name: "BackupB",
        healthy: Arc::new(AtomicBool::new(true)),
        delay: Duration::from_millis(45),
        dials: Arc::clone(&b_dials),
    });

    let group = SmartGroup::new(
        "RECOVER",
        vec![dialer_a, dialer_b],
        SmartConfig {
            ewma_alpha: 1.0,
            tolerance_ms: 5.0,
            failure_penalty_ms: 250.0,
            base_cooldown: Duration::from_millis(40),
            max_cooldown: Duration::from_millis(200),
            unknown_rtt_ms: 500.0,
            ..SmartConfig::default()
        },
    )
    .expect("recover group")
    .with_recovery_probe(
        ProbeTarget::TcpHttp {
            url: "http://example.com/generate_204".to_owned(),
        },
        Duration::from_secs(2),
        Duration::from_secs(600),
    );

    // Seed initial healthy RTTs where PrimaryA (2ms) beats BackupB (45ms).
    group.record_probe_rtt("PrimaryA", Duration::from_millis(2));
    group.record_probe_rtt("BackupB", Duration::from_millis(45));
    assert_eq!(group.selected_name().as_ref(), "PrimaryA");

    // PrimaryA fails -> live dial fails over to BackupB.
    let _ = group
        .dial_tcp(&example_target(), b"GET / HTTP/1.1\r\n\r\n")
        .await
        .expect("failover to BackupB");
    assert_eq!(group.selected_name().as_ref(), "BackupB");
    let dials_after_failover = a_dials.load(Ordering::SeqCst);

    // PrimaryA comes back online and cooldown elapses, but ZERO probes fire while idle!
    a_healthy.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        a_dials.load(Ordering::SeqCst),
        dials_after_failover,
        "zero idle probes must fire when no traffic is dialed"
    );

    // Next live dial uses BackupB immediately and triggers background half-open recovery probe.
    let _ = group
        .dial_tcp(&example_target(), b"GET / HTTP/1.1\r\n\r\n")
        .await
        .expect("dial via BackupB while probing PrimaryA");

    // Wait briefly for the detached single-flight recovery probe to complete.
    let mut reclaimed = false;
    for _ in 0..40 {
        if group.selected_name().as_ref() == "PrimaryA" {
            reclaimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        reclaimed,
        "recovered PrimaryA must automatically reclaim rank 0 after traffic-driven probe"
    );

    // 3. `policy-priority` via `priority_resolver` applies to members flattened from
    //    `include-other-group` as well as direct members ([H3]).
    let sub_hk = MockDialer::new(
        "Sub-HK-01",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let sub_us = MockDialer::new(
        "Sub-US-01",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let resolver: crate::PriorityMultiplierFn = Arc::new(|name: &str| {
        if name.contains("HK") {
            0.5
        } else if name.contains("US") {
            1.5
        } else {
            1.0
        }
    });
    let inc_reg = PolicyRegistry::build(
        dialers(&[&sub_hk, &sub_us]),
        vec![
            GroupSpec {
                name: "Provider".into(),
                kind: GroupKind::Select,
                members: vec!["Sub-US-01".into(), "Sub-HK-01".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: None,
                test_udp: None,
                test_udp_domain: None,
            },
            GroupSpec {
                name: "Auto".into(),
                kind: GroupKind::Smart,
                members: Vec::new(),
                include_other_groups: vec!["Provider".into()],
                smart_config: Some(SmartConfig {
                    ewma_alpha: 1.0,
                    tolerance_ms: 5.0,
                    ..SmartConfig::default()
                }),
                member_priorities: HashMap::new(),
                priority_resolver: Some(resolver),
                recovery_probe: None,
                hidden: false,
                test_url: None,
                test_udp: None,
                test_udp_domain: None,
            },
        ],
        &BTreeMap::new(),
    )
    .expect("build include-other-group registry");
    let auto_smart = inc_reg.get_smart("Auto").expect("Auto smart");
    auto_smart.record_probe_rtt("Sub-US-01", Duration::from_millis(80));
    auto_smart.record_probe_rtt("Sub-HK-01", Duration::from_millis(100));
    // Sub-HK-01 effective score: 100 * 0.5 = 50 ms < Sub-US-01: 80 * 1.5 = 120 ms.
    assert_eq!(auto_smart.selected_name().as_ref(), "Sub-HK-01");
}

#[tokio::test]
async fn smart_group_pre_connect_timeout_penalizes_hanging_member_and_fails_over() {
    let hanging = MockDialer::new(
        "HangingPrimary",
        TcpBehavior::EchoStream {
            delay: Duration::from_secs(5),
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let healthy = MockDialer::new(
        "HealthyRunnerUp",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );

    let group = SmartGroup::new(
        "SMART",
        dialers(&[&hanging, &healthy]),
        SmartConfig {
            per_attempt_dial_timeout: Duration::from_millis(60),
            base_cooldown: Duration::from_secs(10),
            ..SmartConfig::default()
        },
    )
    .expect("smart group");

    let target = TargetAddr::from_domain("www.gstatic.com", 443);
    let payload = b"HEAD /generate_204 HTTP/1.1\r\n\r\n";

    let mut stream = group
        .dial_tcp(&target, payload)
        .await
        .expect("should time out hanging primary and fail over to healthy runner-up");
    let expected = b"HealthyRunnerUp:HEAD /generate_204 HTTP/1.1\r\n\r\n";
    let mut echoed = vec![0u8; expected.len()];
    stream.read_exact(&mut echoed).await.expect("read echoed");
    assert_eq!(&echoed, expected);
    assert_eq!(hanging.tcp_call_count(), 1);
    assert_eq!(healthy.tcp_call_count(), 1);
    assert_eq!(group.selected_name().as_ref(), "HealthyRunnerUp");

    // Second dial immediately routes directly to HealthyRunnerUp while HangingPrimary cools down.
    let _stream2 = group
        .dial_tcp(&target, payload)
        .await
        .expect("second dial hits healthy incumbent");
    assert_eq!(hanging.tcp_call_count(), 1);
    assert_eq!(healthy.tcp_call_count(), 2);
}

#[test]
fn smart_group_two_member_exhaustive_bfs_non_starvation_and_recovery_reclamation() {
    use std::collections::{HashSet, VecDeque};
    use std::time::Instant;

    // Tier-1 exhaustive finite-state BFS over a 2-member SmartGroup (`member0`, `member1`) across
    // all 7 discretized events, verifying non-starvation under universal cooldown and recovery
    // reclamation when low-RTT `member0` (20 ms) recovers against `member1` (250 ms, tol 100 ms).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum BfsEvent {
        DialSuccessFast,
        DialSuccessSlow,
        FailMember0,
        FailMember1,
        AdvanceCooldown,
        RecoveryProbeMember0,
        RecoveryProbeMember1,
    }

    const ALL_EVENTS: [BfsEvent; 7] = [
        BfsEvent::DialSuccessFast,
        BfsEvent::DialSuccessSlow,
        BfsEvent::FailMember0,
        BfsEvent::FailMember1,
        BfsEvent::AdvanceCooldown,
        BfsEvent::RecoveryProbeMember0,
        BfsEvent::RecoveryProbeMember1,
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct MemberQuo {
        rtt_ms: Option<u16>,
        failures: u8,
        cooldown_rem_sec: u8,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct GroupQuo {
        incumbent: usize,
        members: [MemberQuo; 2],
    }

    let cfg = SmartConfig {
        ewma_alpha: 1.0,
        tolerance_ms: 100.0,
        failure_penalty_ms: 250.0,
        base_cooldown: Duration::from_secs(5),
        max_cooldown: Duration::from_secs(10),
        unknown_rtt_ms: 500.0,
        ..SmartConfig::default()
    };

    let t_base = Instant::now();
    let now = t_base + Duration::from_secs(100);
    let names = ["member0", "member1"];

    let materialize = |st: &GroupQuo| -> SmartGroup {
        let m0 = MockDialer::new(
            names[0],
            TcpBehavior::FailPreConnect("unused"),
            UdpBehavior::FailPreConnect("unused"),
        );
        let m1 = MockDialer::new(
            names[1],
            TcpBehavior::FailPreConnect("unused"),
            UdpBehavior::FailPreConnect("unused"),
        );
        let group = SmartGroup::new("Bfs2", dialers(&[&m0, &m1]), cfg).expect("valid smart group");
        group.set_incumbent_for_test(names[st.incumbent]);
        for (idx, m) in st.members.iter().enumerate() {
            if let Some(rtt) = m.rtt_ms {
                group.record_probe_rtt(names[idx], Duration::from_millis(u64::from(rtt)));
            }
            if m.failures > 0 {
                let fail_count = u32::from(m.failures);
                let shift = fail_count.saturating_sub(1).min(16);
                let backoff = (5u64.saturating_mul(1u64 << shift)).min(10);
                // Anchor `fail_at` so `fail_at + backoff == now + cooldown_rem_sec`.
                let fail_at = now + Duration::from_secs(u64::from(m.cooldown_rem_sec))
                    - Duration::from_secs(backoff);
                for _ in 0..fail_count {
                    group.record_failure_at(names[idx], fail_at);
                }
            }
        }
        group
    };

    let step = |st: GroupQuo, ev: BfsEvent| -> GroupQuo {
        let mut next = st;
        match ev {
            BfsEvent::DialSuccessFast => {
                next.members[0] = MemberQuo {
                    rtt_ms: Some(20),
                    failures: 0,
                    cooldown_rem_sec: 0,
                };
                next.incumbent = 0;
            }
            BfsEvent::DialSuccessSlow => {
                next.members[1] = MemberQuo {
                    rtt_ms: Some(250),
                    failures: 0,
                    cooldown_rem_sec: 0,
                };
                next.incumbent = 1;
            }
            BfsEvent::FailMember0 => {
                let f = next.members[0].failures.saturating_add(1).min(2);
                next.members[0].failures = f;
                next.members[0].cooldown_rem_sec = if f == 1 { 5 } else { 10 };
            }
            BfsEvent::FailMember1 => {
                let f = next.members[1].failures.saturating_add(1).min(2);
                next.members[1].failures = f;
                next.members[1].cooldown_rem_sec = if f == 1 { 5 } else { 10 };
            }
            BfsEvent::AdvanceCooldown => {
                for m in &mut next.members {
                    m.cooldown_rem_sec = m.cooldown_rem_sec.saturating_sub(5);
                }
            }
            BfsEvent::RecoveryProbeMember0 => {
                if next.members[0].cooldown_rem_sec == 0 {
                    next.members[0] = MemberQuo {
                        rtt_ms: Some(20),
                        failures: 0,
                        cooldown_rem_sec: 0,
                    };
                }
            }
            BfsEvent::RecoveryProbeMember1 => {
                if next.members[1].cooldown_rem_sec == 0 {
                    next.members[1] = MemberQuo {
                        rtt_ms: Some(250),
                        failures: 0,
                        cooldown_rem_sec: 0,
                    };
                }
            }
        }
        next
    };

    let init = GroupQuo {
        incumbent: 0,
        members: [
            MemberQuo {
                rtt_ms: None,
                failures: 0,
                cooldown_rem_sec: 0,
            },
            MemberQuo {
                rtt_ms: None,
                failures: 0,
                cooldown_rem_sec: 0,
            },
        ],
    };

    let mut visited: HashSet<GroupQuo> = HashSet::new();
    let mut queue: VecDeque<GroupQuo> = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut saw_universal_cooldown = false;
    let mut saw_recovery_reclamation = false;

    while let Some(st) = queue.pop_front() {
        let group = materialize(&st);
        let ranked = group.rank_candidates_at(now);

        // Invariant 1 (Non-starvation): always return all 2 members even when both are cooling.
        assert_eq!(ranked.len(), 2);
        assert_ne!(ranked[0].name(), ranked[1].name());
        if st.members[0].cooldown_rem_sec > 0 && st.members[1].cooldown_rem_sec > 0 {
            saw_universal_cooldown = true;
        }

        // Invariant 2 (Recovery reclamation): whenever previously-failed low-RTT `member0` (20 ms)
        // is out of cooldown and records a successful recovery probe while `member1` is at 250 ms
        // (beating `tolerance = 100 ms`), `rank_candidates_at(now)[0]` reclaims `member0`.
        if st.members[0].failures > 0
            && st.members[0].cooldown_rem_sec == 0
            && st.members[1].rtt_ms == Some(250)
            && st.members[1].failures == 0
        {
            let recovered = step(st, BfsEvent::RecoveryProbeMember0);
            let rec_group = materialize(&recovered);
            let rec_ranked = rec_group.rank_candidates_at(now);
            assert_eq!(
                rec_ranked[0].name(),
                "member0",
                "recovered 20ms member0 must reclaim position 0 over 250ms member1 (incumbent={})",
                st.incumbent
            );
            saw_recovery_reclamation = true;
        }

        for ev in ALL_EVENTS {
            let nxt = step(st, ev);
            if visited.insert(nxt) {
                queue.push_back(nxt);
            }
        }
    }

    assert!(saw_universal_cooldown);
    assert!(saw_recovery_reclamation);
    assert!(visited.len() >= 20);
}

#[tokio::test]
async fn smart_group_three_tier_avoid_ranking_decision_log_and_reload_persistence() {
    let a = MockDialer::new(
        "NodeA",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let b = MockDialer::new(
        "NodeB",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let c = MockDialer::new(
        "NodeC",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::FailPreConnect("unused"),
    );
    let flaky = MockDialer::new(
        "Flaky",
        TcpBehavior::FailPreConnect("down"),
        UdpBehavior::FailPreConnect("down"),
    );

    let build_reg = || {
        PolicyRegistry::build(
            dialers(&[&a, &b, &c, &flaky]),
            vec![
                GroupSpec {
                    name: "SEL".into(),
                    kind: GroupKind::Select,
                    members: vec!["NodeA".into(), "NodeB".into()],
                    include_other_groups: Vec::new(),
                    smart_config: None,
                    member_priorities: HashMap::new(),
                    priority_resolver: None,
                    recovery_probe: None,
                    hidden: false,
                    test_url: None,
                    test_udp: None,
                    test_udp_domain: None,
                },
                GroupSpec {
                    name: "SMART".into(),
                    kind: GroupKind::Smart,
                    members: vec![
                        "NodeA".into(),
                        "NodeB".into(),
                        "NodeC".into(),
                        "Flaky".into(),
                    ],
                    include_other_groups: Vec::new(),
                    smart_config: Some(SmartConfig {
                        ewma_alpha: 1.0,
                        tolerance_ms: 50.0,
                        base_cooldown: Duration::from_secs(30),
                        max_cooldown: Duration::from_secs(60),
                        ..SmartConfig::default()
                    }),
                    member_priorities: HashMap::new(),
                    priority_resolver: None,
                    recovery_probe: None,
                    hidden: false,
                    test_url: None,
                    test_udp: None,
                    test_udp_domain: None,
                },
            ],
            &BTreeMap::new(),
        )
        .expect("build registry")
    };

    let reg = build_reg();
    let smart = reg.get_smart("SMART").expect("SMART");

    // Seed latencies: NodeA (10ms) < NodeB (40ms) < NodeC (90ms), and put Flaky in cooldown.
    smart.record_probe_rtt("NodeA", Duration::from_millis(10));
    smart.record_probe_rtt("NodeB", Duration::from_millis(40));
    smart.record_probe_rtt("NodeC", Duration::from_millis(90));
    smart.record_failure("Flaky");

    // 1. Initial dial selects NodeA with reason "initial".
    let target = example_target();
    let _ = smart.dial_tcp(&target, b"hi").await.expect("initial dial");
    let decs = reg.recent_smart_decisions(Some("SMART"), 10);
    assert_eq!(decs.len(), 1);
    assert_eq!(decs[0].chosen_policy.as_ref(), "NodeA");
    assert_eq!(decs[0].previous_policy, None);
    assert_eq!(decs[0].reason, "initial");

    // 2. Second dial stays on NodeA with reason "sticky".
    let _ = smart.dial_tcp(&target, b"hi").await.expect("sticky dial");
    let decs = reg.recent_smart_decisions(Some("SMART"), 10);
    assert_eq!(decs[0].chosen_policy.as_ref(), "NodeA");
    assert_eq!(decs[0].previous_policy.as_deref(), Some("NodeA"));
    assert_eq!(decs[0].reason, "sticky");

    // 3. Marking incumbent NodeA avoided immediately displaces it to Tier 2 behind NodeB & NodeC,
    //    ahead of cooling Flaky (Tier 3), and snapshots reflect avoided on both Select and Smart.
    assert_eq!(
        reg.set_policy_avoided("NodeA", true),
        vec!["NodeA".to_owned()]
    );
    assert!(reg.is_policy_avoided("NodeA"));
    let ranked: Vec<String> = smart
        .rank_candidates()
        .into_iter()
        .map(|m| m.name().to_owned())
        .collect();
    assert_eq!(ranked, vec!["NodeB", "NodeC", "NodeA", "Flaky"]);

    let sel_snap = reg.group_snapshot("SEL").expect("SEL snap");
    assert!(sel_snap.members[0].avoided);
    assert!(!sel_snap.members[1].avoided);
    let smart_snap = reg.group_snapshot("SMART").expect("SMART snap");
    assert!(smart_snap.members[0].avoided);
    assert!(!smart_snap.members[1].avoided);

    // Dialing now chooses NodeB with reason "avoided_deprioritized".
    let _ = smart
        .dial_tcp(&target, b"hi")
        .await
        .expect("avoided_deprioritized dial");
    let decs = reg.recent_smart_decisions(Some("SMART"), 10);
    assert_eq!(decs[0].chosen_policy.as_ref(), "NodeB");
    assert_eq!(decs[0].previous_policy.as_deref(), Some("NodeA"));
    assert_eq!(decs[0].reason, "avoided_deprioritized");

    // 4. Faster candidate beats incumbent by > tolerance_ms -> "faster_candidate".
    smart.record_probe_rtt("NodeB", Duration::from_millis(200));
    smart.record_probe_rtt("NodeC", Duration::from_millis(10));
    let _ = smart
        .dial_tcp(&target, b"hi")
        .await
        .expect("faster_candidate dial");
    let decs = reg.recent_smart_decisions(Some("SMART"), 10);
    assert_eq!(decs[0].chosen_policy.as_ref(), "NodeC");
    assert_eq!(decs[0].previous_policy.as_deref(), Some("NodeB"));
    assert_eq!(decs[0].reason, "faster_candidate");

    // 5. All-avoided non-blackhole fallback: avoiding all healthy members still ranks them by score
    //    ahead of cooling Flaky.
    reg.set_policy_avoided("NodeB", true);
    reg.set_policy_avoided("NodeC", true);
    assert_eq!(
        reg.avoided_policies(),
        vec!["NodeA".to_owned(), "NodeB".to_owned(), "NodeC".to_owned()]
    );
    let all_avoided_ranked: Vec<String> = smart
        .rank_candidates()
        .into_iter()
        .map(|m| m.name().to_owned())
        .collect();
    assert_eq!(all_avoided_ranked.len(), 4);
    assert_eq!(all_avoided_ranked[3], "Flaky");

    // 6. Failover cooldown reason when candidate 0 fails and candidate 1 succeeds.
    assert!(reg.clear_avoided_policies().is_empty());
    smart.record_probe_rtt("Flaky", Duration::from_millis(1));
    smart.record_probe_rtt("NodeA", Duration::from_millis(100));
    smart.record_probe_rtt("NodeB", Duration::from_millis(200));
    smart.record_probe_rtt("NodeC", Duration::from_millis(300));
    let _ = smart
        .dial_tcp(&target, b"hi")
        .await
        .expect("failover from Flaky to NodeA");
    let decs = reg.recent_smart_decisions(Some("SMART"), 10);
    assert_eq!(decs[0].chosen_policy.as_ref(), "NodeA");
    assert_eq!(decs[0].reason, "failover_cooldown");

    // 7. Ring buffer cap at MAX_SMART_DECISION_LOG (200) and reload export/import preservation.
    for _ in 0..210 {
        let _ = smart.dial_tcp(&target, b"hi").await.expect("ring fill");
    }
    assert_eq!(reg.smart_decision_count(), crate::MAX_SMART_DECISION_LOG);
    assert_eq!(
        reg.recent_smart_decisions(None, 500).len(),
        crate::MAX_SMART_DECISION_LOG
    );

    reg.set_policy_avoided("NodeB", true);
    let exported_avoid = reg.avoided_policies();
    let exported_decisions = reg.export_smart_decisions();

    let reg2 = build_reg();
    reg2.import_avoided_policies(&exported_avoid);
    reg2.import_smart_decisions(exported_decisions.clone());
    assert_eq!(reg2.avoided_policies(), vec!["NodeB".to_owned()]);
    assert_eq!(reg2.smart_decision_count(), crate::MAX_SMART_DECISION_LOG);
    assert_eq!(reg2.export_smart_decisions(), exported_decisions);
}

#[tokio::test]
async fn smart_group_dial_udp_preserves_ewma_rtt_and_unprobed_tcp_caps_timeout() {
    let a = MockDialer::new(
        "NodeA",
        TcpBehavior::EchoStream {
            delay: Duration::from_secs(5),
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );
    let b = MockDialer::new(
        "NodeB",
        TcpBehavior::EchoStream {
            delay: Duration::ZERO,
        },
        UdpBehavior::DnsResponder {
            delay: Duration::ZERO,
            inject_wrong_txid_first: false,
            set_qr_bit: true,
        },
    );

    // 1. Seed NodeA with a probed 120 ms EWMA and a failure (zero cooldown so NodeA stays first),
    //    then dial UDP: EWMA must remain 120.0 ms (not decayed toward 0 ms), consecutive_failures
    //    resets to 0, total_successes increments, and the decision log records the selection.
    let zero_cd_reg = PolicyRegistry::build(
        dialers(&[&a, &b]),
        vec![GroupSpec {
            name: "SMART_UDP".into(),
            kind: GroupKind::Smart,
            members: vec!["NodeA".into(), "NodeB".into()],
            include_other_groups: Vec::new(),
            smart_config: Some(SmartConfig {
                ewma_alpha: 0.5,
                base_cooldown: Duration::ZERO,
                max_cooldown: Duration::ZERO,
                per_attempt_dial_timeout: Duration::from_secs(4),
                ..SmartConfig::default()
            }),
            member_priorities: HashMap::new(),
            priority_resolver: None,
            recovery_probe: None,
            hidden: false,
            test_url: None,
            test_udp: None,
            test_udp_domain: None,
        }],
        &BTreeMap::new(),
    )
    .expect("build zero-cooldown registry");
    let smart = zero_cd_reg.get_smart("SMART_UDP").expect("SMART_UDP");
    smart.record_probe_rtt("NodeA", Duration::from_millis(120));
    smart.record_probe_rtt("NodeB", Duration::from_millis(600));
    smart.record_failure("NodeA");
    let target = example_target();
    let _ = smart.dial_udp(&target).await.expect("dial_udp via NodeA");
    let stats = smart.stats();
    let stat_a = stats.iter().find(|s| s.name.as_ref() == "NodeA").unwrap();
    assert_eq!(
        stat_a.ewma_rtt_ms,
        Some(120.0),
        "dial_udp must preserve probed ewma_rtt_ms without decaying toward 0 ms"
    );
    assert_eq!(stat_a.total_successes, 2);
    assert_eq!(stat_a.consecutive_failures, 0);
    let decs = zero_cd_reg.recent_smart_decisions(Some("SMART_UDP"), 5);
    assert_eq!(decs.len(), 1);
    assert_eq!(decs[0].chosen_policy.as_ref(), "NodeA");
    assert_eq!(decs[0].chosen_ewma_ms, Some(120));

    // 2. Unprobed TCP candidate caps per-attempt timeout at 1500 ms instead of waiting 4000 ms.
    let cold_group = SmartGroup::new(
        "COLD_CAP",
        dialers(&[&a, &b]),
        SmartConfig {
            per_attempt_dial_timeout: Duration::from_secs(4),
            ..SmartConfig::default()
        },
    )
    .expect("build cold group");
    let start = std::time::Instant::now();
    let _ = cold_group
        .dial_tcp(&target, b"hello")
        .await
        .expect("cold failover to NodeB");
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1400) && elapsed < Duration::from_secs(3),
        "unprobed TCP failover should cap at 1500 ms rather than 4000 ms, got {elapsed:?}"
    );
    assert_eq!(cold_group.selected_name().as_ref(), "NodeB");
}

#[test]
fn registry_group_test_url_and_group_test_udp_are_unambiguous() {
    let a = MockDialer::new(
        "NodeA",
        TcpBehavior::FailPreConnect("unused"),
        UdpBehavior::FailPreConnect("unused"),
    );
    let udp_target = TargetAddr::new(
        velum_core_types::TargetHost::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        53,
    );

    let reg = PolicyRegistry::build(
        dialers(&[&a]),
        vec![
            GroupSpec {
                name: "TCP_ONLY".into(),
                kind: GroupKind::Select,
                members: vec!["NodeA".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: Some("https://cp.cloudflare.com/generate_204".into()),
                test_udp: None,
                test_udp_domain: None,
            },
            GroupSpec {
                name: "UDP_ONLY".into(),
                kind: GroupKind::Select,
                members: vec!["NodeA".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: None,
                test_udp: Some(udp_target.clone()),
                test_udp_domain: Some("apple.com".into()),
            },
            GroupSpec {
                name: "BOTH".into(),
                kind: GroupKind::Smart,
                members: vec!["NodeA".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                member_priorities: HashMap::new(),
                priority_resolver: None,
                recovery_probe: None,
                hidden: false,
                test_url: Some("http://www.gstatic.com/generate_204".into()),
                test_udp: Some(udp_target.clone()),
                test_udp_domain: None,
            },
        ],
        &BTreeMap::new(),
    )
    .expect("build registry");

    assert_eq!(
        reg.group_test_url("TCP_ONLY"),
        Some("https://cp.cloudflare.com/generate_204")
    );
    assert_eq!(reg.group_test_udp("TCP_ONLY"), None);

    assert_eq!(reg.group_test_url("UDP_ONLY"), None);
    assert_eq!(
        reg.group_test_udp("UDP_ONLY"),
        Some((&udp_target, Some("apple.com")))
    );

    assert_eq!(
        reg.group_test_url("BOTH"),
        Some("http://www.gstatic.com/generate_204")
    );
    assert_eq!(reg.group_test_udp("BOTH"), Some((&udp_target, None)));

    assert_eq!(reg.group_test_url("MISSING"), None);
    assert_eq!(reg.group_test_udp("MISSING"), None);
}
