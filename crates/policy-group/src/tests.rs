use std::collections::BTreeMap;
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
                hidden: false,
                test_url: None,
                test_udp: None,
            },
            GroupSpec {
                name: "G2".into(),
                kind: GroupKind::Select,
                members: vec!["G1".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                hidden: false,
                test_url: None,
                test_udp: None,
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
                hidden: false,
                test_url: Some("http://example.com/generate_204".into()),
                test_udp: None,
            },
            GroupSpec {
                name: "AllNodes".into(),
                kind: GroupKind::Select,
                members: vec!["Fast".into()],
                include_other_groups: vec!["SmartPool".into()],
                smart_config: None,
                hidden: true,
                test_url: None,
                test_udp: None,
            },
            GroupSpec {
                name: "Main".into(),
                kind: GroupKind::Select,
                members: vec!["AllNodes".into(), "SmartPool".into()],
                include_other_groups: Vec::new(),
                smart_config: None,
                hidden: false,
                test_url: None,
                test_udp: None,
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
