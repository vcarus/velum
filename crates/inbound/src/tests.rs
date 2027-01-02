//! End-to-end tests and `proptest` fuzzers for `velum-inbound`: HTTP (`CONNECT` + plain HTTP),
//! SOCKS5 (`CONNECT` + `UDP ASSOCIATE` + client isolation), Telegram MTProto (`Standard`,
//! `PaddedDd`, `FakeTlsEe` + replay rejection), `InboundRouter`, and `FlowTracker` (V001).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::rand as aws_rand;
use bytes::BytesMut;
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc, watch};
use velum_core_types::{
    BoxFuture, DialError, DnsResolveError, DnsResolver, DnsTier, DomainSource, InboundSource,
    OutboundDialer, PacketBuf, ProxyDatagram, ProxyStream, TargetAddr, TargetHost,
    TransportProtocol,
};
use velum_rule_engine::{EmptyGeoAsn, RouterEngine, RouterSnapshot, RuleAction, RuleResources};

use crate::http::serve_http_listener;
use crate::mtproto::{
    Aes256CtrDecryptor, Aes256CtrEncryptor, DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS, DcEndpointMap,
    FakeTlsRecordStream, MtProtoConfig, MtProtoError, MtProtoInboundSecret, MtProtoSecretMode,
    OBFUSCATED2_INIT_LEN, PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE,
    PROTO_TAG_PADDED_INTERMEDIATE, ReplayCache, build_fake_tls_server_response,
    decode_obfuscated2_init, fake_tls_timestamp_in_window, is_protocol_tag_allowed,
    normalize_dc_id, official_dc_slot, serve_mtproto_listener, verify_fake_tls_client_hello,
};
use crate::pipeline::{
    BlockQuicMode, InboundRouter, PolicyLookup, RouteError, RouterConfig, is_peer_allowed,
};
use crate::socks5::{decode_socks5_udp_frame, encode_socks5_udp_header, serve_socks5_listener};
use crate::tracker::{FlowInit, FlowTracker, RECENT_FLOWS_CAPACITY};

struct MockDns {
    fake_ips: HashMap<IpAddr, Arc<str>>,
    tier2: HashMap<String, Vec<IpAddr>>,
}

impl MockDns {
    fn new() -> Self {
        Self {
            fake_ips: HashMap::new(),
            tier2: HashMap::new(),
        }
    }

    fn with_fake_ip(mut self, ip: IpAddr, domain: &str) -> Self {
        self.fake_ips.insert(ip, Arc::from(domain));
        self
    }

    fn with_tier2(mut self, domain: &str, ips: Vec<IpAddr>) -> Self {
        self.tier2.insert(domain.to_ascii_lowercase(), ips);
        self
    }
}

impl DnsResolver for MockDns {
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        _tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>> {
        let res = self
            .tier2
            .get(&domain.to_ascii_lowercase())
            .cloned()
            .ok_or(DnsResolveError::Empty);
        Box::pin(async move { res })
    }

    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.fake_ips.get(&ip).cloned()
    }
}

type RecordedDials = Arc<Mutex<Vec<(TargetAddr, Vec<u8>)>>>;
type PolicyEntry = (Arc<dyn OutboundDialer>, Vec<String>, bool);

/// Echo dialer recording every dialed target and early payload and echoing all TCP/UDP bytes.
struct EchoDialer {
    name: String,
    recorded_targets: RecordedDials,
}

impl EchoDialer {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            recorded_targets: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn recorded(&self) -> Vec<(TargetAddr, Vec<u8>)> {
        self.recorded_targets.lock().expect("lock").clone()
    }
}

impl OutboundDialer for EchoDialer {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        let target_clone = target.clone();
        let early_vec = early.to_vec();
        let recorded = Arc::clone(&self.recorded_targets);
        Box::pin(async move {
            recorded
                .lock()
                .expect("lock")
                .push((target_clone, early_vec.clone()));
            let (client_side, mut server_side) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                if !early_vec.is_empty() && server_side.write_all(&early_vec).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                loop {
                    match server_side.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if server_side.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            let stream: Box<dyn ProxyStream> = Box::new(client_side);
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        let recorded = Arc::clone(&self.recorded_targets);
        let target_clone = target.clone();
        Box::pin(async move {
            recorded
                .lock()
                .expect("lock")
                .push((target_clone, Vec::new()));
            let (tx, rx) = mpsc::channel::<(TargetAddr, PacketBuf)>(64);
            let dgram: Box<dyn ProxyDatagram> = Box::new(EchoDatagram {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            });
            Ok(dgram)
        })
    }
}

struct EchoDatagram {
    tx: mpsc::Sender<(TargetAddr, PacketBuf)>,
    rx: tokio::sync::Mutex<mpsc::Receiver<(TargetAddr, PacketBuf)>>,
}

impl ProxyDatagram for EchoDatagram {
    fn mtu_overhead(&self) -> u16 {
        0
    }

    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        let t = target.clone();
        Box::pin(async move {
            self.tx
                .send((t, payload))
                .await
                .map_err(|_| DialError::PreConnect("echo udp closed".to_owned()))
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            guard
                .recv()
                .await
                .ok_or_else(|| DialError::PreConnect("echo udp eof".to_owned()))
        })
    }
}

/// Dialer that always refuses TCP/UDP with a configurable error.
struct RefusingDialer {
    name: String,
    code: u16,
}

impl OutboundDialer for RefusingDialer {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a TargetAddr,
        _early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        let code = self.code;
        Box::pin(async move { Err(DialError::Refused(code)) })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        let code = self.code;
        Box::pin(async move { Err(DialError::Refused(code)) })
    }
}

/// Dialer that holds TCP streams open until dropped so `kill_flow` and `drain_policy` can be
/// verified deterministically.
struct HoldingDialer {
    name: String,
    opened: Arc<Notify>,
    open_count: Arc<AtomicUsize>,
}

impl HoldingDialer {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            opened: Arc::new(Notify::new()),
            open_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl OutboundDialer for HoldingDialer {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a TargetAddr,
        _early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        let opened = Arc::clone(&self.opened);
        let count = Arc::clone(&self.open_count);
        Box::pin(async move {
            let (client_side, mut server_side) = tokio::io::duplex(4096);
            count.fetch_add(1, Ordering::SeqCst);
            opened.notify_waiters();
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = server_side.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
            let stream: Box<dyn ProxyStream> = Box::new(client_side);
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move { Err(DialError::PreConnect("not implemented".to_owned())) })
    }
}

/// Dialer that bridges to a real local loopback TCP server (used to test MTProto against a mock
/// Telegram DC server).
struct LoopbackTcpDialer {
    name: String,
}

impl OutboundDialer for LoopbackTcpDialer {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        let target_clone = target.clone();
        let early_vec = early.to_vec();
        Box::pin(async move {
            let TargetHost::Ip(ip) = target_clone.host else {
                return Err(DialError::PreConnect("expected loopback IP".to_owned()));
            };
            let mut stream = TcpStream::connect(SocketAddr::new(ip, target_clone.port))
                .await
                .map_err(|e| DialError::PreConnect(e.to_string()))?;
            if !early_vec.is_empty() {
                stream
                    .write_all(&early_vec)
                    .await
                    .map_err(DialError::PostConnect)?;
                stream.flush().await.map_err(DialError::PostConnect)?;
            }
            let out: Box<dyn ProxyStream> = Box::new(stream);
            Ok(out)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move { Err(DialError::PreConnect("tcp only".to_owned())) })
    }
}

struct MockPolicyMap {
    direct: PolicyEntry,
    named: HashMap<String, PolicyEntry>,
}

impl MockPolicyMap {
    fn new(direct: Arc<dyn OutboundDialer>) -> Self {
        Self {
            direct: (direct, vec!["DIRECT".to_owned()], true),
            named: HashMap::new(),
        }
    }

    fn with_policy(
        mut self,
        name: &str,
        dialer: Arc<dyn OutboundDialer>,
        chain: Vec<String>,
        supports_udp: bool,
    ) -> Self {
        self.named
            .insert(name.to_owned(), (dialer, chain, supports_udp));
        self
    }
}

impl PolicyLookup for MockPolicyMap {
    fn resolve(&self, action: &RuleAction) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)> {
        match action {
            RuleAction::Direct => Some(self.direct.clone()),
            RuleAction::Reject => None,
            RuleAction::Policy(name) => self.named.get(name).cloned(),
        }
    }
}

fn build_router(
    rules_text: &str,
    dns: MockDns,
    policies: MockPolicyMap,
    config: RouterConfig,
) -> (Arc<InboundRouter>, Arc<FlowTracker>) {
    let snapshot = RouterSnapshot::from_rules_text(
        rules_text,
        &RuleResources::default(),
        Arc::new(EmptyGeoAsn),
    )
    .expect("valid rules");
    let engine = Arc::new(RouterEngine::new(Arc::new(snapshot)));
    let tracker = Arc::new(FlowTracker::new());
    let router = Arc::new(InboundRouter::new(
        engine,
        Arc::new(dns),
        Arc::new(policies),
        Arc::clone(&tracker),
        None,
        config,
    ));
    (router, tracker)
}

#[tokio::test]
async fn http_connect_tunnel_with_pipelined_early_bytes_and_errors() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let refused = Arc::new(RefusingDialer {
        name: "BadProxy".to_owned(),
        code: 502,
    });
    let rules = "\
DOMAIN,blocked.example.com,REJECT
DOMAIN,bad.example.com,BadProxy
FINAL,DIRECT
";
    let policies = MockPolicyMap::new(direct.clone()).with_policy(
        "BadProxy",
        refused,
        vec!["BadProxy".to_owned()],
        true,
    );
    let (router, tracker) = build_router(rules, MockDns::new(), policies, RouterConfig::default());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http_listener(
        listener,
        Arc::clone(&router),
        false,
        shutdown_rx,
    ));

    // 1. CONNECT with pipelined early payload.
    let mut client = TcpStream::connect(addr).await.expect("connect");
    client
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nEARLY-DATA")
        .await
        .expect("write connect");

    let mut resp_buf = [0u8; 128];
    let mut collected = Vec::new();
    while collected.len() < 49 {
        let n = client.read(&mut resp_buf).await.expect("read");
        assert!(n > 0);
        collected.extend_from_slice(&resp_buf[..n]);
    }
    let prefix = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(&collected[..prefix.len()], prefix);
    assert_eq!(&collected[prefix.len()..], b"EARLY-DATA");

    client.write_all(b"MORE-BYTES").await.expect("write more");
    let mut echo = [0u8; 10];
    client.read_exact(&mut echo).await.expect("read echo");
    assert_eq!(&echo, b"MORE-BYTES");
    drop(client);

    // 2. REJECT rule returns 403 Forbidden.
    let mut blocked = TcpStream::connect(addr).await.expect("connect blocked");
    blocked
        .write_all(
            b"CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n",
        )
        .await
        .expect("write blocked");
    let mut resp = String::new();
    blocked.read_to_string(&mut resp).await.expect("read 403");
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 3. Dial refusal returns 502 Bad Gateway.
    let mut bad = TcpStream::connect(addr).await.expect("connect bad");
    bad.write_all(b"CONNECT bad.example.com:443 HTTP/1.1\r\nHost: bad.example.com:443\r\n\r\n")
        .await
        .expect("write bad");
    let mut bad_resp = String::new();
    bad.read_to_string(&mut bad_resp).await.expect("read 502");
    assert!(bad_resp.starts_with("HTTP/1.1 502 Bad Gateway"));

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");

    let recorded = direct.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, TargetAddr::from_domain("example.com", 443));
    assert_eq!(recorded[0].1, b"EARLY-DATA");

    let totals = tracker.totals();
    assert!(totals.direct_tx >= 20);
    assert!(totals.direct_rx >= 20);
    assert_eq!(totals.rejected_count, 1);
}

#[tokio::test]
async fn http_plain_absolute_uri_rewrites_and_strips_proxy_headers_and_caps_64k() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let policies = MockPolicyMap::new(direct.clone());
    let (router, _tracker) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        policies,
        RouterConfig::default(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http_listener(listener, router, false, shutdown_rx));

    // Plain HTTP absolute-URI request without Host header and with Proxy-* headers to strip.
    let mut client = TcpStream::connect(addr).await.expect("connect");
    let req = concat!(
        "GET http://example.com:8080/api/v1?x=1 HTTP/1.1\r\n",
        "Proxy-Connection: keep-alive\r\n",
        "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n",
        "User-Agent: VelumTest/1.0\r\n",
        "\r\n"
    );
    client.write_all(req.as_bytes()).await.expect("write");
    client.shutdown().await.expect("shutdown write");

    let mut echoed = String::new();
    client.read_to_string(&mut echoed).await.expect("read");
    assert!(echoed.starts_with("GET /api/v1?x=1 HTTP/1.1\r\n"));
    assert!(echoed.contains("User-Agent: VelumTest/1.0\r\n"));
    assert!(echoed.contains("Host: example.com:8080\r\n"));
    assert!(!echoed.contains("Proxy-Connection"));
    assert!(!echoed.contains("Proxy-Authorization"));

    // Origin-form plain HTTP request with Host header and body bytes.
    let mut origin_client = TcpStream::connect(addr).await.expect("connect origin");
    let origin_req = concat!(
        "POST /submit HTTP/1.1\r\n",
        "Host: origin.example.org:8081\r\n",
        "Proxy-Connection: keep-alive\r\n",
        "Content-Length: 4\r\n",
        "\r\n",
        "BODY"
    );
    origin_client
        .write_all(origin_req.as_bytes())
        .await
        .expect("write origin");
    origin_client.shutdown().await.expect("shutdown origin");
    let mut origin_echo = String::new();
    origin_client
        .read_to_string(&mut origin_echo)
        .await
        .expect("read origin");
    assert!(origin_echo.starts_with("POST /submit HTTP/1.1\r\n"));
    assert!(origin_echo.contains("Host: origin.example.org:8081\r\n"));
    assert!(!origin_echo.contains("Proxy-Connection"));
    assert!(origin_echo.ends_with("\r\n\r\nBODY"));

    // Header hitting the 64 KiB cap without CRLFCRLF returns 431 Request Header Fields Too Large.
    let mut big = TcpStream::connect(addr).await.expect("connect big");
    let mut huge_hdr = b"GET http://example.com/ HTTP/1.1\r\nX-Pad: ".to_vec();
    huge_hdr.resize(crate::http::MAX_HTTP_HEADER_BYTES, b'A');
    big.write_all(&huge_hdr).await.expect("write 64k");
    let mut resp_431 = String::new();
    big.read_to_string(&mut resp_431).await.expect("read 431");
    assert!(resp_431.starts_with("HTTP/1.1 431"));

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");
}

#[test]
fn peer_loopback_check_normalizes_ipv4_mapped_ipv6() {
    let v4_lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000);
    let v6_lo = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5000);
    let mapped_lo = SocketAddr::new(IpAddr::V6("::ffff:127.0.0.1".parse().expect("valid")), 5000);
    let lan = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), 5000);

    assert!(is_peer_allowed(v4_lo, false));
    assert!(is_peer_allowed(v6_lo, false));
    assert!(is_peer_allowed(mapped_lo, false));
    assert!(!is_peer_allowed(lan, false));
    assert!(is_peer_allowed(lan, true));
}

#[tokio::test]
async fn socks5_connect_domain_ipv4_ipv6_and_reject_codes() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let rules = "\
DOMAIN,blocked.example.org,REJECT
FINAL,DIRECT
";
    let (router, tracker) = build_router(
        rules,
        MockDns::new(),
        MockPolicyMap::new(direct.clone()),
        RouterConfig::default(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_socks5_listener(listener, router, false, shutdown_rx));

    // 1. Domain CONNECT.
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [0x05, 0x00]);

    let domain = b"example.org";
    let mut req = vec![
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(domain.len()).expect("u8"),
    ];
    req.extend_from_slice(domain);
    req.extend_from_slice(&443u16.to_be_bytes());
    s.write_all(&req).await.expect("req");

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("rep");
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00);

    s.write_all(b"hello-socks5").await.expect("write");
    let mut echo = [0u8; 12];
    s.read_exact(&mut echo).await.expect("echo");
    assert_eq!(&echo, b"hello-socks5");
    drop(s);

    // 2. Rejected domain returns 0x02 (not allowed by ruleset).
    let mut s2 = TcpStream::connect(addr).await.expect("connect s2");
    s2.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    s2.read_exact(&mut method).await.expect("method");
    let blocked = b"blocked.example.org";
    let mut req2 = vec![
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(blocked.len()).expect("u8"),
    ];
    req2.extend_from_slice(blocked);
    req2.extend_from_slice(&443u16.to_be_bytes());
    s2.write_all(&req2).await.expect("req2");
    s2.read_exact(&mut rep).await.expect("rep2");
    assert_eq!(rep[1], 0x02);

    // 3. IPv4-mapped IPv6 target is canonicalized to IPv4.
    let mut s3 = TcpStream::connect(addr).await.expect("connect s3");
    s3.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    s3.read_exact(&mut method).await.expect("method");
    let mapped_v6: Ipv6Addr = "::ffff:192.0.2.88".parse().expect("valid");
    let mut req3 = vec![0x05, 0x01, 0x00, 0x04];
    req3.extend_from_slice(&mapped_v6.octets());
    req3.extend_from_slice(&8080u16.to_be_bytes());
    s3.write_all(&req3).await.expect("req3");
    s3.read_exact(&mut rep).await.expect("rep3");
    assert_eq!(rep[1], 0x00);
    drop(s3);

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");

    let recorded = direct.recorded();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].0, TargetAddr::from_domain("example.org", 443));
    assert_eq!(
        recorded[1].0,
        TargetAddr::from_socket_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)),
            8080
        ))
    );
    assert_eq!(tracker.totals().rejected_count, 1);
}

#[tokio::test]
async fn socks5_udp_associate_relay_client_isolation_and_tcp_teardown() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let (router, tracker) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        MockPolicyMap::new(direct),
        RouterConfig::default(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_socks5_listener(listener, router, false, shutdown_rx));

    // Open TCP control connection and send UDP ASSOCIATE.
    let mut ctrl = TcpStream::connect(addr).await.expect("connect");
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    let mut method = [0u8; 2];
    ctrl.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [0x05, 0x00]);

    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .expect("udp associate");
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.expect("rep");
    assert_eq!(rep[1], 0x00);
    assert_eq!(rep[3], 0x01);
    let udp_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let udp_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = SocketAddr::new(IpAddr::V4(udp_ip), udp_port);

    // Client socket 1 sends a valid SOCKS5 UDP datagram and latches the association.
    let client_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client udp");
    let target = TargetAddr::from_domain("udp.example.net", 5353);
    let mut packet = BytesMut::new();
    assert!(encode_socks5_udp_header(&target, &mut packet));
    packet.extend_from_slice(b"ping-udp");
    client_udp
        .send_to(&packet, relay_addr)
        .await
        .expect("send udp");

    let mut recv_buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
        .await
        .expect("udp timeout")
        .expect("udp recv");
    let (decoded_target, _, payload) =
        decode_socks5_udp_frame(&recv_buf[..n]).expect("valid reply frame");
    assert_eq!(decoded_target, target);
    assert_eq!(payload, b"ping-udp");

    // Unauthorized second UDP socket on another port must be dropped once client_udp latched.
    let rogue_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind rogue udp");
    let mut rogue_pkt = BytesMut::new();
    assert!(encode_socks5_udp_header(&target, &mut rogue_pkt));
    rogue_pkt.extend_from_slice(b"rogue-inject");
    rogue_udp
        .send_to(&rogue_pkt, relay_addr)
        .await
        .expect("send rogue");
    let rogue_recv = tokio::time::timeout(
        Duration::from_millis(120),
        rogue_udp.recv_from(&mut recv_buf),
    )
    .await;
    assert!(
        rogue_recv.is_err(),
        "rogue peer must not receive relay traffic"
    );

    // Fragmented SOCKS5 UDP packet (FRAG = 0x01) must be dropped.
    let mut frag_pkt = packet.clone();
    frag_pkt[2] = 0x01;
    assert!(decode_socks5_udp_frame(&frag_pkt).is_none());

    assert_eq!(tracker.active_counts(), (0, 1));

    // Closing the TCP control stream tears down the UDP association and active UDP flow.
    drop(ctrl);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(tracker.active_counts(), (0, 0));

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");
}

#[tokio::test]
async fn udp_unsupported_reject_default_and_block_quic_modes() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let no_udp_proxy = Arc::new(EchoDialer::new("TcpOnlyProxy"));
    let udp_proxy = Arc::new(EchoDialer::new("UdpProxy"));
    let rules = "\
DOMAIN,noudp.example.com,TcpOnlyProxy
DOMAIN,proxy.example.com,UdpProxy
FINAL,DIRECT
";

    // 1. Default RouterConfig rejects UDP matching a policy with `supports_udp == false` (V001).
    let policies = MockPolicyMap::new(direct.clone())
        .with_policy(
            "TcpOnlyProxy",
            no_udp_proxy.clone(),
            vec!["TcpOnlyProxy".to_owned()],
            false,
        )
        .with_policy(
            "UdpProxy",
            udp_proxy.clone(),
            vec!["UdpProxy".to_owned()],
            true,
        );
    let default_cfg = RouterConfig::default();
    assert!(default_cfg.udp_unsupported_reject);
    let (router, tracker) = build_router(rules, MockDns::new(), policies, default_cfg);

    let err = router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("noudp.example.com", 53),
            Some(DomainSource::ProxyLiteral),
            Some(b"dns"),
        )
        .await;
    assert!(matches!(err, Err(RouteError::Rejected(_))));
    assert_eq!(tracker.totals().rejected_count, 1);

    // 2. Explicit `udp_unsupported_reject = false` falls back to DIRECT.
    let policies_fb = MockPolicyMap::new(direct.clone()).with_policy(
        "TcpOnlyProxy",
        no_udp_proxy,
        vec!["TcpOnlyProxy".to_owned()],
        false,
    );
    let fb_cfg = RouterConfig {
        udp_unsupported_reject: false,
        ..RouterConfig::default()
    };
    let (router_fb, _) = build_router(rules, MockDns::new(), policies_fb, fb_cfg);
    let ok_flow = router_fb
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("noudp.example.com", 53),
            Some(DomainSource::ProxyLiteral),
            Some(b"dns"),
        )
        .await
        .expect("explicit fallback to DIRECT");
    assert_eq!(ok_flow.chain, vec!["DIRECT".to_owned()]);

    // 3. `block_quic = On` blocks proxied UDP/443 while allowing DIRECT UDP/443.
    let policies_q = MockPolicyMap::new(direct.clone()).with_policy(
        "UdpProxy",
        udp_proxy.clone(),
        vec!["UdpProxy".to_owned()],
        true,
    );
    let (router_q_on, _) = build_router(
        rules,
        MockDns::new(),
        policies_q,
        RouterConfig {
            block_quic: BlockQuicMode::On,
            ..RouterConfig::default()
        },
    );
    let proxied_quic = router_q_on
        .open_udp_flow(
            InboundSource::Tun,
            None,
            None,
            None,
            TargetAddr::from_domain("proxy.example.com", 443),
            Some(DomainSource::FakeIp),
            None,
        )
        .await;
    assert!(matches!(proxied_quic, Err(RouteError::Rejected(_))));
    let direct_quic = router_q_on
        .open_udp_flow(
            InboundSource::Tun,
            None,
            None,
            None,
            TargetAddr::from_domain("direct.example.com", 443),
            Some(DomainSource::FakeIp),
            None,
        )
        .await;
    assert!(direct_quic.is_ok());

    // 4. `block_quic = All` blocks DIRECT UDP/443 too.
    let policies_all = MockPolicyMap::new(direct).with_policy(
        "UdpProxy",
        udp_proxy,
        vec!["UdpProxy".to_owned()],
        true,
    );
    let (router_q_all, _) = build_router(
        rules,
        MockDns::new(),
        policies_all,
        RouterConfig {
            block_quic: BlockQuicMode::All,
            ..RouterConfig::default()
        },
    );
    let direct_blocked = router_q_all
        .open_udp_flow(
            InboundSource::Tun,
            None,
            None,
            None,
            TargetAddr::from_domain("direct.example.com", 443),
            Some(DomainSource::FakeIp),
            None,
        )
        .await;
    assert!(matches!(direct_blocked, Err(RouteError::Rejected(_))));
}

#[tokio::test]
async fn tun_dispatch_recovers_fakeip_nat64_and_sniffs_tls_sni_preserving_early_bytes() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let proxy = Arc::new(EchoDialer::new("ProxyA"));
    let rules = "\
DOMAIN,sniffed.example.org,ProxyA
FINAL,DIRECT
";
    let fake_v4 = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
    let dns = MockDns::new().with_fake_ip(fake_v4, "fake.example.com");
    let policies = MockPolicyMap::new(direct).with_policy(
        "ProxyA",
        proxy.clone(),
        vec!["ProxyA".to_owned()],
        true,
    );
    let (router, tracker) = build_router(rules, dns, policies, RouterConfig::default());

    // Verify Fake-IP and NAT64-embedded Fake-IP reverse lookup.
    let (canon_v4, src_v4) = router.canonicalize_target(
        TargetAddr::from_socket_addr(SocketAddr::new(fake_v4, 443)),
        None,
    );
    assert_eq!(canon_v4, TargetAddr::from_domain("fake.example.com", 443));
    assert_eq!(src_v4, Some(DomainSource::FakeIp));

    let nat64_ip: Ipv6Addr = "64:ff9b::c612:000a".parse().expect("valid NAT64");
    let (canon_nat64, src_nat64) = router.canonicalize_target(
        TargetAddr::from_socket_addr(SocketAddr::new(IpAddr::V6(nat64_ip), 443)),
        None,
    );
    assert_eq!(
        canon_nat64,
        TargetAddr::from_domain("fake.example.com", 443)
    );
    assert_eq!(src_nat64, Some(DomainSource::FakeIp));

    // Real-IP TUN TCP stream carrying a TLS ClientHello with SNI `sniffed.example.org`.
    let hello = build_tls_client_hello("sniffed.example.org", &[0x55; 32], &[0xaa; 16]);
    let (mut client_end, server_end) = tokio::io::duplex(64 * 1024);
    let router_task = Arc::clone(&router);
    let tun_task = tokio::spawn(async move {
        router_task
            .dispatch_tun_tcp(
                server_end,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 54321),
                TargetAddr::from_socket_addr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    443,
                )),
            )
            .await
    });

    client_end.write_all(&hello).await.expect("write hello");
    client_end.shutdown().await.expect("shutdown write");
    let mut echoed = Vec::new();
    client_end
        .read_to_end(&mut echoed)
        .await
        .expect("read echo");
    assert_eq!(echoed, hello);
    tun_task.await.expect("join").expect("tun dispatch ok");

    let recorded = proxy.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].0,
        TargetAddr::from_domain("sniffed.example.org", 443)
    );
    assert_eq!(recorded[0].1, hello);

    let snaps = tracker.snapshot_flows(true);
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].domain_source, Some(DomainSource::SniffTlsSni));
    assert_eq!(snaps[0].rule_action, "ProxyA");
}

#[tokio::test]
async fn flow_tracker_kill_flow_drain_policy_and_bounded_ring() {
    let direct = Arc::new(HoldingDialer::new("DIRECT"));
    let proxy_a = Arc::new(HoldingDialer::new("ProxyA"));
    let proxy_b = Arc::new(HoldingDialer::new("ProxyB"));
    let rules = "\
DOMAIN,a.example.com,ProxyA
DOMAIN,b.example.com,ProxyB
FINAL,DIRECT
";
    let policies = MockPolicyMap::new(direct)
        .with_policy(
            "ProxyA",
            proxy_a.clone(),
            vec!["SMART".to_owned(), "ProxyA".to_owned()],
            true,
        )
        .with_policy(
            "ProxyB",
            proxy_b.clone(),
            vec!["SELECT".to_owned(), "ProxyB".to_owned()],
            true,
        );
    let (router, tracker) = build_router(rules, MockDns::new(), policies, RouterConfig::default());

    let (client_a, server_a) = tokio::io::duplex(4096);
    let (client_b, server_b) = tokio::io::duplex(4096);

    let est_a = router
        .dial_tcp(
            InboundSource::Http,
            Some(8080),
            None,
            None,
            TargetAddr::from_domain("a.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("dial a");
    let flow_a_id = est_a.handle.flow_id();

    let est_b = router
        .dial_tcp(
            InboundSource::Http,
            Some(8080),
            None,
            None,
            TargetAddr::from_domain("b.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("dial b");

    let r_a = Arc::clone(&router);
    let task_a = tokio::spawn(async move { r_a.relay_tcp(server_a, est_a).await });
    let r_b = Arc::clone(&router);
    let task_b = tokio::spawn(async move { r_b.relay_tcp(server_b, est_b).await });

    assert_eq!(tracker.active_counts(), (2, 0));

    // Kill flow A by ID; verify immediate termination while flow B stays active.
    assert!(tracker.kill_flow(flow_a_id));
    tokio::time::timeout(Duration::from_secs(1), task_a)
        .await
        .expect("flow A killed promptly")
        .expect("join A")
        .expect("relay A ok");
    assert_eq!(tracker.active_counts(), (1, 0));

    // Drain policy "ProxyB"; verify flow B terminates immediately.
    assert_eq!(tracker.drain_policy("ProxyB"), 1);
    tokio::time::timeout(Duration::from_secs(1), task_b)
        .await
        .expect("flow B drained promptly")
        .expect("join B")
        .expect("relay B ok");
    assert_eq!(tracker.active_counts(), (0, 0));

    drop((client_a, client_b));

    // Verify recent closed ring caps strictly at RECENT_FLOWS_CAPACITY (512).
    for i in 0..(RECENT_FLOWS_CAPACITY + 50) {
        tracker.record_rejected(FlowInit {
            protocol: TransportProtocol::Tcp,
            inbound: InboundSource::Http,
            src_addr: None,
            process_pid: None,
            process_name: None,
            process_path: None,
            target: TargetAddr::from_domain(format!("r{i}.example.com"), 443),
            domain_source: Some(DomainSource::ProxyLiteral),
            rule_action: "REJECT".to_owned(),
            rule_summary: Arc::from("REJECT"),
            rule_index: 0,
            rule_line: 1,
            rule_set_name: None,
            rule_set_line: None,
            eval_micros: 1,
            outbound_chain: vec!["REJECT".to_owned()],
            handshake_ms: None,
            is_direct: false,
        });
    }
    assert_eq!(tracker.snapshot_flows(true).len(), RECENT_FLOWS_CAPACITY);
}

/// Spawns a mock Telegram DC server expecting an un-secreted 64-byte `obfuscated2` header,
/// verifying `expected_dc` and `expected_tag`, and echoing decrypted MTProto frames back over
/// the reverse CTR stream.
async fn spawn_mock_telegram_dc(
    expected_dc: i16,
    expected_tag: [u8; 4],
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dc");
    let addr = listener.local_addr().expect("dc addr");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut init = [0u8; OBFUSCATED2_INIT_LEN];
        stream.read_exact(&mut init).await?;

        let mut dec_key = [0u8; 32];
        dec_key.copy_from_slice(&init[8..40]);
        let mut dec_iv = [0u8; 16];
        dec_iv.copy_from_slice(&init[40..56]);

        let mut rev48 = [0u8; 48];
        rev48.copy_from_slice(&init[8..56]);
        rev48.reverse();
        let mut enc_key = [0u8; 32];
        enc_key.copy_from_slice(&rev48[..32]);
        let mut enc_iv = [0u8; 16];
        enc_iv.copy_from_slice(&rev48[32..48]);

        let mut dec = Aes256CtrDecryptor::new(dec_key, dec_iv)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut enc = Aes256CtrEncryptor::new(enc_key, enc_iv)
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut decrypted_init = init;
        dec.apply_in_place(&mut decrypted_init)
            .map_err(|e| io::Error::other(e.to_string()))?;
        assert_eq!(&decrypted_init[56..60], &expected_tag);
        assert_eq!(
            i16::from_le_bytes([decrypted_init[60], decrypted_init[61]]),
            expected_dc
        );

        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dec.apply_in_place(&mut buf[..n])
                .map_err(|e| io::Error::other(e.to_string()))?;
            enc.apply_in_place(&mut buf[..n])
                .map_err(|e| io::Error::other(e.to_string()))?;
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
        Ok(())
    });
    (addr, task)
}

/// Builds a client-side `obfuscated2` 64-byte init header and matching client encryptor/decryptor.
fn build_client_obfuscated2(
    secret: &MtProtoInboundSecret,
    protocol_tag: [u8; 4],
    dc_id: i16,
) -> (
    [u8; OBFUSCATED2_INIT_LEN],
    Aes256CtrEncryptor,
    Aes256CtrDecryptor,
) {
    let mut init = [0u8; OBFUSCATED2_INIT_LEN];
    aws_rand::fill(&mut init).expect("rand");
    init[0] = 0x42;
    init[56..60].copy_from_slice(&protocol_tag);
    init[60..62].copy_from_slice(&dc_id.to_le_bytes());
    init[62..64].copy_from_slice(&[0, 0]);

    let mut enc_in = [0u8; 48];
    enc_in[..32].copy_from_slice(&init[8..40]);
    enc_in[32..].copy_from_slice(secret.key());
    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(digest(&SHA256, &enc_in).as_ref());
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&init[40..56]);

    let mut rev48 = [0u8; 48];
    rev48.copy_from_slice(&init[8..56]);
    rev48.reverse();
    let mut dec_in = [0u8; 48];
    dec_in[..32].copy_from_slice(&rev48[..32]);
    dec_in[32..].copy_from_slice(secret.key());
    let mut dec_key = [0u8; 32];
    dec_key.copy_from_slice(digest(&SHA256, &dec_in).as_ref());
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&rev48[32..48]);

    let mut enc = Aes256CtrEncryptor::new(enc_key, enc_iv).expect("enc");
    let dec = Aes256CtrDecryptor::new(dec_key, dec_iv).expect("dec");

    let mut encrypted = init;
    enc.apply_in_place(&mut encrypted).expect("apply");
    init[56..64].copy_from_slice(&encrypted[56..64]);

    (init, enc, dec)
}

/// Builds a TLS 1.2/1.3 `ClientHello` record containing SNI `server_name`.
fn build_tls_client_hello(server_name: &str, random: &[u8; 32], session_id: &[u8]) -> Vec<u8> {
    let name_bytes = server_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).expect("u16");
    let list_len = name_len + 3;
    let ext_len = list_len + 2;

    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&[0x00, 0x00]); // SNI extension type.
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name.
    sni_ext.extend_from_slice(&name_len.to_be_bytes());
    sni_ext.extend_from_slice(name_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // Legacy version.
    body.extend_from_slice(random);
    body.push(u8::try_from(session_id.len()).expect("u8"));
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suite TLS_AES_128_GCM_SHA256.
    body.extend_from_slice(&[0x01, 0x00]); // Compression null.
    let exts_len = u16::try_from(sni_ext.len()).expect("u16");
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let hs_len = u32::try_from(body.len()).expect("u32");
    let rec_len = u16::try_from(4 + body.len()).expect("u16");

    let mut record = Vec::with_capacity(5 + 4 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.push(0x01); // ClientHello.
    record.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    record.extend_from_slice(&body);
    record
}

/// Builds an authenticated Telegram Fake-TLS `ee` ClientHello record with HMAC-SHA256 + timestamp.
fn build_authenticated_fake_tls_hello(
    secret: &MtProtoInboundSecret,
    cover_domain: &str,
    timestamp: u32,
    session_id: &[u8],
) -> (Vec<u8>, [u8; 32]) {
    let mut record = build_tls_client_hello(cover_domain, &[0u8; 32], session_id);
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, secret.key());
    let tag = hmac::sign(&mac_key, &record);
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(tag.as_ref());
    let ts_le = timestamp.to_le_bytes();
    for i in 0..4 {
        client_random[28 + i] ^= ts_le[i];
    }
    record[11..43].copy_from_slice(&client_random);
    (record, client_random)
}

#[tokio::test]
async fn mtproto_standard_and_padded_dd_end_to_end_relay() {
    // 1. Standard secret targeting DC 2 with intermediate tag.
    let (dc_addr, dc_task) = spawn_mock_telegram_dc(2, PROTO_TAG_INTERMEDIATE).await;
    let secret = MtProtoInboundSecret::standard([0x11; 16]);
    let mut cfg = MtProtoConfig::new(secret.clone());
    cfg.dc_map = DcEndpointMap::empty().with_override(2, Some(dc_addr), None);

    let dialer = Arc::new(LoopbackTcpDialer {
        name: "DIRECT".to_owned(),
    });
    let (router, tracker) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        MockPolicyMap::new(dialer),
        RouterConfig::default(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_mtproto_listener(
        listener,
        Arc::clone(&router),
        Arc::new(cfg),
        shutdown_rx,
    ));

    let mut client = TcpStream::connect(addr).await.expect("connect");
    let (init, mut c_enc, mut c_dec) = build_client_obfuscated2(&secret, PROTO_TAG_INTERMEDIATE, 2);
    client.write_all(&init).await.expect("write init");

    let mut msg = b"telegram-mtproto-standard-frame".to_vec();
    let expected = msg.clone();
    c_enc.apply_in_place(&mut msg).expect("enc");
    client.write_all(&msg).await.expect("write frame");

    let mut reply = vec![0u8; expected.len()];
    client.read_exact(&mut reply).await.expect("read reply");
    c_dec.apply_in_place(&mut reply).expect("dec");
    assert_eq!(reply, expected);
    drop(client);

    dc_task.await.expect("dc join").expect("dc ok");
    let _ = shutdown_tx.send(true);
    server.await.expect("srv join").expect("srv ok");

    let flows = tracker.snapshot_flows(true);
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].inbound, InboundSource::MtProto { dc: 2 });

    // 2. PaddedDd rejects non-0xdddddddd tags and accepts 0xdddddddd.
    let dd_secret = MtProtoInboundSecret::padded_dd([0x22; 16]);
    let (bad_init, _, _) = build_client_obfuscated2(&dd_secret, PROTO_TAG_ABRIDGED, 1);
    assert!(matches!(
        decode_obfuscated2_init(&bad_init, &dd_secret),
        Err(MtProtoError::UnsupportedProtocolTag(_))
    ));

    let (ok_init, _, _) = build_client_obfuscated2(&dd_secret, PROTO_TAG_PADDED_INTERMEDIATE, -4);
    let decoded = decode_obfuscated2_init(&ok_init, &dd_secret).expect("dd accepted");
    assert_eq!(decoded.dc_id, -4);
    assert_eq!(decoded.protocol_tag, PROTO_TAG_PADDED_INTERMEDIATE);
}

#[tokio::test]
async fn mtproto_fake_tls_ee_handshake_relay_and_replay_rejection() {
    let (dc_addr, dc_task) = spawn_mock_telegram_dc(5, PROTO_TAG_PADDED_INTERMEDIATE).await;
    let secret = MtProtoInboundSecret::fake_tls_ee([0x33; 16], "example.com").expect("valid ee");
    let mut cfg = MtProtoConfig::new(secret.clone());
    cfg.dc_map = DcEndpointMap::empty().with_override(5, Some(dc_addr), None);

    let dialer = Arc::new(LoopbackTcpDialer {
        name: "DIRECT".to_owned(),
    });
    let (router, tracker) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        MockPolicyMap::new(dialer),
        RouterConfig::default(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_mtproto_listener(
        listener,
        router,
        Arc::new(cfg),
        shutdown_rx,
    ));

    let now_secs = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs(),
    )
    .expect("u32 unix secs");
    let session_id = [0xab; 32];
    let (client_hello, client_random) =
        build_authenticated_fake_tls_hello(&secret, "example.com", now_secs, &session_id);

    let mut raw = TcpStream::connect(addr).await.expect("connect ee");
    raw.write_all(&client_hello).await.expect("write ch");

    // Read the 3-record ServerHello + ChangeCipherSpec + ApplicationData flight and verify HMAC.
    let mut flight = Vec::new();
    for expected_type in [0x16u8, 0x14u8, 0x17u8] {
        let mut hdr = [0u8; 5];
        raw.read_exact(&mut hdr).await.expect("read server hdr");
        assert_eq!(hdr[0], expected_type);
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0u8; len];
        raw.read_exact(&mut body).await.expect("read server body");
        flight.extend_from_slice(&hdr);
        flight.extend_from_slice(&body);
    }

    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&flight[11..43]);
    let mut zeroed_flight = flight.clone();
    zeroed_flight[11..43].fill(0);
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, secret.key());
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(&client_random);
    ctx.update(&zeroed_flight);
    assert_eq!(ctx.sign().as_ref(), &server_random);

    // Send ChangeCipherSpec followed by ApplicationData-wrapped obfuscated2 init + MTProto frame.
    raw.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
        .await
        .expect("write ccs");
    let mut tls_stream = FakeTlsRecordStream::new(raw);
    let (init, mut c_enc, mut c_dec) =
        build_client_obfuscated2(&secret, PROTO_TAG_PADDED_INTERMEDIATE, 5);
    tls_stream.write_all(&init).await.expect("write init");

    let mut payload = b"fake-tls-ee-secret-payload-1234567890".to_vec();
    let expected = payload.clone();
    c_enc.apply_in_place(&mut payload).expect("enc");
    tls_stream.write_all(&payload).await.expect("write payload");
    tls_stream.flush().await.expect("flush");

    let mut echoed = vec![0u8; expected.len()];
    tls_stream.read_exact(&mut echoed).await.expect("read echo");
    c_dec.apply_in_place(&mut echoed).expect("dec");
    assert_eq!(echoed, expected);
    drop(tls_stream);

    dc_task.await.expect("dc join").expect("dc ok");
    let _ = shutdown_tx.send(true);
    server.await.expect("srv join").expect("srv ok");

    let flows = tracker.snapshot_flows(true);
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].inbound, InboundSource::MtProto { dc: 5 });

    // Unit-level security checks: replay rejection, cover-domain mismatch, clock skew, tamper.
    let cache = ReplayCache::with_capacity(8);
    let (ch, _) =
        build_authenticated_fake_tls_hello(&secret, "example.com", 1_700_000_000, &[1; 8]);
    let verified = verify_fake_tls_client_hello(
        &ch,
        &secret,
        1_700_000_010,
        DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
        &cache,
    )
    .expect("first hello valid");
    assert!(build_fake_tls_server_response(&secret, &verified).is_ok());

    // Exact replay is rejected.
    assert!(matches!(
        verify_fake_tls_client_hello(
            &ch,
            &secret,
            1_700_000_010,
            DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
            &cache,
        ),
        Err(MtProtoError::ReplayedClientHello)
    ));

    // Timestamp outside clock window is rejected.
    let (stale, _) =
        build_authenticated_fake_tls_hello(&secret, "example.com", 1_700_000_000, &[2; 8]);
    assert!(matches!(
        verify_fake_tls_client_hello(
            &stale,
            &secret,
            1_700_005_000,
            DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
            &cache,
        ),
        Err(MtProtoError::TimestampOutOfWindow { .. })
    ));

    // Wrong SNI cover domain is rejected.
    let (wrong_sni, _) =
        build_authenticated_fake_tls_hello(&secret, "other.example.net", 1_700_000_000, &[3; 8]);
    assert!(matches!(
        verify_fake_tls_client_hello(
            &wrong_sni,
            &secret,
            1_700_000_000,
            DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
            &cache,
        ),
        Err(MtProtoError::CoverDomainMismatch)
    ));

    // Tampered record fails HMAC.
    let (mut tampered, _) =
        build_authenticated_fake_tls_hello(&secret, "example.com", 1_700_000_000, &[4; 8]);
    tampered[45] ^= 0xff;
    assert!(matches!(
        verify_fake_tls_client_hello(
            &tampered,
            &secret,
            1_700_000_000,
            DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
            &cache,
        ),
        Err(MtProtoError::InvalidFakeTlsAuth)
    ));
}

#[test]
fn mtproto_secret_parse_hex_and_base64_and_official_dc_table() {
    let hex_std = "00112233445566778899aabbccddeeff";
    let parsed_std = MtProtoInboundSecret::parse(hex_std).expect("std hex");
    assert_eq!(parsed_std.mode(), MtProtoSecretMode::Standard);

    let hex_dd = "dd00112233445566778899aabbccddeeff";
    let parsed_dd = MtProtoInboundSecret::parse(hex_dd).expect("dd hex");
    assert_eq!(parsed_dd.mode(), MtProtoSecretMode::PaddedDd);

    let ee = MtProtoInboundSecret::fake_tls_ee([0x44; 16], "example.com").expect("ee");
    let mut raw_ee = vec![0xee];
    raw_ee.extend_from_slice(&[0x44; 16]);
    raw_ee.extend_from_slice(b"example.com");
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &raw_ee);
    let parsed_ee = MtProtoInboundSecret::parse(&b64).expect("ee b64url");
    assert_eq!(parsed_ee, ee);
    assert_eq!(parsed_ee.cover_domain(), Some("example.com"));

    let official = DcEndpointMap::official();
    assert!(official.resolve(0, false).is_none());
    for dc in [1i16, -1, 2, -2, 3, 4, 5, -5, 10_001, -10_005] {
        let v4 = official.resolve(dc, false).expect("v4 endpoint");
        let v6 = official.resolve(dc, true).expect("v6 endpoint");
        assert!(v4.is_ipv4());
        assert!(v6.is_ipv6());
        assert_eq!(v4.port(), 443);
        assert_eq!(v6.port(), 443);
    }
}

#[test]
fn mtproto_forbidden_prefix_rejects_any_tls_handshake_record() {
    for minor in [0x00u8, 0x01, 0x02, 0x03, 0x04] {
        for fourth in [0x00u8, 0x02, 0xff] {
            let mut init = [0x55u8; OBFUSCATED2_INIT_LEN];
            init[0] = 0x16;
            init[1] = 0x03;
            init[2] = minor;
            init[3] = fourth;
            assert!(
                crate::mtproto::is_forbidden_obfuscated2_prefix(&init),
                "expected TLS prefix [0x16, 0x03, {minor:#x}, {fourth:#x}] to be rejected"
            );
        }
    }
    let clean = [0x55u8; OBFUSCATED2_INIT_LEN];
    assert!(!crate::mtproto::is_forbidden_obfuscated2_prefix(&clean));
}

#[tokio::test]
async fn inbound_handshakes_time_out_on_stalled_unauthenticated_clients() {
    assert_eq!(crate::DEFAULT_HANDSHAKE_TIMEOUT, Duration::from_secs(10));
    assert_eq!(crate::MAX_INBOUND_CONCURRENT_CONNS, 1024);

    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let (router, _tracker) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        MockPolicyMap::new(direct),
        RouterConfig::default(),
    );
    let peer: SocketAddr = "127.0.0.1:40000".parse().expect("peer");
    let local: SocketAddr = "127.0.0.1:8080".parse().expect("local");
    let short_timeout = Duration::from_millis(40);

    // 1. Stalled HTTP client times out.
    let (http_srv, _http_cli) = tokio::io::duplex(256);
    let http_err = crate::http::handle_http_io_with_timeout(
        http_srv,
        peer,
        local,
        Arc::clone(&router),
        short_timeout,
    )
    .await
    .expect_err("stalled HTTP client must time out");
    assert_eq!(http_err.kind(), io::ErrorKind::TimedOut);

    // 2. Stalled SOCKS5 client times out.
    let (s5_srv, _s5_cli) = tokio::io::duplex(256);
    let s5_err = crate::socks5::handle_socks5_io_with_timeout(
        s5_srv,
        peer,
        local,
        Arc::clone(&router),
        short_timeout,
    )
    .await
    .expect_err("stalled SOCKS5 client must time out");
    assert_eq!(s5_err.kind(), io::ErrorKind::TimedOut);

    // 3. Stalled MTProto Fake-TLS client times out.
    let (mt_srv, _mt_cli) = tokio::io::duplex(256);
    let secret = MtProtoInboundSecret::fake_tls_ee([0x33; 16], "example.com").expect("ee");
    let mt_cfg = Arc::new(MtProtoConfig::new(secret));
    let mt_err = crate::mtproto::handle_mtproto_io_with_timeout(
        mt_srv,
        peer,
        local,
        router,
        mt_cfg,
        Arc::new(ReplayCache::default()),
        short_timeout,
    )
    .await
    .expect_err("stalled MTProto client must time out");
    assert!(matches!(mt_err, MtProtoError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut));
}

#[tokio::test]
async fn http_proxy_security_hardening_host_headers_hop_by_hop_pipelining_and_authority() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let policies = MockPolicyMap::new(direct.clone());
    let (router, _tracker) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        policies,
        RouterConfig::default(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_http_listener(listener, router, false, shutdown_rx));

    // 1. Conflicting client `Host` header on absolute-URI request is replaced (RFC 9112 §3.2.2),
    //    RFC 9110 §7.6.1 + Connection-listed hop-by-hop headers are stripped, and
    //    `Connection: close` is unconditionally emitted.
    {
        let mut client = TcpStream::connect(addr).await.expect("connect");
        let req = concat!(
            "GET http://real.example.com:8080/items HTTP/1.1\r\n",
            "Host: spoofed.attacker.invalid\r\n",
            "Connection: keep-alive, X-Custom-Hop\r\n",
            "Keep-Alive: timeout=5\r\n",
            "TE: trailers\r\n",
            "Upgrade: h2c\r\n",
            "Proxy-Authenticate: Basic realm=\"x\"\r\n",
            "X-Custom-Hop: secret-hop-val\r\n",
            "X-End-To-End: preserve-me\r\n",
            "\r\n"
        );
        client.write_all(req.as_bytes()).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = String::new();
        client.read_to_string(&mut echoed).await.expect("read");
        assert!(echoed.starts_with("GET /items HTTP/1.1\r\n"), "{echoed}");
        assert!(
            echoed.contains("Host: real.example.com:8080\r\n"),
            "{echoed}"
        );
        assert!(!echoed.contains("spoofed.attacker.invalid"), "{echoed}");
        assert!(echoed.contains("Connection: close\r\n"), "{echoed}");
        assert!(echoed.contains("X-End-To-End: preserve-me\r\n"), "{echoed}");
        for stripped in [
            "Keep-Alive",
            "TE:",
            "Upgrade:",
            "Proxy-Authenticate",
            "X-Custom-Hop",
            "secret-hop-val",
        ] {
            assert!(
                !echoed.contains(stripped),
                "must strip {stripped}: {echoed}"
            );
        }
    }

    // Helper expecting a `400 Bad Request` response for malformed or smuggled requests.
    let assert_400 = |payload: &'static [u8], label: &'static str| async move {
        let mut c = TcpStream::connect(addr).await.expect("connect 400");
        c.write_all(payload).await.expect("write 400");
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.expect("read 400");
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "{label}: expected 400, got {resp:?}"
        );
    };

    // 2. Duplicate Host header -> 400.
    assert_400(
        b"GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com\r\n\r\n",
        "duplicate Host",
    )
    .await;

    // 3. Whitespace before colon -> 400.
    assert_400(
        b"GET http://example.com/ HTTP/1.1\r\nX-Bad : value\r\n\r\n",
        "whitespace before colon",
    )
    .await;

    // 4. obs-fold leading space -> 400.
    assert_400(
        b"GET http://example.com/ HTTP/1.1\r\nX-Fold: a\r\n b\r\n\r\n",
        "obs-fold",
    )
    .await;

    // 5. Pipelined bodyless tail_bytes -> 400.
    assert_400(
        b"GET http://first.example.com/ HTTP/1.1\r\nHost: first.example.com\r\n\r\nGET http://second.example.com/ HTTP/1.1\r\n\r\n",
        "pipelined bodyless tail_bytes",
    )
    .await;

    // 6. CONNECT [::1]:0 -> 400.
    assert_400(
        b"CONNECT [::1]:0 HTTP/1.1\r\nHost: [::1]:0\r\n\r\n",
        "CONNECT [::1]:0",
    )
    .await;

    // 7. Userinfo in authority (`http://user@host/`) -> 400.
    assert_400(
        b"GET http://user@example.com/secret HTTP/1.1\r\n\r\n",
        "http://user@host/",
    )
    .await;

    // 8. Oversized rewritten plain HTTP request (> 16 KiB) caps `early` passed to `dial_tcp` at
    //    16 KiB while delivering the remaining bytes intact on `established.stream`.
    {
        let mut client = TcpStream::connect(addr).await.expect("connect big early");
        let pad = "X".repeat(20 * 1024);
        let req = format!("GET http://large.example.com/big HTTP/1.1\r\nX-Big: {pad}\r\n\r\n");
        client.write_all(req.as_bytes()).await.expect("write big");
        client.shutdown().await.expect("shutdown big");
        let mut echoed = String::new();
        client.read_to_string(&mut echoed).await.expect("read big");
        assert!(
            echoed.contains(&pad),
            "overflow early bytes must be delivered"
        );

        let recorded = direct.recorded();
        let last = recorded.last().expect("recorded big request");
        assert_eq!(last.0, TargetAddr::from_domain("large.example.com", 80));
        assert_eq!(
            last.1.len(),
            16 * 1024,
            "dial_tcp early payload must be capped at 16 KiB"
        );
    }

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");
}

#[tokio::test]
async fn socks5_normalizes_udp_domain_ip_and_rejects_port_zero() {
    // 1. `decode_socks5_udp_frame` normalizes IP literals inside `ATYP_DOMAIN`.
    let ip_str = b"192.0.2.55";
    let mut frame = vec![
        0x00,
        0x00,
        0x00,
        0x03,
        u8::try_from(ip_str.len()).expect("u8"),
    ];
    frame.extend_from_slice(ip_str);
    frame.extend_from_slice(&53u16.to_be_bytes());
    frame.extend_from_slice(b"hello");
    let (target, source, payload) = decode_socks5_udp_frame(&frame).expect("valid ip literal");
    assert_eq!(
        target,
        TargetAddr::from_socket_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            53
        ))
    );
    assert_eq!(source, None);
    assert_eq!(payload, b"hello");

    // 2. `decode_socks5_udp_frame` rejects port == 0.
    let mut zero_port_frame = frame.clone();
    let port_off = 5 + ip_str.len();
    zero_port_frame[port_off] = 0;
    zero_port_frame[port_off + 1] = 0;
    assert!(decode_socks5_udp_frame(&zero_port_frame).is_none());

    // 3. `CMD_CONNECT` with port == 0 is rejected with `REP_GENERAL_FAILURE` (`0x01`).
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let (router, _) = build_router(
        "FINAL,DIRECT\n",
        MockDns::new(),
        MockPolicyMap::new(direct.clone()),
        RouterConfig::default(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_socks5_listener(listener, router, false, shutdown_rx));

    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.expect("method");
    s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await
        .expect("connect port 0");
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.expect("rep");
    assert_eq!(rep[1], 0x01);
    assert!(direct.recorded().is_empty());

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");
}

#[tokio::test]
async fn tun_process_lookup_uses_original_dst_and_rejects_unmapped_fake_ip() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let proxy = Arc::new(EchoDialer::new("PROXY"));
    let policies = MockPolicyMap::new(direct.clone()).with_policy(
        "PROXY",
        proxy.clone(),
        vec!["PROXY".to_owned()],
        true,
    );

    let fake_mapped_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42));
    let fake_unmapped_v4 = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 99));
    let fake_unmapped_v6 = IpAddr::V6("fd00:198:18::99".parse().expect("v6"));
    let fake_unmapped_nat64 = IpAddr::V6("64:ff9b::198.18.0.99".parse().expect("nat64"));

    let dns = MockDns::new().with_fake_ip(fake_mapped_ip, "app.example");
    let rules = Arc::new(RouterEngine::new(Arc::new(
        RouterSnapshot::from_rules_text(
            "PROCESS-NAME,curl,PROXY\nFINAL,DIRECT\n",
            &RuleResources::new(),
            Arc::new(EmptyGeoAsn),
        )
        .expect("rules"),
    )));
    let tracker = Arc::new(FlowTracker::new());

    let seen_lookups: Arc<Mutex<Vec<(TransportProtocol, SocketAddr, SocketAddr)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_lookups);
    let process_lookup = Arc::new(
        move |proto: TransportProtocol, src: SocketAddr, dst: SocketAddr| {
            seen_clone.lock().expect("lock").push((proto, src, dst));
            Some((4242u32, Arc::from("curl"), Arc::from("/usr/bin/curl")))
        },
    );

    let router = InboundRouter::new(
        rules,
        Arc::new(dns),
        Arc::new(policies),
        Arc::clone(&tracker),
        Some(process_lookup),
        RouterConfig {
            sniff_timeout: Duration::from_millis(50),
            ..RouterConfig::default()
        },
    );

    // 1. Mapped Fake-IP over TUN TCP must pass the original socket destination `(198.18.0.42:443)`
    //    to `process_lookup` so `PROCESS-NAME,curl,PROXY` matches even after Fake-IP reverse-map.
    let src_tcp = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)), 51_000);
    let dst_tcp = SocketAddr::new(fake_mapped_ip, 443);
    let (mut cli_end, srv_end) = tokio::io::duplex(4096);
    let router_arc = Arc::new(router);
    let r_tcp = Arc::clone(&router_arc);
    let tcp_task = tokio::spawn(async move {
        r_tcp
            .dispatch_tun_tcp(srv_end, src_tcp, TargetAddr::from_socket_addr(dst_tcp))
            .await
    });
    cli_end.write_all(b"ping-tun-proc").await.expect("write");
    let mut echoed = [0u8; 13];
    cli_end.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"ping-tun-proc");
    drop(cli_end);
    tcp_task.await.expect("join").expect("dispatch_tun_tcp ok");

    assert_eq!(proxy.recorded().len(), 1);
    assert_eq!(
        proxy.recorded()[0].0,
        TargetAddr::from_domain("app.example", 443)
    );
    assert!(
        seen_lookups
            .lock()
            .expect("lock")
            .contains(&(TransportProtocol::Tcp, src_tcp, dst_tcp)),
        "expected TCP process lookup with original Fake-IP destination"
    );

    // 2. Mapped Fake-IP over TUN UDP must also pass original destination to `process_lookup`.
    let src_udp = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)), 52_000);
    let dst_udp = SocketAddr::new(fake_mapped_ip, 443);
    let udp_flow = router_arc
        .dispatch_tun_udp(src_udp, TargetAddr::from_socket_addr(dst_udp), b"udp-hello")
        .await
        .expect("dispatch_tun_udp ok");
    assert_eq!(udp_flow.chain, vec!["PROXY".to_owned()]);
    assert!(
        seen_lookups
            .lock()
            .expect("lock")
            .contains(&(TransportProtocol::Udp, src_udp, dst_udp)),
        "expected UDP process lookup with original Fake-IP destination"
    );
    drop(udp_flow);

    // 3. Unmapped stale Fake-IP (IPv4, IPv6, NAT64) with non-TLS bytes MUST be rejected rather
    //    than dialed over DIRECT or any proxy.
    let before_direct = direct.recorded().len();
    let before_proxy = proxy.recorded().len();
    for stale_ip in [fake_unmapped_v4, fake_unmapped_v6, fake_unmapped_nat64] {
        let stale_target = TargetAddr::from_socket_addr(SocketAddr::new(stale_ip, 443));
        let (mut c, s) = tokio::io::duplex(1024);
        c.write_all(b"NOT-TLS-RAW-BYTES\r\n").await.expect("write");
        let _ = c.shutdown().await;
        let err = router_arc
            .dispatch_tun_tcp(s, src_tcp, stale_target.clone())
            .await
            .expect_err("stale unmapped Fake-IP TCP must be rejected");
        assert!(
            matches!(err, RouteError::Rejected(ref msg) if msg.contains("Fake-IP")),
            "unexpected TCP error for {stale_ip}: {err:?}"
        );

        let udp_err = router_arc
            .dispatch_tun_udp(src_udp, stale_target, b"not-quic-bytes")
            .await
            .err()
            .expect("stale unmapped Fake-IP UDP must be rejected");
        assert!(
            matches!(udp_err, RouteError::Rejected(ref msg) if msg.contains("Fake-IP")),
            "unexpected UDP error for {stale_ip}: {udp_err:?}"
        );
    }
    assert_eq!(direct.recorded().len(), before_direct);
    assert_eq!(proxy.recorded().len(), before_proxy);
}

#[tokio::test]
async fn mtproto_fake_tls_ee_enforces_padded_tag_cipher_echo_replay_order_and_record_limits() {
    let secret = MtProtoInboundSecret::fake_tls_ee([0x77; 16], "example.com").expect("ee");

    // 1. FakeTlsEe rejects unpadded Abridged and Intermediate tags, accepting only 0xdddddddd.
    for bad_tag in [PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE] {
        let (init, _, _) = build_client_obfuscated2(&secret, bad_tag, 2);
        assert!(matches!(
            decode_obfuscated2_init(&init, &secret),
            Err(MtProtoError::UnsupportedProtocolTag(_))
        ));
    }
    let (ok_init, _, _) = build_client_obfuscated2(&secret, PROTO_TAG_PADDED_INTERMEDIATE, 2);
    assert!(decode_obfuscated2_init(&ok_init, &secret).is_ok());

    // 2. Future-skewed authenticated ClientHello is cached BEFORE clock check so replaying it
    //    once the server clock catches up returns `ReplayedClientHello`.
    let cache = ReplayCache::with_capacity(8);
    let future_ts = 1_700_010_000u32;
    let (future_ch, _) =
        build_authenticated_fake_tls_hello(&secret, "example.com", future_ts, &[0x99; 8]);
    assert!(matches!(
        verify_fake_tls_client_hello(
            &future_ch,
            &secret,
            1_700_000_000,
            DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
            &cache,
        ),
        Err(MtProtoError::TimestampOutOfWindow { .. })
    ));
    assert!(matches!(
        verify_fake_tls_client_hello(
            &future_ch,
            &secret,
            u64::from(future_ts),
            DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
            &cache,
        ),
        Err(MtProtoError::ReplayedClientHello)
    ));

    // 3. First non-GREASE TLS 1.3 cipher suite (`0x1302` after GREASE `0x2a2a`) is echoed in
    //    ServerHello.
    let name = b"example.com";
    let mut sni_ext = vec![0x00, 0x00];
    let list_len = u16::try_from(name.len() + 3).expect("u16");
    let ext_len = list_len + 2;
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&u16::try_from(name.len()).expect("u16").to_be_bytes());
    sni_ext.extend_from_slice(name);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(4);
    body.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    // Cipher suites: GREASE `0x2a2a`, TLS_AES_256_GCM_SHA384 (`0x1302`), TLS_AES_128_GCM_SHA256 (`0x1301`).
    body.extend_from_slice(&[0x00, 0x06, 0x2a, 0x2a, 0x13, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&u16::try_from(sni_ext.len()).expect("u16").to_be_bytes());
    body.extend_from_slice(&sni_ext);
    let hs_len = u32::try_from(body.len()).expect("u32");
    let rec_len = u16::try_from(4 + body.len()).expect("u16");
    let mut custom_ch = vec![0x16, 0x03, 0x01];
    custom_ch.extend_from_slice(&rec_len.to_be_bytes());
    custom_ch.push(0x01);
    custom_ch.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    custom_ch.extend_from_slice(&body);
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, secret.key());
    let tag = hmac::sign(&mac_key, &custom_ch);
    let mut rand_bytes = [0u8; 32];
    rand_bytes.copy_from_slice(tag.as_ref());
    let ts_le = 1_700_000_000u32.to_le_bytes();
    for i in 0..4 {
        rand_bytes[28 + i] ^= ts_le[i];
    }
    custom_ch[11..43].copy_from_slice(&rand_bytes);

    let verified = verify_fake_tls_client_hello(
        &custom_ch,
        &secret,
        1_700_000_000,
        DEFAULT_FAKE_TLS_CLOCK_WINDOW_SECS,
        &cache,
    )
    .expect("valid custom cipher hello");
    assert_eq!(verified.cipher_suite, [0x13, 0x02]);
    let srv = build_fake_tls_server_response(&secret, &verified).expect("build server hello");
    // Cipher suite appears right after `5B rec + 4B hs + 2B ver + 32B rand + 1B sid_len + 4B sid`.
    let cs_off = 5 + 4 + 2 + 32 + 1 + 4;
    assert_eq!(&srv[cs_off..cs_off + 2], &[0x13, 0x02]);

    // 4. FakeTlsRecordStream rejects empty 0x17 records, duplicate pre-app 0x14, and post-app 0x14,
    //    and returns immediately on zero-length read buffer.
    {
        let (mut w, r) = tokio::io::duplex(256);
        let mut tls = FakeTlsRecordStream::new(r);
        let n = tls.read(&mut []).await.expect("zero-len read ok");
        assert_eq!(n, 0);
        // Empty ApplicationData (0x17) -> InvalidData.
        w.write_all(&[0x17, 0x03, 0x03, 0x00, 0x00])
            .await
            .expect("write empty appdata");
        let mut buf = [0u8; 8];
        let err = tls.read(&mut buf).await.expect_err("empty 0x17 must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    {
        let (mut w, r) = tokio::io::duplex(256);
        let mut tls = FakeTlsRecordStream::new(r);
        // Two consecutive pre-app-data ChangeCipherSpec records -> InvalidData.
        w.write_all(&[
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01,
        ])
        .await
        .expect("write 2x ccs");
        let mut buf = [0u8; 8];
        let err = tls.read(&mut buf).await.expect_err("2nd ccs must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    {
        let (mut w, r) = tokio::io::duplex(256);
        let mut tls = FakeTlsRecordStream::new(r);
        // Valid 0x17 ApplicationData followed by 0x14 ChangeCipherSpec -> InvalidData.
        w.write_all(&[
            0x17, 0x03, 0x03, 0x00, 0x02, b'o', b'k', 0x14, 0x03, 0x03, 0x00, 0x01, 0x01,
        ])
        .await
        .expect("write app then ccs");
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.expect("read ok");
        assert_eq!(&buf, b"ok");
        let err = tls
            .read(&mut buf)
            .await
            .expect_err("ccs after appdata must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

proptest! {
    #[test]
    fn fuzz_fake_tls_client_hello_never_panics(data in proptest::collection::vec(any::<u8>(), 0..5000)) {
        let secret = MtProtoInboundSecret::fake_tls_ee([0x5a; 16], "example.com").expect("ee");
        let cache = ReplayCache::with_capacity(16);
        let _ = verify_fake_tls_client_hello(&data, &secret, 1_700_000_000, 600, &cache);
    }

    #[test]
    fn fuzz_obfuscated2_init_never_panics(bytes in proptest::collection::vec(any::<u8>(), 64..=64)) {
        let mut init = [0u8; 64];
        init.copy_from_slice(&bytes);
        for secret in [
            MtProtoInboundSecret::standard([0x12; 16]),
            MtProtoInboundSecret::padded_dd([0x34; 16]),
            MtProtoInboundSecret::fake_tls_ee([0x56; 16], "example.com").expect("ee"),
        ] {
            let _ = decode_obfuscated2_init(&init, &secret);
        }
    }
}

#[test]
fn model_check_mtproto_replay_cache_and_dc_domain() {
    use std::collections::{HashSet, VecDeque};

    // Part 1: Exhaustive BFS over Fake-TLS ReplayCache(capacity=3) across 4 distinct random tokens.
    // Proves exact FIFO eviction, bounded capacity, and zero false-accepts on active replays.
    let token = |id: u8| -> [u8; 32] { [id.wrapping_add(1); 32] };
    let build_cache = |fifo: &[u8]| -> ReplayCache {
        let cache = ReplayCache::with_capacity(3);
        for &id in fifo {
            assert!(cache.check_and_insert(token(id)));
        }
        cache
    };

    let mut visited: HashSet<Vec<u8>> = HashSet::new();
    let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
    visited.insert(Vec::new());
    queue.push_back(Vec::new());

    let mut transitions = 0usize;
    while let Some(fifo) = queue.pop_front() {
        assert!(fifo.len() <= 3);
        for next_id in 0u8..4 {
            let cache = build_cache(&fifo);
            let accepted = cache.check_and_insert(token(next_id));
            let was_present = fifo.contains(&next_id);
            assert_eq!(accepted, !was_present);

            let mut next_fifo = fifo.clone();
            let mut evicted: Option<u8> = None;
            if !was_present {
                if next_fifo.len() == 3 {
                    evicted = Some(next_fifo.remove(0));
                }
                next_fifo.push(next_id);
            }

            // Every token currently in `next_fifo` must still be rejected as a replay.
            for &active in &next_fifo {
                assert!(!cache.check_and_insert(token(active)));
            }
            // If a token was evicted from the head of the FIFO, it is no longer blocked.
            if let Some(evicted_id) = evicted {
                assert!(!next_fifo.contains(&evicted_id));
                let probe = build_cache(&next_fifo);
                assert!(probe.check_and_insert(token(evicted_id)));
            }

            transitions += 1;
            if visited.insert(next_fifo.clone()) {
                queue.push_back(next_fifo);
            }
        }
    }
    // Complete reachable closure for capacity=3 over 4 tokens is 1 + 4 + 12 + 24 = 41 states.
    assert_eq!(visited.len(), 41);
    assert_eq!(transitions, 41 * 4);

    // Zero capacity clamps to 1 so an immediate replay is still rejected.
    let min_cache = ReplayCache::with_capacity(0);
    assert!(min_cache.check_and_insert(token(0)));
    assert!(!min_cache.check_and_insert(token(0)));
    assert!(min_cache.check_and_insert(token(1)));
    assert!(min_cache.check_and_insert(token(0)));

    // Part 2: Exhaustive DC endpoint domain verification across -10..=10, test DCs, and i16 edges.
    let official = DcEndpointMap::official();
    let mut domains: Vec<i16> = (-10..=10).collect();
    domains.extend(-10_010..=-9_996);
    domains.extend(9_996..=10_010);
    domains.push(i16::MIN);
    domains.push(i16::MAX);

    for dc in domains {
        let expect_some = (1..=5).contains(&dc)
            || (-5..=-1).contains(&dc)
            || (10_001..=10_005).contains(&dc)
            || (-10_005..=-10_001).contains(&dc);
        assert_eq!(official_dc_slot(dc).is_some(), expect_some);
        assert_eq!(normalize_dc_id(dc).is_some(), dc != 0);

        let v4 = official.resolve(dc, false);
        let v6 = official.resolve(dc, true);
        assert_eq!(v4.is_some(), expect_some);
        assert_eq!(v6.is_some(), expect_some);
        if let (Some(a4), Some(a6)) = (v4, v6) {
            assert!(a4.is_ipv4());
            assert!(a6.is_ipv6());
            assert_eq!(a4.port(), 443);
            assert_eq!(a6.port(), 443);
        }
        if dc != i16::MIN {
            assert_eq!(official.resolve(dc, false), official.resolve(-dc, false));
            assert_eq!(official.resolve(dc, true), official.resolve(-dc, true));
        }
    }

    // Fallback when only one address family is configured for a DC.
    let v4_only = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4443);
    let custom = DcEndpointMap::empty().with_override(2, Some(v4_only), None);
    assert_eq!(custom.resolve(2, true), Some(v4_only));
    assert_eq!(custom.resolve(-2, false), Some(v4_only));

    // Part 3: Timestamp clock-window edge checks and protocol-tag mode checks.
    assert!(fake_tls_timestamp_in_window(0, 0, 0));
    assert!(fake_tls_timestamp_in_window(0, 600, 600));
    assert!(!fake_tls_timestamp_in_window(0, 601, 600));
    assert!(fake_tls_timestamp_in_window(
        u32::MAX,
        u64::from(u32::MAX) + 600,
        600
    ));
    assert!(!fake_tls_timestamp_in_window(u32::MAX, u64::MAX, 600));
    assert!(fake_tls_timestamp_in_window(0, u64::MAX, u64::MAX));

    for tag in [
        PROTO_TAG_ABRIDGED,
        PROTO_TAG_INTERMEDIATE,
        PROTO_TAG_PADDED_INTERMEDIATE,
        [0x00, 0x00, 0x00, 0x00],
    ] {
        assert_eq!(
            is_protocol_tag_allowed(MtProtoSecretMode::Standard, tag),
            tag != [0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            is_protocol_tag_allowed(MtProtoSecretMode::PaddedDd, tag),
            tag == PROTO_TAG_PADDED_INTERMEDIATE
        );
        assert_eq!(
            is_protocol_tag_allowed(MtProtoSecretMode::FakeTlsEe, tag),
            tag == PROTO_TAG_PADDED_INTERMEDIATE
        );
    }
}

#[tokio::test]
async fn exclude_simple_hostnames_and_use_local_host_item_for_proxy_apply_accurately() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let proxy = Arc::new(EchoDialer::new("PROXY"));
    let policies = MockPolicyMap::new(direct.clone()).with_policy(
        "PROXY",
        proxy.clone(),
        vec!["PROXY".to_owned()],
        true,
    );

    let rules = "\
DOMAIN,blocked-simple,REJECT
FINAL,PROXY
";
    let cfg = RouterConfig {
        exclude_simple_hostnames: true,
        ..RouterConfig::default()
    };
    let overrides = Arc::new(crate::LocalHostOverrides {
        entries: vec![
            (
                "ip-override.example.com".to_owned(),
                crate::ProxyHostTarget::Ips(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]),
            ),
            (
                "alias-override.example.com".to_owned(),
                crate::ProxyHostTarget::Alias("canonical.example.org".to_owned()),
            ),
        ],
        ipv6: false,
    });
    let snapshot = Arc::new(
        RouterSnapshot::from_rules_text(rules, &RuleResources::new(), Arc::new(EmptyGeoAsn))
            .expect("rules"),
    );
    let router = InboundRouter::new(
        Arc::new(RouterEngine::new(snapshot)),
        Arc::new(MockDns::new()),
        Arc::new(policies),
        Arc::new(FlowTracker::new()),
        None,
        cfg,
    )
    .with_local_host_overrides(Some(overrides));

    // 1. Single-label hostname falling through to FINAL routes DIRECT.
    let _ = router
        .dial_tcp(
            InboundSource::Http,
            Some(6152),
            None,
            None,
            TargetAddr::from_domain("intranet", 80),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("simple hostname routed DIRECT");
    assert_eq!(direct.recorded().len(), 1);
    assert_eq!(
        direct.recorded()[0].0,
        TargetAddr::from_domain("intranet", 80)
    );

    // 2. Explicit rule on a single-label hostname still beats exclude_simple_hostnames.
    let rejected = router
        .dial_tcp(
            InboundSource::Http,
            Some(6152),
            None,
            None,
            TargetAddr::from_domain("blocked-simple", 80),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await;
    assert!(matches!(rejected, Err(RouteError::Rejected(_))));

    // 3. Proxied targets rewrite via LocalHostOverrides (Ips and Alias).
    let _ = router
        .dial_tcp(
            InboundSource::Http,
            Some(6152),
            None,
            None,
            TargetAddr::from_domain("ip-override.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("proxied ip override");
    let _ = router
        .dial_tcp(
            InboundSource::Http,
            Some(6152),
            None,
            None,
            TargetAddr::from_domain("alias-override.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("proxied alias override");

    let proxy_rec = proxy.recorded();
    assert_eq!(proxy_rec.len(), 2);
    assert_eq!(
        proxy_rec[0].0,
        TargetAddr::from_socket_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            443
        ))
    );
    assert_eq!(
        proxy_rec[1].0,
        TargetAddr::from_domain("canonical.example.org", 443)
    );
}

#[tokio::test]
async fn adaptive_quic_detector_handles_tcp_fallback_vs_quic_only_apps_and_per_policy() {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    // 1. Unit state-machine tests for AdaptiveQuicDetector (Surge 6.13.1
    // SGQUICAdaptiveBlockDetector).
    let detector = crate::AdaptiveQuicDetector::new();
    let t0 = Instant::now();

    // Branch A: QUIC blocked -> TCP fallback arrives within 1s -> subsequent QUIC stays blocked.
    assert!(detector.should_block_quic_at("browser.example.com", t0));
    detector.record_tcp_at("browser.example.com", t0 + Duration::from_millis(200));
    assert!(detector.should_block_quic_at("browser.example.com", t0 + Duration::from_secs(2)));

    // Branch B: QUIC blocked -> NO TCP fallback -> retry < 1s stays blocked -> retry >= 1s allowed!
    assert!(detector.should_block_quic_at("quic-only.example.com", t0));
    assert!(
        detector.should_block_quic_at("quic-only.example.com", t0 + Duration::from_millis(500))
    );
    assert!(
        !detector.should_block_quic_at("quic-only.example.com", t0 + Duration::from_millis(1200))
    );
    // Once allowed, subsequent QUIC packets continue to pass.
    assert!(!detector.should_block_quic_at("quic-only.example.com", t0 + Duration::from_secs(5)));

    // Orphan probe older than 15s resets instead of blindly allowing.
    assert!(detector.should_block_quic_at("orphan.example.com", t0));
    assert!(detector.should_block_quic_at("orphan.example.com", t0 + Duration::from_secs(20)));

    // 2. Live InboundRouter test with `BlockQuicMode::Adaptive` and `BlockQuicMode::PerPolicy`.
    let rules = Arc::new(RouterEngine::new(Arc::new(
        RouterSnapshot::from_rules_text(
            "DOMAIN,direct.example.com,DIRECT\nFINAL,PROXY\n",
            &RuleResources::new(),
            Arc::new(EmptyGeoAsn),
        )
        .expect("rules"),
    )));
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let proxy = Arc::new(EchoDialer::new("PROXY"));
    let policies = Arc::new(MockPolicyMap::new(direct.clone()).with_policy(
        "PROXY",
        proxy.clone(),
        vec!["PROXY".to_owned()],
        true,
    ));
    let dns = Arc::new(MockDns::new());

    let dns_trait: Arc<dyn DnsResolver> = dns.clone();
    let policies_trait: Arc<dyn PolicyLookup> = policies.clone();
    let router = InboundRouter::new(
        Arc::clone(&rules),
        dns_trait,
        policies_trait,
        Arc::new(FlowTracker::new()),
        None,
        RouterConfig {
            block_quic: BlockQuicMode::Adaptive,
            ..RouterConfig::default()
        },
    );

    // DIRECT QUIC is never blocked in Adaptive mode.
    router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("direct.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await
        .expect("DIRECT QUIC allowed under Adaptive");

    // Proxied QUIC initial attempt is blocked; TCP dial marks host blocked permanently (for TTL).
    let first_blk = router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("fallback.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await;
    assert!(matches!(first_blk, Err(RouteError::Rejected(_))));
    let _ = router
        .dial_tcp(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("fallback.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("TCP fallback succeeds");
    let still_blk = router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("fallback.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await;
    assert!(matches!(still_blk, Err(RouteError::Rejected(_))));

    // PerPolicy with explicit `PROXY -> Off` allows proxied QUIC immediately without blocking.
    let mut per_pol = HashMap::new();
    per_pol.insert("PROXY".to_owned(), BlockQuicMode::Off);
    let per_policy_router = InboundRouter::new(
        rules,
        dns,
        policies,
        Arc::new(FlowTracker::new()),
        None,
        RouterConfig {
            block_quic: BlockQuicMode::PerPolicy,
            ..RouterConfig::default()
        },
    )
    .with_per_policy_block_quic(Arc::new(per_pol));
    per_policy_router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("allowed.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await
        .expect("PerPolicy Off allows QUIC immediately");
}

#[tokio::test]
async fn terminal_direct_chain_update_dynamic_config_and_scoped_adaptive_tcp() {
    use std::collections::{HashMap, HashSet};
    use std::time::{Duration, Instant};

    // 1. [M1] Non-443 TCP and `Off` mode do NOT pre-seed `Blocked`, whereas port-443 `Adaptive`
    //    TCP or TCP during an active `Probing` window transitions to `Blocked`.
    let detector = crate::AdaptiveQuicDetector::new();
    let t0 = Instant::now();
    detector.record_tcp_scoped_at("ssh-only.example.com", 22, BlockQuicMode::Adaptive, t0);
    // First QUIC packet must enter `Probing` (not `Blocked`), so retrying >= 1s later allows QUIC.
    assert!(detector.should_block_quic_at("ssh-only.example.com", t0 + Duration::from_millis(10)));
    assert!(
        !detector.should_block_quic_at("ssh-only.example.com", t0 + Duration::from_millis(1200))
    );

    detector.record_tcp_scoped_at("off-mode.example.com", 443, BlockQuicMode::Off, t0);
    assert!(detector.should_block_quic_at("off-mode.example.com", t0 + Duration::from_millis(10)));
    assert!(
        !detector.should_block_quic_at("off-mode.example.com", t0 + Duration::from_millis(1200))
    );

    // 2. [H1] Terminal-hop `DIRECT` via a group (`Select -> DIRECT`) or `[Proxy] DirectAlias =
    //    direct` bypasses `Adaptive`/`On` QUIC blocking and `local_host_overrides`.
    let rules = Arc::new(RouterEngine::new(Arc::new(
        RouterSnapshot::from_rules_text(
            "DOMAIN,group-direct.example.com,DirectGroup\n\
             DOMAIN,alias-direct.example.com,DirectAlias\n\
             FINAL,PROXY\n",
            &RuleResources::new(),
            Arc::new(EmptyGeoAsn),
        )
        .expect("rules"),
    )));
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let alias_direct = Arc::new(EchoDialer::new("DirectAlias"));
    let proxy = Arc::new(EchoDialer::new("PROXY"));
    let policies = Arc::new(
        MockPolicyMap::new(direct.clone())
            .with_policy(
                "DirectGroup",
                direct.clone(),
                vec!["DirectGroup".to_owned(), "DIRECT".to_owned()],
                true,
            )
            .with_policy(
                "DirectAlias",
                alias_direct.clone(),
                vec!["DirectAlias".to_owned()],
                true,
            )
            .with_policy("PROXY", proxy.clone(), vec!["PROXY".to_owned()], true),
    );
    let dns = Arc::new(MockDns::new());
    let overrides = Arc::new(crate::LocalHostOverrides {
        entries: vec![(
            "*.example.com".to_owned(),
            crate::ProxyHostTarget::Ips(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]),
        )],
        ipv6: false,
    });
    let mut direct_names = HashSet::new();
    direct_names.insert("DirectAlias".to_owned());

    let dns_trait: Arc<dyn DnsResolver> = dns.clone();
    let policies_trait: Arc<dyn PolicyLookup> = policies.clone();
    let router = InboundRouter::new(
        Arc::clone(&rules),
        dns_trait,
        policies_trait,
        Arc::new(FlowTracker::new()),
        None,
        RouterConfig {
            block_quic: BlockQuicMode::On,
            ..RouterConfig::default()
        },
    )
    .with_local_host_overrides(Some(Arc::clone(&overrides)))
    .with_direct_policy_names(Arc::new(direct_names.clone()));

    // Both `DirectGroup -> DIRECT` and `DirectAlias` allow QUIC under `BlockQuicMode::On`.
    router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("group-direct.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await
        .expect("Select -> DIRECT must allow QUIC under On");
    router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("alias-direct.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await
        .expect("DirectAlias must allow QUIC under On");

    // Proxy-only `local_host_overrides` must NOT rewrite `DirectGroup` TCP target.
    let _ = router
        .dial_tcp(
            InboundSource::Http,
            Some(6152),
            None,
            None,
            TargetAddr::from_domain("group-direct.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            bytes::Bytes::new(),
        )
        .await
        .expect("group-direct TCP");
    assert_eq!(
        direct.recorded().last().expect("direct rec").0,
        TargetAddr::from_domain("group-direct.example.com", 443)
    );

    // 3. [H2] `update_dynamic_config` updates live mode in place while preserving adaptive state.
    let blk = router
        .open_udp_flow(
            InboundSource::Socks5,
            Some(1080),
            None,
            None,
            TargetAddr::from_domain("persist-adaptive.example.com", 443),
            Some(DomainSource::ProxyLiteral),
            None,
        )
        .await;
    assert!(matches!(blk, Err(RouteError::Rejected(_))));
    router.adaptive_quic().record_tcp_scoped(
        "persist-adaptive.example.com",
        443,
        BlockQuicMode::Adaptive,
    );

    router.update_dynamic_config(
        RouterConfig {
            block_quic: BlockQuicMode::Adaptive,
            ..RouterConfig::default()
        },
        Some(overrides),
        Arc::new(HashMap::new()),
        Arc::new(direct_names),
    );
    // Preserved `Blocked` entry in `AdaptiveQuicDetector` keeps blocking after in-place reload.
    assert!(
        router
            .adaptive_quic()
            .should_block_quic("persist-adaptive.example.com")
    );
}

#[test]
fn adaptive_quic_phase_exhaustive_bfs_model_check() {
    use std::collections::{HashSet, VecDeque};

    use crate::pipeline::{
        ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS, ADAPTIVE_QUIC_PROBE_EXPIRY_NS,
        ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS, ADAPTIVE_QUIC_TTL_NS, AdaptiveQuicPhase,
        step_adaptive_quic_packet, step_adaptive_quic_tcp,
    };

    // Discretized quotient representation of `(phase, age_bucket)` where timestamps are normalized
    // relative to `now` so BFS visits every reachable behavioral equivalence class with zero depth
    // truncation (V001).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    enum QuotientPhase {
        Empty,
        Probing {
            age_ns: u64,
        },
        Blocked {
            age_ns: u64,
        },
        Allowed {
            since_age_ns: u64,
            updated_age_ns: u64,
        },
    }

    const DELTA_BUCKETS: [u64; 6] = [
        0,
        500_000_000,     // 0.5 s (< 1 s probe fallback window)
        1_500_000_000,   // 1.5 s (in [1 s, 2 s] post-allow grace & probe allow window)
        3_000_000_000,   // 3 s (> 2 s grace, <= 15 s probe expiry)
        20_000_000_000,  // 20 s (> 15 s probe expiry, < 600 s TTL)
        600_000_000_000, // 600 s (TTL expired)
    ];

    const BASE_NOW: u64 = 10_000_000_000_000;

    fn clamp_age(age: u64) -> u64 {
        if age >= ADAPTIVE_QUIC_TTL_NS {
            ADAPTIVE_QUIC_TTL_NS
        } else if age > ADAPTIVE_QUIC_PROBE_EXPIRY_NS {
            20_000_000_000
        } else if age > ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS {
            3_000_000_000
        } else if age >= ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS {
            1_500_000_000
        } else if age > 0 {
            500_000_000
        } else {
            0
        }
    }

    fn to_concrete(q: QuotientPhase) -> AdaptiveQuicPhase {
        match q {
            QuotientPhase::Empty => AdaptiveQuicPhase::Empty,
            QuotientPhase::Probing { age_ns } => AdaptiveQuicPhase::Probing {
                first_blocked_ns: BASE_NOW - age_ns,
            },
            QuotientPhase::Blocked { age_ns } => AdaptiveQuicPhase::Blocked {
                updated_ns: BASE_NOW - age_ns,
            },
            QuotientPhase::Allowed {
                since_age_ns,
                updated_age_ns,
            } => AdaptiveQuicPhase::Allowed {
                since_ns: BASE_NOW - since_age_ns,
                updated_ns: BASE_NOW - updated_age_ns,
            },
        }
    }

    fn to_quotient(p: AdaptiveQuicPhase, now: u64) -> QuotientPhase {
        match p {
            AdaptiveQuicPhase::Empty => QuotientPhase::Empty,
            AdaptiveQuicPhase::Probing { first_blocked_ns } => QuotientPhase::Probing {
                age_ns: clamp_age(now.saturating_sub(first_blocked_ns)),
            },
            AdaptiveQuicPhase::Blocked { updated_ns } => QuotientPhase::Blocked {
                age_ns: clamp_age(now.saturating_sub(updated_ns)),
            },
            AdaptiveQuicPhase::Allowed {
                since_ns,
                updated_ns,
            } => QuotientPhase::Allowed {
                since_age_ns: clamp_age(now.saturating_sub(since_ns)),
                updated_age_ns: clamp_age(now.saturating_sub(updated_ns)),
            },
        }
    }

    let mut visited: HashSet<QuotientPhase> = HashSet::new();
    let mut queue: VecDeque<QuotientPhase> = VecDeque::new();
    visited.insert(QuotientPhase::Empty);
    queue.push_back(QuotientPhase::Empty);

    let mut transitions = 0usize;
    let mut saw_allowed = false;
    let mut saw_blocked = false;
    let mut saw_probing = false;

    while let Some(q) = queue.pop_front() {
        match q {
            QuotientPhase::Probing { .. } => saw_probing = true,
            QuotientPhase::Blocked { .. } => saw_blocked = true,
            QuotientPhase::Allowed { .. } => saw_allowed = true,
            QuotientPhase::Empty => {}
        }

        let concrete = to_concrete(q);
        for &delta in &DELTA_BUCKETS {
            let now = BASE_NOW + delta;

            // Event 1: QUIC Initial packet arrives at `now`.
            let (next_p, blocked) = step_adaptive_quic_packet(concrete, now);
            transitions += 1;
            match concrete {
                AdaptiveQuicPhase::Empty => {
                    assert!(blocked);
                    assert_eq!(
                        next_p,
                        AdaptiveQuicPhase::Probing {
                            first_blocked_ns: now
                        }
                    );
                }
                AdaptiveQuicPhase::Blocked { updated_ns } => {
                    assert!(blocked);
                    if now - updated_ns >= ADAPTIVE_QUIC_TTL_NS {
                        assert_eq!(
                            next_p,
                            AdaptiveQuicPhase::Probing {
                                first_blocked_ns: now
                            }
                        );
                    }
                }
                AdaptiveQuicPhase::Allowed { updated_ns, .. } => {
                    if now - updated_ns < ADAPTIVE_QUIC_TTL_NS {
                        assert!(!blocked);
                        assert!(matches!(next_p, AdaptiveQuicPhase::Allowed { .. }));
                    } else {
                        assert!(blocked);
                        assert_eq!(
                            next_p,
                            AdaptiveQuicPhase::Probing {
                                first_blocked_ns: now
                            }
                        );
                    }
                }
                AdaptiveQuicPhase::Probing { first_blocked_ns } => {
                    let el = now - first_blocked_ns;
                    if el < ADAPTIVE_QUIC_TCP_FALLBACK_WINDOW_NS {
                        assert!(blocked);
                    } else if el <= ADAPTIVE_QUIC_PROBE_EXPIRY_NS {
                        assert!(!blocked);
                        assert!(matches!(next_p, AdaptiveQuicPhase::Allowed { .. }));
                    } else {
                        assert!(blocked);
                        assert_eq!(
                            next_p,
                            AdaptiveQuicPhase::Probing {
                                first_blocked_ns: now
                            }
                        );
                    }
                }
            }
            let nq = to_quotient(next_p, now);
            if visited.insert(nq) {
                queue.push_back(nq);
            }

            // Event 2: Proxied TCP connection arrives at `now` across port/mode combinations.
            for (port, mode) in [
                (443u16, BlockQuicMode::Adaptive),
                (80u16, BlockQuicMode::Adaptive),
                (443u16, BlockQuicMode::Off),
            ] {
                let next_tcp = step_adaptive_quic_tcp(concrete, port, mode, now);
                transitions += 1;
                if let AdaptiveQuicPhase::Allowed {
                    since_ns,
                    updated_ns,
                } = concrete
                {
                    if now - updated_ns < ADAPTIVE_QUIC_TTL_NS
                        && now - since_ns > ADAPTIVE_QUIC_POST_ALLOW_TCP_WINDOW_NS
                    {
                        assert_eq!(next_tcp, concrete);
                    } else {
                        assert_eq!(next_tcp, AdaptiveQuicPhase::Blocked { updated_ns: now });
                    }
                }
                let nq_tcp = to_quotient(next_tcp, now);
                if visited.insert(nq_tcp) {
                    queue.push_back(nq_tcp);
                }
            }
        }
    }

    assert!(saw_probing && saw_blocked && saw_allowed);
    assert!(visited.len() >= 10);
    assert!(transitions >= 100);
}

#[tokio::test]
async fn flow_tracker_records_dst_ip_dns_ms_first_byte_ms_and_table_counts() {
    let direct = Arc::new(EchoDialer::new("DIRECT"));
    let resolved_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let dns = MockDns::new().with_tier2("geo.example.com", vec![resolved_ip]);
    let (router, tracker) = build_router(
        "IP-CIDR,203.0.113.0/24,DIRECT\nFINAL,DIRECT\n",
        dns,
        MockPolicyMap::new(direct),
        RouterConfig::default(),
    );

    assert_eq!(tracker.flow_table_counts(), (0, 0, 0));

    // Phase-2 IP-CIDR rule triggers Tier-2 DNS resolution, populating `dst_ip` and `dns_resolve_ms`.
    let established = router
        .dial_tcp(
            InboundSource::Http,
            Some(8080),
            None,
            None,
            TargetAddr::from_domain("geo.example.com", 443),
            None,
            bytes::Bytes::new(),
        )
        .await
        .expect("dial_tcp ok");
    assert_eq!(tracker.flow_table_counts(), (1, 0, 0));

    let pre_rx_snap = established.handle.snapshot();
    assert_eq!(pre_rx_snap.dst_ip, Some(resolved_ip));
    assert!(pre_rx_snap.dns_resolve_ms.is_some());
    assert_eq!(pre_rx_snap.first_byte_ms, None);

    // Explicitly verify FlowHandle::set_dst_ip / set_dns_resolve_ms overrides and relay_bidirectional
    // latching `first_byte_ms` on first non-zero RX.
    let override_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    established.handle.set_dst_ip(override_ip);
    established.handle.set_dns_resolve_ms(17);

    let (mut cli_end, srv_end) = tokio::io::duplex(1024);
    let router_clone = Arc::clone(&router);
    let relay_task =
        tokio::spawn(async move { router_clone.relay_tcp(srv_end, established).await });

    cli_end.write_all(b"ttfb-probe").await.expect("write");
    let mut echoed = [0u8; 10];
    cli_end.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"ttfb-probe");
    drop(cli_end);
    relay_task.await.expect("join").expect("relay ok");

    assert_eq!(tracker.flow_table_counts(), (0, 0, 1));
    let closed = tracker.snapshot_flows(true);
    assert_eq!(closed.len(), 1);
    assert!(!closed[0].active);
    assert_eq!(closed[0].dst_ip, Some(override_ip));
    assert_eq!(closed[0].dns_resolve_ms, Some(17));
    assert!(closed[0].first_byte_ms.is_some());
}

#[test]
fn flow_traffic_sink_active_flushes_and_close_have_zero_double_counting() {
    struct RecordingSink {
        batches: std::sync::Mutex<Vec<crate::FlowTrafficDelta>>,
    }

    impl crate::FlowTrafficSink for RecordingSink {
        fn record_deltas(&self, deltas: &[crate::FlowTrafficDelta]) {
            self.batches
                .lock()
                .expect("sink lock")
                .extend_from_slice(deltas);
        }
    }

    let tracker = Arc::new(FlowTracker::new());
    let sink = Arc::new(RecordingSink {
        batches: std::sync::Mutex::new(Vec::new()),
    });
    tracker.set_traffic_sink(Some(sink.clone()));

    let (handle, _cancel_rx) = tracker.register_flow(FlowInit {
        protocol: TransportProtocol::Tcp,
        inbound: InboundSource::Http,
        src_addr: None,
        process_pid: Some(4242),
        process_name: Some(Arc::from("curl")),
        process_path: Some(Arc::from("/usr/bin/curl")),
        target: TargetAddr::from_domain("stats.example.com", 443),
        domain_source: Some(DomainSource::ProxyLiteral),
        rule_action: "SMART".to_owned(),
        rule_summary: Arc::from("FINAL,SMART"),
        rule_index: 0,
        rule_line: 1,
        rule_set_name: None,
        rule_set_line: None,
        eval_micros: 12,
        outbound_chain: vec!["SMART".to_owned(), "EdgeHK".to_owned()],
        handshake_ms: Some(15),
        is_direct: false,
    });

    // First active transfer + flush.
    handle.add_tx(100);
    handle.add_rx(250);
    tracker.flush_active_traffic();
    // Second flush with no new traffic must emit nothing.
    tracker.flush_active_traffic();

    // Additional traffic before close.
    handle.add_tx(40);
    handle.add_rx(60);
    tracker.flush_active_traffic();

    // Final traffic right before drop.
    handle.add_tx(10);
    handle.add_rx(15);
    drop(handle);

    let recorded = sink.batches.lock().expect("sink lock").clone();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].tx_bytes, 100);
    assert_eq!(recorded[0].rx_bytes, 250);
    assert_eq!(recorded[0].requests, 0);
    assert_eq!(recorded[1].tx_bytes, 40);
    assert_eq!(recorded[1].rx_bytes, 60);
    assert_eq!(recorded[1].requests, 0);
    assert_eq!(recorded[2].tx_bytes, 10);
    assert_eq!(recorded[2].rx_bytes, 15);
    assert_eq!(recorded[2].requests, 1);

    let sum_tx: u64 = recorded.iter().map(|d| d.tx_bytes).sum();
    let sum_rx: u64 = recorded.iter().map(|d| d.rx_bytes).sum();
    let sum_req: u64 = recorded.iter().map(|d| d.requests).sum();
    assert_eq!(sum_tx, 150);
    assert_eq!(sum_rx, 325);
    assert_eq!(sum_req, 1);
    assert_eq!(recorded[2].target_host, "stats.example.com");
    assert_eq!(recorded[2].leaf_policy, "EdgeHK");
    assert_eq!(recorded[2].rule_action, "SMART");
    assert_eq!(recorded[2].process_name.as_deref(), Some("curl"));
    assert_eq!(recorded[2].process_path.as_deref(), Some("/usr/bin/curl"));
    assert!(!recorded[2].is_direct);
}

#[tokio::test]
async fn relay_bidirectional_short_circuits_immediately_on_error_while_peer_idle() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct ResettingReadStream;

    impl AsyncRead for ResettingReadStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "simulated peer RST",
            )))
        }
    }

    impl AsyncWrite for ResettingReadStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let tracker = Arc::new(FlowTracker::new());
    let (handle, cancel_rx) = tracker.register_flow(FlowInit {
        protocol: TransportProtocol::Tcp,
        inbound: InboundSource::Socks5,
        src_addr: None,
        process_pid: None,
        process_name: None,
        process_path: None,
        target: TargetAddr::from_domain("rst.example.com", 443),
        domain_source: Some(DomainSource::ProxyLiteral),
        rule_action: "DIRECT".to_owned(),
        rule_summary: Arc::from("FINAL,DIRECT"),
        rule_index: 0,
        rule_line: 1,
        rule_set_name: None,
        rule_set_line: None,
        eval_micros: 1,
        outbound_chain: vec!["DIRECT".to_owned()],
        handshake_ms: Some(1),
        is_direct: true,
    });
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    // Keep `_peer_hold` alive so `outbound` stays open and never delivers EOF.
    let (outbound, _peer_hold) = tokio::io::duplex(1024);

    let res = tokio::time::timeout(
        Duration::from_millis(500),
        crate::relay_bidirectional(
            ResettingReadStream,
            outbound,
            &handle,
            cancel_rx,
            shutdown_rx,
        ),
    )
    .await
    .expect("relay must short-circuit immediately instead of hanging on idle peer");
    let err = res.expect_err("expected ConnectionReset error");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    drop(handle);
    assert!(tracker.snapshot_flows(false).is_empty());
}

#[tokio::test]
async fn relay_bidirectional_bounds_idle_half_close_and_allows_active_streaming() {
    let tracker = Arc::new(FlowTracker::new());
    let make_flow = || {
        tracker.register_flow(FlowInit {
            protocol: TransportProtocol::Tcp,
            inbound: InboundSource::Socks5,
            src_addr: None,
            process_pid: None,
            process_name: None,
            process_path: None,
            target: TargetAddr::from_domain("halfclose.example.com", 443),
            domain_source: Some(DomainSource::ProxyLiteral),
            rule_action: "DIRECT".to_owned(),
            rule_summary: Arc::from("FINAL,DIRECT"),
            rule_index: 0,
            rule_line: 1,
            rule_set_name: None,
            rule_set_line: None,
            eval_micros: 1,
            outbound_chain: vec!["DIRECT".to_owned()],
            handshake_ms: Some(1),
            is_direct: true,
        })
    };

    // 1. Active download after client FIN keeps resetting the per-read half-close timer.
    let (handle, cancel_rx) = make_flow();
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (mut client_peer, client_relay) = tokio::io::duplex(1024);
    let (mut outbound_peer, outbound_relay) = tokio::io::duplex(1024);

    let relay_task = tokio::spawn(async move {
        crate::pipeline::relay_bidirectional_with_half_close_timeout(
            client_relay,
            outbound_relay,
            &handle,
            cancel_rx,
            shutdown_rx,
            Duration::from_millis(120),
        )
        .await
    });

    // Client sends FIN immediately, then reads streamed outbound chunks over > 120 ms total.
    client_peer.shutdown().await.expect("client FIN");
    let writer = tokio::spawn(async move {
        for chunk in [
            b"part1-".as_slice(),
            b"part2-".as_slice(),
            b"part3".as_slice(),
        ] {
            tokio::time::sleep(Duration::from_millis(55)).await;
            outbound_peer
                .write_all(chunk)
                .await
                .expect("outbound write");
        }
        outbound_peer.shutdown().await.expect("outbound FIN");
    });

    let mut received = Vec::new();
    client_peer
        .read_to_end(&mut received)
        .await
        .expect("read streamed response");
    writer.await.expect("writer join");
    relay_task
        .await
        .expect("relay join")
        .expect("active half-open stream succeeds");
    assert_eq!(received, b"part1-part2-part3");

    // 2. Unresponsive CLOSE_WAIT peer closes cleanly once the half-close idle timeout elapses.
    let (handle2, cancel_rx2) = make_flow();
    let (_shutdown_tx2, shutdown_rx2) = watch::channel(false);
    let (mut client_peer2, client_relay2) = tokio::io::duplex(1024);
    let (_outbound_hold2, outbound_relay2) = tokio::io::duplex(1024);
    client_peer2.shutdown().await.expect("client2 FIN");

    let res = tokio::time::timeout(
        Duration::from_millis(600),
        crate::pipeline::relay_bidirectional_with_half_close_timeout(
            client_relay2,
            outbound_relay2,
            &handle2,
            cancel_rx2,
            shutdown_rx2,
            Duration::from_millis(80),
        ),
    )
    .await
    .expect("idle half-open relay must terminate after timeout");
    res.expect("idle half-close timeout returns Ok(())");
}
