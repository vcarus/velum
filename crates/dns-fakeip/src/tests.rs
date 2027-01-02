use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use proptest::prelude::*;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig as QuinnServerConfig};
use rcgen::generate_simple_self_signed;
use rustls::crypto::aws_lc_rs;
use rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, oneshot, watch};
use velum_core_types::{
    BoxFuture, DialError, DnsResolveError, DnsResolver, DnsTier, OutboundDialer, PacketBuf,
    ProxyDatagram, ProxyStream, TargetAddr,
};

use crate::{
    CLASS_IN, DEFAULT_DNS_LISTEN_V4, DOQ_ALPN, DnsEngine, DnsEngineConfig, DnsHeader, DnsMessage,
    DnsQuestion, DnsRdata, DnsRecord, DnsUpstream, DnsUpstreamError, DnsWireError, DoqClient,
    FAKE_IP_SLOT_MAX, FAKE_IP_SLOT_MIN, FAKE_IP_TTL, FakeIpPool, PlainDnsUpstream, RecordType,
    ResponseCode, decode_name, is_fake_ip, serve_tcp_listener, serve_udp_socket,
};

// ---------------------------------------------------------------------------
// 1. Wire codec & proptest fuzzing
// ---------------------------------------------------------------------------

#[test]
fn dns_wire_roundtrip_common_record_types() {
    let msg = DnsMessage {
        header: DnsHeader {
            id: 0x1234,
            qr: true,
            opcode: 0,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: ResponseCode::NoError,
            qdcount: 1,
            ancount: 7,
            nscount: 1,
            arcount: 1,
        },
        questions: vec![DnsQuestion {
            name: "service.example.com".into(),
            qtype: RecordType::A,
            qclass: CLASS_IN,
        }],
        answers: vec![
            DnsRecord {
                name: "service.example.com".into(),
                rtype: RecordType::A,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: DnsRdata::A(Ipv4Addr::new(192, 0, 2, 10)),
            },
            DnsRecord {
                name: "service.example.com".into(),
                rtype: RecordType::Aaaa,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: DnsRdata::Aaaa("2001:db8::10".parse().expect("v6")),
            },
            DnsRecord {
                name: "alias.example.com".into(),
                rtype: RecordType::Cname,
                rclass: CLASS_IN,
                ttl: 120,
                rdata: DnsRdata::Cname("service.example.com".into()),
            },
            DnsRecord {
                name: "example.com".into(),
                rtype: RecordType::Mx,
                rclass: CLASS_IN,
                ttl: 300,
                rdata: DnsRdata::Mx {
                    preference: 10,
                    exchange: "mail.example.com".into(),
                },
            },
            DnsRecord {
                name: "example.com".into(),
                rtype: RecordType::Txt,
                rclass: CLASS_IN,
                ttl: 300,
                rdata: DnsRdata::Txt(vec![b"v=spf1".to_vec(), b"-all".to_vec()]),
            },
            DnsRecord {
                name: "_quic._udp.example.com".into(),
                rtype: RecordType::Srv,
                rclass: CLASS_IN,
                ttl: 300,
                rdata: DnsRdata::Srv {
                    priority: 5,
                    weight: 10,
                    port: 853,
                    target: "dns.example.com".into(),
                },
            },
            DnsRecord {
                name: "example.com".into(),
                rtype: RecordType::Caa,
                rclass: CLASS_IN,
                ttl: 300,
                rdata: DnsRdata::Raw(vec![0, 5, b'i', b's', b's', b'u', b'e']),
            },
        ],
        authorities: vec![DnsRecord {
            name: "example.com".into(),
            rtype: RecordType::Soa,
            rclass: CLASS_IN,
            ttl: 600,
            rdata: DnsRdata::Soa {
                mname: "ns1.example.com".into(),
                rname: "admin.example.com".into(),
                serial: 2026123101,
                refresh: 3600,
                retry: 600,
                expire: 86400,
                minimum: 300,
            },
        }],
        additionals: vec![DnsRecord {
            name: String::new(),
            rtype: RecordType::Opt,
            rclass: 1232,
            ttl: 0,
            rdata: DnsRdata::Raw(Vec::new()),
        }],
    };

    let wire = msg.encode().expect("encode DNS message");
    let decoded = DnsMessage::parse(&wire).expect("parse encoded DNS message");
    assert_eq!(decoded, msg);
    assert_eq!(
        decoded.extract_ips(),
        vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V6("2001:db8::10".parse().expect("v6")),
        ]
    );
}

#[test]
fn dns_wire_compression_pointer_safety() {
    // Valid backward pointer: offset 12 holds "example.com", offset 25 holds "www" -> ptr(12).
    let mut valid_pkt = vec![0u8; 12];
    valid_pkt.extend_from_slice(b"\x07example\x03com\x00");
    let second_name_off = valid_pkt.len();
    valid_pkt.extend_from_slice(b"\x03www\xc0\x0c");
    let mut cursor = second_name_off;
    assert_eq!(
        decode_name(&valid_pkt, &mut cursor).expect("valid backward pointer"),
        "www.example.com"
    );
    assert_eq!(cursor, valid_pkt.len());

    // Self-loop pointer at offset 12 -> 12.
    let mut self_loop = vec![0u8; 12];
    self_loop.extend_from_slice(&[0xc0, 0x0c]);
    let mut cur = 12;
    assert_eq!(
        decode_name(&self_loop, &mut cur),
        Err(DnsWireError::PointerLoop)
    );

    // 2-cycle: offset 12 -> 14, offset 14 -> 12 (forward jump rejected immediately).
    let mut two_cycle = vec![0u8; 12];
    two_cycle.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c]);
    let mut cur = 12;
    assert_eq!(
        decode_name(&two_cycle, &mut cur),
        Err(DnsWireError::PointerLoop)
    );

    // 17-hop strictly decreasing pointer chain exceeds MAX_POINTER_HOPS (16).
    let mut deep = vec![0u8; 12];
    // Root at offset 12.
    deep.push(0x00);
    let mut prev_off = 12u8;
    for _ in 0..17 {
        let next_off = u8::try_from(deep.len()).expect("small test offset");
        deep.extend_from_slice(&[0xc0, prev_off]);
        prev_off = next_off;
    }
    let mut cur = usize::from(prev_off);
    assert_eq!(decode_name(&deep, &mut cur), Err(DnsWireError::PointerLoop));

    // Reserved label type bits (01 / 10) must be rejected.
    let mut bad_label = vec![0u8; 12];
    bad_label.push(0x40);
    let mut cur = 12;
    assert_eq!(
        decode_name(&bad_label, &mut cur),
        Err(DnsWireError::InvalidLabelType(0x40))
    );
}

proptest! {
    #[test]
    fn proptest_dns_wire_parser_never_panics_or_loops(data in prop::collection::vec(any::<u8>(), 0..=512)) {
        if let Ok(parsed) = DnsMessage::parse(&data)
            && let Ok(reencoded) = parsed.encode()
        {
            let reparsed = DnsMessage::parse(&reencoded);
            prop_assert!(reparsed.is_ok());
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Single-table dual-stack Fake-IP pool & NAT64 parity
// ---------------------------------------------------------------------------

#[test]
fn fake_ip_pool_dual_stack_nat64_and_lru_eviction() {
    let pool = FakeIpPool::new(2);
    assert_eq!(pool.capacity(), 2);
    assert!(pool.is_empty());

    // First allocated slot skips .0.0, .0.1 gateway, and .0.2 DEFAULT_DNS_LISTEN_V4.
    let first = pool.allocate("Example.COM.");
    assert_eq!(first.slot, FAKE_IP_SLOT_MIN);
    assert_eq!(first.v4, Ipv4Addr::new(198, 18, 0, 3));
    assert_ne!(first.v4, DEFAULT_DNS_LISTEN_V4);
    assert_eq!(first.v6, "fd00:198:18::3".parse::<Ipv6Addr>().expect("v6"));

    // Idempotent across case and trailing dot.
    assert_eq!(pool.allocate("example.com"), first);

    // Reverse lookup works for IPv4, IPv6, IPv4-mapped IPv6, and RFC 6052 NAT64 64:ff9b::/96.
    let mapped: IpAddr = IpAddr::V6("::ffff:198.18.0.3".parse().expect("mapped"));
    let nat64: IpAddr = IpAddr::V6("64:ff9b::c612:3".parse().expect("nat64"));
    assert_eq!(
        pool.lookup_ip(IpAddr::V4(first.v4)).as_deref(),
        Some("example.com")
    );
    assert_eq!(
        pool.lookup_ip(IpAddr::V6(first.v6)).as_deref(),
        Some("example.com")
    );
    assert_eq!(pool.lookup_ip(mapped).as_deref(), Some("example.com"));
    assert_eq!(pool.lookup_ip(nat64).as_deref(), Some("example.com"));

    assert!(is_fake_ip(IpAddr::V4(first.v4)));
    assert!(is_fake_ip(IpAddr::V6(first.v6)));
    assert!(is_fake_ip(mapped));
    assert!(is_fake_ip(nat64));
    assert!(!is_fake_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert!(!is_fake_ip(IpAddr::V6("2001:db8::1".parse().expect("v6"))));
    assert!(!is_fake_ip(IpAddr::V6(
        "64:ff9b::c000:0201".parse().expect("v6")
    )));

    // LRU eviction: allocate second, touch first via lookup_ip, allocate third -> evicts second.
    let second = pool.allocate("two.example.net");
    assert_eq!(second.slot, FAKE_IP_SLOT_MIN + 1);
    assert_eq!(
        pool.lookup_ip(IpAddr::V4(first.v4)).as_deref(),
        Some("example.com")
    );

    let third = pool.allocate("three.example.org");
    assert_eq!(third.slot, second.slot);
    assert_eq!(pool.len(), 2);
    assert_eq!(
        pool.lookup_ip(IpAddr::V4(first.v4)).as_deref(),
        Some("example.com")
    );
    assert_eq!(
        pool.lookup_ip(IpAddr::V4(third.v4)).as_deref(),
        Some("three.example.org")
    );
}

// ---------------------------------------------------------------------------
// 3. Airtight two-tier DNS engine zero-leak invariants
// ---------------------------------------------------------------------------

struct CountingMockUpstream {
    calls: AtomicUsize,
    last_domains: Mutex<Vec<(String, RecordType)>>,
    answer_v4: Ipv4Addr,
    answer_v6: Ipv6Addr,
    txt_value: Vec<u8>,
}

impl CountingMockUpstream {
    fn new(answer_v4: Ipv4Addr, answer_v6: Ipv6Addr, txt: &[u8]) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            last_domains: Mutex::new(Vec::new()),
            answer_v4,
            answer_v6,
            txt_value: txt.to_vec(),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DnsUpstream for CountingMockUpstream {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let query_bytes = wire_query.to_vec();
        Box::pin(async move {
            let query = DnsMessage::parse(&query_bytes)
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
            let q = &query.questions[0];
            self.last_domains
                .lock()
                .await
                .push((q.name.clone(), q.qtype));
            let answers = match q.qtype {
                RecordType::A => vec![DnsRecord {
                    name: q.name.clone(),
                    rtype: RecordType::A,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: DnsRdata::A(self.answer_v4),
                }],
                RecordType::Aaaa => vec![DnsRecord {
                    name: q.name.clone(),
                    rtype: RecordType::Aaaa,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: DnsRdata::Aaaa(self.answer_v6),
                }],
                RecordType::Txt => vec![DnsRecord {
                    name: q.name.clone(),
                    rtype: RecordType::Txt,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: DnsRdata::Txt(vec![self.txt_value.clone()]),
                }],
                _ => Vec::new(),
            };
            DnsMessage::build_response_for(&query, ResponseCode::NoError, answers)
                .encode()
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))
        })
    }
}

async fn run_query(engine: &DnsEngine, id: u16, name: &str, qtype: RecordType) -> DnsMessage {
    let raw = DnsMessage::build_query(id, name, qtype)
        .expect("build query")
        .encode()
        .expect("encode query");
    let resp = engine.handle_dns_query(&raw).await.expect("handle query");
    DnsMessage::parse(&resp).expect("parse response")
}

#[tokio::test]
async fn engine_enforces_canaries_pre_matching_hosts_https_svcb_and_ipv6_off() {
    let tier1 = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(192, 0, 2, 11),
        "2001:db8::11".parse().expect("v6"),
        b"tier1-txt",
    ));
    let tier2 = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(198, 51, 100, 22),
        "2001:db8::22".parse().expect("v6"),
        b"tier2-txt",
    ));

    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: false,
        suppress_canaries: true,
        exclude_simple_hostnames: false,
        fake_ip_capacity: 1024,
        always_real_ip: vec!["*.example.org".into(), "captive.example.net".into()],
        hosts: vec![
            (
                "static.example.com".into(),
                vec![
                    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                    IpAddr::V6("2001:db8::5".parse().expect("v6")),
                ],
            ),
            (
                "*.lan.example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))],
            ),
        ],
        host_rules: Vec::new(),
        pre_match_reject: Some(Arc::new(|d| d == "ads.example.com")),
        tier1_upstream: Some(tier1.clone()),
        tier2_upstream: Some(tier2.clone()),
    });

    // 1. DDR, Firefox TRR, and Private Relay canaries -> NXDOMAIN with zero upstream traffic.
    for canary in [
        "_dns.resolver.arpa",
        "sub.resolver.arpa",
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    ] {
        let resp = run_query(&engine, 1, canary, RecordType::A).await;
        assert_eq!(resp.header.rcode, ResponseCode::NxDomain, "canary {canary}");
        assert!(resp.answers.is_empty());
        let svcb = run_query(&engine, 2, canary, RecordType::Svcb).await;
        assert_eq!(
            svcb.header.rcode,
            ResponseCode::NxDomain,
            "canary SVCB {canary}"
        );
    }

    // 2. pre-matching REJECT -> REFUSED with zero upstream traffic.
    let refused = run_query(&engine, 3, "ads.example.com", RecordType::A).await;
    assert_eq!(refused.header.rcode, ResponseCode::Refused);
    assert!(refused.answers.is_empty());

    // 3. [Host] static exact + wildcard entries (ipv6_vif = false => AAAA returns NODATA).
    let host_a = run_query(&engine, 4, "static.example.com", RecordType::A).await;
    assert_eq!(
        host_a.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))]
    );
    let host_aaaa = run_query(&engine, 5, "static.example.com", RecordType::Aaaa).await;
    assert_eq!(host_aaaa.header.rcode, ResponseCode::NoError);
    assert!(host_aaaa.answers.is_empty());
    let host_wild = run_query(&engine, 6, "box.lan.example.com", RecordType::A).await;
    assert_eq!(
        host_wild.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
    );

    // 4. HTTPS (65) and SVCB (64) ALWAYS return instant NOERROR NODATA, including always-real-ip.
    for domain in [
        "foreign.example.com",
        "time.example.org",
        "static.example.com",
    ] {
        for qtype in [RecordType::Https, RecordType::Svcb] {
            let resp = run_query(&engine, 7, domain, qtype).await;
            assert_eq!(resp.header.rcode, ResponseCode::NoError);
            assert!(resp.answers.is_empty());
        }
    }
    assert_eq!(tier1.count(), 0);
    assert_eq!(tier2.count(), 0);

    // 5. always-real-ip resolves A via Tier-1, while AAAA with ipv6_vif=false returns NODATA
    //    without touching Tier-1.
    let real_a = run_query(&engine, 8, "time.example.org", RecordType::A).await;
    assert_eq!(
        real_a.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))]
    );
    assert_eq!(tier1.count(), 1);
    let real_aaaa = run_query(&engine, 9, "time.example.org", RecordType::Aaaa).await;
    assert_eq!(real_aaaa.header.rcode, ResponseCode::NoError);
    assert!(real_aaaa.answers.is_empty());
    assert_eq!(tier1.count(), 1);

    // 6. Fake-IP A returns 198.18.x.y (TTL=1); AAAA returns NODATA when ipv6_vif=false.
    let fake_a = run_query(&engine, 10, "foreign.example.com", RecordType::A).await;
    assert_eq!(fake_a.answers.len(), 1);
    assert_eq!(fake_a.answers[0].ttl, FAKE_IP_TTL);
    let fake_ip = fake_a.extract_ips()[0];
    assert!(is_fake_ip(fake_ip));
    assert_eq!(
        engine.lookup_fake_ip(fake_ip).as_deref(),
        Some("foreign.example.com")
    );

    let fake_aaaa = run_query(&engine, 11, "foreign.example.com", RecordType::Aaaa).await;
    assert_eq!(fake_aaaa.header.rcode, ResponseCode::NoError);
    assert!(fake_aaaa.answers.is_empty());

    // 7. Non-A/AAAA (TXT) on Fake-IP domain forwards ONLY to Tier-2, NEVER Tier-1!
    let txt_resp = run_query(&engine, 12, "foreign.example.com", RecordType::Txt).await;
    assert_eq!(txt_resp.header.rcode, ResponseCode::NoError);
    assert_eq!(
        txt_resp.answers[0].rdata,
        DnsRdata::Txt(vec![b"tier2-txt".to_vec()])
    );
    assert_eq!(tier2.count(), 1);
    assert_eq!(tier1.count(), 1);

    // 8. DnsResolver::resolve_ips enforces strict tier separation.
    let t1_ips = engine
        .resolve_ips("direct.example.com", DnsTier::DirectTier1)
        .await
        .expect("tier1 resolve");
    assert_eq!(t1_ips, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))]);
    let t2_ips = engine
        .resolve_ips("rule-check.example.com", DnsTier::RuleTier2)
        .await
        .expect("tier2 resolve");
    assert_eq!(t2_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))]);
    assert_eq!(tier1.count(), 2);
    assert_eq!(tier2.count(), 2);
}

#[tokio::test]
async fn engine_ipv6_vif_parity_and_zero_tier1_leak_when_tier2_unconfigured() {
    let tier1 = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(192, 0, 2, 33),
        "2001:db8::33".parse().expect("v6"),
        b"tier1-only",
    ));

    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: true,
        ipv6_vif: true,
        suppress_canaries: true,
        exclude_simple_hostnames: false,
        fake_ip_capacity: 1024,
        always_real_ip: vec!["direct.example.org".into()],
        hosts: Vec::new(),
        host_rules: Vec::new(),
        pre_match_reject: None,
        tier1_upstream: Some(tier1.clone()),
        tier2_upstream: None,
    });

    // Dual-stack Fake-IP shares one slot between A and AAAA.
    let a = run_query(&engine, 20, "dual.example.com", RecordType::A).await;
    let aaaa = run_query(&engine, 21, "dual.example.com", RecordType::Aaaa).await;
    let ip4 = a.extract_ips()[0];
    let ip6 = aaaa.extract_ips()[0];
    assert_eq!(ip4, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 3)));
    assert_eq!(ip6, IpAddr::V6("fd00:198:18::3".parse().expect("v6")));
    assert_eq!(
        engine.lookup_fake_ip(ip4).as_deref(),
        Some("dual.example.com")
    );
    assert_eq!(
        engine.lookup_fake_ip(ip6).as_deref(),
        Some("dual.example.com")
    );

    // Without Tier-2, TXT on a Fake-IP domain MUST answer NOERROR NODATA and NEVER touch Tier-1!
    let txt = run_query(&engine, 22, "dual.example.com", RecordType::Txt).await;
    assert_eq!(txt.header.rcode, ResponseCode::NoError);
    assert!(txt.answers.is_empty());
    assert_eq!(tier1.count(), 0);

    // Without Tier-2, DnsTier::RuleTier2 returns Disabled and NEVER falls back to Tier-1!
    let err = engine
        .resolve_ips("foreign.example.com", DnsTier::RuleTier2)
        .await
        .unwrap_err();
    assert_eq!(err, DnsResolveError::Disabled);
    assert_eq!(tier1.count(), 0);

    // DirectTier1 with ipv6_vif=true resolves both A and AAAA via Tier-1.
    let both = engine
        .resolve_ips("direct.example.org", DnsTier::DirectTier1)
        .await
        .expect("dual-stack tier1");
    assert_eq!(
        both,
        vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 33)),
            IpAddr::V6("2001:db8::33".parse().expect("v6")),
        ]
    );
    assert_eq!(tier1.count(), 2);
}

// ---------------------------------------------------------------------------
// 4. Real in-process quinn RFC 9250 DoQ server (direct + proxied OutboundDialer)
// ---------------------------------------------------------------------------

fn generate_doq_tls(san: &str) -> (QuinnServerConfig, Arc<RustlsClientConfig>) {
    let cert_key = generate_simple_self_signed(vec![san.to_owned()]).expect("rcgen doq cert");
    let cert_der: CertificateDer<'static> = cert_key.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert_key.signing_key.serialize_der(),
    ));

    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut server_tls = RustlsServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("doq server cert");
    server_tls.alpn_protocols = vec![DOQ_ALPN.to_vec()];
    let quic_server = QuicServerConfig::try_from(server_tls).expect("quic server config");

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add doq root");
    let client_tls = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    (
        QuinnServerConfig::with_crypto(Arc::new(quic_server)),
        Arc::new(client_tls),
    )
}

async fn spawn_in_process_doq_server(
    server_cfg: QuinnServerConfig,
    answer_ip: Ipv4Addr,
) -> (SocketAddr, Arc<AtomicUsize>, oneshot::Sender<()>) {
    let endpoint = Endpoint::server(
        server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind DoQ server endpoint");
    let addr = endpoint.local_addr().expect("doq server addr");
    let queries_seen = Arc::new(AtomicUsize::new(0));
    let queries_ref = queries_seen.clone();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let queries_ref = queries_ref.clone();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let mut len_buf = [0u8; 2];
                            if recv.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let qlen = usize::from(u16::from_be_bytes(len_buf));
                            let mut qbuf = vec![0u8; qlen];
                            if recv.read_exact(&mut qbuf).await.is_err() {
                                break;
                            }
                            let query = DnsMessage::parse(&qbuf).expect("parse DoQ query");
                            // Verify RFC 9250 Section 4.2.1: Message ID MUST be 0 on the wire.
                            assert_eq!(query.header.id, 0, "RFC 9250 requires query ID = 0");
                            queries_ref.fetch_add(1, Ordering::SeqCst);

                            let answer = DnsRecord {
                                name: query.questions[0].name.clone(),
                                rtype: RecordType::A,
                                rclass: CLASS_IN,
                                ttl: 30,
                                rdata: DnsRdata::A(answer_ip),
                            };
                            let resp = DnsMessage::build_response_for(
                                &query,
                                ResponseCode::NoError,
                                vec![answer],
                            )
                            .encode()
                            .expect("encode DoQ response");
                            let rlen = u16::try_from(resp.len()).expect("resp len fits u16");
                            let _ = send.write_all(&rlen.to_be_bytes()).await;
                            let _ = send.write_all(&resp).await;
                            let _ = send.finish();
                        }
                    });
                }
            }
        }
    });

    (addr, queries_seen, shutdown_tx)
}

struct MockUdpRelayDatagram {
    socket: UdpSocket,
    real_server: SocketAddr,
    sent_packets: Arc<AtomicUsize>,
    recv_packets: Arc<AtomicUsize>,
}

impl ProxyDatagram for MockUdpRelayDatagram {
    fn mtu_overhead(&self) -> u16 {
        48
    }

    fn send<'a>(
        &'a self,
        _target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        self.sent_packets.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            self.socket
                .send_to(payload.payload(), self.real_server)
                .await
                .map(|_| ())
                .map_err(DialError::PostConnect)
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 2048];
            let (n, src) = self
                .socket
                .recv_from(&mut buf)
                .await
                .map_err(DialError::PostConnect)?;
            self.recv_packets.fetch_add(1, Ordering::SeqCst);
            Ok((
                TargetAddr::from_socket_addr(src),
                PacketBuf::from_payload(&buf[..n]),
            ))
        })
    }
}

struct MockUdpRelayDialer {
    real_server: SocketAddr,
    dial_udp_calls: AtomicUsize,
    sent_packets: Arc<AtomicUsize>,
    recv_packets: Arc<AtomicUsize>,
}

impl MockUdpRelayDialer {
    fn new(real_server: SocketAddr) -> Self {
        Self {
            real_server,
            dial_udp_calls: AtomicUsize::new(0),
            sent_packets: Arc::new(AtomicUsize::new(0)),
            recv_packets: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl OutboundDialer for MockUdpRelayDialer {
    fn name(&self) -> &str {
        "mock-udp-proxy"
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a TargetAddr,
        _early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async { Err(DialError::PreConnect("TCP unused in DoQ test".into())) })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        self.dial_udp_calls.fetch_add(1, Ordering::SeqCst);
        let real_server = self.real_server;
        let sent_packets = self.sent_packets.clone();
        let recv_packets = self.recv_packets.clone();
        Box::pin(async move {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|err| DialError::PreConnect(err.to_string()))?;
            let boxed: Box<dyn ProxyDatagram> = Box::new(MockUdpRelayDatagram {
                socket,
                real_server,
                sent_packets,
                recv_packets,
            });
            Ok(boxed)
        })
    }
}

#[tokio::test]
async fn doq_direct_and_proxied_outbound_dialer_end_to_end() {
    let (server_cfg, client_tls) = generate_doq_tls("dns.example.com");
    let expected_ip = Ipv4Addr::new(198, 51, 100, 42);
    let (server_addr, queries_seen, shutdown) =
        spawn_in_process_doq_server(server_cfg, expected_ip).await;

    // A) Direct UDP DoQ client (Tier-1 mode).
    let direct_doq =
        DoqClient::with_tls_config_direct(server_addr, "dns.example.com", client_tls.clone())
            .expect("build direct DoQ client")
            .with_timeout(Duration::from_secs(5));

    let q1 = DnsMessage::build_query(0xABCD, "alpha.example.com", RecordType::A)
        .expect("q1")
        .encode()
        .expect("encode q1");
    let r1 = DnsMessage::parse(&direct_doq.query(&q1).await.expect("direct DoQ query 1"))
        .expect("parse r1");
    // Original transaction ID restored even though RFC 9250 sent ID=0 on the wire.
    assert_eq!(r1.header.id, 0xABCD);
    assert_eq!(r1.extract_ips(), vec![IpAddr::V4(expected_ip)]);

    // Second query reuses the live QUIC connection cleanly.
    let q2 = DnsMessage::build_query(0x55AA, "beta.example.com", RecordType::A)
        .expect("q2")
        .encode()
        .expect("encode q2");
    let r2 = DnsMessage::parse(&direct_doq.query(&q2).await.expect("direct DoQ query 2"))
        .expect("parse r2");
    assert_eq!(r2.header.id, 0x55AA);
    assert_eq!(r2.extract_ips(), vec![IpAddr::V4(expected_ip)]);

    // B) Proxied DoQ client carrying every QUIC datagram over OutboundDialer::dial_udp (Tier-2).
    let dialer = Arc::new(MockUdpRelayDialer::new(server_addr));
    let proxied_doq = DoqClient::with_tls_config_proxied(
        dialer.clone(),
        TargetAddr::from_domain("dns.example.com", 853),
        "dns.example.com",
        client_tls,
    )
    .expect("build proxied DoQ client")
    .with_timeout(Duration::from_secs(5));

    let q3 = DnsMessage::build_query(0x7788, "proxied.example.net", RecordType::A)
        .expect("q3")
        .encode()
        .expect("encode q3");
    let r3 = DnsMessage::parse(&proxied_doq.query(&q3).await.expect("proxied DoQ query"))
        .expect("parse r3");
    assert_eq!(r3.header.id, 0x7788);
    assert_eq!(r3.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(dialer.dial_udp_calls.load(Ordering::SeqCst), 1);
    assert!(dialer.sent_packets.load(Ordering::SeqCst) > 0);
    assert!(dialer.recv_packets.load(Ordering::SeqCst) > 0);

    assert_eq!(queries_seen.load(Ordering::SeqCst), 3);
    let _ = shutdown.send(());
}

// ---------------------------------------------------------------------------
// 5. Port-53 UDP + TCP servers and PlainDnsUpstream
// ---------------------------------------------------------------------------

#[tokio::test]
async fn port53_udp_and_tcp_servers_and_plain_upstream() {
    let engine = Arc::new(DnsEngine::new(DnsEngineConfig::default()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let udp_sock = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp"),
    );
    let udp_addr = udp_sock.local_addr().expect("udp addr");
    let udp_task = tokio::spawn(serve_udp_socket(
        engine.clone(),
        udp_sock,
        shutdown_rx.clone(),
    ));

    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tcp");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
    let tcp_task = tokio::spawn(serve_tcp_listener(
        engine.clone(),
        tcp_listener,
        shutdown_rx,
    ));

    // Query over UDP via PlainDnsUpstream.
    let plain = PlainDnsUpstream::new(udp_addr);
    let q_udp = DnsMessage::build_query(0x0101, "udp.example.com", RecordType::A)
        .expect("udp query")
        .encode()
        .expect("encode");
    let r_udp = DnsMessage::parse(&plain.exchange(&q_udp).await.expect("plain udp exchange"))
        .expect("parse udp resp");
    assert_eq!(r_udp.header.id, 0x0101);
    let fake_udp = r_udp.extract_ips()[0];
    assert!(is_fake_ip(fake_udp));
    assert_eq!(
        engine.lookup_fake_ip(fake_udp).as_deref(),
        Some("udp.example.com")
    );

    // Send two pipelined RFC 1035 Section 4.2.2 length-prefixed queries on one TCP connection.
    let mut tcp = TcpStream::connect(tcp_addr).await.expect("connect tcp");
    for (id, name) in [(0x0202, "tcp1.example.com"), (0x0303, "tcp2.example.com")] {
        let q = DnsMessage::build_query(id, name, RecordType::A)
            .expect("tcp query")
            .encode()
            .expect("encode tcp");
        let qlen = u16::try_from(q.len()).expect("len fits u16");
        tcp.write_all(&qlen.to_be_bytes()).await.expect("write len");
        tcp.write_all(&q).await.expect("write query");
        tcp.flush().await.expect("flush");

        let mut rlen_buf = [0u8; 2];
        tcp.read_exact(&mut rlen_buf).await.expect("read rlen");
        let rlen = usize::from(u16::from_be_bytes(rlen_buf));
        let mut rbuf = vec![0u8; rlen];
        tcp.read_exact(&mut rbuf).await.expect("read rbuf");
        let resp = DnsMessage::parse(&rbuf).expect("parse tcp resp");
        assert_eq!(resp.header.id, id);
        let ip = resp.extract_ips()[0];
        assert_eq!(engine.lookup_fake_ip(ip).as_deref(), Some(name));
    }

    let _ = shutdown_tx.send(true);
    udp_task.await.expect("udp task join").expect("udp ok");
    tcp_task.await.expect("tcp task join").expect("tcp ok");
}

#[tokio::test]
async fn doq_default_tls_config_auto_reconnect_and_plain_tcp_fallback() {
    // Default DoQ TLS config uses rustls-platform-verifier + aws-lc-rs + ALPN "doq".
    let default_tls = crate::default_doq_tls_config().expect("default doq tls config");
    assert_eq!(default_tls.alpn_protocols, vec![DOQ_ALPN.to_vec()]);

    // Verify DoqClient automatically reconnects when a server closes the connection after query 1.
    let (server_cfg, client_tls) = generate_doq_tls("reconnect.example.com");
    let endpoint = Endpoint::server(
        server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind reconnect server");
    let addr = endpoint.local_addr().expect("reconnect addr");
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let accepted_ref = accepted_conns.clone();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    endpoint.close(0u32.into(), b"done");
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let accepted_ref = accepted_ref.clone();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        accepted_ref.fetch_add(1, Ordering::SeqCst);
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let mut len_buf = [0u8; 2];
                            if recv.read_exact(&mut len_buf).await.is_ok() {
                                let qlen = usize::from(u16::from_be_bytes(len_buf));
                                let mut qbuf = vec![0u8; qlen];
                                if recv.read_exact(&mut qbuf).await.is_ok()
                                    && let Ok(query) = DnsMessage::parse(&qbuf)
                                {
                                    let ans = DnsRecord {
                                        name: query.questions[0].name.clone(),
                                        rtype: RecordType::A,
                                        rclass: CLASS_IN,
                                        ttl: 30,
                                        rdata: DnsRdata::A(Ipv4Addr::new(203, 0, 113, 77)),
                                    };
                                    let resp = DnsMessage::build_response_for(
                                        &query,
                                        ResponseCode::NoError,
                                        vec![ans],
                                    )
                                    .encode()
                                    .expect("encode");
                                    let rlen = u16::try_from(resp.len()).expect("u16");
                                    let _ = send.write_all(&rlen.to_be_bytes()).await;
                                    let _ = send.write_all(&resp).await;
                                    let _ = send.finish();
                                }
                            }
                        }
                        // Close immediately after one query to force client auto-reconnect.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        conn.close(0u32.into(), b"one-shot");
                    });
                }
            }
        }
    });

    let client = DoqClient::with_tls_config_direct(addr, "reconnect.example.com", client_tls)
        .expect("build reconnect DoQ client");
    let q = DnsMessage::build_query(0x4242, "one.example.com", RecordType::A)
        .expect("q")
        .encode()
        .expect("encode");
    let r1 = DnsMessage::parse(&client.query(&q).await.expect("first query")).expect("r1");
    assert_eq!(
        r1.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
    );

    // Wait briefly for server close frame to arrive, then issue a second query.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r2 = DnsMessage::parse(&client.query(&q).await.expect("reconnected query")).expect("r2");
    assert_eq!(
        r2.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
    );
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);
    let _ = shutdown_tx.send(());

    // Verify PlainDnsUpstream falls back to TCP when UDP responds with TC=1.
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tcp");
    let shared_port = tcp_listener.local_addr().expect("tcp addr").port();
    let udp_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, shared_port))
        .await
        .expect("bind matching udp port");
    let fallback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), shared_port);

    let udp_srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.expect("udp recv");
        let query = DnsMessage::parse(&buf[..n]).expect("parse");
        let mut resp = DnsMessage::build_response_for(&query, ResponseCode::NoError, Vec::new());
        resp.header.tc = true;
        let wire = resp.encode().expect("encode tc");
        udp_sock.send_to(&wire, peer).await.expect("udp send tc");
    });

    let tcp_srv = tokio::spawn(async move {
        let (mut stream, _) = tcp_listener.accept().await.expect("tcp accept");
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.expect("read len");
        let qlen = usize::from(u16::from_be_bytes(len_buf));
        let mut qbuf = vec![0u8; qlen];
        stream.read_exact(&mut qbuf).await.expect("read q");
        let query = DnsMessage::parse(&qbuf).expect("parse tcp q");
        let ans = DnsRecord {
            name: query.questions[0].name.clone(),
            rtype: RecordType::A,
            rclass: CLASS_IN,
            ttl: 60,
            rdata: DnsRdata::A(Ipv4Addr::new(192, 0, 2, 99)),
        };
        let resp = DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![ans])
            .encode()
            .expect("encode tcp resp");
        let rlen = u16::try_from(resp.len()).expect("u16");
        stream
            .write_all(&rlen.to_be_bytes())
            .await
            .expect("write rlen");
        stream.write_all(&resp).await.expect("write resp");
    });

    let plain = PlainDnsUpstream::new(fallback_addr);
    let resp = DnsMessage::parse(&plain.exchange(&q).await.expect("tcp fallback exchange"))
        .expect("parse fallback resp");
    assert_eq!(
        resp.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))]
    );
    udp_srv.await.expect("udp join");
    tcp_srv.await.expect("tcp join");

    // Empty-question packet returns FORMERR rather than panicking.
    let engine = DnsEngine::new(DnsEngineConfig::default());
    let empty_q = DnsMessage {
        header: DnsHeader {
            id: 0x9999,
            qr: false,
            opcode: 0,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: false,
            rcode: ResponseCode::NoError,
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        },
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
    .encode()
    .expect("encode empty");
    let formerr = DnsMessage::parse(&engine.handle_dns_query(&empty_q).await.expect("formerr"))
        .expect("parse formerr");
    assert_eq!(formerr.header.rcode, ResponseCode::FormErr);
}

#[tokio::test]
async fn audit_p0_2_rejects_qr1_non_query_opcode_multi_question_and_non_in_class() {
    let tier1 = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(192, 0, 2, 11),
        "2001:db8::11".parse().expect("v6"),
        b"tier1",
    ));
    let engine = DnsEngine::new(DnsEngineConfig {
        always_real_ip: vec!["real.example.org".into()],
        tier1_upstream: Some(tier1.clone()),
        ..DnsEngineConfig::default()
    });

    // Spoofed QR=1 response must be dropped with UnexpectedResponse without polluting FakeIpPool
    // or contacting any upstream.
    let mut spoofed_resp =
        DnsMessage::build_query(0x1111, "pollute.example.com", RecordType::A).expect("build");
    spoofed_resp.header.qr = true;
    let err = engine
        .handle_dns_query(&spoofed_resp.encode().expect("encode"))
        .await
        .expect_err("QR=1 must fail with UnexpectedResponse");
    assert_eq!(err, DnsWireError::UnexpectedResponse);
    assert!(engine.pool().is_empty());
    assert_eq!(tier1.count(), 0);

    // Non-QUERY opcode (e.g. NOTIFY = 4) -> NOTIMP.
    let mut notify =
        DnsMessage::build_query(0x2222, "notify.example.com", RecordType::A).expect("build");
    notify.header.opcode = 4;
    let notify_resp = DnsMessage::parse(
        &engine
            .handle_dns_query(&notify.encode().expect("encode"))
            .await
            .expect("handle notify"),
    )
    .expect("parse");
    assert_eq!(notify_resp.header.rcode, ResponseCode::NotImp);
    assert!(engine.pool().is_empty());

    // QDCOUNT = 2 -> FORMERR.
    let mut multi_q =
        DnsMessage::build_query(0x3333, "a.example.com", RecordType::A).expect("build");
    multi_q.questions.push(DnsQuestion {
        name: "b.example.com".into(),
        qtype: RecordType::A,
        qclass: CLASS_IN,
    });
    let multi_resp = DnsMessage::parse(
        &engine
            .handle_dns_query(&multi_q.encode().expect("encode"))
            .await
            .expect("handle multi-q"),
    )
    .expect("parse");
    assert_eq!(multi_resp.header.rcode, ResponseCode::FormErr);
    assert!(engine.pool().is_empty());

    // Non-IN QCLASS (CH = 3) -> NOTIMP.
    let mut chaos =
        DnsMessage::build_query(0x4444, "version.bind", RecordType::Txt).expect("build");
    chaos.questions[0].qclass = 3;
    let chaos_resp = DnsMessage::parse(
        &engine
            .handle_dns_query(&chaos.encode().expect("encode"))
            .await
            .expect("handle chaos"),
    )
    .expect("parse");
    assert_eq!(chaos_resp.header.rcode, ResponseCode::NotImp);
    assert_eq!(tier1.count(), 0);
}

struct PollutedRecordUpstream {
    calls: AtomicUsize,
}

impl DnsUpstream for PollutedRecordUpstream {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let raw = wire_query.to_vec();
        Box::pin(async move {
            let query = DnsMessage::parse(&raw)
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
            let name = query.questions[0].name.clone();
            let mut resp = DnsMessage::build_response_for(
                &query,
                ResponseCode::NoError,
                vec![
                    DnsRecord {
                        name: name.clone(),
                        rtype: RecordType::Txt,
                        rclass: CLASS_IN,
                        ttl: 60,
                        rdata: DnsRdata::Txt(vec![b"keep-me".to_vec()]),
                    },
                    DnsRecord {
                        name: name.clone(),
                        rtype: RecordType::A,
                        rclass: CLASS_IN,
                        ttl: 60,
                        rdata: DnsRdata::A(Ipv4Addr::new(198, 51, 100, 7)),
                    },
                    DnsRecord {
                        name: name.clone(),
                        rtype: RecordType::Aaaa,
                        rclass: CLASS_IN,
                        ttl: 60,
                        rdata: DnsRdata::Aaaa("2001:db8::7".parse().expect("v6")),
                    },
                    DnsRecord {
                        name: name.clone(),
                        rtype: RecordType::Https,
                        rclass: CLASS_IN,
                        ttl: 60,
                        rdata: DnsRdata::Raw(vec![0, 1, 0]),
                    },
                ],
            );
            resp.additionals = vec![
                DnsRecord {
                    name: name.clone(),
                    rtype: RecordType::A,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: DnsRdata::A(Ipv4Addr::new(203, 0, 113, 8)),
                },
                DnsRecord {
                    name: name.clone(),
                    rtype: RecordType::Aaaa,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: DnsRdata::Aaaa("2001:db8::8".parse().expect("v6")),
                },
                DnsRecord {
                    name,
                    rtype: RecordType::Svcb,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: DnsRdata::Raw(vec![0, 1, 0]),
                },
            ];
            resp.encode()
                .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))
        })
    }
}

#[tokio::test]
async fn audit_p0_3_blocks_any_axfr_ixfr_and_sanitizes_upstream_records() {
    let tier1 = Arc::new(PollutedRecordUpstream {
        calls: AtomicUsize::new(0),
    });
    let tier2 = Arc::new(PollutedRecordUpstream {
        calls: AtomicUsize::new(0),
    });

    let engine_v4_only = DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: false,
        always_real_ip: vec!["direct.example.org".into()],
        tier1_upstream: Some(tier1.clone()),
        tier2_upstream: Some(tier2.clone()),
        ..DnsEngineConfig::default()
    });

    // ANY (255) -> NOERROR NODATA; AXFR (252) & IXFR (251) -> NOTIMP with zero upstream calls.
    for domain in ["fake.example.com", "direct.example.org"] {
        let any_resp = run_query(&engine_v4_only, 1, domain, RecordType::Other(255)).await;
        assert_eq!(any_resp.header.rcode, ResponseCode::NoError);
        assert!(any_resp.answers.is_empty());

        for xfr in [251u16, 252u16] {
            let xfr_resp = run_query(&engine_v4_only, 2, domain, RecordType::Other(xfr)).await;
            assert_eq!(xfr_resp.header.rcode, ResponseCode::NotImp);
            assert!(xfr_resp.answers.is_empty());
        }
    }
    assert_eq!(tier1.calls.load(Ordering::SeqCst), 0);
    assert_eq!(tier2.calls.load(Ordering::SeqCst), 0);

    // Fake-IP TXT forwarded via Tier-2 strips A, AAAA, HTTPS, and SVCB across all sections.
    let fake_txt = run_query(&engine_v4_only, 3, "fake.example.com", RecordType::Txt).await;
    assert_eq!(fake_txt.answers.len(), 1);
    assert_eq!(fake_txt.answers[0].rtype, RecordType::Txt);
    assert!(fake_txt.additionals.is_empty());
    assert_eq!(tier2.calls.load(Ordering::SeqCst), 1);
    assert_eq!(tier1.calls.load(Ordering::SeqCst), 0);

    // always-real-ip with ipv6_vif = false keeps A and TXT, strips AAAA, HTTPS, and SVCB.
    let real_v4 = run_query(&engine_v4_only, 4, "direct.example.org", RecordType::A).await;
    assert!(real_v4.answers.iter().any(|r| r.rtype == RecordType::A));
    assert!(!real_v4.answers.iter().any(|r| matches!(
        r.rtype,
        RecordType::Aaaa | RecordType::Https | RecordType::Svcb
    )));
    assert!(real_v4.additionals.iter().all(|r| r.rtype == RecordType::A));

    // always-real-ip with ipv6_vif = true keeps A and AAAA, still strips HTTPS and SVCB.
    let engine_dual = DnsEngine::new(DnsEngineConfig {
        ipv6: true,
        ipv6_vif: true,
        always_real_ip: vec!["direct.example.org".into()],
        tier1_upstream: Some(tier1.clone()),
        ..DnsEngineConfig::default()
    });
    let real_dual = run_query(&engine_dual, 5, "direct.example.org", RecordType::A).await;
    assert!(real_dual.answers.iter().any(|r| r.rtype == RecordType::A));
    assert!(
        real_dual
            .answers
            .iter()
            .any(|r| r.rtype == RecordType::Aaaa)
    );
    assert!(
        !real_dual
            .answers
            .iter()
            .any(|r| matches!(r.rtype, RecordType::Https | RecordType::Svcb))
    );
    assert!(
        !real_dual
            .additionals
            .iter()
            .any(|r| matches!(r.rtype, RecordType::Https | RecordType::Svcb))
    );
}

#[tokio::test]
async fn audit_p2_1_p2_3_p2_4_qr_id_checks_ipv6_split_patterns_and_udp_binder() {
    // P2-3: ipv6 = true decoupled from ipv6_vif = false, plus +, ., *, and *. pattern semantics.
    let tier1 = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(192, 0, 2, 55),
        "2001:db8::55".parse().expect("v6"),
        b"t1",
    ));
    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: true,
        ipv6_vif: false,
        always_real_ip: vec!["+.apex.example.com".into(), ".dot.example.net".into()],
        hosts: vec![(
            "*.wild.example.org".into(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))],
        )],
        tier1_upstream: Some(tier1.clone()),
        ..DnsEngineConfig::default()
    });
    assert!(engine.ipv6());
    assert!(!engine.ipv6_vif());

    // resolve_ips uses config.ipv6 (returns both v4 & v6), while port-53 AAAA uses ipv6_vif=false.
    let resolved = engine
        .resolve_ips("direct.example.com", DnsTier::DirectTier1)
        .await
        .expect("resolve dual stack");
    assert_eq!(
        resolved,
        vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            IpAddr::V6("2001:db8::55".parse().expect("v6")),
        ]
    );
    let port53_aaaa = run_query(&engine, 10, "apex.example.com", RecordType::Aaaa).await;
    assert_eq!(port53_aaaa.header.rcode, ResponseCode::NoError);
    assert!(port53_aaaa.answers.is_empty());

    // "+.apex.example.com" and ".dot.example.net" match both apex and subdomains via Tier-1.
    for host in [
        "apex.example.com",
        "sub.apex.example.com",
        "dot.example.net",
        "a.b.dot.example.net",
    ] {
        let resp = run_query(&engine, 11, host, RecordType::A).await;
        assert_eq!(
            resp.extract_ips(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
        );
    }
    // "*.wild.example.org" matches subdomain only, NOT apex.
    let sub_wild = run_query(&engine, 12, "sub.wild.example.org", RecordType::A).await;
    assert_eq!(
        sub_wild.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))]
    );
    let apex_wild = run_query(&engine, 13, "wild.example.org", RecordType::A).await;
    assert!(is_fake_ip(apex_wild.extract_ips()[0]));

    // "*" catch-all pattern in always_real_ip routes arbitrary domains to Tier-1.
    let catch_all = DnsEngine::new(DnsEngineConfig {
        always_real_ip: vec!["*".into()],
        tier1_upstream: Some(tier1.clone()),
        ..DnsEngineConfig::default()
    });
    let any_domain = run_query(&catch_all, 14, "anything.example.com", RecordType::A).await;
    assert_eq!(
        any_domain.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]
    );

    // P2-1 + P2-4: PlainDnsUpstream ignores spoofed wrong-ID and QR=0 UDP packets, accepts the
    // valid matching QR=1 packet, and invokes custom with_udp_binder.
    let udp_srv = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind spoof test server");
    let udp_addr = udp_srv.local_addr().expect("addr");
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = udp_srv.recv_from(&mut buf).await.expect("recv");
        let query = DnsMessage::parse(&buf[..n]).expect("parse");

        // 1) Send response with wrong transaction ID.
        let mut bad_id = DnsMessage::build_response_for(&query, ResponseCode::NoError, Vec::new());
        bad_id.header.id = query.header.id.wrapping_add(1);
        udp_srv
            .send_to(&bad_id.encode().expect("enc"), peer)
            .await
            .expect("send bad id");

        // 2) Send packet with matching ID but QR = 0 (query echo).
        udp_srv.send_to(&buf[..n], peer).await.expect("send qr0");

        // 3) Send authentic QR = 1 response with matching ID.
        let ok = DnsMessage::build_response_for(
            &query,
            ResponseCode::NoError,
            vec![DnsRecord {
                name: query.questions[0].name.clone(),
                rtype: RecordType::A,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: DnsRdata::A(Ipv4Addr::new(192, 0, 2, 88)),
            }],
        );
        udp_srv
            .send_to(&ok.encode().expect("enc"), peer)
            .await
            .expect("send ok");
    });

    let binder_calls = Arc::new(AtomicUsize::new(0));
    let binder_calls_ref = binder_calls.clone();
    let plain = PlainDnsUpstream::new(udp_addr)
        .with_timeout(Duration::from_secs(2))
        .with_udp_binder(Arc::new(move |bind_addr| {
            binder_calls_ref.fetch_add(1, Ordering::SeqCst);
            std::net::UdpSocket::bind(bind_addr)
        }));
    let q = DnsMessage::build_query(0x7E7E, "verify.example.com", RecordType::A)
        .expect("q")
        .encode()
        .expect("enc");
    let resp =
        DnsMessage::parse(&plain.exchange(&q).await.expect("plain exchange")).expect("parse");
    assert_eq!(resp.header.id, 0x7E7E);
    assert_eq!(
        resp.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))]
    );
    assert_eq!(binder_calls.load(Ordering::SeqCst), 1);
    srv_task.await.expect("srv join");

    // P2-1 + P2-4 on DoqClient: custom with_udp_binder works, and QR=0 server reply is rejected.
    let (server_cfg, client_tls) = generate_doq_tls("qrcheck.example.com");
    let endpoint = Endpoint::server(
        server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind qrcheck server");
    let doq_addr = endpoint.local_addr().expect("addr");
    let (stop_tx, mut stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        tokio::select! {
            _ = &mut stop_rx => {}
            incoming = endpoint.accept() => {
                if let Some(incoming) = incoming
                    && let Ok(conn) = incoming.await
                    && let Ok((mut send, mut recv)) = conn.accept_bi().await
                {
                    let mut len_buf = [0u8; 2];
                    if recv.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut qbuf = vec![0u8; qlen];
                        if recv.read_exact(&mut qbuf).await.is_ok() {
                            // Echo the raw QR=0 query back instead of a QR=1 response.
                            let _ = send.write_all(&len_buf).await;
                            let _ = send.write_all(&qbuf).await;
                            let _ = send.finish();
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
        endpoint.close(0u32.into(), b"done");
    });

    let doq_binder_calls = Arc::new(AtomicUsize::new(0));
    let doq_binder_ref = doq_binder_calls.clone();
    let doq = DoqClient::with_tls_config_direct(doq_addr, "qrcheck.example.com", client_tls)
        .expect("build doq")
        .with_timeout(Duration::from_secs(2))
        .with_udp_binder(Arc::new(move |bind_addr| {
            doq_binder_ref.fetch_add(1, Ordering::SeqCst);
            std::net::UdpSocket::bind(bind_addr)
        }));
    let doq_err = doq.query(&q).await.expect_err("QR=0 DoQ reply must fail");
    assert!(matches!(doq_err, DnsUpstreamError::Protocol(_)));
    assert!(doq_binder_calls.load(Ordering::SeqCst) >= 1);
    let _ = stop_tx.send(());
}

#[tokio::test]
async fn plain_dns_upstream_invokes_tcp_binder_on_tc_fallback() {
    use tokio::net::TcpSocket;

    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tcp");
    let shared_port = tcp_listener.local_addr().expect("tcp addr").port();
    let udp_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, shared_port))
        .await
        .expect("bind matching udp port");
    let fallback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), shared_port);

    let udp_srv = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = udp_sock.recv_from(&mut buf).await.expect("udp recv");
        let query = DnsMessage::parse(&buf[..n]).expect("parse");
        let mut resp = DnsMessage::build_response_for(&query, ResponseCode::NoError, Vec::new());
        resp.header.tc = true;
        let wire = resp.encode().expect("encode tc");
        udp_sock.send_to(&wire, peer).await.expect("udp send tc");
    });

    let tcp_srv = tokio::spawn(async move {
        let (mut stream, _) = tcp_listener.accept().await.expect("tcp accept");
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.expect("read len");
        let qlen = usize::from(u16::from_be_bytes(len_buf));
        let mut qbuf = vec![0u8; qlen];
        stream.read_exact(&mut qbuf).await.expect("read q");
        let query = DnsMessage::parse(&qbuf).expect("parse tcp q");
        let ans = DnsRecord {
            name: query.questions[0].name.clone(),
            rtype: RecordType::A,
            rclass: CLASS_IN,
            ttl: 60,
            rdata: DnsRdata::A(Ipv4Addr::new(203, 0, 113, 12)),
        };
        let resp = DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![ans])
            .encode()
            .expect("encode tcp resp");
        let rlen = u16::try_from(resp.len()).expect("u16");
        stream
            .write_all(&rlen.to_be_bytes())
            .await
            .expect("write rlen");
        stream.write_all(&resp).await.expect("write resp");
    });

    let tcp_binder_calls = Arc::new(AtomicUsize::new(0));
    let tcp_binder_ref = Arc::clone(&tcp_binder_calls);
    let plain = PlainDnsUpstream::new(fallback_addr)
        .with_timeout(Duration::from_secs(2))
        .with_tcp_binder(Arc::new(move |server_addr| {
            assert_eq!(server_addr, fallback_addr);
            tcp_binder_ref.fetch_add(1, Ordering::SeqCst);
            if server_addr.is_ipv6() {
                TcpSocket::new_v6()
            } else {
                TcpSocket::new_v4()
            }
        }));

    let q = DnsMessage::build_query(0x3131, "tc-binder.example.com", RecordType::A)
        .expect("q")
        .encode()
        .expect("enc");
    let resp = DnsMessage::parse(&plain.exchange(&q).await.expect("tcp fallback exchange"))
        .expect("parse fallback resp");
    assert_eq!(resp.header.id, 0x3131);
    assert_eq!(
        resp.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 12))]
    );
    assert_eq!(tcp_binder_calls.load(Ordering::SeqCst), 1);

    udp_srv.await.expect("udp join");
    tcp_srv.await.expect("tcp join");
}

// ---------------------------------------------------------------------------
// 5. Tier-1 exhaustive BFS model checker (volto D169)
// ---------------------------------------------------------------------------

#[test]
fn model_check_fakeip_pool_lru_and_bijection_conservation() {
    use std::collections::{HashSet, VecDeque};

    const DOMAINS: [&str; 4] = ["a.example", "b.example", "c.example", "d.example"];
    const ALLOC_INPUTS: [(u8, &str); 5] = [
        (0, "a.example"),
        (0, "A.EXAMPLE."),
        (1, "b.example"),
        (2, "c.example"),
        (3, "d.example"),
    ];

    let domain_id = |name: &str| -> u8 {
        match name {
            "a.example" => 0,
            "b.example" => 1,
            "c.example" => 2,
            "d.example" => 3,
            other => panic!("unexpected normalized domain {other}"),
        }
    };

    let four_reprs_for_slot = |slot: u32| -> [IpAddr; 4] {
        let v4 = Ipv4Addr::from(0xC612_0000_u32 + slot);
        let v6 = Ipv6Addr::from(0xfd00_0198_0018_0000_0000_0000_0000_0000_u128 | u128::from(slot));
        let mapped = Ipv6Addr::from(
            0x0000_0000_0000_0000_0000_ffff_0000_0000_u128 | u128::from(u32::from(v4)),
        );
        let nat64 = Ipv6Addr::from(
            0x0064_ff9b_0000_0000_0000_0000_0000_0000_u128 | u128::from(u32::from(v4)),
        );
        [
            IpAddr::V4(v4),
            IpAddr::V6(v6),
            IpAddr::V6(mapped),
            IpAddr::V6(nat64),
        ]
    };

    type AbstractState = (Vec<u8>, Vec<(u8, u32)>);

    let snapshot_state = |pool: &FakeIpPool| -> AbstractState {
        let entries = pool.lru_entries();
        assert!(pool.len() <= 3);
        assert_eq!(pool.len(), entries.len());

        let mut lru_order = Vec::with_capacity(entries.len());
        let mut domain_slots = Vec::with_capacity(entries.len());
        let mut seen_domains = HashSet::new();
        let mut seen_slots = HashSet::new();
        for (dom, slot) in &entries {
            let id = domain_id(dom.as_ref());
            assert!(
                (FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX).contains(slot),
                "slot {slot} outside allocatable Fake-IP range"
            );
            assert!(seen_domains.insert(id), "duplicate active domain id {id}");
            assert!(seen_slots.insert(*slot), "duplicate active slot {slot}");
            lru_order.push(id);
            domain_slots.push((id, *slot));
        }
        domain_slots.sort_by_key(|&(id, _)| id);
        (lru_order, domain_slots)
    };

    let start = FakeIpPool::new(3);
    let start_key = snapshot_state(&start);
    let mut visited: HashSet<AbstractState> = HashSet::new();
    let mut queue: VecDeque<FakeIpPool> = VecDeque::new();
    visited.insert(start_key);
    queue.push_back(start);

    let mut transitions = 0usize;
    while let Some(pool) = queue.pop_front() {
        let (lru_before, map_before) = snapshot_state(&pool);

        // 1. Verify all 4 IP representations for every active domain resolve identically and
        //    promote LRU recency identically, and enqueue the post-lookup state.
        for &(id, slot) in &map_before {
            let reprs = four_reprs_for_slot(slot);
            let mut expected_post_state: Option<AbstractState> = None;
            for ip in reprs {
                assert!(is_fake_ip(ip));
                let next_pool = pool.deep_clone();
                let resolved = next_pool.lookup_ip(ip);
                assert_eq!(resolved.as_deref(), Some(DOMAINS[usize::from(id)]));
                let post_state = snapshot_state(&next_pool);
                assert_eq!(post_state.0.first().copied(), Some(id));
                match &expected_post_state {
                    Some(prev) => assert_eq!(&post_state, prev),
                    None => expected_post_state = Some(post_state.clone()),
                }
                transitions += 1;
                if visited.insert(post_state) {
                    queue.push_back(next_pool);
                }
            }
        }

        // Verify unallocated slots return None across all 4 representations without mutation.
        for slot in [
            FAKE_IP_SLOT_MIN,
            FAKE_IP_SLOT_MIN + 1,
            FAKE_IP_SLOT_MIN + 2,
            FAKE_IP_SLOT_MIN + 3,
        ] {
            if map_before
                .iter()
                .all(|&(_, active_slot)| active_slot != slot)
            {
                for ip in four_reprs_for_slot(slot) {
                    let probe = pool.deep_clone();
                    assert_eq!(probe.lookup_ip(ip), None);
                    assert_eq!(
                        snapshot_state(&probe),
                        (lru_before.clone(), map_before.clone())
                    );
                }
            }
        }

        // 2. Explore all Allocate(d) transitions including the case/trailing-dot variant for d=0.
        for &(id, raw_domain) in &ALLOC_INPUTS {
            let next_pool = pool.deep_clone();
            let pair = next_pool.allocate(raw_domain);
            assert!((FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX).contains(&pair.slot));
            let post_state = snapshot_state(&next_pool);
            assert_eq!(post_state.0.first().copied(), Some(id));

            // If domain was already active, its slot must stay unchanged.
            if let Some(&(_, old_slot)) = map_before.iter().find(|&&(d, _)| d == id) {
                assert_eq!(pair.slot, old_slot);
            } else if lru_before.len() == 3 {
                // Full pool must evict the LRU tail domain and reuse its exact slot so the evicted
                // domain can never resolve through any of the 4 IP representations.
                let victim_id = *lru_before.last().expect("tail exists when len == 3");
                let victim_slot = map_before
                    .iter()
                    .find(|&&(d, _)| d == victim_id)
                    .expect("victim slot")
                    .1;
                assert_eq!(pair.slot, victim_slot);
                assert!(post_state.1.iter().all(|&(d, _)| d != victim_id));
                for ip in four_reprs_for_slot(victim_slot) {
                    let probe = next_pool.deep_clone();
                    let resolved = probe.lookup_ip(ip);
                    assert_eq!(resolved.as_deref(), Some(DOMAINS[usize::from(id)]));
                    assert_ne!(resolved.as_deref(), Some(DOMAINS[usize::from(victim_id)]));
                }
            }

            transitions += 1;
            if visited.insert(post_state) {
                queue.push_back(next_pool);
            }
        }
    }

    // Complete reachable closure for capacity=3 over 4 domains is 1 + 4 + 24 + 144 = 173 states.
    assert_eq!(visited.len(), 173);
    assert!(transitions > 2000);
}

#[tokio::test]
async fn host_aliases_custom_upstreams_and_exclude_simple_hostnames_bypass_fake_ip() {
    let tier1 = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(192, 0, 2, 10),
        "2001:db8::10".parse().expect("v6"),
        b"t1",
    ));
    let corp_upstream = Arc::new(CountingMockUpstream::new(
        Ipv4Addr::new(198, 51, 100, 77),
        "2001:db8::77".parse().expect("v6"),
        b"corp",
    ));

    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: false,
        suppress_canaries: true,
        exclude_simple_hostnames: true,
        fake_ip_capacity: 128,
        always_real_ip: vec![
            "real-target.example.org".into(),
            "stun.*".into(),
            "xbox.*.microsoft.com".into(),
        ],
        hosts: vec![(
            "etc.example.com".into(),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8))],
        )],
        host_rules: vec![
            (
                "etc.example.com".into(),
                crate::HostRuleTarget::Ips(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]),
            ),
            (
                "alias.example.com".into(),
                crate::HostRuleTarget::Alias("target.example.com".into()),
            ),
            (
                "target.example.com".into(),
                crate::HostRuleTarget::Ips(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))]),
            ),
            (
                "alias-t1.example.com".into(),
                crate::HostRuleTarget::Alias("real-target.example.org".into()),
            ),
            (
                "alias-foreign.example.com".into(),
                crate::HostRuleTarget::Alias("foreign.example.org".into()),
            ),
            (
                "alias-canary.example.com".into(),
                crate::HostRuleTarget::Alias("use-application-dns.net".into()),
            ),
            (
                "alias-blocked.example.com".into(),
                crate::HostRuleTarget::Alias("ads.blocked.org".into()),
            ),
            (
                "loop-a.example.com".into(),
                crate::HostRuleTarget::Alias("loop-b.example.com".into()),
            ),
            (
                "loop-b.example.com".into(),
                crate::HostRuleTarget::Alias("loop-a.example.com".into()),
            ),
            (
                "*.corp.example.com".into(),
                crate::HostRuleTarget::Upstream(corp_upstream.clone()),
            ),
        ],
        pre_match_reject: Some(Arc::new(|d: &str| d == "ads.blocked.org")),
        tier1_upstream: Some(tier1.clone()),
        tier2_upstream: None,
    });

    // 1. `[Host]` rule takes precedence over `/etc/hosts` entry for same hostname.
    let resp_prec = run_query(&engine, 101, "etc.example.com", RecordType::A).await;
    assert_eq!(
        resp_prec.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]
    );

    // 2. Alias -> static IP returns CNAME + A without Fake-IP.
    let resp_alias = run_query(&engine, 102, "alias.example.com", RecordType::A).await;
    assert_eq!(resp_alias.header.rcode, ResponseCode::NoError);
    assert!(
        resp_alias
            .answers
            .iter()
            .any(|r| r.rtype == RecordType::Cname)
    );
    assert_eq!(
        resp_alias.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))]
    );
    assert_eq!(
        engine
            .resolve_ips("alias.example.com", DnsTier::DirectTier1)
            .await
            .expect("resolve alias"),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44))]
    );

    // 3. Alias -> always-real-ip target resolves via Tier-1, while alias -> foreign target
    //    synthesizes CNAME + Fake-IP without leaking to Tier-1, canary returns NXDOMAIN, and
    //    pre-matching reject target returns REFUSED ([H4]).
    let t1_before_foreign = tier1.calls.load(Ordering::SeqCst);
    let resp_foreign = run_query(&engine, 1030, "alias-foreign.example.com", RecordType::A).await;
    assert_eq!(resp_foreign.header.rcode, ResponseCode::NoError);
    assert!(
        resp_foreign
            .answers
            .iter()
            .any(|r| r.rtype == RecordType::Cname)
    );
    let foreign_ips = resp_foreign.extract_ips();
    assert_eq!(foreign_ips.len(), 1);
    assert!(is_fake_ip(foreign_ips[0]));
    assert_eq!(
        engine.lookup_fake_ip(foreign_ips[0]).as_deref(),
        Some("foreign.example.org")
    );
    assert_eq!(tier1.calls.load(Ordering::SeqCst), t1_before_foreign);

    let resp_canary = run_query(&engine, 1031, "alias-canary.example.com", RecordType::A).await;
    assert_eq!(resp_canary.header.rcode, ResponseCode::NxDomain);
    let resp_blocked = run_query(&engine, 1032, "alias-blocked.example.com", RecordType::A).await;
    assert_eq!(resp_blocked.header.rcode, ResponseCode::Refused);
    assert_eq!(tier1.calls.load(Ordering::SeqCst), t1_before_foreign);

    let resp_t1 = run_query(&engine, 103, "alias-t1.example.com", RecordType::A).await;
    assert_eq!(
        resp_t1.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
    );

    // 4. Cyclic alias terminates safely with SERVFAIL.
    let resp_loop = run_query(&engine, 104, "loop-a.example.com", RecordType::A).await;
    assert_eq!(resp_loop.header.rcode, ResponseCode::ServFail);

    // 5. Wildcard `server:<dns>` routes to dedicated upstream bypassing Fake-IP.
    let resp_corp = run_query(&engine, 105, "git.corp.example.com", RecordType::A).await;
    assert_eq!(
        resp_corp.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]
    );
    assert_eq!(
        engine
            .resolve_ips("git.corp.example.com", DnsTier::DirectTier1)
            .await
            .expect("resolve corp"),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]
    );

    // 6. `exclude-simple-hostnames = true` bypasses Fake-IP for single-label hostnames while
    //    multi-label domains still receive Fake-IPs.
    let resp_simple = run_query(&engine, 106, "intranet", RecordType::A).await;
    assert_eq!(
        resp_simple.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
    );
    let resp_fqdn = run_query(&engine, 107, "regular.example.com", RecordType::A).await;
    assert!(is_fake_ip(resp_fqdn.extract_ips()[0]));

    // 7. FakeIpPool::search_entries (IP + domain substring + limit) and flush_ephemeral_state.
    let pair_a = engine.pool().allocate("alpha.search.test");
    let _pair_b = engine.pool().allocate("beta.search.test");
    let by_domain = engine.pool().search_entries(Some("SEARCH.TEST"), 10);
    assert_eq!(by_domain.len(), 2);
    assert_eq!(by_domain[0].1, "beta.search.test");
    let by_ip = engine
        .pool()
        .search_entries(Some(&pair_a.v4.to_string()), 10);
    assert_eq!(
        by_ip,
        vec![(IpAddr::V4(pair_a.v4), "alpha.search.test".to_owned())]
    );
    let cleared = engine.flush_ephemeral_state();
    assert!(cleared >= 2);
    assert!(engine.pool().is_empty());

    // 8. General Surge glob wildcards (`stun.*`, `xbox.*.microsoft.com`) in `always-real-ip`
    //    return real Tier-1 IPs rather than Fake-IPs.
    let resp_stun = run_query(&engine, 108, "stun.l.google.com", RecordType::A).await;
    assert!(!is_fake_ip(resp_stun.extract_ips()[0]));
    let resp_xbox = run_query(&engine, 109, "xbox.ipv6.microsoft.com", RecordType::A).await;
    assert!(!is_fake_ip(resp_xbox.extract_ips()[0]));
}

#[tokio::test]
async fn upstream_dns_cache_hits_partitions_tiers_flushes_and_never_caches_errors() {
    struct CountingUpstream {
        calls: Arc<AtomicUsize>,
        answer_ip: Ipv4Addr,
        rcode: Arc<std::sync::Mutex<ResponseCode>>,
        fail_transport: Arc<std::sync::atomic::AtomicBool>,
    }

    impl DnsUpstream for CountingUpstream {
        fn exchange<'a>(
            &'a self,
            wire_query: &'a [u8],
        ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_transport.load(Ordering::SeqCst) {
                    return Err(DnsUpstreamError::Transport("simulated outage".into()));
                }
                let q = DnsMessage::parse(wire_query)
                    .map_err(|e| DnsUpstreamError::Protocol(e.to_string()))?;
                let rcode = *self.rcode.lock().expect("rcode lock");
                let answers = if rcode == ResponseCode::NoError {
                    vec![DnsRecord {
                        name: q.questions[0].name.clone(),
                        rtype: RecordType::A,
                        rclass: CLASS_IN,
                        ttl: 120,
                        rdata: DnsRdata::A(self.answer_ip),
                    }]
                } else {
                    Vec::new()
                };
                DnsMessage::build_response_for(&q, rcode, answers)
                    .encode()
                    .map_err(|e| DnsUpstreamError::Protocol(e.to_string()))
            })
        }
    }

    let t1_calls = Arc::new(AtomicUsize::new(0));
    let t2_calls = Arc::new(AtomicUsize::new(0));
    let t1_rcode = Arc::new(std::sync::Mutex::new(ResponseCode::NoError));
    let t2_rcode = Arc::new(std::sync::Mutex::new(ResponseCode::NoError));
    let t1_fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let t2_fail = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let t1 = Arc::new(CountingUpstream {
        calls: Arc::clone(&t1_calls),
        answer_ip: Ipv4Addr::new(192, 0, 2, 11),
        rcode: Arc::clone(&t1_rcode),
        fail_transport: Arc::clone(&t1_fail),
    });
    let t2 = Arc::new(CountingUpstream {
        calls: Arc::clone(&t2_calls),
        answer_ip: Ipv4Addr::new(198, 51, 100, 22),
        rcode: Arc::clone(&t2_rcode),
        fail_transport: Arc::clone(&t2_fail),
    });

    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: false,
        tier1_upstream: Some(t1),
        tier2_upstream: Some(t2),
        ..DnsEngineConfig::default()
    });

    // 1. Second resolve_ips on DirectTier1 hits cache (exchange count stays 1).
    let ips1 = engine
        .resolve_ips("relay.example.com", DnsTier::DirectTier1)
        .await
        .expect("tier1 first resolve");
    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))]);
    assert_eq!(t1_calls.load(Ordering::SeqCst), 1);

    let ips2 = engine
        .resolve_ips("RELAY.EXAMPLE.COM.", DnsTier::DirectTier1)
        .await
        .expect("tier1 cached resolve");
    assert_eq!(ips2, ips1);
    assert_eq!(t1_calls.load(Ordering::SeqCst), 1);

    // 2. Strict tier partitioning: RuleTier2 for the same domain MUST NOT read DirectTier1 cache.
    let t2_ips = engine
        .resolve_ips("relay.example.com", DnsTier::RuleTier2)
        .await
        .expect("tier2 independent resolve");
    assert_eq!(t2_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))]);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);
    let t2_ips_cached = engine
        .resolve_ips("relay.example.com", DnsTier::RuleTier2)
        .await
        .expect("tier2 cached resolve");
    assert_eq!(t2_ips_cached, t2_ips);
    assert_eq!(t2_calls.load(Ordering::SeqCst), 1);

    // 3. flush_ephemeral_state invalidates cached upstream entries so next resolve hits upstream.
    let _ = engine.flush_ephemeral_state();
    let _ = engine
        .resolve_ips("relay.example.com", DnsTier::DirectTier1)
        .await
        .expect("tier1 post-flush resolve");
    assert_eq!(t1_calls.load(Ordering::SeqCst), 2);
    let _ = engine
        .resolve_ips("relay.example.com", DnsTier::RuleTier2)
        .await
        .expect("tier2 post-flush resolve");
    assert_eq!(t2_calls.load(Ordering::SeqCst), 2);

    // 4. Transport failures and SERVFAIL responses are never cached.
    *t1_rcode.lock().expect("rcode") = ResponseCode::ServFail;
    assert!(
        engine
            .resolve_ips("flaky.example.com", DnsTier::DirectTier1)
            .await
            .is_err()
    );
    assert_eq!(t1_calls.load(Ordering::SeqCst), 3);

    t1_fail.store(true, Ordering::SeqCst);
    assert!(
        engine
            .resolve_ips("flaky.example.com", DnsTier::DirectTier1)
            .await
            .is_err()
    );
    assert_eq!(t1_calls.load(Ordering::SeqCst), 4);

    // Once upstream recovers, the next query succeeds immediately without waiting on negative TTL.
    t1_fail.store(false, Ordering::SeqCst);
    *t1_rcode.lock().expect("rcode") = ResponseCode::NoError;
    let recovered = engine
        .resolve_ips("flaky.example.com", DnsTier::DirectTier1)
        .await
        .expect("recovered resolve");
    assert_eq!(recovered, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))]);
    assert_eq!(t1_calls.load(Ordering::SeqCst), 5);
}

#[test]
fn doq_sleep_clock_detection_thresholds() {
    use std::time::Instant;

    use crate::doq::{SleepClockReading, session_slept_through};

    let origin = Instant::now();
    let reading = |awake_secs: u64, slept_secs: u64| {
        let awake = Duration::from_secs(awake_secs);
        SleepClockReading::new(
            origin + awake,
            Some(awake + Duration::from_secs(slept_secs)),
        )
    };

    let start = reading(0, 0);
    // Pure awake silence never triggers the sleep rule (quinn's own idle timer handles it).
    assert!(!session_slept_through(start, reading(45, 0)));
    // Sleep below the 10 s keep-alive interval does not trigger even when total elapsed >= 30 s.
    assert!(!session_slept_through(start, reading(25, 9)));
    // Sleep >= 10 s does not trigger before total elapsed reaches the 30 s idle timeout.
    assert!(!session_slept_through(start, reading(19, 10)));
    // Exact boundary: 30 s total elapsed with 10 s slept closes the slept-through session.
    assert!(session_slept_through(start, reading(20, 10)));
    // Pure lid-closed sleep for 30 s (0 s awake) closes immediately on wake.
    assert!(session_slept_through(start, reading(0, 30)));

    // Missing second clock on either reading falls back to awake-only time (slept == 0).
    let no_sleep_clock = SleepClockReading::new(origin + Duration::from_secs(60), None);
    assert!(!session_slept_through(start, no_sleep_clock));
    assert!(!session_slept_through(no_sleep_clock, reading(60, 60)));

    // Monotonic clamp when the second clock lags behind awake delta.
    let lagging = SleepClockReading::new(origin + Duration::from_secs(40), Some(Duration::ZERO));
    assert_eq!(start.passed_until(lagging), Duration::from_secs(40));
    assert_eq!(start.slept_until(lagging), Duration::ZERO);
    assert!(!session_slept_through(start, lagging));
}

#[tokio::test]
async fn doq_reset_session_and_same_network_sleep_wake_rebind_sockets() {
    use std::sync::Mutex as StdMutex;
    use std::time::Instant;

    use crate::doq::SleepClockReading;

    let (server_cfg, client_tls) = generate_doq_tls("dns.example.com");
    let expected_ip = Ipv4Addr::new(198, 51, 100, 88);
    let (server_addr, _queries_seen, shutdown) =
        spawn_in_process_doq_server(server_cfg, expected_ip).await;

    let origin = Instant::now();
    let clock_state = Arc::new(StdMutex::new((Duration::ZERO, Duration::ZERO)));
    let clock_ref = Arc::clone(&clock_state);
    let mock_clock = Arc::new(move || {
        let (awake, slept) = *clock_ref.lock().expect("clock lock");
        SleepClockReading::new(origin + awake, Some(awake + slept))
    });

    let bind_calls = Arc::new(AtomicUsize::new(0));
    let bind_calls_ref = Arc::clone(&bind_calls);
    let binder: crate::UdpSocketBinder = Arc::new(move |addr| {
        bind_calls_ref.fetch_add(1, Ordering::SeqCst);
        std::net::UdpSocket::bind(addr)
    });

    let direct_doq =
        DoqClient::with_tls_config_direct(server_addr, "dns.example.com", client_tls.clone())
            .expect("build direct DoQ client")
            .with_timeout(Duration::from_secs(5))
            .with_udp_binder(binder)
            .with_clock(mock_clock);

    let make_query = |id: u16, name: &str| {
        DnsMessage::build_query(id, name, RecordType::A)
            .expect("build query")
            .encode()
            .expect("encode query")
    };

    // 1. First query opens a UDP socket; second query reuses the cached QUIC session.
    let r1 = DnsMessage::parse(
        &direct_doq
            .query(&make_query(0x1001, "one.example.com"))
            .await
            .expect("query 1"),
    )
    .expect("parse r1");
    assert_eq!(r1.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 1);

    let r2 = DnsMessage::parse(
        &direct_doq
            .query(&make_query(0x1002, "two.example.com"))
            .await
            .expect("query 2"),
    )
    .expect("parse r2");
    assert_eq!(r2.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 1);

    // 2. Explicit reset_session drops the cached session so the next query binds a fresh socket.
    direct_doq.reset_session().await;
    let r3 = DnsMessage::parse(
        &direct_doq
            .query(&make_query(0x1003, "three.example.com"))
            .await
            .expect("query 3"),
    )
    .expect("parse r3");
    assert_eq!(r3.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 2);

    // 3. Sub-threshold sleep (9 s sleep + 20 s awake = 29 s) reuses the live session and updates
    //    its last-activity timestamp.
    {
        let mut st = clock_state.lock().expect("clock lock");
        st.0 += Duration::from_secs(20);
        st.1 += Duration::from_secs(9);
    }
    let _ = direct_doq
        .query(&make_query(0x1004, "four.example.com"))
        .await
        .expect("query 4");
    assert_eq!(bind_calls.load(Ordering::SeqCst), 2);

    // 4. Same-network lid-closed sleep >= 30 s (with >= 10 s slept) closes and replaces the
    //    slept-through session before transmitting the next query.
    {
        let mut st = clock_state.lock().expect("clock lock");
        st.1 += Duration::from_secs(31);
    }
    let r5 = DnsMessage::parse(
        &direct_doq
            .query(&make_query(0x1005, "five.example.com"))
            .await
            .expect("query 5"),
    )
    .expect("parse r5");
    assert_eq!(r5.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 3);

    // 5. Proxied DoQ also re-dials its outer ProxyDatagram after DnsUpstream::notify_network_changed.
    let relay = Arc::new(MockUdpRelayDialer::new(server_addr));
    let proxied_doq = DoqClient::with_tls_config_proxied(
        relay.clone(),
        TargetAddr::from_domain("dns.example.com", server_addr.port()),
        "dns.example.com",
        client_tls,
    )
    .expect("build proxied DoQ client")
    .with_timeout(Duration::from_secs(5));

    let _ = proxied_doq
        .query(&make_query(0x2001, "proxied-1.example.com"))
        .await
        .expect("proxied query 1");
    let _ = proxied_doq
        .query(&make_query(0x2002, "proxied-2.example.com"))
        .await
        .expect("proxied query 2");
    assert_eq!(relay.dial_udp_calls.load(Ordering::SeqCst), 1);

    let upstream: &dyn DnsUpstream = &proxied_doq;
    upstream.notify_network_changed().await;

    let rp3 = DnsMessage::parse(
        &proxied_doq
            .query(&make_query(0x2003, "proxied-3.example.com"))
            .await
            .expect("proxied query 3"),
    )
    .expect("parse rp3");
    assert_eq!(rp3.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(relay.dial_udp_calls.load(Ordering::SeqCst), 2);

    let _ = shutdown.send(());
}

#[tokio::test]
async fn engine_notify_network_changed_resets_all_upstreams_and_preserves_fake_ip_and_valid_cache()
{
    struct RoamingMockUpstream {
        exchanges: AtomicUsize,
        network_changes: AtomicUsize,
        answer_v4: Ipv4Addr,
    }

    impl RoamingMockUpstream {
        fn new(answer_v4: Ipv4Addr) -> Arc<Self> {
            Arc::new(Self {
                exchanges: AtomicUsize::new(0),
                network_changes: AtomicUsize::new(0),
                answer_v4,
            })
        }
    }

    impl DnsUpstream for RoamingMockUpstream {
        fn exchange<'a>(
            &'a self,
            wire_query: &'a [u8],
        ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
            self.exchanges.fetch_add(1, Ordering::SeqCst);
            let raw = wire_query.to_vec();
            Box::pin(async move {
                let query = DnsMessage::parse(&raw)
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
                let answer = DnsRecord {
                    name: query.questions[0].name.clone(),
                    rtype: RecordType::A,
                    rclass: CLASS_IN,
                    ttl: 300,
                    rdata: DnsRdata::A(self.answer_v4),
                };
                DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![answer])
                    .encode()
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))
            })
        }

        fn notify_network_changed<'a>(&'a self) -> BoxFuture<'a, ()> {
            self.network_changes.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }

    let tier1 = RoamingMockUpstream::new(Ipv4Addr::new(192, 0, 2, 11));
    let tier2 = RoamingMockUpstream::new(Ipv4Addr::new(198, 51, 100, 22));
    let host_custom = RoamingMockUpstream::new(Ipv4Addr::new(203, 0, 113, 33));

    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: true,
        host_rules: vec![
            (
                "*.corp.example".into(),
                crate::HostRuleTarget::Upstream(host_custom.clone()),
            ),
            // Duplicate pointer to tier1 verifies deduplication during network-change fan-out.
            (
                "dup.example".into(),
                crate::HostRuleTarget::Upstream(tier1.clone()),
            ),
        ],
        tier1_upstream: Some(tier1.clone()),
        tier2_upstream: Some(tier2.clone()),
        ..DnsEngineConfig::default()
    });

    // Populate Fake-IP dual-stack mappings and positive Tier-1 / Tier-2 TTL cache entries.
    let fake_a = run_query(&engine, 501, "roaming.example.com", RecordType::A).await;
    let fake_aaaa = run_query(&engine, 502, "roaming.example.com", RecordType::Aaaa).await;
    let fake_v4 = fake_a.extract_ips()[0];
    let fake_v6 = fake_aaaa.extract_ips()[0];
    assert!(is_fake_ip(fake_v4));
    assert!(is_fake_ip(fake_v6));

    let t1_ips = engine
        .resolve_ips("cached-t1.example.com", DnsTier::DirectTier1)
        .await
        .expect("tier1 resolve");
    let t2_ips = engine
        .resolve_ips("cached-t2.example.com", DnsTier::RuleTier2)
        .await
        .expect("tier2 resolve");
    assert_eq!(tier1.exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(tier2.exchanges.load(Ordering::SeqCst), 1);

    // Roam network: every distinct upstream receives exactly one notification.
    engine.notify_network_changed().await;
    assert_eq!(tier1.network_changes.load(Ordering::SeqCst), 1);
    assert_eq!(tier2.network_changes.load(Ordering::SeqCst), 1);
    assert_eq!(host_custom.network_changes.load(Ordering::SeqCst), 1);

    // Fake-IP reverse mappings survive roaming untouched.
    assert_eq!(
        engine.lookup_fake_ip(fake_v4).as_deref(),
        Some("roaming.example.com")
    );
    assert_eq!(
        engine.lookup_fake_ip(fake_v6).as_deref(),
        Some("roaming.example.com")
    );

    // Still-valid positive upstream TTL cache entries survive roaming without redundant queries.
    assert_eq!(
        engine
            .resolve_ips("cached-t1.example.com", DnsTier::DirectTier1)
            .await
            .expect("cached tier1"),
        t1_ips
    );
    assert_eq!(
        engine
            .resolve_ips("cached-t2.example.com", DnsTier::RuleTier2)
            .await
            .expect("cached tier2"),
        t2_ips
    );
    assert_eq!(tier1.exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(tier2.exchanges.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn doq_blackholed_reused_session_evicts_and_recovers_within_probe_timeout() {
    use std::time::Instant;

    let (server_cfg, client_tls) = generate_doq_tls("dns.example.com");
    let expected_ip = Ipv4Addr::new(203, 0, 113, 77);
    let endpoint = Endpoint::server(
        server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind blackhole DoQ server");
    let server_addr = endpoint.local_addr().expect("server addr");
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_ref = Arc::clone(&conn_count);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let conn_idx = conn_count_ref.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        let mut stream_idx = 0usize;
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            stream_idx += 1;
                            let mut len_buf = [0u8; 2];
                            if recv.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let qlen = usize::from(u16::from_be_bytes(len_buf));
                            let mut qbuf = vec![0u8; qlen];
                            if recv.read_exact(&mut qbuf).await.is_err() {
                                break;
                            }
                            // Blackhole the second stream on connection #0 (simulating a silent
                            // NAT/sleep drop on a reused pooled session) while connection #1
                            // responds immediately.
                            if conn_idx == 0 && stream_idx >= 2 {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                break;
                            }
                            let query = DnsMessage::parse(&qbuf).expect("parse DoQ query");
                            let answer = DnsRecord {
                                name: query.questions[0].name.clone(),
                                rtype: RecordType::A,
                                rclass: CLASS_IN,
                                ttl: 30,
                                rdata: DnsRdata::A(expected_ip),
                            };
                            let resp = DnsMessage::build_response_for(
                                &query,
                                ResponseCode::NoError,
                                vec![answer],
                            )
                            .encode()
                            .expect("encode DoQ resp");
                            let rlen = u16::try_from(resp.len()).expect("u16");
                            let _ = send.write_all(&rlen.to_be_bytes()).await;
                            let _ = send.write_all(&resp).await;
                            let _ = send.finish();
                        }
                    });
                }
            }
        }
    });

    let client = DoqClient::with_tls_config_direct(server_addr, "dns.example.com", client_tls)
        .expect("build DoQ client")
        .with_timeout(Duration::from_secs(5));

    let make_query = |id: u16, name: &str| {
        DnsMessage::build_query(id, name, RecordType::A)
            .expect("build query")
            .encode()
            .expect("encode query")
    };

    // Query 1 establishes and caches connection #0.
    let r1 = DnsMessage::parse(
        &client
            .query(&make_query(0x4101, "prime.example.com"))
            .await
            .expect("initial query"),
    )
    .expect("parse r1");
    assert_eq!(r1.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(conn_count.load(Ordering::SeqCst), 1);

    // Query 2 hits the blackholed reused session: inner ~1.5 s probe timeout must evict conn #0
    // and transparently recover on fresh conn #1 well before the 5 s outer timeout.
    let start = Instant::now();
    let r2 = DnsMessage::parse(
        &client
            .query(&make_query(0x4102, "recover.example.com"))
            .await
            .expect("recovered query"),
    )
    .expect("parse r2");
    let elapsed = start.elapsed();
    assert_eq!(r2.extract_ips(), vec![IpAddr::V4(expected_ip)]);
    assert_eq!(conn_count.load(Ordering::SeqCst), 2);
    assert!(
        elapsed >= Duration::from_millis(1400) && elapsed < Duration::from_secs(4),
        "expected reused probe failover around 1.5 s, got {elapsed:?}"
    );

    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn dns_engine_singleflight_coalesces_concurrent_cold_domain_queries() {
    struct SlowCountingUpstream {
        a_calls: AtomicUsize,
        aaaa_calls: AtomicUsize,
        delay: Duration,
    }

    impl DnsUpstream for SlowCountingUpstream {
        fn exchange<'a>(
            &'a self,
            wire_query: &'a [u8],
        ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
            let raw = wire_query.to_vec();
            let delay = self.delay;
            Box::pin(async move {
                let query = DnsMessage::parse(&raw)
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
                let q = &query.questions[0];
                let rdata = match q.qtype {
                    RecordType::A => {
                        self.a_calls.fetch_add(1, Ordering::SeqCst);
                        DnsRdata::A(Ipv4Addr::new(198, 51, 100, 42))
                    }
                    RecordType::Aaaa => {
                        self.aaaa_calls.fetch_add(1, Ordering::SeqCst);
                        DnsRdata::Aaaa("2001:db8::42".parse().expect("v6"))
                    }
                    other => {
                        return Err(DnsUpstreamError::Protocol(format!(
                            "unexpected qtype {other:?}"
                        )));
                    }
                };
                tokio::time::sleep(delay).await;
                let answer = DnsRecord {
                    name: q.name.clone(),
                    rtype: q.qtype,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata,
                };
                DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![answer])
                    .encode()
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))
            })
        }
    }

    let upstream = Arc::new(SlowCountingUpstream {
        a_calls: AtomicUsize::new(0),
        aaaa_calls: AtomicUsize::new(0),
        delay: Duration::from_millis(80),
    });

    let engine = Arc::new(DnsEngine::new(DnsEngineConfig {
        ipv6: true,
        ipv6_vif: true,
        tier1_upstream: Some(upstream.clone()),
        ..DnsEngineConfig::default()
    }));

    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let eng = Arc::clone(&engine);
        handles.push(tokio::spawn(async move {
            eng.resolve_ips("cold-coalesce.example.com", DnsTier::DirectTier1)
                .await
        }));
    }

    for handle in handles {
        let ips = handle
            .await
            .expect("join resolve task")
            .expect("resolve succeeded");
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                IpAddr::V6("2001:db8::42".parse().expect("v6")),
            ]
        );
    }

    assert_eq!(
        upstream.a_calls.load(Ordering::SeqCst),
        1,
        "16 concurrent A queries on a cold domain must coalesce to 1 upstream call"
    );
    assert_eq!(
        upstream.aaaa_calls.load(Ordering::SeqCst),
        1,
        "16 concurrent AAAA queries on a cold domain must coalesce to 1 upstream call"
    );
}

#[test]
fn peek_by_domain_does_not_mutate_lru_or_allocate() {
    let pool = FakeIpPool::new(4);
    let a = pool.allocate("alpha.example.com");
    let b = pool.allocate("beta.example.com");
    assert_eq!(
        pool.lru_entries()
            .into_iter()
            .map(|(d, _)| d.to_string())
            .collect::<Vec<_>>(),
        vec!["beta.example.com", "alpha.example.com"]
    );

    assert_eq!(pool.peek_by_domain("alpha.example.com"), Some(a));
    assert_eq!(pool.peek_by_domain("ALPHA.EXAMPLE.COM."), Some(a));
    assert_eq!(pool.peek_by_domain("beta.example.com"), Some(b));
    assert_eq!(pool.peek_by_domain("missing.example.com"), None);
    assert_eq!(pool.len(), 2);
    // LRU order remains unchanged after peeking the older entry.
    assert_eq!(
        pool.lru_entries()
            .into_iter()
            .map(|(d, _)| d.to_string())
            .collect::<Vec<_>>(),
        vec!["beta.example.com", "alpha.example.com"]
    );
}

#[tokio::test]
async fn snapshot_upstream_cache_records_server_and_port53_always_real_ip() {
    struct LabeledUpstream {
        label: String,
        answer_v4: Ipv4Addr,
    }

    impl DnsUpstream for LabeledUpstream {
        fn exchange<'a>(
            &'a self,
            wire_query: &'a [u8],
        ) -> BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
            let answer_v4 = self.answer_v4;
            Box::pin(async move {
                let query = DnsMessage::parse(wire_query)
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
                let answer = DnsRecord {
                    name: query.questions[0].name.clone(),
                    rtype: RecordType::A,
                    rclass: CLASS_IN,
                    ttl: 120,
                    rdata: DnsRdata::A(answer_v4),
                };
                DnsMessage::build_response_for(&query, ResponseCode::NoError, vec![answer])
                    .encode()
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))
            })
        }

        fn server_label(&self) -> String {
            self.label.clone()
        }
    }

    let t1 = Arc::new(LabeledUpstream {
        label: "quic://192.0.2.53".to_owned(),
        answer_v4: Ipv4Addr::new(198, 51, 100, 10),
    });
    let t2 = Arc::new(LabeledUpstream {
        label: "quic://dns.example.net".to_owned(),
        answer_v4: Ipv4Addr::new(203, 0, 113, 20),
    });

    let engine = DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: false,
        always_real_ip: vec!["real.example.com".to_owned()],
        tier1_upstream: Some(t1),
        tier2_upstream: Some(t2),
        ..DnsEngineConfig::default()
    });

    // Port-53 always-real-ip query must populate upstream_cache with exact answering server.
    let real_resp = run_query(&engine, 701, "real.example.com", RecordType::A).await;
    assert_eq!(
        real_resp.extract_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]
    );

    // Tier-2 rule DNS lookup must record its own server label independently.
    let t2_ips = engine
        .resolve_ips("rule.example.com", DnsTier::RuleTier2)
        .await
        .expect("tier2 resolve");
    assert_eq!(t2_ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))]);

    // Non-A/AAAA Fake-IP query forwarded with strip_ip_records == true must never populate cache.
    let _txt_resp = run_query(&engine, 702, "fake-only.example.com", RecordType::Txt).await;

    let snap = engine.snapshot_upstream_cache();
    assert_eq!(snap.len(), 2);
    let real_rec = snap
        .iter()
        .find(|r| r.domain == "real.example.com")
        .expect("port-53 always-real-ip cached");
    assert_eq!(real_rec.tier, DnsTier::DirectTier1);
    assert_eq!(real_rec.server, "quic://192.0.2.53");
    assert_eq!(
        real_rec.ips,
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]
    );

    let rule_rec = snap
        .iter()
        .find(|r| r.domain == "rule.example.com")
        .expect("tier2 cached");
    assert_eq!(rule_rec.tier, DnsTier::RuleTier2);
    assert_eq!(rule_rec.server, "quic://dns.example.net");
    assert!(snap.iter().all(|r| r.domain != "fake-only.example.com"));
}
