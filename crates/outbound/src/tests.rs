//! Comprehensive unit, integration, differential oracle, and property tests for `velum-outbound`
//! (V001).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use proptest::prelude::*;
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use shadowsocks::config::{ServerConfig, ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::Context as SsContext;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::socks5::Address as SsAddress;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::{ProxyListener, ProxySocket};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use velum_core_types::{
    BoxFuture, DialError, DnsResolveError, DnsResolver, DnsTier, OutboundDialer, PacketBuf,
    TargetAddr, TargetHost,
};
use volto::client::{
    BasicCredentials, InProcessConfig, InProcessDatapath, InProcessReload, InProcessTls,
};
use volto::config::Config as VoltoConfig;
use volto::quic::{Server as VoltoServer, Stopped as VoltoStopped};
use volto::shutdown::Trigger as VoltoTrigger;
use zeroize::Zeroizing;

use crate::chain::{
    ChainError, ChainProtocol, ChainWarning, OutboundRegistry, ProxyChainSpec,
    validate_and_plan_chains,
};
use crate::direct::{DirectOutbound, InterfaceIndexProvider, RejectOutbound, order_ips_by_pref};
use crate::masque::{
    BAUTA_FEC_TRAILER_OVERHEAD, BautaConfig, BautaOutbound, MasqueCarrierConfig, MasqueConfig,
    MasqueOutbound, QUIC_H3_UDP_OVERHEAD, VelumRouteResolver, build_pinned_tls,
    map_tcp_connect_error, parse_obfuscation_key, parse_sha256_fingerprint,
};
use crate::shadowsocks::addr::{decode_target_addr, encode_target_addr};
use crate::shadowsocks::crypto::{hchacha20, increment_le_nonce, unix_timestamp_secs};
use crate::shadowsocks::tcp::validate_ss2022_tcp_response_header;
use crate::shadowsocks::udp::{
    AntiReplayWindow, MAX_TRACKED_SERVER_SESSIONS, SessionReplayTracker,
};
use crate::shadowsocks::{ShadowsocksConfig, ShadowsocksOutbound, udp_mtu_overhead};
use crate::{IpVersionPref, OutboundError, ShadowsocksCipher, TcpConnectError};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Deterministic mock [`DnsResolver`] recording queried tiers and call counts.
struct MockDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
    tier1_calls: AtomicUsize,
    tier2_calls: AtomicUsize,
}

impl MockDnsResolver {
    fn new(entries: impl IntoIterator<Item = (&'static str, Vec<IpAddr>)>) -> Arc<Self> {
        let records = entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        Arc::new(Self {
            records,
            tier1_calls: AtomicUsize::new(0),
            tier2_calls: AtomicUsize::new(0),
        })
    }
}

impl DnsResolver for MockDnsResolver {
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>> {
        match tier {
            DnsTier::DirectTier1 => {
                self.tier1_calls.fetch_add(1, Ordering::SeqCst);
            }
            DnsTier::RuleTier2 => {
                self.tier2_calls.fetch_add(1, Ordering::SeqCst);
            }
        }
        let result = self
            .records
            .get(domain)
            .cloned()
            .ok_or(DnsResolveError::Empty);
        Box::pin(std::future::ready(result))
    }

    fn lookup_fake_ip(&self, _ip: IpAddr) -> Option<Arc<str>> {
        None
    }
}

/// Spawns a loopback TCP echo server returning its bound address and abort-on-drop handle.
async fn spawn_tcp_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp echo listener");
    let addr = listener.local_addr().expect("tcp echo local_addr");
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        let _ = sock.shutdown().await;
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

/// Spawns a loopback UDP echo server returning its bound address and abort-on-drop handle.
async fn spawn_udp_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp echo socket");
    let addr = sock.local_addr().expect("udp echo local_addr");
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, task)
}

/// RAII temporary directory removed automatically on drop for in-process `volto` server configs.
struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("velum-outbound-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Running loopback `volto` MASQUE/`bauta` server for end-to-end tests.
struct LocalVoltoServer {
    addr: SocketAddr,
    cert_der: rustls_pki_types::CertificateDer<'static>,
    fingerprint_hex: String,
    trigger: VoltoTrigger,
    task: Option<JoinHandle<VoltoStopped>>,
    _dir: TempTestDir,
}

impl LocalVoltoServer {
    async fn start(extra_toml: &str) -> Self {
        let dir = TempTestDir::new("volto");
        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("generate self-signed loopback cert");
        let cert_path = dir.path.join("cert.pem");
        let key_path = dir.path.join("key.pem");
        std::fs::write(&cert_path, issued.cert.pem()).expect("write cert pem");
        std::fs::write(&key_path, issued.signing_key.serialize_pem()).expect("write key pem");

        let cert_der = issued.cert.der().clone();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert_der.as_ref());
        let fingerprint_hex: String = digest
            .as_ref()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");

        let toml_text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ncert = {:?}\nkey = {:?}\nsession_auth = true\n\
             {extra_toml}\n\
             [security]\nallow_private_networks = true\n",
            cert_path.display().to_string(),
            key_path.display().to_string(),
        );
        let config_path = dir.path.join("config.toml");
        std::fs::write(&config_path, toml_text).expect("write volto config");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod volto config");
        }

        let cfg = VoltoConfig::load(&config_path).expect("load volto server config");
        let server = VoltoServer::bind(Arc::new(cfg)).expect("bind volto server");
        let addr = server.local_addr().expect("volto local_addr");
        let trigger = server.shutdown_trigger();
        let task = tokio::spawn(async move { server.run().await });

        Self {
            addr,
            cert_der,
            fingerprint_hex,
            trigger,
            task: Some(task),
            _dir: dir,
        }
    }

    fn custom_rustls_client_config(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(self.cert_der.clone())
            .expect("add loopback test CA");
        let provider = Arc::new(rustls_aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        Arc::new(cfg)
    }

    async fn stop(mut self) {
        self.trigger.fire();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(TEST_TIMEOUT, task).await;
        }
    }
}

impl Drop for LocalVoltoServer {
    fn drop(&mut self) {
        self.trigger.fire();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Converts a Velum cipher into the official `shadowsocks` oracle [`CipherKind`].
fn to_oracle_cipher(cipher: ShadowsocksCipher) -> CipherKind {
    match cipher {
        ShadowsocksCipher::Aes128Gcm => CipherKind::AES_128_GCM,
        ShadowsocksCipher::Aes256Gcm => CipherKind::AES_256_GCM,
        ShadowsocksCipher::ChaCha20IetfPoly1305 => CipherKind::CHACHA20_POLY1305,
        ShadowsocksCipher::Blake3_2022Aes128Gcm => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
        ShadowsocksCipher::Blake3_2022Aes256Gcm => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        ShadowsocksCipher::Blake3_2022ChaCha20Poly1305 => {
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        }
    }
}

/// Generates a valid password string for the requested cipher (plain text for classical AEAD,
/// Base64 PSK for SS-2022).
fn test_password_for_cipher(cipher: ShadowsocksCipher, seed: u8) -> String {
    if !cipher.is_2022() {
        return format!("velum-oracle-pass-{seed}");
    }
    let key: Vec<u8> = (0..cipher.key_len())
        .map(|i| seed.wrapping_add(u8::try_from(i).expect("key len <= 32")))
        .collect();
    BASE64_STANDARD.encode(key)
}

/// Spawns an official `shadowsocks` 1.25 loopback TCP + UDP server supporting all 6 ciphers and
/// optional EIH multi-user authentication.
async fn spawn_oracle_ss_server(
    cipher: ShadowsocksCipher,
    server_password: &str,
    eih_users: Vec<(&str, Vec<u8>)>,
) -> (SocketAddr, SocketAddr, Vec<JoinHandle<()>>) {
    let kind = to_oracle_cipher(cipher);
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    let mut svr_cfg =
        ServerConfig::new(bind, server_password, kind).expect("build oracle ServerConfig");
    if !eih_users.is_empty() {
        let mut manager = ServerUserManager::new();
        for (name, key) in eih_users {
            manager.add_user(ServerUser::new(name, key));
        }
        svr_cfg.set_user_manager(manager);
    }

    let ctx_tcp = SsContext::new_shared(ServerType::Server);
    let listener = ProxyListener::bind(ctx_tcp, &svr_cfg)
        .await
        .expect("bind oracle SS TCP listener");
    let tcp_addr = listener.local_addr().expect("oracle TCP addr");

    let tcp_task = tokio::spawn(async move {
        while let Ok((mut client_stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(target_addr) = client_stream.handshake().await else {
                    return;
                };
                let remote_sa = match target_addr {
                    SsAddress::SocketAddress(sa) => sa,
                    SsAddress::DomainNameAddress(_, _) => return,
                };
                let Ok(mut remote) = TcpStream::connect(remote_sa).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut remote).await;
            });
        }
    });

    let ctx_udp = SsContext::new_shared(ServerType::Server);
    let proxy_sock = ProxySocket::bind(ctx_udp, &svr_cfg)
        .await
        .expect("bind oracle SS UDP socket");
    let udp_addr = proxy_sock.local_addr().expect("oracle UDP addr");

    let udp_task = tokio::spawn(async move {
        let target_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind oracle relay target udp");
        let mut buf = vec![0u8; 65_535];
        let mut reply_buf = vec![0u8; 65_535];
        let mut server_pkt_id = 0u64;
        let server_session_id = 0x55AA_1234_5678_90EFu64;
        while let Ok((n, client_peer, target_addr, _raw_len, ctrl)) =
            proxy_sock.recv_from_with_ctrl(&mut buf).await
        {
            let remote_sa = match &target_addr {
                SsAddress::SocketAddress(sa) => *sa,
                SsAddress::DomainNameAddress(_, _) => continue,
            };
            if target_sock.send_to(&buf[..n], remote_sa).await.is_err() {
                continue;
            }
            if let Ok((rn, src_sa)) = target_sock.recv_from(&mut reply_buf).await {
                let resp_addr = SsAddress::SocketAddress(src_sa);
                if let Some(mut c) = ctrl {
                    c.server_session_id = server_session_id;
                    c.packet_id = server_pkt_id;
                    server_pkt_id = server_pkt_id.wrapping_add(1);
                    let _ = proxy_sock
                        .send_to_with_ctrl(client_peer, &resp_addr, &c, &reply_buf[..rn])
                        .await;
                } else {
                    let empty = UdpSocketControlData::default();
                    let _ = proxy_sock
                        .send_to_with_ctrl(client_peer, &resp_addr, &empty, &reply_buf[..rn])
                        .await;
                }
            }
        }
    });

    (tcp_addr, udp_addr, vec![tcp_task, udp_task])
}

#[test]
fn volto_tcp_connect_errors_stay_failover_safe() {
    assert!(map_tcp_connect_error(TcpConnectError::Unreachable).is_failover_safe());
    assert!(map_tcp_connect_error(TcpConnectError::Refused(502)).is_failover_safe());
    assert!(
        map_tcp_connect_error(TcpConnectError::PreConnectStream("reset".into())).is_failover_safe()
    );
}

#[test]
fn ip_version_pref_orders_and_filters_candidates() {
    let v4_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let v4_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let v6_a = IpAddr::V6("2001:db8::1".parse().expect("v6"));
    let v6_b = IpAddr::V6("2001:db8::2".parse().expect("v6"));
    let mixed = vec![v6_a, v4_a, v6_b, v4_b];

    assert_eq!(order_ips_by_pref(mixed.clone(), IpVersionPref::Dual), mixed);
    assert_eq!(
        order_ips_by_pref(mixed.clone(), IpVersionPref::V4Only),
        vec![v4_a, v4_b]
    );
    assert_eq!(
        order_ips_by_pref(mixed.clone(), IpVersionPref::V6Only),
        vec![v6_a, v6_b]
    );
    assert_eq!(
        order_ips_by_pref(mixed.clone(), IpVersionPref::PreferV4),
        vec![v4_a, v4_b, v6_a, v6_b]
    );
    assert_eq!(
        order_ips_by_pref(mixed, IpVersionPref::PreferV6),
        vec![v6_a, v6_b, v4_a, v4_b]
    );
}

#[tokio::test]
async fn reject_outbound_refuses_tcp_and_udp_with_403() {
    let reject = RejectOutbound::default();
    let target = TargetAddr::from_domain("example.com", 443);

    match reject.dial_tcp(&target, b"hello").await {
        Err(DialError::Refused(403)) => {}
        Ok(_) => panic!("reject TCP must fail"),
        Err(other) => panic!("unexpected TCP reject error: {other:?}"),
    }

    match reject.dial_udp(&target).await {
        Err(DialError::Refused(403)) => {}
        Ok(_) => panic!("reject UDP must fail"),
        Err(other) => panic!("unexpected UDP reject error: {other:?}"),
    }
}

#[tokio::test]
async fn direct_outbound_uses_tier1_dns_relays_tcp_and_caches_udp() {
    let (tcp_addr, tcp_task) = spawn_tcp_echo_server().await;
    let (udp_addr, udp_task) = spawn_udp_echo_server().await;

    let dns = MockDnsResolver::new([(
        "example.com",
        vec![
            IpAddr::V6("2001:db8::99".parse().expect("doc v6")),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    )]);

    let direct = DirectOutbound::new("DIRECT", Some(dns.clone()), IpVersionPref::V4Only, None);

    // TCP with non-empty early payload over domain name.
    let target_tcp = TargetAddr::from_domain("example.com", tcp_addr.port());
    let mut stream = direct
        .dial_tcp(&target_tcp, b"EARLY-DIRECT:")
        .await
        .expect("direct TCP connect");
    stream.write_all(b"BODY").await.expect("write direct body");
    stream.shutdown().await.expect("shutdown direct tcp");
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .await
        .expect("read direct tcp");
    assert_eq!(reply, b"EARLY-DIRECT:BODY");
    assert_eq!(dns.tier1_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dns.tier2_calls.load(Ordering::SeqCst), 0);

    // Full-cone UDP over domain name with bounded per-association DNS cache.
    let target_udp = TargetAddr::from_domain("example.com", udp_addr.port());
    let dg = direct.dial_udp(&target_udp).await.expect("direct UDP dial");
    assert_eq!(dg.mtu_overhead(), 0);
    for seq in 0u8..3 {
        let msg = format!("udp-msg-{seq}");
        dg.send(&target_udp, PacketBuf::from_payload(msg.as_bytes()))
            .await
            .expect("direct UDP send");
        let (src, pkt) = tokio::time::timeout(TEST_TIMEOUT, dg.recv())
            .await
            .expect("udp recv timeout")
            .expect("udp recv");
        assert_eq!(src, TargetAddr::from_socket_addr(udp_addr));
        assert_eq!(pkt.payload(), msg.as_bytes());
    }
    // 1 TCP lookup + 1 cached UDP lookup across 3 sends; zero Tier-2 lookups.
    assert_eq!(dns.tier1_calls.load(Ordering::SeqCst), 2);
    assert_eq!(dns.tier2_calls.load(Ordering::SeqCst), 0);

    // Unreachable port maps to failover-safe PreConnect.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);
    let err = match direct
        .dial_tcp(&TargetAddr::from_socket_addr(dead_addr), b"")
        .await
    {
        Ok(_) => panic!("closed port must fail"),
        Err(err) => err,
    };
    assert!(err.is_failover_safe(), "expected PreConnect, got {err:?}");

    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn velum_route_resolver_attaches_physical_interface_for_ip_literals() {
    let iface = NonZeroU32::new(7).expect("non-zero");
    let provider: InterfaceIndexProvider = Arc::new(move || Some(iface));
    let resolver = VelumRouteResolver::new(
        TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        443,
        None,
        IpVersionPref::Dual,
        Some(provider),
    );
    let route = resolver.resolve_route().await.expect("resolve IP literal");
    assert_eq!(
        route.remote,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 443)
    );
    assert_eq!(route.interface, Some(iface));
}

#[test]
fn hchacha20_matches_ietf_draft_test_vector() {
    // draft-irtf-cfrg-xchacha section 2.2.1 official test vector.
    let key: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce: [u8; 16] = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59,
        0x27,
    ];
    let expected: [u8; 32] = [
        0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d,
        0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3,
        0xec, 0xdc,
    ];
    assert_eq!(hchacha20(&key, &nonce), expected);
}

#[test]
fn ss2022_tcp_response_header_rejects_bad_type_skew_and_salt_mismatch() {
    let salt = [0xABu8; 16];
    let now = unix_timestamp_secs();

    let build = |ty: u8, ts: u64, echoed: &[u8; 16], len: u16| -> Vec<u8> {
        let mut out = Vec::with_capacity(27);
        out.push(ty);
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(echoed);
        out.extend_from_slice(&len.to_be_bytes());
        out
    };

    assert_eq!(
        validate_ss2022_tcp_response_header(&build(1, now, &salt, 512), &salt, now)
            .expect("valid header"),
        512
    );
    assert!(validate_ss2022_tcp_response_header(&build(0, now, &salt, 10), &salt, now).is_err());
    assert!(
        validate_ss2022_tcp_response_header(&build(1, now + 31, &salt, 10), &salt, now).is_err()
    );
    assert!(
        validate_ss2022_tcp_response_header(&build(1, now - 31, &salt, 10), &salt, now).is_err()
    );
    let mut bad_salt = salt;
    bad_salt[7] ^= 0x01;
    assert!(
        validate_ss2022_tcp_response_header(&build(1, now, &bad_salt, 10), &salt, now).is_err()
    );
}

#[tokio::test]
async fn shadowsocks_differential_oracle_all_six_ciphers_tcp_and_udp() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;
    let direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
        "DIRECT",
        None,
        IpVersionPref::V4Only,
        None,
    ));

    let all_ciphers = [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Aes256Gcm,
        ShadowsocksCipher::ChaCha20IetfPoly1305,
        ShadowsocksCipher::Blake3_2022Aes128Gcm,
        ShadowsocksCipher::Blake3_2022Aes256Gcm,
        ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
    ];

    for (idx, cipher) in all_ciphers.into_iter().enumerate() {
        let seed = 0x10u8 + u8::try_from(idx).expect("6 ciphers");
        let password = test_password_for_cipher(cipher, seed);
        let (ss_tcp_addr, ss_udp_addr, tasks) =
            spawn_oracle_ss_server(cipher, &password, Vec::new()).await;

        let tcp_outbound = ShadowsocksOutbound::new(ShadowsocksConfig {
            name: format!("ss-tcp-{}", cipher.as_str()),
            host: TargetHost::from_ip(ss_tcp_addr.ip()),
            port: ss_tcp_addr.port(),
            cipher,
            password: Zeroizing::new(password.clone()),
            udp_relay: true,
            eih: Vec::new(),
            carrier: direct.clone(),
        })
        .expect("build SS TCP outbound");

        // 1. TCP with non-empty early payload + multi-chunk (> 20 KiB) bulk stream.
        let target_tcp = TargetAddr::from_socket_addr(tcp_echo_addr);
        let early = b"SS-EARLY-CLIENT-HELLO:";
        let body = vec![0x3Cu8.wrapping_add(seed); 24 * 1024];
        let mut stream =
            tokio::time::timeout(TEST_TIMEOUT, tcp_outbound.dial_tcp(&target_tcp, early))
                .await
                .expect("ss dial_tcp timeout")
                .expect("ss dial_tcp ok");
        stream.write_all(&body).await.expect("write bulk");
        stream.shutdown().await.expect("shutdown tcp");
        let mut echoed = Vec::new();
        tokio::time::timeout(TEST_TIMEOUT, stream.read_to_end(&mut echoed))
            .await
            .expect("read_to_end timeout")
            .expect("read_to_end ok");
        let mut expected = Vec::with_capacity(early.len() + body.len());
        expected.extend_from_slice(early);
        expected.extend_from_slice(&body);
        assert_eq!(echoed, expected, "TCP early+bulk mismatch on {cipher:?}");

        // 2. TCP with empty early payload (validates SIP022 mandatory non-zero padding).
        let mut empty_early_stream =
            tokio::time::timeout(TEST_TIMEOUT, tcp_outbound.dial_tcp(&target_tcp, b""))
                .await
                .expect("empty-early dial timeout")
                .expect("empty-early dial ok");
        empty_early_stream
            .write_all(b"post-handshake-payload")
            .await
            .expect("write post-handshake");
        empty_early_stream.shutdown().await.expect("shutdown");
        let mut small_echo = Vec::new();
        tokio::time::timeout(
            TEST_TIMEOUT,
            empty_early_stream.read_to_end(&mut small_echo),
        )
        .await
        .expect("empty-early read timeout")
        .expect("empty-early read ok");
        assert_eq!(
            small_echo, b"post-handshake-payload",
            "TCP empty-early mismatch on {cipher:?}"
        );

        // 3. Full-cone UDP across multiple datagrams.
        let udp_outbound = ShadowsocksOutbound::new(ShadowsocksConfig {
            name: format!("ss-udp-{}", cipher.as_str()),
            host: TargetHost::from_ip(ss_udp_addr.ip()),
            port: ss_udp_addr.port(),
            cipher,
            password: Zeroizing::new(password),
            udp_relay: true,
            eih: Vec::new(),
            carrier: direct.clone(),
        })
        .expect("build SS UDP outbound");

        let target_udp = TargetAddr::from_socket_addr(udp_echo_addr);
        let dg = udp_outbound
            .dial_udp(&target_udp)
            .await
            .expect("ss dial_udp ok");
        assert_eq!(dg.mtu_overhead(), udp_mtu_overhead(cipher, 0));

        for seq in 0u8..5 {
            let msg = format!("ss-udp-{}-{seq}", cipher.as_str());
            dg.send(&target_udp, PacketBuf::from_payload(msg.as_bytes()))
                .await
                .expect("ss udp send");
            let (src, pkt) = tokio::time::timeout(TEST_TIMEOUT, dg.recv())
                .await
                .expect("ss udp recv timeout")
                .expect("ss udp recv");
            assert_eq!(src, target_udp, "UDP src mismatch on {cipher:?}");
            assert_eq!(
                pkt.payload(),
                msg.as_bytes(),
                "UDP payload mismatch on {cipher:?}"
            );
        }

        for t in tasks {
            t.abort();
        }
    }

    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn shadowsocks_2022_eih_differential_oracle_tcp_and_udp() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;
    let direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
        "DIRECT",
        None,
        IpVersionPref::V4Only,
        None,
    ));

    for cipher in [
        ShadowsocksCipher::Blake3_2022Aes128Gcm,
        ShadowsocksCipher::Blake3_2022Aes256Gcm,
    ] {
        let key_len = cipher.key_len();
        let ipsk_raw: Vec<u8> = (0..key_len)
            .map(|i| 0xA0u8 + u8::try_from(i).expect("<= 32"))
            .collect();
        let upsk_raw: Vec<u8> = (0..key_len)
            .map(|i| 0x50u8 + u8::try_from(i).expect("<= 32"))
            .collect();
        let ipsk_b64 = BASE64_STANDARD.encode(&ipsk_raw);
        let upsk_b64 = BASE64_STANDARD.encode(&upsk_raw);

        let (ss_tcp_addr, ss_udp_addr, tasks) =
            spawn_oracle_ss_server(cipher, &ipsk_b64, vec![("alice", upsk_raw.clone())]).await;

        let tcp_outbound = ShadowsocksOutbound::new(ShadowsocksConfig {
            name: format!("ss-eih-tcp-{}", cipher.as_str()),
            host: TargetHost::from_ip(ss_tcp_addr.ip()),
            port: ss_tcp_addr.port(),
            cipher,
            password: Zeroizing::new(upsk_b64.clone()),
            udp_relay: true,
            eih: vec![Zeroizing::new(ipsk_b64.clone())],
            carrier: direct.clone(),
        })
        .expect("build EIH TCP outbound");

        let target_tcp = TargetAddr::from_socket_addr(tcp_echo_addr);
        let mut stream = tokio::time::timeout(
            TEST_TIMEOUT,
            tcp_outbound.dial_tcp(&target_tcp, b"EIH-EARLY-"),
        )
        .await
        .expect("eih tcp dial timeout")
        .expect("eih tcp dial ok");
        stream.write_all(b"TAIL").await.expect("write eih tail");
        stream.shutdown().await.expect("shutdown eih");
        let mut echoed = Vec::new();
        tokio::time::timeout(TEST_TIMEOUT, stream.read_to_end(&mut echoed))
            .await
            .expect("eih tcp read timeout")
            .expect("eih tcp read ok");
        assert_eq!(echoed, b"EIH-EARLY-TAIL");

        let udp_outbound = ShadowsocksOutbound::new(ShadowsocksConfig {
            name: format!("ss-eih-udp-{}", cipher.as_str()),
            host: TargetHost::from_ip(ss_udp_addr.ip()),
            port: ss_udp_addr.port(),
            cipher,
            password: Zeroizing::new(format!("{ipsk_b64}:{upsk_b64}")),
            udp_relay: true,
            eih: Vec::new(),
            carrier: direct.clone(),
        })
        .expect("build EIH UDP outbound");
        assert_eq!(udp_outbound.eih_count(), 1);

        let target_udp = TargetAddr::from_socket_addr(udp_echo_addr);
        let dg = udp_outbound
            .dial_udp(&target_udp)
            .await
            .expect("eih udp dial ok");
        assert_eq!(dg.mtu_overhead(), udp_mtu_overhead(cipher, 1));
        dg.send(&target_udp, PacketBuf::from_payload(b"eih-udp-ping"))
            .await
            .expect("eih udp send");
        let (src, pkt) = tokio::time::timeout(TEST_TIMEOUT, dg.recv())
            .await
            .expect("eih udp recv timeout")
            .expect("eih udp recv");
        assert_eq!(src, target_udp);
        assert_eq!(pkt.payload(), b"eih-udp-ping");

        for t in tasks {
            t.abort();
        }
    }

    // EIH must be rejected on non-AES-2022 ciphers.
    let bad_eih = ShadowsocksOutbound::new(ShadowsocksConfig {
        name: "bad-eih".into(),
        host: TargetHost::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        port: 8388,
        cipher: ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
        password: Zeroizing::new(test_password_for_cipher(
            ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
            1,
        )),
        udp_relay: true,
        eih: vec![Zeroizing::new(test_password_for_cipher(
            ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
            2,
        ))],
        carrier: direct,
    });
    assert!(matches!(bad_eih, Err(OutboundError::UnsupportedEihCipher)));

    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[tokio::test]
async fn shadowsocks_udp_disabled_rejects_and_chained_ss_relays() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
        "DIRECT",
        None,
        IpVersionPref::V4Only,
        None,
    ));

    let p1 = test_password_for_cipher(ShadowsocksCipher::Blake3_2022Aes128Gcm, 0x21);
    let p2 = test_password_for_cipher(ShadowsocksCipher::ChaCha20IetfPoly1305, 0x42);
    let (hop1_tcp, _, tasks1) =
        spawn_oracle_ss_server(ShadowsocksCipher::Blake3_2022Aes128Gcm, &p1, Vec::new()).await;
    let (hop2_tcp, _, tasks2) =
        spawn_oracle_ss_server(ShadowsocksCipher::ChaCha20IetfPoly1305, &p2, Vec::new()).await;

    let hop1 = Arc::new(
        ShadowsocksOutbound::new(ShadowsocksConfig {
            name: "Relay1".into(),
            host: TargetHost::from_ip(hop1_tcp.ip()),
            port: hop1_tcp.port(),
            cipher: ShadowsocksCipher::Blake3_2022Aes128Gcm,
            password: Zeroizing::new(p1),
            udp_relay: false,
            eih: Vec::new(),
            carrier: direct,
        })
        .expect("hop1"),
    );

    // udp-relay = false must fail closed with Refused(403).
    match hop1
        .dial_udp(&TargetAddr::from_socket_addr(tcp_echo_addr))
        .await
    {
        Err(DialError::Refused(403)) => {}
        Ok(_) => panic!("udp_relay=false must refuse UDP"),
        Err(other) => panic!("unexpected error: {other:?}"),
    }

    // Chain hop2 over hop1 for TCP.
    let hop2 = ShadowsocksOutbound::new(ShadowsocksConfig {
        name: "Exit2".into(),
        host: TargetHost::from_ip(hop2_tcp.ip()),
        port: hop2_tcp.port(),
        cipher: ShadowsocksCipher::ChaCha20IetfPoly1305,
        password: Zeroizing::new(p2),
        udp_relay: false,
        eih: Vec::new(),
        carrier: hop1,
    })
    .expect("hop2");

    let mut stream = tokio::time::timeout(
        TEST_TIMEOUT,
        hop2.dial_tcp(
            &TargetAddr::from_socket_addr(tcp_echo_addr),
            b"chained-ss-ok",
        ),
    )
    .await
    .expect("chained ss dial timeout")
    .expect("chained ss dial ok");
    stream.shutdown().await.expect("shutdown");
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.expect("read");
    assert_eq!(echoed, b"chained-ss-ok");

    for t in tasks1.into_iter().chain(tasks2) {
        t.abort();
    }
    tcp_echo_task.abort();
}

#[tokio::test]
async fn bauta_pinned_and_masque_webpki_and_chained_transport_end_to_end() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;

    let server = LocalVoltoServer::start(
        "[auth]\nusers = [{ username = \"velum\", password = \"secret-pass\" }]\n\
         [limits]\nanswer_before_connect = false\n",
    )
    .await;

    // 1. Pinned BautaOutbound: wrong credentials -> Refused(407), then hot-reload in place.
    let mut bauta_cfg = BautaConfig {
        name: "test-bauta".into(),
        host: TargetHost::from_ip(server.addr.ip()),
        port: server.addr.port(),
        sni: "localhost".into(),
        username: Some("velum".into()),
        password: Some(Zeroizing::new("wrong-pass".into())),
        server_cert_fingerprint_sha256: Some(server.fingerprint_hex.clone()),
        ml_dsa_cert_fingerprint_sha256: None,
        ml_dsa_algorithm: None,
        ech_config: None,
        obfuscation_key: None,
        fec: None,
        initial_rtt: InProcessConfig::default_initial_rtt(),
        carrier: MasqueCarrierConfig::Direct {
            datapath: InProcessDatapath::Socket,
            dns: None,
            ip_version: IpVersionPref::V4Only,
            interface_provider: None,
            destination_interface_resolver: None,
        },
    };
    let bauta = BautaOutbound::from_config(bauta_cfg.clone())
        .await
        .expect("build pinned BautaOutbound");
    assert_eq!(bauta.mtu_overhead(), QUIC_H3_UDP_OVERHEAD);

    let err = match tokio::time::timeout(
        TEST_TIMEOUT,
        bauta.dial_tcp(&TargetAddr::from_socket_addr(tcp_echo_addr), b"early"),
    )
    .await
    .expect("407 timeout")
    {
        Ok(_) => panic!("wrong password must be refused"),
        Err(err) => err,
    };
    assert!(matches!(err, DialError::Refused(407)), "got {err:?}");

    // Startup-only change (`port`) must be rejected by in-place reload (`Round-2 Audit [L1]`).
    let mut port_changed = bauta_cfg.clone();
    port_changed.port = server.addr.port().wrapping_add(1).max(1);
    assert!(!bauta.can_reload_in_place(&port_changed));
    assert!(matches!(
        bauta.reload_from_config(&port_changed),
        Err(OutboundError::RestartRequired(_))
    ));

    // Hot-reload credentials in place.
    bauta_cfg.password = Some(Zeroizing::new("secret-pass".into()));
    assert!(bauta.can_reload_in_place(&bauta_cfg));
    bauta
        .reload_from_config(&bauta_cfg)
        .expect("in-place credential reload");

    let mut bauta_tcp = tokio::time::timeout(
        TEST_TIMEOUT,
        bauta.dial_tcp(
            &TargetAddr::from_socket_addr(tcp_echo_addr),
            b"BAUTA-EARLY-",
        ),
    )
    .await
    .expect("bauta tcp timeout")
    .expect("bauta tcp ok");
    bauta_tcp.write_all(b"DATA").await.expect("write");
    bauta_tcp.shutdown().await.expect("shutdown");
    let mut got = Vec::new();
    bauta_tcp.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"BAUTA-EARLY-DATA");

    let target_udp = TargetAddr::from_socket_addr(udp_echo_addr);
    let bauta_udp = bauta.dial_udp(&target_udp).await.expect("bauta udp");
    assert_eq!(bauta_udp.mtu_overhead(), QUIC_H3_UDP_OVERHEAD);
    bauta_udp
        .send(&target_udp, PacketBuf::from_payload(b"bauta-udp-ping"))
        .await
        .expect("bauta udp send");
    let (src, pkt) = tokio::time::timeout(TEST_TIMEOUT, bauta_udp.recv())
        .await
        .expect("bauta udp recv timeout")
        .expect("bauta udp recv");
    assert_eq!(src, target_udp);
    assert_eq!(pkt.payload(), b"bauta-udp-ping");
    drop(bauta_udp);
    bauta.close();

    // 2. Standard public-CA WebPKI MasqueOutbound (`session_auth = false`, custom rcgen root CA).
    let masque = MasqueOutbound::from_config(MasqueConfig {
        name: "test-webpki-masque".into(),
        host: TargetHost::from_ip(server.addr.ip()),
        port: server.addr.port(),
        sni: "localhost".into(),
        username: Some("velum".into()),
        password: Some(Zeroizing::new("secret-pass".into())),
        server_cert_fingerprint_sha256: None,
        ml_dsa_cert_fingerprint_sha256: None,
        ml_dsa_algorithm: None,
        ech_config: None,
        custom_tls: Some(server.custom_rustls_client_config()),
        initial_rtt: InProcessConfig::default_initial_rtt(),
        carrier: MasqueCarrierConfig::Direct {
            datapath: InProcessDatapath::Socket,
            dns: None,
            ip_version: IpVersionPref::V4Only,
            interface_provider: None,
            destination_interface_resolver: None,
        },
    })
    .await
    .expect("build WebPKI MasqueOutbound");

    let mut masque_tcp = tokio::time::timeout(
        TEST_TIMEOUT,
        masque.dial_tcp(
            &TargetAddr::from_socket_addr(tcp_echo_addr),
            b"WEBPKI-MASQUE",
        ),
    )
    .await
    .expect("masque tcp timeout")
    .expect("masque tcp ok");
    masque_tcp.shutdown().await.expect("shutdown");
    let mut masque_got = Vec::new();
    masque_tcp.read_to_end(&mut masque_got).await.expect("read");
    assert_eq!(masque_got, b"WEBPKI-MASQUE");

    // Verify InProcessReload works on MasqueOutbound too.
    masque
        .reload(InProcessReload {
            sni: "localhost".into(),
            tls: InProcessTls::Custom(
                crate::masque::build_webpki_quinn_config(Some(
                    server.custom_rustls_client_config(),
                ))
                .expect("webpki quinn config"),
            ),
            fec: None,
            initial_rtt: InProcessConfig::default_initial_rtt(),
            credentials: Some(BasicCredentials::new("velum", "secret-pass").expect("creds")),
        })
        .expect("masque reload");
    masque.close();

    // 3. Chained BautaOutbound over SS-2022 UDP via ChainDatagramTransport!
    let ss_pass = test_password_for_cipher(ShadowsocksCipher::Blake3_2022Aes256Gcm, 0x77);
    let (_, ss_udp_addr, ss_tasks) = spawn_oracle_ss_server(
        ShadowsocksCipher::Blake3_2022Aes256Gcm,
        &ss_pass,
        Vec::new(),
    )
    .await;
    let direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
        "DIRECT",
        None,
        IpVersionPref::V4Only,
        None,
    ));
    let ss_outer = Arc::new(
        ShadowsocksOutbound::new(ShadowsocksConfig {
            name: "RelaySS".into(),
            host: TargetHost::from_ip(ss_udp_addr.ip()),
            port: ss_udp_addr.port(),
            cipher: ShadowsocksCipher::Blake3_2022Aes256Gcm,
            password: Zeroizing::new(ss_pass),
            udp_relay: true,
            eih: Vec::new(),
            carrier: direct,
        })
        .expect("build outer SS"),
    );
    let outer_overhead = ss_outer.own_udp_mtu_overhead();
    let ss_outer_for_rebind = ss_outer.clone();

    let chained_bauta = BautaOutbound::from_config(BautaConfig {
        name: "chained-bauta".into(),
        host: TargetHost::from_ip(server.addr.ip()),
        port: server.addr.port(),
        sni: "localhost".into(),
        username: Some("velum".into()),
        password: Some(Zeroizing::new("secret-pass".into())),
        server_cert_fingerprint_sha256: Some(server.fingerprint_hex.clone()),
        ml_dsa_cert_fingerprint_sha256: None,
        ml_dsa_algorithm: None,
        ech_config: None,
        obfuscation_key: None,
        fec: None,
        initial_rtt: InProcessConfig::default_initial_rtt(),
        carrier: MasqueCarrierConfig::Chained {
            underlying_name: "RelaySS".into(),
            outer: ss_outer,
            outer_mtu_overhead: outer_overhead,
        },
    })
    .await
    .expect("build chained BautaOutbound");
    assert_eq!(
        chained_bauta.mtu_overhead(),
        QUIC_H3_UDP_OVERHEAD + outer_overhead
    );

    let mut chained_tcp = tokio::time::timeout(
        TEST_TIMEOUT,
        chained_bauta.dial_tcp(
            &TargetAddr::from_socket_addr(tcp_echo_addr),
            b"QUIC-OVER-SS2022-UDP",
        ),
    )
    .await
    .expect("chained bauta tcp timeout")
    .expect("chained bauta tcp ok");
    let mut head = [0u8; 20];
    chained_tcp
        .read_exact(&mut head)
        .await
        .expect("read before rebind");
    assert_eq!(&head, b"QUIC-OVER-SS2022-UDP");

    // Rebind onto a fresh ChainDatagramTransport while keeping the live TCP tunnel open.
    let replacement = crate::masque::ChainDatagramTransport::new(
        ss_outer_for_rebind,
        TargetAddr::from_socket_addr(server.addr),
        outer_overhead,
    );
    chained_bauta
        .rebind_transport(replacement, true)
        .expect("rebind chained transport");
    chained_tcp
        .write_all(b":AFTER-REBIND")
        .await
        .expect("write after rebind");
    chained_tcp.shutdown().await.expect("shutdown");
    let mut tail = Vec::new();
    chained_tcp.read_to_end(&mut tail).await.expect("read tail");
    assert_eq!(tail, b":AFTER-REBIND");

    chained_bauta.close();
    chained_bauta.closed().await;
    for t in ss_tasks {
        t.abort();
    }
    server.stop().await;
    tcp_echo_task.abort();
    udp_echo_task.abort();
}

#[test]
fn fingerprint_and_pinned_tls_validation() {
    let raw = "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:\
               10:20:30:40:50:60:70:80:90:a0:b0:c0:d0:e0:f0:01";
    let fp = parse_sha256_fingerprint(raw).expect("colon hex");
    assert_eq!(fp[0], 0x00);
    assert_eq!(fp[31], 0x01);

    let plain = raw.replace(':', "");
    assert_eq!(parse_sha256_fingerprint(&plain).expect("plain hex"), fp);
    assert!(parse_sha256_fingerprint("deadbeef").is_err());
    assert!(parse_sha256_fingerprint("ZZ:11:22").is_err());

    assert!(build_pinned_tls(Some(raw), None, None, None).is_ok());
    assert!(build_pinned_tls(None, Some(raw), Some(crate::MlDsaAlgorithm::MlDsa44), None).is_ok());
    assert!(build_pinned_tls(Some(raw), Some(raw), None, None).is_err());
    assert!(build_pinned_tls(None, None, None, None).is_err());
    assert!(build_pinned_tls(Some(raw), None, Some(crate::MlDsaAlgorithm::MlDsa65), None).is_err());
}

#[test]
fn dag_chain_validator_topological_order_cycles_udp_and_mtu_warnings() {
    // 1. Valid 2-hop chain: Bauta (FEC) -> SS-2022 (UDP) -> DIRECT.
    let valid_specs = vec![
        ProxyChainSpec {
            name: "ExitBauta".into(),
            protocol: ChainProtocol::Bauta { fec: true },
            underlying_proxy: Some("RelaySS".into()),
        },
        ProxyChainSpec {
            name: "RelaySS".into(),
            protocol: ChainProtocol::Shadowsocks {
                cipher: ShadowsocksCipher::Blake3_2022Aes256Gcm,
                udp_relay: true,
                eih_count: 1,
            },
            underlying_proxy: Some("DIRECT".into()),
        },
    ];
    let plan = validate_and_plan_chains(&valid_specs).expect("valid DAG");
    assert_eq!(plan.build_order, vec!["RelaySS", "ExitBauta"]);
    let exit = &plan.nodes["ExitBauta"];
    assert_eq!(
        exit.outer_mtu_overhead,
        udp_mtu_overhead(ShadowsocksCipher::Blake3_2022Aes256Gcm, 1)
    );
    assert_eq!(
        exit.total_mtu_overhead,
        exit.outer_mtu_overhead + QUIC_H3_UDP_OVERHEAD + BAUTA_FEC_TRAILER_OVERHEAD
    );
    assert!(plan.warnings.is_empty());

    // 2. Missing underlying target.
    let missing = vec![ProxyChainSpec {
        name: "Exit".into(),
        protocol: ChainProtocol::Masque,
        underlying_proxy: Some("Ghost".into()),
    }];
    assert_eq!(
        validate_and_plan_chains(&missing),
        Err(ChainError::MissingUnderlying {
            proxy: "Exit".into(),
            missing: "Ghost".into(),
        })
    );

    // 3. Self-cycle.
    let self_cycle = vec![ProxyChainSpec {
        name: "Loop".into(),
        protocol: ChainProtocol::Masque,
        underlying_proxy: Some("Loop".into()),
    }];
    assert_eq!(
        validate_and_plan_chains(&self_cycle),
        Err(ChainError::Cycle(vec!["Loop".into(), "Loop".into()]))
    );

    // 4. Multi-hop 3-node cycle reporting exact chain.
    let tri_cycle = vec![
        ProxyChainSpec {
            name: "A".into(),
            protocol: ChainProtocol::Masque,
            underlying_proxy: Some("B".into()),
        },
        ProxyChainSpec {
            name: "B".into(),
            protocol: ChainProtocol::Masque,
            underlying_proxy: Some("C".into()),
        },
        ProxyChainSpec {
            name: "C".into(),
            protocol: ChainProtocol::Masque,
            underlying_proxy: Some("A".into()),
        },
    ];
    assert_eq!(
        validate_and_plan_chains(&tri_cycle),
        Err(ChainError::Cycle(vec![
            "A".into(),
            "B".into(),
            "C".into(),
            "A".into(),
        ]))
    );

    // 5. Rejects bauta/masque over udp-relay=false Shadowsocks.
    let no_udp = vec![
        ProxyChainSpec {
            name: "TcpOnlySS".into(),
            protocol: ChainProtocol::Shadowsocks {
                cipher: ShadowsocksCipher::Aes256Gcm,
                udp_relay: false,
                eih_count: 0,
            },
            underlying_proxy: None,
        },
        ProxyChainSpec {
            name: "OuterBauta".into(),
            protocol: ChainProtocol::Bauta { fec: false },
            underlying_proxy: Some("TcpOnlySS".into()),
        },
    ];
    assert_eq!(
        validate_and_plan_chains(&no_udp),
        Err(ChainError::UnderlyingLacksUdp {
            proxy: "OuterBauta".into(),
            underlying: "TcpOnlySS".into(),
        })
    );

    // 6. Emits MTU ceiling warning when 1200 + fec_trailer + total_overhead > 1472.
    let deep_chain = vec![
        ProxyChainSpec {
            name: "Hop1".into(),
            protocol: ChainProtocol::Shadowsocks {
                cipher: ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
                udp_relay: true,
                eih_count: 0,
            },
            underlying_proxy: None,
        },
        ProxyChainSpec {
            name: "Hop2".into(),
            protocol: ChainProtocol::Shadowsocks {
                cipher: ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
                udp_relay: true,
                eih_count: 0,
            },
            underlying_proxy: Some("Hop1".into()),
        },
        ProxyChainSpec {
            name: "Hop3".into(),
            protocol: ChainProtocol::Shadowsocks {
                cipher: ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
                udp_relay: true,
                eih_count: 0,
            },
            underlying_proxy: Some("Hop2".into()),
        },
        ProxyChainSpec {
            name: "OuterBautaFec".into(),
            protocol: ChainProtocol::Bauta { fec: true },
            underlying_proxy: Some("Hop3".into()),
        },
    ];
    let deep_plan = validate_and_plan_chains(&deep_chain).expect("deep DAG valid");
    assert!(
        deep_plan.warnings.iter().any(|w| matches!(
            w,
            ChainWarning::MtuExceedsEthernetCeiling {
                proxy,
                fec_trailer: BAUTA_FEC_TRAILER_OVERHEAD,
                estimated_wire_bytes,
                ..
            } if proxy == "OuterBautaFec" && *estimated_wire_bytes > 1472
        )),
        "expected MTU warning, got {:?}",
        deep_plan.warnings
    );

    // 7. OutboundRegistry basic lookup.
    let mut reg = OutboundRegistry::new();
    reg.register(Arc::new(RejectOutbound::default()));
    assert_eq!(reg.len(), 1);
    assert!(reg.get("REJECT").is_some());
}

#[test]
fn session_replay_tracker_handles_rollover_and_blocks_replays() {
    let mut tracker = SessionReplayTracker::new();
    assert!(tracker.check_and_insert(100, 0));
    assert!(!tracker.check_and_insert(100, 0));
    // Roll over to new server session 200 while session 100 tail packet still arrives cleanly.
    assert!(tracker.check_and_insert(200, 0));
    assert!(tracker.check_and_insert(100, 1));
    assert!(!tracker.check_and_insert(100, 1));
    assert!(!tracker.check_and_insert(200, 0));
}

#[tokio::test]
async fn shadowsocks_2022_udp_drops_replayed_response_and_delivers_next_packet() {
    use std::sync::Mutex as StdMutex;
    use velum_core_types::ProxyDatagram;

    struct ReplayingUdpCarrier {
        inner: Box<dyn ProxyDatagram>,
        captured: StdMutex<Option<(TargetAddr, Vec<u8>)>>,
        replayed_once: StdMutex<bool>,
    }

    impl ProxyDatagram for ReplayingUdpCarrier {
        fn mtu_overhead(&self) -> u16 {
            self.inner.mtu_overhead()
        }

        fn send<'a>(
            &'a self,
            target: &'a TargetAddr,
            payload: PacketBuf,
        ) -> BoxFuture<'a, Result<(), DialError>> {
            self.inner.send(target, payload)
        }

        fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>> {
            Box::pin(async move {
                // On the second recv call, inject an exact replay of the first authenticated
                // SS-2022 server response before passing through the genuine second response.
                let replay_pkt = {
                    let mut replayed = self.replayed_once.lock().expect("lock");
                    let captured = self.captured.lock().expect("lock");
                    if !*replayed {
                        if let Some((src, bytes)) = captured.as_ref() {
                            *replayed = true;
                            Some((src.clone(), PacketBuf::from_payload(bytes)))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(pkt) = replay_pkt {
                    return Ok(pkt);
                }
                let (src, pkt) = self.inner.recv().await?;
                {
                    let mut captured = self.captured.lock().expect("lock");
                    if captured.is_none() {
                        *captured = Some((src.clone(), pkt.payload().to_vec()));
                    }
                }
                Ok((src, pkt))
            })
        }
    }

    let (udp_echo_addr, udp_echo_task) = spawn_udp_echo_server().await;
    let cipher = ShadowsocksCipher::Blake3_2022Aes128Gcm;
    let pass = test_password_for_cipher(cipher, 0x99);
    let (_, ss_udp_addr, tasks) = spawn_oracle_ss_server(cipher, &pass, Vec::new()).await;

    let direct = DirectOutbound::new("DIRECT", None, IpVersionPref::V4Only, None);
    let server_target = TargetAddr::from_socket_addr(ss_udp_addr);
    let raw_outer = direct.dial_udp(&server_target).await.expect("direct udp");
    let replaying_outer: Box<dyn ProxyDatagram> = Box::new(ReplayingUdpCarrier {
        inner: raw_outer,
        captured: StdMutex::new(None),
        replayed_once: StdMutex::new(false),
    });

    let key = Zeroizing::new(BASE64_STANDARD.decode(&pass).expect("psk"));
    let ss_dg = crate::shadowsocks::udp::ShadowsocksUdpDatagram::new(
        cipher,
        key,
        Vec::new(),
        server_target,
        replaying_outer,
    )
    .expect("build ss udp datagram");

    let target = TargetAddr::from_socket_addr(udp_echo_addr);
    ss_dg
        .send(&target, PacketBuf::from_payload(b"pkt-zero"))
        .await
        .expect("send pkt-zero");
    let (_, first) = tokio::time::timeout(TEST_TIMEOUT, ss_dg.recv())
        .await
        .expect("recv first")
        .expect("first ok");
    assert_eq!(first.payload(), b"pkt-zero");

    // Second recv sees the replayed pkt-zero first (which must be dropped silently) and then
    // returns pkt-one.
    ss_dg
        .send(&target, PacketBuf::from_payload(b"pkt-one"))
        .await
        .expect("send pkt-one");
    let (_, second) = tokio::time::timeout(TEST_TIMEOUT, ss_dg.recv())
        .await
        .expect("recv second")
        .expect("second ok");
    assert_eq!(second.payload(), b"pkt-one");

    for t in tasks {
        t.abort();
    }
    udp_echo_task.abort();
}

#[test]
fn parse_obfuscation_key_accepts_valid_32_byte_base64_and_rejects_invalid() {
    let valid_b64 = BASE64_STANDARD.encode([0x5Au8; 32]);
    assert!(parse_obfuscation_key(&valid_b64).is_ok());
    assert!(parse_obfuscation_key("").is_err());
    assert!(parse_obfuscation_key("not-base64!!!").is_err());
    // 16 bytes instead of 32 bytes must be rejected.
    let short_b64 = BASE64_STANDARD.encode([0x11u8; 16]);
    assert!(parse_obfuscation_key(&short_b64).is_err());
}

#[tokio::test]
async fn velum_route_resolver_implements_volto_route_resolver_dynamically() {
    use volto::client::RouteResolver as _;

    let dns = MockDnsResolver::new([(
        "relay.example.com",
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))],
    )]);
    let iface_num = Arc::new(AtomicUsize::new(4));
    let iface_hook = Arc::clone(&iface_num);
    let provider: InterfaceIndexProvider =
        Arc::new(move || NonZeroU32::new(u32::try_from(iface_hook.load(Ordering::SeqCst)).ok()?));
    let resolver = VelumRouteResolver::new(
        TargetHost::from_domain("relay.example.com"),
        443,
        Some(dns.clone()),
        IpVersionPref::V4Only,
        Some(provider),
    );

    let first = resolver.resolve().await.expect("first resolve");
    assert_eq!(
        first.remote,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443)
    );
    assert_eq!(first.interface, NonZeroU32::new(4));

    iface_num.store(9, Ordering::SeqCst);
    let second = resolver.resolve().await.expect("second resolve");
    assert_eq!(second.interface, NonZeroU32::new(9));
    assert_eq!(dns.tier1_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn shadowsocks_tcp_rejects_reflected_client_salt_classical_and_2022() {
    use velum_core_types::ProxyStream;

    // A raw MitM TCP reflector echoes the client's exact first flight back onto the response
    // direction, causing `resp_salt == request_salt`.
    for cipher in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::Blake3_2022Aes128Gcm,
    ] {
        let (client_io, mut reflector_io) = tokio::io::duplex(64 * 1024);
        let reflector = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reflector_io.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if reflector_io.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });

        let user_key = Zeroizing::new(vec![0x42u8; cipher.key_len()]);
        let transport: Box<dyn ProxyStream> = Box::new(client_io);
        let target = TargetAddr::from_domain("example.com", 443);
        let mut ss_stream = crate::shadowsocks::tcp::establish_shadowsocks_tcp(
            transport,
            cipher,
            user_key,
            &[],
            &target,
            b"GET / HTTP/1.1\r\n\r\n",
        )
        .await
        .expect("establish shadowsocks tcp");

        let mut out = [0u8; 64];
        let err = tokio::time::timeout(TEST_TIMEOUT, ss_stream.read(&mut out))
            .await
            .expect("read completes")
            .expect_err("reflected salt must fail read");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("reflects client request salt"),
            "unexpected error for {cipher:?}: {err}"
        );
        reflector.abort();
    }
}

#[tokio::test]
async fn shadowsocks_2022_udp_rejects_reflected_client_session_id() {
    use crate::shadowsocks::crypto::{
        NONCE_LEN, aes_ecb_encrypt_block, build_aead_key, derive_2022_session_subkey, seal_append,
    };

    let cipher = ShadowsocksCipher::Blake3_2022Aes128Gcm;
    let user_key = Zeroizing::new(vec![0x77u8; 16]);
    let direct = DirectOutbound::new("DIRECT", None, IpVersionPref::V4Only, None);
    let server_target = TargetAddr::from_socket_addr("127.0.0.1:9".parse().expect("addr"));
    let outer = direct.dial_udp(&server_target).await.expect("direct udp");
    let ss_dg = crate::shadowsocks::udp::ShadowsocksUdpDatagram::new(
        cipher,
        user_key.clone(),
        Vec::new(),
        server_target,
        outer,
    )
    .expect("build ss udp datagram");

    // Craft an otherwise valid SS-2022 AES server response whose server_session_id equals our
    // own client_session_id (self-reflection attack).
    let sid = ss_dg.client_session_id_for_test();
    let packet_id = 0u64;
    let mut header_plain = [0u8; 16];
    header_plain[..8].copy_from_slice(&sid.to_be_bytes());
    header_plain[8..16].copy_from_slice(&packet_id.to_be_bytes());

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&header_plain[4..16]);

    let mut header_enc = header_plain;
    aes_ecb_encrypt_block(&user_key, &mut header_enc).expect("ecb encrypt");

    let mut body_plain = Vec::new();
    body_plain.push(0x01); // SS2022_UDP_SERVER_TYPE
    body_plain.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
    body_plain.extend_from_slice(&sid.to_be_bytes()); // echoed client_session_id
    body_plain.extend_from_slice(&0u16.to_be_bytes()); // zero padding
    encode_target_addr(&TargetAddr::from_domain("example.com", 53), &mut body_plain)
        .expect("encode addr");
    body_plain.extend_from_slice(b"reflected-payload");

    let subkey = derive_2022_session_subkey(&user_key, &sid.to_be_bytes(), 16);
    let key = build_aead_key(cipher, &subkey).expect("aead key");
    let mut wire = Vec::new();
    wire.extend_from_slice(&header_enc);
    seal_append(&key, nonce, &body_plain, &mut wire).expect("seal");

    let err = ss_dg
        .decrypt_inbound_for_test(&mut wire)
        .expect_err("self-reflected server_session_id must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("reflects client_session_id"),
        "unexpected error: {err}"
    );
}

#[test]
fn shadowsocks_increment_le_nonce_stops_at_96bit_wraparound() {
    let mut nonce = [
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    assert!(increment_le_nonce(&mut nonce));
    assert_eq!(nonce, [0xff; 12]);

    // Exhausted 96-bit nonce must return false without wrapping back to all zeros.
    assert!(!increment_le_nonce(&mut nonce));
    assert_eq!(nonce, [0xff; 12]);
}

#[tokio::test]
async fn shadowsocks_classical_udp_rejects_reflected_salt_and_ss2022_packet_id_overflow() {
    let direct = DirectOutbound::new("DIRECT", None, IpVersionPref::V4Only, None);
    let server_target = TargetAddr::from_socket_addr("127.0.0.1:9".parse().expect("addr"));

    // 1. Classical AEAD UDP rejects an inbound datagram echoing a recent outbound salt.
    for cipher in [
        ShadowsocksCipher::Aes128Gcm,
        ShadowsocksCipher::ChaCha20IetfPoly1305,
    ] {
        let user_key = Zeroizing::new(vec![0x33u8; cipher.key_len()]);
        let outer = direct.dial_udp(&server_target).await.expect("direct udp");
        let ss_dg = crate::shadowsocks::udp::ShadowsocksUdpDatagram::new(
            cipher,
            user_key,
            Vec::new(),
            server_target.clone(),
            outer,
        )
        .expect("build classical ss udp datagram");

        let dst = TargetAddr::from_domain("example.com", 53);
        let mut reflected = ss_dg
            .encrypt_outbound_for_test(&dst, b"classical-udp-payload")
            .expect("encrypt outbound");
        let err = ss_dg
            .decrypt_inbound_for_test(&mut reflected)
            .expect_err("reflected classical UDP salt must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("reflects recent outbound salt"),
            "unexpected error for {cipher:?}: {err}"
        );
    }

    // 2. SS-2022 UDP fails closed before u64::MAX packet_id can wrap.
    for cipher in [
        ShadowsocksCipher::Blake3_2022Aes128Gcm,
        ShadowsocksCipher::Blake3_2022ChaCha20Poly1305,
    ] {
        let user_key = Zeroizing::new(vec![0x44u8; cipher.key_len()]);
        let outer = direct.dial_udp(&server_target).await.expect("direct udp");
        let ss_dg = crate::shadowsocks::udp::ShadowsocksUdpDatagram::new(
            cipher,
            user_key,
            Vec::new(),
            server_target.clone(),
            outer,
        )
        .expect("build ss2022 udp datagram");
        ss_dg.set_next_packet_id_for_test(u64::MAX);

        let dst = TargetAddr::from_domain("example.com", 53);
        let err = ss_dg
            .encrypt_outbound_for_test(&dst, b"exhausted")
            .expect_err("packet_id == u64::MAX must fail closed");
        assert!(matches!(err, DialError::PostConnect(_)), "got {err:?}");
    }
}

#[tokio::test]
async fn direct_udp_separates_loopback_unbound_and_physical_bound_slots() {
    use velum_core_types::ProxyDatagram as _;

    let (udp_addr, udp_task) = spawn_udp_echo_server().await;

    // Pick a real bindable interface index on Apple platforms (preferring a non-lo0 interface
    // whose IP_BOUND_IF would fail loopback sends with EHOSTUNREACH if mistakenly used for
    // `localhost`), falling back to index 1 on non-Apple or offline hosts.
    let probe_iface_idx = {
        #[cfg(target_vendor = "apple")]
        {
            let probe = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind probe");
            let mut chosen = NonZeroU32::new(1).expect("1");
            for raw in 2u32..=64 {
                if let Some(idx) = NonZeroU32::new(raw)
                    && socket2::SockRef::from(&probe)
                        .bind_device_by_index_v4(Some(idx))
                        .is_ok()
                {
                    chosen = idx;
                    break;
                }
            }
            chosen
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            NonZeroU32::new(1).expect("1")
        }
    };

    let dns = MockDnsResolver::new([("localhost", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])]);
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let provider_calls_ref = Arc::clone(&provider_calls);
    let provider: InterfaceIndexProvider = Arc::new(move || {
        provider_calls_ref.fetch_add(1, Ordering::SeqCst);
        Some(probe_iface_idx)
    });

    let direct = DirectOutbound::new("DIRECT", Some(dns), IpVersionPref::V4Only, Some(provider));

    // 1. End-to-end dial_udp + concurrent recv() waiting on Notify before send() to "localhost".
    let localhost_target = TargetAddr::from_domain("localhost", udp_addr.port());
    let dg: Arc<dyn velum_core_types::ProxyDatagram> = Arc::from(
        direct
            .dial_udp(&localhost_target)
            .await
            .expect("dial_udp must not pre-bind physical interface"),
    );
    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        0,
        "dial_udp must defer interface binding until resolved destination IP is known"
    );

    let dg_recv = Arc::clone(&dg);
    let recv_task = tokio::spawn(async move { dg_recv.recv().await });
    // Yield briefly so recv() parks on `socket_added.notified()` before send() initializes v4_loop.
    tokio::time::sleep(Duration::from_millis(20)).await;

    dg.send(
        &localhost_target,
        PacketBuf::from_payload(b"localhost-udp-ok"),
    )
    .await
    .expect("loopback send via localhost must succeed without EHOSTUNREACH");
    let (src, pkt) = tokio::time::timeout(TEST_TIMEOUT, recv_task)
        .await
        .expect("recv task timeout")
        .expect("recv task join")
        .expect("recv ok");
    assert_eq!(src, TargetAddr::from_socket_addr(udp_addr));
    assert_eq!(pkt.payload(), b"localhost-udp-ok");
    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        0,
        "loopback UDP must never invoke physical interface provider"
    );

    // 2. Verify concrete slot separation: loopback fills v4_loop only; non-loopback fills v4_phys
    // and invokes interface_provider once.
    let concrete = direct.create_udp_datagram_for_test();
    assert_eq!(
        concrete.slot_occupancy_for_test().await,
        (false, false, false, false)
    );
    concrete
        .send(&localhost_target, PacketBuf::from_payload(b"slot-check"))
        .await
        .expect("concrete loopback send");
    assert_eq!(
        concrete.slot_occupancy_for_test().await,
        (false, false, true, false)
    );
    assert_eq!(provider_calls.load(Ordering::SeqCst), 0);

    let phys_sock = concrete
        .socket_for_family(false, false)
        .await
        .expect("allocate v4_phys slot");
    let loop_sock = concrete
        .socket_for_family(false, true)
        .await
        .expect("reuse v4_loop slot");
    assert_eq!(
        concrete.slot_occupancy_for_test().await,
        (true, false, true, false)
    );
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    assert_ne!(
        phys_sock.local_addr().expect("phys addr"),
        loop_sock.local_addr().expect("loop addr")
    );

    // 3. Verify VelumRouteResolver prefers destination_interface_resolver over interface_provider
    //    while keeping loopback unbound.
    let primary_idx = NonZeroU32::new(6).expect("6");
    let bridge_idx = NonZeroU32::new(22).expect("22");
    let fallback_provider: InterfaceIndexProvider = Arc::new(move || Some(primary_idx));
    let dest_resolver: crate::DestinationInterfaceResolver = Arc::new(move |ip| match ip {
        IpAddr::V4(v4) if v4.octets()[0..3] == [192, 168, 216] => Some(bridge_idx),
        _ => Some(primary_idx),
    });

    let bridge_route = VelumRouteResolver::new(
        TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 216, 2))),
        443,
        None,
        IpVersionPref::V4Only,
        Some(Arc::clone(&fallback_provider)),
    )
    .with_destination_interface_resolver(Some(Arc::clone(&dest_resolver)))
    .resolve_route()
    .await
    .expect("bridge route");
    assert_eq!(bridge_route.interface, Some(bridge_idx));

    let ext_route = VelumRouteResolver::new(
        TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        443,
        None,
        IpVersionPref::V4Only,
        Some(Arc::clone(&fallback_provider)),
    )
    .with_destination_interface_resolver(Some(Arc::clone(&dest_resolver)))
    .resolve_route()
    .await
    .expect("external route");
    assert_eq!(ext_route.interface, Some(primary_idx));

    let loop_route = VelumRouteResolver::new(
        TargetHost::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        443,
        None,
        IpVersionPref::V4Only,
        Some(fallback_provider),
    )
    .with_destination_interface_resolver(Some(dest_resolver))
    .resolve_route()
    .await
    .expect("loopback route");
    assert_eq!(loop_route.interface, None);

    udp_task.abort();
}

proptest! {
    #[test]
    fn proptest_hchacha20_deterministic_and_sensitive(
        key in any::<[u8; 32]>(),
        nonce in any::<[u8; 16]>(),
        flip_byte in 0usize..32,
        flip_mask in 1u8..=255u8,
    ) {
        let a = hchacha20(&key, &nonce);
        let b = hchacha20(&key, &nonce);
        prop_assert_eq!(a, b);

        let mut modified_key = key;
        modified_key[flip_byte] ^= flip_mask;
        let c = hchacha20(&modified_key, &nonce);
        prop_assert_ne!(a, c);
    }

    #[test]
    fn proptest_shadowsocks_addr_roundtrip_ipv4_ipv6_domain(
        v4 in any::<[u8; 4]>(),
        v6 in any::<[u8; 16]>(),
        domain in "[a-z0-9-]{1,32}(\\.[a-z0-9-]{1,16}){0,3}",
        port in 1u16..=65535u16,
    ) {
        let targets = [
            TargetAddr::new(TargetHost::from_ip(IpAddr::V4(Ipv4Addr::from(v4))), port),
            TargetAddr::new(TargetHost::from_ip(IpAddr::V6(Ipv6Addr::from(v6))), port),
            TargetAddr::from_domain(domain, port),
        ];
        for target in targets {
            let mut buf = Vec::new();
            encode_target_addr(&target, &mut buf).expect("encode addr");
            let (decoded, consumed) = decode_target_addr(&buf).expect("decode addr");
            prop_assert_eq!(consumed, buf.len());
            prop_assert_eq!(decoded, target);
        }
    }

    #[test]
    fn proptest_anti_replay_window_invariants(ids in prop::collection::vec(0u64..512u64, 1..200)) {
        let mut window = AntiReplayWindow::new();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut max_seen: Option<u64> = None;

        for id in ids {
            let accepted = window.check_and_insert(id);
            match max_seen {
                None => {
                    prop_assert!(accepted);
                    seen.insert(id);
                    max_seen = Some(id);
                }
                Some(max) if id > max => {
                    prop_assert!(accepted);
                    seen.insert(id);
                    max_seen = Some(id);
                }
                Some(max) if max - id >= 64 => {
                    prop_assert!(!accepted);
                }
                Some(_) => {
                    let expected = seen.insert(id);
                    prop_assert_eq!(accepted, expected);
                }
            }
            prop_assert_eq!(window.max_packet_id(), max_seen);
        }
    }
}

#[test]
fn model_check_ss2022_session_replay_tracker_four_session_lru_rollover() {
    use std::collections::VecDeque;

    type StateKey = ([u8; MAX_TRACKED_SERVER_SESSIONS], usize);

    // Canonical state: up to `MAX_TRACKED_SERVER_SESSIONS` (4) active sessions ordered LRU-to-MRU,
    // represented by their seen-packet bitmasks over `packet_id in 0..=2` (`1..=7`). Because
    // `SessionReplayTracker` is invariant under session-ID relabeling and `AntiReplayWindow` is
    // insertion-order invariant on `{0, 1, 2}`, this symmetry quotient is an exact bisimulation of
    // all unbounded-depth traces over 5 distinct sessions (V001, volto D169).
    let populate_tracker = |tracker: &mut SessionReplayTracker, masks: &[u8]| {
        tracker.reset_for_test();
        for (idx, &mask) in masks.iter().enumerate() {
            let sid = u64::try_from(idx + 1).expect("canonical index fits u64");
            for pid in 0u64..=2 {
                if (mask & (1u8 << pid)) != 0 {
                    assert!(tracker.check_and_insert(sid, pid));
                }
            }
        }
    };

    let mut visited: HashSet<StateKey> = HashSet::with_capacity(4096);
    let mut queue: VecDeque<StateKey> = VecDeque::with_capacity(4096);
    let init: StateKey = ([0; MAX_TRACKED_SERVER_SESSIONS], 0);
    visited.insert(init);
    queue.push_back(init);

    let mut tracker = SessionReplayTracker::new();
    let mut transitions = 0usize;
    let mut fifth_session_evictions = 0usize;

    while let Some((masks_arr, active_len)) = queue.pop_front() {
        let masks = &masks_arr[..active_len];
        populate_tracker(&mut tracker, masks);
        let (before_len, before) = tracker.tracked_snapshot_for_test();
        assert_eq!(before_len, active_len);

        for sid in 1u64..=5 {
            for pid in 0u64..=2 {
                transitions += 1;
                populate_tracker(&mut tracker, masks);
                let accepted = tracker.check_and_insert(sid, pid);
                let (after_len, after) = tracker.tracked_snapshot_for_test();

                let existing_pos = usize::try_from(sid - 1)
                    .ok()
                    .filter(|&idx| idx < active_len);

                let mut next_arr = [0u8; MAX_TRACKED_SERVER_SESSIONS];
                let next_len = if let Some(pos) = existing_pos {
                    let bit = 1u8 << pid;
                    let expected_accepted = (masks[pos] & bit) == 0;
                    assert_eq!(
                        accepted, expected_accepted,
                        "active session {sid} packet {pid} acceptance mismatch"
                    );
                    // An active session among the 4 most recently used must never accept a
                    // duplicate `(session_id, packet_id)` twice.
                    assert!(
                        !tracker.check_and_insert(sid, pid),
                        "duplicate ({sid}, {pid}) accepted for active session"
                    );

                    // Untouched active sessions keep their relative order and exact replay bitmap.
                    assert_eq!(after_len, active_len);
                    let mut out_idx = 0usize;
                    for i in 0..active_len {
                        if i != pos {
                            assert_eq!(after[out_idx], before[i]);
                            next_arr[out_idx] = masks[i];
                            out_idx += 1;
                        }
                    }
                    assert_eq!(after[active_len - 1].0, sid);
                    next_arr[active_len - 1] = masks[pos] | bit;
                    active_len
                } else {
                    assert!(
                        accepted,
                        "new session {sid} must accept initial packet {pid}"
                    );
                    let new_len = if active_len == MAX_TRACKED_SERVER_SESSIONS {
                        fifth_session_evictions += 1;
                        assert_eq!(after_len, MAX_TRACKED_SERVER_SESSIONS);
                        // Inserting a 5th distinct session evicts strictly the LRU slot (`sid=1`)
                        // while preserving the other 3 sessions and their replay bitmaps intact.
                        assert!(
                            !after[..after_len].iter().any(|&(s, _)| s == before[0].0),
                            "LRU session must be evicted on 5th session insert"
                        );
                        assert_eq!(
                            &after[..MAX_TRACKED_SERVER_SESSIONS - 1],
                            &before[1..MAX_TRACKED_SERVER_SESSIONS],
                            "3 non-LRU sessions must retain exact order and replay bitmaps"
                        );
                        assert_eq!(after[MAX_TRACKED_SERVER_SESSIONS - 1].0, sid);
                        next_arr[..MAX_TRACKED_SERVER_SESSIONS - 1]
                            .copy_from_slice(&masks[1..MAX_TRACKED_SERVER_SESSIONS]);
                        next_arr[MAX_TRACKED_SERVER_SESSIONS - 1] = 1u8 << pid;
                        MAX_TRACKED_SERVER_SESSIONS
                    } else {
                        assert_eq!(after_len, active_len + 1);
                        assert_eq!(&after[..active_len], &before[..active_len]);
                        assert_eq!(after[active_len].0, sid);
                        next_arr[..active_len].copy_from_slice(masks);
                        next_arr[active_len] = 1u8 << pid;
                        active_len + 1
                    };
                    assert!(!tracker.check_and_insert(sid, pid));
                    new_len
                };

                let next_key = (next_arr, next_len);
                if visited.insert(next_key) {
                    queue.push_back(next_key);
                }
            }
        }
    }

    // 1 + 7 + 7^2 + 7^3 + 7^4 = 2,801 reachable canonical states across 0..=4 active sessions.
    assert_eq!(visited.len(), 2_801);
    assert_eq!(transitions, 2_801 * 15);
    assert_eq!(fifth_session_evictions, 2_401 * 3);
}

#[tokio::test]
async fn direct_udp_datagram_reuses_recv_buffer_and_fast_paths_lock_free_snapshot() {
    use velum_core_types::ProxyDatagram as _;

    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let direct = DirectOutbound::new("DIRECT", None, IpVersionPref::Dual, None);
    let dgram = Arc::new(direct.create_udp_datagram_for_test());
    let target = TargetAddr::from_socket_addr(echo_addr);

    // Start `recv()` before any socket slot exists to verify `socket_added` wakes it once the
    // first `send()` populates the `ArcSwap` snapshot.
    let recv_dgram = Arc::clone(&dgram);
    let first_recv = tokio::spawn(async move { recv_dgram.recv().await });
    tokio::task::yield_now().await;

    dgram
        .send(&target, PacketBuf::from_payload(b"pkt-0"))
        .await
        .expect("initial UDP send");
    let (from, pkt) = tokio::time::timeout(Duration::from_secs(2), first_recv)
        .await
        .expect("recv timeout")
        .expect("join")
        .expect("recv ok");
    assert_eq!(from, target);
    assert_eq!(pkt.payload(), b"pkt-0");

    // Exercise 64 steady-state packets on the lock-free single-socket fast path + reusable buffer.
    for i in 1u32..=64 {
        let body = format!("burst-payload-{i:04}");
        dgram
            .send(&target, PacketBuf::from_payload(body.as_bytes()))
            .await
            .expect("burst send");
        let (_, echoed) = tokio::time::timeout(Duration::from_secs(2), dgram.recv())
            .await
            .expect("burst recv timeout")
            .expect("burst recv ok");
        assert_eq!(echoed.payload(), body.as_bytes());
    }

    echo_task.abort();
}

#[tokio::test]
async fn network_change_rebinds_chained_bauta_and_masque_and_skips_unchained() {
    let (tcp_echo_addr, tcp_echo_task) = spawn_tcp_echo_server().await;
    let server = LocalVoltoServer::start(
        "[auth]\nusers = [{ username = \"velum\", password = \"secret-pass\" }]\n\
         [limits]\nanswer_before_connect = false\n",
    )
    .await;

    let ss_pass = test_password_for_cipher(ShadowsocksCipher::Blake3_2022Aes256Gcm, 0x55);
    let (_, ss_udp_addr, ss_tasks) = spawn_oracle_ss_server(
        ShadowsocksCipher::Blake3_2022Aes256Gcm,
        &ss_pass,
        Vec::new(),
    )
    .await;

    let direct: Arc<dyn OutboundDialer> = Arc::new(DirectOutbound::new(
        "DIRECT",
        None,
        IpVersionPref::V4Only,
        None,
    ));
    let ss_outer = Arc::new(
        ShadowsocksOutbound::new(ShadowsocksConfig {
            name: "RelaySS".into(),
            host: TargetHost::from_ip(ss_udp_addr.ip()),
            port: ss_udp_addr.port(),
            cipher: ShadowsocksCipher::Blake3_2022Aes256Gcm,
            password: Zeroizing::new(ss_pass),
            udp_relay: true,
            eih: Vec::new(),
            carrier: Arc::clone(&direct),
        })
        .expect("build outer SS"),
    );
    let outer_overhead = ss_outer.own_udp_mtu_overhead();

    let direct_bauta = Arc::new(
        BautaOutbound::from_config(BautaConfig {
            name: "direct-bauta".into(),
            host: TargetHost::from_ip(server.addr.ip()),
            port: server.addr.port(),
            sni: "localhost".into(),
            username: Some("velum".into()),
            password: Some(Zeroizing::new("secret-pass".into())),
            server_cert_fingerprint_sha256: Some(server.fingerprint_hex.clone()),
            ml_dsa_cert_fingerprint_sha256: None,
            ml_dsa_algorithm: None,
            ech_config: None,
            obfuscation_key: None,
            fec: None,
            initial_rtt: InProcessConfig::default_initial_rtt(),
            carrier: MasqueCarrierConfig::Direct {
                datapath: InProcessDatapath::Socket,
                dns: None,
                ip_version: IpVersionPref::V4Only,
                interface_provider: None,
                destination_interface_resolver: None,
            },
        })
        .await
        .expect("build direct BautaOutbound"),
    );
    let direct_masque = Arc::new(
        MasqueOutbound::from_config(MasqueConfig {
            name: "direct-masque".into(),
            host: TargetHost::from_ip(server.addr.ip()),
            port: server.addr.port(),
            sni: "localhost".into(),
            username: Some("velum".into()),
            password: Some(Zeroizing::new("secret-pass".into())),
            server_cert_fingerprint_sha256: None,
            ml_dsa_cert_fingerprint_sha256: None,
            ml_dsa_algorithm: None,
            ech_config: None,
            custom_tls: Some(server.custom_rustls_client_config()),
            initial_rtt: InProcessConfig::default_initial_rtt(),
            carrier: MasqueCarrierConfig::Direct {
                datapath: InProcessDatapath::Socket,
                dns: None,
                ip_version: IpVersionPref::V4Only,
                interface_provider: None,
                destination_interface_resolver: None,
            },
        })
        .await
        .expect("build direct MasqueOutbound"),
    );

    // 1. Unchained BautaOutbound / MasqueOutbound and Shadowsocks-only registries are safe no-ops.
    assert!(!direct_bauta.notify_network_changed());
    assert!(!direct_masque.notify_network_changed());
    let mut unchained_reg = OutboundRegistry::new();
    unchained_reg.register(Arc::clone(&direct));
    unchained_reg.register(Arc::new(RejectOutbound::default()));
    unchained_reg.register(ss_outer.clone());
    unchained_reg.register_bauta(Arc::clone(&direct_bauta));
    unchained_reg.register_masque(Arc::clone(&direct_masque));
    assert_eq!(unchained_reg.notify_network_changed(), 0);

    // 2. Chained BautaOutbound and MasqueOutbound migrate onto fresh ChainDatagramTransports.
    let chained_bauta = Arc::new(
        BautaOutbound::from_config(BautaConfig {
            name: "chained-bauta".into(),
            host: TargetHost::from_ip(server.addr.ip()),
            port: server.addr.port(),
            sni: "localhost".into(),
            username: Some("velum".into()),
            password: Some(Zeroizing::new("secret-pass".into())),
            server_cert_fingerprint_sha256: Some(server.fingerprint_hex.clone()),
            ml_dsa_cert_fingerprint_sha256: None,
            ml_dsa_algorithm: None,
            ech_config: None,
            obfuscation_key: None,
            fec: None,
            initial_rtt: InProcessConfig::default_initial_rtt(),
            carrier: MasqueCarrierConfig::Chained {
                underlying_name: "RelaySS".into(),
                outer: ss_outer.clone(),
                outer_mtu_overhead: outer_overhead,
            },
        })
        .await
        .expect("build chained BautaOutbound"),
    );
    let chained_masque = Arc::new(
        MasqueOutbound::from_config(MasqueConfig {
            name: "chained-masque".into(),
            host: TargetHost::from_ip(server.addr.ip()),
            port: server.addr.port(),
            sni: "localhost".into(),
            username: Some("velum".into()),
            password: Some(Zeroizing::new("secret-pass".into())),
            server_cert_fingerprint_sha256: None,
            ml_dsa_cert_fingerprint_sha256: None,
            ml_dsa_algorithm: None,
            ech_config: None,
            custom_tls: Some(server.custom_rustls_client_config()),
            initial_rtt: InProcessConfig::default_initial_rtt(),
            carrier: MasqueCarrierConfig::Chained {
                underlying_name: "RelaySS".into(),
                outer: ss_outer.clone(),
                outer_mtu_overhead: outer_overhead,
            },
        })
        .await
        .expect("build chained MasqueOutbound"),
    );

    // Open a live TCP tunnel on chained_bauta before network change.
    let mut live_tcp = tokio::time::timeout(
        TEST_TIMEOUT,
        chained_bauta.dial_tcp(
            &TargetAddr::from_socket_addr(tcp_echo_addr),
            b"BEFORE-ROAMING",
        ),
    )
    .await
    .expect("chained bauta tcp timeout")
    .expect("chained bauta tcp ok");
    let mut head = [0u8; 14];
    live_tcp
        .read_exact(&mut head)
        .await
        .expect("read pre-roaming head");
    assert_eq!(&head, b"BEFORE-ROAMING");

    // Register chained and unchained outbounds together (including a duplicate alias to confirm
    // pointer deduplication).
    let mut reg = unchained_reg;
    reg.register_bauta(Arc::clone(&chained_bauta));
    reg.register_bauta_as("chained-bauta-alias", Arc::clone(&chained_bauta));
    reg.register_masque(Arc::clone(&chained_masque));
    assert_eq!(reg.notify_network_changed(), 2);

    // Live TCP tunnel on chained_bauta stays open and relays after the registry rebind.
    live_tcp
        .write_all(b":AFTER-ROAMING")
        .await
        .expect("write post-roaming tail");
    live_tcp.shutdown().await.expect("shutdown live tcp");
    let mut tail = Vec::new();
    live_tcp.read_to_end(&mut tail).await.expect("read tail");
    assert_eq!(tail, b":AFTER-ROAMING");

    // Direct call on chained MasqueOutbound rebounds cleanly and dials a new tunnel.
    assert!(chained_masque.notify_network_changed());
    let mut masque_tcp = tokio::time::timeout(
        TEST_TIMEOUT,
        chained_masque.dial_tcp(
            &TargetAddr::from_socket_addr(tcp_echo_addr),
            b"MASQUE-ROAMED",
        ),
    )
    .await
    .expect("chained masque tcp timeout")
    .expect("chained masque tcp ok");
    masque_tcp.shutdown().await.expect("shutdown masque tcp");
    let mut masque_echo = Vec::new();
    masque_tcp
        .read_to_end(&mut masque_echo)
        .await
        .expect("read masque echo");
    assert_eq!(masque_echo, b"MASQUE-ROAMED");

    // Overwriting a chained registration with a non-chained dialer removes its rebind handle.
    reg.register_as("chained-masque", Arc::new(RejectOutbound::default()));
    assert_eq!(reg.notify_network_changed(), 1);

    direct_bauta.close();
    direct_masque.close();
    chained_bauta.close();
    chained_masque.close();
    chained_bauta.closed().await;
    chained_masque.closed().await;
    for t in ss_tasks {
        t.abort();
    }
    server.stop().await;
    tcp_echo_task.abort();
}

/// Encodes a valid RFC 5389 / RFC 5780 STUN Binding Success Response for test servers and proptests.
fn encode_test_stun_response(
    tx_id: &[u8; 12],
    mapped: SocketAddr,
    other: Option<SocketAddr>,
    origin: Option<SocketAddr>,
) -> Vec<u8> {
    let cookie = crate::STUN_MAGIC_COOKIE.to_be_bytes();
    let mut attrs = Vec::new();

    // XOR-MAPPED-ADDRESS (0x0020)
    let port_be = mapped.port().to_be_bytes();
    attrs.extend_from_slice(&0x0020u16.to_be_bytes());
    match mapped.ip() {
        IpAddr::V4(v4) => {
            attrs.extend_from_slice(&8u16.to_be_bytes());
            attrs.push(0);
            attrs.push(0x01);
            attrs.push(port_be[0] ^ cookie[0]);
            attrs.push(port_be[1] ^ cookie[1]);
            let o = v4.octets();
            for i in 0..4 {
                attrs.push(o[i] ^ cookie[i]);
            }
        }
        IpAddr::V6(v6) => {
            attrs.extend_from_slice(&20u16.to_be_bytes());
            attrs.push(0);
            attrs.push(0x02);
            attrs.push(port_be[0] ^ cookie[0]);
            attrs.push(port_be[1] ^ cookie[1]);
            let o = v6.octets();
            for i in 0..4 {
                attrs.push(o[i] ^ cookie[i]);
            }
            for i in 0..12 {
                attrs.push(o[4 + i] ^ tx_id[i]);
            }
        }
    }

    let push_plain_addr = |buf: &mut Vec<u8>, attr_type: u16, sa: SocketAddr| {
        buf.extend_from_slice(&attr_type.to_be_bytes());
        match sa.ip() {
            IpAddr::V4(v4) => {
                buf.extend_from_slice(&8u16.to_be_bytes());
                buf.push(0);
                buf.push(0x01);
                buf.extend_from_slice(&sa.port().to_be_bytes());
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.extend_from_slice(&20u16.to_be_bytes());
                buf.push(0);
                buf.push(0x02);
                buf.extend_from_slice(&sa.port().to_be_bytes());
                buf.extend_from_slice(&v6.octets());
            }
        }
    };

    if let Some(other_sa) = other {
        push_plain_addr(&mut attrs, 0x802C, other_sa);
    }
    if let Some(origin_sa) = origin {
        push_plain_addr(&mut attrs, 0x802B, origin_sa);
    }

    let mut pkt = Vec::with_capacity(20 + attrs.len());
    pkt.extend_from_slice(&0x0101u16.to_be_bytes());
    pkt.extend_from_slice(&u16::try_from(attrs.len()).expect("u16").to_be_bytes());
    pkt.extend_from_slice(&cookie);
    pkt.extend_from_slice(tx_id);
    pkt.extend_from_slice(&attrs);
    pkt
}

proptest! {
    #[test]
    fn proptest_stun_parser_totality_and_xor_ipv4_ipv6_roundtrip(
        raw in proptest::collection::vec(any::<u8>(), 0..256),
        tx_id in any::<[u8; 12]>(),
        v4_octets in any::<[u8; 4]>(),
        v6_octets in any::<[u8; 16]>(),
        port in any::<u16>(),
    ) {
        // Never panics on arbitrary bytes.
        let _ = crate::parse_stun_binding_response(&raw, &tx_id);

        // IPv4 XOR-MAPPED-ADDRESS round-trip.
        let sa4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(v4_octets)), port);
        let pkt4 = encode_test_stun_response(&tx_id, sa4, Some(sa4), None);
        let parsed4 = crate::parse_stun_binding_response(&pkt4, &tx_id).expect("v4 parse ok");
        prop_assert_eq!(parsed4.mapped_addr, sa4);
        prop_assert_eq!(parsed4.other_addr, Some(sa4));

        // IPv6 XOR-MAPPED-ADDRESS round-trip.
        let sa6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(v6_octets)), port);
        let pkt6 = encode_test_stun_response(&tx_id, sa6, None, Some(sa6));
        let parsed6 = crate::parse_stun_binding_response(&pkt6, &tx_id).expect("v6 parse ok");
        prop_assert_eq!(parsed6.mapped_addr, sa6);
        prop_assert_eq!(parsed6.response_origin, Some(sa6));
    }
}

#[tokio::test]
async fn stun_probe_classifies_all_nat_modes_over_loopback_udp() {
    #[derive(Clone, Copy)]
    enum MockNatMode {
        FullCone,
        RestrictedCone,
        PortRestrictedCone,
        Symmetric,
        UdpBlocked,
    }

    async fn run_case(mode: MockNatMode) -> crate::StunProbeOutcome {
        let primary_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind primary");
        let alt_port_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind alt_port");
        let secondary_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind secondary");
        let primary_addr = primary_sock.local_addr().expect("primary addr");
        let alt_port_addr = alt_port_sock.local_addr().expect("alt_port addr");
        let secondary_addr = secondary_sock.local_addr().expect("secondary addr");

        let primary_sock = Arc::new(primary_sock);
        let alt_port_sock = Arc::new(alt_port_sock);
        let secondary_sock = Arc::new(secondary_sock);

        let p_task = {
            let primary_sock = Arc::clone(&primary_sock);
            let alt_port_sock = Arc::clone(&alt_port_sock);
            let secondary_sock = Arc::clone(&secondary_sock);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = primary_sock.recv_from(&mut buf).await {
                    if matches!(mode, MockNatMode::UdpBlocked) {
                        continue;
                    }
                    if n < 20 {
                        continue;
                    }
                    let mut tx_id = [0u8; 12];
                    tx_id.copy_from_slice(&buf[8..20]);
                    // Detect optional CHANGE-REQUEST (0x0003) at offset 20.
                    let (change_ip, change_port) = if n >= 28
                        && u16::from_be_bytes([buf[20], buf[21]]) == 0x0003
                        && u16::from_be_bytes([buf[22], buf[23]]) == 4
                    {
                        let flags = buf[27];
                        ((flags & 0x04) != 0, (flags & 0x02) != 0)
                    } else {
                        (false, false)
                    };

                    if change_ip && change_port {
                        if matches!(mode, MockNatMode::FullCone) {
                            let resp = encode_test_stun_response(
                                &tx_id,
                                peer,
                                Some(secondary_addr),
                                Some(secondary_addr),
                            );
                            let _ = secondary_sock.send_to(&resp, peer).await;
                        }
                    } else if change_port {
                        if matches!(mode, MockNatMode::FullCone | MockNatMode::RestrictedCone) {
                            let resp = encode_test_stun_response(
                                &tx_id,
                                peer,
                                Some(secondary_addr),
                                Some(alt_port_addr),
                            );
                            let _ = alt_port_sock.send_to(&resp, peer).await;
                        }
                    } else {
                        let resp = encode_test_stun_response(
                            &tx_id,
                            peer,
                            Some(secondary_addr),
                            Some(primary_addr),
                        );
                        let _ = primary_sock.send_to(&resp, peer).await;
                    }
                }
            })
        };

        let s_task = {
            let secondary_sock = Arc::clone(&secondary_sock);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = secondary_sock.recv_from(&mut buf).await {
                    if matches!(mode, MockNatMode::UdpBlocked) || n < 20 {
                        continue;
                    }
                    let mut tx_id = [0u8; 12];
                    tx_id.copy_from_slice(&buf[8..20]);
                    let mapped = if matches!(mode, MockNatMode::Symmetric) {
                        SocketAddr::new(peer.ip(), peer.port().wrapping_add(1))
                    } else {
                        peer
                    };
                    let resp = encode_test_stun_response(
                        &tx_id,
                        mapped,
                        Some(primary_addr),
                        Some(secondary_addr),
                    );
                    let _ = secondary_sock.send_to(&resp, peer).await;
                }
            })
        };

        let direct = DirectOutbound::new("DIRECT", None, IpVersionPref::V4Only, None);
        let outcome = crate::probe_stun_nat(
            &direct,
            &TargetAddr::from_socket_addr(primary_addr),
            Some(&TargetAddr::from_socket_addr(secondary_addr)),
            Duration::from_millis(120),
        )
        .await;

        p_task.abort();
        s_task.abort();
        outcome
    }

    let full = run_case(MockNatMode::FullCone).await;
    assert_eq!(full.nat_class, crate::StunNatClass::FullCone);
    assert!(full.mapped_addr.is_some());
    assert!(full.rtt_ms.is_some());
    assert!(full.error.is_none());

    let restricted = run_case(MockNatMode::RestrictedCone).await;
    assert_eq!(restricted.nat_class, crate::StunNatClass::RestrictedCone);

    let port_restricted = run_case(MockNatMode::PortRestrictedCone).await;
    assert_eq!(
        port_restricted.nat_class,
        crate::StunNatClass::PortRestrictedCone
    );

    let symmetric = run_case(MockNatMode::Symmetric).await;
    assert_eq!(symmetric.nat_class, crate::StunNatClass::Symmetric);

    let blocked = run_case(MockNatMode::UdpBlocked).await;
    assert_eq!(blocked.nat_class, crate::StunNatClass::UdpBlocked);
    assert_eq!(blocked.mapped_addr, None);
    assert!(blocked.error.is_some());
}
