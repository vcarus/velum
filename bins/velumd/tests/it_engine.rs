#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! End-to-end integration suite launching an actual `velumd` runtime instance over ephemeral
//! loopback ports and a temporary Unix control socket, verifying HTTP `CONNECT`, plain HTTP
//! origin-form, SOCKS5 `CONNECT`, SOCKS5 `UDP ASSOCIATE`, Telegram MTProto `ee` Fake-TLS,
//! Shadowsocks SS-2022 TCP/UDP with inner IPv6 tunneling under `ipv6 = false`, local Fake-IP DNS
//! and Decision Inspector attribution, surgical CST mutations, `SelectGroupMember` persistence,
//! hot reload without dropping open TCP connections, and offline `velumctl` CLI execution (V001).

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use velum_config_surge::MtProtoSecret;
use velum_control::{
    ConfigMutation, ConnectionFilter, ControlClient, ControlRequest, ControlResponse,
    LockdownState, RedactedLogBuffer,
};
use velum_core_types::{DomainSource, InboundSource, PacketBuf, TargetHost};
use velum_dns_fakeip::{DnsMessage, RecordType};
use velum_helper::{
    DEFAULT_CAPTIVE_POLL_INTERVAL, DnsPublishSpec, HelperDaemon, HelperServerConfig,
    MockSystemBackend, PlannedRoute, PrivilegedSystemBackend, RoutePlan, SystemProxySpec,
};
use velum_inbound::mtproto::{
    Aes256CtrDecryptor, Aes256CtrEncryptor, FakeTlsRecordStream, MtProtoInboundSecret,
    OBFUSCATED2_INIT_LEN, PROTO_TAG_PADDED_INTERMEDIATE, build_fake_tls_client_hello,
    build_obfuscated2_client_init,
};
use velum_netstack_utun::{
    IPPROTO_TCP, IPPROTO_UDP, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, TcpOptions, TcpSegmentSpec,
    build_tcp_packet, build_udp_packet, parse_ip, parse_tcp, parse_udp,
};
use velum_outbound::ShadowsocksCipher;
use velum_outbound::shadowsocks::addr::{decode_target_addr, encode_target_addr};
use velum_outbound::shadowsocks::crypto::{
    NONCE_LEN, TAG_LEN, aes_ecb_decrypt_block, aes_ecb_encrypt_block, build_aead_key,
    derive_2022_session_subkey, fill_random, increment_le_nonce, open_in_place, random_nonzero_u64,
    seal_append, unix_timestamp_secs,
};
use velum_platform_apple::{LockdownModeState, PeerAuthPolicy, ValidatedIfName};
use velum_rule_engine::{IpCidrNet, StaticGeoAsnMap};
use velum_utun_ffi::{AsyncTunDevice, MAX_UTUN_MTU, MIN_UTUN_MTU};
use velumd::{Cli, EngineOptions, VelumRuntime, validated_default_utun_mtu};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Base64 encoding of `[0x41u8; 16]` for `2022-blake3-aes-128-gcm`.
const SS2022_PSK_BYTES: [u8; 16] = [0x41u8; 16];
const SS2022_PSK_B64: &str = "QUFBQUFBQUFBQUFBQUFBQQ==";

/// RAII temporary directory removed automatically on drop.
struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("velum-it-engine-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Spawns a loopback TCP echo server on `bind_addr` (supports both IPv4 and IPv6 `[::1]:0`).
async fn spawn_tcp_echo(bind_addr: SocketAddr) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(bind_addr)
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

/// Spawns a loopback UDP echo server.
async fn spawn_udp_echo(bind_addr: SocketAddr) -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind(bind_addr)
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

/// Spawns a minimal in-process Shadowsocks-2022 (`2022-blake3-aes-128-gcm`) TCP + UDP proxy
/// server on IPv4 loopback capable of forwarding both IPv4 and IPv6 inner targets (V001).
async fn spawn_ss2022_server(
    psk: [u8; 16],
    domain_override_target: SocketAddr,
) -> (SocketAddr, JoinHandle<()>, JoinHandle<()>) {
    // Pair TCP and UDP on the same IPv4 loopback port so one `[Proxy]` entry serves both.
    let (tcp_listener, udp_sock, bound_addr) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind ss udp");
        let addr = udp.local_addr().expect("ss udp addr");
        if let Ok(tcp) = TcpListener::bind(addr).await {
            break (tcp, Arc::new(udp), addr);
        }
    };

    let tcp_task = tokio::spawn(async move {
        while let Ok((sock, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let _ = handle_ss2022_tcp_conn(sock, psk, domain_override_target).await;
            });
        }
    });

    let udp_task = tokio::spawn(async move {
        let _ = run_ss2022_udp_server(udp_sock, psk, domain_override_target).await;
    });

    (bound_addr, tcp_task, udp_task)
}

async fn handle_ss2022_tcp_conn(
    mut client: TcpStream,
    psk: [u8; 16],
    domain_override_target: SocketAddr,
) -> io::Result<()> {
    let cipher = ShadowsocksCipher::Blake3_2022Aes128Gcm;
    let mut req_salt = [0u8; 16];
    client.read_exact(&mut req_salt).await?;

    let rx_subkey = derive_2022_session_subkey(&psk, &req_salt, 16);
    let rx_key = build_aead_key(cipher, &rx_subkey)?;
    let mut rx_nonce = [0u8; NONCE_LEN];

    // Fixed request header: 1B type + 8B ts + 2B var_hdr_len + 16B tag.
    let mut fixed_ct = [0u8; 11 + TAG_LEN];
    client.read_exact(&mut fixed_ct).await?;
    let fixed_len = open_in_place(&rx_key, rx_nonce, &mut fixed_ct)?;
    increment_le_nonce(&mut rx_nonce);
    if fixed_len != 11 || fixed_ct[0] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad ss2022 client fixed header",
        ));
    }
    let var_len = usize::from(u16::from_be_bytes([fixed_ct[9], fixed_ct[10]]));
    let mut var_ct = vec![0u8; var_len + TAG_LEN];
    client.read_exact(&mut var_ct).await?;
    let var_plain_len = open_in_place(&rx_key, rx_nonce, &mut var_ct)?;
    increment_le_nonce(&mut rx_nonce);
    let var_plain = &var_ct[..var_plain_len];

    let (target, addr_len) = decode_target_addr(var_plain)?;
    let pad_len = usize::from(u16::from_be_bytes([
        var_plain[addr_len],
        var_plain[addr_len + 1],
    ]));
    let early = &var_plain[addr_len + 2 + pad_len..];

    let dst_addr = match target.host {
        TargetHost::Ip(ip) => SocketAddr::new(ip, target.port),
        TargetHost::Domain(_) => domain_override_target,
    };
    let mut remote = TcpStream::connect(dst_addr).await?;
    if !early.is_empty() {
        remote.write_all(early).await?;
    }

    let (mut cli_r, mut cli_w) = client.into_split();
    let (mut rem_r, mut rem_w) = remote.into_split();

    let mut resp_salt = [0u8; 16];
    fill_random(&mut resp_salt)?;
    let tx_subkey = derive_2022_session_subkey(&psk, &resp_salt, 16);
    let tx_key = build_aead_key(cipher, &tx_subkey)?;
    let mut tx_nonce = [0u8; NONCE_LEN];

    let c2r = async move {
        loop {
            let mut len_ct = [0u8; 2 + TAG_LEN];
            if let Err(err) = cli_r.read_exact(&mut len_ct).await {
                if err.kind() == io::ErrorKind::UnexpectedEof {
                    let _ = rem_w.shutdown().await;
                    return Ok::<(), io::Error>(());
                }
                return Err(err);
            }
            let _ = open_in_place(&rx_key, rx_nonce, &mut len_ct)?;
            increment_le_nonce(&mut rx_nonce);
            let chunk_len = usize::from(u16::from_be_bytes([len_ct[0], len_ct[1]]));
            let mut chunk_ct = vec![0u8; chunk_len + TAG_LEN];
            cli_r.read_exact(&mut chunk_ct).await?;
            let plain_len = open_in_place(&rx_key, rx_nonce, &mut chunk_ct)?;
            increment_le_nonce(&mut rx_nonce);
            rem_w.write_all(&chunk_ct[..plain_len]).await?;
        }
    };

    let r2c = async move {
        let mut sent_header = false;
        let mut buf = [0u8; 8192];
        loop {
            let n = rem_r.read(&mut buf).await?;
            if n == 0 {
                let _ = cli_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            let mut out = Vec::new();
            let chunk_u16 = u16::try_from(n).unwrap_or(u16::MAX);
            if !sent_header {
                sent_header = true;
                out.extend_from_slice(&resp_salt);
                let mut hdr = Vec::with_capacity(1 + 8 + 16 + 2);
                hdr.push(0x01); // SS2022_TCP_SERVER_TYPE
                hdr.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
                hdr.extend_from_slice(&req_salt);
                hdr.extend_from_slice(&chunk_u16.to_be_bytes());
                seal_append(&tx_key, tx_nonce, &hdr, &mut out)?;
                increment_le_nonce(&mut tx_nonce);
                seal_append(&tx_key, tx_nonce, &buf[..n], &mut out)?;
                increment_le_nonce(&mut tx_nonce);
            } else {
                seal_append(&tx_key, tx_nonce, &chunk_u16.to_be_bytes(), &mut out)?;
                increment_le_nonce(&mut tx_nonce);
                seal_append(&tx_key, tx_nonce, &buf[..n], &mut out)?;
                increment_le_nonce(&mut tx_nonce);
            }
            cli_w.write_all(&out).await?;
        }
    };

    let _ = tokio::join!(c2r, r2c);
    Ok(())
}

async fn run_ss2022_udp_server(
    udp_sock: Arc<UdpSocket>,
    psk: [u8; 16],
    domain_override_target: SocketAddr,
) -> io::Result<()> {
    let cipher = ShadowsocksCipher::Blake3_2022Aes128Gcm;
    let server_sid = random_nonzero_u64()?;
    let server_subkey = derive_2022_session_subkey(&psk, &server_sid.to_be_bytes(), 16);
    let server_aead = build_aead_key(cipher, &server_subkey)?;
    let mut server_pkt_id = 0u64;

    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, peer) = udp_sock.recv_from(&mut buf).await?;
        if n < 16 + 1 + 8 + 2 + TAG_LEN {
            continue;
        }
        let mut hdr = [0u8; 16];
        hdr.copy_from_slice(&buf[..16]);
        if aes_ecb_decrypt_block(&psk, &mut hdr).is_err() {
            continue;
        }
        let client_sid = u64::from_be_bytes([
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
        ]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&hdr[4..16]);

        let client_subkey = derive_2022_session_subkey(&psk, &client_sid.to_be_bytes(), 16);
        let Ok(client_aead) = build_aead_key(cipher, &client_subkey) else {
            continue;
        };
        let mut body = buf[16..n].to_vec();
        let Ok(plain_len) = open_in_place(&client_aead, nonce, &mut body) else {
            continue;
        };
        let plain = &body[..plain_len];
        if plain.len() < 11 || plain[0] != 0x00 {
            continue;
        }
        let pad_len = usize::from(u16::from_be_bytes([plain[9], plain[10]]));
        let addr_off = 11 + pad_len;
        if addr_off >= plain.len() {
            continue;
        }
        let Ok((target, addr_len)) = decode_target_addr(&plain[addr_off..]) else {
            continue;
        };
        let payload = &plain[addr_off + addr_len..];

        let dst_addr = match target.host {
            TargetHost::Ip(ip) => SocketAddr::new(ip, target.port),
            TargetHost::Domain(_) => domain_override_target,
        };
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await?;
        relay_sock.send_to(payload, dst_addr).await?;
        let mut reply_buf = vec![0u8; 65_535];
        let Ok(Ok((rn, _src))) =
            tokio::time::timeout(Duration::from_secs(2), relay_sock.recv_from(&mut reply_buf))
                .await
        else {
            continue;
        };

        let mut resp_hdr = [0u8; 16];
        resp_hdr[..8].copy_from_slice(&server_sid.to_be_bytes());
        resp_hdr[8..16].copy_from_slice(&server_pkt_id.to_be_bytes());
        server_pkt_id = server_pkt_id.saturating_add(1);

        let mut resp_nonce = [0u8; NONCE_LEN];
        resp_nonce.copy_from_slice(&resp_hdr[4..16]);
        let mut resp_hdr_enc = resp_hdr;
        aes_ecb_encrypt_block(&psk, &mut resp_hdr_enc)?;

        let mut resp_body = Vec::new();
        resp_body.push(0x01); // SS2022_UDP_SERVER_TYPE
        resp_body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        resp_body.extend_from_slice(&client_sid.to_be_bytes());
        resp_body.extend_from_slice(&0u16.to_be_bytes());
        let _ = encode_target_addr(&target, &mut resp_body);
        resp_body.extend_from_slice(&reply_buf[..rn]);

        let mut wire = Vec::with_capacity(16 + resp_body.len() + TAG_LEN);
        wire.extend_from_slice(&resp_hdr_enc);
        seal_append(&server_aead, resp_nonce, &resp_body, &mut wire)?;
        let _ = udp_sock.send_to(&wire, peer).await;
    }
}

/// Spawns a mock Telegram DC server expecting an un-secreted 64-byte `obfuscated2` init header
/// and echoing all decrypted MTProto inner payload bytes back over the reverse CTR keystream.
async fn spawn_mock_telegram_dc(expected_dc: i16) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock tg dc");
    let addr = listener.local_addr().expect("mock tg dc addr");
    let task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut init = [0u8; OBFUSCATED2_INIT_LEN];
                if sock.read_exact(&mut init).await.is_err() {
                    return;
                }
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

                let Ok(mut dec) = Aes256CtrDecryptor::new(dec_key, dec_iv) else {
                    return;
                };
                let Ok(mut enc) = Aes256CtrEncryptor::new(enc_key, enc_iv) else {
                    return;
                };

                let mut decrypted = init;
                if dec.apply_in_place(&mut decrypted).is_err() {
                    return;
                }
                let dc_id = i16::from_le_bytes([decrypted[60], decrypted[61]]);
                if dc_id != expected_dc {
                    return;
                }

                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if dec.apply_in_place(&mut buf[..n]).is_err()
                        || enc.apply_in_place(&mut buf[..n]).is_err()
                        || sock.write_all(&buf[..n]).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (addr, task)
}

/// Locates a sibling workspace binary (such as `velumctl`) next to the compiled test binary.
fn find_workspace_binary(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let target_dir = exe.parent()?.parent()?;
    let candidate = target_dir.join(name);
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

#[tokio::test]
async fn end_to_end_engine_inbounds_ss2022_ipv6_fakeip_cst_reload_and_velumctl() {
    let dir = TempTestDir::new("full");

    // 1. Start local targets: IPv4 TCP echo, IPv6 `[::1]` TCP echo, IPv4 UDP echo, mock Telegram
    //    DC 5, and an in-process SS-2022 server listening on IPv4 loopback.
    let (v4_echo_addr, v4_echo_task) =
        spawn_tcp_echo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;
    let (v6_echo_addr, v6_echo_task) =
        spawn_tcp_echo(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await;
    let (udp_echo_addr, udp_echo_task) =
        spawn_udp_echo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;
    let (tg_dc_addr, tg_dc_task) = spawn_mock_telegram_dc(5).await;
    let (ss_addr, ss_tcp_task, ss_udp_task) =
        spawn_ss2022_server(SS2022_PSK_BYTES, v4_echo_addr).await;

    // 2. Construct an `ee` Fake-TLS Telegram secret and write the initial profile with comments
    //    that must survive surgical CST mutations.
    let tg_key = [0x33u8; 16];
    let tg_cover = "example.com";
    let cfg_secret = MtProtoSecret::from_ee_parts(tg_key, tg_cover).expect("valid ee secret");
    let tg_secret_hex = cfg_secret.to_hex();

    // Pre-allocate an ephemeral port for MTProto so our `IN-PORT` rule can match it explicitly.
    let probe_mt_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
        l.local_addr().expect("addr").port()
    };

    let conf_path = dir.path().join("default.conf");
    let control_sock = dir.path().join("velumd.sock");
    let state_dir = dir.path().join("state");

    let initial_conf = format!(
        "# Velum end-to-end profile comment\n\
         [General]\n\
         http-listen = 127.0.0.1:0\n\
         socks5-listen = 127.0.0.1:0\n\
         mtproto-listen = 127.0.0.1:{probe_mt_port}\n\
         mtproto-secret = {}\n\
         ipv6 = false\n\
         ipv6-vif = false\n\
         udp-policy-not-supported-behaviour = REJECT\n\
         \n\
         [Proxy]\n\
         # Primary SS-2022 outbound\n\
         SSNode = ss, 127.0.0.1, {}, encrypt-method=2022-blake3-aes-128-gcm, password={SS2022_PSK_B64}, udp-relay=true\n\
         DirectAlt = direct\n\
         \n\
         [Proxy Group]\n\
         MainGroup = select, SSNode, DirectAlt\n\
         \n\
         [Rule]\n\
         # Preserve this rule comment across CST mutations\n\
         IN-PORT,{probe_mt_port},SSNode\n\
         DOMAIN-SUFFIX,ss.example.com,MainGroup\n\
         DOMAIN-SUFFIX,fakeip.example.org,MainGroup\n\
         IP-CIDR6,::1/128,SSNode,no-resolve\n\
         GEOIP,CN,DIRECT,no-resolve\n\
         FINAL,DIRECT\n",
        tg_secret_hex.as_str(),
        ss_addr.port(),
    );
    std::fs::write(&conf_path, &initial_conf).expect("write profile");

    // Configure deterministic GeoIP map classifying 127.0.0.1 as CN so plain HTTP tests GEOIP.
    let mut geo = StaticGeoAsnMap::new();
    geo.insert_country(
        IpCidrNet::v4(Ipv4Addr::LOCALHOST, 32).expect("v4 cidr"),
        "CN",
    );

    let cli = Cli {
        config: Some(conf_path.clone()),
        profile_dir: Some(dir.path().to_path_buf()),
        control_socket: control_sock.clone(),
        helper_engine_socket: dir.path().join("missing-helper.sock"),
        state_dir: Some(state_dir.clone()),
        dns_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        utun_mtu: None,
        check: false,
    };
    let options = EngineOptions {
        mtproto_dc_overrides: vec![(5, Some(tg_dc_addr), None)],
        geo_asn_override: Some(Arc::new(geo)),
        skip_control_peer_verify: false,
        allow_loopback_http_fetch: false,
    };
    let log_buffer = Arc::new(RedactedLogBuffer::new());
    let runtime = VelumRuntime::start(cli, options, log_buffer)
        .await
        .expect("start velumd runtime");
    let bound = runtime.bound_addrs().await;
    let http_addr = bound.http.expect("http bound");
    let socks5_addr = bound.socks5.expect("socks5 bound");
    let mtproto_addr = bound.mtproto.expect("mtproto bound");
    let dns_udp_addr = bound.dns_udp.expect("dns udp bound");

    // -------------------------------------------------------------------------
    // Test 1A: HTTP CONNECT routed via DOMAIN-SUFFIX -> MainGroup -> SSNode
    // -------------------------------------------------------------------------
    {
        let mut s = TcpStream::connect(http_addr).await.expect("connect http");
        let req = format!(
            "CONNECT api.ss.example.com:{} HTTP/1.1\r\nHost: api.ss.example.com:{}\r\n\r\n",
            v4_echo_addr.port(),
            v4_echo_addr.port()
        );
        s.write_all(req.as_bytes()).await.expect("write connect");
        let mut hdr = [0u8; 39];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut hdr))
            .await
            .expect("connect reply timeout")
            .expect("connect reply");
        assert_eq!(&hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        s.write_all(b"http-connect-ss2022").await.expect("write");
        let mut echo = [0u8; 19];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut echo))
            .await
            .expect("echo timeout")
            .expect("echo");
        assert_eq!(&echo, b"http-connect-ss2022");
    }

    // -------------------------------------------------------------------------
    // Test 1B: Inner IPv6 target `[::1]:<port>` carried through IPv4 SS-2022
    //          tunnel while `general.ipv6 = false` (Overlay vs Underlay IPv6!)
    // -------------------------------------------------------------------------
    {
        let mut s = TcpStream::connect(http_addr)
            .await
            .expect("connect http v6");
        let req = format!(
            "CONNECT [::1]:{} HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n",
            v6_echo_addr.port(),
            v6_echo_addr.port()
        );
        s.write_all(req.as_bytes()).await.expect("write connect v6");
        let mut hdr = [0u8; 39];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut hdr))
            .await
            .expect("v6 reply timeout")
            .expect("v6 reply");
        assert_eq!(&hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        s.write_all(b"inner-ipv6-over-v4-ss2022")
            .await
            .expect("write v6");
        let mut echo = [0u8; 25];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut echo))
            .await
            .expect("v6 echo timeout")
            .expect("v6 echo");
        assert_eq!(&echo, b"inner-ipv6-over-v4-ss2022");
    }

    // -------------------------------------------------------------------------
    // Test 1C: Plain HTTP origin-form routed via GEOIP,CN,DIRECT to loopback
    // -------------------------------------------------------------------------
    {
        let mut s = TcpStream::connect(http_addr)
            .await
            .expect("connect plain http");
        let req = format!(
            "GET /hello HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nProxy-Connection: keep-alive\r\n\r\n",
            v4_echo_addr.port()
        );
        s.write_all(req.as_bytes()).await.expect("write plain");
        s.shutdown().await.expect("shutdown write");
        let mut echoed = String::new();
        tokio::time::timeout(TEST_TIMEOUT, s.read_to_string(&mut echoed))
            .await
            .expect("plain timeout")
            .expect("plain read");
        assert!(echoed.starts_with("GET /hello HTTP/1.1\r\n"));
        assert!(!echoed.contains("Proxy-Connection"));
    }

    // -------------------------------------------------------------------------
    // Test 1D: SOCKS5 CONNECT + SOCKS5 UDP ASSOCIATE through SS-2022
    // -------------------------------------------------------------------------
    {
        // SOCKS5 CONNECT
        let mut s = TcpStream::connect(socks5_addr).await.expect("connect s5");
        s.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [0x05, 0x00]);

        let domain = b"socks.ss.example.com";
        let mut req = vec![
            0x05,
            0x01,
            0x00,
            0x03,
            u8::try_from(domain.len()).expect("len"),
        ];
        req.extend_from_slice(domain);
        req.extend_from_slice(&v4_echo_addr.port().to_be_bytes());
        s.write_all(&req).await.expect("s5 req");
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.expect("s5 rep");
        assert_eq!(rep[1], 0x00);

        s.write_all(b"socks5-tcp-ss2022").await.expect("s5 write");
        let mut echo = [0u8; 17];
        tokio::time::timeout(TEST_TIMEOUT, s.read_exact(&mut echo))
            .await
            .expect("s5 echo timeout")
            .expect("s5 echo");
        assert_eq!(&echo, b"socks5-tcp-ss2022");
    }
    {
        // SOCKS5 UDP ASSOCIATE over SS-2022 UDP
        let mut ctrl = TcpStream::connect(socks5_addr)
            .await
            .expect("connect s5 udp ctrl");
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
        let mut method = [0u8; 2];
        ctrl.read_exact(&mut method).await.expect("method");
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .expect("udp assoc");
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.expect("udp rep");
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
            relay_port,
        );

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind cli udp");
        let mut pkt = Vec::with_capacity(32);
        let IpAddr::V4(udp_v4) = udp_echo_addr.ip() else {
            panic!("expected IPv4 udp echo");
        };
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        pkt.extend_from_slice(&udp_v4.octets());
        pkt.extend_from_slice(&udp_echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"socks5-udp-ping");
        cli_udp.send_to(&pkt, relay_addr).await.expect("send udp");

        let mut rbuf = [0u8; 512];
        let (n, _) = tokio::time::timeout(TEST_TIMEOUT, cli_udp.recv_from(&mut rbuf))
            .await
            .expect("udp echo timeout")
            .expect("udp recv");
        let (_, _, payload) =
            velum_inbound::decode_socks5_udp_frame(&rbuf[..n]).expect("valid s5 udp frame");
        assert_eq!(payload, b"socks5-udp-ping");
    }

    // -------------------------------------------------------------------------
    // Test 1E: Telegram MTProto `ee` Fake-TLS client routed via IN-PORT -> SSNode
    // -------------------------------------------------------------------------
    {
        let inbound_secret =
            MtProtoInboundSecret::fake_tls_ee(tg_key, tg_cover).expect("valid ee inbound secret");
        let now_u32 = u32::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_secs(),
        )
        .expect("u32");
        let (ch, _client_random) =
            build_fake_tls_client_hello(&inbound_secret, tg_cover, now_u32, &[0xcd; 32])
                .expect("build client hello");

        let mut raw = TcpStream::connect(mtproto_addr)
            .await
            .expect("connect mtproto");
        raw.write_all(&ch).await.expect("write ch");

        // Read ServerHello + ChangeCipherSpec + ApplicationData server flight.
        for expected_type in [0x16u8, 0x14u8, 0x17u8] {
            let mut hdr = [0u8; 5];
            tokio::time::timeout(TEST_TIMEOUT, raw.read_exact(&mut hdr))
                .await
                .expect("mtproto srv hdr timeout")
                .expect("mtproto srv hdr");
            assert_eq!(hdr[0], expected_type);
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0u8; len];
            raw.read_exact(&mut body).await.expect("mtproto srv body");
        }

        raw.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await
            .expect("write ccs");
        let mut tls_stream = FakeTlsRecordStream::new(raw);
        let mut client_session =
            build_obfuscated2_client_init(&inbound_secret, PROTO_TAG_PADDED_INTERMEDIATE, 5)
                .expect("client init");
        tls_stream
            .write_all(&client_session.init_header)
            .await
            .expect("write init");

        let expected = b"mtproto-ee-through-velumd-ss2022";
        let mut cipher_msg = expected.to_vec();
        client_session
            .encryptor
            .apply_in_place(&mut cipher_msg)
            .expect("enc");
        tls_stream.write_all(&cipher_msg).await.expect("write msg");
        tls_stream.flush().await.expect("flush");

        let mut echoed = vec![0u8; expected.len()];
        tokio::time::timeout(TEST_TIMEOUT, tls_stream.read_exact(&mut echoed))
            .await
            .expect("mtproto echo timeout")
            .expect("mtproto echo");
        client_session
            .decryptor
            .apply_in_place(&mut echoed)
            .expect("dec");
        assert_eq!(echoed.as_slice(), expected);
    }

    // -------------------------------------------------------------------------
    // Test 2: Local DNS Fake-IP allocation + Fake-IP reverse recovery +
    //         ControlClient ListConnections Decision Inspector verification
    // -------------------------------------------------------------------------
    let fake_ip_v4 = {
        let query = DnsMessage::build_query(0x7788, "app.fakeip.example.org", RecordType::A)
            .expect("build dns query")
            .encode()
            .expect("encode dns query");
        let cli_dns = UdpSocket::bind("127.0.0.1:0").await.expect("bind dns cli");
        cli_dns
            .send_to(&query, dns_udp_addr)
            .await
            .expect("send dns query");
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(TEST_TIMEOUT, cli_dns.recv_from(&mut buf))
            .await
            .expect("dns reply timeout")
            .expect("dns recv");
        let resp = DnsMessage::parse(&buf[..n]).expect("parse dns resp");
        let ips = resp.extract_ips();
        assert_eq!(ips.len(), 1);
        assert!(velum_dns_fakeip::is_fake_ip(ips[0]));
        ips[0]
    };

    // Connect to the allocated Fake-IP over HTTP CONNECT; InboundRouter must reverse-map it back
    // to `app.fakeip.example.org` (`DomainSource::FakeIp`), match `DOMAIN-SUFFIX,fakeip.example.org`,
    // and route through `MainGroup -> SSNode`.
    {
        let mut s = TcpStream::connect(http_addr).await.expect("connect fakeip");
        let req = format!(
            "CONNECT {fake_ip_v4}:{} HTTP/1.1\r\nHost: {fake_ip_v4}:{}\r\n\r\n",
            v4_echo_addr.port(),
            v4_echo_addr.port()
        );
        s.write_all(req.as_bytes()).await.expect("write fakeip");
        let mut hdr = [0u8; 39];
        s.read_exact(&mut hdr).await.expect("read fakeip 200");
        assert_eq!(&hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        s.write_all(b"fakeip-ok").await.expect("write fakeip body");
        let mut echo = [0u8; 9];
        s.read_exact(&mut echo).await.expect("read fakeip echo");
        assert_eq!(&echo, b"fakeip-ok");
    }

    let mut rpc = ControlClient::connect_unix(&control_sock)
        .await
        .expect("connect control rpc");
    let conns = match rpc
        .request(ControlRequest::ListConnections {
            filter: ConnectionFilter {
                query: Some("fakeip.example.org".to_owned()),
                active_only: false,
                policy: None,
            },
        })
        .await
        .expect("list connections")
    {
        ControlResponse::Connections(list) => list,
        other => panic!("unexpected ListConnections response: {other:?}"),
    };
    let fake_flow = conns
        .iter()
        .find(|c| c.target_host == "app.fakeip.example.org")
        .expect("Fake-IP flow must appear in Decision Inspector");
    assert_eq!(fake_flow.domain_source, Some(DomainSource::FakeIp));
    assert!(
        fake_flow.rule_summary.contains("fakeip.example.org"),
        "rule_summary={}",
        fake_flow.rule_summary
    );
    assert_eq!(
        fake_flow.outbound_chain,
        vec!["MainGroup".to_owned(), "SSNode".to_owned()]
    );

    // -------------------------------------------------------------------------
    // Test 3: Open persistent TCP tunnel + SelectGroupMember persistence +
    //         two-way surgical CST ApplyConfigMutations + live hot reload
    //         WITHOUT dropping the open TCP tunnel!
    // -------------------------------------------------------------------------
    let mut persistent = TcpStream::connect(http_addr)
        .await
        .expect("open persistent tunnel");
    let open_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        v4_echo_addr.port(),
        v4_echo_addr.port()
    );
    persistent
        .write_all(open_req.as_bytes())
        .await
        .expect("write persistent connect");
    let mut ok_hdr = [0u8; 39];
    persistent
        .read_exact(&mut ok_hdr)
        .await
        .expect("read persistent 200");
    assert_eq!(&ok_hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    persistent
        .write_all(b"before-reload")
        .await
        .expect("write before reload");
    let mut before_buf = [0u8; 13];
    persistent
        .read_exact(&mut before_buf)
        .await
        .expect("read before reload");
    assert_eq!(&before_buf, b"before-reload");

    // Persist `SelectGroupMember` change (`MainGroup -> DirectAlt`).
    let sel_resp = rpc
        .request(ControlRequest::SelectGroupMember {
            group: "MainGroup".to_owned(),
            member: "DirectAlt".to_owned(),
        })
        .await
        .expect("select member");
    assert_eq!(sel_resp, ControlResponse::Ok);
    let persisted_json =
        std::fs::read_to_string(state_dir.join("select-state.json")).expect("read select-state");
    assert!(persisted_json.contains("DirectAlt"));

    // Apply surgical CST mutation (inserting a new rule) and trigger live hot reload.
    let mut_resp = rpc
        .request(ControlRequest::ApplyConfigMutations {
            mutations: vec![ConfigMutation::InsertRule {
                index: 0,
                rule_line: "DOMAIN,mutated.example.net,REJECT".to_owned(),
            }],
        })
        .await
        .expect("apply mutations");
    assert!(matches!(mut_resp, ControlResponse::CompiledProfile(_)));

    // Verify original CST comments survived on disk and `SelectGroupMember` survived hot reload!
    let updated_conf = std::fs::read_to_string(&conf_path).expect("read updated conf");
    assert!(updated_conf.contains("# Velum end-to-end profile comment"));
    assert!(updated_conf.contains("# Preserve this rule comment across CST mutations"));
    assert!(updated_conf.contains("DOMAIN,mutated.example.net,REJECT"));

    let policies_after = match rpc
        .request(ControlRequest::ListPolicies)
        .await
        .expect("list policies")
    {
        ControlResponse::Policies(p) => p,
        other => panic!("unexpected policies response: {other:?}"),
    };
    let main_grp = policies_after
        .groups
        .iter()
        .find(|g| g.name == "MainGroup")
        .expect("MainGroup present");
    assert_eq!(main_grp.selected.as_deref(), Some("DirectAlt"));

    // Verify the newly inserted rule is live via DryRunRule.
    let dry = match rpc
        .request(ControlRequest::DryRunRule {
            host: "mutated.example.net".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
        .expect("dry run")
    {
        ControlResponse::DryRunRule(r) => r,
        other => panic!("unexpected dry run response: {other:?}"),
    };
    assert_eq!(dry.action, "REJECT");

    // Verify the open TCP tunnel opened BEFORE the hot reload is still alive!
    persistent
        .write_all(b"after-hot-reload")
        .await
        .expect("write after reload");
    let mut after_buf = [0u8; 16];
    tokio::time::timeout(TEST_TIMEOUT, persistent.read_exact(&mut after_buf))
        .await
        .expect("persistent tunnel must survive hot reload")
        .expect("read after reload");
    assert_eq!(&after_buf, b"after-hot-reload");
    drop(persistent);

    // Verify Unix permissions: `state_dir` is 0o700 and `control_sock` is 0o666 (`[P0-2]`/`[P0-3]`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let state_mode = std::fs::metadata(&state_dir)
            .expect("stat state_dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o700, "state_dir must be 0o700");
        let sock_mode = std::fs::symlink_metadata(&control_sock)
            .expect("stat control_sock")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o666, "control_sock must be 0o666");
    }

    // Verify pre-write full validation rejects invalid chains/rules without overwriting `.conf`
    // (`[P1-2]`).
    {
        let before_disk = std::fs::read_to_string(&conf_path).expect("read conf before invalid");
        let bad_chain_conf = "[General]\nhttp-listen = 127.0.0.1:0\n\n\
            [Proxy]\nLoopA = ss, 127.0.0.1, 443, encrypt-method=aes-128-gcm, password=pw, underlying-proxy=LoopB\n\
            LoopB = ss, 127.0.0.1, 444, encrypt-method=aes-128-gcm, password=pw, underlying-proxy=LoopA\n\n\
            [Rule]\nFINAL,DIRECT\n";
        let resp = rpc
            .request(ControlRequest::SaveRawProfile {
                content: bad_chain_conf.to_owned(),
            })
            .await
            .expect("save raw invalid chain");
        assert!(
            matches!(resp, ControlResponse::Error { .. }),
            "expected error for cyclic proxy chain, got {resp:?}"
        );
        let after_disk = std::fs::read_to_string(&conf_path).expect("read conf after invalid");
        assert_eq!(
            after_disk, before_disk,
            "invalid SaveRawProfile must not overwrite on-disk .conf"
        );

        let bad_mut_resp = rpc
            .request(ControlRequest::ApplyConfigMutations {
                mutations: vec![ConfigMutation::InsertRule {
                    index: 0,
                    rule_line: "IP-CIDR,not-a-valid-cidr,DIRECT".to_owned(),
                }],
            })
            .await
            .expect("apply invalid rule mutation");
        assert!(
            matches!(bad_mut_resp, ControlResponse::Error { .. }),
            "expected error for invalid rule mutation, got {bad_mut_resp:?}"
        );
        let after_mut_disk =
            std::fs::read_to_string(&conf_path).expect("read conf after invalid mutation");
        assert_eq!(
            after_mut_disk, before_disk,
            "invalid ApplyConfigMutations must not overwrite on-disk .conf"
        );
    }

    // -------------------------------------------------------------------------
    // Test 4: Offline `velumctl check`, `velumctl import-surge`, and
    //         `velumctl tg-link` CLI execution (when `velumctl` binary is built)
    // -------------------------------------------------------------------------
    if let Some(velumctl_bin) = find_workspace_binary("velumctl") {
        let check_out = Command::new(&velumctl_bin)
            .args(["check", conf_path.to_str().expect("utf8 path")])
            .output()
            .expect("run velumctl check");
        assert!(
            check_out.status.success(),
            "velumctl check failed: {}",
            String::from_utf8_lossy(&check_out.stderr)
        );
        assert!(String::from_utf8_lossy(&check_out.stdout).contains("profile OK"));

        let tg_out = Command::new(&velumctl_bin)
            .args(["tg-link", "--config", conf_path.to_str().expect("utf8")])
            .output()
            .expect("run velumctl tg-link");
        assert!(
            tg_out.status.success(),
            "velumctl tg-link failed: {}",
            String::from_utf8_lossy(&tg_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&tg_out.stdout).contains("tg://proxy?server=127.0.0.1&port=")
        );

        let surge_src = dir.path().join("surge.conf");
        let bauta_toml = dir.path().join("node.toml");
        let imported_out = dir.path().join("imported.conf");
        std::fs::write(
            &bauta_toml,
            "[server]\naddress = \"198.51.100.10:443\"\nsni = \"bauta.example.com\"\n\
             certificate_sha256 = \"00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\"\n\
             [auth]\nusername = \"u\"\npassword = \"p\"\n",
        )
        .expect("write bauta.toml");
        std::fs::write(
            &surge_src,
            "# Surge sample\n[General]\nhttp-listen = 127.0.0.1:6152\n\n\
             [Proxy]\nBautaExt = external, exec = \"/usr/local/bin/bauta\", args = \"--config /etc/bauta/node.toml\"\n\n\
             [Rule]\nFINAL,BautaExt\n",
        )
        .expect("write surge.conf");

        let import_out = Command::new(&velumctl_bin)
            .args([
                "import-surge",
                surge_src.to_str().expect("utf8"),
                "--bauta-toml",
                &format!("/etc/bauta/node.toml={}", bauta_toml.display()),
                "--out",
                imported_out.to_str().expect("utf8"),
            ])
            .output()
            .expect("run velumctl import-surge");
        assert!(
            import_out.status.success(),
            "velumctl import-surge failed: {}",
            String::from_utf8_lossy(&import_out.stderr)
        );
        let imported_text = std::fs::read_to_string(&imported_out).expect("read imported");
        assert!(imported_text.contains("# Surge sample"));
        assert!(imported_text.contains("BautaExt = bauta, 198.51.100.10, 443"));
        assert!(imported_text.contains("udp-policy-not-supported-behaviour = REJECT"));
    }

    // Graceful shutdown removes control socket cleanly.
    runtime.shutdown().await;
    assert!(!control_sock.exists());

    v4_echo_task.abort();
    v6_echo_task.abort();
    udp_echo_task.abort();
    tg_dc_task.abort();
    ss_tcp_task.abort();
    ss_udp_task.abort();
}

/// Short `/tmp/velum-e2e-...` temporary directory keeping Unix socket paths well below macOS's
/// 104-byte `sun_path` limit.
struct ShortTmpDir {
    path: PathBuf,
}

impl ShortTmpDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/velum-e2e-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create short tmp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ShortTmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Test [`PrivilegedSystemBackend`] backed by real `AF_UNIX` `SOCK_DGRAM` socket pairs so
/// `SCM_RIGHTS` transfers preserve datagram packet boundaries for [`AsyncTunDevice`], while
/// delegating all privileged call recording to [`MockSystemBackend`].
struct TestDatagramHelperBackend {
    inner: MockSystemBackend,
    next_utun: AtomicU32,
    peer_ends: Mutex<Vec<(ValidatedIfName, OwnedFd)>>,
}

impl TestDatagramHelperBackend {
    fn new() -> Self {
        Self {
            inner: MockSystemBackend::new(),
            next_utun: AtomicU32::new(7),
            peer_ends: Mutex::new(Vec::new()),
        }
    }

    fn take_last_utun_peer(&self) -> Option<(ValidatedIfName, OwnedFd)> {
        self.peer_ends
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop()
    }
}

impl PrivilegedSystemBackend for TestDatagramHelperBackend {
    fn open_utun(&self, mtu: u16, _ipv6_vif: bool) -> anyhow::Result<(ValidatedIfName, OwnedFd)> {
        if !(MIN_UTUN_MTU..=MAX_UTUN_MTU).contains(&mtu) {
            anyhow::bail!("MTU {mtu} outside {MIN_UTUN_MTU}..={MAX_UTUN_MTU}");
        }
        let idx = self.next_utun.fetch_add(1, Ordering::Relaxed);
        let name = ValidatedIfName::parse(&format!("utun{idx}"))
            .map_err(|err| anyhow::anyhow!("invalid mock utun name: {err}"))?;
        let (client_dgram, peer_dgram) = UnixDatagram::pair()?;
        let client_fd = OwnedFd::from(client_dgram);
        let peer_fd = OwnedFd::from(peer_dgram);
        self.peer_ends
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((name.clone(), peer_fd));
        Ok((name, client_fd))
    }

    fn configure_utun_addresses(
        &self,
        utun_name: &ValidatedIfName,
        mtu: u16,
        ipv6_vif: bool,
    ) -> anyhow::Result<()> {
        self.inner
            .configure_utun_addresses(utun_name, mtu, ipv6_vif)
    }

    fn set_routes(&self, plan: &RoutePlan) -> anyhow::Result<()> {
        self.inner.set_routes(plan)
    }

    fn clear_routes(&self) -> anyhow::Result<()> {
        self.inner.clear_routes()
    }

    fn installed_routes(&self) -> Vec<PlannedRoute> {
        self.inner.installed_routes()
    }

    fn restore_installed_routes(&self, routes: Vec<PlannedRoute>) {
        self.inner.restore_installed_routes(routes);
    }

    fn publish_dns(&self, spec: &DnsPublishSpec) -> anyhow::Result<()> {
        self.inner.publish_dns(spec)
    }

    fn unpublish_dns(&self) -> anyhow::Result<()> {
        self.inner.unpublish_dns()
    }

    fn discover_dynamic_pf_interfaces(&self) -> (Vec<String>, Vec<String>) {
        self.inner.discover_dynamic_pf_interfaces()
    }

    fn apply_pf_anchor(
        &self,
        ruleset: &str,
        existing_token: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        self.inner.apply_pf_anchor(ruleset, existing_token)
    }

    fn disable_pf_anchor(&self, token: Option<&str>) -> anyhow::Result<()> {
        self.inner.disable_pf_anchor(token)
    }

    fn flush_non_velum_states(&self, velum_user: &str) -> anyhow::Result<()> {
        self.inner.flush_non_velum_states(velum_user)
    }

    fn set_system_proxy(&self, spec: &SystemProxySpec) -> anyhow::Result<()> {
        self.inner.set_system_proxy(spec)
    }

    fn clear_system_proxy(&self) -> anyhow::Result<()> {
        self.inner.clear_system_proxy()
    }
}

/// Spawns a paired loopback TCP + UDP echo server sharing the same IPv4 port so domain-override
/// targets in the in-process SS-2022 server serve both TCP and UDP tests.
async fn spawn_tcp_udp_echo_pair() -> (SocketAddr, JoinHandle<()>, JoinHandle<()>) {
    let (tcp_listener, udp_sock, bound_addr) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo udp");
        let addr = udp.local_addr().expect("echo udp addr");
        if let Ok(tcp) = TcpListener::bind(addr).await {
            break (tcp, udp, addr);
        }
    };

    let tcp_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_listener.accept().await {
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

    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    (bound_addr, tcp_task, udp_task)
}

async fn recv_next_tun_packet(
    peer_tun: &AsyncTunDevice,
    queue: &mut VecDeque<PacketBuf>,
) -> PacketBuf {
    if let Some(pkt) = queue.pop_front() {
        return pkt;
    }
    let mut batch = Vec::new();
    let count = tokio::time::timeout(TEST_TIMEOUT, peer_tun.recv_packets(&mut batch, 16))
        .await
        .expect("timed out waiting for utun packet")
        .expect("utun recv_packets failed");
    assert!(count > 0, "expected at least one utun packet");
    queue.extend(batch);
    queue.pop_front().expect("non-empty batch")
}

#[tokio::test]
async fn enhanced_mode_utun_dns_virtual_tcp_udp_and_lockdown_lifecycle() {
    let dir = ShortTmpDir::new("enh");

    // 1. Start local TCP+UDP echo pair and in-process SS-2022 server.
    let (echo_addr, tcp_echo_task, udp_echo_task) = spawn_tcp_udp_echo_pair().await;
    let (ss_addr, ss_tcp_task, ss_udp_task) =
        spawn_ss2022_server(SS2022_PSK_BYTES, echo_addr).await;

    // 2. Start unprivileged `velum_helper::HelperDaemon` backed by `TestDatagramHelperBackend`.
    let helper_engine_sock = dir.path().join("helper-engine.sock");
    let helper_admin_sock = dir.path().join("helper-admin.sock");
    let helper_state_file = dir.path().join("lockdown-state.json");
    let backend = Arc::new(TestDatagramHelperBackend::new());
    let helper_cfg = HelperServerConfig {
        engine_socket: helper_engine_sock.clone(),
        admin_socket: helper_admin_sock.clone(),
        state_file: helper_state_file,
        velum_user: "_velum".to_owned(),
        engine_auth_policy: PeerAuthPolicy::SameUid,
        admin_auth_policy: PeerAuthPolicy::SameUid,
        captive_poll_interval: DEFAULT_CAPTIVE_POLL_INTERVAL,
    };
    let backend_clone = Arc::clone(&backend);
    let backend_trait: Arc<dyn PrivilegedSystemBackend> = backend_clone;
    let helper = HelperDaemon::start(helper_cfg, backend_trait)
        .await
        .expect("start HelperDaemon");

    // 3. Write profile with `vif-lockdown = true`, SS-2022 outbound, and domain rules.
    let conf_path = dir.path().join("default.conf");
    let control_sock = dir.path().join("velumd.sock");
    let state_dir = dir.path().join("state");
    let conf_text = format!(
        "[General]\n\
         http-listen = 127.0.0.1:0\n\
         ipv6 = false\n\
         ipv6-vif = false\n\
         vif-lockdown = true\n\
         udp-policy-not-supported-behaviour = REJECT\n\
         \n\
         [Proxy]\n\
         SSNode = ss, 127.0.0.1, {}, encrypt-method=2022-blake3-aes-128-gcm, password={SS2022_PSK_B64}, udp-relay=true\n\
         \n\
         [Rule]\n\
         DOMAIN,rst-only.example,REJECT\n\
         DOMAIN-SUFFIX,app.example,SSNode\n\
         FINAL,DIRECT\n",
        ss_addr.port()
    );
    std::fs::write(&conf_path, &conf_text).expect("write enhanced profile");

    let cli = Cli {
        config: Some(conf_path),
        profile_dir: Some(dir.path().to_path_buf()),
        control_socket: control_sock.clone(),
        helper_engine_socket: helper_engine_sock,
        state_dir: Some(state_dir),
        dns_listen: None,
        utun_mtu: None,
        check: false,
    };
    let log_buffer = Arc::new(RedactedLogBuffer::new());
    let runtime = VelumRuntime::start(cli, EngineOptions::default(), log_buffer)
        .await
        .expect("start velumd runtime");

    let mut rpc = ControlClient::connect_unix(&control_sock)
        .await
        .expect("connect control rpc");

    // 4. Enable Enhanced Mode and verify Overview telemetry + helper backend state.
    let enable_resp = rpc
        .request(ControlRequest::SetEnhancedMode { enabled: true })
        .await
        .expect("SetEnhancedMode enable");
    assert_eq!(enable_resp, ControlResponse::Ok);

    let overview = match rpc
        .request(ControlRequest::GetOverview)
        .await
        .expect("GetOverview")
    {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected GetOverview response: {other:?}"),
    };
    assert!(overview.enhanced_mode_enabled);
    assert_eq!(overview.utun_interface.as_deref(), Some("utun7"));
    assert_eq!(overview.utun_mtu, Some(validated_default_utun_mtu()));
    assert_eq!(overview.lockdown_state, LockdownState::ArmedLockdown);
    assert!(overview.pf_anchor_active);

    backend.inner.inspect(|log| {
        assert_eq!(log.configured_utuns.len(), 1);
        assert_eq!(log.route_plans.len(), 1);
        assert_eq!(log.published_dns.len(), 1);
        assert!(!log.applied_pf_rules.is_empty());
    });

    let (peer_name, peer_fd) = backend
        .take_last_utun_peer()
        .expect("expected mock utun peer fd");
    assert_eq!(peer_name.as_str(), "utun7");
    let peer_tun = AsyncTunDevice::from_owned_fd(
        peer_fd,
        "utun7-peer".to_owned(),
        validated_default_utun_mtu(),
    )
    .expect("wrap peer utun fd");
    let mut rx_queue = VecDeque::new();

    // 5. Raw IPv4 + UDP port-53 DNS query for `app.example` -> Fake-IP `198.18.x.y`.
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
    let dns_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), 53);
    let fake_ip = {
        let query_wire = DnsMessage::build_query(0x5151, "app.example", RecordType::A)
            .expect("build dns query")
            .encode()
            .expect("encode dns query");
        let dns_cli = SocketAddr::new(client_ip, 40_001);
        let req_pkt = build_udp_packet(dns_cli, dns_dst, &query_wire).expect("build udp dns pkt");
        peer_tun
            .send_packets(&[req_pkt])
            .await
            .expect("send udp dns pkt");

        let reply_pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
        let (ip_hdr, l4) = parse_ip(reply_pkt.payload()).expect("parse dns reply ip");
        assert_eq!(ip_hdr.protocol(), IPPROTO_UDP);
        assert_eq!(ip_hdr.src_ip(), dns_dst.ip());
        assert_eq!(ip_hdr.dst_ip(), client_ip);
        let (udp_hdr, udp_payload) =
            parse_udp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse dns reply udp");
        assert_eq!(udp_hdr.src_port, 53);
        assert_eq!(udp_hdr.dst_port, 40_001);

        let dns_resp = DnsMessage::parse(udp_payload).expect("parse dns reply");
        let ips = dns_resp.extract_ips();
        assert_eq!(ips.len(), 1);
        assert!(velum_dns_fakeip::is_fake_ip(ips[0]));
        ips[0]
    };

    // 5B. Raw IPv4 + TCP port-53 RFC 1035 DNS query over `utun` -> 2-byte length-prefixed reply.
    {
        let query_wire = DnsMessage::build_query(0x5152, "tcpdns.app.example", RecordType::A)
            .expect("build tcp dns query")
            .encode()
            .expect("encode tcp dns query");
        let mut framed_query = Vec::with_capacity(2 + query_wire.len());
        framed_query.extend_from_slice(
            &u16::try_from(query_wire.len())
                .expect("dns query len u16")
                .to_be_bytes(),
        );
        framed_query.extend_from_slice(&query_wire);

        let tcp_dns_cli = SocketAddr::new(client_ip, 40_053);
        let cli_isn: u32 = 5_000;
        let syn = build_tcp_packet(
            tcp_dns_cli,
            dns_dst,
            &TcpSegmentSpec {
                seq: cli_isn,
                ack: 0,
                flags: TCP_SYN,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .expect("build tcp dns SYN");
        peer_tun
            .send_packets(&[syn])
            .await
            .expect("send tcp dns SYN");

        let syn_ack = loop {
            let pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(pkt.payload()).expect("parse tcp dns SYN|ACK ip");
            if ip_hdr.protocol() != IPPROTO_TCP {
                continue;
            }
            let (hdr, _) =
                parse_tcp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse tcp dns SYN|ACK");
            if hdr.dst_port == 40_053 {
                assert!(hdr.is_syn() && hdr.is_ack());
                break hdr;
            }
        };
        let srv_seq = syn_ack.seq.wrapping_add(1);
        let ack = build_tcp_packet(
            tcp_dns_cli,
            dns_dst,
            &TcpSegmentSpec {
                seq: cli_isn.wrapping_add(1),
                ack: srv_seq,
                flags: TCP_ACK,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .expect("build tcp dns ACK");
        let psh = build_tcp_packet(
            tcp_dns_cli,
            dns_dst,
            &TcpSegmentSpec {
                seq: cli_isn.wrapping_add(1),
                ack: srv_seq,
                flags: TCP_PSH | TCP_ACK,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &framed_query,
        )
        .expect("build tcp dns PSH|ACK");
        peer_tun
            .send_packets(&[ack, psh])
            .await
            .expect("send tcp dns query");

        let mut resp_bytes = Vec::new();
        loop {
            if resp_bytes.len() >= 2 {
                let expected = usize::from(u16::from_be_bytes([resp_bytes[0], resp_bytes[1]]));
                if resp_bytes.len() >= 2 + expected {
                    let dns_resp =
                        DnsMessage::parse(&resp_bytes[2..2 + expected]).expect("parse tcp dns");
                    let ips = dns_resp.extract_ips();
                    assert_eq!(ips.len(), 1);
                    assert!(velum_dns_fakeip::is_fake_ip(ips[0]));
                    break;
                }
            }
            let pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(pkt.payload()).expect("parse tcp dns reply ip");
            if ip_hdr.protocol() != IPPROTO_TCP {
                continue;
            }
            let (hdr, seg) =
                parse_tcp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse tcp dns reply");
            if hdr.dst_port == 40_053 && !seg.is_empty() {
                resp_bytes.extend_from_slice(seg);
            }
        }

        let fin = build_tcp_packet(
            tcp_dns_cli,
            dns_dst,
            &TcpSegmentSpec {
                seq: cli_isn
                    .wrapping_add(1)
                    .wrapping_add(u32::try_from(framed_query.len()).expect("len u32")),
                ack: srv_seq.wrapping_add(u32::try_from(resp_bytes.len()).expect("resp len u32")),
                flags: TCP_FIN | TCP_ACK,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .expect("build tcp dns FIN");
        peer_tun
            .send_packets(&[fin])
            .await
            .expect("send tcp dns FIN");
    }

    // 6. Raw IPv4 + TCP 3-way handshake + payload echo through VirtualTcp -> InboundRouter
    //    (Fake-IP reverse recovery) -> SS-2022 -> TCP echo server.
    {
        let tcp_cli = SocketAddr::new(client_ip, 41_001);
        let tcp_dst = SocketAddr::new(fake_ip, echo_addr.port());
        let client_isn: u32 = 10_000;

        let syn = build_tcp_packet(
            tcp_cli,
            tcp_dst,
            &TcpSegmentSpec {
                seq: client_isn,
                ack: 0,
                flags: TCP_SYN,
                window: 65_535,
                options: TcpOptions {
                    mss: Some(1460),
                    window_scale: Some(0),
                },
            },
            &[],
        )
        .expect("build SYN");
        peer_tun.send_packets(&[syn]).await.expect("send SYN");

        let syn_ack_hdr = loop {
            let syn_ack_pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(syn_ack_pkt.payload()).expect("parse SYN|ACK ip");
            if ip_hdr.protocol() != IPPROTO_TCP {
                continue;
            }
            let (hdr, _) =
                parse_tcp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse SYN|ACK tcp");
            if hdr.dst_port == 41_001 {
                break hdr;
            }
        };
        assert!(syn_ack_hdr.is_syn() && syn_ack_hdr.is_ack());
        assert_eq!(syn_ack_hdr.ack, client_isn.wrapping_add(1));
        let server_seq = syn_ack_hdr.seq.wrapping_add(1);

        let ack = build_tcp_packet(
            tcp_cli,
            tcp_dst,
            &TcpSegmentSpec {
                seq: client_isn.wrapping_add(1),
                ack: server_seq,
                flags: TCP_ACK,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .expect("build ACK");
        let payload = b"hello-utun-virtual-tcp";
        let data_pkt = build_tcp_packet(
            tcp_cli,
            tcp_dst,
            &TcpSegmentSpec {
                seq: client_isn.wrapping_add(1),
                ack: server_seq,
                flags: TCP_PSH | TCP_ACK,
                window: 65_535,
                options: TcpOptions::default(),
            },
            payload,
        )
        .expect("build PSH|ACK");
        peer_tun
            .send_packets(&[ack, data_pkt])
            .await
            .expect("send ACK + PSH|ACK");

        let mut echoed = Vec::new();
        let mut expected_srv_seq = server_seq;
        while echoed.len() < payload.len() {
            let pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(pkt.payload()).expect("parse tcp reply ip");
            if ip_hdr.protocol() != IPPROTO_TCP {
                continue;
            }
            let (tcp_hdr, seg_payload) =
                parse_tcp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse tcp reply");
            if tcp_hdr.dst_port != 41_001 {
                continue;
            }
            assert!(!tcp_hdr.is_rst(), "unexpected TCP RST during echo flow");
            if !seg_payload.is_empty() {
                echoed.extend_from_slice(seg_payload);
                expected_srv_seq = expected_srv_seq
                    .wrapping_add(u32::try_from(seg_payload.len()).expect("len u32"));
            }
        }
        assert_eq!(echoed.as_slice(), payload);

        // Send FIN|ACK to close the virtual TCP flow cleanly.
        let fin = build_tcp_packet(
            tcp_cli,
            tcp_dst,
            &TcpSegmentSpec {
                seq: client_isn
                    .wrapping_add(1)
                    .wrapping_add(u32::try_from(payload.len()).expect("len u32")),
                ack: expected_srv_seq,
                flags: TCP_FIN | TCP_ACK,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .expect("build FIN|ACK");
        peer_tun.send_packets(&[fin]).await.expect("send FIN|ACK");
    }

    // Verify Decision Inspector recorded `InboundSource::Tun` + `DomainSource::FakeIp`.
    let conns = match rpc
        .request(ControlRequest::ListConnections {
            filter: ConnectionFilter {
                query: Some("app.example".to_owned()),
                active_only: false,
                policy: None,
            },
        })
        .await
        .expect("ListConnections")
    {
        ControlResponse::Connections(list) => list,
        other => panic!("unexpected ListConnections response: {other:?}"),
    };
    let tun_flow = conns
        .iter()
        .find(|c| c.inbound == InboundSource::Tun && c.target_host == "app.example")
        .expect("TUN VirtualTcp flow must appear in ListConnections");
    assert_eq!(tun_flow.domain_source, Some(DomainSource::FakeIp));
    assert_eq!(tun_flow.outbound_chain, vec!["SSNode".to_owned()]);

    // 7. Raw IPv4 + UDP packet through `utun` -> UdpNatTable -> InboundRouter -> SS-2022 UDP.
    {
        let udp_cli = SocketAddr::new(client_ip, 42_001);
        let udp_dst = SocketAddr::new(fake_ip, echo_addr.port());
        let udp_payload = b"hello-utun-udp-nat";
        let udp_pkt = build_udp_packet(udp_cli, udp_dst, udp_payload).expect("build udp pkt");
        peer_tun
            .send_packets(&[udp_pkt])
            .await
            .expect("send udp pkt");

        let echoed_udp = loop {
            let pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(pkt.payload()).expect("parse udp echo ip");
            if ip_hdr.protocol() != IPPROTO_UDP {
                // Skip trailing TCP FIN/ACK frames from the closed virtual TCP flow above.
                continue;
            }
            let (udp_hdr, payload) =
                parse_udp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse udp echo");
            if udp_hdr.src_port == echo_addr.port() && udp_hdr.dst_port == 42_001 {
                assert_eq!(ip_hdr.src_ip(), fake_ip);
                assert_eq!(ip_hdr.dst_ip(), client_ip);
                break payload.to_vec();
            }
        };
        assert_eq!(echoed_udp.as_slice(), udp_payload);
    }

    // 8. Pre-SYN rejection (`DOMAIN,rst-only.example,REJECT`) emits instant `TCP RST|ACK` with
    //    zero PCB allocation.
    {
        let query_wire = DnsMessage::build_query(0x5252, "rst-only.example", RecordType::A)
            .expect("build rst dns query")
            .encode()
            .expect("encode rst dns query");
        let dns_cli = SocketAddr::new(client_ip, 40_002);
        let req_pkt = build_udp_packet(dns_cli, dns_dst, &query_wire).expect("build rst dns pkt");
        peer_tun
            .send_packets(&[req_pkt])
            .await
            .expect("send rst dns pkt");

        let rst_fake_ip = loop {
            let pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(pkt.payload()).expect("parse rst dns reply ip");
            if ip_hdr.protocol() != IPPROTO_UDP {
                continue;
            }
            let (udp_hdr, payload) =
                parse_udp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse rst dns reply");
            if udp_hdr.dst_port == 40_002 {
                let dns_resp = DnsMessage::parse(payload).expect("parse rst dns resp");
                let ips = dns_resp.extract_ips();
                assert_eq!(ips.len(), 1);
                break ips[0];
            }
        };

        let syn = build_tcp_packet(
            SocketAddr::new(client_ip, 43_001),
            SocketAddr::new(rst_fake_ip, 443),
            &TcpSegmentSpec {
                seq: 77_000,
                ack: 0,
                flags: TCP_SYN,
                window: 65_535,
                options: TcpOptions::default(),
            },
            &[],
        )
        .expect("build rejected SYN");
        peer_tun
            .send_packets(&[syn])
            .await
            .expect("send rejected SYN");

        loop {
            let pkt = recv_next_tun_packet(&peer_tun, &mut rx_queue).await;
            let (ip_hdr, l4) = parse_ip(pkt.payload()).expect("parse rst ip");
            if ip_hdr.protocol() != IPPROTO_TCP {
                continue;
            }
            let (tcp_hdr, _) = parse_tcp(ip_hdr.src_ip(), ip_hdr.dst_ip(), l4).expect("parse rst");
            if tcp_hdr.dst_port == 43_001 {
                assert!(
                    tcp_hdr.is_rst() && tcp_hdr.is_ack(),
                    "expected immediate RST|ACK on REJECT SYN, got flags=0x{:02x}",
                    tcp_hdr.flags
                );
                assert_eq!(tcp_hdr.ack, 77_001);
                break;
            }
        }
    }

    // 9. Trigger temporary captive-portal bypass via `ControlRequest::TriggerCaptiveBypass`
    //    (executed over the active `helper-engine.sock` session, never `helper-admin.sock`).
    let bypass_resp = rpc
        .request(ControlRequest::TriggerCaptiveBypass { duration_secs: 30 })
        .await
        .expect("TriggerCaptiveBypass");
    assert_eq!(bypass_resp, ControlResponse::Ok);

    let bypass_overview = match rpc
        .request(ControlRequest::GetOverview)
        .await
        .expect("GetOverview after bypass")
    {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected GetOverview response: {other:?}"),
    };
    assert!(
        matches!(
            bypass_overview.lockdown_state,
            LockdownState::CaptivePortalBypass { remaining_secs } if remaining_secs > 0 && remaining_secs <= 30
        ),
        "expected CaptivePortalBypass, got {:?}",
        bypass_overview.lockdown_state
    );

    // 10. Explicitly disable Enhanced Mode -> clean `Disarmed` teardown (`unpublish_dns`,
    //     `clear_routes`, `disarm_pf`).
    let disable_resp = rpc
        .request(ControlRequest::SetEnhancedMode { enabled: false })
        .await
        .expect("SetEnhancedMode disable");
    assert_eq!(disable_resp, ControlResponse::Ok);

    let disarmed_overview = match rpc
        .request(ControlRequest::GetOverview)
        .await
        .expect("GetOverview after disable")
    {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected GetOverview response: {other:?}"),
    };
    assert!(!disarmed_overview.enhanced_mode_enabled);
    assert_eq!(disarmed_overview.utun_interface, None);
    assert_eq!(disarmed_overview.utun_mtu, None);
    assert!(!disarmed_overview.pf_anchor_active);
    assert_eq!(disarmed_overview.lockdown_state, LockdownState::Disarmed);
    assert!(disarmed_overview.traffic_totals.dns_queries >= 2);

    backend.inner.inspect(|log| {
        assert!(log.unpublish_dns_count >= 1);
        assert!(log.clear_routes_count >= 1);
        assert!(!log.disabled_pf_tokens.is_empty());
    });
    assert_eq!(
        helper.current_ipc_state().await,
        LockdownModeState::Disarmed
    );

    // 11. Re-enable Enhanced Mode with `vif-lockdown = true` and shut down `velumd` without
    //     disabling Enhanced Mode -> `velum-helper` must hold fail-closed `LockdownHold` (V001).
    let reenable_resp = rpc
        .request(ControlRequest::SetEnhancedMode { enabled: true })
        .await
        .expect("re-enable Enhanced Mode");
    assert_eq!(reenable_resp, ControlResponse::Ok);
    drop(rpc);
    drop(peer_tun);

    runtime.shutdown().await;

    let mut held = false;
    for _ in 0..40 {
        if helper.current_ipc_state().await == LockdownModeState::LockdownHold {
            held = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        held,
        "velum-helper must enter LockdownHold when velumd shuts down under vif-lockdown, got {:?}",
        helper.current_ipc_state().await
    );

    helper.shutdown().await;
    tcp_echo_task.abort();
    udp_echo_task.abort();
    ss_tcp_task.abort();
    ss_udp_task.abort();
}

#[tokio::test]
async fn hot_reload_reconciles_enhanced_mode_pf_routes_and_startup_lockdown_sync() {
    let dir = ShortTmpDir::new("reload");
    let helper_engine_sock = dir.path().join("helper-engine.sock");
    let helper_admin_sock = dir.path().join("helper-admin.sock");
    let helper_state_file = dir.path().join("lockdown-state.json");
    let backend = Arc::new(TestDatagramHelperBackend::new());
    let helper_cfg = HelperServerConfig {
        engine_socket: helper_engine_sock.clone(),
        admin_socket: helper_admin_sock,
        state_file: helper_state_file,
        velum_user: "_velum".to_owned(),
        engine_auth_policy: PeerAuthPolicy::SameUid,
        admin_auth_policy: PeerAuthPolicy::SameUid,
        captive_poll_interval: DEFAULT_CAPTIVE_POLL_INTERVAL,
    };
    let backend_clone = Arc::clone(&backend);
    let backend_trait: Arc<dyn PrivilegedSystemBackend> = backend_clone;
    let helper = HelperDaemon::start(helper_cfg, backend_trait)
        .await
        .expect("start HelperDaemon");

    let conf_path = dir.path().join("default.conf");
    let control_sock = dir.path().join("velumd.sock");
    let state_dir = dir.path().join("state");
    let initial_conf = "\
        [General]\n\
        http-listen = 127.0.0.1:0\n\
        ipv6 = false\n\
        ipv6-vif = false\n\
        vif-lockdown = false\n\
        udp-policy-not-supported-behaviour = REJECT\n\
        \n\
        [Rule]\n\
        FINAL,DIRECT\n";
    std::fs::write(&conf_path, initial_conf).expect("write initial profile");

    let cli = Cli {
        config: Some(conf_path.clone()),
        profile_dir: Some(dir.path().to_path_buf()),
        control_socket: control_sock.clone(),
        helper_engine_socket: helper_engine_sock.clone(),
        state_dir: Some(state_dir.clone()),
        dns_listen: None,
        utun_mtu: None,
        check: false,
    };
    let runtime = VelumRuntime::start(
        cli,
        EngineOptions::default(),
        Arc::new(RedactedLogBuffer::new()),
    )
    .await
    .expect("start velumd");
    let mut rpc = ControlClient::connect_unix(&control_sock)
        .await
        .expect("connect rpc");

    // 1. Enable Enhanced Mode with `vif-lockdown = false`, `ipv6-vif = false`.
    assert_eq!(
        rpc.request(ControlRequest::SetEnhancedMode { enabled: true })
            .await
            .expect("enable enhanced"),
        ControlResponse::Ok
    );
    let ov1 = match rpc.request(ControlRequest::GetOverview).await.expect("ov1") {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected overview: {other:?}"),
    };
    assert_eq!(ov1.lockdown_state, LockdownState::ArmedFailOpen);
    assert_eq!(ov1.utun_interface.as_deref(), Some("utun7"));

    // 2. Mutate `vif-lockdown = false -> true` via `ApplyConfigMutations`: must update `pf` and
    //    routes in place WITHOUT rebuilding `utun7`.
    let resp_lock = rpc
        .request(ControlRequest::ApplyConfigMutations {
            mutations: vec![ConfigMutation::SetGeneralKey {
                key: "vif-lockdown".to_owned(),
                value: "true".to_owned(),
            }],
        })
        .await
        .expect("mutate vif-lockdown");
    assert!(matches!(resp_lock, ControlResponse::CompiledProfile(_)));

    let ov2 = match rpc.request(ControlRequest::GetOverview).await.expect("ov2") {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected overview: {other:?}"),
    };
    assert_eq!(ov2.lockdown_state, LockdownState::ArmedLockdown);
    assert_eq!(ov2.utun_interface.as_deref(), Some("utun7"));
    backend.inner.inspect(|log| {
        let latest_pf = log.applied_pf_rules.last().expect("pf applied");
        assert!(latest_pf.contains("block return out quick all"));
        assert!(latest_pf.contains("pass quick on utun7 all"));
        assert!(log.route_plans.last().expect("route plan").vif_lockdown);
    });

    // 3. Mutate `ipv6-vif = false -> true` while `vif-lockdown = true`: must transition through
    //    `LockdownHold`, rebuild `utun` (`utun8`), and re-arm dual-stack `pf` and IPv6 routes.
    let pf_count_before_v6 = backend.inner.inspect(|log| log.applied_pf_rules.len());
    let resp_v6 = rpc
        .request(ControlRequest::ApplyConfigMutations {
            mutations: vec![ConfigMutation::SetGeneralKey {
                key: "ipv6-vif".to_owned(),
                value: "true".to_owned(),
            }],
        })
        .await
        .expect("mutate ipv6-vif");
    assert!(matches!(resp_v6, ControlResponse::CompiledProfile(_)));

    let ov3 = match rpc.request(ControlRequest::GetOverview).await.expect("ov3") {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected overview: {other:?}"),
    };
    assert_eq!(ov3.lockdown_state, LockdownState::ArmedLockdown);
    assert_eq!(ov3.utun_interface.as_deref(), Some("utun8"));
    backend.inner.inspect(|log| {
        // Must have entered LockdownHold (no `pass quick on utun`) before arming `utun8`.
        let added_rules = &log.applied_pf_rules[pf_count_before_v6..];
        assert!(
            added_rules
                .iter()
                .any(|r| r.contains("block return out quick all")
                    && !r.contains("pass quick on utun")),
            "expected LockdownHold transition across utun rebuild, saw: {added_rules:?}"
        );
        let latest_pf = log.applied_pf_rules.last().expect("latest pf");
        assert!(latest_pf.contains("pass quick on utun8 all"));
        assert!(!latest_pf.contains("block return out quick inet6 all"));
        let latest_route = log.route_plans.last().expect("latest route");
        assert!(latest_route.ipv6_vif);
        assert_eq!(latest_route.utun_name.as_str(), "utun8");
    });

    // 4. Shut down `velumd` while locked -> helper enters `LockdownHold`. Starting a fresh
    //    `VelumRuntime` syncs `LockdownHold` from `velum-helper` and automatically resumes
    //    Enhanced Mode back into `ArmedLockdown` with `pf_anchor_active: true`.
    drop(rpc);
    runtime.shutdown().await;

    let mut held = false;
    for _ in 0..40 {
        if helper.current_ipc_state().await == LockdownModeState::LockdownHold {
            held = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(held, "expected helper to enter LockdownHold");

    let cli2 = Cli {
        config: Some(conf_path),
        profile_dir: Some(dir.path().to_path_buf()),
        control_socket: control_sock.clone(),
        helper_engine_socket: helper_engine_sock,
        state_dir: Some(state_dir),
        dns_listen: None,
        utun_mtu: None,
        check: false,
    };
    let runtime2 = VelumRuntime::start(
        cli2,
        EngineOptions::default(),
        Arc::new(RedactedLogBuffer::new()),
    )
    .await
    .expect("restart velumd during LockdownHold");
    let mut rpc2 = ControlClient::connect_unix(&control_sock)
        .await
        .expect("connect rpc2");
    let ov_boot = match rpc2
        .request(ControlRequest::GetOverview)
        .await
        .expect("ov_boot")
    {
        ControlResponse::Overview(ov) => ov,
        other => panic!("unexpected overview: {other:?}"),
    };
    assert_eq!(ov_boot.lockdown_state, LockdownState::ArmedLockdown);
    assert!(ov_boot.enhanced_mode_enabled);
    assert!(ov_boot.pf_anchor_active);

    drop(rpc2);
    runtime2.shutdown().await;
    helper.shutdown().await;
}

#[tokio::test]
async fn dual_socks5_listen_routes_by_in_port_and_cold_cache_subscription_bootstraps_without_deadlock()
 {
    let dir = ShortTmpDir::new("sub");
    let state_dir = dir.path().join("state");
    let control_sock = dir.path().join("velumd.sock");
    let conf_path = dir.path().join("default.conf");

    // 1. Spawn a local TCP echo server for verifying dual SOCKS5 IN-PORT routing.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo_listener.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Spawn a local HTTP subscription server counting requests to verify URL deduplication
    //    across two groups sharing one `policy-path` URL and cold-cache bootstrap via failover.
    let sub_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sub_hits_srv = Arc::clone(&sub_hits);
    let sub_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sub");
    let sub_addr = sub_listener.local_addr().expect("sub addr");
    let sub_body = format!(
        "HK-Relay-1 = ss, 127.0.0.1, {}, encrypt-method=aes-256-gcm, password=sub-pass, udp-relay=true\n\
         JP-Relay-1 = ss, 127.0.0.1, {}, encrypt-method=aes-256-gcm, password=sub-pass, udp-relay=true\n",
        echo_addr.port(),
        echo_addr.port()
    );
    let sub_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = sub_listener.accept().await else {
                break;
            };
            let body = sub_body.clone();
            let hits = Arc::clone(&sub_hits_srv);
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                hits.fetch_add(1, Ordering::Relaxed);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Reserve two distinct loopback ports for dual `socks5-listen` so we can write an explicit
    // `IN-PORT,<port2>,DIRECT` rule against the second listener while `FINAL,Proxy` rejects!
    let probe1 = TcpListener::bind("127.0.0.1:0").await.expect("port1");
    let port1 = probe1.local_addr().expect("p1").port();
    let probe2 = TcpListener::bind("127.0.0.1:0").await.expect("port2");
    let port2 = probe2.local_addr().expect("p2").port();
    drop(probe1);
    drop(probe2);

    let sub_url = format!("http://127.0.0.1:{}/sub", sub_addr.port());
    let profile_text = format!(
        "\
[General]
socks5-listen = 127.0.0.1:{port1}, 127.0.0.1:{port2}
test-timeout = 1

[Proxy]
DIRECT = direct
REJECT = reject
ChainedLeaf = ss, 198.51.100.50, 443, encrypt-method=aes-256-gcm, password=pw, udp-relay=true, underlying-proxy=RelayHK

[Proxy Group]
RelayHK = smart, policy-path={sub_url}, policy-regex-filter=HK, update-interval=3600
RelayAll = select, policy-path={sub_url}
SMART = smart, ChainedLeaf
Proxy = select, SMART

[Rule]
IN-PORT,{port2},DIRECT
FINAL,Proxy
"
    );
    std::fs::write(&conf_path, &profile_text).expect("write conf");

    let cli = Cli {
        config: Some(conf_path.clone()),
        profile_dir: Some(dir.path().to_path_buf()),
        control_socket: control_sock.clone(),
        helper_engine_socket: dir.path().join("missing-helper.sock"),
        state_dir: Some(state_dir.clone()),
        dns_listen: None,
        utun_mtu: None,
        check: false,
    };
    let options = EngineOptions {
        allow_loopback_http_fetch: true,
        ..EngineOptions::default()
    };
    let runtime = VelumRuntime::start(cli, options, Arc::new(RedactedLogBuffer::new()))
        .await
        .expect("start velumd");

    let bound = runtime.bound_addrs().await;
    assert_eq!(bound.socks5.map(|a| a.port()), Some(port1));
    assert_eq!(
        bound
            .socks5_extra
            .iter()
            .map(|a| a.port())
            .collect::<Vec<_>>(),
        vec![port2]
    );

    // Connect through secondary SOCKS5 listener (`port2`) and verify `IN-PORT,<port2>,DIRECT`
    // routes straight to `echo_addr`.
    let mut s5 = TcpStream::connect(bound.socks5_extra[0])
        .await
        .expect("connect secondary socks5");
    s5.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    let mut greet_rep = [0u8; 2];
    s5.read_exact(&mut greet_rep).await.expect("greet rep");
    assert_eq!(greet_rep, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s5.write_all(&req).await.expect("connect req");
    let mut conn_rep = [0u8; 10];
    s5.read_exact(&mut conn_rep).await.expect("conn rep");
    assert_eq!(conn_rep[1], 0x00);
    s5.write_all(b"dual-socks5").await.expect("write echo");
    let mut echoed = [0u8; 11];
    s5.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"dual-socks5");
    drop(s5);

    // Poll until background cold-cache bootstrap populates `RelayHK` and `RelayAll` without
    // deadlocking on `FINAL -> Proxy -> SMART -> ChainedLeaf -> RelayHK`!
    let mut rpc = ControlClient::connect_unix(&control_sock)
        .await
        .expect("connect rpc");
    let mut populated = false;
    for _ in 0..80 {
        if let Ok(ControlResponse::Policies(pol)) = rpc.request(ControlRequest::ListPolicies).await
            && let Some(hk) = pol.groups.iter().find(|g| g.name == "RelayHK")
            && hk.members.iter().any(|m| m.name == "HK-Relay-1")
            && let Some(all) = pol.groups.iter().find(|g| g.name == "RelayAll")
            && all.members.len() == 2
        {
            populated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        populated,
        "cold-cache subscription bootstrap must populate RelayHK (HK-Relay-1) and RelayAll"
    );
    // Deduplication invariant: both groups share one URL, so cold-cache bootstrap hit the server
    // exactly ONCE!
    assert_eq!(sub_hits.load(Ordering::Relaxed), 1);

    // Verify first-class runtime `.sgmodule` RPC lifecycle keeps `default.conf` byte-for-byte
    // clean while splicing module rules before FINAL with `cst_index == usize::MAX` (V003).
    let module_text = "\
#!name=Runtime Adblock
#!desc=Blocks telemetry domains
[General]
skip-proxy = %APPEND% *.mod-skip.local
[Rule]
DOMAIN-WILDCARD,ad-*.modtest.example,REJECT
[MITM]
enable = true
";
    let installed = rpc
        .request(ControlRequest::InstallModule {
            id: Some("runtime-adblock".to_owned()),
            content: Some(module_text.to_owned()),
            url: None,
            enabled: true,
        })
        .await
        .expect("install module");
    match installed {
        ControlResponse::ModuleInstalled { module } => {
            assert_eq!(module.id, "runtime-adblock");
            assert!(module.applied);
            assert_eq!(module.rules_added, 1);
            assert_eq!(module.ignored_sections, vec!["MITM"]);
        }
        other => panic!("unexpected install response: {other:?}"),
    }

    // `default.conf` on disk MUST remain completely unpolluted byte-for-byte!
    assert_eq!(
        std::fs::read_to_string(&conf_path).expect("read conf"),
        profile_text
    );

    // Dry-run matches the runtime overlay DOMAIN-WILDCARD rule BEFORE FINAL.
    let dry = rpc
        .request(ControlRequest::DryRunRule {
            host: "ad-99.modtest.example".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
        .expect("dry run");
    match dry {
        ControlResponse::DryRunRule(res) => assert_eq!(res.action, "REJECT"),
        other => panic!("unexpected dry run: {other:?}"),
    }

    // Guard against CST mutation targeting an overlay rule's `MODULE_OVERLAY_CST_INDEX` or an
    // out-of-bounds `InsertRule` index (V003).
    let compiled_resp = rpc
        .request(ControlRequest::GetCompiledProfile)
        .await
        .expect("get compiled profile");
    if let ControlResponse::CompiledProfile(view) = compiled_resp {
        let mod_rule = view
            .rules
            .iter()
            .find(|r| r.source_module.as_deref() == Some("runtime-adblock"))
            .expect("module rule present in compiled profile");
        assert_eq!(
            mod_rule.cst_index,
            velum_config_surge::MODULE_OVERLAY_CST_INDEX
        );
    } else {
        panic!("expected CompiledProfile");
    }

    let bad_mut = rpc
        .request(ControlRequest::ApplyConfigMutations {
            mutations: vec![velum_control::ConfigMutation::SetRuleEnabled {
                index: velum_config_surge::MODULE_OVERLAY_CST_INDEX,
                enabled: false,
            }],
        })
        .await
        .expect("bad mut rpc");
    assert!(matches!(
        bad_mut,
        ControlResponse::Error {
            code: velum_control::ControlErrorCode::InvalidRequest,
            ..
        }
    ));

    let bad_insert = rpc
        .request(ControlRequest::ApplyConfigMutations {
            mutations: vec![velum_control::ConfigMutation::InsertRule {
                index: 99,
                rule_line: "DOMAIN,oob.example.com,DIRECT".to_owned(),
            }],
        })
        .await
        .expect("bad insert rpc");
    assert!(matches!(
        bad_insert,
        ControlResponse::Error {
            code: velum_control::ControlErrorCode::InvalidRequest,
            ..
        }
    ));

    // Disable module -> rule stops matching.
    let dis = rpc
        .request(ControlRequest::SetModuleEnabled {
            id: "runtime-adblock".to_owned(),
            enabled: false,
        })
        .await
        .expect("disable module");
    assert_eq!(dis, ControlResponse::Ok);
    let dry_after = rpc
        .request(ControlRequest::DryRunRule {
            host: "ad-99.modtest.example".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
        .expect("dry run after disable");
    match dry_after {
        ControlResponse::DryRunRule(res) => assert_eq!(res.action, "Proxy"),
        other => panic!("unexpected dry run: {other:?}"),
    }

    // Remove module cleanly.
    let rem = rpc
        .request(ControlRequest::RemoveModule {
            id: "runtime-adblock".to_owned(),
        })
        .await
        .expect("remove module");
    assert_eq!(rem, ControlResponse::Ok);
    let list_after = rpc
        .request(ControlRequest::ListModules)
        .await
        .expect("list modules");
    assert_eq!(
        list_after,
        ControlResponse::Modules {
            modules: Vec::new()
        }
    );

    drop(rpc);
    runtime.shutdown().await;
    sub_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn wave2_autoreload_rollback_rule_temp_explain_stats_dns_and_http_probe() {
    let dir = ShortTmpDir::new("wave2");
    let conf_path = dir.path().join("default.conf");
    let control_sock = dir.path().join("velumd.sock");
    let state_dir = dir.path().join("state");

    // Local loopback HTTP server for `ControlRequest::HttpProbe` (`HEAD` and `GET`).
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let http_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req).await;
                let resp = if req.starts_with(b"HEAD ") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let v1_conf = "\
[General]
http-listen = 127.0.0.1:0

[Rule]
IN-PORT,1089,REJECT
DOMAIN,initial.example.com,REJECT
FINAL,DIRECT
";
    std::fs::write(&conf_path, v1_conf).expect("write v1");

    let cli = Cli {
        config: Some(conf_path.clone()),
        profile_dir: Some(dir.path().to_path_buf()),
        control_socket: control_sock.clone(),
        helper_engine_socket: dir.path().join("missing-helper.sock"),
        state_dir: Some(state_dir.clone()),
        dns_listen: Some("127.0.0.1:0".parse().expect("dns addr")),
        utun_mtu: None,
        check: false,
    };
    let options = EngineOptions {
        allow_loopback_http_fetch: true,
        ..EngineOptions::default()
    };
    let runtime = VelumRuntime::start(cli, options, Arc::new(RedactedLogBuffer::new()))
        .await
        .expect("start velumd");
    let mut rpc = ControlClient::connect_unix(&control_sock)
        .await
        .expect("connect rpc");

    // 1. Ephemeral `rule temp`: add, list, explain (source == "temp"), stats + reset, clear,
    //    without touching `default.conf` on disk.
    let add_resp = rpc
        .request(ControlRequest::AddTempRule {
            rule_line: "DOMAIN,temp-override.example.com,REJECT".to_owned(),
        })
        .await
        .expect("add temp rule");
    assert_eq!(
        add_resp,
        ControlResponse::TempRules {
            rules: vec!["DOMAIN,temp-override.example.com,REJECT".to_owned()]
        }
    );
    assert_eq!(std::fs::read_to_string(&conf_path).expect("read"), v1_conf);

    let explain = match rpc
        .request(ControlRequest::ExplainRule {
            host: "temp-override.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: Some(6152),
        })
        .await
        .expect("explain temp")
    {
        ControlResponse::RuleExplain(r) => r,
        other => panic!("unexpected explain: {other:?}"),
    };
    assert_eq!(explain.winning_source, "temp");
    assert_eq!(explain.winning_action, "REJECT");

    let diff = match rpc
        .request(ControlRequest::ConfigDiff)
        .await
        .expect("config diff")
    {
        ControlResponse::ConfigDiff(d) => d,
        other => panic!("unexpected diff: {other:?}"),
    };
    assert_eq!(diff.temp_rule_count, 1);
    assert!(diff.overlays.iter().any(|o| o.kind == "temp_rule"));

    // [M3] `AddTempRule` rejects `FINAL` and unknown policies cleanly.
    let reject_final = rpc
        .request(ControlRequest::AddTempRule {
            rule_line: "FINAL,DIRECT".to_owned(),
        })
        .await
        .expect("reject final temp");
    assert!(matches!(reject_final, ControlResponse::Error { .. }));
    let reject_unknown = rpc
        .request(ControlRequest::AddTempRule {
            rule_line: "DOMAIN,bad.example.com,NoSuchPolicy".to_owned(),
        })
        .await
        .expect("reject unknown policy temp");
    assert!(matches!(reject_unknown, ControlResponse::Error { .. }));

    // [M2] Diagnostic `DryRunRule` and `ExplainRule` do NOT mutate `RuleStats`; only live traffic
    // increments rule hit counters.
    let _ = rpc
        .request(ControlRequest::DryRunRule {
            host: "temp-override.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
        .expect("dry run");
    let stats_zero = match rpc
        .request(ControlRequest::RuleStats { reset: false })
        .await
        .expect("stats zero")
    {
        ControlResponse::RuleStats { stats } => stats,
        other => panic!("unexpected stats_zero: {other:?}"),
    };
    assert!(
        stats_zero.iter().all(|s| s.hits == 0),
        "DryRunRule and ExplainRule must not increment hit counters"
    );

    // Send a live HTTP CONNECT through `bound.http` targeting the temp rule so `RuleStats`
    // records a genuine traffic hit and resets cleanly.
    let proxy_addr = runtime.bound_addrs().await.http.expect("http bound");
    let mut proxy_cli = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect http proxy");
    proxy_cli
        .write_all(b"CONNECT temp-override.example.com:443 HTTP/1.1\r\nHost: temp-override.example.com:443\r\n\r\n")
        .await
        .expect("write connect");
    let mut proxy_resp = [0u8; 256];
    let _ = proxy_cli.read(&mut proxy_resp).await;
    drop(proxy_cli);

    let stats1 = match rpc
        .request(ControlRequest::RuleStats { reset: true })
        .await
        .expect("stats")
    {
        ControlResponse::RuleStats { stats } => stats,
        other => panic!("unexpected stats: {other:?}"),
    };
    assert!(stats1.iter().any(|s| s.source == "temp" && s.hits >= 1));
    let stats2 = match rpc
        .request(ControlRequest::RuleStats { reset: false })
        .await
        .expect("stats after reset")
    {
        ControlResponse::RuleStats { stats } => stats,
        other => panic!("unexpected stats2: {other:?}"),
    };
    assert!(stats2.iter().all(|s| s.hits == 0));

    let _ = rpc
        .request(ControlRequest::ClearTempRules)
        .await
        .expect("clear temp");

    // 2. `ApplyConfigMutations` saves `default.conf.prev` and `RollbackProfile` restores v1;
    //    [H4] symlink `.conf.prev` is rejected.
    let mut_resp = rpc
        .request(ControlRequest::ApplyConfigMutations {
            mutations: vec![velum_control::ConfigMutation::InsertRule {
                index: 0,
                rule_line: "DOMAIN,mutated.example.com,REJECT".to_owned(),
            }],
        })
        .await
        .expect("mutate");
    assert!(matches!(mut_resp, ControlResponse::CompiledProfile(_)));
    let prev_path = dir.path().join("default.conf.prev");
    assert!(prev_path.exists());
    let rb = rpc
        .request(ControlRequest::RollbackProfile)
        .await
        .expect("rollback");
    assert!(matches!(rb, ControlResponse::CompiledProfile(_)));
    assert_eq!(
        std::fs::read_to_string(&conf_path).expect("read rb"),
        v1_conf
    );
    #[cfg(unix)]
    {
        std::fs::remove_file(&prev_path).expect("remove prev");
        std::os::unix::fs::symlink(&conf_path, &prev_path).expect("symlink prev");
        let sym_rb = rpc
            .request(ControlRequest::RollbackProfile)
            .await
            .expect("symlink rollback resp");
        assert!(matches!(
            sym_rb,
            ControlResponse::Error {
                code: velum_control::ControlErrorCode::InvalidRequest,
                ..
            }
        ));
        std::fs::remove_file(&prev_path).expect("remove symlink prev");
    }

    // 3. `QueryFakeIp` and `FlushDns`: send one local UDP DNS query to populate Fake-IP pool.
    let dns_addr = runtime.bound_addrs().await.dns_udp.expect("dns udp");
    let udp_cli = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp");
    let q_wire = velum_dns_fakeip::DnsMessage::build_query(
        0x1111,
        "fakeip-probe.example.org",
        velum_dns_fakeip::RecordType::A,
    )
    .expect("build q")
    .encode()
    .expect("encode q");
    udp_cli.send_to(&q_wire, dns_addr).await.expect("send q");
    let mut resp_buf = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(2), udp_cli.recv(&mut resp_buf))
        .await
        .expect("recv dns timeout")
        .expect("recv dns");

    let fake_entries = match rpc
        .request(ControlRequest::QueryFakeIp {
            query: Some("fakeip-probe".to_owned()),
            limit: 10,
        })
        .await
        .expect("query fake ip")
    {
        ControlResponse::FakeIpEntries { entries } => entries,
        other => panic!("unexpected fake ip entries: {other:?}"),
    };
    assert_eq!(fake_entries.len(), 1);
    assert_eq!(fake_entries[0].domain, "fakeip-probe.example.org");

    let flushed = rpc
        .request(ControlRequest::FlushDns)
        .await
        .expect("flush dns");
    assert!(matches!(
        flushed,
        ControlResponse::DnsFlushed {
            cleared_fake_ip_entries
        } if cleared_fake_ip_entries >= 1
    ));

    // 4. `HttpProbe` (`HEAD` and `GET`) redacts query token and reports timing + status 200.
    let probe_url = format!(
        "http://127.0.0.1:{}/health?token=secret123",
        http_addr.port()
    );
    for method in ["HEAD", "GET"] {
        let rep = match rpc
            .request(ControlRequest::HttpProbe {
                url: probe_url.clone(),
                policy: Some("DIRECT".to_owned()),
                method: Some(method.to_owned()),
            })
            .await
            .expect("http probe")
        {
            ControlResponse::HttpProbe(r) => r,
            other => panic!("unexpected http probe: {other:?}"),
        };
        assert_eq!(rep.status_code, Some(200));
        assert!(rep.tcp_connect_ms.is_some());
        assert!(rep.ttfb_ms.is_some());
        assert!(!rep.url_redacted.contains("secret123"));
        assert_eq!(rep.error, None);
    }

    // 5. Debounced file-watch live reload: edit `default.conf` on disk, observe live rule update,
    //    then write invalid config -> verify previous profile stays active and `last_reload_error`
    //    is populated, then write valid fix -> verify `last_reload_error` auto-clears!
    let v2_conf = "\
[General]
http-listen = 127.0.0.1:0

[Rule]
DOMAIN,watched-live.example.com,REJECT
FINAL,DIRECT
";
    std::fs::write(&conf_path, v2_conf).expect("write v2");
    let mut watched_ok = false;
    for _ in 0..40 {
        if let Ok(ControlResponse::DryRunRule(res)) = rpc
            .request(ControlRequest::DryRunRule {
                host: "watched-live.example.com".to_owned(),
                port: 443,
                protocol: velum_core_types::TransportProtocol::Tcp,
                process_name: None,
                inbound_port: None,
            })
            .await
            && res.action == "REJECT"
        {
            watched_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        watched_ok,
        "file watcher must auto-reload updated default.conf"
    );

    // Corrupt `default.conf` on disk -> previous valid profile keeps serving and
    // `last_reload_error` is reported in `GetOverview`.
    let broken_conf = "[Proxy Group]\nBAD = smart, MissingNode, policy-priority=\"HK:99.0\"\n";
    std::fs::write(&conf_path, broken_conf).expect("write broken");
    let mut saw_reload_err = false;
    for _ in 0..40 {
        if let Ok(ControlResponse::Overview(ov)) = rpc.request(ControlRequest::GetOverview).await
            && ov.last_reload_error.is_some()
        {
            saw_reload_err = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        saw_reload_err,
        "failed file-watch reload must set OverviewSnapshot.last_reload_error"
    );
    // Previous v2 rule must still be active!
    let still_v2 = match rpc
        .request(ControlRequest::DryRunRule {
            host: "watched-live.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
        .expect("dry run still v2")
    {
        ControlResponse::DryRunRule(r) => r.action,
        other => panic!("unexpected dry run: {other:?}"),
    };
    assert_eq!(still_v2, "REJECT");

    // Fix `default.conf` on disk -> watcher auto-reloads and clears `last_reload_error = None`!
    std::fs::write(&conf_path, v1_conf).expect("restore v1");
    let mut cleared_err = false;
    for _ in 0..40 {
        if let Ok(ControlResponse::Overview(ov)) = rpc.request(ControlRequest::GetOverview).await
            && ov.last_reload_error.is_none()
        {
            cleared_err = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cleared_err,
        "fixing default.conf on disk must auto-reload and clear last_reload_error"
    );

    drop(rpc);
    runtime.shutdown().await;
    http_task.abort();
}
