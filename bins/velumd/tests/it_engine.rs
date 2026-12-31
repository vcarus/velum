#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! End-to-end integration suite launching an actual `velumd` runtime instance over ephemeral
//! loopback ports and a temporary Unix control socket, verifying HTTP `CONNECT`, plain HTTP
//! origin-form, SOCKS5 `CONNECT`, SOCKS5 `UDP ASSOCIATE`, Telegram MTProto `ee` Fake-TLS,
//! Shadowsocks SS-2022 TCP/UDP with inner IPv6 tunneling under `ipv6 = false`, local Fake-IP DNS
//! and Decision Inspector attribution, surgical CST mutations, `SelectGroupMember` persistence,
//! hot reload without dropping open TCP connections, and offline `velumctl` CLI execution (V001).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use velum_config_surge::MtProtoSecret;
use velum_control::{
    ConfigMutation, ConnectionFilter, ControlClient, ControlRequest, ControlResponse,
    RedactedLogBuffer,
};
use velum_core_types::{DomainSource, TargetHost};
use velum_dns_fakeip::{DnsMessage, RecordType};
use velum_inbound::mtproto::{
    Aes256CtrDecryptor, Aes256CtrEncryptor, FakeTlsRecordStream, MtProtoInboundSecret,
    OBFUSCATED2_INIT_LEN, PROTO_TAG_PADDED_INTERMEDIATE, build_fake_tls_client_hello,
    build_obfuscated2_client_init,
};
use velum_outbound::ShadowsocksCipher;
use velum_outbound::shadowsocks::addr::{decode_target_addr, encode_target_addr};
use velum_outbound::shadowsocks::crypto::{
    NONCE_LEN, TAG_LEN, aes_ecb_decrypt_block, aes_ecb_encrypt_block, build_aead_key,
    derive_2022_session_subkey, fill_random, increment_le_nonce, open_in_place, random_nonzero_u64,
    seal_append, unix_timestamp_secs,
};
use velum_rule_engine::{IpCidrNet, StaticGeoAsnMap};
use velumd::{Cli, EngineOptions, VelumRuntime};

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
        check: false,
    };
    let options = EngineOptions {
        mtproto_dc_overrides: vec![(5, Some(tg_dc_addr), None)],
        geo_asn_override: Some(Arc::new(geo)),
        skip_control_peer_verify: false,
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
