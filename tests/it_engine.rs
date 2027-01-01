#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Black-box end-to-end integration tests spawning the compiled `velumd` and `velumctl` binaries
//! over ephemeral loopback ports and temporary Unix control sockets, verifying CLI contracts,
//! `velumd ready` startup signaling, HTTP/SOCKS5/DNS Fake-IP data paths, surgical CST mutations,
//! live hot reload without dropping open connections, and offline `velumctl` subcommands (V001).

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "velum-root-it-engine-{tag}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn find_bin(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn pick_free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").port()
}

fn pick_free_udp_and_tcp_port() -> u16 {
    for _ in 0..32 {
        let u = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let port = u.local_addr().expect("udp addr").port();
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    pick_free_tcp_port()
}

fn spawn_std_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut sock = incoming;
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf) {
                    if n == 0 || sock.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn rpc_request(sock_path: &Path, json_body: &str) -> String {
    let mut stream = UnixStream::connect(sock_path).expect("connect control unix socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let bytes = json_body.as_bytes();
    let len = u32::try_from(bytes.len()).expect("u32 len");
    stream.write_all(&len.to_be_bytes()).expect("write len");
    stream.write_all(bytes).expect("write body");
    stream.flush().expect("flush");

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).expect("read resp len");
    let resp_len = usize::try_from(u32::from_be_bytes(hdr)).expect("resp len");
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).expect("read resp body");
    String::from_utf8(resp).expect("utf8 json")
}

/// Builds a minimal RFC 1035 DNS A query packet for `domain`.
fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        out.push(u8::try_from(label.len()).expect("label len"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    out
}

#[test]
fn velumd_and_velumctl_blackbox_cli_rpc_fakeip_and_hot_reload() {
    let Some(velumd_bin) = find_bin("velumd") else {
        // When `cargo test -p velum --test it_engine` runs in isolation without building binary
        // workspace members first, skip cleanly rather than invoking nested `cargo` under a lock.
        return;
    };
    let Some(velumctl_bin) = find_bin("velumctl") else {
        return;
    };

    let dir = TempDirGuard::new("blackbox");
    let echo_addr = spawn_std_tcp_echo();
    let http_port = pick_free_tcp_port();
    let socks5_port = pick_free_tcp_port();
    let mtproto_port = pick_free_tcp_port();
    let dns_port = pick_free_udp_and_tcp_port();

    let conf_path = dir.path().join("default.conf");
    let control_sock = dir.path().join("velumd.sock");
    let state_dir = dir.path().join("state");

    // 16-byte key [0x11; 16] + "example.com" encoded as `ee` hex secret.
    let ee_secret = "ee111111111111111111111111111111116578616d706c652e636f6d";
    let profile = format!(
        "# Root black-box test profile\n\
         [General]\n\
         http-listen = 127.0.0.1:{http_port}\n\
         socks5-listen = 127.0.0.1:{socks5_port}\n\
         mtproto-listen = 127.0.0.1:{mtproto_port}\n\
         mtproto-secret = {ee_secret}\n\
         ipv6 = false\n\
         udp-policy-not-supported-behaviour = REJECT\n\
         \n\
         [Proxy]\n\
         DirectA = direct\n\
         DirectB = direct\n\
         \n\
         [Proxy Group]\n\
         Main = select, DirectA, DirectB\n\
         \n\
         [Rule]\n\
         DOMAIN-SUFFIX,fake.example.org,Main\n\
         FINAL,Main\n"
    );
    std::fs::write(&conf_path, &profile).expect("write conf");

    // 1. Offline `velumd --check` and `velumctl check`, `tg-link`, `import-surge`.
    let d_check = Command::new(&velumd_bin)
        .args(["--config", conf_path.to_str().expect("utf8"), "--check"])
        .output()
        .expect("run velumd --check");
    assert!(
        d_check.status.success(),
        "velumd --check failed: {}",
        String::from_utf8_lossy(&d_check.stderr)
    );

    let c_check = Command::new(&velumctl_bin)
        .args(["check", conf_path.to_str().expect("utf8")])
        .output()
        .expect("run velumctl check");
    assert!(c_check.status.success());

    let c_tg = Command::new(&velumctl_bin)
        .args(["tg-link", "--config", conf_path.to_str().expect("utf8")])
        .output()
        .expect("run velumctl tg-link");
    assert!(c_tg.status.success());
    assert!(
        String::from_utf8_lossy(&c_tg.stdout)
            .contains(&format!("tg://proxy?server=127.0.0.1&port={mtproto_port}"))
    );

    // 2. Spawn live `velumd` subprocess and wait for `"velumd ready"`.
    let mut child = Command::new(&velumd_bin)
        .args([
            "--config",
            conf_path.to_str().expect("utf8"),
            "--profile-dir",
            dir.path().to_str().expect("utf8"),
            "--state-dir",
            state_dir.to_str().expect("utf8"),
            "--control-socket",
            control_sock.to_str().expect("utf8"),
            "--dns-listen",
            &format!("127.0.0.1:{dns_port}"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn velumd");

    let stdout = child.stdout.take().expect("stdout pipe");
    let mut guard = ChildGuard::new(child);

    let ready_deadline = Instant::now() + Duration::from_secs(10);
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut saw_ready = false;
    while Instant::now() < ready_deadline {
        line.clear();
        let n = reader.read_line(&mut line).expect("read velumd stdout");
        if n == 0 {
            break;
        }
        if line.contains("velumd ready") {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready, "velumd did not emit 'velumd ready' before exit");

    // 3. Query local Fake-IP DNS and verify Fake-IP allocation in `198.18.0.0/15`.
    let dns_cli = UdpSocket::bind("127.0.0.1:0").expect("bind dns cli");
    dns_cli
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set dns timeout");
    let query = build_dns_a_query(0x1234, "app.fake.example.org");
    dns_cli
        .send_to(&query, ("127.0.0.1", dns_port))
        .expect("send dns");
    let mut dns_resp = [0u8; 512];
    let (n, _) = dns_cli.recv_from(&mut dns_resp).expect("recv dns");
    assert!(n >= 16);
    let fake_ip = Ipv4Addr::new(
        dns_resp[n - 4],
        dns_resp[n - 3],
        dns_resp[n - 2],
        dns_resp[n - 1],
    );
    assert_eq!(fake_ip.octets()[0], 198);
    assert!(fake_ip.octets()[1] == 18 || fake_ip.octets()[1] == 19);

    // 4. Open a persistent HTTP CONNECT tunnel and verify it survives CST mutation + hot reload.
    let mut open_tunnel =
        TcpStream::connect(("127.0.0.1", http_port)).expect("connect http tunnel");
    open_tunnel
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    open_tunnel
        .write_all(connect_req.as_bytes())
        .expect("write connect");
    let mut ok_resp = [0u8; 39];
    open_tunnel.read_exact(&mut ok_resp).expect("read 200");
    assert_eq!(&ok_resp, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    open_tunnel.write_all(b"ping-1").expect("write ping-1");
    let mut pong1 = [0u8; 6];
    open_tunnel.read_exact(&mut pong1).expect("read pong-1");
    assert_eq!(&pong1, b"ping-1");

    // 5. Exercise live `velumctl status`, `velumctl select`, and Unix RPC `ApplyConfigMutations`.
    let status_out = Command::new(&velumctl_bin)
        .args(["--socket", control_sock.to_str().expect("utf8"), "status"])
        .output()
        .expect("run velumctl status");
    assert!(status_out.status.success());

    let select_out = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "select",
            "Main",
            "DirectB",
        ])
        .output()
        .expect("run velumctl select");
    assert!(select_out.status.success());

    let mut_reply = rpc_request(
        &control_sock,
        r#"{"method":"apply_config_mutations","params":{"mutations":[{"op":"insert_rule","index":0,"rule_line":"DOMAIN,hot.example.net,REJECT"}]}}"#,
    );
    assert!(mut_reply.contains("compiled_profile"), "reply={mut_reply}");

    // Persistent tunnel opened before hot reload still relays cleanly.
    open_tunnel.write_all(b"ping-2").expect("write ping-2");
    let mut pong2 = [0u8; 6];
    open_tunnel.read_exact(&mut pong2).expect("read pong-2");
    assert_eq!(&pong2, b"ping-2");
    drop(open_tunnel);

    // Verify the mutated rule took effect via `velumctl test-rule`.
    let rule_out = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "test-rule",
            "hot.example.net",
            "443",
        ])
        .output()
        .expect("run velumctl test-rule");
    assert!(rule_out.status.success());
    assert!(String::from_utf8_lossy(&rule_out.stdout).contains("action=REJECT"));

    // Verify `velumctl mode` query, Direct/Global/Rule overrides, unknown policy rejection, and
    // listen address fields in OverviewSnapshot.
    let status_json_out = Command::new(&velumctl_bin)
        .args([
            "--json",
            "--socket",
            control_sock.to_str().expect("utf8"),
            "status",
        ])
        .output()
        .expect("run velumctl --json status");
    assert!(status_json_out.status.success());
    let status_json = String::from_utf8_lossy(&status_json_out.stdout);
    assert!(status_json.contains("\"outbound_mode\": \"rule\""));
    assert!(status_json.contains("\"http_listen\":"));
    assert!(status_json.contains("\"socks5_listen\":"));

    let mode_direct = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "mode",
            "direct",
        ])
        .output()
        .expect("run velumctl mode direct");
    assert!(mode_direct.status.success());
    assert!(String::from_utf8_lossy(&mode_direct.stdout).contains("outbound_mode=direct"));

    let direct_rule = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "test-rule",
            "hot.example.net",
            "443",
        ])
        .output()
        .expect("run velumctl test-rule under direct");
    assert!(direct_rule.status.success());
    assert!(String::from_utf8_lossy(&direct_rule.stdout).contains("action=DIRECT"));

    let mode_global = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "mode",
            "global",
            "--policy",
            "DirectB",
        ])
        .output()
        .expect("run velumctl mode global");
    assert!(mode_global.status.success());
    assert!(String::from_utf8_lossy(&mode_global.stdout).contains("global_policy=DirectB"));

    let global_rule = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "test-rule",
            "hot.example.net",
            "443",
        ])
        .output()
        .expect("run velumctl test-rule under global");
    assert!(global_rule.status.success());
    assert!(String::from_utf8_lossy(&global_rule.stdout).contains("action=DirectB"));

    let bad_policy = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "mode",
            "global",
            "--policy",
            "MissingPolicyName",
        ])
        .output()
        .expect("run velumctl mode with invalid policy");
    assert!(!bad_policy.status.success());

    let mode_rule = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "mode",
            "rule",
        ])
        .output()
        .expect("run velumctl mode rule");
    assert!(mode_rule.status.success());
    let restored_rule = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "test-rule",
            "hot.example.net",
            "443",
        ])
        .output()
        .expect("run velumctl test-rule after restoring rule mode");
    assert!(restored_rule.status.success());
    assert!(String::from_utf8_lossy(&restored_rule.stdout).contains("action=REJECT"));

    // Verify `velumctl rule match`, `export-env`, `log-level`, `logs --since-seq`, `profile`, and
    // structured `--json` error envelopes.
    let rule_match = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "rule",
            "match",
            "hot.example.net",
            "443",
        ])
        .output()
        .expect("run velumctl rule match");
    assert!(rule_match.status.success());
    assert!(String::from_utf8_lossy(&rule_match.stdout).contains("action=REJECT"));

    let export_env = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "export-env",
        ])
        .output()
        .expect("run velumctl export-env");
    assert!(export_env.status.success());
    let export_env_str = String::from_utf8_lossy(&export_env.stdout);
    assert!(export_env_str.contains("export https_proxy=http://"));
    assert!(export_env_str.contains("all_proxy=socks5://"));

    let set_log_lvl = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "log-level",
            "debug",
        ])
        .output()
        .expect("run velumctl log-level debug");
    assert!(set_log_lvl.status.success());
    assert!(String::from_utf8_lossy(&set_log_lvl.stdout).contains("log_level=debug"));

    let reset_log_lvl = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "log-level",
            "follow-profile",
        ])
        .output()
        .expect("run velumctl log-level follow-profile");
    assert!(reset_log_lvl.status.success());
    assert!(String::from_utf8_lossy(&reset_log_lvl.stdout).contains("source=follow-profile"));

    let logs_since = Command::new(&velumctl_bin)
        .args([
            "--json",
            "--socket",
            control_sock.to_str().expect("utf8"),
            "logs",
            "--since-seq",
            "0",
            "--limit",
            "5",
        ])
        .output()
        .expect("run velumctl logs --since-seq");
    assert!(logs_since.status.success());

    let create_prof = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "profile",
            "create",
            "Second",
        ])
        .output()
        .expect("run velumctl profile create");
    assert!(create_prof.status.success());
    assert!(String::from_utf8_lossy(&create_prof.stdout).contains("Second"));

    let delete_prof = Command::new(&velumctl_bin)
        .args([
            "--socket",
            control_sock.to_str().expect("utf8"),
            "profile",
            "delete",
            "Second",
        ])
        .output()
        .expect("run velumctl profile delete");
    assert!(delete_prof.status.success());

    let json_err = Command::new(&velumctl_bin)
        .args([
            "--json",
            "--socket",
            control_sock.to_str().expect("utf8"),
            "profile",
            "delete",
            "default",
        ])
        .output()
        .expect("run velumctl --json profile delete active");
    assert!(!json_err.status.success());
    let json_err_stdout = String::from_utf8_lossy(&json_err.stdout);
    assert!(
        json_err_stdout.contains("\"error\"")
            && json_err_stdout.contains("\"message\"")
            && json_err_stdout.contains("active"),
        "expected structured json error envelope, got: {json_err_stdout}"
    );

    // Verify original comment preserved in profile CST on disk.
    let saved = std::fs::read_to_string(&conf_path).expect("read saved conf");
    assert!(saved.contains("# Root black-box test profile"));
    assert!(saved.contains("DOMAIN,hot.example.net,REJECT"));

    // Also verify SOCKS5 CONNECT to loopback echo works on the live daemon.
    let mut s5 = TcpStream::connect(("127.0.0.1", socks5_port)).expect("connect s5");
    s5.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("s5 timeout");
    s5.write_all(&[0x05, 0x01, 0x00]).expect("s5 greet");
    let mut method = [0u8; 2];
    s5.read_exact(&mut method).expect("s5 method");
    assert_eq!(method, [0x05, 0x00]);
    let IpAddr::V4(v4) = echo_addr.ip() else {
        panic!("expected v4");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    s5.write_all(&req).expect("s5 req");
    let mut rep = [0u8; 10];
    s5.read_exact(&mut rep).expect("s5 rep");
    assert_eq!(rep[1], 0x00);
    s5.write_all(b"s5-ok").expect("s5 write");
    let mut s5_echo = [0u8; 5];
    s5.read_exact(&mut s5_echo).expect("s5 echo");
    assert_eq!(&s5_echo, b"s5-ok");

    guard.kill_and_wait();
}
