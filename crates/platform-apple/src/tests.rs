use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
#[cfg(target_os = "macos")]
use std::sync::Arc;

use tokio::net::UnixStream;
use velum_core_types::TransportProtocol;

use crate::peer_auth::evaluate_peer_policy;
use crate::process::parse_pcblist_n_for_socket;
use crate::{
    AdminHelperRequest, AdminHelperResponse, EngineHelperRequest, EngineHelperResponse,
    HELPER_ADMIN_SOCKET, HELPER_ENGINE_SOCKET, HelperAdminClient, HelperEngineClient,
    HelperIpcError, LockdownModeState, MAX_CAPTIVE_BYPASS_SECS, MAX_HELPER_MTU, MIN_HELPER_MTU,
    PeerAuthError, PeerAuthPolicy, PhysicalInterfaceMonitor, PrimaryInterface, ValidatedIfName,
    VerifiedPeer, is_virtual_or_tunnel_interface, recv_frame_with_optional_fd,
    send_frame_with_optional_fd, verify_cdhash_constant_time, verify_unix_peer,
};
#[cfg(target_os = "macos")]
use crate::{detect_primary_physical_interface, lookup_local_socket_process, udp_socket_binder};

#[test]
fn virtual_and_tunnel_interface_filter_blocks_non_physical_names() {
    for blocked in [
        "lo0", "utun0", "utun4", "tun0", "tap1", "gif0", "stf0", "awdl0", "llw0", "anpi0",
        "bridge0", "vmenet0", "UTUN7",
    ] {
        assert!(
            is_virtual_or_tunnel_interface(blocked),
            "expected '{blocked}' to be filtered out"
        );
    }
    for physical in ["en0", "en1", "en12", "eth0", "wlan0"] {
        assert!(
            !is_virtual_or_tunnel_interface(physical),
            "expected '{physical}' to be accepted as physical"
        );
    }
}

#[test]
fn validated_if_name_rejects_pf_injection_and_out_of_range_names() {
    for valid in ["utun0", "utun4", "utun42", "utun9999"] {
        let parsed = ValidatedIfName::parse(valid).expect("valid utun name");
        assert_eq!(parsed.as_str(), valid);
    }
    for invalid in [
        "",
        "en0",
        "utun",
        "utun12345",
        "utun0 ",
        "utun0\npass all",
        "utun0;block",
        "utuna",
    ] {
        assert!(
            ValidatedIfName::parse(invalid).is_err(),
            "expected '{invalid}' to be rejected"
        );
        let json = serde_json::to_string(invalid).expect("json encode");
        assert!(
            serde_json::from_str::<ValidatedIfName>(&json).is_err(),
            "expected JSON '{json}' to fail ValidatedIfName deserialization"
        );
    }
}

#[test]
fn helper_request_validators_enforce_all_bounds() {
    assert_eq!(HELPER_ENGINE_SOCKET, "/var/run/velum/helper-engine.sock");
    assert_eq!(HELPER_ADMIN_SOCKET, "/var/run/velum/helper-admin.sock");

    // MTU bounds.
    assert!(
        EngineHelperRequest::OpenUtun {
            mtu: MIN_HELPER_MTU,
            ipv6_vif: false
        }
        .validate()
        .is_ok()
    );
    assert!(
        EngineHelperRequest::OpenUtun {
            mtu: MAX_HELPER_MTU,
            ipv6_vif: true
        }
        .validate()
        .is_ok()
    );
    assert!(
        EngineHelperRequest::OpenUtun {
            mtu: MIN_HELPER_MTU - 1,
            ipv6_vif: false
        }
        .validate()
        .is_err()
    );
    assert!(
        EngineHelperRequest::OpenUtun {
            mtu: MAX_HELPER_MTU + 1,
            ipv6_vif: false
        }
        .validate()
        .is_err()
    );

    // SetRoutes CIDR validation.
    let utun = ValidatedIfName::parse("utun7").expect("utun7");
    assert!(
        EngineHelperRequest::SetRoutes {
            utun_name: utun.clone(),
            ipv6_vif: true,
            vif_lockdown: true,
            include_local_networks: false,
            excluded_cidrs: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
        }
        .validate()
        .is_ok()
    );
    assert!(
        EngineHelperRequest::SetRoutes {
            utun_name: utun,
            ipv6_vif: false,
            vif_lockdown: true,
            include_local_networks: false,
            excluded_cidrs: vec!["192.0.2.0/33".into()],
        }
        .validate()
        .is_err()
    );

    // PublishDns UUID and server count validation.
    assert!(
        EngineHelperRequest::PublishDns {
            service_uuid: "12345678-1234-5678-9abc-1234567890ab".into(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
            ipv6_vif: false,
        }
        .validate()
        .is_ok()
    );
    assert!(
        EngineHelperRequest::PublishDns {
            service_uuid: "../State/Network".into(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
            ipv6_vif: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        EngineHelperRequest::PublishDns {
            service_uuid: "12345678-1234-5678-9abc-1234567890ab".into(),
            dns_servers: Vec::new(),
            ipv6_vif: false,
        }
        .validate()
        .is_err()
    );

    // SetSystemProxy port validation.
    assert!(
        EngineHelperRequest::SetSystemProxy {
            http_port: Some(6152),
            socks_port: Some(6153),
            skip_hosts: vec!["localhost".into(), "127.0.0.1".into()],
        }
        .validate()
        .is_ok()
    );
    assert!(
        EngineHelperRequest::SetSystemProxy {
            http_port: Some(0),
            socks_port: None,
            skip_hosts: Vec::new(),
        }
        .validate()
        .is_err()
    );
    assert!(
        EngineHelperRequest::SetSystemProxy {
            http_port: None,
            socks_port: None,
            skip_hosts: Vec::new(),
        }
        .validate()
        .is_err()
    );

    // CaptivePortalBypass duration bounds on both Admin and Engine IPC schemas.
    assert!(EngineHelperRequest::GetStatus.validate().is_ok());
    assert!(
        EngineHelperRequest::CaptivePortalBypass { duration_secs: 1 }
            .validate()
            .is_ok()
    );
    assert!(
        EngineHelperRequest::CaptivePortalBypass {
            duration_secs: MAX_CAPTIVE_BYPASS_SECS
        }
        .validate()
        .is_ok()
    );
    assert!(
        EngineHelperRequest::CaptivePortalBypass { duration_secs: 0 }
            .validate()
            .is_err()
    );
    assert!(
        EngineHelperRequest::CaptivePortalBypass {
            duration_secs: MAX_CAPTIVE_BYPASS_SECS + 1
        }
        .validate()
        .is_err()
    );
    assert!(
        AdminHelperRequest::CaptivePortalBypass { duration_secs: 1 }
            .validate()
            .is_ok()
    );
    assert!(
        AdminHelperRequest::CaptivePortalBypass {
            duration_secs: MAX_CAPTIVE_BYPASS_SECS
        }
        .validate()
        .is_ok()
    );
    assert!(
        AdminHelperRequest::CaptivePortalBypass { duration_secs: 0 }
            .validate()
            .is_err()
    );
    assert!(
        AdminHelperRequest::CaptivePortalBypass {
            duration_secs: MAX_CAPTIVE_BYPASS_SECS + 1
        }
        .validate()
        .is_err()
    );
}

#[test]
fn pcblist_n_parser_handles_synthetic_ipv4_ipv6_udp_and_truncation() {
    // Build a synthetic XNU pcblist_n buffer containing one TCP IPv4 entry and one wildcard UDP
    // entry, verifying zero-unsafe bounds-checked parsing on every platform.
    let mut buf = Vec::new();
    // Leading xinpgen (24 bytes).
    buf.extend_from_slice(&24u32.to_ne_bytes());
    buf.extend_from_slice(&[0u8; 20]);

    // xinpcb_n (104 bytes, kind = 0x10): local 127.0.0.1:45000 -> foreign 127.0.0.1:8080.
    let mut inpcb = [0u8; 104];
    inpcb[0..4].copy_from_slice(&104u32.to_ne_bytes());
    inpcb[4..8].copy_from_slice(&0x10u32.to_ne_bytes());
    inpcb[16..18].copy_from_slice(&8080u16.to_be_bytes());
    inpcb[18..20].copy_from_slice(&45000u16.to_be_bytes());
    inpcb[44] = 0x01; // INP_IPV4
    inpcb[60..64].copy_from_slice(&[127, 0, 0, 1]);
    inpcb[76..80].copy_from_slice(&[127, 0, 0, 1]);
    buf.extend_from_slice(&inpcb);

    // Paired xsocket_n (104 bytes, kind = 0x01): so_last_pid = 4242.
    let mut xso = [0u8; 104];
    xso[0..4].copy_from_slice(&104u32.to_ne_bytes());
    xso[4..8].copy_from_slice(&0x01u32.to_ne_bytes());
    xso[68..72].copy_from_slice(&4242i32.to_ne_bytes());
    buf.extend_from_slice(&xso);

    // Second entry: wildcard IPv6-mapped UDP socket on port 53530 with pid = 9001.
    let mut udp_inpcb = [0u8; 104];
    udp_inpcb[0..4].copy_from_slice(&104u32.to_ne_bytes());
    udp_inpcb[4..8].copy_from_slice(&0x10u32.to_ne_bytes());
    udp_inpcb[16..18].copy_from_slice(&0u16.to_be_bytes());
    udp_inpcb[18..20].copy_from_slice(&53530u16.to_be_bytes());
    udp_inpcb[44] = 0x02; // INP_IPV6 with unspecified :: local addr
    buf.extend_from_slice(&udp_inpcb);

    let mut udp_xso = [0u8; 104];
    udp_xso[0..4].copy_from_slice(&104u32.to_ne_bytes());
    udp_xso[4..8].copy_from_slice(&0x01u32.to_ne_bytes());
    udp_xso[68..72].copy_from_slice(&9001i32.to_ne_bytes());
    buf.extend_from_slice(&udp_xso);

    // Trailing xinpgen (24 bytes).
    buf.extend_from_slice(&24u32.to_ne_bytes());
    buf.extend_from_slice(&[0u8; 20]);

    let tcp_pid = parse_pcblist_n_for_socket(
        &buf,
        TransportProtocol::Tcp,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
    );
    assert_eq!(tcp_pid, Some(4242));

    // IPv4-mapped IPv6 query matches IPv4 PCB seamlessly.
    let mapped_v6 = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
    let mapped_pid = parse_pcblist_n_for_socket(
        &buf,
        TransportProtocol::Tcp,
        SocketAddr::new(IpAddr::V6(mapped_v6), 45000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
    );
    assert_eq!(mapped_pid, Some(4242));

    let udp_pid = parse_pcblist_n_for_socket(
        &buf,
        TransportProtocol::Udp,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53530),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53),
    );
    assert_eq!(udp_pid, Some(9001));

    // Truncated input never panics.
    assert_eq!(
        parse_pcblist_n_for_socket(
            &buf[..10],
            TransportProtocol::Tcp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 45000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        ),
        None
    );
}

#[test]
fn cdhash_constant_time_comparison_detects_single_bit_diff() {
    let expected = [0xABu8; 20];
    let mut mutated = expected;
    mutated[19] ^= 0x01;
    assert!(verify_cdhash_constant_time(&expected, &expected));
    assert!(!verify_cdhash_constant_time(&expected, &mutated));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_live_tcp_and_udp_socket_process_attribution_recovers_self() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback TCP");
    let listener_addr = listener.local_addr().expect("listener addr");
    let client = std::net::TcpStream::connect(listener_addr).expect("connect loopback TCP");
    let (_accepted, peer_addr) = listener.accept().expect("accept loopback TCP");
    let client_addr = client.local_addr().expect("client addr");
    assert_eq!(client_addr, peer_addr);

    let info = lookup_local_socket_process(TransportProtocol::Tcp, client_addr, listener_addr)
        .expect("pcblist_n must find live loopback TCP socket");
    assert_eq!(info.pid, std::process::id());

    let current_exe = std::env::current_exe().expect("current_exe");
    let expected_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .expect("exe basename");
    assert_eq!(info.name.as_ref(), expected_name);
    assert!(info.exe_path.ends_with(expected_name));

    // Also exercise live UDP attribution on a bound loopback UDP socket.
    let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP");
    let udp_local = udp_sock.local_addr().expect("udp local addr");
    let udp_info = lookup_local_socket_process(
        TransportProtocol::Udp,
        udp_local,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
    )
    .expect("pcblist_n must find live UDP socket");
    assert_eq!(udp_info.pid, std::process::id());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_primary_interface_detection_and_socket_binding() {
    let detected = detect_primary_physical_interface();
    if let Some(iface) = detected {
        assert!(!is_virtual_or_tunnel_interface(&iface.name));
        assert!(iface.ipv4.is_some() || iface.ipv6.is_some());

        let monitor = Arc::new(PhysicalInterfaceMonitor::with_initial(Some(iface.clone())));
        assert_eq!(monitor.current(), Some(iface));
        let binder = udp_socket_binder(Arc::clone(&monitor));
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .expect("create UDP socket");
        binder(&sock, false).expect("IP_BOUND_IF must succeed for detected physical interface");
    } else {
        // Offline host with no active physical interfaces still returns cleanly without panicking.
        let monitor = PhysicalInterfaceMonitor::with_initial(None::<PrimaryInterface>);
        assert!(monitor.current().is_none());
    }
}

#[tokio::test]
async fn unix_peer_auth_verifies_live_socketpair() {
    let (a, _b) = UnixStream::pair().expect("UnixStream::pair");
    let verified = verify_unix_peer(&a, &PeerAuthPolicy::SameUid).expect("SameUid must pass");
    let my_uid = rustix::process::geteuid().as_raw();
    assert_eq!(verified.uid, my_uid);

    // UidAllowlist passes when current UID is listed and fails when excluded.
    verify_unix_peer(
        &a,
        &PeerAuthPolicy::UidAllowlist {
            allowed_uids: vec![my_uid],
            allow_admin_gid: false,
        },
    )
    .expect("allowlisted UID must pass");

    let denied = verify_unix_peer(
        &a,
        &PeerAuthPolicy::UidAllowlist {
            allowed_uids: vec![my_uid.wrapping_add(9999)],
            allow_admin_gid: false,
        },
    );
    assert!(matches!(denied, Err(PeerAuthError::UidMismatch { .. })));

    #[cfg(target_os = "macos")]
    {
        assert_eq!(verified.pid, Some(std::process::id()));
        let current_exe = std::env::current_exe().expect("current_exe");

        // HardenedMachO with expected UID + current exe path passes when hardened flags are not
        // required (debug test binaries are not signed with `--options runtime,kill,hard`).
        let checked = verify_unix_peer(
            &a,
            &PeerAuthPolicy::HardenedMachO {
                expected_uid: my_uid,
                expected_exe_path: Some(current_exe),
                expected_cdhash: None,
                require_hardened_flags: false,
            },
        )
        .expect("LOCAL_PEERTOKEN + proc_pidpath verification must succeed");
        assert_eq!(checked.pid, Some(std::process::id()));

        // Requiring hardened flags rejects an ad-hoc/unsigned test binary.
        let strict = verify_unix_peer(
            &a,
            &PeerAuthPolicy::HardenedMachO {
                expected_uid: my_uid,
                expected_exe_path: None,
                expected_cdhash: None,
                require_hardened_flags: true,
            },
        );
        assert!(matches!(
            strict,
            Err(PeerAuthError::HardenedFlagsMissing { .. } | PeerAuthError::PeerDebugged { .. })
        ));

        // Wrong exe path is rejected.
        let wrong_exe = verify_unix_peer(
            &a,
            &PeerAuthPolicy::HardenedMachO {
                expected_uid: my_uid,
                expected_exe_path: Some("/usr/local/libexec/velum/nonexistent".into()),
                expected_cdhash: None,
                require_hardened_flags: false,
            },
        );
        assert!(matches!(
            wrong_exe,
            Err(PeerAuthError::ExePathMismatch { .. })
        ));
    }
}

#[tokio::test]
async fn helper_ipc_passes_real_fd_over_scm_rights_with_cloexec() {
    let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream::pair");
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel::<SocketAddr>();

    let server_task = tokio::spawn(async move {
        // 1. Handle Ping.
        let (raw_ping, fd_ping) = recv_frame_with_optional_fd(&server_sock)
            .await
            .expect("recv ping");
        assert!(fd_ping.is_none());
        let ping_req: EngineHelperRequest = serde_json::from_slice(&raw_ping).expect("decode ping");
        assert_eq!(ping_req, EngineHelperRequest::Ping);
        let pong_bytes = serde_json::to_vec(&EngineHelperResponse::Pong).expect("encode pong");
        send_frame_with_optional_fd(&server_sock, &pong_bytes, None)
            .await
            .expect("send pong");

        // 2. Handle OpenUtun by passing a real bound kernel UdpSocket via SCM_RIGHTS and closing
        // the sender's copy (mirroring `velum-helper` handing off a `utun` fd to `velumd`).
        let (raw_open, _) = recv_frame_with_optional_fd(&server_sock)
            .await
            .expect("recv open_utun");
        let open_req: EngineHelperRequest = serde_json::from_slice(&raw_open).expect("decode open");
        assert_eq!(
            open_req,
            EngineHelperRequest::OpenUtun {
                mtu: 4064,
                ipv6_vif: true
            }
        );

        let handed_off = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind handoff UDP");
        let bound_addr = handed_off.local_addr().expect("handoff local_addr");
        let _ = addr_tx.send(bound_addr);

        let resp = EngineHelperResponse::UtunOpened {
            utun_name: ValidatedIfName::parse("utun9").expect("utun9"),
            mtu: 4064,
        };
        let resp_bytes = serde_json::to_vec(&resp).expect("encode UtunOpened");
        send_frame_with_optional_fd(&server_sock, &resp_bytes, Some(handed_off.as_fd()))
            .await
            .expect("send UtunOpened with SCM_RIGHTS fd");

        // Keep `handed_off` open until the client follows up with a post-handoff Ping, avoiding
        // XNU's `unp_gc` race on sockets closed while still in flight in `SCM_RIGHTS`, then drop
        // the server's copy cleanly before the client exercises the transferred socket.
        let (raw_ack, _) = recv_frame_with_optional_fd(&server_sock)
            .await
            .expect("recv post-handoff ack");
        let ack_req: EngineHelperRequest = serde_json::from_slice(&raw_ack).expect("decode ack");
        assert_eq!(ack_req, EngineHelperRequest::Ping);
        drop(handed_off);
        send_frame_with_optional_fd(&server_sock, &pong_bytes, None)
            .await
            .expect("send post-handoff pong");
    });

    let mut client = HelperEngineClient::from_stream(client_sock);
    client.ping().await.expect("ping ok");

    // Client-side validation rejects out-of-range MTU before touching the socket.
    assert!(matches!(
        client.open_utun(500, false).await,
        Err(HelperIpcError::Validation(_))
    ));

    let (if_name, received_fd) = client.open_utun(4064, true).await.expect("open_utun ok");
    assert_eq!(if_name.as_str(), "utun9");

    // Verify FD_CLOEXEC is set on the received descriptor so passed utun fds never leak on exec.
    let fd_flags = rustix::io::fcntl_getfd(&received_fd).expect("fcntl_getfd");
    assert!(
        fd_flags.contains(rustix::io::FdFlags::CLOEXEC),
        "received SCM_RIGHTS fd must have FD_CLOEXEC set"
    );

    // Acknowledge receipt so the server closes its original fd, then confirm our received copy
    // remains live and delivers real datagrams.
    client.ping().await.expect("post-handoff ping ok");
    server_task.await.expect("server task");
    let expected_addr = addr_rx.await.expect("server bound addr");
    let received_udp = std::net::UdpSocket::from(received_fd);
    assert_eq!(
        received_udp.local_addr().expect("received local_addr"),
        expected_addr
    );
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind test sender");
    sender
        .send_to(b"utun-fd-handoff-ok", expected_addr)
        .expect("send datagram to transferred socket");
    let mut buf = [0u8; 64];
    let n = received_udp
        .recv(&mut buf)
        .expect("recv datagram on transferred socket");
    assert_eq!(&buf[..n], b"utun-fd-handoff-ok");
}

#[tokio::test]
async fn helper_admin_client_round_trips_status_bypass_and_disarm() {
    let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream::pair");

    let server_task = tokio::spawn(async move {
        // 1. GetStatus
        let (raw, _) = recv_frame_with_optional_fd(&server_sock)
            .await
            .expect("recv status");
        let req: AdminHelperRequest = serde_json::from_slice(&raw).expect("decode status");
        assert_eq!(req, AdminHelperRequest::GetStatus);
        let resp = AdminHelperResponse::Status {
            mode: LockdownModeState::ArmedLockdown {
                utun_name: ValidatedIfName::parse("utun4").expect("utun4"),
            },
            pf_anchor_loaded: true,
            engine_connected: true,
        };
        send_frame_with_optional_fd(
            &server_sock,
            &serde_json::to_vec(&resp).expect("encode"),
            None,
        )
        .await
        .expect("send status");

        // 2. CaptivePortalBypass
        let (raw, _) = recv_frame_with_optional_fd(&server_sock)
            .await
            .expect("recv bypass");
        let req: AdminHelperRequest = serde_json::from_slice(&raw).expect("decode bypass");
        assert_eq!(
            req,
            AdminHelperRequest::CaptivePortalBypass { duration_secs: 120 }
        );
        let resp = AdminHelperResponse::Ok {
            mode: LockdownModeState::CaptivePortalBypass {
                remaining_secs: 120,
            },
        };
        send_frame_with_optional_fd(
            &server_sock,
            &serde_json::to_vec(&resp).expect("encode"),
            None,
        )
        .await
        .expect("send bypass");

        // 3. EmergencyDisarmLockdown
        let (raw, _) = recv_frame_with_optional_fd(&server_sock)
            .await
            .expect("recv disarm");
        let req: AdminHelperRequest = serde_json::from_slice(&raw).expect("decode disarm");
        assert_eq!(req, AdminHelperRequest::EmergencyDisarmLockdown);
        let resp = AdminHelperResponse::Ok {
            mode: LockdownModeState::Disarmed,
        };
        send_frame_with_optional_fd(
            &server_sock,
            &serde_json::to_vec(&resp).expect("encode"),
            None,
        )
        .await
        .expect("send disarm");
    });

    let mut admin = HelperAdminClient::from_stream(client_sock);
    let status = admin.get_status().await.expect("get_status");
    assert!(matches!(
        status,
        AdminHelperResponse::Status {
            mode: LockdownModeState::ArmedLockdown { .. },
            pf_anchor_loaded: true,
            engine_connected: true,
        }
    ));

    // Rejects duration > 300s before sending.
    assert!(matches!(
        admin.captive_portal_bypass(301).await,
        Err(HelperIpcError::Validation(_))
    ));

    let bypass = admin
        .captive_portal_bypass(120)
        .await
        .expect("captive bypass");
    assert_eq!(
        bypass,
        LockdownModeState::CaptivePortalBypass {
            remaining_secs: 120
        }
    );

    let disarmed = admin
        .emergency_disarm_lockdown()
        .await
        .expect("emergency disarm");
    assert_eq!(disarmed, LockdownModeState::Disarmed);

    server_task.await.expect("admin server task");
}

#[test]
fn peer_auth_uid_allowlist_checks_supplementary_admin_group() {
    let policy = PeerAuthPolicy::UidAllowlist {
        allowed_uids: Vec::new(),
        allow_admin_gid: true,
    };

    let non_admin = VerifiedPeer {
        uid: 501,
        gid: 20,
        groups: vec![20],
        pid: Some(1000),
        exe_path: None,
        cdhash: None,
        cs_flags: 0,
    };
    assert!(matches!(
        evaluate_peer_policy(non_admin, &policy),
        Err(PeerAuthError::UidMismatch { actual: 501, .. })
    ));

    // Wheel/root (`gid == 0`) in supplementary groups is accepted on all Unix platforms.
    let wheel_peer = VerifiedPeer {
        uid: 501,
        gid: 20,
        groups: vec![20, 0],
        pid: Some(1001),
        exe_path: None,
        cdhash: None,
        cs_flags: 0,
    };
    assert!(evaluate_peer_policy(wheel_peer, &policy).is_ok());

    // macOS console admin users have primary `egid == 20` (`staff`) and supplementary `admin`
    // (`gid == 80`) in `xucred.cr_groups`.
    #[cfg(target_os = "macos")]
    {
        let macos_admin = VerifiedPeer {
            uid: 501,
            gid: 20,
            groups: vec![20, 80],
            pid: Some(1002),
            exe_path: None,
            cdhash: None,
            cs_flags: 0,
        };
        let verified = evaluate_peer_policy(macos_admin, &policy)
            .expect("macOS supplementary admin gid 80 must be accepted");
        assert_eq!(verified.uid, 501);
        assert_eq!(verified.groups, vec![20, 80]);
    }
}

#[tokio::test]
async fn scm_rights_rejects_multi_fd_stuffing_split_frame_fds_and_unexpected_verb_fd() {
    use rustix::io::IoSlice;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use tokio::io::AsyncReadExt as _;

    // 1. Two SCM_RIGHTS descriptors stuffed into a single sendmsg must fail with InvalidData and
    // close every kernel-installed descriptor with zero leaks.
    let (recv_sock, send_sock) = UnixStream::pair().expect("UnixStream::pair");
    let (fd1_send, mut fd1_peer) = UnixStream::pair().expect("pipe pair 1");
    let (fd2_send, mut fd2_peer) = UnixStream::pair().expect("pipe pair 2");

    let body = serde_json::to_vec(&EngineHelperResponse::Pong).expect("encode pong");
    let len_u32 = u32::try_from(body.len()).expect("u32 len");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&body);

    send_sock.writable().await.expect("send_sock writable");
    let iov = [IoSlice::new(&frame)];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd1_send.as_fd(), fd2_send.as_fd()];
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    sendmsg(send_sock.as_fd(), &iov, &mut control, SendFlags::empty())
        .expect("sendmsg with 2 SCM_RIGHTS fds");

    let err = recv_frame_with_optional_fd(&recv_sock)
        .await
        .expect_err("2 SCM_RIGHTS descriptors in one message must be rejected");
    assert!(
        matches!(
            err,
            HelperIpcError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidData
        ),
        "expected InvalidData IO error, got {err:?}"
    );
    // Drop the sender's copies: if the receiver leaked either descriptor, peer reads would block
    // instead of returning immediate EOF.
    drop(fd1_send);
    drop(fd2_send);
    let mut probe = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), fd1_peer.read(&mut probe))
            .await
            .expect("fd1_peer EOF timeout")
            .expect("fd1_peer read"),
        0,
        "first stuffed descriptor must be closed by receiver"
    );
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), fd2_peer.read(&mut probe))
            .await
            .expect("fd2_peer EOF timeout")
            .expect("fd2_peer read"),
        0,
        "second stuffed descriptor must be closed by receiver"
    );

    // 2. Two SCM_RIGHTS descriptors spread across two chunks of one frame must fail with Framing
    // and close both descriptors.
    let (recv_sock2, send_sock2) = UnixStream::pair().expect("UnixStream::pair 2");
    let (chunk_fd1, mut chunk_peer1) = UnixStream::pair().expect("chunk pair 1");
    let (chunk_fd2, mut chunk_peer2) = UnixStream::pair().expect("chunk pair 2");

    let sender_task = tokio::spawn(async move {
        // Send the 4-byte length header with fd #1, wait briefly so recvmsg consumes it
        // separately, then send the JSON body with fd #2.
        send_sock2.writable().await.expect("writable hdr");
        let iov1 = [IoSlice::new(&frame[..4])];
        let mut space1 = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ctrl1 = SendAncillaryBuffer::new(&mut space1);
        let f1 = [chunk_fd1.as_fd()];
        assert!(ctrl1.push(SendAncillaryMessage::ScmRights(&f1)));
        sendmsg(send_sock2.as_fd(), &iov1, &mut ctrl1, SendFlags::empty()).expect("send hdr fd1");

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        send_sock2.writable().await.expect("writable body");
        let iov2 = [IoSlice::new(&frame[4..])];
        let mut space2 = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ctrl2 = SendAncillaryBuffer::new(&mut space2);
        let f2 = [chunk_fd2.as_fd()];
        assert!(ctrl2.push(SendAncillaryMessage::ScmRights(&f2)));
        sendmsg(send_sock2.as_fd(), &iov2, &mut ctrl2, SendFlags::empty()).expect("send body fd2");
        (chunk_fd1, chunk_fd2)
    });

    let split_err = recv_frame_with_optional_fd(&recv_sock2)
        .await
        .expect_err("second SCM_RIGHTS fd in same frame must fail");
    assert!(
        matches!(split_err, HelperIpcError::Framing(_)),
        "expected Framing error, got {split_err:?}"
    );
    let (chunk_fd1, chunk_fd2) = sender_task.await.expect("sender task");
    drop(chunk_fd1);
    drop(chunk_fd2);
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            chunk_peer1.read(&mut probe)
        )
        .await
        .expect("chunk_peer1 EOF timeout")
        .expect("chunk_peer1 read"),
        0
    );
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            chunk_peer2.read(&mut probe)
        )
        .await
        .expect("chunk_peer2 EOF timeout")
        .expect("chunk_peer2 read"),
        0
    );

    // 3. HelperEngineClient rejects an unexpected SCM_RIGHTS fd on non-OpenUtun replies (Ping).
    let (cli_sock, srv_sock) = UnixStream::pair().expect("UnixStream::pair 3");
    let (unwanted_fd, mut unwanted_peer) = UnixStream::pair().expect("unwanted fd pair");
    let srv_task = tokio::spawn(async move {
        let (_req, _) = recv_frame_with_optional_fd(&srv_sock)
            .await
            .expect("recv ping");
        let pong = serde_json::to_vec(&EngineHelperResponse::Pong).expect("encode pong");
        send_frame_with_optional_fd(&srv_sock, &pong, Some(unwanted_fd.as_fd()))
            .await
            .expect("send pong with unexpected fd");
        unwanted_fd
    });
    let mut client = HelperEngineClient::from_stream(cli_sock);
    let ping_err = client
        .ping()
        .await
        .expect_err("unexpected fd on Ping reply must be rejected");
    assert!(
        matches!(ping_err, HelperIpcError::Framing(_)),
        "expected Framing error, got {ping_err:?}"
    );
    let unwanted_fd = srv_task.await.expect("srv task");
    drop(unwanted_fd);
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            unwanted_peer.read(&mut probe)
        )
        .await
        .expect("unwanted_peer EOF timeout")
        .expect("unwanted_peer read"),
        0
    );
}

#[test]
fn destination_interface_resolution_prefers_longest_connected_subnet_and_skips_loopback() {
    use std::num::NonZeroU32;

    use crate::ConnectedSubnet;

    let en0_idx = NonZeroU32::new(6).expect("non-zero");
    let bridge101_idx = NonZeroU32::new(21).expect("non-zero");
    let bridge102_idx = NonZeroU32::new(22).expect("non-zero");
    let en5_idx = NonZeroU32::new(12).expect("non-zero");

    let primary = PrimaryInterface {
        name: "en0".to_owned(),
        index: en0_idx,
        ipv4: Some(Ipv4Addr::new(192, 168, 123, 10)),
        ipv6: None,
    };
    let subnets = vec![
        ConnectedSubnet::new(
            "en0",
            en0_idx,
            IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
            16,
        )
        .expect("v4 /16"),
        ConnectedSubnet::new(
            "bridge101",
            bridge101_idx,
            IpAddr::V4(Ipv4Addr::new(192, 168, 215, 1)),
            24,
        )
        .expect("v4 /24 bridge101"),
        ConnectedSubnet::new(
            "bridge102",
            bridge102_idx,
            IpAddr::V4(Ipv4Addr::new(192, 168, 216, 1)),
            24,
        )
        .expect("v4 /24 bridge102"),
        ConnectedSubnet::new(
            "en5",
            en5_idx,
            IpAddr::V6("fd12:3456:789a::1".parse().expect("v6")),
            64,
        )
        .expect("v6 /64"),
    ];

    let monitor = PhysicalInterfaceMonitor::with_subnets_for_test(Some(primary), subnets);

    // Loopback always returns None so sockets stay unbound.
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        None
    );
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        None
    );

    // Specific /24 bridge subnets win over broader /16 en0 subnet (longest-prefix match).
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V4(Ipv4Addr::new(192, 168, 215, 2))),
        Some(bridge101_idx)
    );
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V4(Ipv4Addr::new(192, 168, 216, 99))),
        Some(bridge102_idx)
    );
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V4(Ipv4Addr::new(192, 168, 123, 55))),
        Some(en0_idx)
    );

    // IPv6 connected subnet matches en5; external IPv4/IPv6 falls back to primary en0.
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V6("fd12:3456:789a::42".parse().expect("v6"))),
        Some(en5_idx)
    );
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(en0_idx)
    );
    assert_eq!(
        monitor.interface_for_destination(IpAddr::V6("2001:db8::1".parse().expect("v6"))),
        Some(en0_idx)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn parse_darwin_route_netmask_prefix_len_handles_truncated_v4_and_v6_masks() {
    use crate::macos_ffi::parse_darwin_route_netmask_prefix_len;

    // IPv4 variable-length BSD radix-tree netmask encoding (`sa_len = 0, 5, 6, 7, 8`).
    assert_eq!(parse_darwin_route_netmask_prefix_len(&[], false), Some(0));
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[0, 0, 0, 0], false),
        Some(0)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[5, 0, 0, 0, 0xff], false),
        Some(8)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[5, 0, 0, 0, 0xf0], false),
        Some(4)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[6, 0, 0, 0, 0xff, 0xff], false),
        Some(16)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[6, 0, 0, 0, 0xff, 0xf0], false),
        Some(12)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[7, 0, 0, 0, 0xff, 0xff, 0xff], false),
        Some(24)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[8, 0, 0, 0, 0xff, 0xff, 0xff, 0xf0], false),
        Some(28)
    );
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[8, 0, 0, 0, 0xff, 0xff, 0xff, 0xff], false),
        Some(32)
    );
    // Non-contiguous IPv4 mask must be rejected.
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[8, 0, 0, 0, 0xff, 0x00, 0xff, 0x00], false),
        None
    );

    // IPv6 truncated netmasks (`sin6_addr` starts at byte offset 8).
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&[0, 0, 0, 0], true),
        Some(0)
    );
    let mut v6_16 = [0u8; 10];
    v6_16[0] = 10;
    v6_16[8] = 0xff;
    v6_16[9] = 0xff;
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&v6_16, true),
        Some(16)
    );

    let mut v6_48 = [0u8; 14];
    v6_48[0] = 14;
    v6_48[8..14].fill(0xff);
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&v6_48, true),
        Some(48)
    );

    let mut v6_64 = [0u8; 16];
    v6_64[0] = 16;
    v6_64[8..16].fill(0xff);
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&v6_64, true),
        Some(64)
    );

    let mut v6_128 = [0u8; 24];
    v6_128[0] = 24;
    v6_128[8..24].fill(0xff);
    assert_eq!(
        parse_darwin_route_netmask_prefix_len(&v6_128, true),
        Some(128)
    );

    // Non-contiguous IPv6 mask must be rejected.
    let mut v6_bad = [0u8; 12];
    v6_bad[0] = 12;
    v6_bad[8] = 0xff;
    v6_bad[9] = 0x00;
    v6_bad[10] = 0xff;
    assert_eq!(parse_darwin_route_netmask_prefix_len(&v6_bad, true), None);
}

#[cfg(target_os = "macos")]
#[test]
fn parse_routed_subnets_from_dump_extracts_routed_bridge_and_skips_defaults() {
    use std::num::NonZeroU32;

    use crate::macos_ffi::parse_routed_subnets_from_dump;

    fn push_rt_msg(
        out: &mut Vec<u8>,
        if_index: u16,
        flags: i32,
        addrs: i32,
        sockaddrs: &[Vec<u8>],
    ) {
        let mut body = Vec::new();
        for sa in sockaddrs {
            body.extend_from_slice(sa);
            let pad = if sa.is_empty() {
                4
            } else {
                let aligned = (sa.len() + 3) & !3;
                aligned - sa.len()
            };
            body.extend(std::iter::repeat_n(0u8, pad));
        }
        let total_len = u16::try_from(92 + body.len()).expect("msg len fits u16");
        let mut hdr = [0u8; 92];
        hdr[0..2].copy_from_slice(&total_len.to_ne_bytes());
        hdr[2] = 5; // RTM_VERSION
        hdr[3] = 4; // RTM_GET
        hdr[4..6].copy_from_slice(&if_index.to_ne_bytes());
        hdr[8..12].copy_from_slice(&flags.to_ne_bytes());
        hdr[12..16].copy_from_slice(&addrs.to_ne_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
    }

    fn v4_sa(ip: Ipv4Addr) -> Vec<u8> {
        let mut sa = vec![0u8; 16];
        sa[0] = 16;
        sa[1] = u8::try_from(libc::AF_INET).expect("AF_INET fits u8");
        sa[4..8].copy_from_slice(&ip.octets());
        sa
    }

    fn v6_sa(ip: Ipv6Addr) -> Vec<u8> {
        let mut sa = vec![0u8; 28];
        sa[0] = 28;
        sa[1] = u8::try_from(libc::AF_INET6).expect("AF_INET6 fits u8");
        sa[8..24].copy_from_slice(&ip.octets());
        sa
    }

    let rta_dst: i32 = 0x1;
    let rta_gw: i32 = 0x2;
    let rta_netmask: i32 = 0x4;

    let mut dump = Vec::new();
    // 1) Default IPv4 route 0.0.0.0/0 -> skipped (prefix_len < 8).
    push_rt_msg(
        &mut dump,
        6,
        libc::RTF_UP | libc::RTF_GATEWAY,
        rta_dst | rta_gw | rta_netmask,
        &[
            v4_sa(Ipv4Addr::UNSPECIFIED),
            v4_sa(Ipv4Addr::new(192, 168, 1, 1)),
            vec![0, 0, 0, 0],
        ],
    );
    // 2) Split-default IPv4 route 128.0.0.0/1 -> skipped (prefix_len < 8).
    push_rt_msg(
        &mut dump,
        9,
        libc::RTF_UP | libc::RTF_GATEWAY,
        rta_dst | rta_netmask,
        &[v4_sa(Ipv4Addr::new(128, 0, 0, 0)), vec![5, 0, 0, 0, 0x80]],
    );
    // 3) Routed OrbStack container subnet 192.168.216.0/24 via gateway on bridge101 (index 21)
    //    with Darwin truncated `sa_len = 7` netmask -> kept!
    push_rt_msg(
        &mut dump,
        21,
        libc::RTF_UP | libc::RTF_GATEWAY,
        rta_dst | rta_gw | rta_netmask,
        &[
            v4_sa(Ipv4Addr::new(192, 168, 216, 0)),
            v4_sa(Ipv4Addr::new(192, 168, 215, 2)),
            vec![7, 0, 0, 0, 0xff, 0xff, 0xff],
        ],
    );
    // 4) Host route 192.168.215.2 with RTF_HOST and no RTA_NETMASK -> kept as /32!
    push_rt_msg(
        &mut dump,
        21,
        libc::RTF_UP | libc::RTF_HOST,
        rta_dst,
        &[v4_sa(Ipv4Addr::new(192, 168, 215, 2))],
    );
    // 5) Routed IPv6 ULA fd12:3456:789a::/48 with truncated `sa_len = 14` mask -> kept!
    let mut v6_mask_48 = vec![0u8; 14];
    v6_mask_48[0] = 14;
    v6_mask_48[8..14].fill(0xff);
    push_rt_msg(
        &mut dump,
        22,
        libc::RTF_UP | libc::RTF_GATEWAY,
        rta_dst | rta_netmask,
        &[v6_sa("fd12:3456:789a::".parse().unwrap()), v6_mask_48],
    );
    // 6) Down route (RTF_UP == 0) -> skipped!
    push_rt_msg(
        &mut dump,
        21,
        libc::RTF_GATEWAY,
        rta_dst | rta_netmask,
        &[
            v4_sa(Ipv4Addr::new(10, 99, 0, 0)),
            vec![6, 0, 0, 0, 0xff, 0xff],
        ],
    );

    let parsed = parse_routed_subnets_from_dump(&dump);
    assert_eq!(
        parsed,
        vec![
            (
                NonZeroU32::new(21).unwrap(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 216, 0)),
                24
            ),
            (
                NonZeroU32::new(21).unwrap(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 215, 2)),
                32
            ),
            (
                NonZeroU32::new(22).unwrap(),
                IpAddr::V6("fd12:3456:789a::".parse().unwrap()),
                48
            ),
        ]
    );
}

#[test]
fn interface_index_and_bridge_helpers_roundtrip_and_classify() {
    use crate::interface::is_virtual_bridge_interface_name;
    use crate::{
        interface_name_for_index, is_virtual_bridge_interface_index,
        resolve_interface_index_by_name,
    };

    assert!(is_virtual_bridge_interface_name("bridge0"));
    assert!(is_virtual_bridge_interface_name("bridge101"));
    assert!(is_virtual_bridge_interface_name("BRIDGE102"));
    assert!(is_virtual_bridge_interface_name("vmenet0"));
    assert!(is_virtual_bridge_interface_name("VMENET2"));
    assert!(!is_virtual_bridge_interface_name("en0"));
    assert!(!is_virtual_bridge_interface_name("lo0"));
    assert!(!is_virtual_bridge_interface_name("utun3"));

    assert_eq!(
        resolve_interface_index_by_name("nonexistent_velum_if0"),
        None
    );

    #[cfg(target_os = "macos")]
    {
        let lo0_idx = resolve_interface_index_by_name("lo0").expect("macOS has lo0");
        assert_eq!(interface_name_for_index(lo0_idx).as_deref(), Some("lo0"));
        assert!(!is_virtual_bridge_interface_index(lo0_idx));
    }

    #[cfg(not(target_os = "macos"))]
    {
        let idx = std::num::NonZeroU32::new(1).expect("non-zero");
        assert_eq!(interface_name_for_index(idx), None);
        assert!(!is_virtual_bridge_interface_index(idx));
    }
}
