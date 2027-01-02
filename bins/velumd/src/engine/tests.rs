//! Unit tests for `velumd` engine topology, cold-start defaults, event-driven network roaming
//! recovery, and `ControlRequest::Doctor` health report generation (V001, V005, V006).

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use velum_config_surge::{BautaDatapath, IpVersionPref as CfgIpVersionPref, WarningCode};
use velum_control::{
    ControlHandler as _, ControlRequest, ControlResponse, DoctorCheckStatus, DoctorOverallStatus,
    ExternalResourceKind, ExternalResourceStatus, LogLevel, RedactedLogBuffer,
};
use velum_core_types::{BoxFuture, DnsResolver as _, TargetAddr, TargetHost};
use velum_dns_fakeip::{DnsEngine, DnsEngineConfig, DnsUpstream, DnsUpstreamError};
use velum_outbound::{
    ChainProtocol, InProcessDatapath, IpVersionPref as OutIpVersionPref, MasqueCarrierConfig,
    MasqueConfig, MasqueOutbound, OutboundRegistry, RejectOutbound,
    ShadowsocksCipher as OutSsCipher,
};
use velum_platform_apple::{ConnectedSubnet, NetworkChangeEvent, PrimaryInterface};

use super::topology::{
    PolicySnapshot, build_chain_specs, effective_underlay_ip_pref, pick_default_global_policy,
    resolve_in_process_datapath,
};
use super::*;

#[test]
fn underlay_ip_pref_clamps_prefer_v6_when_ipv6_disabled() {
    assert_eq!(
        effective_underlay_ip_pref(CfgIpVersionPref::PreferV6, false),
        OutIpVersionPref::V4Only
    );
    assert_eq!(
        effective_underlay_ip_pref(CfgIpVersionPref::PreferV6, true),
        OutIpVersionPref::PreferV6
    );
    assert_eq!(
        effective_underlay_ip_pref(CfgIpVersionPref::V6Only, false),
        OutIpVersionPref::V6Only
    );
}

#[test]
fn parse_udp_probe_target_returns_none_on_invalid_input() {
    assert!(parse_udp_probe_target("").is_none());
    assert!(parse_udp_probe_target("not-a-host-or-ip").is_none());
    assert!(parse_udp_probe_target("1.1.1.1:0").is_none());
    assert!(parse_udp_probe_target("dns.example.com:0").is_none());
    assert_eq!(
        parse_udp_probe_target("1.1.1.1:53"),
        Some(TargetAddr::from_socket_addr(
            "1.1.1.1:53".parse().expect("valid")
        ))
    );
    assert_eq!(
        parse_udp_probe_target("dns.example.com:5353"),
        Some(TargetAddr::from_domain("dns.example.com", 5353))
    );
    assert_eq!(
        parse_udp_probe_target("example.com@1.1.1.1"),
        Some(TargetAddr::from_socket_addr(
            "1.1.1.1:53".parse().expect("valid")
        ))
    );
    assert_eq!(
        parse_udp_probe_target("example.com@dns.example.com:5353"),
        Some(TargetAddr::from_domain("dns.example.com", 5353))
    );
    assert!(parse_udp_probe_target("@1.1.1.1").is_none());
    assert!(parse_udp_probe_target("example.com@").is_none());
}

#[test]
fn build_chain_specs_counts_ss2022_colon_separated_eih_segments() {
    let conf = "[Proxy]\n\
        SS22 = ss, ss.example.com, 443, encrypt-method=2022-blake3-aes-128-gcm, \
        password=QUFBQUFBQUFBQUFBQUFBQQ==:QkJCQkJCQkJCQkJCQkJCQg==, \
        udp-relay=true, eih=Q0NDQ0NDQ0NDQ0NDQ0NDQw==\n";
    let profile = ProfileDocument::parse(conf)
        .expect("parse")
        .compile()
        .expect("compile");
    let specs = build_chain_specs(&profile, &HashMap::new()).expect("chain specs");
    assert_eq!(specs.len(), 1);
    assert_eq!(
        specs[0].protocol,
        ChainProtocol::Shadowsocks {
            cipher: OutSsCipher::Blake3_2022Aes128Gcm,
            udp_relay: true,
            eih_count: 2,
        }
    );
}

#[test]
fn validate_profile_omits_undefined_group_members_with_warning_but_rejects_bad_underlying() {
    let conf = "[Proxy]\n\
        LiveA = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\n\
        [Proxy Group]\n\
        # RetiredGroup = select, LiveA\n\
        Media = select, LiveA, RetiredGroup, DIRECT\n\
        OnlyRetired = select, GhostNode, include-other-group=GhostGroup\n\n\
        [Rule]\n\
        FINAL,Media\n";
    let report = validate_profile_text(conf).expect("retired group member warns and succeeds");
    assert_eq!(report.proxy_count, 1);
    assert_eq!(report.group_count, 2);
    assert!(report.profile_warnings.iter().any(|w| {
        w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("RetiredGroup")
    }));
    assert!(report.profile_warnings.iter().any(|w| {
        w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("GhostNode")
    }));
    assert!(report.profile_warnings.iter().any(|w| {
        w.code == WarningCode::UnknownProxyGroupOption && w.message.contains("GhostGroup")
    }));

    let bad_underlying = "[Proxy]\n\
        Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret, underlying-proxy=MissingRelay\n";
    assert!(validate_profile_text(bad_underlying).is_err());
}

#[test]
fn pick_default_global_policy_follows_priority_order() {
    let with_proxy_group = "[Proxy]\n\
        Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
        [Proxy Group]\n\
        Auto = smart, Edge\n\
        PROXY = select, Auto, Edge\n\
        [Rule]\n\
        FINAL,Auto\n";
    let p1 = ProfileDocument::parse(with_proxy_group)
        .expect("parse")
        .compile()
        .expect("compile");
    assert_eq!(pick_default_global_policy(&p1), "PROXY");

    let with_final_named = "[Proxy]\n\
        Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
        [Proxy Group]\n\
        FirstGrp = select, Edge\n\
        FallbackGrp = smart, Edge\n\
        [Rule]\n\
        FINAL,FallbackGrp\n";
    let p2 = ProfileDocument::parse(with_final_named)
        .expect("parse")
        .compile()
        .expect("compile");
    assert_eq!(pick_default_global_policy(&p2), "FallbackGrp");

    let with_only_proxy = "[Proxy]\n\
        Edge = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret\n\
        [Rule]\n\
        FINAL,DIRECT\n";
    let p3 = ProfileDocument::parse(with_only_proxy)
        .expect("parse")
        .compile()
        .expect("compile");
    assert_eq!(pick_default_global_policy(&p3), "Edge");

    let empty = "[Rule]\nFINAL,DIRECT\n";
    let p4 = ProfileDocument::parse(empty)
        .expect("parse")
        .compile()
        .expect("compile");
    assert_eq!(pick_default_global_policy(&p4), "DIRECT");
}

#[test]
fn cold_start_materializes_default_conf_without_rule_dns_server() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("velumd-cold-start-{}-{unique}", std::process::id()));
    let profile_dir = root.join("profiles");
    let missing = profile_dir.join("default.conf");

    let (created_path, name) = materialize_default_profile_if_needed(&missing, &profile_dir, false)
        .expect("cold-start materialization succeeds");
    assert_eq!(name, "Default");
    assert!(created_path.is_file());

    let raw = std::fs::read_to_string(&created_path).expect("read created Default.conf");
    assert!(!raw.contains("rule-dns-server"));
    let compiled = ProfileDocument::parse(&raw)
        .expect("parse materialized Default.conf")
        .compile()
        .expect("compile materialized Default.conf");
    assert!(compiled.general.rule_dns_server.is_empty());
    assert_eq!(compiled.general.dns_server, vec!["system"]);
    assert_eq!(compiled.general.loglevel.as_deref(), Some("info"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn resolve_in_process_datapath_selects_socket_for_loopback_and_bridge_subnets() {
    let monitor = PhysicalInterfaceMonitor::with_subnets_for_test(
        Some(PrimaryInterface {
            name: "en0".to_owned(),
            index: NonZeroU32::new(4).expect("non-zero"),
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            ipv6: None,
        }),
        vec![
            ConnectedSubnet::new(
                "en0",
                NonZeroU32::new(4).expect("non-zero"),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                24,
            )
            .expect("en0 subnet"),
            ConnectedSubnet::new(
                "bridge102",
                NonZeroU32::new(19).expect("non-zero"),
                IpAddr::V4(Ipv4Addr::new(10, 211, 55, 2)),
                24,
            )
            .expect("bridge102 subnet"),
        ],
    );

    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::Auto,
            &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            &monitor
        ),
        InProcessDatapath::Socket
    );
    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::Auto,
            &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 215, 2))),
            None,
            &monitor
        ),
        InProcessDatapath::Socket
    );
    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::Auto,
            &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(10, 211, 55, 9))),
            None,
            &monitor
        ),
        InProcessDatapath::Socket
    );
    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::Auto,
            &TargetHost::from_domain("edge.example.com"),
            Some("bridge101"),
            &monitor
        ),
        InProcessDatapath::Socket
    );
    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::Auto,
            &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
            None,
            &monitor
        ),
        InProcessDatapath::default()
    );
    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::Socket,
            &TargetHost::from_domain("edge.example.com"),
            None,
            &monitor
        ),
        InProcessDatapath::Socket
    );
    assert_eq!(
        resolve_in_process_datapath(
            BautaDatapath::NetworkFramework,
            &TargetHost::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            &monitor
        ),
        InProcessDatapath::NetworkFramework
    );
}

struct CountingDnsUpstream {
    notified: Arc<AtomicUsize>,
}

impl DnsUpstream for CountingDnsUpstream {
    fn exchange<'a>(
        &'a self,
        _wire_query: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async { Err(DnsUpstreamError::Timeout) })
    }

    fn notify_network_changed<'a>(&'a self) -> BoxFuture<'a, ()> {
        let notified = Arc::clone(&self.notified);
        Box::pin(async move {
            notified.fetch_add(1, Ordering::SeqCst);
        })
    }
}

async fn make_test_daemon_state(tag: &str) -> (Arc<DaemonState>, PathBuf) {
    make_test_daemon_state_with_options(
        tag,
        EngineOptions {
            skip_control_peer_verify: true,
            ..EngineOptions::default()
        },
    )
    .await
}

async fn make_test_daemon_state_with_options(
    tag: &str,
    options: EngineOptions,
) -> (Arc<DaemonState>, PathBuf) {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "velumd-engine-unit-{tag}-{}-{unique}",
        std::process::id()
    ));
    let profile_dir = root.join("profiles");
    let state_dir = root.join("state");
    let config_path = profile_dir.join("Default.conf");
    let cli = Cli {
        config: Some(config_path.clone()),
        profile_dir: Some(profile_dir.clone()),
        state_dir: Some(state_dir.clone()),
        control_socket: root.join("velumd.sock"),
        helper_engine_socket: root.join("helper-engine.sock"),
        dns_listen: None,
        utun_mtu: None,
        check: false,
    };
    let paths = ResolvedPaths {
        profile_dir,
        state_dir,
        config_path,
        profile_name: "Default".to_owned(),
    };
    let log_buffer = Arc::new(RedactedLogBuffer::new());
    let state = VelumRuntime::init_state(
        &cli,
        &paths,
        PersistedDaemonSettings::default(),
        options,
        log_buffer,
    )
    .await
    .expect("init test daemon state");
    (state, root)
}

#[tokio::test]
async fn handle_network_change_notifies_dns_and_chained_masque_carrier_safely() {
    let (state, root) = make_test_daemon_state("roam").await;

    let dns_notify_count = Arc::new(AtomicUsize::new(0));
    let upstream: Arc<dyn DnsUpstream> = Arc::new(CountingDnsUpstream {
        notified: Arc::clone(&dns_notify_count),
    });
    let dns_engine = Arc::new(DnsEngine::new(DnsEngineConfig {
        tier1_upstream: Some(upstream),
        ..DnsEngineConfig::default()
    }));
    let pair = dns_engine.pool().allocate("roam.example.com");
    state.dns_resolver.swap(dns_engine);

    // Register a chained `MasqueOutbound` in `PolicySnapshot.outbound_registry` to verify
    // `handle_network_change` triggers chained carrier rebinding cleanly without panicking.
    let outer = Arc::new(RejectOutbound::new("RelayOuter"));
    let chained_masque = Arc::new(
        MasqueOutbound::from_config(MasqueConfig {
            name: "ChainedEdge".to_owned(),
            host: TargetHost::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            port: 443,
            sni: "edge.example.com".to_owned(),
            username: None,
            password: None,
            server_cert_fingerprint_sha256: None,
            ml_dsa_cert_fingerprint_sha256: None,
            ml_dsa_algorithm: None,
            ech_config: None,
            custom_tls: None,
            initial_rtt: Duration::from_millis(50),
            carrier: MasqueCarrierConfig::Chained {
                underlying_name: "RelayOuter".to_owned(),
                outer,
                outer_mtu_overhead: 64,
            },
        })
        .await
        .expect("build chained masque"),
    );
    let mut outbound_registry = OutboundRegistry::new();
    outbound_registry.register_masque_as("ChainedEdge", Arc::clone(&chained_masque));
    let prev_snap = state.policy_lookup.load();
    state.policy_lookup.swap(Arc::new(PolicySnapshot {
        registry: Arc::clone(&prev_snap.registry),
        outbound_registry: Arc::new(outbound_registry),
        planned: prev_snap.planned.clone(),
        proxy_meta: prev_snap.proxy_meta.clone(),
    }));

    let ev = NetworkChangeEvent {
        generation: 2,
        previous: Some(PrimaryInterface {
            name: "en0".to_owned(),
            index: NonZeroU32::new(4).expect("non-zero"),
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            ipv6: None,
        }),
        current: Some(PrimaryInterface {
            name: "en7".to_owned(),
            index: NonZeroU32::new(9).expect("non-zero"),
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 5)),
            ipv6: None,
        }),
        subnets_changed: true,
    };

    state.handle_network_change(Some(ev)).await;
    assert_eq!(dns_notify_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        state
            .dns_resolver
            .load()
            .lookup_fake_ip(IpAddr::V4(pair.v4)),
        Some(Arc::from("roam.example.com"))
    );

    // Lagged/unknown event (`None`) must also execute cleanly.
    state.handle_network_change(None).await;
    assert_eq!(dns_notify_count.load(Ordering::SeqCst), 2);

    chained_masque.close();
    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn control_doctor_reports_healthy_and_degraded_conditions() {
    let (state, root) = make_test_daemon_state("doctor").await;
    let conf = "[General]\n\
        dns-server = 223.5.5.5\n\
        [Proxy]\n\
        NodeA = direct\n\
        [Proxy Group]\n\
        Proxy = select, NodeA, DIRECT\n\
        [Rule]\n\
        FINAL,Proxy\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf.to_owned())
        .await
        .expect("apply profile");

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let resp = handler.handle(ControlRequest::Doctor).await;
    let ControlResponse::Doctor(report) = resp else {
        panic!("expected Doctor response, got {resp:?}");
    };
    assert!(report.daemon_online);
    assert_eq!(report.overall_status, DoctorOverallStatus::Healthy);
    assert_eq!(report.active_profile.as_deref(), Some("Default"));
    assert_eq!(report.policy_groups.len(), 1);
    assert_eq!(report.policy_groups[0].name, "Proxy");
    assert_eq!(report.policy_groups[0].member_count, 2);
    assert_eq!(report.policy_groups[0].alive_count, 2);
    for expected_id in [
        "daemon",
        "profile_reload",
        "primary_interface",
        "lockdown",
        "dns",
        "policy_groups",
        "external_resources",
    ] {
        assert!(
            report.checks.iter().any(|c| c.id == expected_id),
            "missing check '{expected_id}'"
        );
    }

    // Recording a reload error and a warning log must degrade the report.
    state.record_reload_error("syntax error on line 9");
    let _ = state
        .log_buffer
        .push(LogLevel::Warn, "engine", "sample warning alert");
    let _ = state
        .log_buffer
        .push(LogLevel::Error, "dns", "sample error alert");
    let degraded_resp = handler.handle(ControlRequest::Doctor).await;
    let ControlResponse::Doctor(degraded) = degraded_resp else {
        panic!("expected Doctor response, got {degraded_resp:?}");
    };
    assert_eq!(degraded.overall_status, DoctorOverallStatus::Degraded);
    assert_eq!(
        degraded.last_reload_error.as_deref(),
        Some("syntax error on line 9")
    );
    assert!(degraded.recent_warn_count >= 1);
    assert!(degraded.recent_error_count >= 1);
    assert!(!degraded.recent_alerts.is_empty());
    assert!(
        degraded
            .checks
            .iter()
            .any(|c| c.id == "profile_reload" && c.status == DoctorCheckStatus::Warn)
    );

    // Clearing the reload error and marking an uncached external resource keeps status Degraded.
    {
        state
            .telemetry
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .last_reload_error = None;
        state
            .active_profile
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .external_resources
            .push(ExternalResourceStatus {
                name: "missing-ruleset".to_owned(),
                kind: ExternalResourceKind::RuleSet,
                url_redacted: "https://example.com/[REDACTED]".to_owned(),
                entry_count: 0,
                fetched_unix_secs: None,
                etag: None,
                subscription_usage: None,
            });
    }
    let missing_resp = handler.handle(ControlRequest::Doctor).await;
    let ControlResponse::Doctor(missing_rep) = missing_resp else {
        panic!("expected Doctor response, got {missing_resp:?}");
    };
    assert_eq!(missing_rep.overall_status, DoctorOverallStatus::Degraded);
    assert!(missing_rep.resources_total >= 1);
    assert!(missing_rep.resources_missing >= 1);
    assert!(
        missing_rep
            .checks
            .iter()
            .any(|c| c.id == "external_resources" && c.status == DoctorCheckStatus::Warn)
    );

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn select_group_probe_failure_evicts_stale_rtt_and_distinguishes_failed_from_untested() {
    let (state, root) = make_test_daemon_state("probe-fail").await;
    let ok_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind probe target");
    let ok_addr = ok_listener.local_addr().expect("ok addr");
    let ok_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = ok_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut s,
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            });
        }
    });

    let conf = format!(
        "[General]\n\
         proxy-test-url = http://{ok_addr}/generate_204\n\
         test-timeout = 1\n\
         [Proxy]\n\
         DeadNode = reject\n\
         UntestedNode = direct\n\
         LiveNode = direct\n\
         [Proxy Group]\n\
         Relay = select, DeadNode, UntestedNode, LiveNode\n\
         [Rule]\n\
         FINAL,Relay\n"
    );
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf)
        .await
        .expect("apply profile");

    // Seed a stale pre-failure RTT on `DeadNode` to prove failed probes evict stale numbers.
    state
        .telemetry
        .write()
        .unwrap_or_else(|p| p.into_inner())
        .proxy_tcp_rtt
        .insert("DeadNode".to_owned(), 58);

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let fail_resp = handler
        .handle(ControlRequest::TestPolicyLatency {
            policy: "DeadNode".to_owned(),
            udp: false,
        })
        .await;
    let ControlResponse::LatencyResults(fail_items) = fail_resp else {
        panic!("expected LatencyResults, got {fail_resp:?}");
    };
    assert!(fail_items[0].error.is_some());

    let ok_resp = handler
        .handle(ControlRequest::TestPolicyLatency {
            policy: "LiveNode".to_owned(),
            udp: false,
        })
        .await;
    let ControlResponse::LatencyResults(ok_items) = ok_resp else {
        panic!("expected LatencyResults, got {ok_resp:?}");
    };
    assert!(ok_items[0].tcp_rtt_ms.is_some());
    assert!(ok_items[0].error.is_none());

    let ControlResponse::Policies(snapshot) = handler.handle(ControlRequest::ListPolicies).await
    else {
        panic!("expected PoliciesSnapshot");
    };
    let relay = snapshot
        .groups
        .iter()
        .find(|g| g.name == "Relay")
        .expect("Relay group");
    let dead = relay
        .members
        .iter()
        .find(|m| m.name == "DeadNode")
        .expect("DeadNode member");
    assert_eq!(dead.tcp_rtt_ms, None);
    assert!(dead.last_probe_failed);

    let untested = relay
        .members
        .iter()
        .find(|m| m.name == "UntestedNode")
        .expect("UntestedNode member");
    assert_eq!(untested.tcp_rtt_ms, None);
    assert!(!untested.last_probe_failed);

    let live = relay
        .members
        .iter()
        .find(|m| m.name == "LiveNode")
        .expect("LiveNode member");
    assert!(live.tcp_rtt_ms.is_some());
    assert!(!live.last_probe_failed);

    ok_task.abort();
    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v009_subscription_userinfo_flows_to_external_resources_and_survives_304() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sub server");
    let addr = listener.local_addr().expect("sub addr");
    let req_count = Arc::new(AtomicUsize::new(0));
    let req_count_srv = Arc::clone(&req_count);
    let srv_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cnt = req_count_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let resp = if cnt > 0 && req_text.contains("If-None-Match: \"v1\"") {
                    "HTTP/1.1 304 Not Modified\r\n\
                     ETag: \"v1\"\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                        .to_owned()
                } else {
                    let body = "SubA = direct\n";
                    format!(
                        "HTTP/1.1 200 OK\r\n\
                         ETag: \"v1\"\r\n\
                         Subscription-Userinfo: upload=1024; download=2048; total=1048576; expire=1900000000\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (state, root) = make_test_daemon_state_with_options(
        "v009-sub-usage",
        EngineOptions {
            skip_control_peer_verify: true,
            allow_loopback_http_fetch: true,
            ..EngineOptions::default()
        },
    )
    .await;

    let conf = format!(
        "[Proxy Group]\n\
         SubGroup = select, policy-path=http://{addr}/sub.txt\n\
         [Rule]\n\
         FINAL,DIRECT\n"
    );
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf)
        .await
        .expect("apply profile");

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let first = handler
        .handle(ControlRequest::RefreshExternalResources {
            name: Some("SubGroup".to_owned()),
        })
        .await;
    let ControlResponse::ExternalResources(list1) = first else {
        panic!("expected ExternalResources, got {first:?}");
    };
    let sub1 = list1
        .iter()
        .find(|r| r.name == "SubGroup" && r.kind == ExternalResourceKind::PolicyPath)
        .expect("SubGroup resource");
    let usage1 = sub1.subscription_usage.expect("subscription_usage on 200");
    assert_eq!(usage1.upload_bytes, Some(1024));
    assert_eq!(usage1.download_bytes, Some(2048));
    assert_eq!(usage1.total_bytes, Some(1_048_576));
    assert_eq!(usage1.expire_unix_secs, Some(1_900_000_000));

    // Second refresh hits 304 Not Modified without a new header and must preserve usage.
    let second = handler
        .handle(ControlRequest::RefreshExternalResources {
            name: Some("SubGroup".to_owned()),
        })
        .await;
    let ControlResponse::ExternalResources(list2) = second else {
        panic!("expected ExternalResources, got {second:?}");
    };
    let sub2 = list2
        .iter()
        .find(|r| r.name == "SubGroup" && r.kind == ExternalResourceKind::PolicyPath)
        .expect("SubGroup resource after 304");
    assert_eq!(sub2.subscription_usage, Some(usage1));
    assert!(req_count.load(Ordering::SeqCst) >= 2);

    srv_task.abort();
    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v009_lookup_geoip_and_list_connections_enrich_geo_asn_and_timing() {
    use velum_control::ConnectionFilter;
    use velum_core_types::{InboundSource, TransportProtocol};
    use velum_inbound::FlowInit;
    use velum_rule_engine::StaticGeoAsnMap;

    let mut geo = StaticGeoAsnMap::new();
    geo.insert_country("198.51.100.0/24".parse().expect("cidr"), "JP");
    geo.insert_asn_with_org(
        "198.51.100.0/24".parse().expect("cidr"),
        64512,
        "Example Transit",
    );

    let (state, root) = make_test_daemon_state_with_options(
        "v009-geoip",
        EngineOptions {
            skip_control_peer_verify: true,
            geo_asn_override: Some(Arc::new(geo)),
            ..EngineOptions::default()
        },
    )
    .await;

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let lookup = handler
        .handle(ControlRequest::LookupGeoIp {
            ip: "198.51.100.42".to_owned(),
        })
        .await;
    let ControlResponse::GeoIpLookup(view) = lookup else {
        panic!("expected GeoIpLookup, got {lookup:?}");
    };
    assert_eq!(view.ip, "198.51.100.42");
    assert_eq!(view.country.as_deref(), Some("JP"));
    assert_eq!(view.asn, Some(64512));
    assert_eq!(view.as_org.as_deref(), Some("Example Transit"));
    assert!(view.database_loaded);

    let (handle, _cancel_rx) = state.flow_tracker.register_flow(FlowInit {
        protocol: TransportProtocol::Tcp,
        inbound: InboundSource::Http,
        src_addr: None,
        process_pid: None,
        process_name: Some(Arc::from("curl")),
        process_path: None,
        target: TargetAddr::from_socket_addr("198.51.100.42:443".parse().expect("sa")),
        domain_source: None,
        rule_action: "DIRECT".to_owned(),
        rule_summary: Arc::from("FINAL,DIRECT"),
        rule_index: 0,
        rule_line: 1,
        rule_set_name: None,
        rule_set_line: None,
        eval_micros: 12,
        outbound_chain: vec!["DIRECT".to_owned()],
        handshake_ms: Some(15),
        is_direct: true,
    });
    handle.set_dns_resolve_ms(4);
    handle.add_rx(128);

    let ControlResponse::Connections(conns) = handler
        .handle(ControlRequest::ListConnections {
            filter: ConnectionFilter {
                query: None,
                active_only: true,
                policy: None,
            },
        })
        .await
    else {
        panic!("expected Connections");
    };
    let flow = conns
        .iter()
        .find(|c| c.flow_id == handle.flow_id())
        .expect("tracked flow");
    assert_eq!(flow.dst_ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(flow.dst_country.as_deref(), Some("JP"));
    assert_eq!(flow.dst_asn, Some(64512));
    assert_eq!(flow.dst_as_org.as_deref(), Some("Example Transit"));
    assert_eq!(flow.dns_resolve_ms, Some(4));
    assert!(flow.first_byte_ms.is_some());

    drop(handle);
    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v009_policy_avoid_and_smart_decisions_persist_across_reload() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo target");
    let target_addr = listener.local_addr().expect("target addr");
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });

    let (state, root) = make_test_daemon_state("v009-avoid-smart").await;
    let conf = "[Proxy]\n\
        NodeA = direct\n\
        NodeB = direct\n\
        [Proxy Group]\n\
        SmartGrp = smart, NodeA, NodeB\n\
        [Rule]\n\
        FINAL,SmartGrp\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path.clone(), conf.to_owned())
        .await
        .expect("apply profile");

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::AvoidedPolicies { policies } = handler
        .handle(ControlRequest::SetPolicyAvoided {
            policy: "NodeA".to_owned(),
            avoided: true,
        })
        .await
    else {
        panic!("expected AvoidedPolicies");
    };
    assert_eq!(policies, vec!["NodeA".to_owned()]);

    // Dial through `SmartGrp` so a decision record is logged with `NodeB` preferred over avoided
    // `NodeA`.
    let dialer = state
        .policy_lookup
        .load()
        .registry
        .get("SmartGrp")
        .expect("SmartGrp dialer");
    let _stream = dialer
        .dial_tcp(&TargetAddr::from_socket_addr(target_addr), &[])
        .await
        .expect("dial SmartGrp");

    let ControlResponse::SmartDecisions { entries: before } = handler
        .handle(ControlRequest::ListSmartDecisions {
            group: Some("SmartGrp".to_owned()),
            limit: 10,
        })
        .await
    else {
        panic!("expected SmartDecisions");
    };
    assert!(!before.is_empty());
    assert_eq!(before[0].chosen_policy, "NodeB");

    // Hot-reload the same profile from disk: both avoided policies and smart decisions survive.
    let reload_resp = handler.handle(ControlRequest::ReloadProfile).await;
    assert!(matches!(reload_resp, ControlResponse::CompiledProfile(_)));

    let ControlResponse::AvoidedPolicies {
        policies: after_avoid,
    } = handler.handle(ControlRequest::ListAvoidedPolicies).await
    else {
        panic!("expected AvoidedPolicies");
    };
    assert_eq!(after_avoid, vec!["NodeA".to_owned()]);

    let ControlResponse::Policies(pol_snap) = handler.handle(ControlRequest::ListPolicies).await
    else {
        panic!("expected Policies");
    };
    let card_a = pol_snap
        .proxies
        .iter()
        .find(|p| p.name == "NodeA")
        .expect("NodeA card");
    assert!(card_a.avoided);

    let ControlResponse::SmartDecisions { entries: after } = handler
        .handle(ControlRequest::ListSmartDecisions {
            group: Some("SmartGrp".to_owned()),
            limit: 10,
        })
        .await
    else {
        panic!("expected SmartDecisions");
    };
    assert_eq!(after.len(), before.len());

    let ControlResponse::AvoidedPolicies { policies: cleared } =
        handler.handle(ControlRequest::ClearAvoidedPolicies).await
    else {
        panic!("expected AvoidedPolicies");
    };
    assert!(cleared.is_empty());

    accept_task.abort();
    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v009_diagnose_policy_traces_loopback_http_and_stun_full_cone() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use velum_control::StunNatType;
    use velum_rule_engine::StaticGeoAsnMap;

    let trace_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind trace server");
    let trace_addr = trace_listener.local_addr().expect("trace addr");
    let trace_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = trace_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = "ip=203.0.113.55\nloc=SG\ncolo=SIN\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let stun_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind stun server");
    let stun_addr = stun_sock.local_addr().expect("stun addr");
    let stun_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = stun_sock.recv_from(&mut buf).await {
            if n < 20 {
                continue;
            }
            let mut resp = Vec::with_capacity(32);
            // STUN Binding Success Response (0x0101), length 12 bytes, magic cookie, echoed tx_id.
            resp.extend_from_slice(&0x0101u16.to_be_bytes());
            resp.extend_from_slice(&12u16.to_be_bytes());
            resp.extend_from_slice(&0x2112_A442u32.to_be_bytes());
            resp.extend_from_slice(&buf[8..20]);
            // XOR-MAPPED-ADDRESS (0x0020): 203.0.113.55:45678
            let xport: u16 = 45678u16 ^ 0x2112u16;
            let xip: u32 = u32::from(Ipv4Addr::new(203, 0, 113, 55)) ^ 0x2112_A442u32;
            resp.extend_from_slice(&0x0020u16.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.extend_from_slice(&[0x00, 0x01]);
            resp.extend_from_slice(&xport.to_be_bytes());
            resp.extend_from_slice(&xip.to_be_bytes());
            let _ = stun_sock.send_to(&resp, peer).await;
        }
    });

    let mut geo = StaticGeoAsnMap::new();
    geo.insert_country("203.0.113.0/24".parse().expect("cidr"), "SG");
    geo.insert_asn_with_org(
        "203.0.113.0/24".parse().expect("cidr"),
        64513,
        "Test Cloud SG",
    );

    let (state, root) = make_test_daemon_state_with_options(
        "v009-diagnose",
        EngineOptions {
            skip_control_peer_verify: true,
            allow_loopback_http_fetch: true,
            geo_asn_override: Some(Arc::new(geo)),
            ..EngineOptions::default()
        },
    )
    .await;

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let resp = handler
        .handle(ControlRequest::DiagnosePolicy {
            policy: "DIRECT".to_owned(),
            trace_url: Some(format!("http://{trace_addr}/cdn-cgi/trace")),
            stun_server: Some(stun_addr.to_string()),
        })
        .await;
    let ControlResponse::PolicyDiagnostics(report) = resp else {
        panic!("expected PolicyDiagnostics, got {resp:?}");
    };
    assert_eq!(report.external_ip.as_deref(), Some("203.0.113.55"));
    assert_eq!(report.trace_colo.as_deref(), Some("SIN"));
    assert_eq!(report.external_country.as_deref(), Some("SG"));
    assert_eq!(report.external_asn, Some(64513));
    assert_eq!(report.external_as_org.as_deref(), Some("Test Cloud SG"));
    assert!(report.http_rtt_ms.is_some());
    assert!(report.http_error.is_none());
    assert_eq!(report.stun_nat_type, StunNatType::FullCone);
    assert_eq!(
        report.stun_mapped_addr.as_deref(),
        Some("203.0.113.55:45678")
    );
    assert!(report.stun_rtt_ms.is_some());

    trace_task.abort();
    stun_task.abort();
    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v009_pcap_capture_enforces_mode_header_and_packet_byte_caps() {
    let (state, root) = make_test_daemon_state("v009-pcap").await;
    let handler = DaemonControlHandler::new(Arc::clone(&state));

    let ControlResponse::PcapStatus(started) = handler
        .handle(ControlRequest::StartPcapCapture {
            max_bytes: Some(1024),
            max_packets: Some(2),
            duration_secs: Some(30),
        })
        .await
    else {
        panic!("expected PcapStatus");
    };
    assert!(started.active);
    let file_path = PathBuf::from(started.file_path.clone().expect("pcap file_path"));
    assert!(file_path.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file_path)
            .expect("pcap metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Minimal valid 20-byte IPv4 header + invalid non-IP payload (must be ignored).
    let ipv4_pkt = [0x45u8; 20];
    state.pcap_capturer.record_l3_packet(&[0x00, 0x01, 0x02]);
    state.pcap_capturer.record_l3_packet(&ipv4_pkt);
    state.pcap_capturer.record_l3_packet(&ipv4_pkt);
    // Third packet must not be written because `max_packets == 2` auto-stopped the session.
    state.pcap_capturer.record_l3_packet(&ipv4_pkt);

    let ControlResponse::PcapStatus(done) = handler.handle(ControlRequest::GetPcapStatus).await
    else {
        panic!("expected PcapStatus");
    };
    assert!(!done.active);
    assert_eq!(done.packets_written, 2);
    assert_eq!(done.bytes_written, 24 + 2 * (16 + 20));
    assert_eq!(done.stop_reason.as_deref(), Some("max_packets"));

    let raw = std::fs::read(&file_path).expect("read pcap");
    assert_eq!(raw.len(), usize::try_from(done.bytes_written).expect("len"));
    assert_eq!(
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        0xA1B2_C3D4
    );
    assert_eq!(
        u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        101
    );

    // Verify manual stop after starting a fresh capture.
    let ControlResponse::PcapStatus(restarted) = handler
        .handle(ControlRequest::StartPcapCapture {
            max_bytes: Some(2048),
            max_packets: Some(100),
            duration_secs: Some(30),
        })
        .await
    else {
        panic!("expected PcapStatus");
    };
    assert!(restarted.active);
    let ControlResponse::PcapStatus(stopped) =
        handler.handle(ControlRequest::StopPcapCapture).await
    else {
        panic!("expected PcapStatus");
    };
    assert!(!stopped.active);
    assert_eq!(stopped.stop_reason.as_deref(), Some("manual"));

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v009_engine_performance_reports_memory_and_table_counts() {
    let (state, root) = make_test_daemon_state("v009-perf").await;
    let handler = DaemonControlHandler::new(Arc::clone(&state));

    let ControlResponse::EnginePerformance(perf) =
        handler.handle(ControlRequest::GetEnginePerformance).await
    else {
        panic!("expected EnginePerformance");
    };
    assert!(perf.resident_size_bytes.is_some_and(|b| b > 0));
    #[cfg(target_os = "macos")]
    assert!(perf.phys_footprint_bytes.is_some_and(|b| b > 0));
    assert!(perf.fake_ip_capacity > 0);
    assert!(!perf.pcap_active);

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn listener_addr_in_use_coexists_with_sibling_proxy_and_recovers_on_reload() {
    let held_http = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sibling http");
    let held_http_addr = held_http.local_addr().expect("sibling http addr");
    let held_mtp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sibling mtproto");
    let held_mtp_addr = held_mtp.local_addr().expect("sibling mtproto addr");

    let free_socks = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("probe free socks5");
    let free_socks_addr = free_socks.local_addr().expect("free socks5 addr");
    drop(free_socks);

    let (state, root) = make_test_daemon_state("listener-coexistence").await;
    let conf = format!(
        "[General]\n\
         http-listen = {held_http_addr}\n\
         socks5-listen = {free_socks_addr}\n\
         mtproto-listen = {held_mtp_addr}\n\
         mtproto-secret = dd0102030405060708090a0b0c0d0e0f10\n\
         [Rule]\n\
         FINAL,DIRECT\n"
    );
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");

    // Occupied primary HTTP port must bind a live ephemeral fallback port so System Proxy still
    // works while a sibling proxy holds the configured port, whereas MTProto skips cleanly.
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf)
        .await
        .expect("apply profile with occupied sibling ports");

    let bound_initial = state.bound_addrs().await;
    let fallback_http = bound_initial.http.expect("ephemeral fallback http bound");
    assert_ne!(fallback_http, held_http_addr);
    assert!(fallback_http.port() > 0);
    assert_eq!(bound_initial.mtproto, None);
    assert_eq!(bound_initial.socks5, Some(free_socks_addr));

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::Overview(ov_fallback) = handler.handle(ControlRequest::GetOverview).await
    else {
        panic!("expected Overview response");
    };
    assert_eq!(
        ov_fallback.http_listen.as_deref(),
        Some(fallback_http.to_string().as_str())
    );

    let ControlResponse::Doctor(degraded) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(degraded.overall_status, DoctorOverallStatus::Degraded);
    assert!(degraded.last_reload_error.is_none());
    let listener_check = degraded
        .checks
        .iter()
        .find(|c| c.id == "listeners")
        .expect("listeners check");
    assert_eq!(listener_check.status, DoctorCheckStatus::Warn);
    assert!(listener_check.summary.contains(&format!(
        "http-listen {held_http_addr} (using fallback {fallback_http})"
    )));
    assert!(
        listener_check
            .summary
            .contains(&format!("mtproto-listen {held_mtp_addr}"))
    );

    // Reloading while the sibling still holds the port must preserve the same fallback socket.
    let _ = state
        .reload_from_disk()
        .await
        .expect("reload while sibling still holds port");
    assert_eq!(state.bound_addrs().await.http, Some(fallback_http));

    // Releasing the sibling ports and reloading must reclaim canonical ports and restore Healthy.
    drop(held_http);
    drop(held_mtp);
    let _ = state
        .reload_from_disk()
        .await
        .expect("reload after sibling ports freed");

    let bound_recovered = state.bound_addrs().await;
    assert_eq!(bound_recovered.http, Some(held_http_addr));
    assert_eq!(bound_recovered.mtproto, Some(held_mtp_addr));
    assert_eq!(bound_recovered.socks5, Some(free_socks_addr));

    let ControlResponse::Doctor(healthy) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(healthy.overall_status, DoctorOverallStatus::Healthy);
    let recovered_check = healthy
        .checks
        .iter()
        .find(|c| c.id == "listeners")
        .expect("listeners check");
    assert_eq!(recovered_check.status, DoctorCheckStatus::Pass);

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn try_reclaim_skipped_listeners_recovers_without_reload() {
    let held_http = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sibling http");
    let held_http_addr = held_http.local_addr().expect("sibling http addr");
    let held_socks = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sibling socks5");
    let held_socks_addr = held_socks.local_addr().expect("sibling socks5 addr");

    let (state, root) = make_test_daemon_state("listener-auto-reclaim").await;
    let conf = format!(
        "[General]\n\
         http-listen = {held_http_addr}\n\
         socks5-listen = {held_socks_addr}\n\
         [Rule]\n\
         FINAL,DIRECT\n"
    );
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");

    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf)
        .await
        .expect("apply profile with occupied primary ports");

    let bound_initial = state.bound_addrs().await;
    let fallback_http = bound_initial.http.expect("fallback http bound");
    let fallback_socks = bound_initial.socks5.expect("fallback socks5 bound");
    assert_ne!(fallback_http, held_http_addr);
    assert_ne!(fallback_socks, held_socks_addr);

    // Calling background reclaim while the sibling still holds the ports must preserve the exact
    // existing fallback sockets without churning ephemeral ports.
    state.try_reclaim_skipped_listeners().await;
    let bound_still_held = state.bound_addrs().await;
    assert_eq!(bound_still_held.http, Some(fallback_http));
    assert_eq!(bound_still_held.socks5, Some(fallback_socks));

    // Releasing the sibling ports and running background reclaim must automatically bind both
    // canonical ports without requiring a manual profile reload.
    drop(held_http);
    drop(held_socks);
    state.try_reclaim_skipped_listeners().await;

    let bound_recovered = state.bound_addrs().await;
    assert_eq!(bound_recovered.http, Some(held_http_addr));
    assert_eq!(bound_recovered.socks5, Some(held_socks_addr));

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::Doctor(healthy) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(healthy.overall_status, DoctorOverallStatus::Healthy);

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v010_traffic_stats_persistence_reset_and_module_arguments_rpc() {
    let (state, root) = make_test_daemon_state("v010-stats-and-mod-args").await;
    let conf = "[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf.to_owned())
        .await
        .expect("apply profile");

    let handler = DaemonControlHandler::new(Arc::clone(&state));

    // 1. Register a flow through FlowTracker, record bytes, and verify GetTrafficStats flushes
    //    active deltas and persists across reconstructing TrafficStatsStore.
    let (flow_handle, _cancel) = state.flow_tracker.register_flow(velum_inbound::FlowInit {
        protocol: velum_core_types::TransportProtocol::Tcp,
        inbound: velum_core_types::InboundSource::Http,
        src_addr: None,
        process_pid: Some(1001),
        process_name: Some(Arc::from("velum-test")),
        process_path: Some(Arc::from("/usr/bin/velum-test")),
        target: velum_core_types::TargetAddr::from_domain("traffic.example.com", 443),
        domain_source: Some(velum_core_types::DomainSource::ProxyLiteral),
        rule_action: "DIRECT".to_owned(),
        rule_summary: Arc::from("FINAL,DIRECT"),
        rule_index: 0,
        rule_line: 1,
        rule_set_name: None,
        rule_set_line: None,
        eval_micros: 5,
        outbound_chain: vec!["DIRECT".to_owned()],
        handshake_ms: Some(1),
        is_direct: true,
    });
    flow_handle.add_tx(512);
    flow_handle.add_rx(1_536);
    drop(flow_handle);

    let ControlResponse::TrafficStats(report) = handler
        .handle(ControlRequest::GetTrafficStats {
            period: velum_control::TrafficStatPeriod::Today,
        })
        .await
    else {
        panic!("expected TrafficStats response");
    };
    assert_eq!(report.today_summary.direct_tx, 512);
    assert_eq!(report.today_summary.direct_rx, 1_536);
    assert_eq!(report.today_summary.requests, 1);
    assert_eq!(report.by_host.len(), 1);
    assert_eq!(report.by_host[0].name, "traffic.example.com");
    assert_eq!(report.by_process[0].name, "velum-test");
    assert_eq!(
        report.by_process[0].path.as_deref(),
        Some("/usr/bin/velum-test")
    );

    state.traffic_stats.save_if_dirty().expect("save stats");
    let reloaded_store = crate::traffic_stats::TrafficStatsStore::load_or_new(&state.state_dir);
    let persisted = reloaded_store.build_report(velum_control::TrafficStatPeriod::Today);
    assert_eq!(persisted.today_summary.direct_tx, 512);
    assert_eq!(persisted.today_summary.direct_rx, 1_536);

    let ControlResponse::TrafficStats(reset_report) =
        handler.handle(ControlRequest::ResetTrafficStats).await
    else {
        panic!("expected reset TrafficStats response");
    };
    assert_eq!(reset_report.today_summary.direct_tx, 0);
    assert_eq!(reset_report.today_summary.direct_rx, 0);
    assert!(reset_report.by_host.is_empty());

    // 2. Install an `.sgmodule` with `#!arguments`, inspect `default_arguments`, and override via
    //    `SetModuleArguments` to verify `{{{arg}}}` substitution takes effect on hot reload.
    let mod_src = "\
#!name=Param Rule
#!desc=Parameterized domain rule
#!arguments=TARGET:blocked.example.com,ACTION:REJECT
[Rule]
DOMAIN,{{{TARGET}}},{{{ACTION}}}
";
    let ControlResponse::ModuleInstalled { module } = handler
        .handle(ControlRequest::InstallModule {
            id: Some("param-rule".to_owned()),
            content: Some(mod_src.to_owned()),
            url: None,
            enabled: true,
        })
        .await
    else {
        panic!("expected ModuleInstalled");
    };
    assert_eq!(
        module.default_arguments.get("TARGET").map(String::as_str),
        Some("blocked.example.com")
    );
    assert_eq!(
        module.default_arguments.get("ACTION").map(String::as_str),
        Some("REJECT")
    );

    let ControlResponse::DryRunRule(before_override) = handler
        .handle(ControlRequest::DryRunRule {
            host: "blocked.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
    else {
        panic!("expected DryRunRule");
    };
    assert_eq!(before_override.action, "REJECT");

    let mut overrides = BTreeMap::new();
    overrides.insert("TARGET".to_owned(), "custom.example.org".to_owned());
    let ControlResponse::Modules { modules } = handler
        .handle(ControlRequest::SetModuleArguments {
            id: "param-rule".to_owned(),
            arguments: overrides,
        })
        .await
    else {
        panic!("expected Modules response");
    };
    let updated = modules
        .iter()
        .find(|m| m.id == "param-rule")
        .expect("param-rule module");
    assert_eq!(
        updated.arguments.get("TARGET").map(String::as_str),
        Some("custom.example.org")
    );
    assert_eq!(
        updated.default_arguments.get("ACTION").map(String::as_str),
        Some("REJECT")
    );

    let ControlResponse::DryRunRule(after_override) = handler
        .handle(ControlRequest::DryRunRule {
            host: "custom.example.org".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
    else {
        panic!("expected DryRunRule after override");
    };
    assert_eq!(after_override.action, "REJECT");

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn v011_detached_include_runtime_save_and_sanitize_profile() {
    let (state, root) = make_test_daemon_state("v011-detached").await;
    let profile_dir = root.join("profiles");

    std::fs::write(
        profile_dir.join("nodes.dconf"),
        "LiveSS = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret, udp-relay=true\n\
         DeadSnell = snell, 198.51.100.2, 443, psk=abc, version=4\n",
    )
    .expect("write nodes.dconf");
    std::fs::write(
        profile_dir.join("rules.dconf"),
        "DOMAIN,blocked.example.com,REJECT\n\
         USER-AGENT,LegacyAgent*,DIRECT\n",
    )
    .expect("write rules.dconf");

    let master_path = profile_dir.join("default.conf");
    let master_conf = "\
[General]
http-listen = 127.0.0.1:0
wifi-assist = true
udp-policy-not-supported-behaviour = REJECT

[Proxy]
#!include nodes.dconf

[Proxy Group]
SMART = url-test, LiveSS, DeadSnell, interval=300

[Rule]
#!include rules.dconf
FINAL,DIRECT

[MITM]
enable = true
";
    std::fs::write(&master_path, master_conf).expect("write default.conf");

    let raw = std::fs::read_to_string(&master_path).expect("read master");
    state
        .apply_profile("default".to_owned(), master_path.clone(), raw)
        .await
        .expect("apply detached profile");

    let handler = DaemonControlHandler::new(Arc::clone(&state));

    // 1. GetRawProfile stays unflattened with `#!include` intact, while compiled rules include
    //    `rules.dconf` and proxies include `nodes.dconf`.
    let ControlResponse::RawProfile { content, .. } =
        handler.handle(ControlRequest::GetRawProfile).await
    else {
        panic!("expected RawProfile");
    };
    assert!(content.contains("#!include nodes.dconf"));
    assert!(content.contains("#!include rules.dconf"));

    let ControlResponse::DryRunRule(rule_before) = handler
        .handle(ControlRequest::DryRunRule {
            host: "blocked.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
    else {
        panic!("expected DryRunRule");
    };
    assert_eq!(rule_before.action, "REJECT");

    // 2. ListDetachedConfigs marks referenced files; DeleteDetachedConfig refuses deletion while
    //    referenced.
    let ControlResponse::DetachedConfigs(listed) =
        handler.handle(ControlRequest::ListDetachedConfigs).await
    else {
        panic!("expected DetachedConfigs");
    };
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|item| item.referenced_by_active));

    let del_ref = handler
        .handle(ControlRequest::DeleteDetachedConfig {
            filename: "rules.dconf".to_owned(),
        })
        .await;
    assert!(matches!(
        del_ref,
        ControlResponse::Error {
            code: velum_control::ControlErrorCode::InvalidRequest,
            ..
        }
    ));

    // 3. SaveDetachedConfig hot-reloads active rules immediately.
    let ControlResponse::CompiledProfile(_) = handler
        .handle(ControlRequest::SaveDetachedConfig {
            filename: "rules.dconf".to_owned(),
            content: "DOMAIN,updated-detached.example.com,REJECT\nUSER-AGENT,Legacy*,DIRECT\n"
                .to_owned(),
        })
        .await
    else {
        panic!("expected CompiledProfile from SaveDetachedConfig");
    };
    let ControlResponse::DryRunRule(rule_after_save) = handler
        .handle(ControlRequest::DryRunRule {
            host: "updated-detached.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
    else {
        panic!("expected DryRunRule after SaveDetachedConfig");
    };
    assert_eq!(rule_after_save.action, "REJECT");

    // 4. SanitizeProfile cleans both default.conf and referenced `.dconf` files to 0 warnings.
    let ControlResponse::ProfileSanitized {
        profile_name,
        summary,
    } = handler
        .handle(ControlRequest::SanitizeProfile { name: None })
        .await
    else {
        panic!("expected ProfileSanitized");
    };
    assert_eq!(profile_name, "default");
    assert_eq!(summary.removed_sections, vec!["MITM".to_owned()]);
    assert_eq!(summary.removed_general_keys, vec!["wifi-assist".to_owned()]);
    assert_eq!(summary.removed_proxies, vec!["DeadSnell".to_owned()]);
    assert_eq!(summary.pruned_group_members, 1);
    assert_eq!(summary.removed_rules, 1);

    let ControlResponse::CompiledProfile(view_after) =
        handler.handle(ControlRequest::GetCompiledProfile).await
    else {
        panic!("expected CompiledProfile");
    };
    assert!(
        view_after.warnings.is_empty(),
        "sanitized profile must have 0 warnings: {:?}",
        view_after.warnings
    );

    let ControlResponse::RawProfile {
        content: cleaned_raw,
        ..
    } = handler.handle(ControlRequest::GetRawProfile).await
    else {
        panic!("expected RawProfile after sanitize");
    };
    assert!(cleaned_raw.contains("#!include nodes.dconf"));
    assert!(cleaned_raw.contains("#!include rules.dconf"));
    assert!(!cleaned_raw.contains("[MITM]"));
    assert!(!cleaned_raw.contains("wifi-assist"));

    // 5. Adding and clearing temporary rules must preserve detached `#!include` rules, and
    //    master `.conf` CST rule mutations must target exact master slots without shifting onto
    //    included `.dconf` lines (`V011`).
    let ControlResponse::TempRules { .. } = handler
        .handle(ControlRequest::AddTempRule {
            rule_line: "DOMAIN,temp-only.example.com,REJECT".to_owned(),
        })
        .await
    else {
        panic!("expected TempRules from AddTempRule");
    };
    let ControlResponse::DryRunRule(detached_during_temp) = handler
        .handle(ControlRequest::DryRunRule {
            host: "updated-detached.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
    else {
        panic!("expected DryRunRule while temp rule active");
    };
    assert_eq!(
        detached_during_temp.action, "REJECT",
        "temp rule rebuild must not drop detached #!include rules"
    );
    let _ = handler.handle(ControlRequest::ClearTempRules).await;

    let ControlResponse::CompiledProfile(remapped_view) =
        handler.handle(ControlRequest::GetCompiledProfile).await
    else {
        panic!("expected CompiledProfile");
    };
    assert_eq!(
        remapped_view.total_cst_rules, 1,
        "master .conf contains 1 editable CST rule (FINAL,DIRECT)"
    );
    assert_eq!(remapped_view.rules.len(), 2);
    assert_eq!(
        remapped_view.rules[0].source_module.as_deref(),
        Some("include:rules.dconf")
    );
    assert_eq!(
        remapped_view.rules[0].cst_index,
        velum_config_surge::MODULE_OVERLAY_CST_INDEX
    );
    assert_eq!(remapped_view.rules[1].source_module, None);
    assert_eq!(remapped_view.rules[1].cst_index, 0);

    // 6. Symlinked `.dconf` files inside `profile_dir` must be rejected by `GetDetachedConfig`
    //    and omitted from `ListDetachedConfigs`.
    #[cfg(unix)]
    {
        let outside = root.join("secret-outside.txt");
        std::fs::write(&outside, "secret").expect("write outside");
        let sym = profile_dir.join("evil.dconf");
        std::os::unix::fs::symlink(&outside, &sym).expect("create symlink");
        assert!(matches!(
            handler
                .handle(ControlRequest::GetDetachedConfig {
                    filename: "evil.dconf".to_owned(),
                })
                .await,
            ControlResponse::Error {
                code: velum_control::ControlErrorCode::InvalidRequest,
                ..
            }
        ));
        let ControlResponse::DetachedConfigs(listed_after_sym) =
            handler.handle(ControlRequest::ListDetachedConfigs).await
        else {
            panic!("expected DetachedConfigs");
        };
        assert!(
            !listed_after_sym.iter().any(|i| i.filename == "evil.dconf"),
            "symlinked .dconf must not appear in ListDetachedConfigs"
        );
    }

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn module_content_read_save_desc_unescape_and_rollback() {
    let (state, root) = make_test_daemon_state("module-content").await;
    let handler = DaemonControlHandler::new(Arc::clone(&state));

    let initial_sgmodule = concat!(
        "#!name=HTTP Download Optimization\n",
        "#!desc=First line.\\nSecond line for Steam.\n",
        "\n",
        "[Rule]\n",
        "DOMAIN,mod-v1.example.com,REJECT\n",
    );
    let ControlResponse::ModuleInstalled { module: installed } = handler
        .handle(ControlRequest::InstallModule {
            id: Some("http-opt".to_owned()),
            content: Some(initial_sgmodule.to_owned()),
            url: None,
            enabled: true,
        })
        .await
    else {
        panic!("expected ModuleInstalled");
    };
    assert_eq!(
        installed.description.as_deref(),
        Some("First line.\nSecond line for Steam."),
        "literal \\n in #!desc must unescape to newline"
    );

    let ControlResponse::ModuleContent { id, content } = handler
        .handle(ControlRequest::GetModuleContent {
            id: "http-opt".to_owned(),
        })
        .await
    else {
        panic!("expected ModuleContent");
    };
    assert_eq!(id, "http-opt");
    assert_eq!(content, initial_sgmodule);

    // Invalid edit (malformed `[General]` boolean) must fail and roll back both file and runtime.
    let invalid_sgmodule = concat!(
        "#!name=Broken Overlay\n",
        "[General]\n",
        "ipv6 = not-a-boolean\n",
    );
    assert!(matches!(
        handler
            .handle(ControlRequest::SaveModuleContent {
                id: "http-opt".to_owned(),
                content: invalid_sgmodule.to_owned(),
            })
            .await,
        ControlResponse::Error {
            code: velum_control::ControlErrorCode::InvalidRequest,
            ..
        }
    ));
    let ControlResponse::ModuleContent {
        content: after_failed_save,
        ..
    } = handler
        .handle(ControlRequest::GetModuleContent {
            id: "http-opt".to_owned(),
        })
        .await
    else {
        panic!("expected ModuleContent after rollback");
    };
    assert_eq!(after_failed_save, initial_sgmodule);

    // Valid edit updates `.sgmodule`, refreshes `#!name`/`#!desc`, and hot-reloads rules in place.
    let updated_sgmodule = concat!(
        "#!name=HTTP Optimization v2\n",
        "#!desc=Updated line 1.\\nUpdated line 2.\n",
        "\n",
        "[Rule]\n",
        "DOMAIN,mod-v2.example.com,REJECT\n",
    );
    let ControlResponse::ModuleInstalled { module: saved } = handler
        .handle(ControlRequest::SaveModuleContent {
            id: "http-opt".to_owned(),
            content: updated_sgmodule.to_owned(),
        })
        .await
    else {
        panic!("expected ModuleInstalled from SaveModuleContent");
    };
    assert_eq!(saved.name, "HTTP Optimization v2");
    assert_eq!(
        saved.description.as_deref(),
        Some("Updated line 1.\nUpdated line 2.")
    );
    assert_eq!(saved.rules_added, 1);

    let ControlResponse::DryRunRule(dry_v2) = handler
        .handle(ControlRequest::DryRunRule {
            host: "mod-v2.example.com".to_owned(),
            port: 443,
            protocol: velum_core_types::TransportProtocol::Tcp,
            process_name: None,
            inbound_port: None,
        })
        .await
    else {
        panic!("expected DryRunRule");
    };
    assert_eq!(dry_v2.action, "REJECT");

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn nested_group_latency_propagates_transitively_and_separates_tcp_udp_failures() {
    let (state, root) = make_test_daemon_state("nested-rtt").await;
    let conf = "[General]\n\
        dns-server = 223.5.5.5\n\
        [Proxy]\n\
        LeafNode = direct\n\
        BackupNode = direct\n\
        [Proxy Group]\n\
        SMART = smart, LeafNode, BackupNode\n\
        Private = select, SMART, BackupNode\n\
        Proxy = select, Private, DIRECT\n\
        [Rule]\n\
        FINAL,Proxy\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf.to_owned())
        .await
        .expect("apply profile");

    // Seed TCP RTT on `LeafNode` plus a failed UDP probe to verify TCP RTT survives UDP failure
    // and propagates transitively through `SMART -> Private -> Proxy`.
    {
        let mut tel = state.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.proxy_tcp_rtt.insert("LeafNode".to_owned(), 37);
        tel.proxy_udp_probe_failed.insert("LeafNode".to_owned());
    }

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::Policies(policies) = handler.handle(ControlRequest::ListPolicies).await
    else {
        panic!("expected Policies response");
    };

    let leaf_card = policies
        .proxies
        .iter()
        .find(|p| p.name == "LeafNode")
        .expect("LeafNode card");
    assert_eq!(leaf_card.tcp_rtt_ms, Some(37));
    assert_eq!(leaf_card.udp_rtt_ms, None);
    assert!(!leaf_card.last_probe_failed);

    let proxy_group = policies
        .groups
        .iter()
        .find(|g| g.name == "Proxy")
        .expect("Proxy group");
    let private_member = proxy_group
        .members
        .iter()
        .find(|m| m.name == "Private")
        .expect("Private member");
    assert_eq!(private_member.tcp_rtt_ms, Some(37));
    assert!(!private_member.last_probe_failed);

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn doctor_stays_healthy_when_unselected_select_member_fails() {
    let (state, root) = make_test_daemon_state("doctor-select-standby").await;
    let conf = "[General]\n\
        dns-server = 223.5.5.5\n\
        [Proxy]\n\
        ActiveNode = direct\n\
        StandbyNode = direct\n\
        [Proxy Group]\n\
        Proxy = select, ActiveNode, StandbyNode\n\
        [Rule]\n\
        FINAL,Proxy\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf.to_owned())
        .await
        .expect("apply profile");

    // Mark unselected `StandbyNode` as failed while selected `ActiveNode` remains untested.
    {
        let mut tel = state.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.proxy_tcp_probe_failed.insert("StandbyNode".to_owned());
    }

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::Doctor(report) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(report.overall_status, DoctorOverallStatus::Healthy);
    assert_eq!(report.policy_groups[0].alive_count, 1);

    // Failing the actively selected member must degrade Doctor.
    {
        let mut tel = state.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.proxy_tcp_probe_failed.insert("ActiveNode".to_owned());
    }
    let ControlResponse::Doctor(degraded) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(degraded.overall_status, DoctorOverallStatus::Degraded);
    assert!(
        degraded
            .checks
            .iter()
            .any(|c| c.id == "policy_groups" && c.status == DoctorCheckStatus::Warn)
    );

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn control_query_fake_ip_orders_categories_and_correlates_fake_ip() {
    use velum_dns_fakeip::{
        CLASS_IN, DnsEngine, DnsEngineConfig, DnsMessage, DnsRdata, DnsRecord, DnsUpstream,
        DnsUpstreamError, RecordType, ResponseCode,
    };

    struct StaticMockUpstream {
        label: String,
        answer_v4: std::net::Ipv4Addr,
    }

    impl DnsUpstream for StaticMockUpstream {
        fn exchange<'a>(
            &'a self,
            wire_query: &'a [u8],
        ) -> velum_core_types::BoxFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
            let answer_v4 = self.answer_v4;
            Box::pin(async move {
                let query = DnsMessage::parse(wire_query)
                    .map_err(|err| DnsUpstreamError::Protocol(err.to_string()))?;
                let answer = DnsRecord {
                    name: query.questions[0].name.clone(),
                    rtype: RecordType::A,
                    rclass: CLASS_IN,
                    ttl: 300,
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

    let (state, root) = make_test_daemon_state("query_fake_ip_order").await;
    let conf = "[General]\n\
        dns-server = 192.0.2.53\n\
        [Host]\n\
        static.example.com = 198.51.100.5\n\
        [Rule]\n\
        FINAL,DIRECT\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf.to_owned())
        .await
        .expect("apply profile");

    let custom_engine = Arc::new(DnsEngine::new(DnsEngineConfig {
        ipv6: false,
        ipv6_vif: false,
        tier1_upstream: Some(Arc::new(StaticMockUpstream {
            label: "quic://192.0.2.53".to_owned(),
            answer_v4: std::net::Ipv4Addr::new(203, 0, 113, 42),
        })),
        ..DnsEngineConfig::default()
    }));
    // Populate one domain in both Fake-IP pool and upstream cache, plus one Fake-IP-only domain.
    let shared_pair = custom_engine.pool().allocate("shared.example.com");
    let _ = custom_engine
        .resolve_ips("shared.example.com", velum_core_types::DnsTier::DirectTier1)
        .await
        .expect("resolve shared");
    let pure_pair = custom_engine.pool().allocate("pure-fake.example.com");
    state.dns_resolver.swap(custom_engine);

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::FakeIpEntries { entries } = handler
        .handle(ControlRequest::QueryFakeIp {
            query: None,
            limit: 50,
        })
        .await
    else {
        panic!("expected FakeIpEntries response");
    };

    assert_eq!(entries.len(), 3, "shared domain must not be duplicated");
    assert_eq!(entries[0].kind, "Real-IP Cache");
    assert_eq!(entries[0].domain, "shared.example.com");
    assert_eq!(entries[0].server, "quic://192.0.2.53");
    assert_eq!(entries[0].resolved_result.as_deref(), Some("203.0.113.42"));
    assert_eq!(
        entries[0].fake_ip.as_deref(),
        Some(shared_pair.v4.to_string().as_str())
    );

    assert_eq!(entries[1].kind, "Static [Host]");
    assert_eq!(entries[1].domain, "static.example.com");
    assert_eq!(entries[1].server, "Profile [Host]");
    assert_eq!(entries[1].resolved_result.as_deref(), Some("198.51.100.5"));

    assert_eq!(entries[2].kind, "Fake-IP");
    assert_eq!(entries[2].domain, "pure-fake.example.com");
    assert_eq!(entries[2].server, "");
    assert_eq!(entries[2].resolved_result, None);
    assert_eq!(
        entries[2].fake_ip.as_deref(),
        Some(pure_pair.v4.to_string().as_str())
    );

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn control_doctor_dns_wording_and_unselected_standby_select_group_stays_healthy() {
    let (state, root) = make_test_daemon_state("doctor_standby_group").await;
    let conf = "[General]\n\
        dns-server = 192.0.2.53\n\
        [Proxy]\n\
        GoodNode = direct\n\
        BadSharedNode = direct\n\
        BackupNode = direct\n\
        [Proxy Group]\n\
        Main = select, GoodNode, StandbyGroup\n\
        StandbyGroup = select, BadSharedNode, BackupNode\n\
        UnreferencedGroup = select, BadSharedNode, BackupNode\n\
        [Rule]\n\
        FINAL,Main\n";
    let profile_path = root.join("profiles/Default.conf");
    atomic_write_private_file(&profile_path, conf.as_bytes()).expect("write profile");
    let _ = state
        .apply_profile("Default".to_owned(), profile_path, conf.to_owned())
        .await
        .expect("apply profile");

    // Mark `BadSharedNode` as failed; neither `StandbyGroup` nor `UnreferencedGroup` is reachable
    // because `Main` currently selects `GoodNode`.
    {
        let mut tel = state.telemetry.write().unwrap_or_else(|p| p.into_inner());
        tel.proxy_tcp_probe_failed
            .insert("BadSharedNode".to_owned());
    }

    let handler = DaemonControlHandler::new(Arc::clone(&state));
    let ControlResponse::Doctor(report) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(report.overall_status, DoctorOverallStatus::Healthy);
    let dns_check = report
        .checks
        .iter()
        .find(|c| c.id == "dns")
        .expect("dns check present");
    assert!(
        dns_check.summary.contains("Encrypted DNS (Direct)")
            && dns_check
                .summary
                .contains("Remote Rule DNS not configured (optional)"),
        "unexpected dns check wording: {}",
        dns_check.summary
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.id == "policy_groups" && c.status == DoctorCheckStatus::Pass),
        "unselected standby groups must not trigger policy_groups warning"
    );

    // Switching `Main` to `StandbyGroup` makes `StandbyGroup` reachable with its selected member
    // (`BadSharedNode`) failed while `BackupNode` is still alive.
    let _ = handler
        .handle(ControlRequest::SelectGroupMember {
            group: "Main".to_owned(),
            member: "StandbyGroup".to_owned(),
        })
        .await;
    let ControlResponse::Doctor(degraded) = handler.handle(ControlRequest::Doctor).await else {
        panic!("expected Doctor response");
    };
    assert_eq!(degraded.overall_status, DoctorOverallStatus::Degraded);
    let pg_check = degraded
        .checks
        .iter()
        .find(|c| c.id == "policy_groups")
        .expect("policy_groups check present");
    assert_eq!(pg_check.status, DoctorCheckStatus::Warn);
    assert!(
        pg_check
            .summary
            .contains("active group(s) have failed selected member: Main, StandbyGroup")
            && !pg_check.summary.contains("UnreferencedGroup"),
        "unexpected policy_groups warning: {}",
        pg_check.summary
    );

    state.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}
