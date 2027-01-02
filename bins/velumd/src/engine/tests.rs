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
        EngineOptions {
            skip_control_peer_verify: true,
            ..EngineOptions::default()
        },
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
