//! Integration and unit tests for `velum-control`: Unix socket RPC round-trip, peer verifier
//! enforcement, frame size caps, lossless CST mutations, secret-redacted `ProfileView`, and
//! `RedactedLogBuffer` scrubbing (V001).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use velum_config_surge::{ProfileDocument, ProxyGroupKind, import_surge_profile_with_raw_toml};
use velum_core_types::{BoxFuture, DomainSource, InboundSource, TransportProtocol};

use crate::client::ControlClient;
use crate::logs::{LogLevel, MAX_LOG_ENTRIES, RedactedLogBuffer, redact_secrets, redact_url_token};
use crate::rpc::{ControlHandler, MAX_CONTROL_FRAME_BYTES, RpcError, read_frame, write_frame};
use crate::schema::{
    ConfigMutation, ConnectionFilter, ConnectionSnapshot, ControlErrorCode, ControlRequest,
    ControlResponse, DiagnosticsBundle, DnsProbeResult, DoctorCheck, DoctorCheckStatus,
    DoctorGroupSummary, DoctorOverallStatus, DoctorReport, DryRunRuleResult, ExternalResourceKind,
    ExternalResourceStatus, GroupMemberStatus, LatencyProbeResult, LockdownState, OverviewSnapshot,
    PoliciesSnapshot, PolicyCard, ProfileInfo, ProfileView, ProxyGroupCard, SurgeImportPreview,
    TelegramLinksResponse, TrafficTotals, apply_config_mutations,
};
use crate::server::{PeerVerifier, serve_control_stream, serve_unix_socket};

struct MockControlHandler {
    calls: AtomicUsize,
    logs: RedactedLogBuffer,
}

impl MockControlHandler {
    fn new() -> Self {
        let logs = RedactedLogBuffer::new();
        logs.push(
            LogLevel::Info,
            "engine",
            "started with password=supersecretvalue and obfuscation-key=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=",
        );
        Self {
            calls: AtomicUsize::new(0),
            logs,
        }
    }
}

impl ControlHandler for MockControlHandler {
    fn handle(&self, req: ControlRequest) -> BoxFuture<'_, ControlResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match req {
                ControlRequest::Ping => ControlResponse::Pong {
                    daemon_version: "0.1.0-test".to_owned(),
                },
                ControlRequest::Doctor => ControlResponse::Doctor(Box::new(sample_doctor_report())),
                ControlRequest::GetOverview => ControlResponse::Overview(sample_overview()),
                ControlRequest::SetOutboundMode {
                    mode,
                    global_policy,
                } => ControlResponse::OutboundModeUpdated {
                    mode,
                    global_policy: Some(global_policy.unwrap_or_else(|| "SMART".to_owned())),
                },
                ControlRequest::SetSystemProxy { .. }
                | ControlRequest::SetEnhancedMode { .. }
                | ControlRequest::SetLockdown { .. }
                | ControlRequest::TriggerCaptiveBypass { .. }
                | ControlRequest::SelectGroupMember { .. }
                | ControlRequest::SwitchProfile { .. } => ControlResponse::Ok,
                ControlRequest::ListPolicies => ControlResponse::Policies(PoliciesSnapshot {
                    groups: vec![ProxyGroupCard {
                        name: "SMART".to_owned(),
                        kind: ProxyGroupKind::Smart,
                        hidden: false,
                        selected: Some("EdgeBauta".to_owned()),
                        members: vec![GroupMemberStatus {
                            name: "EdgeBauta".to_owned(),
                            protocol_chips: vec!["bauta".to_owned(), "FEC".to_owned()],
                            underlying_proxy: Some("RelayHK".to_owned()),
                            tcp_rtt_ms: Some(42),
                            udp_rtt_ms: Some(45),
                            ewma_score_ms: Some(43),
                            in_cooldown: false,
                            last_probe_failed: false,
                            avoided: false,
                        }],
                    }],
                    proxies: vec![PolicyCard {
                        name: "EdgeBauta".to_owned(),
                        kind: "bauta".to_owned(),
                        protocol_chips: vec!["bauta".to_owned(), "FEC".to_owned()],
                        underlying_proxy: Some("RelayHK".to_owned()),
                        supports_udp: true,
                        tcp_rtt_ms: Some(42),
                        udp_rtt_ms: Some(45),
                        last_probe_failed: false,
                        avoided: false,
                    }],
                }),
                ControlRequest::TestPolicyLatency { policy, udp } => {
                    ControlResponse::LatencyResults(vec![LatencyProbeResult {
                        policy,
                        tcp_rtt_ms: if udp { None } else { Some(38) },
                        udp_rtt_ms: if udp { Some(41) } else { None },
                        error: None,
                    }])
                }
                ControlRequest::TestGroupLatency { group, .. } => {
                    ControlResponse::LatencyResults(vec![LatencyProbeResult {
                        policy: format!("{group}/member1"),
                        tcp_rtt_ms: Some(25),
                        udp_rtt_ms: None,
                        error: None,
                    }])
                }
                ControlRequest::ListConnections { .. } => {
                    ControlResponse::Connections(vec![ConnectionSnapshot {
                        flow_id: 7,
                        active: true,
                        protocol: TransportProtocol::Tcp,
                        inbound: InboundSource::MtProto { dc: 2 },
                        src_addr: Some("127.0.0.1:51000".to_owned()),
                        process_pid: Some(4242),
                        process_name: Some("Telegram".to_owned()),
                        process_path: Some("/Applications/Telegram.app".to_owned()),
                        target_host: "192.0.2.51".to_owned(),
                        target_port: 443,
                        domain_source: Some(DomainSource::FakeIp),
                        rule_action: "SMART".to_owned(),
                        rule_summary: "FINAL,SMART".to_owned(),
                        rule_index: 3,
                        rule_line: 12,
                        rule_set_name: Some("telegram".to_owned()),
                        rule_set_line: Some(4),
                        eval_micros: 14,
                        outbound_chain: vec!["SMART".to_owned(), "EdgeBauta".to_owned()],
                        handshake_ms: Some(22),
                        rtt_ms: Some(40),
                        tx_bytes: 1024,
                        rx_bytes: 4096,
                        started_unix_ms: 1_700_000_000_000,
                        closed_unix_ms: None,
                        dst_ip: Some("192.0.2.51".to_owned()),
                        dst_country: Some("NL".to_owned()),
                        dst_asn: Some(62041),
                        dst_as_org: Some("Telegram Messenger Inc".to_owned()),
                        dns_resolve_ms: Some(4),
                        first_byte_ms: Some(39),
                    }])
                }
                ControlRequest::KillConnection { .. } | ControlRequest::DrainPolicy { .. } => {
                    ControlResponse::Killed { count: 1 }
                }
                ControlRequest::ListProfiles => ControlResponse::Profiles(vec![ProfileInfo {
                    name: "default".to_owned(),
                    active: true,
                    proxy_count: 2,
                    rule_count: 5,
                }]),
                ControlRequest::GetRawProfile => ControlResponse::RawProfile {
                    name: "default".to_owned(),
                    content: sample_profile_conf().to_owned(),
                },
                ControlRequest::ReloadProfile
                | ControlRequest::GetCompiledProfile
                | ControlRequest::SaveRawProfile { .. } => {
                    let doc = ProfileDocument::parse(sample_profile_conf()).expect("parse");
                    let compiled = doc.compile().expect("compile");
                    ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled))
                }
                ControlRequest::ApplyConfigMutations { mutations } => {
                    let mut doc = ProfileDocument::parse(sample_profile_conf()).expect("parse");
                    match apply_config_mutations(&mut doc, &mutations) {
                        Ok(()) => match doc.compile() {
                            Ok(compiled) => {
                                ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled))
                            }
                            Err(err) => ControlResponse::Error {
                                code: ControlErrorCode::InvalidRequest,
                                message: err.to_string(),
                            },
                        },
                        Err(err) => ControlResponse::Error {
                            code: ControlErrorCode::InvalidRequest,
                            message: err.to_string(),
                        },
                    }
                }
                ControlRequest::GetTelegramLinks { cover_domain, .. } => {
                    ControlResponse::TelegramLinks(TelegramLinksResponse {
                        listen: Some("127.0.0.1:1090".to_owned()),
                        cover_domain,
                        links: vec![
                            "tg://proxy?server=127.0.0.1&port=1090&secret=00112233445566778899aabbccddeeff"
                                .to_owned(),
                        ],
                    })
                }
                ControlRequest::PreviewSurgeImport {
                    surge_conf,
                    bauta_tomls,
                    detached_files,
                } => {
                    if detached_files.is_empty() {
                        match import_surge_profile_with_raw_toml(&surge_conf, &bauta_tomls) {
                            Ok((doc, report)) => {
                                ControlResponse::SurgeImportPreview(SurgeImportPreview {
                                    converted_conf: doc.to_string(),
                                    report,
                                    converted_detached_files: BTreeMap::new(),
                                })
                            }
                            Err(err) => ControlResponse::Error {
                                code: ControlErrorCode::InvalidRequest,
                                message: err.to_string(),
                            },
                        }
                    } else {
                        match velum_config_surge::import_surge_detached_bundle(
                            &surge_conf,
                            &detached_files,
                            &bauta_tomls,
                        ) {
                            Ok((doc, converted_detached_files, report)) => {
                                ControlResponse::SurgeImportPreview(SurgeImportPreview {
                                    converted_conf: doc.to_string(),
                                    report,
                                    converted_detached_files,
                                })
                            }
                            Err(err) => ControlResponse::Error {
                                code: ControlErrorCode::InvalidRequest,
                                message: err.to_string(),
                            },
                        }
                    }
                }
                ControlRequest::ApplySurgeImport {
                    profile_name,
                    surge_conf,
                    bauta_tomls,
                    detached_files,
                } => {
                    if detached_files.is_empty() {
                        match import_surge_profile_with_raw_toml(&surge_conf, &bauta_tomls) {
                            Ok((_doc, report)) => ControlResponse::SurgeImportApplied {
                                profile_name,
                                report,
                            },
                            Err(err) => ControlResponse::Error {
                                code: ControlErrorCode::InvalidRequest,
                                message: err.to_string(),
                            },
                        }
                    } else {
                        match velum_config_surge::import_surge_detached_bundle(
                            &surge_conf,
                            &detached_files,
                            &bauta_tomls,
                        ) {
                            Ok((_doc, _detached, report)) => ControlResponse::SurgeImportApplied {
                                profile_name,
                                report,
                            },
                            Err(err) => ControlResponse::Error {
                                code: ControlErrorCode::InvalidRequest,
                                message: err.to_string(),
                            },
                        }
                    }
                }
                ControlRequest::SanitizeProfile { name } => ControlResponse::ProfileSanitized {
                    profile_name: name.unwrap_or_else(|| "default".to_owned()),
                    summary: crate::SanitizeSummary::default(),
                },
                ControlRequest::ListDetachedConfigs
                | ControlRequest::DeleteDetachedConfig { .. } => {
                    ControlResponse::DetachedConfigs(vec![crate::DetachedConfigInfo {
                        filename: "nodes.dconf".to_owned(),
                        size_bytes: 64,
                        referenced_by_active: true,
                    }])
                }
                ControlRequest::GetDetachedConfig { filename } => ControlResponse::DetachedConfig {
                    filename,
                    content: "[Proxy]\n".to_owned(),
                },
                ControlRequest::SaveDetachedConfig { .. } => {
                    let doc = ProfileDocument::parse(sample_profile_conf()).expect("parse");
                    let compiled = doc.compile().expect("compile");
                    ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled))
                }
                ControlRequest::ListExternalResources
                | ControlRequest::RefreshExternalResources { .. } => {
                    ControlResponse::ExternalResources(vec![ExternalResourceStatus {
                        name: "reject-list".to_owned(),
                        kind: ExternalResourceKind::RuleSet,
                        url_redacted: "https://example.com/[REDACTED]".to_owned(),
                        entry_count: 120,
                        fetched_unix_secs: Some(1_700_000_000),
                        etag: Some("\"v1\"".to_owned()),
                        subscription_usage: None,
                    }])
                }
                ControlRequest::ListModules => ControlResponse::Modules {
                    modules: Vec::new(),
                },
                ControlRequest::RemoveModule { .. }
                | ControlRequest::ClearTempRules
                | ControlRequest::FlushDns => ControlResponse::Ok,
                ControlRequest::ListTempRules
                | ControlRequest::AddTempRule { .. }
                | ControlRequest::RemoveTempRule { .. } => ControlResponse::TempRules {
                    rules: Vec::new(),
                },
                ControlRequest::ExplainRule {
                    host,
                    port,
                    protocol,
                    ..
                } => ControlResponse::RuleExplain(crate::RuleExplainReport {
                    host,
                    port,
                    protocol,
                    tier2_dns_ran: false,
                    resolved_ips: Vec::new(),
                    winning_source: "profile".to_owned(),
                    winning_index: 0,
                    winning_line: 1,
                    winning_summary: "FINAL,DIRECT".to_owned(),
                    winning_action: "DIRECT".to_owned(),
                    outbound_chain: vec!["DIRECT".to_owned()],
                    eval_micros: 2,
                    skipped: Vec::new(),
                }),
                ControlRequest::RuleStats { .. } => ControlResponse::RuleStats {
                    stats: Vec::new(),
                },
                ControlRequest::ConfigDiff => ControlResponse::ConfigDiff(crate::ConfigDiffReport {
                    profile_name: "default".to_owned(),
                    active_modules: Vec::new(),
                    temp_rule_count: 0,
                    overlays: Vec::new(),
                }),
                ControlRequest::RollbackProfile => {
                    let doc = ProfileDocument::parse(sample_profile_conf()).expect("parse");
                    let compiled = doc.compile().expect("compile");
                    ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled))
                }
                ControlRequest::QueryFakeIp { .. } => ControlResponse::FakeIpEntries {
                    entries: Vec::new(),
                },
                ControlRequest::HttpProbe { url, method, .. } => {
                    ControlResponse::HttpProbe(crate::HttpProbeReport {
                        url_redacted: redact_url_token(&url),
                        method: method.unwrap_or_else(|| "HEAD".to_owned()),
                        resolved_policy: "DIRECT".to_owned(),
                        outbound_chain: vec!["DIRECT".to_owned()],
                        tcp_connect_ms: Some(1),
                        tls_handshake_ms: None,
                        ttfb_ms: Some(2),
                        total_ms: 3,
                        status_code: Some(200),
                        status_line: Some("HTTP/1.1 200 OK".to_owned()),
                        alpn: None,
                        error: None,
                    })
                }
                ControlRequest::SetModuleEnabled { .. } => ControlResponse::Ok,
                ControlRequest::GetModuleContent { id } => ControlResponse::ModuleContent {
                    id,
                    content: "#!name=Test Module\n[Rule]\n".to_owned(),
                },
                ControlRequest::SaveModuleContent { id, .. } => ControlResponse::ModuleInstalled {
                    module: crate::ModuleView {
                        id,
                        name: "Test Module".to_owned(),
                        description: None,
                        enabled: true,
                        url_redacted: None,
                        arguments: BTreeMap::new(),
                        default_arguments: BTreeMap::new(),
                        updated_unix_secs: Some(1_700_000_000),
                        applied: true,
                        skipped_reason: None,
                        general_keys_applied: 0,
                        hosts_added: 0,
                        rules_added: 0,
                        ignored_sections: Vec::new(),
                    },
                },
                ControlRequest::InstallModule { id, enabled, .. } => {
                    ControlResponse::ModuleInstalled {
                        module: crate::ModuleView {
                            id: id.unwrap_or_else(|| "mod".to_owned()),
                            name: "Test Module".to_owned(),
                            description: None,
                            enabled,
                            url_redacted: None,
                            arguments: BTreeMap::new(),
                            default_arguments: BTreeMap::new(),
                            updated_unix_secs: Some(1_700_000_000),
                            applied: enabled,
                            skipped_reason: None,
                            general_keys_applied: 0,
                            hosts_added: 0,
                            rules_added: 0,
                            ignored_sections: Vec::new(),
                        },
                    }
                }
                ControlRequest::DryRunRule { host, .. } => {
                    ControlResponse::DryRunRule(DryRunRuleResult {
                        action: "SMART".to_owned(),
                        rule_summary: format!("DOMAIN,{host},SMART"),
                        rule_index: 0,
                        rule_line: 10,
                        rule_set_name: None,
                        rule_set_line: None,
                        eval_micros: 8,
                        resolved_ip: Some("192.0.2.1".to_owned()),
                        outbound_chain: vec!["SMART".to_owned(), "EdgeBauta".to_owned()],
                    })
                }
                ControlRequest::ProbeDns {
                    domain,
                    record_type,
                } => ControlResponse::DnsProbe(DnsProbeResult {
                    domain,
                    record_type,
                    fake_ip: Some("198.18.0.12".to_owned()),
                    tier1_ips: vec!["192.0.2.10".to_owned()],
                    tier1_rtt_ms: Some(12),
                    tier1_error: None,
                    tier2_ips: vec!["198.51.100.20".to_owned()],
                    tier2_rtt_ms: Some(48),
                    tier2_error: None,
                }),
                ControlRequest::QueryLogs {
                    min_level,
                    subsystem,
                    after_seq,
                    limit,
                } => {
                    let level = min_level.as_deref().and_then(LogLevel::parse);
                    let entries = self.logs.query(level, subsystem.as_deref(), after_seq, limit);
                    ControlResponse::Logs(entries)
                }
                ControlRequest::ExportDiagnosticsBundle => {
                    ControlResponse::DiagnosticsBundle(DiagnosticsBundle {
                        generated_unix_secs: 1_700_000_100,
                        overview: sample_overview(),
                        profile_warnings: Vec::new(),
                        external_resources: Vec::new(),
                        recent_logs: self.logs.query(None, None, None, 50),
                    })
                }
                ControlRequest::GetDaemonSettings | ControlRequest::UpdateDaemonSettings(_) => {
                    ControlResponse::DaemonSettings(crate::DaemonSettingsView {
                        profile_dir: "/tmp/profiles".to_owned(),
                        active_profile: "default".to_owned(),
                        auto_reload_profile: true,
                        effective_log_level: LogLevel::Info,
                        log_level_override: None,
                        state_dir: "/tmp/state".to_owned(),
                        geoip_default_url: crate::DEFAULT_GEOIP_MMDB_URL.to_owned(),
                        geoip_custom_url: None,
                        effective_geoip_url: crate::DEFAULT_GEOIP_MMDB_URL.to_owned(),
                        auto_update_geoip_weekly: true,
                        geoip_last_updated_unix_ms: None,
                        geoip_installed: false,
                    })
                }
                ControlRequest::CreateProfile { .. }
                | ControlRequest::DeleteProfile { .. }
                | ControlRequest::InstallProfileFromUrl { .. } => {
                    ControlResponse::Profiles(vec![ProfileInfo {
                        name: "default".to_owned(),
                        active: true,
                        proxy_count: 1,
                        rule_count: 1,
                    }])
                }
                ControlRequest::LookupGeoIp { ip } => {
                    ControlResponse::GeoIpLookup(crate::GeoIpLookupView {
                        ip,
                        country: Some("US".to_owned()),
                        asn: Some(13335),
                        as_org: Some("CLOUDFLARENET".to_owned()),
                        database_loaded: true,
                    })
                }
                ControlRequest::SetPolicyAvoided { policy, avoided } => {
                    ControlResponse::AvoidedPolicies {
                        policies: if avoided { vec![policy] } else { Vec::new() },
                    }
                }
                ControlRequest::ClearAvoidedPolicies | ControlRequest::ListAvoidedPolicies => {
                    ControlResponse::AvoidedPolicies {
                        policies: Vec::new(),
                    }
                }
                ControlRequest::ListSmartDecisions { .. } => ControlResponse::SmartDecisions {
                    entries: Vec::new(),
                },
                ControlRequest::DiagnosePolicy { policy, .. } => {
                    ControlResponse::PolicyDiagnostics(crate::PolicyDiagnosticsReport {
                        policy: policy.clone(),
                        outbound_chain: vec![policy],
                        external_ip: Some("198.51.100.42".to_owned()),
                        trace_colo: Some("HKG".to_owned()),
                        external_country: Some("HK".to_owned()),
                        external_asn: Some(13335),
                        external_as_org: Some("CLOUDFLARENET".to_owned()),
                        http_rtt_ms: Some(41),
                        http_error: None,
                        stun_nat_type: crate::StunNatType::FullCone,
                        stun_mapped_addr: Some("198.51.100.42:54321".to_owned()),
                        stun_rtt_ms: Some(28),
                        stun_server: Some("127.0.0.1:3478".to_owned()),
                        stun_error: None,
                    })
                }
                ControlRequest::StartPcapCapture {
                    max_bytes,
                    max_packets,
                    duration_secs,
                } => ControlResponse::PcapStatus(crate::PcapCaptureStatus {
                    active: true,
                    file_path: Some("/tmp/velum-utun.pcap".to_owned()),
                    packets_written: 0,
                    bytes_written: 24,
                    max_bytes: max_bytes.unwrap_or(8 * 1024 * 1024),
                    max_packets: max_packets.unwrap_or(10_000),
                    max_duration_secs: duration_secs.unwrap_or(60),
                    started_unix_ms: Some(1_700_000_000_000),
                    remaining_secs: Some(duration_secs.unwrap_or(60)),
                    stop_reason: None,
                }),
                ControlRequest::StopPcapCapture | ControlRequest::GetPcapStatus => {
                    ControlResponse::PcapStatus(crate::PcapCaptureStatus {
                        active: false,
                        file_path: None,
                        packets_written: 0,
                        bytes_written: 0,
                        max_bytes: crate::MAX_PCAP_CAPTURE_BYTES,
                        max_packets: crate::MAX_PCAP_CAPTURE_PACKETS,
                        max_duration_secs: crate::MAX_PCAP_CAPTURE_SECS,
                        started_unix_ms: None,
                        remaining_secs: None,
                        stop_reason: Some("manual".to_owned()),
                    })
                }
                ControlRequest::GetEnginePerformance => {
                    ControlResponse::EnginePerformance(crate::EnginePerformanceReport {
                        uptime_secs: 120,
                        phys_footprint_bytes: Some(17_400_000),
                        resident_size_bytes: Some(22_000_000),
                        active_tcp_flows: 3,
                        active_udp_flows: 1,
                        retained_closed_flows: 12,
                        fake_ip_allocated: 18,
                        fake_ip_capacity: 65530,
                        dns_cache_entries: 24,
                        compiled_rules: 45,
                        temp_rules: 0,
                        avoided_policies: 0,
                        smart_decision_entries: 4,
                        retained_logs: 10,
                        geoip_loaded: true,
                        pcap_active: false,
                    })
                }
                ControlRequest::SetModuleArguments { .. } => {
                    ControlResponse::Modules { modules: Vec::new() }
                }
                ControlRequest::GetTrafficStats { period } => {
                    ControlResponse::TrafficStats(crate::TrafficStatsReport {
                        period,
                        today_summary: crate::TrafficPeriodSummary {
                            label: "2026-04-12".to_owned(),
                            direct_tx: 0,
                            direct_rx: 0,
                            proxy_tx: 0,
                            proxy_rx: 0,
                            requests: 0,
                        },
                        this_month_summary: crate::TrafficPeriodSummary {
                            label: "2026-04".to_owned(),
                            direct_tx: 0,
                            direct_rx: 0,
                            proxy_tx: 0,
                            proxy_rx: 0,
                            requests: 0,
                        },
                        last_month_summary: crate::TrafficPeriodSummary {
                            label: "2026-03".to_owned(),
                            direct_tx: 0,
                            direct_rx: 0,
                            proxy_tx: 0,
                            proxy_rx: 0,
                            requests: 0,
                        },
                        today_hourly: Vec::new(),
                        by_policy: Vec::new(),
                        by_process: Vec::new(),
                        by_host: Vec::new(),
                    })
                }
                ControlRequest::ResetTrafficStats => {
                    ControlResponse::TrafficStats(crate::TrafficStatsReport {
                        period: crate::TrafficStatPeriod::Today,
                        today_summary: crate::TrafficPeriodSummary {
                            label: "2026-04-12".to_owned(),
                            direct_tx: 0,
                            direct_rx: 0,
                            proxy_tx: 0,
                            proxy_rx: 0,
                            requests: 0,
                        },
                        this_month_summary: crate::TrafficPeriodSummary {
                            label: "2026-04".to_owned(),
                            direct_tx: 0,
                            direct_rx: 0,
                            proxy_tx: 0,
                            proxy_rx: 0,
                            requests: 0,
                        },
                        last_month_summary: crate::TrafficPeriodSummary {
                            label: "2026-03".to_owned(),
                            direct_tx: 0,
                            direct_rx: 0,
                            proxy_tx: 0,
                            proxy_rx: 0,
                            requests: 0,
                        },
                        today_hourly: Vec::new(),
                        by_policy: Vec::new(),
                        by_process: Vec::new(),
                        by_host: Vec::new(),
                    })
                }
            }
        })
    }
}

fn sample_overview() -> OverviewSnapshot {
    OverviewSnapshot {
        daemon_version: "0.1.0-test".to_owned(),
        uptime_secs: 120,
        active_profile: "default".to_owned(),
        system_proxy_enabled: true,
        enhanced_mode_enabled: true,
        lockdown_state: LockdownState::ArmedLockdown,
        primary_interface: Some("en0".to_owned()),
        utun_interface: Some("utun4".to_owned()),
        utun_mtu: Some(4064),
        upload_bps: 1024,
        download_bps: 8192,
        sparkline_up_bps: vec![512, 1024],
        sparkline_down_bps: vec![4096, 8192],
        sparkline_sample_seq: 42,
        sparkline_latest_unix_secs: 1_700_000_042,
        active_tcp_flows: 3,
        active_udp_flows: 1,
        traffic_totals: TrafficTotals {
            direct_tx: 100,
            direct_rx: 200,
            proxy_tx: 300,
            proxy_rx: 400,
            rejected_flows: 2,
            tcp_tx: 350,
            tcp_rx: 550,
            udp_tx: 50,
            udp_rx: 50,
            dns_queries: 15,
        },
        tier1_dns_rtt_ms: Some(11),
        tier2_dns_rtt_ms: Some(44),
        pf_anchor_active: true,
        clock_skew_warning: None,
        last_reload_error: None,
        outbound_mode: crate::OutboundMode::Rule,
        global_policy: Some("SMART".to_owned()),
        http_listen: Some("127.0.0.1:6152".to_owned()),
        socks5_listen: Some("127.0.0.1:6153".to_owned()),
    }
}

fn sample_profile_conf() -> &'static str {
    concat!(
        "# Top profile comment\n",
        "[General]\n",
        "http-listen = 127.0.0.1:6152 # local http\n",
        "socks5-listen = 127.0.0.1:6153\n",
        "mtproto-listen = 127.0.0.1:1090\n",
        "mtproto-secret = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d\n",
        "vif-lockdown = true\n",
        "udp-policy-not-supported-behaviour = REJECT\n",
        "\n",
        "[Proxy]\n",
        "# Core proxies\n",
        "RelayHK = ss, 192.0.2.10, 443, encrypt-method=aes-256-gcm, password=secret-ss-pass, udp-relay=true # relay comment\n",
        "EdgeBauta = bauta, 198.51.100.20, 443, username=alice, password=secret-bauta-pass, sni=volto.example.com, server-cert-fingerprint-sha256=00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF, obfuscation-key=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=, fec=true, underlying-proxy=RelayHK\n",
        "\n",
        "[Proxy Group]\n",
        "SMART = smart, EdgeBauta, RelayHK, policy-path=https://example.com/sub?token=supersecret123, hidden=false # smart comment\n",
        "\n",
        "[Host]\n",
        "local.example.com = 127.0.0.1\n",
        "\n",
        "[Rule]\n",
        "# Rule comment\n",
        "DOMAIN,ads.example.com,REJECT # block ads\n",
        "DOMAIN-SUFFIX,example.org,DIRECT\n",
        "FINAL,SMART\n",
    )
}

#[tokio::test]
async fn unix_socket_rpc_round_trip_and_peer_verifier() {
    let dir = std::env::temp_dir().join(format!("velum-control-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let sock_path = dir.join("control.sock");
    let _ = std::fs::remove_file(&sock_path);

    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind unix");
    let handler = Arc::new(MockControlHandler::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handler_obj: Arc<dyn ControlHandler> = handler.clone();
    let server = tokio::spawn(serve_unix_socket(listener, handler_obj, None, shutdown_rx));

    let mut client = ControlClient::connect_unix(&sock_path)
        .await
        .expect("connect unix");

    assert_eq!(
        client.request(ControlRequest::Ping).await.expect("ping"),
        ControlResponse::Pong {
            daemon_version: "0.1.0-test".to_owned(),
        }
    );

    let overview = client
        .request(ControlRequest::GetOverview)
        .await
        .expect("overview");
    assert!(matches!(
        overview,
        ControlResponse::Overview(o)
            if o.pf_anchor_active
                && o.outbound_mode == crate::OutboundMode::Rule
                && o.global_policy.as_deref() == Some("SMART")
                && o.http_listen.as_deref() == Some("127.0.0.1:6152")
                && o.socks5_listen.as_deref() == Some("127.0.0.1:6153")
    ));

    let mode_resp = client
        .request(ControlRequest::SetOutboundMode {
            mode: crate::OutboundMode::Global,
            global_policy: Some("EdgeBauta".to_owned()),
        })
        .await
        .expect("set outbound mode");
    assert_eq!(
        mode_resp,
        ControlResponse::OutboundModeUpdated {
            mode: crate::OutboundMode::Global,
            global_policy: Some("EdgeBauta".to_owned()),
        }
    );

    let policies = client
        .request(ControlRequest::ListPolicies)
        .await
        .expect("policies");
    assert!(matches!(policies, ControlResponse::Policies(p) if p.groups.len() == 1));

    let conns = client
        .request(ControlRequest::ListConnections {
            filter: ConnectionFilter {
                query: None,
                active_only: true,
                policy: Some("SMART".to_owned()),
            },
        })
        .await
        .expect("conns");
    assert!(matches!(conns, ControlResponse::Connections(c) if c.len() == 1));

    let dry_run = client
        .request(ControlRequest::DryRunRule {
            host: "example.com".to_owned(),
            port: 443,
            protocol: TransportProtocol::Tcp,
            process_name: Some("curl".to_owned()),
            inbound_port: Some(6152),
        })
        .await
        .expect("dry run");
    assert!(matches!(dry_run, ControlResponse::DryRunRule(r) if r.action == "SMART"));

    let dns_probe = client
        .request(ControlRequest::ProbeDns {
            domain: "example.com".to_owned(),
            record_type: "A".to_owned(),
        })
        .await
        .expect("probe dns");
    assert!(matches!(dns_probe, ControlResponse::DnsProbe(p) if p.fake_ip.is_some()));

    let logs = client
        .request(ControlRequest::QueryLogs {
            min_level: Some("info".to_owned()),
            subsystem: Some("engine".to_owned()),
            after_seq: None,
            limit: 10,
        })
        .await
        .expect("logs");
    if let ControlResponse::Logs(entries) = logs {
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].message.contains("supersecretvalue"));
        assert!(!entries[0].message.contains("QUFBQUFB"));
    } else {
        panic!("expected Logs response");
    }

    let bundle = client
        .request(ControlRequest::ExportDiagnosticsBundle)
        .await
        .expect("bundle");
    assert!(matches!(bundle, ControlResponse::DiagnosticsBundle(_)));

    let preview = client
        .request(ControlRequest::PreviewSurgeImport {
            surge_conf: sample_profile_conf().to_owned(),
            bauta_tomls: BTreeMap::new(),
            detached_files: BTreeMap::new(),
        })
        .await
        .expect("preview");
    assert!(matches!(preview, ControlResponse::SurgeImportPreview(_)));

    let _ = shutdown_tx.send(true);
    server.await.expect("join").expect("serve ok");
    let _ = std::fs::remove_file(&sock_path);

    // Verify PeerVerifier rejects unauthorized clients BEFORE invoking ControlHandler.
    let sock_denied = dir.join("denied.sock");
    let _ = std::fs::remove_file(&sock_denied);
    let denied_listener = tokio::net::UnixListener::bind(&sock_denied).expect("bind denied");
    let denied_handler = Arc::new(MockControlHandler::new());
    let (tx2, rx2) = watch::channel(false);
    let reject_all: PeerVerifier = Arc::new(|_stream| Err("invalid CDHash".to_owned()));
    let denied_obj: Arc<dyn ControlHandler> = denied_handler.clone();
    let denied_srv = tokio::spawn(serve_unix_socket(
        denied_listener,
        denied_obj,
        Some(reject_all),
        rx2,
    ));

    let mut denied_client = ControlClient::connect_unix(&sock_denied)
        .await
        .expect("connect denied");
    let err = denied_client.request(ControlRequest::Ping).await;
    assert!(err.is_err());
    assert_eq!(denied_handler.calls.load(Ordering::SeqCst), 0);

    let _ = tx2.send(true);
    denied_srv.await.expect("join denied").expect("serve ok");
    let _ = std::fs::remove_file(&sock_denied);
    let _ = std::fs::remove_dir(&dir);
}

#[tokio::test]
async fn frame_size_cap_empty_frame_and_clean_eof() {
    // 1. Oversized frame header (> 4 MiB) is rejected without allocating the body.
    let (mut client_w, mut server_r) = tokio::io::duplex(64);
    let oversize = u32::try_from(MAX_CONTROL_FRAME_BYTES + 1).expect("u32");
    client_w
        .write_all(&oversize.to_be_bytes())
        .await
        .expect("write len");
    let err = read_frame::<_, ControlRequest>(&mut server_r).await;
    assert!(matches!(err, Err(RpcError::FrameTooLarge { .. })));

    // 2. Zero-length frame header is rejected as FrameEmpty.
    let (mut client_w2, mut server_r2) = tokio::io::duplex(64);
    client_w2
        .write_all(&0u32.to_be_bytes())
        .await
        .expect("write 0");
    let err2 = read_frame::<_, ControlRequest>(&mut server_r2).await;
    assert!(matches!(err2, Err(RpcError::FrameEmpty)));

    // 3. Clean EOF returns Ok(None).
    let (client_w3, mut server_r3) = tokio::io::duplex(64);
    drop(client_w3);
    let eof = read_frame::<_, ControlRequest>(&mut server_r3)
        .await
        .expect("clean eof");
    assert!(eof.is_none());

    // 4. In-memory transport-agnostic stream round-trip via serve_control_stream.
    let (c_end, s_end) = tokio::io::duplex(64 * 1024);
    let handler = Arc::new(MockControlHandler::new());
    let srv = tokio::spawn(serve_control_stream(s_end, handler));
    let mut client = ControlClient::new(c_end);
    let resp = client.request(ControlRequest::Ping).await.expect("ping");
    assert!(matches!(resp, ControlResponse::Pong { .. }));
    drop(client);
    srv.await.expect("join").expect("clean stream close");

    // 5. write_frame + read_frame round-trip.
    let (mut w, mut r) = tokio::io::duplex(1024);
    write_frame(
        &mut w,
        &ControlRequest::TriggerCaptiveBypass { duration_secs: 180 },
    )
    .await
    .expect("write");
    let decoded: ControlRequest = read_frame(&mut r).await.expect("read").expect("some");
    assert_eq!(
        decoded,
        ControlRequest::TriggerCaptiveBypass { duration_secs: 180 }
    );
}

#[test]
fn cst_mutations_preserve_comments_and_profile_view_redacts_all_secrets() {
    let mut doc = ProfileDocument::parse(sample_profile_conf()).expect("parse");

    let mutations = vec![
        ConfigMutation::SetGeneralKey {
            key: "http-listen".to_owned(),
            value: "127.0.0.1:7890".to_owned(),
        },
        ConfigMutation::SetGeneralKey {
            key: "ipv6".to_owned(),
            value: "true".to_owned(),
        },
        ConfigMutation::RemoveGeneralKey {
            key: "socks5-listen".to_owned(),
        },
        ConfigMutation::UpsertProxy {
            name: "DirectAlias".to_owned(),
            spec_rhs: "direct".to_owned(),
        },
        ConfigMutation::ReorderProxies {
            ordered_names: vec!["EdgeBauta".to_owned(), "RelayHK".to_owned()],
        },
        ConfigMutation::UpsertProxyGroup {
            name: "Manual".to_owned(),
            spec_rhs: "select, EdgeBauta, DIRECT".to_owned(),
            preserve_policy_paths: false,
        },
        ConfigMutation::SetProxyGroupMembers {
            group: "SMART".to_owned(),
            members: vec!["RelayHK".to_owned(), "EdgeBauta".to_owned()],
        },
        ConfigMutation::ReorderProxyGroups {
            ordered_names: vec!["Manual".to_owned(), "SMART".to_owned()],
        },
        ConfigMutation::InsertRule {
            index: 1,
            rule_line: "DOMAIN,new.example.com,SMART".to_owned(),
        },
        ConfigMutation::SetRuleEnabled {
            index: 0,
            enabled: false,
        },
        ConfigMutation::UpdateRule {
            index: 2,
            rule_line: "DOMAIN-SUFFIX,example.net,DIRECT".to_owned(),
        },
        ConfigMutation::ReorderRules {
            permutation: vec![1, 0, 2, 3],
        },
        ConfigMutation::UpsertHost {
            host: "api.example.com".to_owned(),
            value: "192.0.2.99".to_owned(),
        },
        ConfigMutation::RemoveHost {
            host: "local.example.com".to_owned(),
        },
        ConfigMutation::RemoveProxy {
            name: "DirectAlias".to_owned(),
        },
        ConfigMutation::RemoveProxyGroup {
            name: "Manual".to_owned(),
        },
        ConfigMutation::RemoveRule { index: 1 },
    ];

    apply_config_mutations(&mut doc, &mutations).expect("apply all 16 mutation kinds");

    let rendered = doc.to_string();
    assert!(rendered.contains("# Top profile comment"));
    assert!(rendered.contains("http-listen = 127.0.0.1:7890 # local http"));
    assert!(rendered.contains("# relay comment"));
    assert!(rendered.contains("# smart comment"));
    assert!(rendered.contains("# Rule comment"));
    assert!(rendered.contains("api.example.com = 192.0.2.99"));
    assert!(!rendered.contains("local.example.com"));

    // Compile and project into redacted ProfileView; verify zero secret leakage in JSON output.
    let compiled = doc.compile().expect("compile mutated doc");
    let view = ProfileView::from_profile(&compiled);
    let json = serde_json::to_string(&view).expect("serialize view");

    assert!(view.general.mtproto_secret_configured);
    assert_eq!(
        view.general.mtproto_cover_domain.as_deref(),
        Some("example.com")
    );
    assert!(!json.contains("secret-ss-pass"));
    assert!(!json.contains("secret-bauta-pass"));
    assert!(!json.contains("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="));
    assert!(!json.contains("00112233445566778899aabbccddeeff"));
    assert!(!json.contains("supersecret123"));
    assert!(json.contains("https://example.com/[REDACTED]"));
}

#[test]
fn redacted_log_buffer_scrubs_secrets_and_enforces_2048_cap() {
    let raw = concat!(
        "dial failed password=my-pass-123, ",
        "obfuscation-key=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=, ",
        "mtproto-secret = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d, ",
        "link=tg://proxy?server=127.0.0.1&port=1090&secret=abcdef0123456789abcdef0123456789, ",
        "policy-path=https://user:pw@example.com/sub/path?token=xyz987, ",
        "Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=, ",
        "rawhex=0123456789abcdef0123456789abcdef01234567, ",
        "rawb64=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/== ",
        "host=example.com"
    );

    let scrubbed = redact_secrets(raw);
    assert!(!scrubbed.contains("my-pass-123"), "scrubbed: {scrubbed}");
    assert!(!scrubbed.contains("QUFBQUFB"), "scrubbed: {scrubbed}");
    assert!(
        !scrubbed.contains("0011223344556677"),
        "scrubbed: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("abcdef0123456789"),
        "scrubbed: {scrubbed}"
    );
    assert!(!scrubbed.contains("xyz987"), "scrubbed: {scrubbed}");
    assert!(!scrubbed.contains("user:pw@"), "scrubbed: {scrubbed}");
    assert!(
        !scrubbed.contains("dXNlcjpzZWNyZXQ="),
        "scrubbed: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("0123456789abcdef0123456789abcdef"),
        "scrubbed: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("AbCdEfGhIjKlMnOp"),
        "scrubbed: {scrubbed}"
    );
    assert!(scrubbed.contains("https://example.com/[REDACTED]"));
    assert!(scrubbed.contains("host=example.com"));

    assert_eq!(
        redact_url_token("https://user:pass@example.net:8443/sub?token=abc"),
        "https://example.net:8443/[REDACTED]"
    );
    assert_eq!(
        redact_url_token("https://sub.example.com?token=secret"),
        "https://sub.example.com/[REDACTED]"
    );
    assert_eq!(
        redact_url_token("https://sub.example.com#frag-secret"),
        "https://sub.example.com/[REDACTED]"
    );

    // Multi-address http-listen / socks5-listen are joined cleanly in GeneralView.
    let multi_conf = "\
[General]
http-listen = 127.0.0.1:6152, 127.0.0.1:6153
socks5-listen = 127.0.0.1:1080, 127.0.0.1:1089
";
    let multi_compiled = ProfileDocument::parse(multi_conf)
        .expect("parse multi")
        .compile()
        .expect("compile multi");
    let multi_view = ProfileView::from_profile(&multi_compiled);
    assert_eq!(
        multi_view.general.http_listen.as_deref(),
        Some("127.0.0.1:6152, 127.0.0.1:6153")
    );
    assert_eq!(
        multi_view.general.socks5_listen.as_deref(),
        Some("127.0.0.1:1080, 127.0.0.1:1089")
    );

    let buf = RedactedLogBuffer::new();
    for i in 0..(MAX_LOG_ENTRIES + 100) {
        let level = if i % 2 == 0 {
            LogLevel::Info
        } else {
            LogLevel::Debug
        };
        buf.push(
            level,
            "inbound.http",
            &format!("event {i} password=secret{i}"),
        );
    }
    assert_eq!(buf.len(), MAX_LOG_ENTRIES);

    let info_only = buf.query(Some(LogLevel::Info), Some("INBOUND"), None, 5);
    assert_eq!(info_only.len(), 5);
    assert!(info_only.iter().all(|e| e.level <= LogLevel::Info));
    assert!(info_only.iter().all(|e| !e.message.contains("secret")));
    // Verify `after_seq = None, limit > 0` returns the most recent 5 matching entries in ascending
    // `seq` order rather than the oldest 5 entries.
    assert!(info_only.windows(2).all(|w| w[0].seq < w[1].seq));
    let all_info = buf.query(Some(LogLevel::Info), Some("inbound"), None, 0);
    assert_eq!(
        info_only.last().map(|e| e.seq),
        all_info.last().map(|e| e.seq)
    );

    let after = buf.query(None, None, Some(info_only[0].seq), 2);
    assert_eq!(after.len(), 2);
    assert!(after[0].seq > info_only[0].seq);
    assert!(after[1].seq > after[0].seq);
}

#[test]
fn redact_secrets_scrubs_json_keys_trailing_periods_and_128bit_base64_psks() {
    // 1. JSON quoted keys (`"password": "shortsecret"`, `'token': 'abc'`).
    let json_log =
        r#"payload={"password": "shortsecret", "token": "mini123", "host": "example.com"}"#;
    let scrubbed_json = redact_secrets(json_log);
    assert!(
        !scrubbed_json.contains("shortsecret"),
        "scrubbed_json: {scrubbed_json}"
    );
    assert!(
        !scrubbed_json.contains("mini123"),
        "scrubbed_json: {scrubbed_json}"
    );
    assert!(
        scrubbed_json.contains("\"host\": \"example.com\""),
        "scrubbed_json: {scrubbed_json}"
    );

    // 2. Sentence-trailing period after hex or Base64 token is preserved while scrubbing secret.
    let hex_sentence = "Rejected peer key 0123456789abcdef0123456789abcdef.";
    let scrubbed_hex = redact_secrets(hex_sentence);
    assert_eq!(scrubbed_hex, "Rejected peer key [REDACTED].");

    // 3. 128-bit Base64 SS-2022 PSK (24 chars ending in `==`) and colon-separated EIH pair.
    let psk_sentence =
        "SS-2022 PSK QUFBQUFBQUFBQUFBQUFBQQ==:QkJCQkJCQkJCQkJCQkJCQg==. failed for example.org.";
    let scrubbed_psk = redact_secrets(psk_sentence);
    assert!(
        !scrubbed_psk.contains("QUFBQUFB"),
        "scrubbed_psk: {scrubbed_psk}"
    );
    assert!(
        !scrubbed_psk.contains("QkJCQkJC"),
        "scrubbed_psk: {scrubbed_psk}"
    );
    assert!(
        scrubbed_psk.contains("[REDACTED]:[REDACTED]."),
        "scrubbed_psk: {scrubbed_psk}"
    );
    assert!(
        scrubbed_psk.contains("example.org."),
        "scrubbed_psk: {scrubbed_psk}"
    );

    // 4. [M5] Arbitrary `http://` and `https://` URLs have path/query tokens scrubbed.
    let url_err = "reload failed fetching https://sub.example.com/api/v1?token=supersecret999 and http://127.0.0.1:8080/sub?key=abc.";
    let scrubbed_url = redact_secrets(url_err);
    assert!(
        !scrubbed_url.contains("supersecret999") && !scrubbed_url.contains("key=abc"),
        "scrubbed_url: {scrubbed_url}"
    );
    assert!(
        scrubbed_url.contains("https://sub.example.com/[REDACTED]"),
        "scrubbed_url: {scrubbed_url}"
    );
    assert!(
        scrubbed_url.contains("http://127.0.0.1:8080/[REDACTED]"),
        "scrubbed_url: {scrubbed_url}"
    );
}

#[tokio::test]
async fn control_rpc_mid_frame_stall_times_out_cleanly() {
    use std::io;
    use std::time::Duration;

    assert_eq!(
        crate::rpc::CONTROL_FRAME_READ_TIMEOUT,
        Duration::from_secs(10)
    );
    let short_timeout = Duration::from_millis(50);

    // 1. Client writes only 1 byte of the 4-byte length prefix and stalls.
    let (mut cli_w1, mut srv_r1) = tokio::io::duplex(64);
    cli_w1.write_all(&[0x00]).await.expect("write 1 byte");
    let err1 = crate::rpc::read_frame_with_timeout::<_, ControlRequest>(&mut srv_r1, short_timeout)
        .await
        .expect_err("partial header stall must time out");
    assert!(matches!(err1, RpcError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut));

    // 2. Client writes full 4-byte length header declaring 32 bytes, writes 2 payload bytes, then stalls.
    let (mut cli_w2, mut srv_r2) = tokio::io::duplex(64);
    cli_w2
        .write_all(&32u32.to_be_bytes())
        .await
        .expect("write len");
    cli_w2.write_all(b"{\" ").await.expect("write partial body");
    let err2 = crate::rpc::read_frame_with_timeout::<_, ControlRequest>(&mut srv_r2, short_timeout)
        .await
        .expect_err("partial payload stall must time out");
    assert!(matches!(err2, RpcError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut));
}

#[test]
fn log_buffer_dynamic_max_level_filters_without_losing_severe_entries() {
    let buf = RedactedLogBuffer::new();
    assert_eq!(buf.max_level(), LogLevel::Trace);

    buf.set_max_level(LogLevel::Warn);
    assert_eq!(buf.max_level(), LogLevel::Warn);

    assert_eq!(buf.push(LogLevel::Debug, "dns", "ignored debug"), 0);
    assert_eq!(buf.push(LogLevel::Info, "dns", "ignored info"), 0);
    let seq1 = buf.push(LogLevel::Warn, "dns", "kept warn");
    let seq2 = buf.push(LogLevel::Error, "dns", "kept error");
    assert!(seq1 > 0 && seq2 > seq1);
    assert_eq!(buf.len(), 2);

    buf.set_max_level(LogLevel::Debug);
    let seq3 = buf.push(LogLevel::Debug, "dns", "now captured debug");
    assert!(seq3 > seq2);
    assert_eq!(buf.len(), 3);
}

#[test]
fn daemon_settings_and_profile_management_rpc_round_trip() {
    let reqs = vec![
        ControlRequest::GetDaemonSettings,
        ControlRequest::UpdateDaemonSettings(crate::DaemonSettingsPatch {
            profile_dir: Some("/tmp/velum-profiles".to_owned()),
            auto_reload_profile: Some(false),
            log_level_override: Some(LogLevel::Debug),
            clear_log_level_override: false,
            geoip_custom_url: Some("https://example.com/Country.mmdb".to_owned()),
            auto_update_geoip_weekly: Some(true),
        }),
        ControlRequest::CreateProfile {
            name: "Work".to_owned(),
        },
        ControlRequest::DeleteProfile {
            name: "Work".to_owned(),
        },
        ControlRequest::InstallProfileFromUrl {
            url: "https://example.com/profile.conf".to_owned(),
            name: Some("Remote".to_owned()),
            activate: true,
        },
    ];
    for req in reqs {
        let json = serde_json::to_string(&req).expect("serialize request");
        let parsed: ControlRequest = serde_json::from_str(&json).expect("deserialize request");
        assert_eq!(parsed, req);
    }

    let resp = ControlResponse::DaemonSettings(crate::DaemonSettingsView {
        profile_dir: "/tmp/velum-profiles".to_owned(),
        active_profile: "Default".to_owned(),
        auto_reload_profile: true,
        effective_log_level: LogLevel::Info,
        log_level_override: None,
        state_dir: "/tmp/velum-state".to_owned(),
        geoip_default_url: crate::DEFAULT_GEOIP_MMDB_URL.to_owned(),
        geoip_custom_url: None,
        effective_geoip_url: crate::DEFAULT_GEOIP_MMDB_URL.to_owned(),
        auto_update_geoip_weekly: true,
        geoip_last_updated_unix_ms: Some(1_700_000_000_000),
        geoip_installed: true,
    });
    let json = serde_json::to_string(&resp).expect("serialize response");
    let parsed: ControlResponse = serde_json::from_str(&json).expect("deserialize response");
    assert_eq!(parsed, resp);
}

fn sample_doctor_report() -> DoctorReport {
    DoctorReport {
        overall_status: DoctorOverallStatus::Healthy,
        daemon_online: true,
        version: Some("0.1.0-test".to_owned()),
        uptime_secs: Some(42),
        active_profile: Some("Default".to_owned()),
        profile_dir: Some("/tmp/velum-profiles".to_owned()),
        outbound_mode: Some("rule".to_owned()),
        effective_log_level: Some("info".to_owned()),
        last_reload_error: None,
        primary_interface: Some("en0".to_owned()),
        network_generation: Some(3),
        enhanced_mode: Some(true),
        utun_name: Some("utun4".to_owned()),
        utun_mtu: Some(4064),
        system_proxy: Some(true),
        lockdown_state: Some("armed_lockdown".to_owned()),
        ipv6_underlay: Some(false),
        ipv6_vif: Some(false),
        fake_ip_allocated: Some(12),
        fake_ip_capacity: Some(65_536),
        tier1_dns_servers: vec!["quic://223.5.5.5:853".to_owned()],
        tier2_dns_configured: Some(true),
        tier2_dns_policy: Some("SMART".to_owned()),
        last_dns_rtt_ms: Some(14),
        policy_groups: vec![DoctorGroupSummary {
            name: "SMART".to_owned(),
            kind: "smart".to_owned(),
            selected: Some("EdgeBauta".to_owned()),
            member_count: 2,
            alive_count: 2,
            latency_ms: Some(42),
        }],
        resources_total: 2,
        resources_cached: 2,
        resources_missing: 0,
        geoip_loaded: true,
        enabled_modules: 1,
        recent_warn_count: 0,
        recent_error_count: 0,
        recent_alerts: Vec::new(),
        checks: vec![DoctorCheck {
            id: "daemon".to_owned(),
            status: DoctorCheckStatus::Pass,
            summary: "velumd 0.1.0-test online".to_owned(),
        }],
    }
}

#[test]
fn doctor_request_and_response_serde_round_trip() {
    let req = ControlRequest::Doctor;
    let req_json = serde_json::to_string(&req).expect("serialize doctor request");
    assert_eq!(req_json, r#"{"method":"doctor"}"#);
    let req_parsed: ControlRequest =
        serde_json::from_str(&req_json).expect("deserialize doctor request");
    assert_eq!(req_parsed, req);

    let resp = ControlResponse::Doctor(Box::new(sample_doctor_report()));
    let resp_json = serde_json::to_string(&resp).expect("serialize doctor response");
    let resp_parsed: ControlResponse =
        serde_json::from_str(&resp_json).expect("deserialize doctor response");
    assert_eq!(resp_parsed, resp);
}

#[test]
fn policy_probe_failure_flag_defaults_to_false_on_legacy_json() {
    let legacy_member = r#"{
        "name": "HK01",
        "protocol_chips": ["bauta"],
        "underlying_proxy": null,
        "tcp_rtt_ms": null,
        "udp_rtt_ms": null,
        "ewma_score_ms": null,
        "in_cooldown": false
    }"#;
    let parsed_member: GroupMemberStatus =
        serde_json::from_str(legacy_member).expect("decode legacy GroupMemberStatus");
    assert!(!parsed_member.last_probe_failed);

    let failed_card = PolicyCard {
        name: "DeadNode".to_owned(),
        kind: "ss".to_owned(),
        protocol_chips: vec!["SS-2022".to_owned()],
        underlying_proxy: None,
        supports_udp: true,
        tcp_rtt_ms: None,
        udp_rtt_ms: None,
        last_probe_failed: true,
        avoided: true,
    };
    let encoded = serde_json::to_string(&failed_card).expect("encode failed PolicyCard");
    let decoded: PolicyCard = serde_json::from_str(&encoded).expect("decode failed PolicyCard");
    assert!(decoded.last_probe_failed);
    assert!(decoded.avoided);
    assert_eq!(decoded, failed_card);
}

#[test]
fn v009_diagnostics_and_telemetry_requests_and_responses_round_trip() {
    let requests = vec![
        ControlRequest::LookupGeoIp {
            ip: "1.1.1.1".to_owned(),
        },
        ControlRequest::SetPolicyAvoided {
            policy: "EdgeBauta".to_owned(),
            avoided: true,
        },
        ControlRequest::ClearAvoidedPolicies,
        ControlRequest::ListAvoidedPolicies,
        ControlRequest::ListSmartDecisions {
            group: Some("SMART".to_owned()),
            limit: 50,
        },
        ControlRequest::DiagnosePolicy {
            policy: "EdgeBauta".to_owned(),
            trace_url: None,
            stun_server: None,
        },
        ControlRequest::StartPcapCapture {
            max_bytes: Some(4 * 1024 * 1024),
            max_packets: Some(5_000),
            duration_secs: Some(30),
        },
        ControlRequest::StopPcapCapture,
        ControlRequest::GetPcapStatus,
        ControlRequest::GetEnginePerformance,
    ];
    for req in requests {
        let json = serde_json::to_string(&req).expect("encode v009 request");
        let parsed: ControlRequest = serde_json::from_str(&json).expect("decode v009 request");
        assert_eq!(parsed, req);
    }

    let sub = crate::SubscriptionUsage {
        upload_bytes: Some(1_073_741_824),
        download_bytes: Some(5_368_709_120),
        total_bytes: Some(107_374_182_400),
        expire_unix_secs: Some(1_800_000_000),
    };
    let res = ExternalResourceStatus {
        name: "carrier-sub".to_owned(),
        kind: ExternalResourceKind::PolicyPath,
        url_redacted: "https://sub.example.com/[REDACTED]".to_owned(),
        entry_count: 16,
        fetched_unix_secs: Some(1_700_000_000),
        etag: None,
        subscription_usage: Some(sub),
    };
    let res_json = serde_json::to_string(&res).expect("encode resource status");
    let res_back: ExternalResourceStatus =
        serde_json::from_str(&res_json).expect("decode resource status");
    assert_eq!(res_back, res);
}

#[test]
fn v010_traffic_stats_module_args_and_extended_profile_views_round_trip() {
    let mut args = BTreeMap::new();
    args.insert("DNS".to_owned(), "223.5.5.5".to_owned());
    let reqs = vec![
        ControlRequest::SetModuleArguments {
            id: "dns-boost".to_owned(),
            arguments: args.clone(),
        },
        ControlRequest::GetTrafficStats {
            period: crate::TrafficStatPeriod::ThisMonth,
        },
        ControlRequest::ResetTrafficStats,
    ];
    for req in reqs {
        let encoded = serde_json::to_string(&req).expect("encode v010 req");
        let decoded: ControlRequest = serde_json::from_str(&encoded).expect("decode v010 req");
        assert_eq!(decoded, req);
    }

    // Legacy GetTrafficStats without `period` defaults to Today.
    let legacy_stats: ControlRequest =
        serde_json::from_str(r#"{"method":"get_traffic_stats","params":{}}"#)
            .expect("decode default period");
    assert_eq!(
        legacy_stats,
        ControlRequest::GetTrafficStats {
            period: crate::TrafficStatPeriod::Today,
        }
    );

    let report = crate::TrafficStatsReport {
        period: crate::TrafficStatPeriod::Today,
        today_summary: crate::TrafficPeriodSummary {
            label: "2026-04-12".to_owned(),
            direct_tx: 100,
            direct_rx: 200,
            proxy_tx: 300,
            proxy_rx: 400,
            requests: 5,
        },
        this_month_summary: crate::TrafficPeriodSummary {
            label: "2026-04".to_owned(),
            direct_tx: 1_000,
            direct_rx: 2_000,
            proxy_tx: 3_000,
            proxy_rx: 4_000,
            requests: 50,
        },
        last_month_summary: crate::TrafficPeriodSummary {
            label: "2026-03".to_owned(),
            direct_tx: 0,
            direct_rx: 0,
            proxy_tx: 0,
            proxy_rx: 0,
            requests: 0,
        },
        today_hourly: vec![crate::HourlyTrafficBucket {
            hour: 14,
            direct_tx: 100,
            direct_rx: 200,
            proxy_tx: 300,
            proxy_rx: 400,
        }],
        by_policy: vec![crate::TrafficDimensionEntry {
            name: "EdgeHK".to_owned(),
            path: None,
            tx_bytes: 300,
            rx_bytes: 400,
            requests: 3,
        }],
        by_process: vec![crate::TrafficDimensionEntry {
            name: "curl".to_owned(),
            path: Some("/usr/bin/curl".to_owned()),
            tx_bytes: 300,
            rx_bytes: 400,
            requests: 3,
        }],
        by_host: vec![crate::TrafficDimensionEntry {
            name: "example.com".to_owned(),
            path: None,
            tx_bytes: 300,
            rx_bytes: 400,
            requests: 3,
        }],
    };
    let resp = ControlResponse::TrafficStats(report);
    let resp_json = serde_json::to_string(&resp).expect("encode traffic stats resp");
    let resp_back: ControlResponse =
        serde_json::from_str(&resp_json).expect("decode traffic stats resp");
    assert_eq!(resp_back, resp);

    // Extended GeneralView, ProxyView, ProxyGroupView fields and preserve_policy_paths mutation.
    let conf = "\
[General]
mtproto-ipv6 = true
loglevel = warning
proxy-test-udp = 1.1.1.1:53

[Proxy]
SS22 = ss, 198.51.100.1, 443, encrypt-method=2022-blake3-aes-128-gcm, password=QUFBQUFBQUFBQUFBQUFBQQ==, eih=eih-key-1:eih-key-2, block-quic=on

[Proxy Group]
SMART = smart, SS22, include-all-proxies=true, update-interval=3600, policy-priority=\"SS:0.8\", policy-path=https://sub.example.com/list?token=keepme
";
    let mut doc = ProfileDocument::parse(conf).expect("parse");
    let compiled = doc.compile().expect("compile");
    let view = ProfileView::from_profile(&compiled);
    assert_eq!(view.general.mtproto_ipv6, Some(true));
    assert_eq!(view.general.loglevel.as_deref(), Some("warning"));
    assert_eq!(view.general.proxy_test_udp.as_deref(), Some("1.1.1.1:53"));
    assert_eq!(view.proxies[0].block_quic, Some(crate::ProxyBlockQuic::On));
    assert!(view.proxies[0].has_eih);
    assert_eq!(
        view.proxy_groups[0].policy_priority.as_deref(),
        Some("SS:0.8")
    );
    assert!(view.proxy_groups[0].include_all_proxies);
    assert_eq!(view.proxy_groups[0].update_interval_secs, Some(3600));

    apply_config_mutations(
        &mut doc,
        &[ConfigMutation::UpsertProxyGroup {
            name: "SMART".to_owned(),
            spec_rhs: "smart, SS22, hidden=true".to_owned(),
            preserve_policy_paths: true,
        }],
    )
    .expect("apply preserve_policy_paths");
    assert!(
        doc.to_string()
            .contains("policy-path=https://sub.example.com/list?token=keepme")
    );
}

#[test]
fn v011_sanitize_and_detached_config_rpc_serde_round_trip() {
    let mut detached = BTreeMap::new();
    detached.insert("nodes.dconf".to_owned(), "[Proxy]\n".to_owned());

    let requests = vec![
        ControlRequest::PreviewSurgeImport {
            surge_conf: "[General]\n".to_owned(),
            bauta_tomls: BTreeMap::new(),
            detached_files: detached.clone(),
        },
        ControlRequest::ApplySurgeImport {
            profile_name: "migrated".to_owned(),
            surge_conf: "[General]\n".to_owned(),
            bauta_tomls: BTreeMap::new(),
            detached_files: detached.clone(),
        },
        ControlRequest::SanitizeProfile { name: None },
        ControlRequest::SanitizeProfile {
            name: Some("work".to_owned()),
        },
        ControlRequest::ListDetachedConfigs,
        ControlRequest::GetDetachedConfig {
            filename: "nodes.dconf".to_owned(),
        },
        ControlRequest::SaveDetachedConfig {
            filename: "nodes.dconf".to_owned(),
            content: "NodeA = direct\n".to_owned(),
        },
        ControlRequest::DeleteDetachedConfig {
            filename: "unused.dconf".to_owned(),
        },
    ];

    for req in requests {
        let encoded = serde_json::to_string(&req).expect("encode V011 request");
        let decoded: ControlRequest = serde_json::from_str(&encoded).expect("decode V011 request");
        assert_eq!(decoded, req);
    }

    // Legacy PreviewSurgeImport JSON without `detached_files` deserializes cleanly.
    let legacy_preview_json = r#"{"method":"preview_surge_import","params":{"surge_conf":"[General]\n","bauta_tomls":{}}}"#;
    let legacy_req: ControlRequest =
        serde_json::from_str(legacy_preview_json).expect("decode legacy preview");
    assert!(matches!(
        legacy_req,
        ControlRequest::PreviewSurgeImport { detached_files, .. } if detached_files.is_empty()
    ));

    let responses = vec![
        ControlResponse::SurgeImportPreview(SurgeImportPreview {
            converted_conf: "[General]\n".to_owned(),
            report: velum_config_surge::ImportReport::default(),
            converted_detached_files: detached,
        }),
        ControlResponse::ProfileSanitized {
            profile_name: "default".to_owned(),
            summary: crate::SanitizeSummary {
                removed_sections: vec!["MITM".to_owned()],
                removed_general_keys: vec!["wifi-assist".to_owned()],
                removed_proxies: vec!["OldSnell".to_owned()],
                removed_groups: vec!["WifiGroup".to_owned()],
                pruned_group_members: 2,
                removed_rules: 3,
            },
        },
        ControlResponse::DetachedConfigs(vec![crate::DetachedConfigInfo {
            filename: "nodes.dconf".to_owned(),
            size_bytes: 128,
            referenced_by_active: true,
        }]),
        ControlResponse::DetachedConfig {
            filename: "nodes.dconf".to_owned(),
            content: "NodeA = direct\n".to_owned(),
        },
    ];

    for resp in responses {
        let encoded = serde_json::to_string(&resp).expect("encode V011 response");
        let decoded: ControlResponse =
            serde_json::from_str(&encoded).expect("decode V011 response");
        assert_eq!(decoded, resp);
    }
}
