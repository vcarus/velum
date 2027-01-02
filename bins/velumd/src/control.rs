//! Complete [`ControlHandler`] implementation servicing every `ControlRequest` variant for
//! `velumctl` and `Velum.app`, plus a `tracing` layer feeding [`velum_control::RedactedLogBuffer`]
//! (V001).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use velum_config_surge::{
    BuiltInPolicy, MtProtoSecret, ProfileDocument, ProxyConfig, ProxyGroupKind, RuleExpr, RuleKind,
    VelumProfile, extract_include_targets, import_surge_detached_bundle,
    import_surge_profile_with_raw_toml, parse_sgmodule_meta, tg_proxy_links,
};
use velum_control::{
    ConfigDiffOverlayItem, ConfigDiffReport, ConfigMutation, ConnectionFilter, ConnectionSnapshot,
    ControlErrorCode, ControlHandler, ControlRequest, ControlResponse, DaemonSettingsPatch,
    DetachedConfigInfo, DiagnosticsBundle, DoctorCheck, DoctorCheckStatus, DoctorGroupSummary,
    DoctorOverallStatus, DoctorReport, DryRunRuleResult, EnginePerformanceReport,
    ExternalResourceKind, FakeIpEntry, GeoIpLookupView, GroupMemberStatus, HttpProbeReport,
    LatencyProbeResult, LockdownState, LogLevel, OutboundMode, OverviewSnapshot, PoliciesSnapshot,
    PolicyCard, PolicyDiagnosticsReport, ProfileInfo, ProfileView, ProxyGroupCard,
    RuleExplainReport, RuleExplainStepView, RuleHitStatView, SmartDecisionEntry, StunNatType,
    SurgeImportPreview, TelegramLinksResponse, TrafficTotals, apply_config_mutations,
    redact_secrets, redact_url_token,
};
use velum_core_types::{
    BoxFuture, DnsResolver, DnsTier, DomainSource, InboundSource, SessionMeta, TargetAddr,
    TargetHost, TransportProtocol,
};
use velum_fetch::{FetchOutcome, ParsedUrl, RefreshOutcome, ResourceFetcher};
use velum_inbound::FlowSnapshot;
use velum_outbound::{StunNatClass, probe_stun_nat};
use velum_policy_group::{GroupKind, ProbeTarget, probe_tcp_http, probe_udp_dns_domain};
use velum_rule_engine::{GeoAsnLookup, Phase1Result, RuleAction};

use crate::dns_builder::run_dns_probe;
use crate::engine::{
    BUILTIN_DEFAULT_PROFILE, CaptiveBypassError, DEFAULT_PROBE_HTTP_URL, DEFAULT_PROBE_UDP_TARGET,
    DaemonState, atomic_write_private_file, materialize_default_profile_if_needed,
    parse_udp_probe_spec, pick_tier2_dns_policy, proxy_chips, proxy_kind_str, proxy_underlying,
    validate_profile_text_with_modules, validated_default_utun_mtu,
};
use crate::modules::{
    ModuleRecord, build_module_views, derive_module_id, is_safe_module_id, load_module_registry,
    now_unix_secs as module_now_unix_secs, remove_module_file, save_module_registry,
    write_module_file,
};
use crate::resources::{cache_key_for, is_http_url};
use crate::settings::save_daemon_settings;
use crate::tun_bridge::EnhancedModeError;

/// Default Fake-TLS cover domain used when regenerating an `ee` secret without an explicit
/// `--cover-domain` override.
const DEFAULT_MTPROTO_COVER_DOMAIN: &str = "www.cloudflare.com";

/// Resolved `(tcp_rtt_ms, udp_rtt_ms, ewma_score_ms, in_cooldown, last_probe_failed)` tuple
/// propagated transitively across nested `[Proxy Group]` cards.
type ResolvedGroupTelemetry = (Option<u64>, Option<u64>, Option<u64>, bool, bool);

/// Per-poll memoized `(country, asn, as_org)` GeoIP lookup entry.
type GeoAsnMemo = (Option<String>, Option<u32>, Option<String>);

/// Control RPC request handler backed by [`DaemonState`].
pub(crate) struct DaemonControlHandler {
    state: Arc<DaemonState>,
}

impl DaemonControlHandler {
    pub(crate) fn new(state: Arc<DaemonState>) -> Self {
        Self { state }
    }

    async fn dispatch(&self, req: ControlRequest) -> ControlResponse {
        match req {
            ControlRequest::Ping => ControlResponse::Pong {
                daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            ControlRequest::Doctor => ControlResponse::Doctor(Box::new(self.build_doctor_report())),
            ControlRequest::GetOverview => ControlResponse::Overview(self.build_overview()),
            ControlRequest::SetSystemProxy { enabled } => {
                self.handle_set_system_proxy(enabled).await
            }
            ControlRequest::SetEnhancedMode { enabled } => {
                self.handle_set_enhanced_mode(enabled).await
            }
            ControlRequest::SetOutboundMode {
                mode,
                global_policy,
            } => self.handle_set_outbound_mode(mode, global_policy),
            ControlRequest::SetLockdown { enabled } => self.handle_set_lockdown(enabled).await,
            ControlRequest::TriggerCaptiveBypass { duration_secs } => {
                self.handle_captive_bypass(duration_secs).await
            }
            ControlRequest::ListPolicies => ControlResponse::Policies(self.build_policies()),
            ControlRequest::SelectGroupMember { group, member } => {
                self.handle_select_member(&group, &member)
            }
            ControlRequest::TestPolicyLatency { policy, udp } => {
                self.handle_test_policy(&policy, udp).await
            }
            ControlRequest::TestGroupLatency { group, udp } => {
                self.handle_test_group(&group, udp).await
            }
            ControlRequest::ListConnections { filter } => {
                ControlResponse::Connections(self.list_connections(&filter))
            }
            ControlRequest::KillConnection { flow_id } => {
                let killed = self.state.flow_tracker.kill_flow(flow_id);
                ControlResponse::Killed {
                    count: usize::from(killed),
                }
            }
            ControlRequest::DrainPolicy { policy } => {
                let count = self.state.flow_tracker.drain_policy(&policy);
                ControlResponse::Killed { count }
            }
            ControlRequest::ListProfiles => self.handle_list_profiles(),
            ControlRequest::SwitchProfile { name } => self.handle_switch_profile(&name).await,
            ControlRequest::ReloadProfile => self.handle_reload_profile().await,
            ControlRequest::GetRawProfile => {
                let guard = self
                    .state
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                ControlResponse::RawProfile {
                    name: guard.name.clone(),
                    content: guard.raw_text.clone(),
                }
            }
            ControlRequest::SaveRawProfile { content } => self.handle_save_raw(content).await,
            ControlRequest::GetCompiledProfile => {
                let guard = self
                    .state
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                ControlResponse::CompiledProfile(ProfileView::from_profile(&guard.profile))
            }
            ControlRequest::ApplyConfigMutations { mutations } => {
                self.handle_apply_mutations(&mutations).await
            }
            ControlRequest::GetTelegramLinks {
                regenerate_secret,
                cover_domain,
            } => {
                self.handle_telegram_links(regenerate_secret, cover_domain)
                    .await
            }
            ControlRequest::PreviewSurgeImport {
                surge_conf,
                bauta_tomls,
                detached_files,
            } => handle_preview_surge_import(&surge_conf, &bauta_tomls, &detached_files),
            ControlRequest::ApplySurgeImport {
                profile_name,
                surge_conf,
                bauta_tomls,
                detached_files,
            } => self.handle_apply_surge_import(
                &profile_name,
                &surge_conf,
                &bauta_tomls,
                &detached_files,
            ),
            ControlRequest::SanitizeProfile { name } => {
                self.handle_sanitize_profile(name.as_deref()).await
            }
            ControlRequest::ListDetachedConfigs => self.handle_list_detached_configs(),
            ControlRequest::GetDetachedConfig { filename } => {
                self.handle_get_detached_config(&filename)
            }
            ControlRequest::SaveDetachedConfig { filename, content } => {
                self.handle_save_detached_config(&filename, content).await
            }
            ControlRequest::DeleteDetachedConfig { filename } => {
                self.handle_delete_detached_config(&filename).await
            }
            ControlRequest::ListExternalResources => {
                let guard = self
                    .state
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                ControlResponse::ExternalResources(guard.external_resources.clone())
            }
            ControlRequest::RefreshExternalResources { name } => {
                match self.state.refresh_external_resources(name.as_deref()).await {
                    Ok(list) => ControlResponse::ExternalResources(list),
                    Err(err) => error_resp(ControlErrorCode::Internal, err.to_string()),
                }
            }
            ControlRequest::ListModules => self.handle_list_modules(),
            ControlRequest::SetModuleEnabled { id, enabled } => {
                self.handle_set_module_enabled(&id, enabled).await
            }
            ControlRequest::InstallModule {
                id,
                content,
                url,
                enabled,
            } => self.handle_install_module(id, content, url, enabled).await,
            ControlRequest::RemoveModule { id } => self.handle_remove_module(&id).await,
            ControlRequest::SetModuleArguments { id, arguments } => {
                self.handle_set_module_arguments(&id, arguments).await
            }
            ControlRequest::GetModuleContent { id } => self.handle_get_module_content(&id),
            ControlRequest::SaveModuleContent { id, content } => {
                self.handle_save_module_content(&id, content).await
            }
            ControlRequest::ListTempRules => self.handle_list_temp_rules(),
            ControlRequest::AddTempRule { rule_line } => self.handle_add_temp_rule(rule_line),
            ControlRequest::RemoveTempRule { target } => self.handle_remove_temp_rule(&target),
            ControlRequest::ClearTempRules => self.handle_clear_temp_rules(),
            ControlRequest::ExplainRule {
                host,
                port,
                protocol,
                process_name,
                inbound_port,
            } => {
                self.handle_explain_rule(&host, port, protocol, process_name, inbound_port)
                    .await
            }
            ControlRequest::RuleStats { reset } => self.handle_rule_stats(reset),
            ControlRequest::ConfigDiff => self.handle_config_diff(),
            ControlRequest::RollbackProfile => self.handle_rollback_profile().await,
            ControlRequest::QueryFakeIp { query, limit } => {
                self.handle_query_fake_ip(query.as_deref(), limit)
            }
            ControlRequest::FlushDns => self.handle_flush_dns(),
            ControlRequest::HttpProbe {
                url,
                policy,
                method,
            } => {
                self.handle_http_probe(&url, policy.as_deref(), method.as_deref())
                    .await
            }
            ControlRequest::DryRunRule {
                host,
                port,
                protocol,
                process_name,
                inbound_port,
            } => {
                self.handle_dry_run_rule(&host, port, protocol, process_name, inbound_port)
                    .await
            }
            ControlRequest::ProbeDns {
                domain,
                record_type,
            } => self.handle_probe_dns(&domain, &record_type).await,
            ControlRequest::QueryLogs {
                min_level,
                subsystem,
                after_seq,
                limit,
            } => {
                let parsed_level = match min_level.as_deref() {
                    Some(raw) => match LogLevel::parse(raw) {
                        Some(lvl) => Some(lvl),
                        None => {
                            return error_resp(
                                ControlErrorCode::InvalidRequest,
                                format!("invalid log level '{raw}'"),
                            );
                        }
                    },
                    None => None,
                };
                let entries = self.state.log_buffer.query(
                    parsed_level,
                    subsystem.as_deref(),
                    after_seq,
                    limit,
                );
                ControlResponse::Logs(entries)
            }
            ControlRequest::ExportDiagnosticsBundle => {
                let overview = self.build_overview();
                let (warnings, resources) = {
                    let guard = self
                        .state
                        .active_profile
                        .read()
                        .unwrap_or_else(|p| p.into_inner());
                    (
                        guard.profile.warnings.clone(),
                        guard.external_resources.clone(),
                    )
                };
                let recent_logs = self.state.log_buffer.query(None, None, None, 256);
                ControlResponse::DiagnosticsBundle(DiagnosticsBundle {
                    generated_unix_secs: now_unix_secs(),
                    overview,
                    profile_warnings: warnings,
                    external_resources: resources,
                    recent_logs,
                })
            }
            ControlRequest::GetDaemonSettings => {
                ControlResponse::DaemonSettings(self.state.daemon_settings_view())
            }
            ControlRequest::UpdateDaemonSettings(patch) => {
                self.handle_update_daemon_settings(patch).await
            }
            ControlRequest::CreateProfile { name } => self.handle_create_profile(&name),
            ControlRequest::DeleteProfile { name } => self.handle_delete_profile(&name),
            ControlRequest::InstallProfileFromUrl {
                url,
                name,
                activate,
            } => {
                self.handle_install_profile_from_url(&url, name.as_deref(), activate)
                    .await
            }
            ControlRequest::LookupGeoIp { ip } => self.handle_lookup_geoip(&ip),
            ControlRequest::SetPolicyAvoided { policy, avoided } => {
                self.handle_set_policy_avoided(&policy, avoided)
            }
            ControlRequest::ClearAvoidedPolicies => {
                self.state
                    .policy_lookup
                    .load()
                    .registry
                    .clear_avoided_policies();
                ControlResponse::AvoidedPolicies {
                    policies: Vec::new(),
                }
            }
            ControlRequest::ListAvoidedPolicies => {
                let policies = self.state.policy_lookup.load().registry.avoided_policies();
                ControlResponse::AvoidedPolicies { policies }
            }
            ControlRequest::ListSmartDecisions { group, limit } => {
                self.handle_list_smart_decisions(group.as_deref(), limit)
            }
            ControlRequest::DiagnosePolicy {
                policy,
                trace_url,
                stun_server,
            } => {
                self.handle_diagnose_policy(&policy, trace_url.as_deref(), stun_server.as_deref())
                    .await
            }
            ControlRequest::StartPcapCapture {
                max_bytes,
                max_packets,
                duration_secs,
            } => match self.state.pcap_capturer.start(
                &self.state.state_dir,
                max_bytes,
                max_packets,
                duration_secs,
            ) {
                Ok(status) => ControlResponse::PcapStatus(status),
                Err(msg) => error_resp(ControlErrorCode::Internal, msg),
            },
            ControlRequest::StopPcapCapture => {
                ControlResponse::PcapStatus(self.state.pcap_capturer.stop("manual"))
            }
            ControlRequest::GetPcapStatus => {
                ControlResponse::PcapStatus(self.state.pcap_capturer.status())
            }
            ControlRequest::GetEnginePerformance => self.handle_get_engine_performance(),
            ControlRequest::GetTrafficStats { period } => {
                self.state.flow_tracker.flush_active_traffic();
                ControlResponse::TrafficStats(self.state.traffic_stats.build_report(period))
            }
            ControlRequest::ResetTrafficStats => match self.state.traffic_stats.reset() {
                Ok(report) => ControlResponse::TrafficStats(report),
                Err(err) => error_resp(ControlErrorCode::Internal, err.to_string()),
            },
        }
    }

    fn build_overview(&self) -> OverviewSnapshot {
        let (active_profile, http_listen, socks5_listen) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let g = &guard.profile.general;
            let http = g
                .http_listen_addrs
                .first()
                .copied()
                .or(g.http_listen)
                .map(|a| a.to_string());
            let socks5 = g
                .socks5_listen_addrs
                .first()
                .copied()
                .or(g.socks5_listen)
                .map(|a| a.to_string());
            (guard.name.clone(), http, socks5)
        };
        let (outbound_mode, global_policy) = self.state.router_engine.routing_mode();
        let telemetry = self
            .state
            .telemetry
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone_overview_fields();
        let (active_tcp_flows, active_udp_flows) = self.state.flow_tracker.active_counts();
        let totals = self.state.flow_tracker.totals();
        let (
            upload_bps,
            download_bps,
            sparkline_up_bps,
            sparkline_down_bps,
            sparkline_sample_seq,
            sparkline_latest_unix_secs,
        ) = {
            let sp = self
                .state
                .sparkline
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (
                sp.upload_bps,
                sp.download_bps,
                sp.up_samples.iter().copied().collect(),
                sp.down_samples.iter().copied().collect(),
                sp.sample_seq,
                sp.latest_unix_secs,
            )
        };
        let primary_interface = self.state.iface_monitor.current().map(|iface| iface.name);

        OverviewSnapshot {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            uptime_secs: self.state.started_at.elapsed().as_secs(),
            active_profile,
            system_proxy_enabled: telemetry.system_proxy_enabled,
            enhanced_mode_enabled: telemetry.enhanced_mode_enabled,
            lockdown_state: telemetry.lockdown_state,
            primary_interface,
            utun_interface: telemetry.utun_interface,
            utun_mtu: telemetry.utun_mtu.or_else(|| {
                telemetry
                    .enhanced_mode_enabled
                    .then_some(validated_default_utun_mtu())
            }),
            upload_bps,
            download_bps,
            sparkline_up_bps,
            sparkline_down_bps,
            sparkline_sample_seq,
            sparkline_latest_unix_secs,
            active_tcp_flows,
            active_udp_flows,
            traffic_totals: TrafficTotals {
                direct_tx: totals.direct_tx,
                direct_rx: totals.direct_rx,
                proxy_tx: totals.proxy_tx,
                proxy_rx: totals.proxy_rx,
                rejected_flows: totals.rejected_count,
                tcp_tx: totals.tcp_tx,
                tcp_rx: totals.tcp_rx,
                udp_tx: totals.udp_tx,
                udp_rx: totals.udp_rx,
                dns_queries: totals.dns_queries,
            },
            tier1_dns_rtt_ms: telemetry.tier1_dns_rtt_ms,
            tier2_dns_rtt_ms: telemetry.tier2_dns_rtt_ms,
            pf_anchor_active: telemetry.pf_anchor_active,
            clock_skew_warning: None,
            last_reload_error: telemetry.last_reload_error,
            outbound_mode,
            global_policy: Some(global_policy.to_string()),
            http_listen: telemetry
                .bound_http_listen
                .map(|a| a.to_string())
                .or(http_listen),
            socks5_listen: telemetry
                .bound_socks5_listen
                .map(|a| a.to_string())
                .or(socks5_listen),
        }
    }

    fn build_doctor_report(&self) -> DoctorReport {
        let overview = self.build_overview();
        let settings = self.state.daemon_settings_view();
        let policies = self.build_policies();

        let geoip_loaded =
            settings.geoip_installed || self.state.options.geo_asn_override.is_some();
        let (
            ipv6_underlay,
            ipv6_vif,
            tier1_dns_servers,
            tier2_dns_configured,
            tier2_dns_policy,
            resources_total,
            resources_cached,
            resources_missing,
            required_resources_missing,
            enabled_modules,
            mut root_policies,
            rule_resources,
        ) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let g = &guard.profile.general;
            let raw_t1 = if !g.encrypted_dns_server.is_empty() {
                &g.encrypted_dns_server
            } else {
                &g.dns_server
            };
            let t1_servers: Vec<String> =
                raw_t1.iter().map(|entry| redact_secrets(entry)).collect();
            let t2_configured = !g.rule_dns_server.is_empty();
            let t2_policy = pick_tier2_dns_policy(&guard.profile);
            let geoip_required = g.geoip_maxmind_url.is_some()
                || guard
                    .profile
                    .rules
                    .iter()
                    .any(|r| r.enabled && rule_expr_uses_geo_or_asn(&r.expr));
            let res_total = guard.external_resources.len();
            let mut res_cached = 0usize;
            let mut req_missing = 0usize;
            for r in &guard.external_resources {
                let loaded = r.fetched_unix_secs.is_some()
                    || r.entry_count > 0
                    || (r.kind == ExternalResourceKind::GeoIpMmdb && geoip_loaded);
                if loaded {
                    res_cached += 1;
                } else if r.kind != ExternalResourceKind::GeoIpMmdb || geoip_required {
                    req_missing += 1;
                }
            }
            let res_missing = res_total.saturating_sub(res_cached);
            let mods = guard.module_reports.len();
            let roots: Vec<String> = guard
                .profile
                .rules
                .iter()
                .filter(|r| r.enabled)
                .map(|r| r.policy.clone())
                .collect();
            let resources = Arc::clone(&guard.rule_resources);
            (
                g.ipv6,
                g.ipv6_vif,
                t1_servers,
                t2_configured,
                t2_policy,
                res_total,
                res_cached,
                res_missing,
                req_missing,
                mods,
                roots,
                resources,
            )
        };
        match overview.outbound_mode {
            OutboundMode::Direct => {
                root_policies.clear();
            }
            OutboundMode::Global => {
                root_policies.clear();
                if let Some(ref global_policy) = overview.global_policy {
                    root_policies.push(global_policy.clone());
                }
            }
            OutboundMode::Rule => {
                let temp_rules = self
                    .state
                    .temp_rules
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                for line in temp_rules.iter() {
                    if let Ok(velum_rule_engine::ParsedRuleLine::Rule { rule, .. }) =
                        velum_rule_engine::parse_rule_line(line, 1, &rule_resources)
                        && let RuleAction::Policy(policy_name) = rule.action
                    {
                        root_policies.push(policy_name);
                    }
                }
            }
        }

        // Compute active reachable policy groups for the active outbound mode so unselected
        // standby `select` groups never trigger false warnings.
        let group_by_name: HashMap<&str, &ProxyGroupCard> = policies
            .groups
            .iter()
            .map(|g| (g.name.as_str(), g))
            .collect();
        let mut reachable_groups: HashSet<String> = HashSet::new();
        let had_rule_roots = !root_policies.is_empty();
        let mut bfs_queue: Vec<String> = Vec::new();
        for policy_name in root_policies {
            if group_by_name.contains_key(policy_name.as_str())
                && reachable_groups.insert(policy_name.clone())
            {
                bfs_queue.push(policy_name);
            }
        }
        while let Some(cur) = bfs_queue.pop() {
            if let Some(grp) = group_by_name.get(cur.as_str()) {
                match grp.kind {
                    ProxyGroupKind::Select => {
                        if let Some(ref sel) = grp.selected
                            && group_by_name.contains_key(sel.as_str())
                            && reachable_groups.insert(sel.clone())
                        {
                            bfs_queue.push(sel.clone());
                        }
                    }
                    ProxyGroupKind::Smart => {
                        for m in &grp.members {
                            if group_by_name.contains_key(m.name.as_str())
                                && reachable_groups.insert(m.name.clone())
                            {
                                bfs_queue.push(m.name.clone());
                            }
                        }
                    }
                }
            }
        }
        if overview.outbound_mode == OutboundMode::Rule
            && !had_rule_roots
            && reachable_groups.is_empty()
            && !policies.groups.is_empty()
        {
            for grp in &policies.groups {
                if !grp.hidden {
                    reachable_groups.insert(grp.name.clone());
                }
            }
        }

        let dns_engine = self.state.dns_resolver.load();
        let fake_ip_allocated = Some(dns_engine.pool().len());
        let fake_ip_capacity = Some(dns_engine.pool().capacity());
        let last_dns_rtt_ms = overview.tier1_dns_rtt_ms.or(overview.tier2_dns_rtt_ms);
        let network_generation = self.state.iface_monitor.generation();
        let lockdown_str = format_lockdown_state(overview.lockdown_state);

        let mut failed_selected_groups: Vec<String> = Vec::new();
        let mut zero_alive_groups: Vec<String> = Vec::new();
        let mut policy_groups = Vec::with_capacity(policies.groups.len());
        for grp in &policies.groups {
            let is_failed = |m: &GroupMemberStatus| m.in_cooldown || m.last_probe_failed;
            let is_tested = |m: &GroupMemberStatus| {
                m.tcp_rtt_ms.is_some()
                    || m.udp_rtt_ms.is_some()
                    || m.ewma_score_ms.is_some()
                    || is_failed(m)
                    || is_builtin_policy_name(&m.name)
            };
            let any_probed = grp.members.iter().any(|m| {
                m.tcp_rtt_ms.is_some()
                    || m.udp_rtt_ms.is_some()
                    || m.ewma_score_ms.is_some()
                    || is_failed(m)
            });
            // Never count untested standby members as dead; only explicitly failed or in-cooldown
            // members are excluded from `alive_count`.
            let alive_count = grp.members.iter().filter(|m| !is_failed(m)).count();
            let all_tested = !grp.members.is_empty() && grp.members.iter().all(is_tested);
            let selected_failed = grp
                .selected
                .as_deref()
                .and_then(|sel| grp.members.iter().find(|m| m.name == sel))
                .is_some_and(is_failed);
            let tested_alive_count = grp
                .members
                .iter()
                .filter(|m| {
                    !is_failed(m)
                        && (m.tcp_rtt_ms.is_some()
                            || m.udp_rtt_ms.is_some()
                            || m.ewma_score_ms.is_some()
                            || is_builtin_policy_name(&m.name))
                })
                .count();
            if reachable_groups.contains(&grp.name) && !grp.members.is_empty() {
                let is_zero_alive = match grp.kind {
                    ProxyGroupKind::Select => all_tested && alive_count == 0,
                    ProxyGroupKind::Smart => {
                        (all_tested && alive_count == 0)
                            || (any_probed && selected_failed && tested_alive_count == 0)
                    }
                };
                if is_zero_alive {
                    zero_alive_groups.push(grp.name.clone());
                } else if grp.kind == ProxyGroupKind::Select && selected_failed && alive_count > 0 {
                    failed_selected_groups.push(grp.name.clone());
                }
            }
            let selected_latency = grp.selected.as_deref().and_then(|sel| {
                grp.members
                    .iter()
                    .find(|m| m.name == sel)
                    .and_then(|m| m.tcp_rtt_ms.or(m.ewma_score_ms).or(m.udp_rtt_ms))
            });
            policy_groups.push(DoctorGroupSummary {
                name: grp.name.clone(),
                kind: match grp.kind {
                    ProxyGroupKind::Select => "select".to_owned(),
                    ProxyGroupKind::Smart => "smart".to_owned(),
                },
                selected: grp.selected.clone(),
                member_count: grp.members.len(),
                alive_count,
                latency_ms: selected_latency,
            });
        }

        let warn_and_err = self
            .state
            .log_buffer
            .query(Some(LogLevel::Warn), None, None, 0);
        let recent_error_count = warn_and_err
            .iter()
            .filter(|e| e.level == LogLevel::Error)
            .count();
        let recent_warn_count = warn_and_err
            .iter()
            .filter(|e| e.level == LogLevel::Warn)
            .count();
        let recent_alerts: Vec<String> = warn_and_err
            .iter()
            .rev()
            .take(10)
            .rev()
            .map(|e| format!("[{}] {}: {}", e.level.as_str(), e.subsystem, e.message))
            .collect();

        let skipped_listeners = self
            .state
            .telemetry
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .skipped_listeners
            .clone();

        let mut checks = Vec::with_capacity(8);
        checks.push(DoctorCheck {
            id: "daemon".to_owned(),
            status: DoctorCheckStatus::Pass,
            summary: format!(
                "velumd {} online (uptime {}s, profile '{}')",
                overview.daemon_version, overview.uptime_secs, overview.active_profile
            ),
        });
        checks.push(if skipped_listeners.is_empty() {
            DoctorCheck {
                id: "listeners".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: "all configured inbound proxy listeners bound cleanly".to_owned(),
            }
        } else {
            DoctorCheck {
                id: "listeners".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary: format!(
                    "listener port(s) already in use by another process: {}",
                    skipped_listeners.join(", ")
                ),
            }
        });
        checks.push(match &overview.last_reload_error {
            Some(err) => DoctorCheck {
                id: "profile_reload".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary: format!("last reload failed (serving previous valid profile): {err}"),
            },
            None => DoctorCheck {
                id: "profile_reload".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: "active profile compiled cleanly with no reload errors".to_owned(),
            },
        });
        checks.push(match &overview.primary_interface {
            Some(iface) => DoctorCheck {
                id: "primary_interface".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: format!(
                    "primary physical interface '{iface}' (generation {network_generation})"
                ),
            },
            None if overview.enhanced_mode_enabled => DoctorCheck {
                id: "primary_interface".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary:
                    "no primary physical network interface detected while Enhanced Mode is active"
                        .to_owned(),
            },
            None => DoctorCheck {
                id: "primary_interface".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: "no primary physical interface cached (using OS default routing)"
                    .to_owned(),
            },
        });
        checks.push(match overview.lockdown_state {
            LockdownState::LockdownHold => DoctorCheck {
                id: "lockdown".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary: "pf com.velum anchor in LockdownHold; run 'velumctl enhanced-mode on' or 'velumctl lockdown off'".to_owned(),
            },
            LockdownState::CaptivePortalBypass { remaining_secs } => DoctorCheck {
                id: "lockdown".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary: format!("captive-portal bypass active ({remaining_secs}s remaining)"),
            },
            LockdownState::ArmedLockdown => DoctorCheck {
                id: "lockdown".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: "pf com.velum ArmedLockdown active".to_owned(),
            },
            LockdownState::ArmedFailOpen => DoctorCheck {
                id: "lockdown".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: "pf com.velum ArmedFailOpen active (DNS leak guard armed)".to_owned(),
            },
            LockdownState::Disarmed => DoctorCheck {
                id: "lockdown".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: "pf com.velum lockdown disarmed".to_owned(),
            },
        });
        checks.push(
            if tier1_dns_servers.is_empty() && overview.enhanced_mode_enabled {
                DoctorCheck {
                    id: "dns".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    summary:
                        "no Encrypted DNS (Direct) servers configured while Enhanced Mode is active"
                            .to_owned(),
                }
            } else {
                DoctorCheck {
                    id: "dns".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    summary: format!(
                        "{} Encrypted DNS (Direct) server(s); Remote Rule DNS {}",
                        tier1_dns_servers.len(),
                        if tier2_dns_configured {
                            "configured"
                        } else {
                            "not configured (optional)"
                        }
                    ),
                }
            },
        );
        checks.push(
            if !failed_selected_groups.is_empty() || !zero_alive_groups.is_empty() {
                let mut parts = Vec::new();
                if !failed_selected_groups.is_empty() {
                    parts.push(format!(
                        "{} active group(s) have failed selected member: {}",
                        failed_selected_groups.len(),
                        failed_selected_groups.join(", ")
                    ));
                }
                if !zero_alive_groups.is_empty() {
                    parts.push(format!(
                        "{} active group(s) have 0 alive tested members: {}",
                        zero_alive_groups.len(),
                        zero_alive_groups.join(", ")
                    ));
                }
                DoctorCheck {
                    id: "policy_groups".to_owned(),
                    status: DoctorCheckStatus::Warn,
                    summary: parts.join("; "),
                }
            } else {
                DoctorCheck {
                    id: "policy_groups".to_owned(),
                    status: DoctorCheckStatus::Pass,
                    summary: format!("{} policy group(s) healthy", policy_groups.len()),
                }
            },
        );
        checks.push(if required_resources_missing > 0 {
            DoctorCheck {
                id: "external_resources".to_owned(),
                status: DoctorCheckStatus::Warn,
                summary: format!(
                    "{required_resources_missing} required external resource(s) missing from cache ({resources_cached}/{resources_total} cached; run 'velumctl update-resources')"
                ),
            }
        } else if resources_missing > 0 {
            DoctorCheck {
                id: "external_resources".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: format!(
                    "{resources_cached}/{resources_total} external resource(s) cached (optional default GeoIP MMDB not yet downloaded)"
                ),
            }
        } else {
            DoctorCheck {
                id: "external_resources".to_owned(),
                status: DoctorCheckStatus::Pass,
                summary: format!("{resources_cached}/{resources_total} external resource(s) cached"),
            }
        });

        let overall_status = if checks.iter().any(|c| c.status == DoctorCheckStatus::Fail) {
            DoctorOverallStatus::Unhealthy
        } else if checks.iter().any(|c| c.status == DoctorCheckStatus::Warn) {
            DoctorOverallStatus::Degraded
        } else {
            DoctorOverallStatus::Healthy
        };

        DoctorReport {
            overall_status,
            daemon_online: true,
            version: Some(overview.daemon_version),
            uptime_secs: Some(overview.uptime_secs),
            active_profile: Some(overview.active_profile),
            profile_dir: Some(settings.profile_dir),
            outbound_mode: Some(overview.outbound_mode.to_string()),
            effective_log_level: Some(settings.effective_log_level.as_str().to_owned()),
            last_reload_error: overview.last_reload_error,
            primary_interface: overview.primary_interface,
            network_generation: Some(network_generation),
            enhanced_mode: Some(overview.enhanced_mode_enabled),
            utun_name: overview.utun_interface,
            utun_mtu: overview.utun_mtu,
            system_proxy: Some(overview.system_proxy_enabled),
            lockdown_state: Some(lockdown_str),
            ipv6_underlay: Some(ipv6_underlay),
            ipv6_vif: Some(ipv6_vif),
            fake_ip_allocated,
            fake_ip_capacity,
            tier1_dns_servers,
            tier2_dns_configured: Some(tier2_dns_configured),
            tier2_dns_policy,
            last_dns_rtt_ms,
            policy_groups,
            resources_total,
            resources_cached,
            resources_missing,
            geoip_loaded,
            enabled_modules,
            recent_warn_count,
            recent_error_count,
            recent_alerts,
            checks,
        }
    }

    fn handle_set_outbound_mode(
        &self,
        mode: OutboundMode,
        global_policy: Option<String>,
    ) -> ControlResponse {
        let validated_policy = if let Some(raw) = global_policy {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    "global_policy must not be empty".to_owned(),
                );
            }
            if trimmed.eq_ignore_ascii_case("DIRECT") {
                Some("DIRECT".to_owned())
            } else if trimmed.eq_ignore_ascii_case("REJECT") {
                Some("REJECT".to_owned())
            } else {
                let snap = self.state.policy_lookup.load();
                if snap.registry.get(trimmed).is_none() {
                    return error_resp(
                        ControlErrorCode::NotFound,
                        format!("policy or group '{trimmed}' not found in active profile"),
                    );
                }
                Some(trimmed.to_owned())
            }
        } else {
            None
        };

        if let Some(ref policy) = validated_policy {
            *self
                .state
                .explicit_global_policy
                .write()
                .unwrap_or_else(|p| p.into_inner()) = Some(policy.clone());
            self.state
                .router_engine
                .set_routing_mode(mode, Some(Arc::from(policy.as_str())));
        } else {
            self.state.router_engine.set_routing_mode(mode, None);
        }

        let (active_mode, active_policy) = self.state.router_engine.routing_mode();
        ControlResponse::OutboundModeUpdated {
            mode: active_mode,
            global_policy: Some(active_policy.to_string()),
        }
    }

    async fn handle_set_system_proxy(&self, enabled: bool) -> ControlResponse {
        match self.state.set_system_proxy(enabled).await {
            Ok(()) => ControlResponse::Ok,
            Err(EnhancedModeError::Unavailable(msg)) => {
                error_resp(ControlErrorCode::Unavailable, msg)
            }
            Err(EnhancedModeError::Internal(msg)) => error_resp(ControlErrorCode::Internal, msg),
        }
    }

    async fn handle_set_enhanced_mode(&self, enabled: bool) -> ControlResponse {
        if enabled {
            match self.state.enable_enhanced_mode().await {
                Ok(()) => ControlResponse::Ok,
                Err(EnhancedModeError::Unavailable(msg)) => {
                    error_resp(ControlErrorCode::Unavailable, msg)
                }
                Err(EnhancedModeError::Internal(msg)) => {
                    error_resp(ControlErrorCode::Internal, msg)
                }
            }
        } else {
            match self.state.disable_enhanced_mode().await {
                Ok(()) => ControlResponse::Ok,
                Err(err) => error_resp(ControlErrorCode::Internal, err.to_string()),
            }
        }
    }

    async fn handle_set_lockdown(&self, enabled: bool) -> ControlResponse {
        match self.state.set_lockdown(enabled).await {
            Ok(()) => ControlResponse::Ok,
            Err(EnhancedModeError::Unavailable(msg)) => {
                error_resp(ControlErrorCode::Unavailable, msg)
            }
            Err(EnhancedModeError::Internal(msg)) => error_resp(ControlErrorCode::Internal, msg),
        }
    }

    async fn handle_captive_bypass(&self, duration_secs: u16) -> ControlResponse {
        match self.state.trigger_captive_bypass(duration_secs).await {
            Ok(()) => ControlResponse::Ok,
            Err(CaptiveBypassError::Unavailable(msg)) => {
                error_resp(ControlErrorCode::Unavailable, msg)
            }
            Err(CaptiveBypassError::InvalidRequest(msg)) => {
                error_resp(ControlErrorCode::InvalidRequest, msg)
            }
            Err(CaptiveBypassError::Internal(msg)) => error_resp(ControlErrorCode::Internal, msg),
        }
    }

    fn build_policies(&self) -> PoliciesSnapshot {
        let policy_snap = self.state.policy_lookup.load();
        let profile = Arc::clone(
            &self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .profile,
        );
        let tel = self
            .state
            .telemetry
            .read()
            .unwrap_or_else(|p| p.into_inner());

        let mut groups: Vec<ProxyGroupCard> = policy_snap
            .registry
            .all_group_snapshots()
            .into_iter()
            .map(|snap| {
                let members = snap
                    .members
                    .into_iter()
                    .map(|m| {
                        let name = m.name.to_string();
                        let (chips, underlying) = policy_snap
                            .proxy_meta
                            .get(&name)
                            .map(|(_, c, up)| (c.clone(), up.clone()))
                            .unwrap_or_else(|| (Vec::new(), None));
                        let tcp_failed = tel.proxy_tcp_probe_failed.contains(&name);
                        let udp_failed = tel.proxy_udp_probe_failed.contains(&name);
                        // Separate TCP and UDP probe failures so a failed UDP probe on a TCP-only
                        // proxy never hides its valid TCP RTT, and prefer fresh single-policy TCP
                        // telemetry over stale group `m.last_rtt_ms` (V008).
                        let tcp_rtt = if tcp_failed || m.in_cooldown {
                            None
                        } else {
                            tel.proxy_tcp_rtt.get(&name).copied().or(m.last_rtt_ms)
                        };
                        let udp_rtt = if udp_failed || m.in_cooldown {
                            None
                        } else {
                            tel.proxy_udp_rtt.get(&name).copied()
                        };
                        let failed = tcp_failed || (udp_failed && tcp_rtt.is_none());
                        let ewma = m.ewma_rtt_ms.and_then(f64_ms_to_u64);
                        GroupMemberStatus {
                            name,
                            protocol_chips: chips,
                            underlying_proxy: underlying,
                            tcp_rtt_ms: tcp_rtt,
                            udp_rtt_ms: udp_rtt,
                            ewma_score_ms: ewma,
                            in_cooldown: m.in_cooldown,
                            last_probe_failed: failed,
                            avoided: m.avoided,
                        }
                    })
                    .collect();
                ProxyGroupCard {
                    name: snap.name.to_string(),
                    kind: match snap.kind {
                        GroupKind::Select => ProxyGroupKind::Select,
                        GroupKind::Smart => ProxyGroupKind::Smart,
                    },
                    hidden: snap.hidden,
                    selected: if snap.selected.is_empty() {
                        None
                    } else {
                        Some(snap.selected.to_string())
                    },
                    members,
                }
            })
            .collect();

        // Bounded transitive resolution pass (cycle-guarded up to depth 16 following
        // `sub_group.selected`) so nested group members inherit the resolved leaf member's
        // latency and failure status when their own values are unset.
        let group_idx: HashMap<String, usize> = groups
            .iter()
            .enumerate()
            .map(|(i, g)| (g.name.clone(), i))
            .collect();
        let resolved_by_group: HashMap<String, ResolvedGroupTelemetry> = groups
            .iter()
            .filter_map(|g| {
                resolve_nested_group_telemetry(&g.name, &groups, &group_idx)
                    .map(|vals| (g.name.clone(), vals))
            })
            .collect();
        for grp in &mut groups {
            for m in &mut grp.members {
                if let Some(&(tcp, udp, ewma, cooldown, failed)) = resolved_by_group.get(&m.name) {
                    if m.tcp_rtt_ms.is_none() {
                        m.tcp_rtt_ms = tcp;
                    }
                    if m.udp_rtt_ms.is_none() {
                        m.udp_rtt_ms = udp;
                    }
                    if m.ewma_score_ms.is_none() {
                        m.ewma_score_ms = ewma;
                    }
                    if !m.in_cooldown {
                        m.in_cooldown = cooldown;
                    }
                    if !m.last_probe_failed {
                        m.last_probe_failed = failed;
                    }
                }
            }
        }

        let proxies = profile
            .proxies
            .iter()
            .map(|p| {
                let supports_udp = policy_snap
                    .planned
                    .get(&p.name)
                    .map(|pl| pl.effective_udp_supported)
                    .unwrap_or_else(|| {
                        !matches!(p.config, ProxyConfig::BuiltIn(BuiltInPolicy::Reject))
                    });
                let tcp_failed = tel.proxy_tcp_probe_failed.contains(&p.name);
                let udp_failed = tel.proxy_udp_probe_failed.contains(&p.name);
                let tcp_rtt_ms = if tcp_failed {
                    None
                } else {
                    tel.proxy_tcp_rtt.get(&p.name).copied()
                };
                let udp_rtt_ms = if udp_failed {
                    None
                } else {
                    tel.proxy_udp_rtt.get(&p.name).copied()
                };
                let failed = tcp_failed || (udp_failed && tcp_rtt_ms.is_none());
                let (kind, protocol_chips, underlying_proxy) = policy_snap
                    .proxy_meta
                    .get(&p.name)
                    .cloned()
                    .unwrap_or_else(|| {
                        (
                            proxy_kind_str(&p.config).to_owned(),
                            proxy_chips(&p.config),
                            proxy_underlying(&p.config).map(str::to_owned),
                        )
                    });
                PolicyCard {
                    name: p.name.clone(),
                    kind,
                    protocol_chips,
                    underlying_proxy,
                    supports_udp,
                    tcp_rtt_ms,
                    udp_rtt_ms,
                    last_probe_failed: failed,
                    avoided: policy_snap.registry.is_policy_avoided(&p.name),
                }
            })
            .collect();

        PoliciesSnapshot { groups, proxies }
    }

    fn handle_select_member(&self, group: &str, member: &str) -> ControlResponse {
        let snap = self.state.policy_lookup.load();
        if let Err(err) = snap.registry.select_member(group, member) {
            return error_resp(ControlErrorCode::NotFound, err.to_string());
        }
        let selections = snap.registry.current_selections();
        if let Err(err) = self.state.selection_persistence.save(&selections) {
            return error_resp(
                ControlErrorCode::Internal,
                format!("selected member in memory but failed to persist: {err}"),
            );
        }
        ControlResponse::Ok
    }

    async fn handle_test_policy(&self, policy: &str, udp: bool) -> ControlResponse {
        let snap = self.state.policy_lookup.load();
        let Some(dialer) = snap.registry.get(policy) else {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("policy '{policy}' not found"),
            );
        };
        let is_direct_policy = policy.eq_ignore_ascii_case("DIRECT") || {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            matches!(
                guard.profile.proxy(policy).map(|p| &p.config),
                Some(ProxyConfig::BuiltIn(BuiltInPolicy::Direct))
            )
        };
        let (proxy_http_url, udp_target, udp_domain, timeout) = self.probe_settings();
        // Surge 6.13.1 parity: `internet-test-url` is the HTTP test endpoint for `DIRECT`.
        let http_url = if is_direct_policy {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            guard
                .profile
                .general
                .internet_test_url
                .clone()
                .unwrap_or(proxy_http_url)
        } else {
            proxy_http_url
        };
        let outcome = if udp {
            match probe_udp_dns_domain(dialer.as_ref(), &udp_target, udp_domain.as_deref(), timeout)
                .await
            {
                Ok(dur) => {
                    let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
                    {
                        let mut tel = self
                            .state
                            .telemetry
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        tel.proxy_udp_rtt.insert(policy.to_owned(), ms);
                        tel.proxy_udp_probe_failed.remove(policy);
                    }
                    LatencyProbeResult {
                        policy: policy.to_owned(),
                        tcp_rtt_ms: None,
                        udp_rtt_ms: Some(ms),
                        error: None,
                    }
                }
                Err(err) => {
                    {
                        let mut tel = self
                            .state
                            .telemetry
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        tel.proxy_udp_rtt.remove(policy);
                        tel.proxy_udp_probe_failed.insert(policy.to_owned());
                    }
                    LatencyProbeResult {
                        policy: policy.to_owned(),
                        tcp_rtt_ms: None,
                        udp_rtt_ms: None,
                        error: Some(err.to_string()),
                    }
                }
            }
        } else {
            match probe_tcp_http(dialer.as_ref(), &http_url, timeout).await {
                Ok(dur) => {
                    let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
                    {
                        let mut tel = self
                            .state
                            .telemetry
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        tel.proxy_tcp_rtt.insert(policy.to_owned(), ms);
                        tel.proxy_tcp_probe_failed.remove(policy);
                    }
                    LatencyProbeResult {
                        policy: policy.to_owned(),
                        tcp_rtt_ms: Some(ms),
                        udp_rtt_ms: None,
                        error: None,
                    }
                }
                Err(err) => {
                    {
                        let mut tel = self
                            .state
                            .telemetry
                            .write()
                            .unwrap_or_else(|p| p.into_inner());
                        tel.proxy_tcp_rtt.remove(policy);
                        tel.proxy_tcp_probe_failed.insert(policy.to_owned());
                    }
                    LatencyProbeResult {
                        policy: policy.to_owned(),
                        tcp_rtt_ms: None,
                        udp_rtt_ms: None,
                        error: Some(err.to_string()),
                    }
                }
            }
        };
        ControlResponse::LatencyResults(vec![outcome])
    }

    async fn handle_test_group(&self, group: &str, udp: bool) -> ControlResponse {
        let snap = self.state.policy_lookup.load();
        let (http_url, udp_target, udp_domain, timeout) = self.probe_settings();
        let target = if udp {
            ProbeTarget::UdpDns {
                target: udp_target,
                query_domain: udp_domain,
            }
        } else {
            snap.registry
                .default_probe_target(group)
                .unwrap_or(ProbeTarget::TcpHttp { url: http_url })
        };
        match snap.registry.probe_group(group, &target, timeout).await {
            Ok(report) => {
                let mut tel = self
                    .state
                    .telemetry
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                let results = report
                    .results
                    .into_iter()
                    .map(|item| {
                        let name = item.member.to_string();
                        if let Some(ms) = item.rtt_ms
                            && item.error.is_none()
                        {
                            if udp {
                                tel.proxy_udp_rtt.insert(name.clone(), ms);
                                tel.proxy_udp_probe_failed.remove(&name);
                            } else {
                                tel.proxy_tcp_rtt.insert(name.clone(), ms);
                                tel.proxy_tcp_probe_failed.remove(&name);
                            }
                        } else if udp {
                            tel.proxy_udp_rtt.remove(&name);
                            tel.proxy_udp_probe_failed.insert(name.clone());
                        } else {
                            tel.proxy_tcp_rtt.remove(&name);
                            tel.proxy_tcp_probe_failed.insert(name.clone());
                        }
                        LatencyProbeResult {
                            policy: name,
                            tcp_rtt_ms: if udp { None } else { item.rtt_ms },
                            udp_rtt_ms: if udp { item.rtt_ms } else { None },
                            error: item.error,
                        }
                    })
                    .collect();
                ControlResponse::LatencyResults(results)
            }
            Err(err) => error_resp(ControlErrorCode::NotFound, err.to_string()),
        }
    }

    fn probe_settings(&self) -> (String, TargetAddr, Option<String>, Duration) {
        let guard = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let http_url = guard
            .profile
            .general
            .proxy_test_url
            .clone()
            .unwrap_or_else(|| DEFAULT_PROBE_HTTP_URL.to_owned());
        let (udp_target, udp_domain) = guard
            .profile
            .general
            .proxy_test_udp
            .as_deref()
            .and_then(parse_udp_probe_spec)
            .unwrap_or_else(|| {
                parse_udp_probe_spec(DEFAULT_PROBE_UDP_TARGET).expect("valid default udp target")
            });
        let timeout = Duration::from_secs(guard.profile.general.test_timeout_secs.max(1));
        (http_url, udp_target, udp_domain, timeout)
    }

    fn list_connections(&self, filter: &ConnectionFilter) -> Vec<ConnectionSnapshot> {
        let raw = self.state.flow_tracker.snapshot_flows(!filter.active_only);
        let geo_asn = Arc::clone(
            &self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .geo_asn,
        );
        let q = filter
            .query
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase());
        let mut geo_cache: HashMap<IpAddr, GeoAsnMemo> = HashMap::new();
        raw.into_iter()
            .filter(|snap| {
                if let Some(ref pol) = filter.policy
                    && snap.rule_action != *pol
                    && !snap.outbound_chain.iter().any(|c| c == pol)
                {
                    return false;
                }
                if let Some(ref query) = q
                    && !query.is_empty()
                {
                    let host = format_target_host(&snap.target.host).to_ascii_lowercase();
                    let proc_match = snap
                        .process_name
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(query));
                    let rule_match = snap.rule_summary.to_ascii_lowercase().contains(query);
                    let act_match = snap.rule_action.to_ascii_lowercase().contains(query);
                    let chain_match = snap
                        .outbound_chain
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(query));
                    if !(host.contains(query)
                        || proc_match
                        || rule_match
                        || act_match
                        || chain_match)
                    {
                        return false;
                    }
                }
                true
            })
            .map(|flow| flow_to_connection_snapshot(flow, geo_asn.as_ref(), &mut geo_cache))
            .collect()
    }

    fn handle_lookup_geoip(&self, raw_ip: &str) -> ControlResponse {
        let trimmed = raw_ip.trim();
        let Ok(parsed) = trimmed.parse::<IpAddr>() else {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid IP address '{trimmed}'"),
            );
        };
        let canon = canonicalize_ip(parsed);
        let geo_asn = Arc::clone(
            &self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .geo_asn,
        );
        ControlResponse::GeoIpLookup(GeoIpLookupView {
            ip: canon.to_string(),
            country: geo_asn.lookup_country(canon),
            asn: geo_asn.lookup_asn(canon),
            as_org: geo_asn.lookup_asn_org(canon),
            database_loaded: geo_asn.is_loaded(),
        })
    }

    fn handle_set_policy_avoided(&self, policy: &str, avoided: bool) -> ControlResponse {
        let trimmed = policy.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("REJECT") {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("policy '{trimmed}' cannot be added to policy-avoid"),
            );
        }
        let policy_snap = self.state.policy_lookup.load();
        if policy_snap.registry.get(trimmed).is_none() {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("policy '{trimmed}' not found in active profile"),
            );
        }
        let policies = policy_snap.registry.set_policy_avoided(trimmed, avoided);
        ControlResponse::AvoidedPolicies { policies }
    }

    fn handle_list_smart_decisions(&self, group: Option<&str>, limit: usize) -> ControlResponse {
        let policy_snap = self.state.policy_lookup.load();
        if let Some(g) = group
            && policy_snap.registry.get_smart(g).is_none()
        {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("smart group '{g}' not found in active profile"),
            );
        }
        let eff_limit = if limit == 0 { 100 } else { limit.min(200) };
        let entries = policy_snap
            .registry
            .recent_smart_decisions(group, eff_limit)
            .into_iter()
            .map(|rec| SmartDecisionEntry {
                timestamp_unix_ms: rec.timestamp_unix_ms,
                group: rec.group.to_string(),
                target_host: rec.target_host,
                previous_policy: rec.previous_policy.map(|s| s.to_string()),
                chosen_policy: rec.chosen_policy.to_string(),
                reason: rec.reason.to_owned(),
                chosen_ewma_ms: rec.chosen_ewma_ms,
            })
            .collect();
        ControlResponse::SmartDecisions { entries }
    }

    async fn handle_diagnose_policy(
        &self,
        policy: &str,
        trace_url: Option<&str>,
        stun_server: Option<&str>,
    ) -> ControlResponse {
        let trimmed = policy.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("REJECT") {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("policy '{trimmed}' cannot be diagnosed"),
            );
        }
        let action = if trimmed.eq_ignore_ascii_case("DIRECT") {
            RuleAction::Direct
        } else {
            RuleAction::Policy(trimmed.to_owned())
        };
        let policy_snap = self.state.policy_lookup.load();
        let Some((dialer, outbound_chain, supports_udp)) = policy_snap.resolve_with_chain(&action)
        else {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("policy '{trimmed}' not found in active profile"),
            );
        };

        let (test_timeout_secs, geo_asn) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.general.test_timeout_secs,
                Arc::clone(&guard.geo_asn),
            )
        };

        let stun_targets = if supports_udp {
            let primary_raw = stun_server.unwrap_or("stun.cloudflare.com:3478");
            match parse_stun_server_target(primary_raw) {
                Ok(primary) => {
                    let secondary = stun_server
                        .is_none()
                        .then(|| TargetAddr::from_domain("stun.l.google.com", 19302));
                    Some((primary, secondary))
                }
                Err(msg) => return error_resp(ControlErrorCode::InvalidRequest, msg),
            }
        } else {
            None
        };

        let trace_endpoint = trace_url.unwrap_or("https://1.1.1.1/cdn-cgi/trace");
        let trace_timeout = Duration::from_secs(test_timeout_secs.clamp(2, 10));
        let trace_fetcher = match ResourceFetcher::new() {
            Ok(f) => f
                .with_max_body_bytes(8192)
                .with_timeout(trace_timeout)
                .with_allow_loopback_http(self.state.options.allow_loopback_http_fetch),
            Err(err) => {
                return error_resp(
                    ControlErrorCode::Internal,
                    format!("failed to build diagnostic HTTP fetcher: {err}"),
                );
            }
        };

        let http_dialer = Arc::clone(&dialer);
        let http_fut = async move {
            let started = Instant::now();
            match trace_fetcher
                .fetch(trace_endpoint, None, http_dialer.as_ref())
                .await
            {
                Ok(FetchOutcome::Ok(fetched)) => {
                    let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let body = String::from_utf8_lossy(&fetched.body);
                    let (ext_ip, colo, loc) = parse_egress_trace(&body);
                    if ext_ip.is_none() {
                        (
                            None,
                            colo,
                            loc,
                            Some(rtt_ms),
                            Some("egress trace response did not contain a valid IP".to_owned()),
                        )
                    } else {
                        (ext_ip, colo, loc, Some(rtt_ms), None)
                    }
                }
                Ok(FetchOutcome::NotModified { .. }) => (
                    None,
                    None,
                    None,
                    None,
                    Some("unexpected 304 Not Modified from egress trace endpoint".to_owned()),
                ),
                Err(err) => (None, None, None, None, Some(err.to_string())),
            }
        };

        let stun_dialer = Arc::clone(&dialer);
        let stun_fut = async move {
            match stun_targets {
                None => (
                    StunNatType::UdpUnsupported,
                    None,
                    None,
                    None,
                    Some("policy does not support UDP relay".to_owned()),
                ),
                Some((primary, secondary)) => {
                    let outcome = probe_stun_nat(
                        stun_dialer.as_ref(),
                        &primary,
                        secondary.as_ref(),
                        Duration::from_millis(1500),
                    )
                    .await;
                    (
                        map_stun_nat_class(outcome.nat_class),
                        outcome.mapped_addr.map(|a| a.to_string()),
                        outcome.rtt_ms,
                        Some(outcome.server_used),
                        outcome.error,
                    )
                }
            }
        };

        let (
            (ext_ip, trace_colo, trace_loc, http_rtt_ms, http_error),
            (stun_nat_type, stun_mapped_addr, stun_rtt_ms, stun_server_used, stun_error),
        ) = tokio::join!(http_fut, stun_fut);

        let (external_ip, external_country, external_asn, external_as_org) = match ext_ip {
            Some(ip) => {
                let canon = canonicalize_ip(ip);
                let fallback_cc = trace_loc
                    .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
                    .map(|s| s.to_ascii_uppercase());
                (
                    Some(canon.to_string()),
                    geo_asn.lookup_country(canon).or(fallback_cc),
                    geo_asn.lookup_asn(canon),
                    geo_asn.lookup_asn_org(canon),
                )
            }
            None => (None, None, None, None),
        };

        ControlResponse::PolicyDiagnostics(PolicyDiagnosticsReport {
            policy: trimmed.to_owned(),
            outbound_chain,
            external_ip,
            trace_colo,
            external_country,
            external_asn,
            external_as_org,
            http_rtt_ms,
            http_error,
            stun_nat_type,
            stun_mapped_addr,
            stun_rtt_ms,
            stun_server: stun_server_used,
            stun_error,
        })
    }

    fn handle_get_engine_performance(&self) -> ControlResponse {
        let mem = velum_platform_apple::current_process_memory_stats();
        let (active_tcp_flows, active_udp_flows, retained_closed_flows) =
            self.state.flow_tracker.flow_table_counts();
        let dns_engine = self.state.dns_resolver.load();
        let fake_ip_allocated = dns_engine.pool().len();
        let fake_ip_capacity = dns_engine.pool().capacity();
        let dns_cache_entries = dns_engine.upstream_cache_len();
        let compiled_rules = self.state.router_engine.load().rules().len();
        let temp_rules = self
            .state
            .temp_rules
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        let policy_snap = self.state.policy_lookup.load();
        let avoided_policies = policy_snap.registry.avoided_policies().len();
        let smart_decision_entries = policy_snap.registry.smart_decision_count();
        let retained_logs = self.state.log_buffer.len();
        let geoip_loaded = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .geo_asn
            .is_loaded();
        let pcap_active = self.state.pcap_capturer.is_active();

        ControlResponse::EnginePerformance(EnginePerformanceReport {
            uptime_secs: self.state.started_at.elapsed().as_secs(),
            phys_footprint_bytes: mem.phys_footprint_bytes,
            resident_size_bytes: mem.resident_size_bytes,
            active_tcp_flows,
            active_udp_flows,
            retained_closed_flows,
            fake_ip_allocated,
            fake_ip_capacity,
            dns_cache_entries,
            compiled_rules,
            temp_rules,
            avoided_policies,
            smart_decision_entries,
            retained_logs,
            geoip_loaded,
            pcap_active,
        })
    }

    fn handle_list_profiles(&self) -> ControlResponse {
        let active_name = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .name
            .clone();
        let profile_dir = self.state.current_profile_dir();
        let entries = match std::fs::read_dir(&profile_dir) {
            Ok(rd) => rd,
            Err(err) => {
                return error_resp(
                    ControlErrorCode::Internal,
                    format!("failed to read profile directory: {err}"),
                );
            }
        };
        let mut profiles = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("conf") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let (proxy_count, rule_count) = std::fs::read_to_string(&path)
                .ok()
                .map(|raw| {
                    if crate::engine::has_include_directive(&raw) {
                        velum_config_surge::expand_surge_includes(&raw, &profile_dir).unwrap_or(raw)
                    } else {
                        raw
                    }
                })
                .and_then(|expanded| ProfileDocument::parse(&expanded).ok())
                .and_then(|doc| doc.compile().ok())
                .map(|compiled| (compiled.proxies.len(), compiled.rules.len()))
                .unwrap_or((0, 0));
            profiles.push(ProfileInfo {
                name: stem.to_owned(),
                active: stem == active_name,
                proxy_count,
                rule_count,
            });
        }
        profiles.sort_by(|a, b| a.name.cmp(&b.name));
        ControlResponse::Profiles(profiles)
    }

    async fn handle_switch_profile(&self, name: &str) -> ControlResponse {
        if !is_safe_profile_name(name) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid profile name '{name}'"),
            );
        }
        let _reload_guard = self.state.reload_lock.lock().await;
        let target_path = self
            .state
            .current_profile_dir()
            .join(format!("{name}.conf"));
        let raw = match tokio::fs::read_to_string(&target_path).await {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("profile '{name}' not found"),
                );
            }
            Err(err) => return error_resp(ControlErrorCode::Internal, err.to_string()),
        };
        // Clear ephemeral temp rules belonging to the previous profile before switching, restoring
        // them if applying the new profile fails.
        let prev_temp = {
            let mut guard = self
                .state
                .temp_rules
                .write()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *guard)
        };
        match self
            .state
            .apply_profile_locked(name.to_owned(), target_path, raw)
            .await
        {
            Ok(compiled) => {
                {
                    let mut tel = self
                        .state
                        .telemetry
                        .write()
                        .unwrap_or_else(|p| p.into_inner());
                    tel.proxy_tcp_rtt.clear();
                    tel.proxy_udp_rtt.clear();
                    tel.proxy_tcp_probe_failed.clear();
                    tel.proxy_udp_probe_failed.clear();
                }
                self.persist_active_profile_name(name);
                ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled))
            }
            Err(err) => {
                *self
                    .state
                    .temp_rules
                    .write()
                    .unwrap_or_else(|p| p.into_inner()) = prev_temp;
                error_resp(
                    ControlErrorCode::InvalidRequest,
                    velum_control::redact_secrets(&err.to_string()),
                )
            }
        }
    }

    async fn handle_reload_profile(&self) -> ControlResponse {
        match self.state.reload_from_disk().await {
            Ok(compiled) => ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled)),
            Err(err) => error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            ),
        }
    }

    async fn handle_save_raw(&self, content: String) -> ControlResponse {
        // Run full CST + semantic + proxy chain + group DAG + rule validation BEFORE acquiring
        // `reload_lock` or overwriting the on-disk `.conf` so invalid edits never stall or corrupt
        // the saved profile (V001).
        let cur_profile_dir = self.state.current_profile_dir();
        if let Err(err) =
            validate_profile_text_with_modules(&content, &cur_profile_dir, &self.state.state_dir)
        {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }
        let _reload_guard = self.state.reload_lock.lock().await;
        let (name, path) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.path.clone())
        };
        if let Err(err) = backup_profile_prev(&path) {
            return error_resp(ControlErrorCode::Internal, err);
        }
        if let Err(err) = atomic_write_private_file(&path, content.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        match self.state.apply_profile_locked(name, path, content).await {
            Ok(compiled) => ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled)),
            Err(err) => error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            ),
        }
    }

    async fn handle_apply_mutations(&self, mutations: &[ConfigMutation]) -> ControlResponse {
        let _reload_guard = self.state.reload_lock.lock().await;
        let (name, path, mut working_doc) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.path.clone(), guard.doc.clone())
        };
        // Guard CST rule mutations against runtime `.sgmodule` overlay rules (`cst_index ==
        // MODULE_OVERLAY_CST_INDEX` or any index beyond editable CST rules, V003).
        let base_rule_count = working_doc.rule_count();
        for mutation in mutations {
            match mutation {
                ConfigMutation::InsertRule { index, .. } if *index > base_rule_count => {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        format!(
                            "insert rule index {index} is outside editable profile CST rules (0..={base_rule_count})"
                        ),
                    );
                }
                ConfigMutation::UpdateRule { index, .. }
                | ConfigMutation::RemoveRule { index }
                | ConfigMutation::SetRuleEnabled { index, .. }
                    if *index >= base_rule_count =>
                {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        format!(
                            "rule index {index} is outside editable profile CST rules (0..{base_rule_count}); edit or disable the owning .sgmodule instead"
                        ),
                    );
                }
                ConfigMutation::ReorderRules { permutation }
                    if permutation.iter().any(|&idx| idx >= base_rule_count) =>
                {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        format!(
                            "rule reorder permutation references index outside editable profile CST rules (0..{base_rule_count})"
                        ),
                    );
                }
                _ => {}
            }
        }
        if let Err(err) = apply_config_mutations(&mut working_doc, mutations) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }
        let serialized = working_doc.to_string();
        let cur_profile_dir = self.state.current_profile_dir();
        if let Err(err) =
            validate_profile_text_with_modules(&serialized, &cur_profile_dir, &self.state.state_dir)
        {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }
        if let Err(err) = backup_profile_prev(&path) {
            return error_resp(ControlErrorCode::Internal, err);
        }
        if let Err(err) = atomic_write_private_file(&path, serialized.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        match self
            .state
            .apply_profile_locked(name, path, serialized)
            .await
        {
            Ok(compiled) => ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled)),
            Err(err) => error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            ),
        }
    }

    fn handle_list_modules(&self) -> ControlResponse {
        let registry = load_module_registry(&self.state.state_dir);
        let reports = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .module_reports
            .clone();
        let profile_dir = self.state.current_profile_dir();
        ControlResponse::Modules {
            modules: build_module_views(&profile_dir, &registry.modules, &reports),
        }
    }

    async fn handle_set_module_enabled(&self, id: &str, enabled: bool) -> ControlResponse {
        if !is_safe_module_id(id) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid module id '{id}'"),
            );
        }
        {
            let _mod_guard = self.state.module_lock.lock().await;
            let mut registry = load_module_registry(&self.state.state_dir);
            let Some(rec) = registry.modules.iter_mut().find(|m| m.id == id) else {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("module '{id}' not found"),
                );
            };
            rec.enabled = enabled;
            if let Err(err) = save_module_registry(&self.state.state_dir, &registry) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
        }
        match self.reload_active_profile_from_memory().await {
            Ok(()) => ControlResponse::Ok,
            Err(err) => error_resp(ControlErrorCode::Internal, err),
        }
    }

    async fn handle_install_module(
        &self,
        id: Option<String>,
        content: Option<String>,
        url: Option<String>,
        enabled: bool,
    ) -> ControlResponse {
        let raw_content = match (content, url.as_deref()) {
            (Some(text), _) => text,
            (None, Some(remote_url)) => {
                if !is_http_url(remote_url) {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        "remote module url must use https:// (or loopback http:// in tests)".into(),
                    );
                }
                let profile = self
                    .state
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .profile
                    .clone();
                let dialer = self.state.make_failover_fetch_dialer(profile);
                let key = cache_key_for("sgmodule", remote_url);
                match self
                    .state
                    .cache
                    .refresh(&key, remote_url, &self.state.fetcher, &dialer)
                    .await
                {
                    Ok(RefreshOutcome::Updated(cached)) => {
                        String::from_utf8_lossy(&cached.body).into_owned()
                    }
                    Ok(RefreshOutcome::NotModified(_)) => {
                        match self.state.cache.read_cached(&key).await {
                            Ok(Some(cached)) => String::from_utf8_lossy(&cached.body).into_owned(),
                            _ => {
                                return error_resp(
                                    ControlErrorCode::Internal,
                                    "cached module payload missing after 304 Not Modified".into(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        return error_resp(
                            ControlErrorCode::Internal,
                            format!("failed to fetch remote module: {err}"),
                        );
                    }
                }
            }
            (None, None) => {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    "install_module requires either content or url".into(),
                );
            }
        };

        let meta = parse_sgmodule_meta(&raw_content);
        let derived_id = match id {
            Some(explicit) => explicit,
            None => {
                let url_stem = url.as_deref().and_then(|u| {
                    u.rsplit('/')
                        .next()
                        .map(|s| s.split(['?', '#']).next().unwrap_or(s))
                        .map(|s| s.trim_end_matches(".sgmodule"))
                        .filter(|s| !s.is_empty())
                });
                derive_module_id(meta.name.as_deref(), url_stem)
            }
        };
        if !is_safe_module_id(&derived_id) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid module id '{derived_id}'"),
            );
        }

        let updated_modules = {
            let _mod_guard = self.state.module_lock.lock().await;
            let cur_profile_dir = self.state.current_profile_dir();
            if let Err(err) = write_module_file(&cur_profile_dir, &derived_id, &raw_content) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }

            let mut registry = load_module_registry(&self.state.state_dir);
            let display_name = meta.name.unwrap_or_else(|| derived_id.clone());
            let record = ModuleRecord {
                id: derived_id.clone(),
                name: display_name,
                description: meta.description,
                enabled,
                source_url: url,
                arguments: BTreeMap::new(),
                updated_unix_secs: Some(module_now_unix_secs()),
            };
            if let Some(existing) = registry.modules.iter_mut().find(|m| m.id == derived_id) {
                let prev_args = existing.arguments.clone();
                *existing = record;
                existing.arguments = prev_args;
            } else {
                registry.modules.push(record);
            }
            if let Err(err) = save_module_registry(&self.state.state_dir, &registry) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
            registry.modules
        };

        if let Err(err) = self.reload_active_profile_from_memory().await {
            return error_resp(ControlErrorCode::Internal, err);
        }
        let reports = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .module_reports
            .clone();
        let profile_dir = self.state.current_profile_dir();
        let views = build_module_views(&profile_dir, &updated_modules, &reports);
        match views.into_iter().find(|v| v.id == derived_id) {
            Some(module) => ControlResponse::ModuleInstalled { module },
            None => error_resp(
                ControlErrorCode::Internal,
                "installed module missing from registry view".into(),
            ),
        }
    }

    async fn handle_remove_module(&self, id: &str) -> ControlResponse {
        if !is_safe_module_id(id) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid module id '{id}'"),
            );
        }
        {
            let _mod_guard = self.state.module_lock.lock().await;
            let mut registry = load_module_registry(&self.state.state_dir);
            let before = registry.modules.len();
            registry.modules.retain(|m| m.id != id);
            if registry.modules.len() == before {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("module '{id}' not found"),
                );
            }
            let cur_profile_dir = self.state.current_profile_dir();
            if let Err(err) = remove_module_file(&cur_profile_dir, id) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
            if let Err(err) = save_module_registry(&self.state.state_dir, &registry) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
        }
        match self.reload_active_profile_from_memory().await {
            Ok(()) => ControlResponse::Ok,
            Err(err) => error_resp(ControlErrorCode::Internal, err),
        }
    }

    async fn handle_set_module_arguments(
        &self,
        id: &str,
        arguments: BTreeMap<String, String>,
    ) -> ControlResponse {
        if !is_safe_module_id(id) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid module id '{id}'"),
            );
        }
        let updated_modules = {
            let _mod_guard = self.state.module_lock.lock().await;
            let mut registry = load_module_registry(&self.state.state_dir);
            let Some(rec) = registry.modules.iter_mut().find(|m| m.id == id) else {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("module '{id}' not found"),
                );
            };
            rec.arguments = arguments;
            if let Err(err) = save_module_registry(&self.state.state_dir, &registry) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
            registry.modules
        };
        if let Err(err) = self.reload_active_profile_from_memory().await {
            return error_resp(ControlErrorCode::Internal, err);
        }
        let reports = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .module_reports
            .clone();
        let profile_dir = self.state.current_profile_dir();
        ControlResponse::Modules {
            modules: build_module_views(&profile_dir, &updated_modules, &reports),
        }
    }

    fn handle_get_module_content(&self, id: &str) -> ControlResponse {
        if !is_safe_module_id(id) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid module id '{id}'"),
            );
        }
        let registry = load_module_registry(&self.state.state_dir);
        if !registry.modules.iter().any(|m| m.id == id) {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("module '{id}' not found"),
            );
        }
        let profile_dir = self.state.current_profile_dir();
        match crate::modules::read_module_file(&profile_dir, id) {
            Ok(content) => ControlResponse::ModuleContent {
                id: id.to_owned(),
                content,
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => error_resp(
                ControlErrorCode::NotFound,
                format!("module file for '{id}' not found"),
            ),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                error_resp(ControlErrorCode::InvalidRequest, err.to_string())
            }
            Err(err) => error_resp(
                ControlErrorCode::Internal,
                format!("failed to read module '{id}': {err}"),
            ),
        }
    }

    async fn handle_save_module_content(&self, id: &str, content: String) -> ControlResponse {
        if !is_safe_module_id(id) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid module id '{id}'"),
            );
        }
        if let Err(err) = velum_config_surge::ProfileDocument::parse(&content) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }
        // Acquire `reload_lock` outside `module_lock` to preserve the daemon-wide lock order
        // (`reload_lock` -> `module_lock`) shared with `apply_profile_locked` (`V011`).
        let _reload_guard = self.state.reload_lock.lock().await;
        let profile_dir = self.state.current_profile_dir();
        let mod_path = crate::modules::module_file_path(&profile_dir, id);
        if let Ok(meta) = std::fs::symlink_metadata(&mod_path)
            && meta.file_type().is_symlink()
        {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("refusing to overwrite symlinked module file for '{id}'"),
            );
        }

        let meta = parse_sgmodule_meta(&content);
        let (prev_bytes, prev_registry, updated_modules) = {
            let _mod_guard = self.state.module_lock.lock().await;
            let registry_before = load_module_registry(&self.state.state_dir);
            let mut registry = registry_before.clone();
            let Some(rec) = registry.modules.iter_mut().find(|m| m.id == id) else {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("module '{id}' not found"),
                );
            };
            let prev_file = std::fs::read(&mod_path).ok();
            if let Err(err) = write_module_file(&profile_dir, id, &content) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
            rec.name = meta.name.unwrap_or_else(|| id.to_owned());
            rec.description = meta.description;
            rec.updated_unix_secs = Some(module_now_unix_secs());
            if let Err(err) = save_module_registry(&self.state.state_dir, &registry) {
                if let Some(bytes) = prev_file {
                    let _ = atomic_write_private_file(&mod_path, &bytes);
                }
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
            (prev_file, registry_before, registry.modules)
        };

        let (active_name, active_path, active_raw) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.name.clone(),
                guard.path.clone(),
                guard.raw_text.clone(),
            )
        };

        let rollback = || async {
            let _mod_guard = self.state.module_lock.lock().await;
            if let Some(bytes) = &prev_bytes {
                let _ = atomic_write_private_file(&mod_path, bytes);
            } else {
                let _ = remove_module_file(&profile_dir, id);
            }
            let _ = save_module_registry(&self.state.state_dir, &prev_registry);
        };

        if let Err(err) =
            validate_profile_text_with_modules(&active_raw, &profile_dir, &self.state.state_dir)
        {
            rollback().await;
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }

        if let Err(err) = self
            .state
            .apply_profile_locked(active_name, active_path, active_raw)
            .await
        {
            rollback().await;
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }

        let reports = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .module_reports
            .clone();
        let views = build_module_views(&profile_dir, &updated_modules, &reports);
        match views.into_iter().find(|v| v.id == id) {
            Some(module) => ControlResponse::ModuleInstalled { module },
            None => error_resp(
                ControlErrorCode::Internal,
                "saved module missing from registry view".into(),
            ),
        }
    }

    async fn reload_active_profile_from_memory(&self) -> Result<(), String> {
        let (name, path, raw_text) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.name.clone(),
                guard.path.clone(),
                guard.raw_text.clone(),
            )
        };
        self.state
            .apply_profile(name, path, raw_text)
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    async fn handle_telegram_links(
        &self,
        regenerate_secret: bool,
        cover_domain: Option<String>,
    ) -> ControlResponse {
        if regenerate_secret {
            let key_16 = match csprng_16_bytes() {
                Ok(k) => k,
                Err(err) => return error_resp(ControlErrorCode::Internal, err.to_string()),
            };
            let existing_domain = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .profile
                .general
                .mtproto_secret
                .as_ref()
                .and_then(|s| s.cover_domain().map(str::to_owned));
            let domain = cover_domain
                .or(existing_domain)
                .unwrap_or_else(|| DEFAULT_MTPROTO_COVER_DOMAIN.to_owned());
            let secret = match MtProtoSecret::from_ee_parts(key_16, &domain) {
                Ok(s) => s,
                Err(err) => return error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
            };
            let hex = secret.to_hex();
            let resp = self
                .handle_apply_mutations(&[velum_control::ConfigMutation::SetGeneralKey {
                    key: "mtproto-secret".to_owned(),
                    value: hex.to_string(),
                }])
                .await;
            if let ControlResponse::Error { code, message } = resp {
                return error_resp(code, message);
            }
        }

        let (listen, secret, allow_wifi) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.general.mtproto_listen,
                guard.profile.general.mtproto_secret.clone(),
                guard.profile.general.allow_wifi_access,
            )
        };
        let bound_listen = self.state.bound_addrs().await.mtproto.or(listen);
        let lan_ip = self.state.iface_monitor.current().and_then(|iface| {
            iface
                .ipv4
                .map(IpAddr::V4)
                .or_else(|| iface.ipv6.map(IpAddr::V6))
        });

        let links = match (bound_listen, secret.as_ref()) {
            (Some(addr), Some(sec)) => tg_proxy_links(addr, sec, lan_ip, allow_wifi),
            _ => Vec::new(),
        };
        ControlResponse::TelegramLinks(TelegramLinksResponse {
            listen: bound_listen.map(|a| a.to_string()),
            cover_domain: secret
                .as_ref()
                .and_then(|s| s.cover_domain().map(str::to_owned)),
            links,
        })
    }

    fn handle_apply_surge_import(
        &self,
        profile_name: &str,
        surge_conf: &str,
        bauta_tomls: &BTreeMap<String, String>,
        detached_files: &BTreeMap<String, String>,
    ) -> ControlResponse {
        if !is_safe_profile_name(profile_name) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid destination profile name '{profile_name}'"),
            );
        }
        let profile_dir = self.state.current_profile_dir();
        for filename in detached_files.keys() {
            if let Err((code, msg)) = resolve_safe_detached_path(&profile_dir, filename) {
                return error_resp(code, msg);
            }
        }
        let (doc, sanitized_detached, report) = if detached_files.is_empty() {
            match import_surge_profile_with_raw_toml(surge_conf, bauta_tomls) {
                Ok((doc, report)) => (doc, BTreeMap::new(), report),
                Err(err) => return error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
            }
        } else {
            match import_surge_detached_bundle(surge_conf, detached_files, bauta_tomls) {
                Ok(triple) => triple,
                Err(err) => return error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
            }
        };
        for (filename, content) in &sanitized_detached {
            let detached_dest = profile_dir.join(filename);
            if let Err(err) = atomic_write_private_file(&detached_dest, content.as_bytes()) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
        }
        let dest = profile_dir.join(format!("{profile_name}.conf"));
        if let Err(err) = atomic_write_private_file(&dest, doc.to_string().as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        ControlResponse::SurgeImportApplied {
            profile_name: profile_name.to_owned(),
            report,
        }
    }

    async fn handle_sanitize_profile(&self, requested_name: Option<&str>) -> ControlResponse {
        let _reload_guard = self.state.reload_lock.lock().await;
        let (active_name, active_path) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.path.clone())
        };
        let target_name = match requested_name {
            Some(n) => {
                if !is_safe_profile_name(n) {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        format!("invalid profile name '{n}'"),
                    );
                }
                n.to_owned()
            }
            None => active_name.clone(),
        };
        let profile_dir = self.state.current_profile_dir();
        let target_path = if target_name == active_name {
            active_path
        } else {
            profile_dir.join(format!("{target_name}.conf"))
        };
        let raw_conf = match std::fs::read_to_string(&target_path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("profile '{target_name}' not found"),
                );
            }
            Err(err) => {
                return error_resp(
                    ControlErrorCode::Internal,
                    format!("failed to read profile '{target_name}': {err}"),
                );
            }
        };

        let mut detached_files = BTreeMap::new();
        for (_sec, filename) in extract_include_targets(&raw_conf) {
            if !detached_files.contains_key(&filename)
                && let Ok(path) = resolve_safe_detached_path(&profile_dir, &filename)
                && path.exists()
                && let Ok(content) = std::fs::read_to_string(&path)
            {
                detached_files.insert(filename, content);
            }
        }

        let (mut cleaned_doc, mut cleaned_detached, mut report) =
            match import_surge_detached_bundle(&raw_conf, &detached_files, &BTreeMap::new()) {
                Ok(triple) => triple,
                Err(err) => {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        velum_control::redact_secrets(&err.to_string()),
                    );
                }
            };

        // When sanitizing the active profile and all `policy-path` subscriptions are cached,
        // also prune pre-existing undefined static group members that never existed in `[Proxy]`,
        // `[Proxy Group]`, `.sgmodule` overlays, or subscription feeds (`V011`).
        if target_name == active_name {
            let (all_subs_cached, active_defined) = {
                let guard = self
                    .state
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                let subs_ok = guard.external_resources.iter().all(|r| {
                    r.kind != ExternalResourceKind::PolicyPath
                        || r.fetched_unix_secs.is_some()
                        || r.entry_count > 0
                });
                let mut names: HashSet<String> = self
                    .state
                    .policy_lookup
                    .load()
                    .outbound_registry
                    .names()
                    .into_iter()
                    .collect();
                for p in &guard.profile.proxies {
                    if !report.sanitize.removed_proxies.contains(&p.name) {
                        names.insert(p.name.clone());
                    }
                }
                for g in &guard.profile.proxy_groups {
                    if !report.sanitize.removed_groups.contains(&g.name) {
                        names.insert(g.name.clone());
                    }
                }
                (subs_ok, names)
            };
            if all_subs_cached {
                let mut undefined: HashSet<String> = HashSet::new();
                let mut check_doc_groups = |doc: &ProfileDocument| {
                    if let Ok(compiled) = doc.compile() {
                        for grp in &compiled.proxy_groups {
                            for m in grp.members.iter().chain(grp.include_other_groups.iter()) {
                                let is_builtin = m.eq_ignore_ascii_case("DIRECT")
                                    || m.eq_ignore_ascii_case("REJECT")
                                    || m.eq_ignore_ascii_case("REJECT-TINYGIF")
                                    || m.eq_ignore_ascii_case("REJECT-DROP");
                                if !is_builtin && !active_defined.contains(m) {
                                    undefined.insert(m.clone());
                                }
                            }
                        }
                    }
                };
                check_doc_groups(&cleaned_doc);
                for text in cleaned_detached.values() {
                    if let Ok(frag_doc) = ProfileDocument::parse(text) {
                        check_doc_groups(&frag_doc);
                    } else if let Ok(frag_doc) =
                        ProfileDocument::parse(&format!("[Proxy Group]\n{text}"))
                    {
                        check_doc_groups(&frag_doc);
                    }
                }
                if !undefined.is_empty() {
                    let extra_master = velum_config_surge::sanitize_profile_document(
                        &mut cleaned_doc,
                        &undefined,
                        &undefined,
                    );
                    report
                        .sanitize
                        .removed_sections
                        .extend(extra_master.removed_sections);
                    report
                        .sanitize
                        .removed_general_keys
                        .extend(extra_master.removed_general_keys);
                    report
                        .sanitize
                        .removed_proxies
                        .extend(extra_master.removed_proxies);
                    report
                        .sanitize
                        .removed_groups
                        .extend(extra_master.removed_groups);
                    report.sanitize.pruned_group_members += extra_master.pruned_group_members;
                    report.sanitize.removed_rules += extra_master.removed_rules;

                    let include_map: BTreeMap<String, Option<String>> =
                        extract_include_targets(&cleaned_doc.to_string())
                            .into_iter()
                            .map(|(sec, name)| (name, sec))
                            .collect();
                    for (fname, content) in &mut cleaned_detached {
                        let sec_hint = include_map.get(fname).and_then(|s| s.as_deref());
                        if let Ok(raw_frag) = ProfileDocument::parse(content) {
                            let (mut frag_doc, wrapped) =
                                if raw_frag.sections.is_empty() && sec_hint.is_some() {
                                    let sec = sec_hint.unwrap_or("Proxy Group");
                                    match ProfileDocument::parse(&format!("[{sec}]\n{content}")) {
                                        Ok(d) => (d, true),
                                        Err(_) => continue,
                                    }
                                } else {
                                    (raw_frag, false)
                                };
                            let extra_frag = velum_config_surge::sanitize_profile_document(
                                &mut frag_doc,
                                &undefined,
                                &undefined,
                            );
                            report.sanitize.pruned_group_members += extra_frag.pruned_group_members;
                            report.sanitize.removed_rules += extra_frag.removed_rules;
                            if wrapped {
                                if let Some(first_sec) = frag_doc.sections.first() {
                                    let mut s = String::new();
                                    for l in &first_sec.lines {
                                        s.push_str(&l.text);
                                        s.push('\n');
                                    }
                                    *content = s;
                                }
                            } else {
                                *content = frag_doc.to_string();
                            }
                        }
                    }
                }
            }
        }

        let cleaned_conf = cleaned_doc.to_string();

        if let Err(err) = backup_profile_prev(&target_path) {
            return error_resp(ControlErrorCode::Internal, err);
        }
        for (filename, content) in &cleaned_detached {
            let detached_path = match resolve_safe_detached_path(&profile_dir, filename) {
                Ok(p) => p,
                Err((code, msg)) => return error_resp(code, msg),
            };
            if let Err(err) = backup_profile_prev(&detached_path) {
                return error_resp(ControlErrorCode::Internal, err);
            }
            if let Err(err) = atomic_write_private_file(&detached_path, content.as_bytes()) {
                return error_resp(ControlErrorCode::Internal, err.to_string());
            }
        }
        if let Err(err) = atomic_write_private_file(&target_path, cleaned_conf.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }

        if target_name == active_name
            && let Err(err) = self
                .state
                .apply_profile_locked(target_name.clone(), target_path, cleaned_conf)
                .await
        {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }

        ControlResponse::ProfileSanitized {
            profile_name: target_name,
            summary: report.sanitize,
        }
    }

    fn handle_list_detached_configs(&self) -> ControlResponse {
        let active_raw = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .raw_text
            .clone();
        let referenced: HashSet<String> = extract_include_targets(&active_raw)
            .into_iter()
            .map(|(_sec, name)| name)
            .collect();

        let profile_dir = self.state.current_profile_dir();
        let mut items = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&profile_dir) {
            for entry in rd.flatten() {
                if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                    continue;
                }
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if resolve_safe_detached_path(&profile_dir, name).is_err() {
                    continue;
                }
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                items.push(DetachedConfigInfo {
                    filename: name.to_owned(),
                    size_bytes,
                    referenced_by_active: referenced.contains(name),
                });
            }
        }
        items.sort_by(|a, b| a.filename.cmp(&b.filename));
        ControlResponse::DetachedConfigs(items)
    }

    fn handle_get_detached_config(&self, filename: &str) -> ControlResponse {
        let profile_dir = self.state.current_profile_dir();
        let path = match resolve_safe_detached_path(&profile_dir, filename) {
            Ok(p) => p,
            Err((code, msg)) => return error_resp(code, msg),
        };
        match std::fs::read_to_string(&path) {
            Ok(content) => ControlResponse::DetachedConfig {
                filename: filename.to_owned(),
                content,
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => error_resp(
                ControlErrorCode::NotFound,
                format!("detached config '{filename}' not found"),
            ),
            Err(err) => error_resp(
                ControlErrorCode::Internal,
                format!("failed to read detached config '{filename}': {err}"),
            ),
        }
    }

    async fn handle_save_detached_config(
        &self,
        filename: &str,
        content: String,
    ) -> ControlResponse {
        let _reload_guard = self.state.reload_lock.lock().await;
        let profile_dir = self.state.current_profile_dir();
        let target_path = match resolve_safe_detached_path(&profile_dir, filename) {
            Ok(p) => p,
            Err((code, msg)) => return error_resp(code, msg),
        };
        let prev_bytes = std::fs::read(&target_path).ok();

        if let Err(err) = backup_profile_prev(&target_path) {
            return error_resp(ControlErrorCode::Internal, err);
        }
        if let Err(err) = atomic_write_private_file(&target_path, content.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }

        let (active_name, active_path, active_raw) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.name.clone(),
                guard.path.clone(),
                guard.raw_text.clone(),
            )
        };

        // Validate the active profile against the updated `.dconf` before applying, rolling back
        // the detached file on disk if validation fails (`V011`).
        if let Err(err) =
            validate_profile_text_with_modules(&active_raw, &profile_dir, &self.state.state_dir)
        {
            match prev_bytes {
                Some(bytes) => {
                    let _ = atomic_write_private_file(&target_path, &bytes);
                }
                None => {
                    let _ = std::fs::remove_file(&target_path);
                }
            }
            return error_resp(
                ControlErrorCode::InvalidRequest,
                velum_control::redact_secrets(&err.to_string()),
            );
        }

        match self
            .state
            .apply_profile_locked(active_name, active_path, active_raw)
            .await
        {
            Ok(compiled) => ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled)),
            Err(err) => {
                match prev_bytes {
                    Some(bytes) => {
                        let _ = atomic_write_private_file(&target_path, &bytes);
                    }
                    None => {
                        let _ = std::fs::remove_file(&target_path);
                    }
                }
                error_resp(
                    ControlErrorCode::InvalidRequest,
                    velum_control::redact_secrets(&err.to_string()),
                )
            }
        }
    }

    async fn handle_delete_detached_config(&self, filename: &str) -> ControlResponse {
        let _reload_guard = self.state.reload_lock.lock().await;
        let profile_dir = self.state.current_profile_dir();
        let target_path = match resolve_safe_detached_path(&profile_dir, filename) {
            Ok(p) => p,
            Err((code, msg)) => return error_resp(code, msg),
        };
        if !target_path.exists() {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("detached config '{filename}' not found"),
            );
        }

        // Refuse deletion if any `.conf` profile in `profile_dir` `#!include`s this `.dconf`
        // so stored profiles cannot be broken by dangling includes (`V011`).
        if let Ok(rd) = std::fs::read_dir(&profile_dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path.extension().and_then(|e| e.to_str()) == Some("conf")
                    && let Ok(text) = std::fs::read_to_string(&path)
                    && extract_include_targets(&text)
                        .iter()
                        .any(|(_sec, target)| target == filename)
                {
                    let conf_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("profile.conf");
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        format!(
                            "cannot delete detached config '{filename}': referenced via #!include by '{conf_name}'"
                        ),
                    );
                }
            }
        }

        if let Err(err) = std::fs::remove_file(&target_path) {
            return error_resp(
                ControlErrorCode::Internal,
                format!("failed to delete detached config '{filename}': {err}"),
            );
        }
        self.handle_list_detached_configs()
    }

    async fn handle_dry_run_rule(
        &self,
        host: &str,
        port: u16,
        protocol: velum_core_types::TransportProtocol,
        process_name: Option<String>,
        inbound_port: Option<u16>,
    ) -> ControlResponse {
        let trimmed = host.trim();
        if trimmed.is_empty() || port == 0 {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                "host must be non-empty and port must be in 1..=65535".to_owned(),
            );
        }
        let (target_host, domain_source) = if let Ok(ip) = trimmed.parse::<IpAddr>() {
            (TargetHost::from_ip(ip), None)
        } else {
            (
                TargetHost::from_domain(trimmed.to_ascii_lowercase()),
                Some(DomainSource::ProxyLiteral),
            )
        };
        let meta = SessionMeta {
            protocol,
            inbound: InboundSource::Http,
            target: TargetAddr::new(target_host, port),
            domain_source,
            src_addr: None,
            process_name: process_name.map(Arc::<str>::from),
            process_pid: None,
        };
        let decision = self
            .state
            .router_engine
            .evaluate_readonly(&meta, inbound_port, self.state.dns_resolver.as_ref())
            .await;
        let outbound_chain = self
            .state
            .policy_lookup
            .load()
            .resolve_with_chain(&decision.action)
            .map(|(_, chain, _)| chain)
            .unwrap_or_else(|| vec![decision.action.to_string()]);

        ControlResponse::DryRunRule(DryRunRuleResult {
            action: decision.action.to_string(),
            rule_summary: decision.attribution.rule_summary.to_string(),
            rule_index: decision.attribution.rule_index,
            rule_line: decision.attribution.source_line,
            rule_set_name: decision.attribution.rule_set_name.map(|s| s.to_string()),
            rule_set_line: decision.attribution.rule_set_line,
            eval_micros: decision.attribution.eval_micros,
            resolved_ip: decision.resolved_ip.map(|ip| ip.to_string()),
            outbound_chain,
        })
    }

    async fn handle_probe_dns(&self, domain: &str, record_type: &str) -> ControlResponse {
        let engine = self.state.dns_resolver.load();
        let tier1 = self
            .state
            .tier1_upstream
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let tier2 = self
            .state
            .tier2_upstream
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let result = run_dns_probe(
            engine.as_ref(),
            tier1.as_deref(),
            tier2.as_deref(),
            domain,
            record_type,
        )
        .await;
        {
            let mut tel = self
                .state
                .telemetry
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(rtt) = result.tier1_rtt_ms {
                tel.tier1_dns_rtt_ms = Some(rtt);
            }
            if let Some(rtt) = result.tier2_rtt_ms {
                tel.tier2_dns_rtt_ms = Some(rtt);
            }
        }
        ControlResponse::DnsProbe(result)
    }

    fn handle_list_temp_rules(&self) -> ControlResponse {
        let rules = self
            .state
            .temp_rules
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        ControlResponse::TempRules { rules }
    }

    fn handle_add_temp_rule(&self, rule_line: String) -> ControlResponse {
        let trimmed = rule_line.trim().to_owned();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                "temp rule line must be a single non-empty Surge rule".into(),
            );
        }
        let rule_resources = Arc::clone(
            &self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .rule_resources,
        );
        let parsed_rule = match velum_rule_engine::parse_rule_line(&trimmed, 1, &rule_resources) {
            Ok(velum_rule_engine::ParsedRuleLine::Rule { rule, .. }) => rule,
            Ok(velum_rule_engine::ParsedRuleLine::Warning(w)) => {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    format!("unsupported temp rule: {}", w.message),
                );
            }
            Ok(velum_rule_engine::ParsedRuleLine::Skip) => {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    "temp rule line is blank, comment, or skipped on this platform".into(),
                );
            }
            Err(err) => {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    format!("invalid temp rule syntax: {err}"),
                );
            }
        };
        if matches!(
            parsed_rule.kind,
            velum_rule_engine::CompiledRuleKind::Final { .. }
        ) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                "temp rules cannot add or override FINAL".into(),
            );
        }
        if let RuleAction::Policy(ref policy_name) = parsed_rule.action {
            let snap = self.state.policy_lookup.load();
            if snap.registry.get(policy_name).is_none() {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    format!("temp rule references unknown policy '{policy_name}'"),
                );
            }
        }
        let rules = {
            let mut guard = self
                .state
                .temp_rules
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.insert(0, trimmed);
            guard.clone()
        };
        if let Err(err) = self.state.rebuild_router_snapshot_only() {
            let mut guard = self
                .state
                .temp_rules
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if !guard.is_empty() {
                guard.remove(0);
            }
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        ControlResponse::TempRules { rules }
    }

    fn handle_remove_temp_rule(&self, target: &str) -> ControlResponse {
        let trimmed = target.trim();
        let rules = {
            let mut guard = self
                .state
                .temp_rules
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Ok(idx) = trimmed.parse::<usize>() {
                if idx >= guard.len() {
                    return error_resp(
                        ControlErrorCode::NotFound,
                        format!("temp rule index {idx} out of bounds (len {})", guard.len()),
                    );
                }
                guard.remove(idx);
            } else if let Some(pos) = guard.iter().position(|r| r == trimmed) {
                guard.remove(pos);
            } else {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!("temp rule '{trimmed}' not found"),
                );
            }
            guard.clone()
        };
        if let Err(err) = self.state.rebuild_router_snapshot_only() {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        ControlResponse::TempRules { rules }
    }

    fn handle_clear_temp_rules(&self) -> ControlResponse {
        {
            let mut guard = self
                .state
                .temp_rules
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.clear();
        }
        if let Err(err) = self.state.rebuild_router_snapshot_only() {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        ControlResponse::TempRules { rules: Vec::new() }
    }

    async fn handle_explain_rule(
        &self,
        host: &str,
        port: u16,
        protocol: TransportProtocol,
        process_name: Option<String>,
        inbound_port: Option<u16>,
    ) -> ControlResponse {
        let trimmed = host.trim();
        if trimmed.is_empty() || port == 0 {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                "host must be non-empty and port must be in 1..=65535".to_owned(),
            );
        }
        let (target_host, domain_source) = if let Ok(ip) = trimmed.parse::<IpAddr>() {
            (TargetHost::from_ip(ip), None)
        } else {
            (
                TargetHost::from_domain(trimmed.to_ascii_lowercase()),
                Some(DomainSource::ProxyLiteral),
            )
        };
        let meta = SessionMeta {
            protocol,
            inbound: InboundSource::Http,
            target: TargetAddr::new(target_host, port),
            domain_source,
            src_addr: None,
            process_name: process_name.map(Arc::<str>::from),
            process_pid: None,
        };
        let (active_mode, _) = self.state.router_engine.routing_mode();
        if active_mode != OutboundMode::Rule {
            let decision = self
                .state
                .router_engine
                .evaluate_readonly(&meta, inbound_port, self.state.dns_resolver.as_ref())
                .await;
            let outbound_chain = self
                .state
                .policy_lookup
                .load()
                .resolve_with_chain(&decision.action)
                .map(|(_, chain, _)| chain)
                .unwrap_or_else(|| vec![decision.action.to_string()]);
            return ControlResponse::RuleExplain(RuleExplainReport {
                host: trimmed.to_owned(),
                port,
                protocol,
                tier2_dns_ran: false,
                resolved_ips: Vec::new(),
                winning_source: format!("mode:{active_mode}"),
                winning_index: decision.attribution.rule_index,
                winning_line: decision.attribution.source_line,
                winning_summary: decision.attribution.rule_summary.to_string(),
                winning_action: decision.action.to_string(),
                outbound_chain,
                eval_micros: decision.attribution.eval_micros,
                skipped: Vec::new(),
            });
        }
        let snapshot = self.state.router_engine.load_full();
        let mut tier2_dns_ran = false;
        let mut resolved_ips_opt: Option<Vec<IpAddr>> = None;
        let mut tier2_dns_failed = false;
        if let Phase1Result::NeedsTier2Dns { domain, .. } =
            snapshot.evaluate_phase1_readonly(&meta, inbound_port)
        {
            tier2_dns_ran = true;
            match self
                .state
                .dns_resolver
                .resolve_ips(&domain, DnsTier::RuleTier2)
                .await
            {
                Ok(ips) => resolved_ips_opt = Some(ips),
                Err(_) => tier2_dns_failed = true,
            }
        }
        let trace = snapshot.explain_evaluation(
            &meta,
            inbound_port,
            resolved_ips_opt.as_deref(),
            tier2_dns_failed,
        );
        let outbound_chain = self
            .state
            .policy_lookup
            .load()
            .resolve_with_chain(&trace.decision.action)
            .map(|(_, chain, _)| chain)
            .unwrap_or_else(|| vec![trace.decision.action.to_string()]);

        ControlResponse::RuleExplain(RuleExplainReport {
            host: trimmed.to_owned(),
            port,
            protocol,
            tier2_dns_ran,
            resolved_ips: resolved_ips_opt
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect(),
            winning_source: trace.winning_source.as_label(),
            winning_index: trace.decision.attribution.rule_index,
            winning_line: trace.decision.attribution.source_line,
            winning_summary: trace.decision.attribution.rule_summary.to_string(),
            winning_action: trace.decision.action.to_string(),
            outbound_chain,
            eval_micros: trace.decision.attribution.eval_micros,
            skipped: trace
                .skipped
                .into_iter()
                .map(|step| RuleExplainStepView {
                    index: step.index,
                    source: step.source.as_label(),
                    line: step.source_line,
                    summary: step.summary.to_string(),
                    reason: step.reason,
                })
                .collect(),
        })
    }

    fn handle_rule_stats(&self, reset: bool) -> ControlResponse {
        let snapshot = self.state.router_engine.load_full();
        let stats = snapshot
            .rule_hit_counts()
            .into_iter()
            .map(|row| RuleHitStatView {
                index: row.index,
                source: row.source.as_label(),
                line: row.source_line,
                summary: row.summary.to_string(),
                action: row.action.to_string(),
                hits: row.hits,
            })
            .collect();
        if reset {
            snapshot.reset_hit_counts();
        }
        ControlResponse::RuleStats { stats }
    }

    fn handle_config_diff(&self) -> ControlResponse {
        let (profile_name, base_doc, compiled_profile, module_reports) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.name.clone(),
                guard.doc.clone(),
                guard.profile.clone(),
                guard.module_reports.clone(),
            )
        };
        let temp_rules = self
            .state
            .temp_rules
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let mut overlays = Vec::new();
        for rule in &temp_rules {
            overlays.push(ConfigDiffOverlayItem {
                kind: "temp_rule".to_owned(),
                source: "temp".to_owned(),
                detail: rule.clone(),
            });
        }
        let active_modules: Vec<String> = module_reports
            .iter()
            .filter(|r| r.applied)
            .map(|r| r.id.clone())
            .collect();
        if let Ok(base_profile) = base_doc.compile() {
            if base_profile.general.skip_proxy != compiled_profile.general.skip_proxy {
                overlays.push(ConfigDiffOverlayItem {
                    kind: "general".to_owned(),
                    source: "modules".to_owned(),
                    detail: format!(
                        "skip-proxy: {} -> {} entries",
                        base_profile.general.skip_proxy.len(),
                        compiled_profile.general.skip_proxy.len()
                    ),
                });
            }
            if base_profile.general.always_real_ip != compiled_profile.general.always_real_ip {
                overlays.push(ConfigDiffOverlayItem {
                    kind: "general".to_owned(),
                    source: "modules".to_owned(),
                    detail: format!(
                        "always-real-ip: {} -> {} entries",
                        base_profile.general.always_real_ip.len(),
                        compiled_profile.general.always_real_ip.len()
                    ),
                });
            }
            if base_profile.general.read_etc_hosts != compiled_profile.general.read_etc_hosts {
                overlays.push(ConfigDiffOverlayItem {
                    kind: "general".to_owned(),
                    source: "modules".to_owned(),
                    detail: format!(
                        "read-etc-hosts: {} -> {}",
                        base_profile.general.read_etc_hosts,
                        compiled_profile.general.read_etc_hosts
                    ),
                });
            }
            if base_profile.general.ipv6 != compiled_profile.general.ipv6 {
                overlays.push(ConfigDiffOverlayItem {
                    kind: "general".to_owned(),
                    source: "modules".to_owned(),
                    detail: format!(
                        "ipv6: {} -> {}",
                        base_profile.general.ipv6, compiled_profile.general.ipv6
                    ),
                });
            }
            if compiled_profile.hosts.len() > base_profile.hosts.len() {
                for entry in &compiled_profile.hosts[base_profile.hosts.len()..] {
                    overlays.push(ConfigDiffOverlayItem {
                        kind: "host".to_owned(),
                        source: "modules".to_owned(),
                        detail: format!("{} = {:?}", entry.host, entry.value),
                    });
                }
            }
        }
        for report in &module_reports {
            if !report.applied {
                continue;
            }
            let src = format!("module:{}", report.id);
            for line in &report.rule_lines {
                overlays.push(ConfigDiffOverlayItem {
                    kind: "rule".to_owned(),
                    source: src.clone(),
                    detail: line.clone(),
                });
            }
        }
        ControlResponse::ConfigDiff(ConfigDiffReport {
            profile_name,
            active_modules,
            temp_rule_count: temp_rules.len(),
            overlays,
        })
    }

    async fn handle_rollback_profile(&self) -> ControlResponse {
        let _reload_guard = self.state.reload_lock.lock().await;
        let (name, path) = {
            let guard = self
                .state
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.name.clone(), guard.path.clone())
        };
        let prev_path = profile_prev_path(&path);
        match std::fs::symlink_metadata(&prev_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    format!(
                        "refusing to rollback from non-regular or symlink backup '{}'",
                        prev_path.display()
                    ),
                );
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return error_resp(
                    ControlErrorCode::NotFound,
                    format!(
                        "no rollback backup '{}' exists for profile '{name}'",
                        prev_path.display()
                    ),
                );
            }
            Err(err) => return error_resp(ControlErrorCode::Internal, err.to_string()),
        }
        let prev_content = match tokio::fs::read_to_string(&prev_path).await {
            Ok(text) => text,
            Err(err) => return error_resp(ControlErrorCode::Internal, err.to_string()),
        };
        let cur_profile_dir = self.state.current_profile_dir();
        if let Err(err) = validate_profile_text_with_modules(
            &prev_content,
            &cur_profile_dir,
            &self.state.state_dir,
        ) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("rollback backup failed validation: {err}"),
            );
        }
        if let Err(err) = atomic_write_private_file(&path, prev_content.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        match self
            .state
            .apply_profile_locked(name, path, prev_content)
            .await
        {
            Ok(compiled) => ControlResponse::CompiledProfile(ProfileView::from_profile(&compiled)),
            Err(err) => error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
        }
    }

    fn handle_query_fake_ip(&self, query: Option<&str>, limit: usize) -> ControlResponse {
        let cap = if limit == 0 { 100 } else { limit.min(1000) };
        let q_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let matches_query = |domain: &str,
                             ip: &str,
                             source: &str,
                             server: &str,
                             resolved_result: Option<&str>,
                             fake_ip: Option<&str>|
         -> bool {
            let Some(ref needle) = q_lower else {
                return true;
            };
            domain.to_ascii_lowercase().contains(needle)
                || ip.to_ascii_lowercase().contains(needle)
                || source.to_ascii_lowercase().contains(needle)
                || server.to_ascii_lowercase().contains(needle)
                || resolved_result.is_some_and(|r| r.to_ascii_lowercase().contains(needle))
                || fake_ip.is_some_and(|f| f.to_ascii_lowercase().contains(needle))
        };

        let resolver = self.state.dns_resolver.load();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut push_unique = |out: &mut Vec<FakeIpEntry>, item: FakeIpEntry| {
            let key = format!(
                "{}|{}|{}|{}|{}",
                item.kind, item.source, item.record_type, item.domain, item.ip
            );
            if seen_ids.insert(key) {
                out.push(item);
            }
        };

        // 1. Real-IP upstream cache rows (ordered first), correlated with any Fake-IP allocation.
        let mut cache_rows = Vec::new();
        for cached in resolver.snapshot_upstream_cache() {
            let ip_joined = cached
                .ips
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            if ip_joined.is_empty() {
                continue;
            }
            let correlated_fake = resolver
                .pool()
                .peek_by_domain(&cached.domain)
                .map(|p| p.v4.to_string());
            let source = match cached.tier {
                DnsTier::DirectTier1 => "Encrypted DNS (Direct)",
                DnsTier::RuleTier2 => "Remote Rule DNS",
            };
            let record_type = match cached.qtype {
                velum_dns_fakeip::RecordType::A => "A",
                velum_dns_fakeip::RecordType::Aaaa => "AAAA",
                _ => "DNS",
            };
            if matches_query(
                &cached.domain,
                &ip_joined,
                source,
                &cached.server,
                Some(&ip_joined),
                correlated_fake.as_deref(),
            ) {
                push_unique(
                    &mut cache_rows,
                    FakeIpEntry {
                        ip: ip_joined.clone(),
                        domain: cached.domain,
                        kind: "Real-IP Cache".to_owned(),
                        record_type: record_type.to_owned(),
                        source: source.to_owned(),
                        ttl_secs: Some(cached.ttl_secs),
                        server: cached.server,
                        resolved_result: Some(ip_joined),
                        fake_ip: correlated_fake,
                    },
                );
                if cache_rows.len() >= cap {
                    break;
                }
            }
        }

        // 2. Static `[Host]` rows (ordered second, ahead of pure Fake-IP pool entries).
        let mut host_rows = Vec::new();
        let hosts = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .hosts
            .clone();
        for host_entry in hosts {
            let target_desc = match host_entry.value {
                velum_config_surge::HostValue::Ips(ips) => ips
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                velum_config_surge::HostValue::DnsServer(srv) => format!("server:{srv}"),
                velum_config_surge::HostValue::System => "server:system".to_owned(),
                velum_config_surge::HostValue::Alias(alias) => alias,
            };
            let norm_host = velum_dns_fakeip::normalize_domain_name(&host_entry.host);
            let is_wildcard = norm_host.contains(['*', '?'])
                || norm_host.starts_with("+.")
                || norm_host.starts_with('.');
            let correlated_fake = if norm_host.is_empty() || is_wildcard {
                None
            } else {
                resolver
                    .pool()
                    .peek_by_domain(&norm_host)
                    .map(|p| p.v4.to_string())
            };
            let server = "Profile [Host]";
            if matches_query(
                &host_entry.host,
                &target_desc,
                "Local [Host]",
                server,
                Some(&target_desc),
                correlated_fake.as_deref(),
            ) {
                push_unique(
                    &mut host_rows,
                    FakeIpEntry {
                        ip: target_desc.clone(),
                        domain: host_entry.host,
                        kind: "Static [Host]".to_owned(),
                        record_type: "HOST".to_owned(),
                        source: "Local [Host]".to_owned(),
                        ttl_secs: None,
                        server: server.to_owned(),
                        resolved_result: Some(target_desc),
                        fake_ip: correlated_fake,
                    },
                );
                if host_rows.len() >= cap {
                    break;
                }
            }
        }

        // 3. Pure Fake-IP pool rows (ordered third). Pass `query` down into `search_entries`
        // (unless the query matches the `"Fake-IP Pool"` source label itself) so deep-pool
        // entries older than `cap` are still found, and only suppress domains actually emitted in
        // `cache_rows` / `host_rows` below.
        let pool_query = match q_lower.as_deref() {
            Some(q) if "fake-ip pool".contains(q) => None,
            _ => query,
        };
        let raw_pool_hits = resolver.pool().search_entries(
            pool_query,
            cap.saturating_add(cache_rows.len())
                .saturating_add(host_rows.len()),
        );

        let base = (cap / 3).max(1);
        let max_fake_possible = raw_pool_hits.len().min(cap);
        let mut take_c = cache_rows.len().min(base).min(cap);
        let mut take_h = host_rows.len().min(base).min(cap.saturating_sub(take_c));
        let reserved_f = max_fake_possible
            .min(base)
            .min(cap.saturating_sub(take_c.saturating_add(take_h)));
        let mut rem_for_ch = cap.saturating_sub(take_c + take_h + reserved_f);
        let add_c = cache_rows.len().saturating_sub(take_c).min(rem_for_ch);
        take_c += add_c;
        rem_for_ch -= add_c;
        let add_h = host_rows.len().saturating_sub(take_h).min(rem_for_ch);
        take_h += add_h;

        cache_rows.truncate(take_c);
        host_rows.truncate(take_h);

        let mut emitted_real_domains: HashSet<String> =
            HashSet::with_capacity(cache_rows.len() + host_rows.len());
        for row in &cache_rows {
            emitted_real_domains.insert(row.domain.clone());
        }
        for row in &host_rows {
            let norm = velum_dns_fakeip::normalize_domain_name(&row.domain);
            let is_wildcard =
                norm.contains(['*', '?']) || norm.starts_with("+.") || norm.starts_with('.');
            if !norm.is_empty() && !is_wildcard {
                emitted_real_domains.insert(norm);
            }
        }

        let fake_budget = cap.saturating_sub(cache_rows.len() + host_rows.len());
        let mut fake_rows = Vec::with_capacity(fake_budget.min(raw_pool_hits.len()));
        if fake_budget > 0 {
            for (ip, domain) in raw_pool_hits {
                if emitted_real_domains.contains(&domain) {
                    continue;
                }
                let ip_str = ip.to_string();
                if matches_query(&domain, &ip_str, "Fake-IP Pool", "", None, Some(&ip_str)) {
                    push_unique(
                        &mut fake_rows,
                        FakeIpEntry {
                            ip: ip_str.clone(),
                            domain,
                            kind: "Fake-IP".to_owned(),
                            record_type: "A".to_owned(),
                            source: "Fake-IP Pool".to_owned(),
                            ttl_secs: None,
                            server: String::new(),
                            resolved_result: None,
                            fake_ip: Some(ip_str),
                        },
                    );
                    if fake_rows.len() >= fake_budget {
                        break;
                    }
                }
            }
        }

        let mut entries = Vec::with_capacity(cache_rows.len() + host_rows.len() + fake_rows.len());
        entries.extend(cache_rows);
        entries.extend(host_rows);
        entries.extend(fake_rows);

        ControlResponse::FakeIpEntries { entries }
    }

    fn handle_flush_dns(&self) -> ControlResponse {
        let cleared = self.state.dns_resolver.load().flush_ephemeral_state();
        ControlResponse::DnsFlushed {
            cleared_fake_ip_entries: cleared,
        }
    }

    async fn handle_http_probe(
        &self,
        url: &str,
        policy: Option<&str>,
        method: Option<&str>,
    ) -> ControlResponse {
        let method_clean = method.unwrap_or("HEAD").trim().to_ascii_uppercase();
        if method_clean != "HEAD" && method_clean != "GET" {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("unsupported http-probe method '{method_clean}' (expected HEAD or GET)"),
            );
        }
        let parsed = match ParsedUrl::parse(url) {
            Ok(u) => u,
            Err(err) => return error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
        };

        let snap = self.state.policy_lookup.load();
        let action = match policy.map(str::trim).filter(|p| !p.is_empty()) {
            Some(explicit) => {
                if explicit.eq_ignore_ascii_case("DIRECT") {
                    RuleAction::Direct
                } else if explicit.eq_ignore_ascii_case("REJECT") {
                    RuleAction::Reject
                } else {
                    RuleAction::Policy(explicit.to_owned())
                }
            }
            None => {
                let target = parsed.to_target_addr();
                let meta = SessionMeta {
                    protocol: TransportProtocol::Tcp,
                    inbound: InboundSource::Http,
                    domain_source: matches!(target.host, TargetHost::Domain(_))
                        .then_some(DomainSource::ProxyLiteral),
                    target,
                    src_addr: None,
                    process_name: None,
                    process_pid: None,
                };
                self.state
                    .router_engine
                    .evaluate_readonly(&meta, None, self.state.dns_resolver.as_ref())
                    .await
                    .action
            }
        };

        let resolved_policy = action.to_string();
        let Some((dialer, outbound_chain, _)) = snap.resolve_with_chain(&action) else {
            return ControlResponse::HttpProbe(HttpProbeReport {
                url_redacted: redact_url_token(url),
                method: method_clean,
                resolved_policy: resolved_policy.clone(),
                outbound_chain: vec![resolved_policy.clone()],
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                ttfb_ms: None,
                total_ms: 0,
                status_code: None,
                status_line: None,
                alpn: None,
                error: Some(format!("policy '{resolved_policy}' rejected or not found")),
            });
        };

        let timeout_secs = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .general
            .test_timeout_secs
            .max(1);
        let probe_timeout = Duration::from_secs(timeout_secs.max(5));
        let outcome = self
            .state
            .fetcher
            .probe_http(url, &method_clean, dialer.as_ref(), probe_timeout)
            .await;
        ControlResponse::HttpProbe(HttpProbeReport {
            url_redacted: outcome.url_redacted,
            method: outcome.method,
            resolved_policy,
            outbound_chain,
            tcp_connect_ms: outcome.tcp_connect_ms,
            tls_handshake_ms: outcome.tls_handshake_ms,
            ttfb_ms: outcome.ttfb_ms,
            total_ms: outcome.total_ms,
            status_code: outcome.status_code,
            status_line: outcome.status_line,
            alpn: outcome.alpn,
            error: outcome.error,
        })
    }
    fn persist_active_profile_name(&self, name: &str) {
        let snapshot = {
            let mut settings = self
                .state
                .daemon_settings
                .write()
                .unwrap_or_else(|p| p.into_inner());
            settings.active_profile_name = Some(name.to_owned());
            settings.clone()
        };
        let _ = save_daemon_settings(&self.state.state_dir, &snapshot);
    }

    async fn handle_update_daemon_settings(&self, patch: DaemonSettingsPatch) -> ControlResponse {
        let new_profile_dir = if let Some(ref raw_dir) = patch.profile_dir {
            let trimmed = raw_dir.trim();
            if trimmed.is_empty() {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    "profile_dir must not be empty".to_owned(),
                );
            }
            let path = std::path::PathBuf::from(trimmed);
            if !path.is_dir() {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    format!("profile directory '{}' does not exist", path.display()),
                );
            }
            Some(path)
        } else {
            None
        };

        let mut switched_dir: Option<std::path::PathBuf> = None;
        let updated_settings = {
            let mut settings = self
                .state
                .daemon_settings
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(ref dir) = new_profile_dir {
                settings.custom_profile_dir = Some(dir.clone());
                switched_dir = Some(dir.clone());
            }
            if let Some(auto_reload) = patch.auto_reload_profile {
                settings.auto_reload_profile = auto_reload;
            }
            if patch.clear_log_level_override {
                settings.log_level_override = None;
            } else if let Some(level) = patch.log_level_override {
                settings.log_level_override = Some(level);
            }
            if let Some(raw_geoip) = patch.geoip_custom_url {
                let trimmed = raw_geoip.trim();
                settings.geoip_custom_url = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                };
            }
            if let Some(weekly) = patch.auto_update_geoip_weekly {
                settings.auto_update_geoip_weekly = weekly;
            }
            settings.clone()
        };

        if let Err(err) = save_daemon_settings(&self.state.state_dir, &updated_settings) {
            return error_resp(
                ControlErrorCode::Internal,
                format!("failed to persist daemon-settings.json: {err}"),
            );
        }

        // Apply log level change immediately without mutating any `.conf` file.
        let active_profile = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        self.state.sync_log_level(&active_profile);

        if let Some(next_dir) = switched_dir {
            let _reload_guard = self.state.reload_lock.lock().await;
            let prev_dir = self.state.current_profile_dir();
            let candidate_path = next_dir.join("Default.conf");
            let (resolved_path, resolved_name) =
                match materialize_default_profile_if_needed(&candidate_path, &next_dir, false) {
                    Ok(pair) => pair,
                    Err(err) => {
                        return error_resp(
                            ControlErrorCode::Internal,
                            format!("failed to initialize profile folder: {err}"),
                        );
                    }
                };
            let raw = match tokio::fs::read_to_string(&resolved_path).await {
                Ok(text) => text,
                Err(err) => {
                    return error_resp(
                        ControlErrorCode::Internal,
                        format!(
                            "failed to read profile '{}': {err}",
                            resolved_path.display()
                        ),
                    );
                }
            };
            *self
                .state
                .profile_dir
                .write()
                .unwrap_or_else(|p| p.into_inner()) = next_dir.clone();
            if let Err(err) = self
                .state
                .apply_profile_locked(resolved_name.clone(), resolved_path, raw)
                .await
            {
                *self
                    .state
                    .profile_dir
                    .write()
                    .unwrap_or_else(|p| p.into_inner()) = prev_dir;
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    velum_control::redact_secrets(&err.to_string()),
                );
            }
            self.persist_active_profile_name(&resolved_name);
        }

        ControlResponse::DaemonSettings(self.state.daemon_settings_view())
    }

    fn handle_create_profile(&self, name: &str) -> ControlResponse {
        let trimmed = name.trim().trim_end_matches(".conf");
        if !is_safe_profile_name(trimmed) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid profile name '{name}'"),
            );
        }
        let dest = self
            .state
            .current_profile_dir()
            .join(format!("{trimmed}.conf"));
        if dest.exists() {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("profile '{trimmed}' already exists"),
            );
        }
        if let Err(err) = atomic_write_private_file(&dest, BUILTIN_DEFAULT_PROFILE.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        self.handle_list_profiles()
    }

    fn handle_delete_profile(&self, name: &str) -> ControlResponse {
        let trimmed = name.trim().trim_end_matches(".conf");
        if !is_safe_profile_name(trimmed) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid profile name '{name}'"),
            );
        }
        let active_name = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .name
            .clone();
        if trimmed == active_name {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("cannot delete currently active profile '{trimmed}'"),
            );
        }
        let dest = self
            .state
            .current_profile_dir()
            .join(format!("{trimmed}.conf"));
        if !dest.exists() {
            return error_resp(
                ControlErrorCode::NotFound,
                format!("profile '{trimmed}' not found"),
            );
        }
        if let Err(err) = std::fs::remove_file(&dest) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        let _ = std::fs::remove_file(profile_prev_path(&dest));
        self.handle_list_profiles()
    }

    async fn handle_install_profile_from_url(
        &self,
        url: &str,
        explicit_name: Option<&str>,
        activate: bool,
    ) -> ControlResponse {
        let trimmed_url = url.trim();
        if !is_http_url(trimmed_url) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                "profile URL must use https:// (or loopback http:// in tests)".to_owned(),
            );
        }

        let profile_name = match explicit_name
            .map(str::trim)
            .map(|s| s.trim_end_matches(".conf"))
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => explicit.to_owned(),
            None => derive_profile_name_from_url(trimmed_url),
        };
        if !is_safe_profile_name(&profile_name) {
            return error_resp(
                ControlErrorCode::InvalidRequest,
                format!("invalid profile name '{profile_name}'"),
            );
        }

        let active_profile = self
            .state
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        let dialer = self.state.make_failover_fetch_dialer(active_profile);
        let raw_bytes = match self.state.fetcher.fetch(trimmed_url, None, &dialer).await {
            Ok(FetchOutcome::Ok(res)) => res.body,
            Ok(FetchOutcome::NotModified { .. }) => {
                return error_resp(
                    ControlErrorCode::Internal,
                    "unexpected 304 Not Modified response".to_owned(),
                );
            }
            Err(err) => {
                return error_resp(
                    ControlErrorCode::Internal,
                    format!("failed to download profile: {err}"),
                );
            }
        };
        let fetched_text = match String::from_utf8(raw_bytes.to_vec()) {
            Ok(text) => text,
            Err(_) => {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    "downloaded profile is not valid UTF-8 text".to_owned(),
                );
            }
        };

        let cur_profile_dir = self.state.current_profile_dir();
        let validated_text = if validate_profile_text_with_modules(
            &fetched_text,
            &cur_profile_dir,
            &self.state.state_dir,
        )
        .is_ok()
        {
            fetched_text
        } else {
            match import_surge_profile_with_raw_toml(&fetched_text, &BTreeMap::new()) {
                Ok((doc, _)) => {
                    let converted = doc.to_string();
                    if let Err(err) = validate_profile_text_with_modules(
                        &converted,
                        &cur_profile_dir,
                        &self.state.state_dir,
                    ) {
                        return error_resp(
                            ControlErrorCode::InvalidRequest,
                            velum_control::redact_secrets(&err.to_string()),
                        );
                    }
                    converted
                }
                Err(err) => {
                    return error_resp(
                        ControlErrorCode::InvalidRequest,
                        velum_control::redact_secrets(&err.to_string()),
                    );
                }
            }
        };

        let _reload_guard = self.state.reload_lock.lock().await;
        let dest = self
            .state
            .current_profile_dir()
            .join(format!("{profile_name}.conf"));
        if let Err(err) = atomic_write_private_file(&dest, validated_text.as_bytes()) {
            return error_resp(ControlErrorCode::Internal, err.to_string());
        }
        if activate {
            if let Err(err) = self
                .state
                .apply_profile_locked(profile_name.clone(), dest, validated_text)
                .await
            {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    velum_control::redact_secrets(&err.to_string()),
                );
            }
            self.persist_active_profile_name(&profile_name);
        }
        self.handle_list_profiles()
    }
}

impl ControlHandler for DaemonControlHandler {
    fn handle(&self, req: ControlRequest) -> BoxFuture<'_, ControlResponse> {
        Box::pin(async move { self.dispatch(req).await })
    }
}

fn handle_preview_surge_import(
    surge_conf: &str,
    bauta_tomls: &BTreeMap<String, String>,
    detached_files: &BTreeMap<String, String>,
) -> ControlResponse {
    if detached_files.is_empty() {
        match import_surge_profile_with_raw_toml(surge_conf, bauta_tomls) {
            Ok((doc, report)) => ControlResponse::SurgeImportPreview(SurgeImportPreview {
                converted_conf: doc.to_string(),
                report,
                converted_detached_files: BTreeMap::new(),
            }),
            Err(err) => error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
        }
    } else {
        for filename in detached_files.keys() {
            if !is_safe_detached_filename(filename) {
                return error_resp(
                    ControlErrorCode::InvalidRequest,
                    format!("invalid detached config filename '{filename}'"),
                );
            }
        }
        match import_surge_detached_bundle(surge_conf, detached_files, bauta_tomls) {
            Ok((doc, converted_detached_files, report)) => {
                ControlResponse::SurgeImportPreview(SurgeImportPreview {
                    converted_conf: doc.to_string(),
                    report,
                    converted_detached_files,
                })
            }
            Err(err) => error_resp(ControlErrorCode::InvalidRequest, err.to_string()),
        }
    }
}

struct OverviewTelemetryCopy {
    system_proxy_enabled: bool,
    enhanced_mode_enabled: bool,
    lockdown_state: LockdownState,
    utun_interface: Option<String>,
    utun_mtu: Option<u16>,
    pf_anchor_active: bool,
    tier1_dns_rtt_ms: Option<u64>,
    tier2_dns_rtt_ms: Option<u64>,
    bound_http_listen: Option<SocketAddr>,
    bound_socks5_listen: Option<SocketAddr>,
    last_reload_error: Option<String>,
}

impl crate::engine::RuntimeTelemetry {
    fn clone_overview_fields(&self) -> OverviewTelemetryCopy {
        OverviewTelemetryCopy {
            system_proxy_enabled: self.system_proxy_enabled,
            enhanced_mode_enabled: self.enhanced_mode_enabled,
            lockdown_state: self.lockdown_state,
            utun_interface: self.utun_interface.clone(),
            utun_mtu: self.utun_mtu,
            pf_anchor_active: self.pf_anchor_active,
            tier1_dns_rtt_ms: self.tier1_dns_rtt_ms,
            tier2_dns_rtt_ms: self.tier2_dns_rtt_ms,
            bound_http_listen: self.bound_http_listen,
            bound_socks5_listen: self.bound_socks5_listen,
            last_reload_error: self.last_reload_error.clone(),
        }
    }
}

fn profile_prev_path(profile_path: &Path) -> std::path::PathBuf {
    let mut os = profile_path.as_os_str().to_os_string();
    os.push(".prev");
    std::path::PathBuf::from(os)
}

fn backup_profile_prev(profile_path: &Path) -> Result<(), String> {
    match std::fs::read(profile_path) {
        Ok(bytes) => {
            let prev = profile_prev_path(profile_path);
            atomic_write_private_file(&prev, &bytes).map_err(|err| err.to_string())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to read '{}' for rollback backup: {err}",
            profile_path.display()
        )),
    }
}

fn flow_to_connection_snapshot(
    flow: FlowSnapshot,
    geo_asn: &dyn GeoAsnLookup,
    geo_cache: &mut HashMap<IpAddr, GeoAsnMemo>,
) -> ConnectionSnapshot {
    let target_ip = match flow.target.host {
        TargetHost::Ip(ip) => Some(ip),
        TargetHost::Domain(_) => None,
    };
    let resolved_ip = flow
        .dst_ip
        .or(target_ip)
        .filter(|ip| !velum_dns_fakeip::is_fake_ip(*ip))
        .map(canonicalize_ip);
    let (dst_ip, dst_country, dst_asn, dst_as_org) = match resolved_ip {
        Some(ip) => {
            let (country, asn, as_org) = geo_cache
                .entry(ip)
                .or_insert_with(|| {
                    (
                        geo_asn.lookup_country(ip),
                        geo_asn.lookup_asn(ip),
                        geo_asn.lookup_asn_org(ip),
                    )
                })
                .clone();
            (Some(ip.to_string()), country, asn, as_org)
        }
        None => (None, None, None, None),
    };

    ConnectionSnapshot {
        flow_id: flow.flow_id,
        active: flow.active,
        protocol: flow.protocol,
        inbound: flow.inbound,
        src_addr: flow.src_addr.map(|a| a.to_string()),
        process_pid: flow.process_pid,
        process_name: flow.process_name.map(|s| s.to_string()),
        process_path: flow.process_path.map(|s| s.to_string()),
        target_host: format_target_host(&flow.target.host),
        target_port: flow.target.port,
        domain_source: flow.domain_source,
        rule_action: flow.rule_action,
        rule_summary: flow.rule_summary.to_string(),
        rule_index: flow.rule_index,
        rule_line: flow.rule_line,
        rule_set_name: flow.rule_set_name.map(|s| s.to_string()),
        rule_set_line: flow.rule_set_line,
        eval_micros: flow.eval_micros,
        outbound_chain: flow.outbound_chain,
        handshake_ms: flow.handshake_ms,
        rtt_ms: flow.handshake_ms,
        tx_bytes: flow.tx_bytes,
        rx_bytes: flow.rx_bytes,
        started_unix_ms: flow.started_unix_ms,
        closed_unix_ms: flow.closed_unix_ms,
        dst_ip,
        dst_country,
        dst_asn,
        dst_as_org,
        dns_resolve_ms: flow.dns_resolve_ms,
        first_byte_ms: flow.first_byte_ms,
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match TargetHost::from_ip(ip) {
        TargetHost::Ip(canon) => canon,
        TargetHost::Domain(_) => ip,
    }
}

fn map_stun_nat_class(class: StunNatClass) -> StunNatType {
    match class {
        StunNatClass::OpenInternet => StunNatType::OpenInternet,
        StunNatClass::FullCone => StunNatType::FullCone,
        StunNatClass::RestrictedCone => StunNatType::RestrictedCone,
        StunNatClass::PortRestrictedCone => StunNatType::PortRestrictedCone,
        StunNatClass::Symmetric => StunNatType::Symmetric,
        StunNatClass::UdpReachableConeOrUnknown => StunNatType::UdpReachableConeOrUnknown,
        StunNatClass::UdpBlocked => StunNatType::UdpBlocked,
    }
}

fn parse_egress_trace(body: &str) -> (Option<IpAddr>, Option<String>, Option<String>) {
    let mut ip: Option<IpAddr> = None;
    let mut colo: Option<String> = None;
    let mut loc: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("ip") {
            if let Ok(parsed) = val.parse::<IpAddr>() {
                ip = Some(parsed);
            }
        } else if key.eq_ignore_ascii_case("colo") {
            colo = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("loc") {
            loc = Some(val.to_owned());
        }
    }
    if ip.is_none()
        && let Ok(bare) = body.trim().parse::<IpAddr>()
    {
        ip = Some(bare);
    }
    (ip, colo, loc)
}

fn parse_stun_server_target(raw: &str) -> Result<TargetAddr, String> {
    const DEFAULT_STUN_PORT: u16 = 3478;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("STUN server must not be empty".to_owned());
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err("STUN server port must be 1..=65535".to_owned());
        }
        return Ok(TargetAddr::from_socket_addr(sa));
    }
    if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(TargetAddr::from_socket_addr(SocketAddr::new(
            ip,
            DEFAULT_STUN_PORT,
        )));
    }
    if let Some((host_raw, port_raw)) = trimmed.rsplit_once(':')
        && !host_raw.contains(':')
    {
        let host = host_raw.trim();
        let port = port_raw
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("invalid STUN server port in '{trimmed}'"))?;
        if host.is_empty() || port == 0 {
            return Err(format!("invalid STUN server '{trimmed}'"));
        }
        return Ok(TargetAddr::from_domain(host.to_ascii_lowercase(), port));
    }
    if trimmed.contains([':', '[', ']', ' ']) {
        return Err(format!("invalid STUN server '{trimmed}'"));
    }
    Ok(TargetAddr::from_domain(
        trimmed.to_ascii_lowercase(),
        DEFAULT_STUN_PORT,
    ))
}

/// Walks nested `[Proxy Group]` selections up to depth 16 (cycle-guarded) to resolve the leaf
/// member's `(tcp_rtt_ms, udp_rtt_ms, ewma_score_ms, in_cooldown, last_probe_failed)` telemetry.
fn resolve_nested_group_telemetry(
    start_group: &str,
    groups: &[ProxyGroupCard],
    group_idx: &HashMap<String, usize>,
) -> Option<ResolvedGroupTelemetry> {
    let mut cur_name = start_group;
    let mut visited: HashSet<&str> = HashSet::new();
    for _ in 0..16 {
        if !visited.insert(cur_name) {
            return None;
        }
        let &idx = group_idx.get(cur_name)?;
        let grp = &groups[idx];
        let sel_name = grp.selected.as_deref()?;
        let sel_member = grp.members.iter().find(|m| m.name == sel_name)?;
        if group_idx.contains_key(sel_name) {
            cur_name = sel_name;
        } else {
            return Some((
                sel_member.tcp_rtt_ms,
                sel_member.udp_rtt_ms,
                sel_member.ewma_score_ms,
                sel_member.in_cooldown,
                sel_member.last_probe_failed,
            ));
        }
    }
    None
}

fn format_target_host(host: &TargetHost) -> String {
    match host {
        TargetHost::Ip(ip) => ip.to_string(),
        TargetHost::Domain(domain) => domain.to_string(),
    }
}

fn f64_ms_to_u64(val: f64) -> Option<u64> {
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let rounded = val.round();
    // Safe integer formatting parse avoids `as` narrowing (`clippy::as_conversions = deny`).
    format!("{rounded:.0}").parse::<u64>().ok()
}

fn derive_profile_name_from_url(url: &str) -> String {
    let last_segment = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim_end_matches(".conf")
        .trim();
    let sanitized: String = last_segment
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = sanitized.trim_matches(|c| c == '.' || c == '-');
    if cleaned.is_empty() || !is_safe_profile_name(cleaned) {
        "imported".to_owned()
    } else {
        cleaned.chars().take(64).collect()
    }
}

fn is_safe_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && Path::new(name).components().count() == 1
}

/// Validates a detached `.dconf` filename strictly against path traversal and unsafe characters
/// (`V011`).
fn is_safe_detached_filename(name: &str) -> bool {
    name.len() >= 7
        && name.len() <= 128
        && name.ends_with(".dconf")
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Resolves `filename` inside `profile_dir`, rejecting path traversal, non-`.dconf` names,
/// symlinks, and canonical paths escaping `profile_dir` (`V011`).
fn resolve_safe_detached_path(
    profile_dir: &Path,
    filename: &str,
) -> Result<std::path::PathBuf, (ControlErrorCode, String)> {
    if !is_safe_detached_filename(filename) {
        return Err((
            ControlErrorCode::InvalidRequest,
            format!("invalid detached config filename '{filename}'"),
        ));
    }
    let candidate = profile_dir.join(filename);
    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err((
                    ControlErrorCode::InvalidRequest,
                    format!("detached config '{filename}' cannot be a symlink"),
                ));
            }
            if !meta.file_type().is_file() {
                return Err((
                    ControlErrorCode::InvalidRequest,
                    format!("detached config '{filename}' is not a regular file"),
                ));
            }
            let canon_dir = std::fs::canonicalize(profile_dir).map_err(|err| {
                (
                    ControlErrorCode::Internal,
                    format!("failed to canonicalize profile directory: {err}"),
                )
            })?;
            let canon_file = std::fs::canonicalize(&candidate).map_err(|err| {
                (
                    ControlErrorCode::Internal,
                    format!("failed to canonicalize detached config '{filename}': {err}"),
                )
            })?;
            if !canon_file.starts_with(&canon_dir) {
                return Err((
                    ControlErrorCode::InvalidRequest,
                    format!("detached config '{filename}' escapes profile directory"),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err((
                ControlErrorCode::Internal,
                format!("failed to inspect detached config '{filename}': {err}"),
            ));
        }
    }
    Ok(candidate)
}

/// Reads 16 cryptographically secure random bytes from `/dev/urandom` without `unsafe`.
pub(crate) fn csprng_16_bytes() -> std::io::Result<[u8; 16]> {
    let mut file = std::fs::File::open("/dev/urandom")?;
    let mut buf = [0u8; 16];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn error_resp(code: ControlErrorCode, message: String) -> ControlResponse {
    ControlResponse::Error { code, message }
}

fn format_lockdown_state(state: LockdownState) -> String {
    match state {
        LockdownState::Disarmed => "disarmed".to_owned(),
        LockdownState::ArmedLockdown => "armed_lockdown".to_owned(),
        LockdownState::LockdownHold => "lockdown_hold".to_owned(),
        LockdownState::ArmedFailOpen => "armed_fail_open".to_owned(),
        LockdownState::CaptivePortalBypass { remaining_secs } => {
            format!("captive_portal_bypass ({remaining_secs}s)")
        }
    }
}

fn is_builtin_policy_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT")
        || name.eq_ignore_ascii_case("REJECT")
        || name.eq_ignore_ascii_case("REJECT-TINYGIF")
        || name.eq_ignore_ascii_case("REJECT-DROP")
}

fn rule_expr_uses_geo_or_asn(expr: &RuleExpr) -> bool {
    match expr {
        RuleExpr::Leaf { kind, .. } => matches!(kind, RuleKind::GeoIp | RuleKind::IpAsn),
        RuleExpr::And(items) | RuleExpr::Or(items) => items.iter().any(rule_expr_uses_geo_or_asn),
        RuleExpr::Not(inner) => rule_expr_uses_geo_or_asn(inner),
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `tracing_subscriber::Layer` capturing daemon log events directly into
/// [`velum_control::RedactedLogBuffer`] with automatic secret scrubbing (V001).
pub struct RedactedLogLayer {
    buffer: Arc<velum_control::RedactedLogBuffer>,
}

impl RedactedLogLayer {
    /// Creates a new tracing layer writing into `buffer`.
    #[must_use]
    pub fn new(buffer: Arc<velum_control::RedactedLogBuffer>) -> Self {
        Self { buffer }
    }
}

struct MessageVisitor {
    message: String,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            if self.message.is_empty() {
                self.message = format!("{value:?}");
            } else {
                self.message = format!("{value:?} {}", self.message);
            }
        } else {
            if !self.message.is_empty() {
                self.message.push(' ');
            }
            self.message
                .push_str(&format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            if self.message.is_empty() {
                self.message = value.to_owned();
            } else {
                self.message = format!("{value} {}", self.message);
            }
        } else {
            if !self.message.is_empty() {
                self.message.push(' ');
            }
            self.message.push_str(&format!("{}={value}", field.name()));
        }
    }
}

impl<S> tracing_subscriber::Layer<S> for RedactedLogLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let meta = event.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => LogLevel::Error,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::TRACE => LogLevel::Trace,
        };
        let mut visitor = MessageVisitor {
            message: String::new(),
        };
        event.record(&mut visitor);
        let _ = self
            .buffer
            .push(level, meta.target().to_owned(), &visitor.message);
    }
}

/// Ensures unused-import cleanliness for `VelumProfile` re-use.
#[allow(dead_code)]
fn _assert_profile_view_uses_profile(p: &VelumProfile) -> ProfileView {
    ProfileView::from_profile(p)
}
