//! Deadlock-free failover resource fetching, two-stage conditional refresh of remote
//! `policy-path`, `RULE-SET`, `DOMAIN-SET`, `.sgmodule`, and GeoIP `Country.mmdb` payloads, and
//! bottom-up topological `Smart` policy group calibration (V001).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tracing::{debug, warn};
use velum_config_surge::{ProxyConfig, ProxyGroupKind, VelumProfile, expand_inline_group_members};
use velum_control::{ExternalResourceKind, ExternalResourceStatus};
use velum_core_types::{
    BoxFuture, DialError, DomainSource, InboundSource, OutboundDialer, ProxyDatagram, ProxyStream,
    SessionMeta, TargetAddr, TargetHost, TransportProtocol,
};
use velum_policy_group::ProbeTarget;
use velum_rule_engine::{Phase1Result, RouterEngine, RuleAction};

use crate::modules::{load_module_registry, now_unix_secs, refresh_remote_modules};
use crate::resources::{
    DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS, collect_resource_descriptors,
    download_and_install_geoip_mmdb, is_geoip_resource_name, is_http_url, map_subscription_usage,
    refresh_remote_resources_matching_detailed,
};
use crate::settings::{
    GEOIP_WEEKLY_REFRESH_MS, effective_geoip_url, geoip_mmdb_path, now_unix_ms,
    save_daemon_settings,
};

use super::topology::{SwappablePolicyLookup, pick_tier2_dns_policy};
use super::{DEFAULT_PROBE_HTTP_URL, DaemonState};

/// Failover [`OutboundDialer`] for fetching remote `policy-path`, `RULE-SET`, `DOMAIN-SET`, MMDB,
/// and `.sgmodule` URLs without cold-cache bootstrap deadlocks (V001).
///
/// Evaluates `router_engine.evaluate_phase1` for the resource URL's host first; tries the matched
/// policy when not `REJECT`; on `DialError` (for example an empty unpopulated carrier group like
/// `RelayHK`), automatically falls back to `DIRECT`, and finally to the first static unchained
/// leaf proxy in `profile.proxies`.
pub(crate) struct FailoverFetchDialer {
    router_engine: Arc<RouterEngine>,
    policy_lookup: Arc<SwappablePolicyLookup>,
    profile: Arc<VelumProfile>,
}

impl FailoverFetchDialer {
    fn first_static_unchained_leaf(&self) -> Option<String> {
        self.profile.proxies.iter().find_map(|p| match &p.config {
            ProxyConfig::BuiltIn(_) => None,
            ProxyConfig::Bauta(b) if b.underlying_proxy.is_none() => Some(p.name.clone()),
            ProxyConfig::Masque(m) if m.underlying_proxy.is_none() => Some(p.name.clone()),
            ProxyConfig::Shadowsocks(s) if s.underlying_proxy.is_none() => Some(p.name.clone()),
            _ => None,
        })
    }
}

impl OutboundDialer for FailoverFetchDialer {
    fn name(&self) -> &str {
        "failover-fetch"
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let meta = SessionMeta {
                protocol: TransportProtocol::Tcp,
                inbound: InboundSource::Http,
                target: target.clone(),
                domain_source: matches!(target.host, TargetHost::Domain(_))
                    .then_some(DomainSource::ProxyLiteral),
                src_addr: None,
                process_name: None,
                process_pid: None,
            };

            let snap = self.policy_lookup.load();
            let mut tried_direct = false;
            let mut tried_policies: HashSet<String> = HashSet::new();
            let mut last_err: Option<DialError> = None;
            // Per-candidate connect ceiling sized above `SmartGroup`'s 4 s per-member pre-connect
            // timeout so unprobed smart failover across dead candidates completes before outer
            // failover fires (V001).
            const CANDIDATE_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

            let primary_action = match self.router_engine.evaluate_phase1(&meta, None) {
                Phase1Result::Decided(decision) => Some(decision.action),
                Phase1Result::NeedsTier2Dns { .. } => {
                    pick_tier2_dns_policy(&self.profile).map(RuleAction::Policy)
                }
            };

            if let Some(action) = primary_action
                && !matches!(action, RuleAction::Reject)
                && let Some((dialer, _, _)) = snap.resolve_with_chain(&action)
            {
                match &action {
                    RuleAction::Direct => tried_direct = true,
                    RuleAction::Policy(p) => {
                        tried_policies.insert(p.clone());
                    }
                    RuleAction::Reject => {}
                }
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    dialer.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            policy = %action,
                            target = %target,
                            error = %err,
                            "resource fetch via primary policy failed; attempting failover"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            policy = %action,
                            target = %target,
                            "resource fetch via primary policy timed out; attempting failover"
                        );
                        last_err = Some(DialError::PreConnect(
                            "primary resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            // Try the profile's primary proxy group (for example `Proxy` / `🍃 Proxy` / `SMART`)
            // when the matched rule or `FINAL` resolved to `DIRECT` and failed on a blocked CDN.
            if let Some(proxy_group_name) = pick_tier2_dns_policy(&self.profile)
                && tried_policies.insert(proxy_group_name.clone())
                && let Some(group_dialer) = snap.registry.get(&proxy_group_name)
            {
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    group_dialer.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            policy = %proxy_group_name,
                            target = %target,
                            error = %err,
                            "resource fetch proxy-group failover failed"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            policy = %proxy_group_name,
                            target = %target,
                            "resource fetch proxy-group failover timed out"
                        );
                        last_err = Some(DialError::PreConnect(
                            "proxy-group resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            if !tried_direct && let Some(direct) = snap.registry.get("DIRECT") {
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    direct.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            target = %target,
                            error = %err,
                            "resource fetch DIRECT failover failed"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            target = %target,
                            "resource fetch DIRECT failover timed out"
                        );
                        last_err = Some(DialError::PreConnect(
                            "DIRECT resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            if let Some(leaf_name) = self.first_static_unchained_leaf()
                && let Some(leaf_dialer) = snap.registry.get(&leaf_name)
            {
                match tokio::time::timeout(
                    CANDIDATE_CONNECT_TIMEOUT,
                    leaf_dialer.dial_tcp(target, early),
                )
                .await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(err)) => {
                        debug!(
                            leaf = %leaf_name,
                            target = %target,
                            error = %err,
                            "resource fetch static leaf failover failed"
                        );
                        last_err = Some(err);
                    }
                    Err(_) => {
                        debug!(
                            leaf = %leaf_name,
                            target = %target,
                            "resource fetch static leaf failover timed out"
                        );
                        last_err = Some(DialError::PreConnect(
                            "static leaf resource fetch dial timed out".into(),
                        ));
                    }
                }
            }

            Err(last_err.unwrap_or_else(|| {
                DialError::PreConnect("no outbound available for external resource fetch".into())
            }))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            let snap = self.policy_lookup.load();
            let direct = snap.registry.get("DIRECT").ok_or_else(|| {
                DialError::PreConnect("no DIRECT outbound available for UDP".into())
            })?;
            direct.dial_udp(target).await
        })
    }
}

impl DaemonState {
    /// Downloads, validates, and atomically installs the effective GeoIP `Country.mmdb` into
    /// `<state_dir>/Country.mmdb`, persists `geoip_last_updated_unix_ms`, and reloads the active
    /// profile's `GeoAsnLookup` snapshot.
    pub(crate) async fn refresh_geoip_database(self: &Arc<Self>) -> Result<()> {
        let (settings, profile) = {
            let s = self
                .daemon_settings
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let p = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .profile
                .clone();
            (s, p)
        };
        let url = effective_geoip_url(&settings, &profile);
        let dialer = self.make_failover_fetch_dialer(profile);
        let updated_ms =
            download_and_install_geoip_mmdb(&url, &self.state_dir, &self.fetcher, &dialer).await?;
        {
            let mut guard = self
                .daemon_settings
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.geoip_last_updated_unix_ms = Some(updated_ms);
            let snapshot = guard.clone();
            drop(guard);
            let _ = save_daemon_settings(&self.state_dir, &snapshot);
        }
        let (cur_name, cur_path, cur_raw) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.name.clone(),
                guard.path.clone(),
                guard.raw_text.clone(),
            )
        };
        let _ = self.apply_profile(cur_name, cur_path, cur_raw).await?;
        Ok(())
    }

    /// Returns `true` when automatic weekly GeoIP refresh is enabled and due.
    pub(crate) fn is_weekly_geoip_due(&self) -> bool {
        let settings = self
            .daemon_settings
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if !settings.auto_update_geoip_weekly {
            return false;
        }
        let profile = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        let url = effective_geoip_url(&settings, &profile);
        if !is_http_url(&url) {
            return false;
        }
        let now = now_unix_ms();
        match settings.geoip_last_updated_unix_ms {
            None => !geoip_mmdb_path(&self.state_dir).is_file(),
            Some(last) => now.saturating_sub(last) >= GEOIP_WEEKLY_REFRESH_MS,
        }
    }

    /// Builds a deadlock-free [`FailoverFetchDialer`] evaluating routing rules first, falling back
    /// to `DIRECT`, and finally to the first static unchained leaf proxy on cold-cache bootstrap.
    pub(crate) fn make_failover_fetch_dialer(
        &self,
        profile: Arc<VelumProfile>,
    ) -> FailoverFetchDialer {
        FailoverFetchDialer {
            router_engine: Arc::clone(&self.router_engine),
            policy_lookup: Arc::clone(&self.policy_lookup),
            profile,
        }
    }

    /// Refreshes remote external resources and remote `.sgmodule` files in two stages:
    /// `PolicyPath` subscriptions first (with immediate hot reload when updated so subscription
    /// carrier groups like `RelayHK` become populated), then remaining `RuleSet`/`DomainSet`/MMDB
    /// and remote `.sgmodule` files (hot-reloading when any updated) (V001).
    pub(crate) async fn refresh_external_resources(
        self: &Arc<Self>,
        name: Option<&str>,
    ) -> Result<Vec<ExternalResourceStatus>> {
        if let Some(target) = name
            && is_geoip_resource_name(target)
        {
            self.refresh_geoip_database().await?;
            let statuses = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .external_resources
                .clone();
            return Ok(statuses);
        }
        let _ = self.refresh_external_resources_staged(name, false).await?;
        let statuses = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .external_resources
            .clone();
        Ok(statuses)
    }

    /// Two-stage conditional refresh used by both explicit `RefreshExternalResources` and
    /// cold-cache / periodic background refresh (`only_due == true` skips fresh cached resources).
    /// Serialized under `refresh_lock` and re-reads current active profile state before each
    /// reload so concurrent profile edits or switches are never clobbered. Returns the total count
    /// of resources updated on disk.
    pub(crate) async fn refresh_external_resources_staged(
        self: &Arc<Self>,
        name: Option<&str>,
        only_due: bool,
    ) -> Result<usize> {
        self.refresh_external_resources_staged_inner(name, only_due, false)
            .await
    }

    pub(super) async fn refresh_external_resources_staged_inner(
        self: &Arc<Self>,
        name: Option<&str>,
        only_due: bool,
        probe_smart_before_stage2: bool,
    ) -> Result<usize> {
        let _refresh_guard = self.refresh_lock.lock().await;
        let (profile, ext_statuses) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.profile.clone(), guard.external_resources.clone())
        };
        let now = now_unix_secs();
        let fetched_by_name: HashMap<(ExternalResourceKind, String), Option<u64>> = ext_statuses
            .iter()
            .map(|s| ((s.kind, s.name.clone()), s.fetched_unix_secs))
            .collect();
        let is_due = |kind: ExternalResourceKind, res_name: &str, interval: Option<u64>| -> bool {
            if !only_due {
                return true;
            }
            let max_age = interval
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS);
            match fetched_by_name
                .get(&(kind, res_name.to_owned()))
                .copied()
                .flatten()
            {
                None => true,
                Some(ts) => now.saturating_sub(ts) >= max_age,
            }
        };

        let mut total_updated = 0usize;
        let mut all_errors = Vec::new();

        // Stage 1: Fetch `PolicyPath` subscriptions first via failover dialer and hot-reload
        // immediately when updated so carrier/exit subscription groups become usable before
        // fetching RuleSets, DomainSets, MMDB, or remote modules.
        let stage1_dialer = self.make_failover_fetch_dialer(profile.clone());
        let (pp_updated, pp_not_modified, pp_errors) = refresh_remote_resources_matching_detailed(
            &profile,
            name,
            |desc| {
                desc.kind == ExternalResourceKind::PolicyPath
                    && is_due(desc.kind, &desc.name, desc.update_interval_secs)
            },
            &self.cache,
            &self.fetcher,
            &stage1_dialer,
        )
        .await;
        total_updated += pp_updated;
        all_errors.extend(pp_errors);

        if pp_updated > 0 {
            let (cur_name, cur_path, cur_raw) = {
                let guard = self
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                (
                    guard.name.clone(),
                    guard.path.clone(),
                    guard.raw_text.clone(),
                )
            };
            let _ = self.apply_profile(cur_name, cur_path, cur_raw).await?;
        } else if !pp_not_modified.is_empty() {
            self.apply_not_modified_resource_meta(&pp_not_modified);
        }

        // Calibrate `Smart` groups in bottom-up topological order (`RelayHK` carrier before parent
        // `SMART`) whenever startup bootstrap runs or newly fetched `policy-path` nodes arrived so
        // Stage 2 `RuleSet`/`DomainSet` fetches never stall on unprobed dead static candidates.
        let post_stage1_profile = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        if (probe_smart_before_stage2 || pp_updated > 0)
            && has_probable_smart_groups(&post_stage1_profile)
        {
            self.probe_all_smart_groups_topo().await;
        }

        // Stage 2: Refresh remaining external resources (`RuleSet`, `DomainSet`, `GeoIpMmdb`) and
        // any remote `.sgmodule` files using the freshly reloaded routing/policy state.
        let updated_profile = post_stage1_profile;
        let stage2_dialer = self.make_failover_fetch_dialer(updated_profile.clone());
        let (rest_updated, rest_not_modified, rest_errors) =
            refresh_remote_resources_matching_detailed(
                &updated_profile,
                name,
                |desc| {
                    desc.kind != ExternalResourceKind::PolicyPath
                        && is_due(desc.kind, &desc.name, desc.update_interval_secs)
                },
                &self.cache,
                &self.fetcher,
                &stage2_dialer,
            )
            .await;
        total_updated += rest_updated;
        all_errors.extend(rest_errors);

        let should_refresh_modules = !only_due
            || has_due_remote_module(&self.state_dir, now, DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS);
        let cur_profile_dir = self.current_profile_dir();
        let mod_updated = if should_refresh_modules {
            let (m_upd, m_errs) = refresh_remote_modules(
                &cur_profile_dir,
                &self.state_dir,
                name,
                &self.module_lock,
                &self.cache,
                &self.fetcher,
                &stage2_dialer,
            )
            .await;
            all_errors.extend(m_errs);
            m_upd
        } else {
            0
        };
        total_updated += mod_updated;

        if rest_updated > 0 || mod_updated > 0 {
            let (cur_name, cur_path, cur_raw) = {
                let guard = self
                    .active_profile
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                (
                    guard.name.clone(),
                    guard.path.clone(),
                    guard.raw_text.clone(),
                )
            };
            let _ = self.apply_profile(cur_name, cur_path, cur_raw).await?;
        } else if !rest_not_modified.is_empty() {
            self.apply_not_modified_resource_meta(&rest_not_modified);
        }

        if !all_errors.is_empty() {
            warn!(errors = ?all_errors, "some external resources failed to refresh");
        }
        Ok(total_updated)
    }

    /// Synchronizes refreshed `ETag`, `fetched_unix_secs`, and `Subscription-Userinfo` metadata
    /// onto `active_profile.external_resources` after a `304 Not Modified` revalidation without
    /// rebuilding the full routing/outbound graph (V009).
    fn apply_not_modified_resource_meta(
        &self,
        not_modified: &HashMap<String, velum_fetch::CachedResourceMeta>,
    ) {
        let mut active = self
            .active_profile
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let descriptors = collect_resource_descriptors(&active.profile);
        let url_by_key: HashMap<(ExternalResourceKind, String), String> = descriptors
            .into_iter()
            .map(|d| ((d.kind, d.name), d.url))
            .collect();
        for status in &mut active.external_resources {
            if let Some(url) = url_by_key.get(&(status.kind, status.name.clone()))
                && let Some(meta) = not_modified.get(url)
            {
                status.fetched_unix_secs = Some(meta.fetched_unix_secs);
                status.etag.clone_from(&meta.etag);
                status.subscription_usage = meta.subscription_userinfo.map(map_subscription_usage);
            }
        }
    }

    /// Probes all `Smart` policy groups concurrently in bottom-up topological order (leaf/carrier
    /// `Smart` groups before parent `Smart` groups) so parent groups inherit calibrated carriers.
    pub(crate) async fn probe_all_smart_groups_topo(&self) {
        let (profile, default_url, probe_timeout) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let url = guard
                .profile
                .general
                .proxy_test_url
                .clone()
                .unwrap_or_else(|| DEFAULT_PROBE_HTTP_URL.to_owned());
            let timeout = Duration::from_secs(guard.profile.general.test_timeout_secs.max(1));
            (guard.profile.clone(), url, timeout)
        };

        let ordered_smart_groups = smart_groups_in_topo_order(&profile);
        let snap = self.policy_lookup.load();
        for group_name in ordered_smart_groups {
            let target = snap
                .registry
                .default_probe_target(&group_name)
                .unwrap_or_else(|| ProbeTarget::TcpHttp {
                    url: default_url.clone(),
                });
            let is_udp = matches!(target, ProbeTarget::UdpDns { .. });
            match snap
                .registry
                .probe_group(&group_name, &target, probe_timeout)
                .await
            {
                Ok(report) => {
                    let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                    for item in report.results {
                        let name = item.member.to_string();
                        if let Some(ms) = item.rtt_ms
                            && item.error.is_none()
                        {
                            if is_udp {
                                tel.proxy_udp_rtt.insert(name.clone(), ms);
                                tel.proxy_udp_probe_failed.remove(&name);
                            } else {
                                tel.proxy_tcp_rtt.insert(name.clone(), ms);
                                tel.proxy_tcp_probe_failed.remove(&name);
                            }
                        } else if is_udp {
                            tel.proxy_udp_rtt.remove(&name);
                            tel.proxy_udp_probe_failed.insert(name);
                        } else {
                            tel.proxy_tcp_rtt.remove(&name);
                            tel.proxy_tcp_probe_failed.insert(name);
                        }
                    }
                }
                Err(err) => {
                    debug!(group = %group_name, error = %err, "background smart group probe skipped");
                }
            }
        }
    }

    /// Returns `true` when any configured HTTP(S) external resource or remote `.sgmodule` is
    /// missing from disk cache or past its refresh interval (`43_200 s` default).
    pub(crate) fn has_due_remote_resources(&self) -> bool {
        let now = now_unix_secs();
        let (profile, statuses) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (guard.profile.clone(), guard.external_resources.clone())
        };
        let fetched_by_name: HashMap<(ExternalResourceKind, String), Option<u64>> = statuses
            .iter()
            .map(|s| ((s.kind, s.name.clone()), s.fetched_unix_secs))
            .collect();
        for desc in collect_resource_descriptors(&profile) {
            if !is_http_url(&desc.url) {
                continue;
            }
            let max_age = desc
                .update_interval_secs
                .filter(|&v| v > 0)
                .unwrap_or(DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS);
            let fetched = fetched_by_name
                .get(&(desc.kind, desc.name))
                .copied()
                .flatten();
            if fetched.is_none_or(|ts| now.saturating_sub(ts) >= max_age) {
                return true;
            }
        }
        has_due_remote_module(&self.state_dir, now, DEFAULT_RESOURCE_UPDATE_INTERVAL_SECS)
    }
}

/// Computes bottom-up topological order of all `Smart` policy groups across both direct group
/// membership (`members`, `include-other-group`) and proxy `underlying-proxy` carrier edges so
/// carrier `Smart` groups (such as `RelayHK`) are probed before parent `Smart` groups (`SMART`).
pub(crate) fn smart_groups_in_topo_order(profile: &VelumProfile) -> Vec<String> {
    let proxy_underlying: HashMap<&str, &str> = profile
        .proxies
        .iter()
        .filter_map(|p| {
            velum_config_surge::proxy_underlying_name(&p.config).map(|up| (p.name.as_str(), up))
        })
        .collect();
    let group_map: HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)> = profile
        .proxy_groups
        .iter()
        .map(|g| {
            (
                g.name.as_str(),
                (g, expand_inline_group_members(g, &profile.proxies)),
            )
        })
        .collect();

    let mut visited: HashSet<String> = HashSet::new();
    let mut order: Vec<String> = Vec::new();

    fn dfs(
        name: &str,
        proxy_underlying: &HashMap<&str, &str>,
        group_map: &HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)>,
        visited: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) {
        if !visited.insert(name.to_owned()) {
            return;
        }
        if let Some((grp, members)) = group_map.get(name) {
            for dep in members.iter().chain(grp.include_other_groups.iter()) {
                if group_map.contains_key(dep.as_str()) {
                    dfs(dep, proxy_underlying, group_map, visited, order);
                } else if let Some(&carrier) = proxy_underlying.get(dep.as_str()) {
                    dfs(carrier, proxy_underlying, group_map, visited, order);
                }
            }
            if grp.kind == ProxyGroupKind::Smart {
                order.push(grp.name.clone());
            }
        } else if let Some(&carrier) = proxy_underlying.get(name) {
            dfs(carrier, proxy_underlying, group_map, visited, order);
        }
    }

    for grp in &profile.proxy_groups {
        dfs(
            &grp.name,
            &proxy_underlying,
            &group_map,
            &mut visited,
            &mut order,
        );
    }
    order
}

pub(super) fn has_probable_smart_groups(profile: &VelumProfile) -> bool {
    let proxy_map: HashMap<&str, &ProxyConfig> = profile
        .proxies
        .iter()
        .map(|p| (p.name.as_str(), &p.config))
        .collect();
    for grp in &profile.proxy_groups {
        if grp.kind != ProxyGroupKind::Smart {
            continue;
        }
        if !grp.policy_paths.is_empty() {
            return true;
        }
        for member in expand_inline_group_members(grp, &profile.proxies) {
            if member.eq_ignore_ascii_case("DIRECT")
                || member.eq_ignore_ascii_case("REJECT")
                || member.eq_ignore_ascii_case("REJECT-TINYGIF")
                || member.eq_ignore_ascii_case("REJECT-DROP")
            {
                continue;
            }
            if let Some(cfg) = proxy_map.get(member.as_str()) {
                if !matches!(cfg, ProxyConfig::BuiltIn(_)) {
                    return true;
                }
            } else {
                // Nested policy group member.
                return true;
            }
        }
    }
    false
}

fn has_due_remote_module(state_dir: &Path, now: u64, interval_secs: u64) -> bool {
    let registry = load_module_registry(state_dir);
    for rec in registry.modules {
        if let Some(url) = rec.source_url
            && is_http_url(&url)
            && rec
                .updated_unix_secs
                .is_none_or(|ts| now.saturating_sub(ts) >= interval_secs)
        {
            return true;
        }
    }
    false
}
