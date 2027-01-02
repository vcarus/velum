//! Privileged `velum-helper` coordination (Enhanced Mode `utun`, macOS system proxy, fail-closed
//! `pf` `com.velum` lockdown, captive-portal bypass), persisted runtime modes, and event-driven
//! host network roaming recovery (V001, V006).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, anyhow};
use tracing::{debug, info, warn};
use velum_control::LockdownState;
use velum_platform_apple::{HelperEngineClient, HelperIpcError, NetworkChangeEvent};

use crate::tun_bridge::{
    EnhancedGeneralSnapshot, EnhancedModeError, map_helper_lockdown_state, start_enhanced_session,
    stop_enhanced_session,
};

use super::resource_sync::has_probable_smart_groups;
use super::{DaemonState, atomic_write_private_file, wait_shutdown_flag};

/// Typed error returned by [`DaemonState::trigger_captive_bypass`].
#[derive(Debug)]
pub(crate) enum CaptiveBypassError {
    /// `velum-helper` engine Unix socket could not be reached.
    Unavailable(String),
    /// Duration or lockdown precondition was rejected by validation or `velum-helper`.
    InvalidRequest(String),
    /// Transport or internal helper failure.
    Internal(String),
}

/// Persisted Enhanced Mode and System Proxy runtime toggles restored across daemon respawns.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct PersistedRuntimeModes {
    pub(super) enhanced_mode: bool,
    pub(super) system_proxy: bool,
}

pub(super) fn load_runtime_modes(state_dir: &Path) -> PersistedRuntimeModes {
    let path = state_dir.join("runtime-modes.json");
    let Some(val) = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return PersistedRuntimeModes::default();
    };
    PersistedRuntimeModes {
        enhanced_mode: val
            .get("enhanced_mode")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        system_proxy: val
            .get("system_proxy")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    }
}

pub(super) fn save_runtime_modes(state_dir: &Path, enhanced_mode: bool, system_proxy: bool) {
    let path = state_dir.join("runtime-modes.json");
    let payload = serde_json::json!({
        "enhanced_mode": enhanced_mode,
        "system_proxy": system_proxy,
    });
    if let Ok(bytes) = serde_json::to_vec(&payload)
        && let Err(err) = atomic_write_private_file(&path, &bytes)
    {
        warn!(path = %path.display(), error = %err, "failed to persist runtime-modes.json");
    }
}

/// Ensures `DaemonState::roaming_probe_inflight` clears even if the background task is aborted.
struct RoamingProbeGuard {
    state: Arc<DaemonState>,
}

impl Drop for RoamingProbeGuard {
    fn drop(&mut self) {
        self.state
            .roaming_probe_inflight
            .store(false, Ordering::Release);
    }
}

impl DaemonState {
    pub(super) async fn reconcile_enhanced_and_system_proxy(
        &self,
        new_general: &velum_config_surge::GeneralConfig,
    ) -> Result<()> {
        let next_snapshot = EnhancedGeneralSnapshot::from_general(new_general);
        let mut enhanced_guard = self.enhanced_session.lock().await;
        if let Some(existing) = enhanced_guard.as_mut() {
            if existing.snapshot.requires_utun_rebuild(&next_snapshot) {
                let mut old_session = enhanced_guard
                    .take()
                    .expect("enhanced_session checked Some");
                if new_general.vif_lockdown {
                    // Transition `pf` to fail-closed `LockdownHold` BEFORE tearing down the old
                    // `utun` session so zero packets leak across the `utun` swap (V001).
                    old_session
                        .helper_client
                        .arm_pf(
                            true,
                            new_general.include_local_networks,
                            new_general.ipv6_vif,
                            None,
                        )
                        .await
                        .map_err(|err| {
                            anyhow!("failed to enter LockdownHold before utun rebuild: {err}")
                        })?;
                    let _ = old_session.shutdown_tx.send(true);
                    let _ = old_session.pump_task.await;
                    if let Err(err) = old_session.helper_client.clear_routes().await {
                        warn!(error = %err, "ClearRoutes failed during LockdownHold utun swap");
                    }
                    // Drop without `disarm_pf` so `velum-helper` holds `LockdownHold` until the
                    // replacement session opens a new `utun` and arms `ArmedLockdown`.
                    drop(old_session.helper_client);
                } else if let Err(err) =
                    stop_enhanced_session(old_session, &self.helper_engine_socket, true).await
                {
                    warn!(error = %err, "error stopping previous Enhanced Mode session before rebuild");
                }

                match start_enhanced_session(
                    &self.helper_engine_socket,
                    self.utun_mtu_override,
                    new_general,
                    Arc::clone(&self.router_engine),
                    Arc::clone(&self.dns_resolver),
                    Arc::clone(&self.inbound_router),
                    Arc::clone(&self.flow_tracker),
                    Arc::clone(&self.pcap_capturer),
                )
                .await
                {
                    Ok(new_session) => {
                        let utun_name = new_session.utun_name.as_str().to_owned();
                        let mtu = new_session.mtu;
                        let vif_lockdown = new_session.vif_lockdown;
                        *enhanced_guard = Some(new_session);
                        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                        tel.enhanced_mode_enabled = true;
                        tel.utun_interface = Some(utun_name);
                        tel.utun_mtu = Some(mtu);
                        tel.pf_anchor_active = true;
                        tel.lockdown_state = if vif_lockdown {
                            LockdownState::ArmedLockdown
                        } else {
                            LockdownState::ArmedFailOpen
                        };
                    }
                    Err(err) => {
                        let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                        tel.enhanced_mode_enabled = false;
                        tel.utun_interface = None;
                        tel.utun_mtu = None;
                        tel.pf_anchor_active = new_general.vif_lockdown;
                        tel.lockdown_state = if new_general.vif_lockdown {
                            LockdownState::LockdownHold
                        } else {
                            LockdownState::Disarmed
                        };
                        return Err(anyhow!(
                            "failed to rebuild Enhanced Mode session on reload: {err}"
                        ));
                    }
                }
            } else if existing.snapshot.requires_in_place_update(&next_snapshot) {
                let utun = existing.utun_name.clone();
                existing
                    .helper_client
                    .clear_routes()
                    .await
                    .map_err(|err| anyhow!("ClearRoutes failed during reload: {err}"))?;
                existing
                    .helper_client
                    .set_routes(
                        utun.clone(),
                        new_general.ipv6_vif,
                        new_general.vif_lockdown,
                        new_general.include_local_networks,
                        new_general.tun_excluded_routes.clone(),
                    )
                    .await
                    .map_err(|err| anyhow!("SetRoutes failed during reload: {err}"))?;
                existing
                    .helper_client
                    .arm_pf(
                        new_general.vif_lockdown,
                        new_general.include_local_networks,
                        new_general.ipv6_vif,
                        Some(utun),
                    )
                    .await
                    .map_err(|err| anyhow!("ArmPf failed during reload: {err}"))?;
                existing.vif_lockdown = new_general.vif_lockdown;
                existing.snapshot = next_snapshot;

                let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                tel.pf_anchor_active = true;
                tel.lockdown_state = if new_general.vif_lockdown {
                    LockdownState::ArmedLockdown
                } else {
                    LockdownState::ArmedFailOpen
                };
            }
        }
        drop(enhanced_guard);

        let sys_proxy_enabled = self
            .telemetry
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .system_proxy_enabled;
        if sys_proxy_enabled {
            let bound = self.bound_addrs().await;
            let want_enabled = bound.http.is_some() || bound.socks5.is_some();
            self.set_system_proxy(want_enabled)
                .await
                .map_err(|err| anyhow!("failed to reconcile system proxy on reload: {err}"))?;
        }

        Ok(())
    }

    /// Enables Enhanced Mode (`utun` + `netstack-utun` + `velum-helper`), keeping the
    /// `HelperEngineClient` connection alive for the session's entire lifetime (V001).
    pub(crate) async fn enable_enhanced_mode(&self) -> std::result::Result<(), EnhancedModeError> {
        let mut guard = self.enhanced_session.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.pump_task.is_finished() {
                return Ok(());
            }
            if let Some(dead) = guard.take() {
                let _ = stop_enhanced_session(dead, &self.helper_engine_socket, true).await;
            }
        }

        let general = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .general
            .clone();

        let session = start_enhanced_session(
            &self.helper_engine_socket,
            self.utun_mtu_override,
            &general,
            Arc::clone(&self.router_engine),
            Arc::clone(&self.dns_resolver),
            Arc::clone(&self.inbound_router),
            Arc::clone(&self.flow_tracker),
            Arc::clone(&self.pcap_capturer),
        )
        .await?;

        let utun_name = session.utun_name.as_str().to_owned();
        let mtu = session.mtu;
        let vif_lockdown = session.vif_lockdown;
        *guard = Some(session);
        drop(guard);

        let sys_proxy = {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.enhanced_mode_enabled = true;
            tel.utun_interface = Some(utun_name);
            tel.utun_mtu = Some(mtu);
            tel.pf_anchor_active = true;
            tel.lockdown_state = if vif_lockdown {
                LockdownState::ArmedLockdown
            } else {
                LockdownState::ArmedFailOpen
            };
            tel.system_proxy_enabled
        };
        save_runtime_modes(&self.state_dir, true, sys_proxy);
        Ok(())
    }

    /// Disables Enhanced Mode cleanly (`unpublish_dns`, `clear_routes`, `disarm_pf`) before
    /// closing the persistent `HelperEngineClient` so `velum-helper` transitions to `Disarmed`
    /// (V001).
    pub(crate) async fn disable_enhanced_mode(&self) -> Result<()> {
        // Hold `enhanced_session` across `stop_enhanced_session` so concurrent roaming or system
        // proxy tasks cannot open a second `helper-engine.sock` connection and supersede teardown.
        let result = {
            let mut guard = self.enhanced_session.lock().await;
            if let Some(active) = guard.take() {
                stop_enhanced_session(active, &self.helper_engine_socket, true).await
            } else {
                Ok(())
            }
        };

        let sys_proxy = {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.enhanced_mode_enabled = false;
            tel.utun_interface = None;
            tel.utun_mtu = None;
            tel.pf_anchor_active = false;
            tel.lockdown_state = LockdownState::Disarmed;
            tel.system_proxy_enabled
        };
        save_runtime_modes(&self.state_dir, false, sys_proxy);
        result
    }

    /// Configures or clears macOS system proxy settings, reusing the active Enhanced Mode
    /// `HelperEngineClient` when running so `velum-helper`'s active engine session is never
    /// superseded (V001).
    pub(crate) async fn set_system_proxy(
        &self,
        enabled: bool,
    ) -> std::result::Result<(), EnhancedModeError> {
        let bound = self.bound_addrs().await;
        if enabled {
            if bound.http.is_none() && bound.socks5.is_none() {
                return Err(EnhancedModeError::Internal(
                    "cannot enable system proxy without an active local HTTP or SOCKS5 listener"
                        .to_owned(),
                ));
            }
            // Verify pre-flight loopback TCP reachability on every advertised local listener
            // before publishing macOS `SCDynamicStore` proxy keys so applications are never pointed
            // at a dead or unbound port (V007).
            for addr in [bound.http, bound.socks5].into_iter().flatten() {
                let probe_ip = if addr.ip().is_unspecified() {
                    if addr.is_ipv4() {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    } else {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                    }
                } else {
                    addr.ip()
                };
                let probe_target = std::net::SocketAddr::new(probe_ip, addr.port());
                match tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    tokio::net::TcpStream::connect(probe_target),
                )
                .await
                {
                    Ok(Ok(stream)) => drop(stream),
                    Ok(Err(err)) => {
                        return Err(EnhancedModeError::Internal(format!(
                            "local proxy listener {probe_target} failed pre-flight connect check: {err}"
                        )));
                    }
                    Err(_) => {
                        return Err(EnhancedModeError::Internal(format!(
                            "local proxy listener {probe_target} timed out during pre-flight connect check"
                        )));
                    }
                }
            }
        }
        let (mut skip_hosts, exclude_simple) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.general.skip_proxy.clone(),
                guard.profile.general.exclude_simple_hostnames,
            )
        };
        if exclude_simple {
            for host in ["<local>", "localhost"] {
                if !skip_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    skip_hosts.push(host.to_owned());
                }
            }
        }

        // Hold `enhanced_session` across both reused and standalone `helper-engine.sock` sessions
        // so concurrent roaming or teardown calls never supersede each other.
        let mut enhanced_guard = self.enhanced_session.lock().await;
        let res = if let Some(session) = enhanced_guard.as_mut() {
            if enabled {
                session
                    .helper_client
                    .set_system_proxy(
                        bound.http.map(|a| a.port()),
                        bound.socks5.map(|a| a.port()),
                        skip_hosts,
                    )
                    .await
            } else {
                session.helper_client.clear_system_proxy().await
            }
        } else {
            let mut client = HelperEngineClient::connect(&self.helper_engine_socket)
                .await
                .map_err(|err| {
                    EnhancedModeError::Unavailable(format!(
                        "velum-helper engine socket unavailable: {err}"
                    ))
                })?;
            if enabled {
                client
                    .set_system_proxy(
                        bound.http.map(|a| a.port()),
                        bound.socks5.map(|a| a.port()),
                        skip_hosts,
                    )
                    .await
            } else {
                client.clear_system_proxy().await
            }
        };
        drop(enhanced_guard);

        res.map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
        let enhanced = {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.system_proxy_enabled = enabled;
            tel.enhanced_mode_enabled
        };
        save_runtime_modes(&self.state_dir, enhanced, enabled);
        Ok(())
    }

    /// Arms or disarms fail-closed `pf` `com.velum` lockdown, reusing the active Enhanced Mode
    /// session when running so the DNS leak guard (`ArmedFailOpen`) remains enforced under
    /// Enhanced Mode (V001).
    pub(crate) async fn set_lockdown(
        &self,
        enabled: bool,
    ) -> std::result::Result<(), EnhancedModeError> {
        let (include_local, ipv6_vif) = {
            let guard = self
                .active_profile
                .read()
                .unwrap_or_else(|p| p.into_inner());
            (
                guard.profile.general.include_local_networks,
                guard.profile.general.ipv6_vif,
            )
        };

        let mut enhanced_guard = self.enhanced_session.lock().await;
        if let Some(session) = enhanced_guard.as_mut() {
            let utun = session.utun_name.clone();
            let excluded = session.snapshot.tun_excluded_routes.clone();
            session
                .helper_client
                .set_routes(utun.clone(), ipv6_vif, enabled, include_local, excluded)
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            session
                .helper_client
                .arm_pf(enabled, include_local, ipv6_vif, Some(utun))
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            session.vif_lockdown = enabled;
            session.snapshot.vif_lockdown = enabled;
            drop(enhanced_guard);

            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.pf_anchor_active = true;
            tel.lockdown_state = if enabled {
                LockdownState::ArmedLockdown
            } else {
                LockdownState::ArmedFailOpen
            };
            return Ok(());
        }
        // Hold `enhanced_session` across standalone `helper-engine.sock` operations as well so
        // concurrent roaming or Enhanced Mode toggles never supersede the helper connection.
        let mut client = HelperEngineClient::connect(&self.helper_engine_socket)
            .await
            .map_err(|err| {
                EnhancedModeError::Unavailable(format!(
                    "velum-helper engine socket unavailable: {err}"
                ))
            })?;
        if enabled {
            client
                .arm_pf(true, include_local, ipv6_vif, None)
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            drop(client);
            drop(enhanced_guard);
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.pf_anchor_active = true;
            tel.lockdown_state = LockdownState::LockdownHold;
        } else {
            if let Err(err) = client.unpublish_dns().await {
                warn!(error = %err, "UnpublishDns failed during standalone SetLockdown(false)");
            }
            if let Err(err) = client.clear_routes().await {
                warn!(error = %err, "ClearRoutes failed during standalone SetLockdown(false)");
            }
            if let Err(err) = client.clear_system_proxy().await {
                warn!(error = %err, "ClearSystemProxy failed during standalone SetLockdown(false)");
            }
            client
                .disarm_pf()
                .await
                .map_err(|err| EnhancedModeError::Internal(err.to_string()))?;
            drop(client);
            drop(enhanced_guard);
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.pf_anchor_active = false;
            tel.lockdown_state = LockdownState::Disarmed;
            tel.system_proxy_enabled = false;
            drop(tel);
            save_runtime_modes(&self.state_dir, false, false);
        }
        Ok(())
    }

    /// Triggers a time-bounded captive-portal bypass exclusively over `helper-engine.sock`,
    /// reusing the active Enhanced Mode `HelperEngineClient` when running so `velum-helper`'s
    /// active engine session is never superseded (V001).
    pub(crate) async fn trigger_captive_bypass(
        &self,
        duration_secs: u16,
    ) -> std::result::Result<(), CaptiveBypassError> {
        let mut enhanced_guard = self.enhanced_session.lock().await;
        let res = if let Some(session) = enhanced_guard.as_mut() {
            session
                .helper_client
                .captive_portal_bypass(duration_secs)
                .await
        } else {
            let mut client = HelperEngineClient::connect(&self.helper_engine_socket)
                .await
                .map_err(|err| {
                    CaptiveBypassError::Unavailable(format!(
                        "velum-helper engine socket '{}' unavailable: {err}",
                        self.helper_engine_socket.display()
                    ))
                })?;
            client.captive_portal_bypass(duration_secs).await
        };
        drop(enhanced_guard);

        match res {
            Ok((mode, pf_anchor_loaded)) => {
                let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                tel.lockdown_state = map_helper_lockdown_state(mode);
                tel.pf_anchor_active = pf_anchor_loaded;
                Ok(())
            }
            Err(HelperIpcError::Validation(msg) | HelperIpcError::Remote(msg)) => {
                Err(CaptiveBypassError::InvalidRequest(msg))
            }
            Err(err) => Err(CaptiveBypassError::Internal(err.to_string())),
        }
    }

    /// Queries `velum-helper` once on startup (when `helper-engine.sock` exists and before any
    /// Enhanced Mode session starts) so boot/crash `LockdownHold` is immediately visible in
    /// `GetOverview` (V001).
    pub(crate) async fn sync_initial_helper_status(&self) {
        if !self.helper_engine_socket.exists() {
            return;
        }
        let Ok(mut client) = HelperEngineClient::connect(&self.helper_engine_socket).await else {
            debug!(
                socket = %self.helper_engine_socket.display(),
                "velum-helper engine socket not reachable during startup status sync"
            );
            return;
        };
        match client.get_status().await {
            Ok((mode, pf_anchor_loaded)) => {
                let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
                tel.lockdown_state = map_helper_lockdown_state(mode);
                tel.pf_anchor_active = pf_anchor_loaded;
            }
            Err(err) => {
                debug!(error = %err, "initial velum-helper GetStatus query failed");
            }
        }
    }

    /// Handles a host network transition (Wi-Fi/Ethernet switch, sleep/wake, or routed subnet
    /// change) by resetting pooled DoQ sessions, migrating chained `bauta`/`masque` QUIC carriers,
    /// best-effort re-applying macOS system proxy settings onto newly activated network services,
    /// and coalescing a background topological `Smart` group re-probe (V006).
    pub(crate) async fn handle_network_change(self: &Arc<Self>, event: Option<NetworkChangeEvent>) {
        // 1. Snapshot active handles without holding any synchronous lock across `.await`.
        let dns_engine = self.dns_resolver.load();
        let policy_snap = self.policy_lookup.load();
        let profile = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        let (system_proxy_enabled, in_captive_bypass) = {
            let tel = self.telemetry.read().unwrap_or_else(|p| p.into_inner());
            (
                tel.system_proxy_enabled,
                matches!(
                    tel.lockdown_state,
                    LockdownState::CaptivePortalBypass { .. }
                ),
            )
        };

        // 2. Refresh Enhanced Mode physical bypass routes and dynamically discovered VM bridge /
        // coprocessor `pf` interfaces when an Enhanced Mode session is active (for example after
        // early-boot Wi-Fi association or when OrbStack/VMware attaches a new `bridge*`/`vmnet*`).
        {
            let mut enhanced_guard = self.enhanced_session.lock().await;
            if let Some(session) = enhanced_guard.as_mut() {
                let utun = session.utun_name.clone();
                let snap = session.snapshot.clone();
                if let Err(err) = session
                    .helper_client
                    .set_routes(
                        utun.clone(),
                        snap.ipv6_vif,
                        session.vif_lockdown,
                        snap.include_local_networks,
                        snap.tun_excluded_routes,
                    )
                    .await
                {
                    warn!(
                        error = %err,
                        "failed to refresh Enhanced Mode routes after host network transition"
                    );
                }
                if !in_captive_bypass
                    && let Err(err) = session
                        .helper_client
                        .arm_pf(
                            session.vif_lockdown,
                            snap.include_local_networks,
                            snap.ipv6_vif,
                            Some(utun),
                        )
                        .await
                {
                    warn!(
                        error = %err,
                        "failed to refresh pf anchor interfaces after host network transition"
                    );
                }
            }
        }

        // 3. Close pooled Tier-1/Tier-2 DoQ sessions bound to the old physical interface while
        // preserving active Fake-IP allocations and still-valid upstream DNS TTL entries.
        dns_engine.notify_network_changed().await;

        // 3. Migrate chained `bauta` and `masque` QUIC carriers onto fresh outer UDP relays.
        let rebound_carriers = policy_snap.outbound_registry.notify_network_changed();

        // 4. Re-apply macOS system proxy settings so newly activated Network Services (such as
        // USB Ethernet or Personal Hotspot) receive proxy settings immediately without clearing
        // `system_proxy_enabled` if the helper is momentarily unavailable.
        if system_proxy_enabled {
            let helper_available =
                self.enhanced_session.lock().await.is_some() || self.helper_engine_socket.exists();
            if helper_available && let Err(err) = self.set_system_proxy(true).await {
                warn!(
                    error = %err,
                    "failed to re-apply system proxy after host network transition"
                );
            }
        }

        // 5. Coalesce a background topological Smart group re-probe so rapid roaming bursts do not
        // spawn overlapping probe storms.
        if has_probable_smart_groups(&profile)
            && self
                .roaming_probe_inflight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let probe_state = Arc::clone(self);
            let mut probe_shutdown = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let _guard = RoamingProbeGuard {
                    state: Arc::clone(&probe_state),
                };
                tokio::select! {
                    () = probe_state.probe_all_smart_groups_topo() => {}
                    _ = wait_shutdown_flag(&mut probe_shutdown) => {}
                }
            });
        }

        info!(
            generation = event.as_ref().map_or(0, |e| e.generation),
            previous = ?event.as_ref().and_then(|e| e.previous.as_ref().map(|i| &i.name)),
            current = ?event.as_ref().and_then(|e| e.current.as_ref().map(|i| &i.name)),
            subnets_changed = event.as_ref().is_some_and(|e| e.subnets_changed),
            rebound_carriers,
            "handled host network transition"
        );
    }
}
