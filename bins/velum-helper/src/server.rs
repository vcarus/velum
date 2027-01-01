//! Dual authenticated Unix domain socket servers (`helper-engine.sock` and `helper-admin.sock`),
//! XNU `unp_gc` `SCM_RIGHTS` descriptor retention, startup crash recovery, and captive-portal
//! deadline auto-rearm (V001).

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use rustix::fs::{AtFlags, CWD, Gid, Mode, Uid, chmodat, chownat};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use velum_platform_apple::{
    AdminHelperRequest, AdminHelperResponse, EngineHelperRequest, EngineHelperResponse,
    HELPER_ADMIN_SOCKET, HELPER_ENGINE_SOCKET, HelperIpcError, PeerAuthPolicy,
    recv_frame_with_optional_fd, send_frame_with_optional_fd, verify_unix_peer,
};

use crate::pf::{PfAnchorParams, render_pf_anchor_rules_with_interfaces, validate_pf_user};
use crate::state::{
    DEFAULT_STATE_FILE, HelperLockdownMachine, MachineEvent, PfEffect, TransitionEffects,
    current_unix_secs, load_persisted_state, save_persisted_state,
};
use crate::system::{DnsPublishSpec, PrivilegedSystemBackend, RoutePlan, SystemProxySpec};

/// Default polling interval for captive-portal bypass deadline auto-rearm.
pub const DEFAULT_CAPTIVE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum concurrent authenticated connections accepted on `helper-engine.sock`.
const MAX_ENGINE_CONNS: usize = 4;

/// Maximum concurrent authenticated connections accepted on `helper-admin.sock`.
const MAX_ADMIN_CONNS: usize = 16;

/// Per-frame idle read timeout enforced on `helper-admin.sock` to bound stalled admin peers.
const ADMIN_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Backoff delay after Unix listener `accept()` errors (for example `EMFILE` / `ENFILE`).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Production root runtime directory owned by `velum-helper`.
const PRODUCTION_RUNTIME_DIR: &str = "/var/run/velum";

/// Production `_velum`-owned runtime subdirectory for `velumd`'s control socket.
const PRODUCTION_DAEMON_DIR: &str = "/var/run/velum/daemon";

/// Configuration for [`HelperDaemon`] socket paths, persistence file, and peer auth policies.
#[derive(Debug, Clone)]
pub struct HelperServerConfig {
    /// Unix socket path serving authenticated `velumd` engine verbs.
    pub engine_socket: PathBuf,
    /// Unix socket path serving authenticated console admin verbs (`velumctl` / `Velum.app`).
    pub admin_socket: PathBuf,
    /// Root-owned `0600` JSON file persisting fail-closed lockdown state and `pfctl -E` token.
    pub state_file: PathBuf,
    /// Dedicated unprivileged engine account name permitted in `pf` rule 3 (default `_velum`).
    pub velum_user: String,
    /// Peer verification policy enforced pre-frame on `engine_socket`.
    pub engine_auth_policy: PeerAuthPolicy,
    /// Peer verification policy enforced pre-frame on `admin_socket`.
    pub admin_auth_policy: PeerAuthPolicy,
    /// Polling cadence for automatic captive-portal bypass expiration.
    pub captive_poll_interval: Duration,
}

impl HelperServerConfig {
    /// Returns a configuration with production defaults and the supplied peer auth policies.
    #[must_use]
    pub fn with_policies(
        engine_auth_policy: PeerAuthPolicy,
        admin_auth_policy: PeerAuthPolicy,
    ) -> Self {
        Self {
            engine_socket: PathBuf::from(HELPER_ENGINE_SOCKET),
            admin_socket: PathBuf::from(HELPER_ADMIN_SOCKET),
            state_file: PathBuf::from(DEFAULT_STATE_FILE),
            velum_user: "_velum".to_owned(),
            engine_auth_policy,
            admin_auth_policy,
            captive_poll_interval: DEFAULT_CAPTIVE_POLL_INTERVAL,
        }
    }
}

struct HelperSharedState {
    machine: HelperLockdownMachine,
    active_session_id: Option<u64>,
    next_session_id: u64,
    // Retains the helper's copy of the `utun` fd until `velumd` sends its next IPC request or
    // disconnects so Darwin XNU `unp_gc` never `sorflush`-closes an in-flight `SCM_RIGHTS` socket
    // before the receiver runs `recvmsg` (V001).
    retained_utun_fd: Option<OwnedFd>,
}

struct HelperCore {
    config: HelperServerConfig,
    backend: Arc<dyn PrivilegedSystemBackend>,
    state: Mutex<HelperSharedState>,
}

impl HelperCore {
    async fn apply_effects(
        &self,
        guard: &mut HelperSharedState,
        effects: &TransitionEffects,
    ) -> Result<()> {
        if effects.close_retained_utun {
            let _ = guard.retained_utun_fd.take();
        }

        // Apply or disable `pf` before `teardown_network_stack` so fail-open `ArmedFailOpen` crash
        // recovery clears `com.velum`, `SCDynamicStore` DNS, and split routes in <100 ms ahead of
        // any `/usr/sbin/networksetup` system-proxy preference commits (V001).
        match effects.pf_effect {
            PfEffect::NoChange => {}
            PfEffect::Apply(rule_mode) => {
                let velum_user = self.config.velum_user.clone();
                let include_local_networks = guard.machine.include_local_networks();
                let ipv6_vif = guard.machine.ipv6_vif();
                let utun_name = guard.machine.active_utun().cloned();
                let existing_token = guard.machine.pf_token().map(str::to_owned);
                let backend = Arc::clone(&self.backend);
                let new_token = tokio::task::spawn_blocking(move || {
                    let (extra_coprocessors, extra_vm_bridges) =
                        backend.discover_dynamic_pf_interfaces();
                    let ruleset = render_pf_anchor_rules_with_interfaces(
                        &PfAnchorParams {
                            mode: rule_mode,
                            velum_user: &velum_user,
                            include_local_networks,
                            ipv6_vif,
                            utun_name: utun_name.as_ref(),
                        },
                        &extra_coprocessors,
                        &extra_vm_bridges,
                    );
                    backend.apply_pf_anchor(&ruleset, existing_token.as_deref())
                })
                .await
                .context("apply_pf_anchor task panicked")??;
                guard.machine.set_pf_token(new_token);
            }
            PfEffect::Disable => {
                let token = guard.machine.pf_token().map(str::to_owned);
                let backend = Arc::clone(&self.backend);
                tokio::task::spawn_blocking(move || backend.disable_pf_anchor(token.as_deref()))
                    .await
                    .context("disable_pf_anchor task panicked")??;
                guard.machine.set_pf_token(None);
            }
        }

        if effects.teardown_network_stack {
            let backend = Arc::clone(&self.backend);
            tokio::task::spawn_blocking(move || {
                if let Err(err) = backend.unpublish_dns() {
                    warn!(error = %err, "unpublish_dns returned error during teardown");
                }
                if let Err(err) = backend.clear_routes() {
                    warn!(error = %err, "clear_routes returned error during teardown");
                }
                if let Err(err) = backend.clear_system_proxy() {
                    warn!(error = %err, "clear_system_proxy returned error during teardown");
                }
            })
            .await
            .context("teardown_network_stack task panicked")?;
            guard.machine.set_installed_routes(Vec::new());
            guard.machine.set_owned_system_proxy(None);
        }

        if effects.flush_non_velum_states {
            let backend = Arc::clone(&self.backend);
            let velum_user = self.config.velum_user.clone();
            tokio::task::spawn_blocking(move || backend.flush_non_velum_states(&velum_user))
                .await
                .context("flush_non_velum_states task panicked")??;
        }

        if effects.persist_state {
            let snapshot = guard.machine.to_persisted(current_unix_secs());
            let state_path = self.config.state_file.clone();
            tokio::task::spawn_blocking(move || save_persisted_state(&state_path, &snapshot))
                .await
                .context("save_persisted_state task panicked")??;
        }

        Ok(())
    }

    async fn handle_engine_request(
        &self,
        session_id: u64,
        req: EngineHelperRequest,
    ) -> (EngineHelperResponse, Option<OwnedFd>) {
        if let Err(err) = req.validate() {
            return (
                EngineHelperResponse::Error {
                    message: err.to_string(),
                },
                None,
            );
        }

        // Receipt of any new request on the active engine stream proves `velumd` finished reading
        // any prior `OpenUtun` `SCM_RIGHTS` response, so releasing the helper's retained copy is
        // now safe from XNU `unp_gc` `sorflush` (V001).
        {
            let mut guard = self.state.lock().await;
            if guard.active_session_id == Some(session_id) {
                let _ = guard.retained_utun_fd.take();
            }
        }

        match req {
            EngineHelperRequest::Ping => (EngineHelperResponse::Pong, None),
            EngineHelperRequest::GetStatus => {
                let mut guard = self.state.lock().await;
                let now = current_unix_secs();
                if let Ok(tick_effects) = guard
                    .machine
                    .handle_event(MachineEvent::Tick { now_unix_secs: now })
                    && (tick_effects.pf_effect != PfEffect::NoChange || tick_effects.persist_state)
                    && let Err(err) = self.apply_effects(&mut guard, &tick_effects).await
                {
                    error!(
                        error = %err,
                        "failed to apply captive-portal expiry during engine GetStatus"
                    );
                }
                (
                    EngineHelperResponse::Status {
                        mode: guard.machine.to_ipc_state(now),
                        pf_anchor_loaded: guard.machine.pf_anchor_loaded(),
                    },
                    None,
                )
            }
            EngineHelperRequest::CaptivePortalBypass { duration_secs } => {
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let now = current_unix_secs();
                if let Ok(tick_effects) = guard
                    .machine
                    .handle_event(MachineEvent::Tick { now_unix_secs: now })
                    && (tick_effects.pf_effect != PfEffect::NoChange || tick_effects.persist_state)
                    && let Err(err) = self.apply_effects(&mut guard, &tick_effects).await
                {
                    error!(
                        error = %err,
                        "failed to apply captive-portal expiry during engine CaptivePortalBypass"
                    );
                }
                let effects =
                    match guard
                        .machine
                        .handle_event(MachineEvent::AdminCaptivePortalBypass {
                            duration_secs,
                            now_unix_secs: now,
                        }) {
                        Ok(eff) => eff,
                        Err(err) => {
                            return (
                                EngineHelperResponse::Error {
                                    message: format!("CaptivePortalBypass failed: {err:#}"),
                                },
                                None,
                            );
                        }
                    };
                match self.apply_effects(&mut guard, &effects).await {
                    Ok(()) => (
                        EngineHelperResponse::Status {
                            mode: guard.machine.to_ipc_state(now),
                            pf_anchor_loaded: guard.machine.pf_anchor_loaded(),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("CaptivePortalBypass backend error: {err:#}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::OpenUtun { mtu, ipv6_vif } => {
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let backend = Arc::clone(&self.backend);
                let opened = tokio::task::spawn_blocking(move || {
                    let (utun_name, fd) = backend.open_utun(mtu, ipv6_vif)?;
                    backend.configure_utun_addresses(&utun_name, mtu, ipv6_vif)?;
                    Ok::<_, anyhow::Error>((utun_name, fd))
                })
                .await;

                let (utun_name, fd) = match opened {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        return (
                            EngineHelperResponse::Error {
                                message: format!("OpenUtun failed: {err:#}"),
                            },
                            None,
                        );
                    }
                    Err(err) => {
                        return (
                            EngineHelperResponse::Error {
                                message: format!("OpenUtun worker join error: {err}"),
                            },
                            None,
                        );
                    }
                };

                if let Err(err) = guard.machine.handle_event(MachineEvent::UtunOpened {
                    utun_name: utun_name.clone(),
                    ipv6_vif,
                }) {
                    return (
                        EngineHelperResponse::Error {
                            message: format!("OpenUtun state transition failed: {err:#}"),
                        },
                        None,
                    );
                }

                // Clone and retain the `utun` fd BEFORE releasing `self.state.lock()` so a
                // concurrent `AdminDisarmLockdown` can close it immediately without racing.
                match fd.try_clone() {
                    Ok(retained) => guard.retained_utun_fd = Some(retained),
                    Err(err) => {
                        return (
                            EngineHelperResponse::Error {
                                message: format!(
                                    "OpenUtun failed to clone retained descriptor: {err}"
                                ),
                            },
                            None,
                        );
                    }
                }

                (
                    EngineHelperResponse::UtunOpened { utun_name, mtu },
                    Some(fd),
                )
            }
            EngineHelperRequest::SetRoutes {
                utun_name,
                ipv6_vif,
                vif_lockdown,
                include_local_networks,
                excluded_cidrs,
            } => {
                let plan = match RoutePlan::from_request(
                    utun_name,
                    ipv6_vif,
                    vif_lockdown,
                    include_local_networks,
                    excluded_cidrs,
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        return (
                            EngineHelperResponse::Error {
                                message: format!("SetRoutes validation failed: {err:#}"),
                            },
                            None,
                        );
                    }
                };
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let backend = Arc::clone(&self.backend);
                match tokio::task::spawn_blocking(move || {
                    backend.set_routes(&plan)?;
                    Ok::<_, anyhow::Error>(backend.installed_routes())
                })
                .await
                {
                    Ok(Ok(installed)) => {
                        guard.machine.set_installed_routes(installed);
                        let snapshot = guard.machine.to_persisted(current_unix_secs());
                        let state_path = self.config.state_file.clone();
                        match tokio::task::spawn_blocking(move || {
                            save_persisted_state(&state_path, &snapshot)
                        })
                        .await
                        {
                            Ok(Ok(())) => (EngineHelperResponse::Ok, None),
                            Ok(Err(err)) => (
                                EngineHelperResponse::Error {
                                    message: format!("SetRoutes state persistence failed: {err:#}"),
                                },
                                None,
                            ),
                            Err(err) => (
                                EngineHelperResponse::Error {
                                    message: format!("SetRoutes persist worker join error: {err}"),
                                },
                                None,
                            ),
                        }
                    }
                    Ok(Err(err)) => (
                        EngineHelperResponse::Error {
                            message: format!("SetRoutes failed: {err:#}"),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("SetRoutes worker join error: {err}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::ClearRoutes => {
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let backend = Arc::clone(&self.backend);
                match tokio::task::spawn_blocking(move || backend.clear_routes()).await {
                    Ok(Ok(())) => {
                        guard.machine.set_installed_routes(Vec::new());
                        let snapshot = guard.machine.to_persisted(current_unix_secs());
                        let state_path = self.config.state_file.clone();
                        match tokio::task::spawn_blocking(move || {
                            save_persisted_state(&state_path, &snapshot)
                        })
                        .await
                        {
                            Ok(Ok(())) => (EngineHelperResponse::Ok, None),
                            Ok(Err(err)) => (
                                EngineHelperResponse::Error {
                                    message: format!(
                                        "ClearRoutes state persistence failed: {err:#}"
                                    ),
                                },
                                None,
                            ),
                            Err(err) => (
                                EngineHelperResponse::Error {
                                    message: format!(
                                        "ClearRoutes persist worker join error: {err}"
                                    ),
                                },
                                None,
                            ),
                        }
                    }
                    Ok(Err(err)) => (
                        EngineHelperResponse::Error {
                            message: format!("ClearRoutes failed: {err:#}"),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("ClearRoutes worker join error: {err}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::PublishDns {
                service_uuid,
                dns_servers,
                ipv6_vif,
            } => {
                let guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let spec = DnsPublishSpec {
                    service_uuid,
                    dns_servers,
                    ipv6_vif,
                    utun_name: guard.machine.active_utun().cloned(),
                };
                let backend = Arc::clone(&self.backend);
                match tokio::task::spawn_blocking(move || backend.publish_dns(&spec)).await {
                    Ok(Ok(())) => (EngineHelperResponse::Ok, None),
                    Ok(Err(err)) => (
                        EngineHelperResponse::Error {
                            message: format!("PublishDns failed: {err:#}"),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("PublishDns worker join error: {err}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::UnpublishDns => {
                let guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let backend = Arc::clone(&self.backend);
                match tokio::task::spawn_blocking(move || backend.unpublish_dns()).await {
                    Ok(Ok(())) => (EngineHelperResponse::Ok, None),
                    Ok(Err(err)) => (
                        EngineHelperResponse::Error {
                            message: format!("UnpublishDns failed: {err:#}"),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("UnpublishDns worker join error: {err}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::ArmPf {
                vif_lockdown,
                include_local_networks,
                ipv6_vif,
                utun_name,
            } => {
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let effects = match guard.machine.handle_event(MachineEvent::ArmPf {
                    vif_lockdown,
                    include_local_networks,
                    ipv6_vif,
                    utun_name,
                }) {
                    Ok(eff) => eff,
                    Err(err) => {
                        return (
                            EngineHelperResponse::Error {
                                message: format!("ArmPf state transition failed: {err:#}"),
                            },
                            None,
                        );
                    }
                };
                match self.apply_effects(&mut guard, &effects).await {
                    Ok(()) => (EngineHelperResponse::Ok, None),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("ArmPf execution failed: {err:#}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::DisarmPf => {
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let effects = match guard.machine.handle_event(MachineEvent::DisarmPf) {
                    Ok(eff) => eff,
                    Err(err) => {
                        return (
                            EngineHelperResponse::Error {
                                message: format!("DisarmPf state transition failed: {err:#}"),
                            },
                            None,
                        );
                    }
                };
                match self.apply_effects(&mut guard, &effects).await {
                    Ok(()) => (EngineHelperResponse::Ok, None),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("DisarmPf execution failed: {err:#}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::SetSystemProxy {
                http_port,
                socks_port,
                skip_hosts,
            } => {
                let spec = SystemProxySpec {
                    bind_host: "127.0.0.1".to_owned(),
                    http_port,
                    socks_port,
                    skip_hosts,
                };
                if let Err(err) = spec.validate() {
                    return (
                        EngineHelperResponse::Error {
                            message: format!("SetSystemProxy validation failed: {err:#}"),
                        },
                        None,
                    );
                }
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let backend = Arc::clone(&self.backend);
                let persisted_spec = spec.clone();
                match tokio::task::spawn_blocking(move || backend.set_system_proxy(&spec)).await {
                    Ok(Ok(())) => {
                        guard.machine.set_owned_system_proxy(Some(persisted_spec));
                        let snapshot = guard.machine.to_persisted(current_unix_secs());
                        let state_path = self.config.state_file.clone();
                        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                            save_persisted_state(&state_path, &snapshot)
                        })
                        .await
                        {
                            warn!(error = %err, "failed to persist owned_system_proxy state");
                        }
                        (EngineHelperResponse::Ok, None)
                    }
                    Ok(Err(err)) => (
                        EngineHelperResponse::Error {
                            message: format!("SetSystemProxy failed: {err:#}"),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("SetSystemProxy worker join error: {err}"),
                        },
                        None,
                    ),
                }
            }
            EngineHelperRequest::ClearSystemProxy => {
                let mut guard = self.state.lock().await;
                if let Err(resp) = ensure_active_session(&guard, session_id) {
                    return (resp, None);
                }
                let backend = Arc::clone(&self.backend);
                match tokio::task::spawn_blocking(move || backend.clear_system_proxy()).await {
                    Ok(Ok(())) => {
                        guard.machine.set_owned_system_proxy(None);
                        let snapshot = guard.machine.to_persisted(current_unix_secs());
                        let state_path = self.config.state_file.clone();
                        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                            save_persisted_state(&state_path, &snapshot)
                        })
                        .await
                        {
                            warn!(error = %err, "failed to persist cleared owned_system_proxy state");
                        }
                        (EngineHelperResponse::Ok, None)
                    }
                    Ok(Err(err)) => (
                        EngineHelperResponse::Error {
                            message: format!("ClearSystemProxy failed: {err:#}"),
                        },
                        None,
                    ),
                    Err(err) => (
                        EngineHelperResponse::Error {
                            message: format!("ClearSystemProxy worker join error: {err}"),
                        },
                        None,
                    ),
                }
            }
        }
    }

    async fn handle_engine_disconnect(&self, session_id: u64) {
        let mut guard = self.state.lock().await;
        if guard.active_session_id != Some(session_id) {
            debug!(
                session_id,
                active = ?guard.active_session_id,
                "ignoring disconnect from superseded engine session"
            );
            return;
        }
        guard.active_session_id = None;
        match guard.machine.handle_event(MachineEvent::EngineDisconnected) {
            Ok(effects) => {
                if let Err(err) = self.apply_effects(&mut guard, &effects).await {
                    error!(
                        session_id,
                        error = %err,
                        "failed to apply engine-disconnect transition effects"
                    );
                } else {
                    info!(
                        session_id,
                        mode = ?guard.machine.mode(),
                        "handled velumd disconnect"
                    );
                }
            }
            Err(err) => {
                error!(
                    session_id,
                    error = %err,
                    "engine disconnect state machine transition failed"
                );
            }
        }
    }

    async fn handle_admin_request(&self, req: AdminHelperRequest) -> AdminHelperResponse {
        if let Err(err) = req.validate() {
            return AdminHelperResponse::Error {
                message: err.to_string(),
            };
        }

        let mut guard = self.state.lock().await;
        let now = current_unix_secs();

        // Advance any expired captive-portal timer immediately before reporting or mutating state.
        if let Ok(tick_effects) = guard
            .machine
            .handle_event(MachineEvent::Tick { now_unix_secs: now })
            && (tick_effects.pf_effect != PfEffect::NoChange || tick_effects.persist_state)
            && let Err(err) = self.apply_effects(&mut guard, &tick_effects).await
        {
            error!(error = %err, "failed to apply captive-portal expiry during admin request");
        }

        match req {
            AdminHelperRequest::GetStatus => AdminHelperResponse::Status {
                mode: guard.machine.to_ipc_state(now),
                pf_anchor_loaded: guard.machine.pf_anchor_loaded(),
                engine_connected: guard.machine.engine_connected(),
            },
            AdminHelperRequest::EmergencyDisarmLockdown => {
                let effects = match guard
                    .machine
                    .handle_event(MachineEvent::AdminDisarmLockdown)
                {
                    Ok(eff) => eff,
                    Err(err) => {
                        return AdminHelperResponse::Error {
                            message: format!("EmergencyDisarmLockdown failed: {err:#}"),
                        };
                    }
                };
                match self.apply_effects(&mut guard, &effects).await {
                    Ok(()) => AdminHelperResponse::Ok {
                        mode: guard.machine.to_ipc_state(now),
                    },
                    Err(err) => AdminHelperResponse::Error {
                        message: format!("EmergencyDisarmLockdown backend error: {err:#}"),
                    },
                }
            }
            AdminHelperRequest::CaptivePortalBypass { duration_secs } => {
                let effects =
                    match guard
                        .machine
                        .handle_event(MachineEvent::AdminCaptivePortalBypass {
                            duration_secs,
                            now_unix_secs: now,
                        }) {
                        Ok(eff) => eff,
                        Err(err) => {
                            return AdminHelperResponse::Error {
                                message: format!("CaptivePortalBypass failed: {err:#}"),
                            };
                        }
                    };
                match self.apply_effects(&mut guard, &effects).await {
                    Ok(()) => AdminHelperResponse::Ok {
                        mode: guard.machine.to_ipc_state(now),
                    },
                    Err(err) => AdminHelperResponse::Error {
                        message: format!("CaptivePortalBypass backend error: {err:#}"),
                    },
                }
            }
        }
    }

    async fn tick_captive_expiry(&self) {
        let mut guard = self.state.lock().await;
        let now = current_unix_secs();
        match guard
            .machine
            .handle_event(MachineEvent::Tick { now_unix_secs: now })
        {
            Ok(effects) if effects.pf_effect != PfEffect::NoChange || effects.persist_state => {
                if let Err(err) = self.apply_effects(&mut guard, &effects).await {
                    error!(error = %err, "failed to rearm lockdown after captive-portal expiry");
                } else {
                    info!(
                        mode = ?guard.machine.mode(),
                        "captive-portal bypass expired; automatically rearmed lockdown"
                    );
                }
            }
            Ok(_) => {}
            Err(err) => {
                error!(error = %err, "captive-portal expiry tick failed");
            }
        }
    }
}

/// Running `velum-helper` dual-socket daemon instance (V001).
pub struct HelperDaemon {
    core: Arc<HelperCore>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl HelperDaemon {
    /// Recovers persisted fail-closed state (enforcing `LockdownHold` immediately before binding
    /// sockets when `lockdown-state.json` records active lockdown), binds both Unix sockets, and
    /// spawns the accept and captive-portal expiry tasks (V001).
    pub async fn start(
        config: HelperServerConfig,
        backend: Arc<dyn PrivilegedSystemBackend>,
    ) -> Result<Self> {
        validate_pf_user(&config.velum_user)?;

        if matches!(
            config.engine_auth_policy,
            PeerAuthPolicy::HardenedMachO {
                expected_cdhash: None,
                ..
            }
        ) {
            warn!(
                "velum-helper starting without --velumd-cdhash-hex; engine peer verification relies on UID, executable path, and hardened codesign flags only"
            );
        }

        let persisted = load_persisted_state(&config.state_file)?;
        if let Some(saved) = persisted.as_ref() {
            if !saved.installed_routes.is_empty() {
                backend.restore_installed_routes(saved.installed_routes.clone());
            }
            if saved.owned_system_proxy.is_some() {
                backend.restore_owned_system_proxy(saved.owned_system_proxy.clone());
            }
        }
        let (machine, boot_effects) = HelperLockdownMachine::recover_from_persisted(persisted);

        let core = Arc::new(HelperCore {
            config: config.clone(),
            backend,
            state: Mutex::new(HelperSharedState {
                machine,
                active_session_id: None,
                next_session_id: 1,
                retained_utun_fd: None,
            }),
        });

        // CRITICAL INVARIANT (V001): Enforce crash/reboot `LockdownHold` BEFORE opening Unix
        // sockets so zero packets can egress between daemon boot and `velumd` connection.
        if boot_effects.pf_effect != PfEffect::NoChange
            || boot_effects.teardown_network_stack
            || boot_effects.persist_state
        {
            let mut guard = core.state.lock().await;
            core.apply_effects(&mut guard, &boot_effects)
                .await
                .context("failed to apply boot crash-recovery lockdown effects")?;
            info!(
                mode = ?guard.machine.mode(),
                state_file = %config.state_file.display(),
                "applied startup lockdown recovery before binding sockets"
            );
        }

        // Bind both Unix sockets with `0o666` permissions; every connection is verified strictly
        // pre-frame via `verify_unix_peer` (`HardenedMachO` on engine socket, `UidAllowlist` with
        // root + macOS admin gid `80` on admin socket, V001).
        let engine_listener = bind_unix_socket(&config.engine_socket, 0o666)?;
        let admin_listener = bind_unix_socket(&config.admin_socket, 0o666)?;
        ensure_daemon_runtime_dir(&config.engine_socket, &config.velum_user)?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let engine_task = tokio::spawn(serve_engine_listener(
            Arc::clone(&core),
            engine_listener,
            shutdown_rx.clone(),
        ));
        let admin_task = tokio::spawn(serve_admin_listener(
            Arc::clone(&core),
            admin_listener,
            shutdown_rx.clone(),
        ));
        let timer_task = tokio::spawn(run_captive_expiry_watcher(
            Arc::clone(&core),
            config.captive_poll_interval,
            shutdown_rx,
        ));

        info!(
            engine_socket = %config.engine_socket.display(),
            admin_socket = %config.admin_socket.display(),
            state_file = %config.state_file.display(),
            "velum-helper listening"
        );

        Ok(Self {
            core,
            shutdown_tx,
            tasks: vec![engine_task, admin_task, timer_task],
        })
    }

    /// Returns the engine socket path.
    #[must_use]
    pub fn engine_socket(&self) -> &Path {
        &self.core.config.engine_socket
    }

    /// Returns the admin socket path.
    #[must_use]
    pub fn admin_socket(&self) -> &Path {
        &self.core.config.admin_socket
    }

    /// Returns a snapshot of the current IPC [`velum_platform_apple::LockdownModeState`].
    pub async fn current_ipc_state(&self) -> velum_platform_apple::LockdownModeState {
        let guard = self.core.state.lock().await;
        guard.machine.to_ipc_state(current_unix_secs())
    }

    /// Runs until `SIGTERM` or `SIGINT` is received, then stops listeners cleanly without
    /// disarming persisted fail-closed lockdown state (V001).
    pub async fn run_until_signal(self) -> Result<()> {
        wait_for_shutdown_signal().await;
        info!("velum-helper received shutdown signal");
        self.shutdown().await;
        Ok(())
    }

    /// Stops socket listeners and background tasks cleanly, removing socket files while preserving
    /// any persisted fail-closed `pf` lockdown state across restarts (V001).
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        if let Err(err) = remove_socket_if_present(&self.core.config.engine_socket) {
            warn!(
                path = %self.core.config.engine_socket.display(),
                error = %err,
                "failed to remove engine socket on shutdown"
            );
        }
        if let Err(err) = remove_socket_if_present(&self.core.config.admin_socket) {
            warn!(
                path = %self.core.config.admin_socket.display(),
                error = %err,
                "failed to remove admin socket on shutdown"
            );
        }
    }
}

fn ensure_active_session(
    guard: &HelperSharedState,
    session_id: u64,
) -> Result<(), EngineHelperResponse> {
    if guard.active_session_id != Some(session_id) {
        return Err(EngineHelperResponse::Error {
            message: format!(
                "engine session {session_id} has been superseded by a newer velumd connection"
            ),
        });
    }
    Ok(())
}

pub(crate) fn bind_unix_socket(
    path: &Path,
    mode_bits: rustix::fs::RawMode,
) -> Result<UnixListener> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    bail!(
                        "refusing to bind Unix socket inside non-directory or symlink '{}'",
                        parent.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed to create parent directory '{}' for Unix socket",
                        parent.display()
                    )
                })?;
                let created_meta = fs::symlink_metadata(parent).with_context(|| {
                    format!(
                        "failed to lstat parent directory '{}' after creation",
                        parent.display()
                    )
                })?;
                if !created_meta.file_type().is_dir() {
                    bail!(
                        "refusing to bind Unix socket inside non-directory or symlink '{}'",
                        parent.display()
                    );
                }
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to lstat parent directory '{}' for Unix socket",
                        parent.display()
                    )
                });
            }
        }
    }
    remove_socket_if_present(path)?;

    let listener = UnixListener::bind(path)
        .with_context(|| format!("failed to bind Unix socket '{}'", path.display()))?;

    #[cfg(unix)]
    {
        let mode = Mode::from_raw_mode(mode_bits);
        chmod_socket_nofollow(path, mode).with_context(|| {
            format!(
                "failed to set mode {:o} on Unix socket '{}'",
                mode_bits,
                path.display()
            )
        })?;
        let sock_meta = fs::symlink_metadata(path).with_context(|| {
            format!(
                "failed to lstat bound Unix socket '{}' after chmod",
                path.display()
            )
        })?;
        if !sock_meta.file_type().is_socket() {
            bail!(
                "bound Unix socket path '{}' is no longer a socket",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = mode_bits;

    Ok(listener)
}

pub(crate) fn remove_socket_if_present(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            if !meta.file_type().is_socket() {
                bail!("refusing to unlink non-socket path {}", path.display());
            }
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err)
                    .with_context(|| format!("failed to remove stale socket '{}'", path.display())),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("failed to lstat socket path '{}'", path.display()))
        }
    }
}

#[cfg(unix)]
fn chmod_socket_nofollow(path: &Path, mode: Mode) -> std::io::Result<()> {
    match chmodat(CWD, path, mode, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(()) => Ok(()),
        #[cfg(not(target_os = "macos"))]
        Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS) => {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to chmod non-socket path",
                ));
            }
            rustix::fs::chmod(path, mode).map_err(std::io::Error::from)
        }
        Err(err) => Err(std::io::Error::from(err)),
    }
}

/// Pre-creates `/var/run/velum/daemon` (`0o755`, owned by `velum_user`) when `velum-helper` runs
/// as `root` inside `/var/run/velum`, isolating unprivileged `velumd`'s socket directory from
/// root's helper sockets (V001).
fn ensure_daemon_runtime_dir(engine_socket: &Path, velum_user: &str) -> Result<()> {
    if engine_socket.parent() != Some(Path::new(PRODUCTION_RUNTIME_DIR)) {
        return Ok(());
    }
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    validate_pf_user(velum_user)?;

    let daemon_dir = Path::new(PRODUCTION_DAEMON_DIR);
    match fs::symlink_metadata(daemon_dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                bail!(
                    "refusing to use non-directory or symlink '{}'",
                    daemon_dir.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(daemon_dir).with_context(|| {
                format!(
                    "failed to create daemon runtime directory '{}'",
                    daemon_dir.display()
                )
            })?;
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to lstat daemon runtime directory '{}'",
                    daemon_dir.display()
                )
            });
        }
    }

    let mode = Mode::from_raw_mode(0o755);
    if let Err(err) = chmodat(CWD, daemon_dir, mode, AtFlags::SYMLINK_NOFOLLOW) {
        #[cfg(not(target_os = "macos"))]
        if matches!(err, rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS) {
            let meta = fs::symlink_metadata(daemon_dir)?;
            if meta.file_type().is_dir() {
                rustix::fs::chmod(daemon_dir, mode).with_context(|| {
                    format!(
                        "failed to set 0755 permissions on '{}'",
                        daemon_dir.display()
                    )
                })?;
            } else {
                bail!("refusing to chmod non-directory '{}'", daemon_dir.display());
            }
        } else {
            return Err(std::io::Error::from(err)).with_context(|| {
                format!(
                    "failed to set 0755 permissions on '{}'",
                    daemon_dir.display()
                )
            });
        }
        #[cfg(target_os = "macos")]
        return Err(std::io::Error::from(err)).with_context(|| {
            format!(
                "failed to set 0755 permissions on '{}'",
                daemon_dir.display()
            )
        });
    }

    if let Some((uid, gid)) = resolve_user_uid_gid(velum_user) {
        chownat(
            CWD,
            daemon_dir,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(std::io::Error::from)
        .with_context(|| {
            format!(
                "failed to chown '{}' to '{velum_user}' ({uid}:{gid})",
                daemon_dir.display()
            )
        })?;
    } else {
        warn!(
            user = velum_user,
            dir = %daemon_dir.display(),
            "could not resolve UID/GID for daemon user; leaving daemon socket directory root-owned"
        );
    }
    Ok(())
}

fn resolve_user_uid_gid(user: &str) -> Option<(u32, u32)> {
    let uid_out = Command::new("/usr/bin/id")
        .args(["-u", "--", user])
        .output()
        .ok()?;
    if !uid_out.status.success() {
        return None;
    }
    let gid_out = Command::new("/usr/bin/id")
        .args(["-g", "--", user])
        .output()
        .ok()?;
    if !gid_out.status.success() {
        return None;
    }
    let uid = String::from_utf8_lossy(&uid_out.stdout)
        .trim()
        .parse::<u32>()
        .ok()?;
    let gid = String::from_utf8_lossy(&gid_out.stdout)
        .trim()
        .parse::<u32>()
        .ok()?;
    Some((uid, gid))
}

async fn serve_engine_listener(
    core: Arc<HelperCore>,
    listener: UnixListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn_limit = Arc::new(Semaphore::new(MAX_ENGINE_CONNS));
    loop {
        let accept_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (stream, _) = match accept_res {
            Ok(pair) => pair,
            Err(err) => {
                warn!(error = %err, "engine listener accept error");
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };

        let peer = match verify_unix_peer(&stream, &core.config.engine_auth_policy) {
            Ok(peer) => peer,
            Err(err) => {
                warn!(error = %err, "rejected unauthorized helper-engine.sock peer");
                drop(stream);
                continue;
            }
        };

        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
            warn!(
                limit = MAX_ENGINE_CONNS,
                uid = peer.uid,
                pid = ?peer.pid,
                "rejecting helper-engine.sock connection: concurrent connection limit reached"
            );
            drop(stream);
            continue;
        };

        let session_id = {
            let mut guard = core.state.lock().await;
            let id = guard.next_session_id;
            guard.next_session_id = id.wrapping_add(1).max(1);
            guard.active_session_id = Some(id);
            let _ = guard.machine.handle_event(MachineEvent::EngineConnected);
            id
        };

        info!(
            session_id,
            uid = peer.uid,
            pid = ?peer.pid,
            "accepted authenticated velumd engine connection"
        );

        let conn_core = Arc::clone(&core);
        let conn_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_engine_connection(conn_core, session_id, stream, conn_shutdown).await;
        });
    }
}

async fn handle_engine_connection(
    core: Arc<HelperCore>,
    session_id: u64,
    stream: UnixStream,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut graceful_shutdown = false;
    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    graceful_shutdown = true;
                    break;
                }
                continue;
            }
            res = recv_frame_with_optional_fd(&stream) => res,
        };

        let (payload, unexpected_fd) = match frame {
            Ok(pair) => pair,
            Err(HelperIpcError::Framing(msg)) if msg.contains("EOF") => {
                debug!(session_id, "velumd engine socket reached EOF");
                break;
            }
            Err(err) => {
                warn!(session_id, error = %err, "velumd engine IPC read error");
                break;
            }
        };

        if let Some(fd) = unexpected_fd {
            drop(fd);
            let reply = EngineHelperResponse::Error {
                message: "engine requests must not attach SCM_RIGHTS file descriptors".into(),
            };
            if send_engine_reply(&stream, &reply, None).await.is_err() {
                break;
            }
            continue;
        }

        let req: EngineHelperRequest = match serde_json::from_slice(&payload) {
            Ok(req) => req,
            Err(err) => {
                let reply = EngineHelperResponse::Error {
                    message: format!("invalid EngineHelperRequest JSON: {err}"),
                };
                if send_engine_reply(&stream, &reply, None).await.is_err() {
                    break;
                }
                continue;
            }
        };

        let (reply, utun_fd) = core.handle_engine_request(session_id, req).await;
        let send_result = send_engine_reply(&stream, &reply, utun_fd.as_ref()).await;
        drop(utun_fd);

        if let Err(err) = send_result {
            let mut guard = core.state.lock().await;
            if guard.active_session_id == Some(session_id) {
                let _ = guard.retained_utun_fd.take();
            }
            drop(guard);
            warn!(session_id, error = %err, "failed to send EngineHelperResponse");
            break;
        }
    }

    if !graceful_shutdown {
        core.handle_engine_disconnect(session_id).await;
    }
}

async fn send_engine_reply(
    stream: &UnixStream,
    reply: &EngineHelperResponse,
    attach_fd: Option<&OwnedFd>,
) -> Result<(), HelperIpcError> {
    let bytes = serde_json::to_vec(reply)?;
    send_frame_with_optional_fd(stream, &bytes, attach_fd.map(AsFd::as_fd)).await
}

async fn serve_admin_listener(
    core: Arc<HelperCore>,
    listener: UnixListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conn_limit = Arc::new(Semaphore::new(MAX_ADMIN_CONNS));
    loop {
        let accept_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (stream, _) = match accept_res {
            Ok(pair) => pair,
            Err(err) => {
                warn!(error = %err, "admin listener accept error");
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };

        let peer = match verify_unix_peer(&stream, &core.config.admin_auth_policy) {
            Ok(peer) => peer,
            Err(err) => {
                warn!(error = %err, "rejected unauthorized helper-admin.sock peer");
                drop(stream);
                continue;
            }
        };

        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
            warn!(
                limit = MAX_ADMIN_CONNS,
                uid = peer.uid,
                pid = ?peer.pid,
                "rejecting helper-admin.sock connection: concurrent connection limit reached"
            );
            drop(stream);
            continue;
        };

        debug!(
            uid = peer.uid,
            gid = peer.gid,
            pid = ?peer.pid,
            "accepted authenticated helper-admin.sock peer"
        );

        let conn_core = Arc::clone(&core);
        let conn_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_admin_connection(conn_core, stream, conn_shutdown).await;
        });
    }
}

async fn handle_admin_connection(
    core: Arc<HelperCore>,
    stream: UnixStream,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let frame = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(ADMIN_FRAME_READ_TIMEOUT, recv_frame_with_optional_fd(&stream)) => res,
        };

        let (payload, unexpected_fd) = match frame {
            Ok(Ok(pair)) => pair,
            Ok(Err(HelperIpcError::Framing(msg))) if msg.contains("EOF") => break,
            Ok(Err(err)) => {
                debug!(error = %err, "admin connection closed");
                break;
            }
            Err(_) => {
                debug!("admin connection frame read timed out; closing");
                break;
            }
        };

        if let Some(fd) = unexpected_fd {
            drop(fd);
            let reply = AdminHelperResponse::Error {
                message: "admin requests must not attach SCM_RIGHTS file descriptors".into(),
            };
            let _ = send_admin_reply(&stream, &reply).await;
            break;
        }

        let req: AdminHelperRequest = match serde_json::from_slice(&payload) {
            Ok(req) => req,
            Err(err) => {
                let reply = AdminHelperResponse::Error {
                    message: format!("invalid AdminHelperRequest JSON: {err}"),
                };
                if send_admin_reply(&stream, &reply).await.is_err() {
                    break;
                }
                continue;
            }
        };

        let reply = core.handle_admin_request(req).await;
        if let Err(err) = send_admin_reply(&stream, &reply).await {
            debug!(error = %err, "failed to send AdminHelperResponse");
            break;
        }
    }
}

async fn send_admin_reply(
    stream: &UnixStream,
    reply: &AdminHelperResponse,
) -> Result<(), HelperIpcError> {
    let bytes = serde_json::to_vec(reply)?;
    send_frame_with_optional_fd(stream, &bytes, None).await
}

async fn run_captive_expiry_watcher(
    core: Arc<HelperCore>,
    poll_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let interval = poll_interval.max(Duration::from_millis(50));
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                core.tick_captive_expiry().await;
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
