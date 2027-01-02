//! Pure fail-closed `vif-lockdown` state machine and atomic `0600` crash-recovery persistence
//! (`/var/db/velum/lockdown-state.json`, V001).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use rustix::fs::{AtFlags, CWD, Mode, chmodat};
use serde::{Deserialize, Serialize};
use velum_platform_apple::{LockdownModeState, MAX_CAPTIVE_BYPASS_SECS, ValidatedIfName};

use crate::pf::PfRuleMode;
use crate::system::{PlannedRoute, SystemProxySpec};

/// Default root-owned `0600` crash-recovery state file persisted by `velum-helper` (V001).
pub const DEFAULT_STATE_FILE: &str = "/var/db/velum/lockdown-state.json";

/// Persisted JSON schema version for [`PersistedLockdownState`].
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Monotonic suffix counter preventing temp-file collisions during atomic state writes.
static TEMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Pure lockdown state of `velum-helper` exported for deterministic transitions and exhaustive
/// model checking (V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum HelperMode {
    /// `pf` anchor `com.velum` is disarmed and normal host networking is active.
    Disarmed,
    /// Fail-closed `vif-lockdown` is armed with an active `utun` interface attached.
    ArmedLockdown,
    /// Fail-closed crash/boot hold: rule 2 (`<utunN>`) is removed and stale non-`_velum` states
    /// are flushed so zero packets leak until `velumd` reconnects or an admin disarms lockdown.
    LockdownHold,
    /// Fail-open Enhanced Mode (`vif-lockdown = false`) with DNS/IPv6 leak guard only.
    ArmedFailOpen,
    /// Temporary time-bounded bypass suspending rule 7 catch-all until `expires_unix_secs`.
    CaptivePortalBypass {
        /// UNIX timestamp in seconds when fail-closed lockdown automatically rearms.
        expires_unix_secs: u64,
    },
}

impl HelperMode {
    /// Returns `true` when this mode represents a fail-closed desire that must recover into
    /// [`HelperMode::LockdownHold`] across crashes or reboots (V001).
    #[must_use]
    pub const fn desires_lockdown(self) -> bool {
        matches!(
            self,
            Self::ArmedLockdown | Self::LockdownHold | Self::CaptivePortalBypass { .. }
        )
    }

    /// Returns `true` when the `pf` anchor `com.velum` should currently be loaded.
    #[must_use]
    pub const fn pf_anchor_loaded(self) -> bool {
        !matches!(self, Self::Disarmed)
    }
}

/// Deterministic input event driving [`HelperLockdownMachine`] transitions (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineEvent {
    /// An authenticated `velumd` session connected on `helper-engine.sock`.
    EngineConnected,
    /// The active `velumd` session disconnected (EOF, crash, or `kill -9`).
    EngineDisconnected,
    /// `velumd` opened a new `utun` interface via `OpenUtun`.
    UtunOpened {
        /// Validated `utun[0-9]{1,4}` interface name.
        utun_name: ValidatedIfName,
        /// Whether IPv6 VIF was enabled on this `utun`.
        ipv6_vif: bool,
    },
    /// `velumd` requested `ArmPf`.
    ArmPf {
        /// Enables fail-closed catch-all rule 7 when `true`.
        vif_lockdown: bool,
        /// Omits local LAN bypass rule 6 when `true`.
        include_local_networks: bool,
        /// Enables dual-stack IPv6 rules when `true`.
        ipv6_vif: bool,
        /// Active `utun` interface permitted by rule 2 (`None` enters `LockdownHold` if locked).
        utun_name: Option<ValidatedIfName>,
    },
    /// `velumd` requested graceful `DisarmPf`.
    DisarmPf,
    /// An authenticated console admin requested `EmergencyDisarmLockdown` on `helper-admin.sock`.
    AdminDisarmLockdown,
    /// An authenticated console admin requested `CaptivePortalBypass` for `duration_secs`.
    AdminCaptivePortalBypass {
        /// Requested bypass duration in seconds (clamped defensively to `1..=300`).
        duration_secs: u16,
        /// Current UNIX epoch timestamp in seconds.
        now_unix_secs: u64,
    },
    /// Periodic clock tick checking whether an active captive-portal bypass has expired.
    Tick {
        /// Current UNIX epoch timestamp in seconds.
        now_unix_secs: u64,
    },
}

/// `pf` backend mutation emitted by a [`HelperLockdownMachine`] transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PfEffect {
    /// Leave the `pf` anchor untouched.
    NoChange,
    /// Render and load `com.velum` using this [`PfRuleMode`].
    Apply(PfRuleMode),
    /// Flush `com.velum` and release any held `pfctl -E` reference token.
    Disable,
}

/// Exact OS side-effects required to materialize a [`HelperLockdownMachine`] transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionEffects {
    /// Resulting `pf` anchor action.
    pub pf_effect: PfEffect,
    /// When `true`, flush stale non-`_velum` `pf` states so existing physical flows re-evaluate.
    pub flush_non_velum_states: bool,
    /// When `true`, immediately close the helper's retained `utun` file descriptor copy.
    pub close_retained_utun: bool,
    /// When `true`, tear down Velum routes, temporary `SCDynamicStore` DNS, and system proxy.
    pub teardown_network_stack: bool,
    /// When `true`, atomically persist [`PersistedLockdownState`] (`0600`) to disk.
    pub persist_state: bool,
}

impl TransitionEffects {
    /// No-op effect descriptor used when an event leaves state unchanged.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            pf_effect: PfEffect::NoChange,
            flush_non_velum_states: false,
            close_retained_utun: false,
            teardown_network_stack: false,
            persist_state: false,
        }
    }
}

/// On-disk `0600` JSON record surviving `velum-helper` restarts and macOS reboots (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedLockdownState {
    /// Format version (`1`).
    pub schema_version: u32,
    /// Last active helper mode.
    pub mode: HelperMode,
    /// `true` whenever fail-closed lockdown must be enforced immediately at next boot before
    /// `velumd` connects.
    pub desired_lockdown: bool,
    /// Last `include-local-networks` setting used for `pf` rule 6.
    pub include_local_networks: bool,
    /// Last `ipv6-vif` setting used for `pf` rule 3 and `inet6` blocking.
    pub ipv6_vif: bool,
    /// `pfctl -E` reference token held by `velum-helper`, if any.
    pub pf_token: Option<String>,
    /// Routes installed by Velum so boot/crash recovery and emergency disarm can remove them.
    #[serde(default)]
    pub installed_routes: Vec<PlannedRoute>,
    /// System proxy endpoint owned by Velum so teardown only clears proxy services still pointing
    /// at Velum's listener rather than clobbering third-party proxy tools (V007).
    #[serde(default)]
    pub owned_system_proxy: Option<SystemProxySpec>,
    /// Last write timestamp in UNIX seconds.
    pub updated_unix_secs: u64,
}

/// Pure deterministic fail-closed lockdown state machine (V001).
///
/// Exported without async/OS coupling so unit tests and Wave 5 exhaustive BFS model checkers can
/// verify that zero fail-open state is reachable from [`HelperMode::ArmedLockdown`] upon `velumd`
/// crash or EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperLockdownMachine {
    mode: HelperMode,
    active_utun: Option<ValidatedIfName>,
    include_local_networks: bool,
    ipv6_vif: bool,
    engine_connected: bool,
    pf_token: Option<String>,
    installed_routes: Vec<PlannedRoute>,
    owned_system_proxy: Option<SystemProxySpec>,
}

impl Default for HelperLockdownMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl HelperLockdownMachine {
    /// Creates a fresh disarmed lockdown state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: HelperMode::Disarmed,
            active_utun: None,
            include_local_networks: false,
            ipv6_vif: false,
            engine_connected: false,
            pf_token: None,
            installed_routes: Vec::new(),
            owned_system_proxy: None,
        }
    }

    /// Reconstructs startup state from an optional persisted `lockdown-state.json` file (V001).
    ///
    /// Whenever `persisted` indicates fail-closed lockdown was active (`ArmedLockdown`,
    /// `LockdownHold`, or an interrupted `CaptivePortalBypass`), startup **immediately** enters
    /// [`HelperMode::LockdownHold`] and emits `PfEffect::Apply(PfRuleMode::LockdownHold)` so
    /// boot-before-`velumd` leaks zero packets.
    #[must_use]
    pub fn recover_from_persisted(
        persisted: Option<PersistedLockdownState>,
    ) -> (Self, TransitionEffects) {
        let Some(saved) = persisted else {
            return (Self::new(), TransitionEffects::none());
        };

        if saved.desired_lockdown || saved.mode.desires_lockdown() {
            let machine = Self {
                mode: HelperMode::LockdownHold,
                active_utun: None,
                include_local_networks: saved.include_local_networks,
                ipv6_vif: saved.ipv6_vif,
                engine_connected: false,
                pf_token: saved.pf_token,
                installed_routes: saved.installed_routes,
                owned_system_proxy: saved.owned_system_proxy,
            };
            let effects = TransitionEffects {
                pf_effect: PfEffect::Apply(PfRuleMode::LockdownHold),
                flush_non_velum_states: true,
                close_retained_utun: true,
                teardown_network_stack: false,
                persist_state: true,
            };
            return (machine, effects);
        }

        // If the previous process crashed while fail-open, held a stale `pfctl -E` token, or left
        // persisted routes or owned system proxy behind, disarm cleanly at boot and normalize
        // persisted state.
        let had_pf = saved.pf_token.is_some() || saved.mode.pf_anchor_loaded();
        let had_routes = !saved.installed_routes.is_empty();
        let had_proxy = saved.owned_system_proxy.is_some();
        let machine = Self {
            mode: HelperMode::Disarmed,
            active_utun: None,
            include_local_networks: saved.include_local_networks,
            ipv6_vif: saved.ipv6_vif,
            engine_connected: false,
            pf_token: saved.pf_token,
            installed_routes: saved.installed_routes,
            owned_system_proxy: saved.owned_system_proxy,
        };
        let effects = if had_pf || had_routes || had_proxy {
            TransitionEffects {
                pf_effect: if had_pf {
                    PfEffect::Disable
                } else {
                    PfEffect::NoChange
                },
                flush_non_velum_states: false,
                close_retained_utun: true,
                teardown_network_stack: true,
                persist_state: true,
            }
        } else {
            TransitionEffects::none()
        };
        (machine, effects)
    }

    /// Returns the current [`HelperMode`].
    #[must_use]
    pub const fn mode(&self) -> HelperMode {
        self.mode
    }

    /// Returns the currently attached `utun` interface name, if any.
    #[must_use]
    pub fn active_utun(&self) -> Option<&ValidatedIfName> {
        self.active_utun.as_ref()
    }

    /// Returns whether `include-local-networks` is currently enabled for `pf` rule 6.
    #[must_use]
    pub const fn include_local_networks(&self) -> bool {
        self.include_local_networks
    }

    /// Returns whether `ipv6-vif` is currently enabled for `pf` rule 3 and `inet6` filtering.
    #[must_use]
    pub const fn ipv6_vif(&self) -> bool {
        self.ipv6_vif
    }

    /// Returns whether an authenticated `velumd` engine session is currently connected.
    #[must_use]
    pub const fn engine_connected(&self) -> bool {
        self.engine_connected
    }

    /// Returns whether `pf` anchor `com.velum` is expected to be loaded.
    #[must_use]
    pub const fn pf_anchor_loaded(&self) -> bool {
        self.mode.pf_anchor_loaded()
    }

    /// Returns the active `pfctl -E` reference token, if any.
    #[must_use]
    pub fn pf_token(&self) -> Option<&str> {
        self.pf_token.as_deref()
    }

    /// Updates the stored `pfctl -E` reference token after a backend `apply_pf_anchor` or
    /// `disable_pf_anchor` call completes.
    pub fn set_pf_token(&mut self, token: Option<String>) {
        self.pf_token = token;
    }

    /// Returns the currently persisted list of Velum-installed routes.
    #[must_use]
    pub fn installed_routes(&self) -> &[PlannedRoute] {
        &self.installed_routes
    }

    /// Replaces the tracked list of Velum-installed routes for crash-recovery persistence.
    pub fn set_installed_routes(&mut self, routes: Vec<PlannedRoute>) {
        self.installed_routes = routes;
    }

    /// Returns the currently persisted system proxy endpoint owned by Velum, if any (V007).
    #[must_use]
    pub fn owned_system_proxy(&self) -> Option<&SystemProxySpec> {
        self.owned_system_proxy.as_ref()
    }

    /// Updates the persisted system proxy endpoint owned by Velum (V007).
    pub fn set_owned_system_proxy(&mut self, spec: Option<SystemProxySpec>) {
        self.owned_system_proxy = spec;
    }

    /// Converts internal machine state into the public IPC [`LockdownModeState`] schema.
    #[must_use]
    pub fn to_ipc_state(&self, now_unix_secs: u64) -> LockdownModeState {
        match self.mode {
            HelperMode::Disarmed => LockdownModeState::Disarmed,
            HelperMode::ArmedLockdown => match &self.active_utun {
                Some(utun_name) => LockdownModeState::ArmedLockdown {
                    utun_name: utun_name.clone(),
                },
                None => LockdownModeState::LockdownHold,
            },
            HelperMode::LockdownHold => LockdownModeState::LockdownHold,
            HelperMode::ArmedFailOpen => LockdownModeState::ArmedFailOpen,
            HelperMode::CaptivePortalBypass { expires_unix_secs } => {
                LockdownModeState::CaptivePortalBypass {
                    remaining_secs: expires_unix_secs.saturating_sub(now_unix_secs),
                }
            }
        }
    }

    /// Builds a serializable [`PersistedLockdownState`] snapshot for atomic `0600` persistence.
    #[must_use]
    pub fn to_persisted(&self, now_unix_secs: u64) -> PersistedLockdownState {
        PersistedLockdownState {
            schema_version: STATE_SCHEMA_VERSION,
            mode: self.mode,
            desired_lockdown: self.mode.desires_lockdown(),
            include_local_networks: self.include_local_networks,
            ipv6_vif: self.ipv6_vif,
            pf_token: self.pf_token.clone(),
            installed_routes: self.installed_routes.clone(),
            owned_system_proxy: self.owned_system_proxy.clone(),
            updated_unix_secs: now_unix_secs,
        }
    }

    /// Applies one [`MachineEvent`] and returns the resulting [`TransitionEffects`] to execute.
    pub fn handle_event(&mut self, event: MachineEvent) -> Result<TransitionEffects> {
        match event {
            MachineEvent::EngineConnected => {
                self.engine_connected = true;
                Ok(TransitionEffects::none())
            }
            MachineEvent::UtunOpened {
                utun_name,
                ipv6_vif,
            } => {
                self.active_utun = Some(utun_name);
                self.ipv6_vif = ipv6_vif;
                Ok(TransitionEffects::none())
            }
            MachineEvent::ArmPf {
                vif_lockdown,
                include_local_networks,
                ipv6_vif,
                utun_name,
            } => {
                self.include_local_networks = include_local_networks;
                self.ipv6_vif = ipv6_vif;
                self.active_utun = utun_name;

                if vif_lockdown {
                    if self.engine_connected && self.active_utun.is_some() {
                        self.mode = HelperMode::ArmedLockdown;
                        Ok(TransitionEffects {
                            pf_effect: PfEffect::Apply(PfRuleMode::ArmedLockdown),
                            flush_non_velum_states: true,
                            close_retained_utun: false,
                            teardown_network_stack: false,
                            persist_state: true,
                        })
                    } else {
                        // Fail-closed: never emit rule 2 without both a connected engine and a
                        // validated `utun` name (V001).
                        self.active_utun = None;
                        self.mode = HelperMode::LockdownHold;
                        Ok(TransitionEffects {
                            pf_effect: PfEffect::Apply(PfRuleMode::LockdownHold),
                            flush_non_velum_states: true,
                            close_retained_utun: false,
                            teardown_network_stack: false,
                            persist_state: true,
                        })
                    }
                } else {
                    // Flush pre-existing non-`_velum` states in fail-open mode too so established
                    // `:53`/`:853` and (when `!ipv6_vif`) `inet6` sockets re-evaluate immediately.
                    self.mode = HelperMode::ArmedFailOpen;
                    Ok(TransitionEffects {
                        pf_effect: PfEffect::Apply(PfRuleMode::ArmedFailOpen),
                        flush_non_velum_states: true,
                        close_retained_utun: false,
                        teardown_network_stack: false,
                        persist_state: true,
                    })
                }
            }
            MachineEvent::DisarmPf => {
                // Clear `active_utun` on clean disarm so a subsequent `EngineDisconnected` EOF
                // in `Disarmed` does not trigger `teardown_network_stack` and wipe active System
                // Proxy settings or run fallback `route delete` sweeps.
                self.mode = HelperMode::Disarmed;
                self.active_utun = None;
                Ok(TransitionEffects {
                    pf_effect: PfEffect::Disable,
                    flush_non_velum_states: false,
                    close_retained_utun: true,
                    teardown_network_stack: false,
                    persist_state: true,
                })
            }
            MachineEvent::EngineDisconnected => {
                self.engine_connected = false;
                let had_utun = self.active_utun.take().is_some();
                match self.mode {
                    HelperMode::ArmedLockdown | HelperMode::LockdownHold => {
                        // CRITICAL INVARIANT (V001): unexpected `velumd` crash/EOF while locked
                        // NEVER fails open. Transition immediately to `LockdownHold` (removing
                        // rule 2 `<utunN>`), close retained `utun` fd, flush non-`_velum` states,
                        // and keep `lo0` `RTF_REJECT` routes active until respawn or admin disarm.
                        self.mode = HelperMode::LockdownHold;
                        Ok(TransitionEffects {
                            pf_effect: PfEffect::Apply(PfRuleMode::LockdownHold),
                            flush_non_velum_states: true,
                            close_retained_utun: true,
                            teardown_network_stack: false,
                            persist_state: true,
                        })
                    }
                    HelperMode::ArmedFailOpen => {
                        self.mode = HelperMode::Disarmed;
                        Ok(TransitionEffects {
                            pf_effect: PfEffect::Disable,
                            flush_non_velum_states: false,
                            close_retained_utun: true,
                            teardown_network_stack: true,
                            persist_state: true,
                        })
                    }
                    HelperMode::CaptivePortalBypass { .. } => {
                        // Engine died during an active captive-portal bypass: strip rule 2
                        // immediately so the dead `utun` name cannot be reused; expiry will
                        // automatically rearm into `LockdownHold`.
                        Ok(TransitionEffects {
                            pf_effect: PfEffect::Apply(PfRuleMode::ArmedFailOpen),
                            flush_non_velum_states: false,
                            close_retained_utun: true,
                            teardown_network_stack: false,
                            persist_state: true,
                        })
                    }
                    HelperMode::Disarmed => Ok(TransitionEffects {
                        pf_effect: PfEffect::NoChange,
                        flush_non_velum_states: false,
                        close_retained_utun: true,
                        teardown_network_stack: had_utun,
                        persist_state: false,
                    }),
                }
            }
            MachineEvent::AdminDisarmLockdown => {
                self.mode = HelperMode::Disarmed;
                self.active_utun = None;
                Ok(TransitionEffects {
                    pf_effect: PfEffect::Disable,
                    flush_non_velum_states: false,
                    close_retained_utun: true,
                    teardown_network_stack: true,
                    persist_state: true,
                })
            }
            MachineEvent::AdminCaptivePortalBypass {
                duration_secs,
                now_unix_secs,
            } => {
                if duration_secs == 0 {
                    bail!("captive portal bypass duration must be at least 1 second");
                }
                if !self.mode.desires_lockdown() {
                    bail!("captive portal bypass requires active vif-lockdown");
                }
                let clamped = duration_secs.min(MAX_CAPTIVE_BYPASS_SECS);
                let expires_unix_secs = now_unix_secs.saturating_add(u64::from(clamped));
                self.mode = HelperMode::CaptivePortalBypass { expires_unix_secs };
                Ok(TransitionEffects {
                    pf_effect: PfEffect::Apply(PfRuleMode::ArmedFailOpen),
                    flush_non_velum_states: false,
                    close_retained_utun: false,
                    teardown_network_stack: false,
                    persist_state: true,
                })
            }
            MachineEvent::Tick { now_unix_secs } => {
                let HelperMode::CaptivePortalBypass { expires_unix_secs } = self.mode else {
                    return Ok(TransitionEffects::none());
                };
                if now_unix_secs < expires_unix_secs {
                    return Ok(TransitionEffects::none());
                }
                if self.engine_connected && self.active_utun.is_some() {
                    self.mode = HelperMode::ArmedLockdown;
                    Ok(TransitionEffects {
                        pf_effect: PfEffect::Apply(PfRuleMode::ArmedLockdown),
                        flush_non_velum_states: true,
                        close_retained_utun: false,
                        teardown_network_stack: false,
                        persist_state: true,
                    })
                } else {
                    self.active_utun = None;
                    self.mode = HelperMode::LockdownHold;
                    Ok(TransitionEffects {
                        pf_effect: PfEffect::Apply(PfRuleMode::LockdownHold),
                        flush_non_velum_states: true,
                        close_retained_utun: false,
                        teardown_network_stack: false,
                        persist_state: true,
                    })
                }
            }
        }
    }
}

/// Returns the current UNIX epoch time in whole seconds.
#[must_use]
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Loads [`PersistedLockdownState`] from `path`, returning `Ok(None)` when the file does not exist.
pub fn load_persisted_state(path: &Path) -> Result<Option<PersistedLockdownState>> {
    match fs::read(path) {
        Ok(bytes) => {
            let state: PersistedLockdownState =
                serde_json::from_slice(&bytes).with_context(|| {
                    format!(
                        "failed to parse persisted lockdown state JSON at '{}'",
                        path.display()
                    )
                })?;
            Ok(Some(state))
        }
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to read persisted lockdown state at '{}'",
                path.display()
            )
        }),
    }
}

/// Atomically persists `state` to `path` with strict `0o600` file permissions and `0o700`
/// non-symlink parent directory enforcement (V001).
pub fn save_persisted_state(path: &Path, state: &PersistedLockdownState) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                bail!(
                    "refusing to persist lockdown state inside non-directory or symlink '{}'",
                    parent.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create state directory '{}' for lockdown persistence",
                    parent.display()
                )
            })?;
            let created_meta = fs::symlink_metadata(parent).with_context(|| {
                format!(
                    "failed to lstat state directory '{}' after creation",
                    parent.display()
                )
            })?;
            if !created_meta.file_type().is_dir() {
                bail!(
                    "refusing to persist lockdown state inside non-directory or symlink '{}'",
                    parent.display()
                );
            }
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to lstat state directory '{}' for lockdown persistence",
                    parent.display()
                )
            });
        }
    }

    let dir_mode = Mode::from_raw_mode(0o700);
    chmod_nofollow(parent, dir_mode).with_context(|| {
        format!(
            "failed to enforce 0700 permissions on state directory '{}'",
            parent.display()
        )
    })?;

    let seq = TEMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lockdown-state.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let payload = serde_json::to_vec_pretty(state)
        .context("failed to serialize PersistedLockdownState as JSON")?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).with_context(|| {
        format!(
            "failed to create temporary state file '{}'",
            tmp_path.display()
        )
    })?;
    file.write_all(&payload)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .with_context(|| {
            format!(
                "failed to write temporary state file '{}'",
                tmp_path.display()
            )
        })?;
    drop(file);

    let file_mode = Mode::from_raw_mode(0o600);
    chmod_nofollow(&tmp_path, file_mode).with_context(|| {
        format!(
            "failed to set 0600 permissions on temporary state file '{}'",
            tmp_path.display()
        )
    })?;

    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed to atomically replace lockdown state file '{}'",
            path.display()
        )
    })?;
    Ok(())
}

fn chmod_nofollow(path: &Path, mode: Mode) -> std::io::Result<()> {
    match chmodat(CWD, path, mode, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(()) => Ok(()),
        #[cfg(not(target_os = "macos"))]
        Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS) => {
            // Older Linux kernels lack `fchmodat2` `AT_SYMLINK_NOFOLLOW`; reject symlinks first.
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to chmod symlink",
                ));
            }
            rustix::fs::chmod(path, mode).map_err(std::io::Error::from)
        }
        Err(err) => Err(std::io::Error::from(err)),
    }
}
