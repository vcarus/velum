//! Inbound TCP/MTProto, local UDP+TCP DNS, and Unix control socket supervision with
//! zero-drop incremental listener reconciliation across profile hot reloads (V001).

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use velum_config_surge::VelumProfile;
use velum_control::LogLevel;
use velum_dns_fakeip::{serve_tcp_listener, serve_udp_socket};
use velum_inbound::{
    DcEndpointMap, InboundRouter, MtProtoConfig, MtProtoInboundSecret, serve_http_listener,
    serve_mtproto_listener, serve_socks5_listener,
};

use super::DaemonState;

pub(super) struct RunningListener<K> {
    pub(super) key: K,
    pub(super) bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl<K> RunningListener<K> {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SimpleListenerKey {
    requested: SocketAddr,
    allow_wifi_access: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MtProtoListenerKey {
    requested: SocketAddr,
    allow_wifi_access: bool,
    prefer_ipv6: bool,
    secret_bytes: Vec<u8>,
}

pub(super) struct RunningDnsServer {
    pub(super) udp_addr: SocketAddr,
    pub(super) tcp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl RunningDnsServer {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.udp_task.await;
        let _ = self.tcp_task.await;
    }
}

pub(super) struct ListenerSupervisor {
    pub(super) http: Vec<RunningListener<SimpleListenerKey>>,
    pub(super) socks5: Vec<RunningListener<SimpleListenerKey>>,
    pub(super) mtproto: Option<RunningListener<MtProtoListenerKey>>,
    pub(super) dns: Option<RunningDnsServer>,
}

impl ListenerSupervisor {
    pub(super) fn new() -> Self {
        Self {
            http: Vec::new(),
            socks5: Vec::new(),
            mtproto: None,
            dns: None,
        }
    }

    pub(super) async fn stop_all(&mut self) {
        for l in self.http.drain(..) {
            l.stop().await;
        }
        for l in self.socks5.drain(..) {
            l.stop().await;
        }
        if let Some(l) = self.mtproto.take() {
            l.stop().await;
        }
        if let Some(d) = self.dns.take() {
            d.stop().await;
        }
    }
}

impl DaemonState {
    pub(super) async fn reconcile_listeners(
        &self,
        profile: &VelumProfile,
        router: Arc<InboundRouter>,
        dns_changed: bool,
        quiet_conflicts: bool,
    ) -> Result<()> {
        let mut sup = self.listeners.lock().await;
        let allow_wifi = profile.general.allow_wifi_access;
        let mut skipped_listeners = Vec::new();

        // 1. HTTP listeners: bind all unique configured `http-listen` addresses, preserving
        // unchanged listeners and binding new sockets BEFORE stopping removed ones.
        let desired_http: Vec<SimpleListenerKey> = effective_listen_addrs(
            profile.general.http_listen,
            &profile.general.http_listen_addrs,
        )
        .into_iter()
        .map(|requested| SimpleListenerKey {
            requested,
            allow_wifi_access: allow_wifi,
        })
        .collect();
        skipped_listeners.extend(
            reconcile_multi_simple_listeners(
                &mut sup.http,
                &desired_http,
                "http-listen",
                false,
                Arc::clone(&router),
                quiet_conflicts,
            )
            .await?,
        );

        // 2. SOCKS5 listeners: bind all unique configured `socks5-listen` addresses so secondary
        // ports (for example `127.0.0.1:1080, 127.0.0.1:1089`) match `IN-PORT` rules cleanly.
        let desired_socks5: Vec<SimpleListenerKey> = effective_listen_addrs(
            profile.general.socks5_listen,
            &profile.general.socks5_listen_addrs,
        )
        .into_iter()
        .map(|requested| SimpleListenerKey {
            requested,
            allow_wifi_access: allow_wifi,
        })
        .collect();
        skipped_listeners.extend(
            reconcile_multi_simple_listeners(
                &mut sup.socks5,
                &desired_socks5,
                "socks5-listen",
                true,
                Arc::clone(&router),
                quiet_conflicts,
            )
            .await?,
        );

        // 3. Local Telegram MTProto listener (requires both mtproto-listen and mtproto-secret).
        let desired_mtproto = match (
            profile.general.mtproto_listen,
            profile.general.mtproto_secret.as_ref(),
        ) {
            (Some(requested), Some(secret)) => Some(MtProtoListenerKey {
                requested,
                allow_wifi_access: allow_wifi,
                prefer_ipv6: profile.general.mtproto_ipv6.unwrap_or(profile.general.ipv6),
                secret_bytes: secret.as_bytes().to_vec(),
            }),
            _ => None,
        };
        if sup.mtproto.as_ref().map(|r| &r.key) != desired_mtproto.as_ref() {
            match desired_mtproto {
                Some(key) => {
                    let inbound_secret = MtProtoInboundSecret::from_raw_bytes(&key.secret_bytes)
                        .map_err(|err| anyhow!("invalid mtproto-secret: {err}"))?;
                    let mut dc_map = DcEndpointMap::official();
                    for &(dc, v4, v6) in &self.options.mtproto_dc_overrides {
                        dc_map.insert_dc(dc, v4, v6);
                    }
                    let mut mt_cfg = MtProtoConfig::new(inbound_secret);
                    mt_cfg.dc_map = dc_map;
                    mt_cfg.prefer_ipv6 = key.prefer_ipv6;
                    mt_cfg.allow_wifi_access = key.allow_wifi_access;

                    let same_addr = sup
                        .mtproto
                        .as_ref()
                        .is_some_and(|old| old.key.requested == key.requested);
                    if same_addr && let Some(old) = sup.mtproto.take() {
                        old.stop().await;
                    }
                    match TcpListener::bind(key.requested).await {
                        Ok(listener) => {
                            if !same_addr && let Some(old) = sup.mtproto.take() {
                                old.stop().await;
                            }
                            let bound_addr = listener.local_addr()?;
                            let (tx, rx) = watch::channel(false);
                            let task_router = Arc::clone(&router);
                            let task = tokio::spawn(async move {
                                if let Err(err) = serve_mtproto_listener(
                                    listener,
                                    task_router,
                                    Arc::new(mt_cfg),
                                    rx,
                                )
                                .await
                                {
                                    warn!(
                                        %bound_addr,
                                        error = %err,
                                        "MTProto listener exited with error"
                                    );
                                }
                            });
                            info!(%bound_addr, "MTProto proxy listener bound");
                            sup.mtproto = Some(RunningListener {
                                key,
                                bound_addr,
                                shutdown_tx: tx,
                                task,
                            });
                        }
                        Err(err)
                            if err.kind() == ErrorKind::AddrInUse && key.requested.port() != 0 =>
                        {
                            // Keep the control socket and remaining listeners alive when a sibling
                            // proxy app currently occupies an explicit profile port (V001).
                            if !same_addr && let Some(old) = sup.mtproto.take() {
                                old.stop().await;
                            }
                            if quiet_conflicts {
                                debug!(
                                    listener = "mtproto-listen",
                                    addr = %key.requested,
                                    "MTProto listener port still in use during background reclaim"
                                );
                            } else {
                                warn!(
                                    listener = "mtproto-listen",
                                    addr = %key.requested,
                                    "MTProto listener port already in use by another process; skipping until port is freed or changed"
                                );
                            }
                            skipped_listeners.push(format!("mtproto-listen {}", key.requested));
                        }
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!("failed to bind mtproto-listen on {}", key.requested)
                            });
                        }
                    }
                }
                None => {
                    if let Some(old) = sup.mtproto.take() {
                        old.stop().await;
                    }
                }
            }
        }

        // 4. Optional local UDP+TCP DNS listener (`--dns-listen`).
        if let Some(dns_req) = self.dns_listen_arg
            && (sup.dns.is_none() || dns_changed)
        {
            let target_addr = match sup.dns.take() {
                Some(old) => {
                    let prev_addr = old.udp_addr;
                    old.stop().await;
                    // Preserve the originally assigned ephemeral port across reloads when `:0`
                    // was supplied on startup.
                    if dns_req.port() == 0 {
                        prev_addr
                    } else {
                        dns_req
                    }
                }
                None => dns_req,
            };
            let (udp_sock, tcp_listener, udp_addr, tcp_addr) =
                bind_dns_udp_and_tcp(target_addr).await?;
            let (tx, rx_udp) = watch::channel(false);
            let rx_tcp = tx.subscribe();
            let dns_engine = self.dns_resolver.load();
            let engine_for_udp = Arc::clone(&dns_engine);
            let udp_task = tokio::spawn(async move {
                if let Err(err) = serve_udp_socket(engine_for_udp, udp_sock, rx_udp).await {
                    warn!(%udp_addr, error = %err, "UDP DNS listener exited with error");
                }
            });
            let tcp_task = tokio::spawn(async move {
                if let Err(err) = serve_tcp_listener(dns_engine, tcp_listener, rx_tcp).await {
                    warn!(%tcp_addr, error = %err, "TCP DNS listener exited with error");
                }
            });
            info!(%udp_addr, %tcp_addr, "local DNS UDP+TCP listener bound");
            sup.dns = Some(RunningDnsServer {
                udp_addr,
                tcp_addr,
                shutdown_tx: tx,
                udp_task,
                tcp_task,
            });
        }

        let prev_skipped = {
            let mut tel = self.telemetry.write().unwrap_or_else(|p| p.into_inner());
            tel.bound_http_listen = sup.http.first().map(|l| l.bound_addr);
            tel.bound_socks5_listen = sup.socks5.first().map(|l| l.bound_addr);
            std::mem::replace(&mut tel.skipped_listeners, skipped_listeners.clone())
        };
        if !skipped_listeners.is_empty() && skipped_listeners != prev_skipped {
            let summary = format!(
                "listener port(s) already in use by another process: {}",
                skipped_listeners.join(", ")
            );
            let _ = self.log_buffer.push(LogLevel::Warn, "listener", &summary);
        }

        Ok(())
    }

    /// Retries binding any canonical listener ports that previously fell back or were skipped due
    /// to `AddrInUse` (for example while a sibling proxy app held `http-listen` or `socks5-listen`)
    /// and refreshes macOS System Proxy when a primary bound port moves back to its canonical
    /// address (V010). Returns immediately with zero syscalls when no listeners are skipped.
    pub(super) async fn try_reclaim_skipped_listeners(&self) {
        let has_skipped = {
            let tel = self.telemetry.read().unwrap_or_else(|p| p.into_inner());
            !tel.skipped_listeners.is_empty()
        };
        if !has_skipped {
            return;
        }
        let Ok(_reload_guard) = self.reload_lock.try_lock() else {
            return;
        };
        let (prev_http, prev_socks5) = {
            let tel = self.telemetry.read().unwrap_or_else(|p| p.into_inner());
            if tel.skipped_listeners.is_empty() {
                return;
            }
            (tel.bound_http_listen, tel.bound_socks5_listen)
        };
        let profile = self
            .active_profile
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .profile
            .clone();
        let active_router = self.inbound_router.load_full();
        if let Err(err) = self
            .reconcile_listeners(&profile, active_router, false, true)
            .await
        {
            warn!(error = %err, "background listener port reclaim failed");
            return;
        }
        let (next_http, next_socks5, system_proxy_enabled, all_reclaimed) = {
            let tel = self.telemetry.read().unwrap_or_else(|p| p.into_inner());
            (
                tel.bound_http_listen,
                tel.bound_socks5_listen,
                tel.system_proxy_enabled,
                tel.skipped_listeners.is_empty(),
            )
        };
        if next_http != prev_http || next_socks5 != prev_socks5 {
            info!(
                ?prev_http,
                ?next_http,
                ?prev_socks5,
                ?next_socks5,
                "reclaimed canonical proxy listener port(s) after sibling release"
            );
            if system_proxy_enabled && let Err(err) = self.set_system_proxy(true).await {
                warn!(
                    error = %err,
                    "failed to refresh macOS system proxy after reclaiming canonical listener ports"
                );
            }
        }
        if all_reclaimed {
            let _ = self.log_buffer.push(
                LogLevel::Info,
                "listener",
                "reclaimed all previously skipped listener ports",
            );
        }
    }
}

fn effective_listen_addrs(primary: Option<SocketAddr>, all: &[SocketAddr]) -> Vec<SocketAddr> {
    if !all.is_empty() {
        return all.to_vec();
    }
    primary.into_iter().collect()
}

async fn reconcile_multi_simple_listeners(
    running: &mut Vec<RunningListener<SimpleListenerKey>>,
    desired: &[SimpleListenerKey],
    label: &str,
    is_socks5: bool,
    router: Arc<InboundRouter>,
    quiet_conflicts: bool,
) -> Result<Vec<String>> {
    let all_exact = running.len() == desired.len()
        && running
            .iter()
            .zip(desired.iter())
            .all(|(r, d)| &r.key == d && (d.requested.port() == 0 || r.bound_addr == d.requested));
    if all_exact {
        return Ok(Vec::new());
    }

    // Phase 1: pre-bind every genuinely new socket address BEFORE stopping any existing listener
    // so a bind failure on a secondary port leaves all currently active listeners intact. When the
    // primary (`idx == 0`) explicit HTTP or SOCKS5 port is held by a sibling proxy (`AddrInUse`),
    // bind an ephemeral fallback port on the same IP so `SetSystemProxy` works immediately without
    // modifying `default.conf`, automatically reclaiming the canonical port once freed (V010).
    let mut prebound: HashMap<usize, (TcpListener, SocketAddr)> = HashMap::new();
    let mut keep_existing_fallback: HashSet<usize> = HashSet::new();
    let mut skipped_indices: HashSet<usize> = HashSet::new();
    let mut skipped: Vec<String> = Vec::new();
    for (idx, key) in desired.iter().enumerate() {
        let already_bound_canonical = running.iter().any(|r| {
            r.key.requested == key.requested
                && (key.requested.port() == 0 || r.bound_addr == key.requested)
        });
        if already_bound_canonical {
            continue;
        }
        match TcpListener::bind(key.requested).await {
            Ok(listener) => {
                let bound_addr = listener.local_addr()?;
                prebound.insert(idx, (listener, bound_addr));
            }
            Err(err) if err.kind() == ErrorKind::AddrInUse && key.requested.port() != 0 => {
                if idx == 0 {
                    if let Some(existing_fb) = running.iter().find(|r| &r.key == key) {
                        keep_existing_fallback.insert(idx);
                        skipped.push(format!(
                            "{label} {} (using fallback {})",
                            key.requested, existing_fb.bound_addr
                        ));
                    } else {
                        let fallback_req = SocketAddr::new(key.requested.ip(), 0);
                        let fb_listener =
                            TcpListener::bind(fallback_req).await.with_context(|| {
                                format!(
                                    "failed to bind fallback {label} on {fallback_req} after {} was in use",
                                    key.requested
                                )
                            })?;
                        let fb_addr = fb_listener.local_addr()?;
                        warn!(
                            listener = label,
                            requested = %key.requested,
                            fallback = %fb_addr,
                            "primary proxy listener port already in use; bound ephemeral fallback port"
                        );
                        prebound.insert(idx, (fb_listener, fb_addr));
                        skipped.push(format!(
                            "{label} {} (using fallback {fb_addr})",
                            key.requested
                        ));
                    }
                } else {
                    if quiet_conflicts {
                        debug!(
                            listener = label,
                            addr = %key.requested,
                            "secondary proxy listener port still in use during background reclaim"
                        );
                    } else {
                        warn!(
                            listener = label,
                            addr = %key.requested,
                            "secondary proxy listener port already in use by another process; skipping"
                        );
                    }
                    skipped_indices.insert(idx);
                    skipped.push(format!("{label} {}", key.requested));
                }
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to bind {label} on {}", key.requested));
            }
        }
    }

    let mut old_list = std::mem::take(running);
    let mut next_list: Vec<RunningListener<SimpleListenerKey>> = Vec::with_capacity(desired.len());

    for (idx, key) in desired.iter().enumerate() {
        let (listener, bound_addr) = if let Some(pair) = prebound.remove(&idx) {
            if let Some(stale_fb_pos) = old_list
                .iter()
                .position(|r| r.key.requested == key.requested)
            {
                old_list.remove(stale_fb_pos).stop().await;
            }
            pair
        } else if let Some(pos) = old_list.iter().position(|r| {
            &r.key == key
                && (key.requested.port() == 0
                    || r.bound_addr == key.requested
                    || keep_existing_fallback.contains(&idx))
        }) {
            next_list.push(old_list.remove(pos));
            continue;
        } else if skipped_indices.contains(&idx) {
            continue;
        } else {
            // Same socket address with changed options: stop the old socket on that exact port
            // before rebinding; preserve surviving listeners if the rebind fails.
            if let Some(same_pos) = old_list
                .iter()
                .position(|r| r.key.requested == key.requested)
            {
                old_list.remove(same_pos).stop().await;
            }
            match TcpListener::bind(key.requested).await {
                Ok(l) => match l.local_addr() {
                    Ok(addr) => (l, addr),
                    Err(err) => {
                        next_list.extend(old_list);
                        *running = next_list;
                        return Err(err.into());
                    }
                },
                Err(err) if err.kind() == ErrorKind::AddrInUse && key.requested.port() != 0 => {
                    if idx == 0 {
                        let fallback_req = SocketAddr::new(key.requested.ip(), 0);
                        let fb_listener = TcpListener::bind(fallback_req).await?;
                        let fb_addr = fb_listener.local_addr()?;
                        skipped.push(format!(
                            "{label} {} (using fallback {fb_addr})",
                            key.requested
                        ));
                        (fb_listener, fb_addr)
                    } else {
                        warn!(
                            listener = label,
                            addr = %key.requested,
                            "secondary proxy listener port claimed during option rebind; skipping"
                        );
                        skipped.push(format!("{label} {}", key.requested));
                        continue;
                    }
                }
                Err(err) => {
                    next_list.extend(old_list);
                    *running = next_list;
                    return Err(err)
                        .with_context(|| format!("failed to bind {label} on {}", key.requested));
                }
            }
        };
        let (tx, rx) = watch::channel(false);
        let task_router = Arc::clone(&router);
        let allow_wifi = key.allow_wifi_access;
        let task = tokio::spawn(async move {
            let res = if is_socks5 {
                serve_socks5_listener(listener, task_router, allow_wifi, rx).await
            } else {
                serve_http_listener(listener, task_router, allow_wifi, rx).await
            };
            if let Err(err) = res {
                warn!(%bound_addr, error = %err, "proxy listener exited with error");
            }
        });
        info!(%bound_addr, listener = label, "proxy listener bound");
        next_list.push(RunningListener {
            key: key.clone(),
            bound_addr,
            shutdown_tx: tx,
            task,
        });
    }

    for stale in old_list {
        stale.stop().await;
    }
    *running = next_list;
    Ok(skipped)
}

async fn bind_dns_udp_and_tcp(
    requested: SocketAddr,
) -> Result<(Arc<UdpSocket>, TcpListener, SocketAddr, SocketAddr)> {
    if requested.port() != 0 {
        let udp = Arc::new(
            UdpSocket::bind(requested)
                .await
                .with_context(|| format!("failed to bind UDP DNS on {requested}"))?,
        );
        let tcp = TcpListener::bind(requested)
            .await
            .with_context(|| format!("failed to bind TCP DNS on {requested}"))?;
        let udp_addr = udp.local_addr()?;
        let tcp_addr = tcp.local_addr()?;
        return Ok((udp, tcp, udp_addr, tcp_addr));
    }

    // When port 0 is requested, pair UDP and TCP on the same ephemeral port when available.
    for _ in 0..8 {
        let udp = Arc::new(UdpSocket::bind(requested).await?);
        let udp_addr = udp.local_addr()?;
        if let Ok(tcp) = TcpListener::bind(udp_addr).await {
            let tcp_addr = tcp.local_addr()?;
            return Ok((udp, tcp, udp_addr, tcp_addr));
        }
    }
    let udp = Arc::new(UdpSocket::bind(requested).await?);
    let tcp = TcpListener::bind(requested).await?;
    let udp_addr = udp.local_addr()?;
    let tcp_addr = tcp.local_addr()?;
    Ok((udp, tcp, udp_addr, tcp_addr))
}

#[cfg(unix)]
pub(super) fn bind_control_unix_socket(path: &Path) -> Result<(tokio::net::UnixListener, u32)> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    bail!(
                        "refusing to bind control socket inside non-directory or symlink '{}'",
                        parent.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed to create control socket directory '{}'",
                        parent.display()
                    )
                })?;
                let created_meta = std::fs::symlink_metadata(parent).with_context(|| {
                    format!(
                        "failed to lstat control socket directory '{}'",
                        parent.display()
                    )
                })?;
                if created_meta.file_type().is_symlink() || !created_meta.file_type().is_dir() {
                    bail!(
                        "refusing to bind control socket inside non-directory or symlink '{}'",
                        parent.display()
                    );
                }
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to lstat control socket directory '{}'",
                        parent.display()
                    )
                });
            }
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                std::fs::remove_file(path).with_context(|| {
                    format!("failed to remove stale control socket '{}'", path.display())
                })?;
            } else {
                bail!(
                    "refusing to overwrite non-socket path '{}' for --control-socket",
                    path.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to lstat control socket '{}'", path.display()));
        }
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("failed to bind control Unix socket '{}'", path.display()))?;
    let pre_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to lstat bound control socket '{}'", path.display()))?;
    if !pre_meta.file_type().is_socket() {
        bail!(
            "refusing to chmod non-socket path '{}' for --control-socket",
            path.display()
        );
    }
    // Allow local console `admin` operators to connect(2) when `velumd` runs as `_velum:_velum`;
    // `verify_unix_peer` rejects unauthorized UIDs before reading a single byte (V001).
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)).with_context(|| {
        format!(
            "failed to set 0o666 permissions on control socket '{}'",
            path.display()
        )
    })?;
    let post_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat control socket '{}'", path.display()))?;
    if !post_meta.file_type().is_socket() {
        bail!(
            "bound control socket path '{}' is no longer a socket",
            path.display()
        );
    }
    Ok((listener, post_meta.uid()))
}

#[cfg(unix)]
pub(super) fn build_control_peer_verifier(
    skip: bool,
    self_uid: u32,
) -> Option<velum_control::PeerVerifier> {
    if skip {
        return None;
    }
    let allowed_uids = if self_uid == 0 {
        vec![0]
    } else {
        vec![self_uid, 0]
    };
    // Verify local control RPC peers via `LOCAL_PEERTOKEN` (macOS) or `SO_PEERCRED` (Linux),
    // permitting the daemon UID, `root`, and macOS `admin` group operators (V001).
    Some(Arc::new(move |stream: &tokio::net::UnixStream| {
        velum_platform_apple::verify_unix_peer(
            stream,
            &velum_platform_apple::PeerAuthPolicy::UidAllowlist {
                allowed_uids: allowed_uids.clone(),
                allow_admin_gid: true,
            },
        )
        .map(|_| ())
        .map_err(|err| err.to_string())
    }))
}
