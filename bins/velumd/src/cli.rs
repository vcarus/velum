//! Command-line interface definitions and path resolution for `velumd` (V001).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::Parser;
use velum_control::DEFAULT_CONTROL_SOCKET;
use velum_platform_apple::HELPER_ENGINE_SOCKET;

/// Unprivileged `_velum:_velum` proxy engine daemon (`velumd`).
#[derive(Debug, Clone, Parser)]
#[command(name = "velumd", version, about = "Velum proxy engine daemon")]
pub struct Cli {
    /// Path to the active `.conf` profile (required unless `--profile-dir` supplies
    /// `default.conf`).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Directory holding `.conf` profiles for profile switching and Surge import (defaults to the
    /// parent directory of `--config`).
    #[arg(long, value_name = "DIR")]
    pub profile_dir: Option<PathBuf>,

    /// Unix domain socket path for `velum-control` RPC clients.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_CONTROL_SOCKET)]
    pub control_socket: PathBuf,

    /// Unix domain socket path for privileged `velum-helper` engine verbs.
    #[arg(long, value_name = "PATH", default_value = HELPER_ENGINE_SOCKET)]
    pub helper_engine_socket: PathBuf,

    /// Directory storing cached external resources (`ETag` rule-sets, domain-sets, subscriptions,
    /// MMDB) and persisted `select` group choices (`select-state.json`).
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Optional explicit local UDP+TCP DNS listener bind address for unprivileged M1 operation or
    /// integration testing (for example `127.0.0.1:5353` or `127.0.0.1:0`).
    #[arg(long, value_name = "SOCKET_ADDR")]
    pub dns_listen: Option<SocketAddr>,

    /// Optional Enhanced Mode `utun` MTU override (`1280..=16384`, defaults to `4064`).
    #[arg(long, value_name = "MTU")]
    pub utun_mtu: Option<u16>,

    /// Validate `--config` (CST parse, semantic compile, proxy chain and group DAGs), print any
    /// warnings, and exit without binding sockets.
    #[arg(long)]
    pub check: bool,
}

/// Resolved filesystem paths used by a running `velumd` instance.
#[derive(Debug, Clone)]
pub struct ResolvedPaths {
    /// Active profile `.conf` path.
    pub config_path: PathBuf,
    /// Directory searched by `ListProfiles`, `SwitchProfile`, and `ApplySurgeImport`.
    pub profile_dir: PathBuf,
    /// Active profile display name (filename stem).
    pub profile_name: String,
    /// Root state directory containing `cache/` and `select-state.json`.
    pub state_dir: PathBuf,
}

impl Cli {
    /// Resolves and validates the active profile path, profile directory, and state directory.
    pub fn resolve_paths(&self) -> Result<ResolvedPaths> {
        let config_path = match (&self.config, &self.profile_dir) {
            (Some(cfg), _) => cfg.clone(),
            (None, Some(dir)) => dir.join("default.conf"),
            (None, None) => {
                bail!(
                    "either --config <PATH> or --profile-dir <DIR> (with default.conf) is required"
                );
            }
        };

        let profile_dir = match &self.profile_dir {
            Some(dir) => dir.clone(),
            None => config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".")),
        };

        let profile_name = config_path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();

        let state_dir = match &self.state_dir {
            Some(dir) => dir.clone(),
            None => profile_dir.join(".velum-state"),
        };

        Ok(ResolvedPaths {
            config_path,
            profile_dir,
            profile_name,
            state_dir,
        })
    }
}
