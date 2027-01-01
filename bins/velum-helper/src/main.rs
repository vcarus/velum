#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Privileged `root` helper LaunchDaemon (`velum-helper`) binary entry point (V001).

use std::sync::Arc;

use anyhow::Result;
use clap::Parser as _;
use velum_helper::{HelperCli, HelperDaemon, MacOsSystemBackend};

#[tokio::main]
async fn main() -> Result<()> {
    raise_nofile_rlimit(16_384);
    let cli = HelperCli::parse();
    let _ = tracing_subscriber::fmt()
        .with_target(true)
        .with_ansi(false)
        .try_init();

    let config = cli.build_server_config()?;
    tracing::info!(
        engine_socket = %config.engine_socket.display(),
        admin_socket = %config.admin_socket.display(),
        state_file = %config.state_file.display(),
        velum_user = %config.velum_user,
        min_mtu = velum_utun_ffi::MIN_UTUN_MTU,
        max_mtu = velum_utun_ffi::MAX_UTUN_MTU,
        "starting velum-helper daemon"
    );

    let backend = Arc::new(MacOsSystemBackend::new());
    let daemon = HelperDaemon::start(config, backend).await?;
    daemon.run_until_signal().await
}

fn raise_nofile_rlimit(desired: u64) {
    let current = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let target = match current.maximum {
        Some(max) => desired.min(max),
        None => desired,
    };
    if current.current.is_none_or(|cur| cur < target) {
        let updated = rustix::process::Rlimit {
            current: Some(target),
            maximum: current.maximum,
        };
        let _ = rustix::process::setrlimit(rustix::process::Resource::Nofile, updated);
    }
}
