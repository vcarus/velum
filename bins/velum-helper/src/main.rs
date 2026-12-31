#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Privileged `root` helper LaunchDaemon (`velum-helper`) binary entry point (V001).

use std::sync::Arc;

use anyhow::Result;
use clap::Parser as _;
use velum_helper::{HelperCli, HelperDaemon, MacOsSystemBackend};

#[tokio::main]
async fn main() -> Result<()> {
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
