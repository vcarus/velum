#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Unprivileged `_velum:_velum` proxy engine daemon (`velumd`) binary entry point (V001).

use std::sync::Arc;

use anyhow::Result;
use clap::Parser as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use velum_control::RedactedLogBuffer;
use velumd::{Cli, EngineOptions, RedactedLogLayer, VelumRuntime, check_profile};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.check {
        let paths = cli.resolve_paths()?;
        let report = check_profile(&paths.config_path)?;
        for warning in &report.profile_warnings {
            eprintln!("warning: {warning}");
        }
        for warning in &report.chain_warnings {
            eprintln!("warning: {warning}");
        }
        println!(
            "profile OK: {} proxies, {} groups, {} rules",
            report.proxy_count, report.group_count, report.rule_count
        );
        return Ok(());
    }

    let log_buffer = Arc::new(RedactedLogBuffer::new());
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(true)
        .with_ansi(false);
    let _ = tracing_subscriber::registry()
        .with(fmt_layer)
        .with(RedactedLogLayer::new(Arc::clone(&log_buffer)))
        .try_init();

    let runtime = VelumRuntime::start(cli, EngineOptions::default(), log_buffer).await?;
    runtime.run_until_signal().await
}
