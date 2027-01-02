#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Unprivileged `_velum:_velum` proxy engine daemon (`velumd`) binary entry point (V001).

use std::sync::Arc;

use anyhow::Result;
use clap::Parser as _;
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use velum_control::{LogLevel, RedactedLogBuffer};
use velumd::{Cli, EngineOptions, RedactedLogLayer, VelumRuntime, check_profile_with_dirs};

#[tokio::main]
async fn main() -> Result<()> {
    raise_nofile_rlimit(65_536);
    let cli = Cli::parse();

    if cli.check {
        let paths = cli.resolve_paths()?;
        let report =
            check_profile_with_dirs(&paths.config_path, &paths.profile_dir, &paths.state_dir)?;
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
    let fmt_buffer = Arc::clone(&log_buffer);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_target(true)
        .with_ansi(false)
        .with_filter(tracing_subscriber::filter::filter_fn(move |meta| {
            let target = meta.target();
            // Cap high-frequency packet/TLS internal spans at WARN on stdout/file logs so
            // `/var/log/velum/velumd.log` never floods with per-packet `quinn_proto` traces.
            if (target.starts_with("quinn_proto")
                || target.starts_with("quinn_udp")
                || target.starts_with("rustls"))
                && *meta.level() > tracing::Level::WARN
            {
                return false;
            }
            let max_tracing = match fmt_buffer.max_level() {
                LogLevel::Error => tracing::Level::ERROR,
                LogLevel::Warn => tracing::Level::WARN,
                LogLevel::Info => tracing::Level::INFO,
                LogLevel::Debug => tracing::Level::DEBUG,
                LogLevel::Trace => tracing::Level::TRACE,
            };
            *meta.level() <= max_tracing
        }));
    let _ = tracing_subscriber::registry()
        .with(fmt_layer)
        .with(RedactedLogLayer::new(Arc::clone(&log_buffer)))
        .try_init();

    let runtime = VelumRuntime::start(cli, EngineOptions::default(), log_buffer).await?;
    runtime.run_until_signal().await
}

/// Raises the soft open-file limit (`RLIMIT_NOFILE`) above macOS `launchd`'s 256-fd default so
/// 500+ concurrent TCP/UDP flows never hit `EMFILE` (V002).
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
