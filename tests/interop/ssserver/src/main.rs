#![forbid(unsafe_code)]

//! Standalone official `shadowsocks-rust` server runner used by Velum's cross-stack interop suite
//! (`tests/interop/singbox`) to verify all classical AEAD and SS-2022 (+ EIH) ciphers over TCP and
//! UDP against the authoritative Rust implementation.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use shadowsocks_service::config::{Config, ConfigType};

#[tokio::main]
async fn main() -> ExitCode {
    let Some(path) = env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: velum-interop-ssserver <config.json>");
        return ExitCode::from(2);
    };

    let config = match Config::load_from_file(&path, ConfigType::Server) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!(
                "failed to load shadowsocks config {}: {err}",
                path.display()
            );
            return ExitCode::from(1);
        }
    };

    let server = shadowsocks_service::run_server(config);
    tokio::pin!(server);

    tokio::select! {
        res = &mut server => match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("shadowsocks server exited with error: {err}");
                ExitCode::from(1)
            }
        },
        _ = shutdown_signal() => ExitCode::SUCCESS,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
