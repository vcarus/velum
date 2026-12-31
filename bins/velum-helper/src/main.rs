#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Privileged `root` helper LaunchDaemon (`velum-helper`) owning `utun` creation, routes,
//! temporary `SCDynamicStore` DNS keys, system proxy toggles, and the fail-closed `pf` anchor
//! `com.velum` (V001).

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    tracing::info!(
        engine_socket = velum_platform_apple::HELPER_ENGINE_SOCKET,
        admin_socket = velum_platform_apple::HELPER_ADMIN_SOCKET,
        min_mtu = velum_utun_ffi::MIN_UTUN_MTU,
        max_mtu = velum_utun_ffi::MAX_UTUN_MTU,
        "velum-helper bootstrap skeleton ready"
    );
    Ok(())
}
