#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Unprivileged `_velum:_velum` proxy engine daemon (`velumd`) assembling inbounds, DNS, rule
//! evaluation, outbounds, TUN netstack, and control RPC (V001).

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    tracing::info!(
        control_socket = velum_control::DEFAULT_CONTROL_SOCKET,
        default_utun_mtu = velum_netstack_utun::DEFAULT_UTUN_MTU,
        "velumd bootstrap skeleton ready"
    );
    Ok(())
}
