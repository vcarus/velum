#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! CLI control client (`velumctl`) for profile validation, Surge import, hot reload, Telegram
//! MTProto deep-link generation, lockdown disarm, captive-portal bypass, and rule testing (V001).

use anyhow::Result;

fn main() -> Result<()> {
    let _socket = velum_control::DEFAULT_CONTROL_SOCKET;
    let _admin = velum_platform_apple::HELPER_ADMIN_SOCKET;
    Ok(())
}
