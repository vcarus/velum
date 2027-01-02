#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Unprivileged `_velum:_velum` proxy engine library (`velumd`) assembling inbounds, two-tier DNS,
//! rule evaluation, outbounds, policy groups, external resource caching, and control RPC (V001).

pub mod cli;
pub mod control;
pub mod dns_builder;
pub mod engine;
pub mod modules;
pub mod pcap;
pub mod resources;
pub mod settings;
pub mod traffic_stats;
pub mod tun_bridge;

pub use cli::{Cli, ResolvedPaths};
pub use control::RedactedLogLayer;
pub use engine::{
    BUILTIN_DEFAULT_PROFILE, BoundAddrs, CheckReport, EngineOptions, VelumRuntime, check_profile,
    check_profile_with_dirs, validated_default_utun_mtu,
};
pub use tun_bridge::DaemonTunDispatcher;
