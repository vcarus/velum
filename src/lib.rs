#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Root workspace crate for Velum integration and hygiene gates (`tests/it_scrub.rs`,
//! `tests/it_docs.rs`).

/// Workspace version string exported for integration test assertions.
pub const WORKSPACE_VERSION: &str = env!("CARGO_PKG_VERSION");
