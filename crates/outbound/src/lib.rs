#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Outbound proxy transports: direct physical-interface dialer, in-process `bauta` and pinned
//! `masque` backed by [`volto::client::InProcessClient`], standard public-CA `masque`,
//! Shadowsocks AEAD and SS-2022 on `aws-lc-rs`, and DAG `underlying-proxy` chaining (V001).

use velum_core_types::DialError;
use volto::client::{InProcessClient, TcpConnectError};

/// Wrapper around [`volto::client::InProcessClient`] for pinned `bauta` and `volto` `masque`
/// outbound policies (V001).
pub struct BautaOutbound {
    name: String,
    client: InProcessClient,
}

impl BautaOutbound {
    /// Creates a named outbound wrapper around an initialized [`InProcessClient`].
    #[must_use]
    pub fn new(name: impl Into<String>, client: InProcessClient) -> Self {
        Self {
            name: name.into(),
            client,
        }
    }

    /// Returns the policy name for diagnostics and routing telemetry.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Borrows the underlying [`InProcessClient`].
    #[must_use]
    pub fn inner(&self) -> &InProcessClient {
        &self.client
    }
}

/// Converts a `volto` pre-connect TCP failure into Velum's failover-aware [`DialError`] (V001).
#[must_use]
pub fn map_tcp_connect_error(error: TcpConnectError) -> DialError {
    match error {
        TcpConnectError::Unreachable => DialError::PreConnect(error.to_string()),
        TcpConnectError::Refused(status) => DialError::Refused(status),
        TcpConnectError::PreConnectStream(reason) => DialError::PreConnect(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volto_tcp_connect_errors_stay_failover_safe() {
        assert!(map_tcp_connect_error(TcpConnectError::Unreachable).is_failover_safe());
        assert!(map_tcp_connect_error(TcpConnectError::Refused(502)).is_failover_safe());
        assert!(
            map_tcp_connect_error(TcpConnectError::PreConnectStream("reset".into()))
                .is_failover_safe()
        );
    }
}
