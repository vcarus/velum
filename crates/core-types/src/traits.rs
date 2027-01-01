//! Transport metadata, failover-boundary errors, and async dialer/TUN device traits (V001).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{PacketBuf, TargetAddr};

/// Layer-4 transport protocol of a proxied session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProtocol {
    /// Stream-oriented TCP flow.
    Tcp,
    /// Datagram-oriented UDP flow.
    Udp,
}

/// Global outbound routing mode override applied by `RouterEngine` (V001).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundMode {
    /// Evaluate `[Rule]` entries in top-to-bottom order.
    #[default]
    Rule,
    /// Bypass `[Rule]` evaluation and send every session directly out the primary interface.
    Direct,
    /// Bypass `[Rule]` evaluation and send every non-loopback session to the configured global
    /// target policy.
    Global,
}

impl OutboundMode {
    /// Returns the canonical lowercase wire identifier (`"rule"`, `"direct"`, or `"global"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Direct => "direct",
            Self::Global => "global",
        }
    }
}

impl fmt::Display for OutboundMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inbound listener or interface that accepted a client session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InboundSource {
    /// Enhanced Mode `utun` interface.
    Tun,
    /// Local HTTP CONNECT or origin-form proxy listener.
    Http,
    /// Local SOCKS5 listener.
    Socks5,
    /// Local Telegram MTProto `obfuscated2` listener targeting the decoded signed DC id.
    MtProto {
        /// Signed Telegram datacenter identifier extracted from the 64-byte init header.
        dc: i16,
    },
}

/// Mechanism that recovered a domain name for rule evaluation and activity inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DomainSource {
    /// Reverse lookup from the Fake-IP pool (`198.18.0.0/15` or `fd00:198:18::/48`).
    FakeIp,
    /// Extracted from a TLS ClientHello SNI extension.
    SniffTlsSni,
    /// Extracted from a QUIC v1 or v2 Initial ClientHello SNI extension.
    SniffQuicSni,
    /// Extracted from an HTTP/1.x `Host` header.
    SniffHttpHost,
    /// Supplied literally by an HTTP or SOCKS5 proxy client.
    ProxyLiteral,
}

/// Per-session routing and observability metadata attached to a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMeta {
    /// Layer-4 transport protocol.
    pub protocol: TransportProtocol,
    /// Inbound listener or `utun` origin.
    pub inbound: InboundSource,
    /// Canonicalized destination host and port.
    pub target: TargetAddr,
    /// Source of any recovered domain name.
    pub domain_source: Option<DomainSource>,
    /// Client socket address when known.
    pub src_addr: Option<SocketAddr>,
    /// Resolved owning process name (via `pcblist_n` + `proc_pidpath` on macOS).
    pub process_name: Option<Arc<str>>,
    /// Resolved owning process identifier.
    pub process_pid: Option<u32>,
}

/// Outbound dial failure split across the `smart` policy-group failover boundary (V001, volto D170).
#[derive(Debug)]
pub enum DialError {
    /// Failed before the proxy established the target tunnel (zero target bytes delivered); safe
    /// for `smart` groups to fail over and replay buffered client early bytes.
    PreConnect(String),
    /// Proxy explicitly refused the target tunnel with an HTTP or SOCKS status code before any
    /// target bytes were delivered; safe for `smart` failover where policy allows.
    Refused(u16),
    /// Failed after the target tunnel opened; non-idempotent TCP writes must never be replayed.
    PostConnect(io::Error),
}

impl DialError {
    /// Returns `true` when zero target bytes were delivered and a `smart` group may retry another
    /// member with the buffered client first-flight bytes.
    #[must_use]
    pub const fn is_failover_safe(&self) -> bool {
        matches!(self, Self::PreConnect(_) | Self::Refused(_))
    }
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreConnect(msg) => write!(f, "pre-connect failure: {msg}"),
            Self::Refused(code) => write!(f, "proxy refused tunnel with status {code}"),
            Self::PostConnect(err) => write!(f, "post-connect I/O error: {err}"),
        }
    }
}

impl std::error::Error for DialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PostConnect(err) => Some(err),
            Self::PreConnect(_) | Self::Refused(_) => None,
        }
    }
}

/// Heap-allocated `Send` future returned by object-safe async traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe async bidirectional stream returned by [`OutboundDialer::dial_tcp`].
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}

/// Object-safe async UDP relay returned by [`OutboundDialer::dial_udp`].
pub trait ProxyDatagram: Send + Sync {
    /// Cumulative per-packet encapsulation overhead in bytes for PMTU and ICMP Packet Too Big
    /// calculation across chained outbounds (V001).
    fn mtu_overhead(&self) -> u16;

    /// Sends one UDP payload to `target`.
    fn send<'a>(
        &'a self,
        target: &'a TargetAddr,
        payload: PacketBuf,
    ) -> BoxFuture<'a, Result<(), DialError>>;

    /// Receives the next UDP payload and its source address.
    fn recv(&self) -> BoxFuture<'_, Result<(TargetAddr, PacketBuf), DialError>>;
}

/// Async outbound connector implemented by direct, `bauta`, `masque`, Shadowsocks, and policy
/// groups (V001).
pub trait OutboundDialer: Send + Sync {
    /// Policy or outbound name for routing telemetry and diagnostics.
    fn name(&self) -> &str;

    /// Opens a TCP tunnel to `target`, optionally carrying up to 16 KiB of client `early` bytes.
    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>>;

    /// Opens a UDP association or per-target datagram flow for `target`.
    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>>;
}

/// Batch-capable virtual network interface abstraction implemented by `utun-ffi` and test mocks.
pub trait TunDevice: Send + Sync {
    /// Configured interface MTU in bytes.
    fn mtu(&self) -> u16;

    /// Reads one or more L3 IP packets into `out`, returning the number of packets appended.
    fn recv_batch<'a>(&'a self, out: &'a mut Vec<PacketBuf>) -> BoxFuture<'a, io::Result<usize>>;

    /// Writes a batch of L3 IP packets to the interface, returning the number of packets written.
    fn send_batch<'a>(&'a self, packets: &'a [PacketBuf]) -> BoxFuture<'a, io::Result<usize>>;
}

/// Two-tier DNS resolution plane preventing foreign domain leaks to domestic resolvers (V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsTier {
    /// Domestic/direct DoQ resolver (`encrypted-dns-server` bootstrapped via `dns-server`), used
    /// strictly for `DIRECT`-decided targets, `always-real-ip` / `[Host]`, and unchained proxy
    /// server hostnames.
    DirectTier1,
    /// Proxied rule-evaluation resolver (`rule-dns-server`), used whenever an unlisted domain
    /// reaches a non-`no-resolve` IP/GeoIP/ASN rule so foreign names never touch domestic DoQ.
    RuleTier2,
}

/// Failure returned by [`DnsResolver::resolve_ips`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsResolveError {
    /// Name does not exist (`NXDOMAIN`) or returned no `A`/`AAAA` records (`NODATA`).
    Empty,
    /// Tier-2 resolution is disabled (`strict-no-resolve` fallback without `rule-dns-server`).
    Disabled,
    /// Transport or timeout failure talking to the upstream resolver.
    Transport(String),
}

impl fmt::Display for DnsResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "DNS query returned no addresses"),
            Self::Disabled => write!(f, "DNS resolution disabled for requested tier"),
            Self::Transport(msg) => write!(f, "DNS transport error: {msg}"),
        }
    }
}

impl std::error::Error for DnsResolveError {}

/// Cross-crate two-tier DNS and Fake-IP reverse-lookup interface (V001).
pub trait DnsResolver: Send + Sync {
    /// Resolves `domain` on the requested `tier`, returning canonical IP addresses.
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>>;

    /// Reverse-maps a Fake-IP (`198.18.0.0/15` or `fd00:198:18::/48`) back to its original domain.
    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<Arc<str>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_error_failover_boundary() {
        assert!(DialError::PreConnect("timeout".into()).is_failover_safe());
        assert!(DialError::Refused(502).is_failover_safe());
        assert!(
            !DialError::PostConnect(io::Error::new(io::ErrorKind::BrokenPipe, "eof"))
                .is_failover_safe()
        );
    }
}
