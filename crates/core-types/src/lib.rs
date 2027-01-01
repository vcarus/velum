#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Core zero-copy packet buffers, canonicalized target addresses, session metadata, and async
//! transport traits shared across all Velum crates (V001).

mod packet;
mod target;
mod traits;

pub use packet::{HEADROOM, PacketBuf, TAILROOM};
pub use target::{TargetAddr, TargetHost, domain_matches_wildcard};
pub use traits::{
    BoxFuture, DialError, DnsResolveError, DnsResolver, DnsTier, DomainSource, InboundSource,
    OutboundDialer, OutboundMode, ProxyDatagram, ProxyStream, SessionMeta, TransportProtocol,
    TunDevice,
};
