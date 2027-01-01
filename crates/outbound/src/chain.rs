//! DAG `underlying-proxy` validator, cumulative MTU overhead calculator, and outbound registry
//! (V001).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use velum_core_types::OutboundDialer;

use crate::ShadowsocksCipher;
use crate::masque::{
    BAUTA_FEC_TRAILER_OVERHEAD, BautaOutbound, MasqueOutbound, QUIC_H3_UDP_OVERHEAD,
};
use crate::shadowsocks::udp_mtu_overhead;

/// RFC 9000 minimum QUIC Initial UDP payload size in bytes.
pub const QUIC_MIN_INITIAL_PAYLOAD: u16 = 1200;

/// Maximum unfragmented IPv4 UDP payload on a standard 1500-byte Ethernet link (`1500 - 20 - 8`).
pub const ETHERNET_IPV4_UDP_CEILING: u16 = 1472;

/// Protocol metadata for one node in a proxy chaining DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainProtocol {
    /// Direct physical egress (`DIRECT`).
    Direct,
    /// Terminal reject policy (`REJECT`).
    Reject,
    /// In-process `bauta` outbound over QUIC/HTTP/3.
    Bauta {
        /// Whether forward error correction is enabled on this hop (`+14` bytes trailer).
        fec: bool,
    },
    /// Pinned or public-CA HTTP/3 `masque` outbound over QUIC.
    Masque,
    /// Policy group (`select` or `smart`) referenced as an `underlying-proxy` target.
    Group {
        /// Whether at least one member of the group supports UDP (or a `policy-path` awaits load).
        supports_udp: bool,
        /// Worst-case per-packet UDP encapsulation overhead across the group's members.
        max_mtu_overhead: u16,
    },
    /// Shadowsocks AEAD or SS-2022 outbound.
    Shadowsocks {
        /// Selected cipher determining salt/nonce/header overhead.
        cipher: ShadowsocksCipher,
        /// Whether UDP relay is enabled (`udp-relay=true`).
        udp_relay: bool,
        /// Number of SS-2022 Extensible Identity Header keys (`0` when unused).
        eih_count: usize,
    },
}

impl ChainProtocol {
    /// Returns `true` when this proxy itself can carry UDP datagrams for callers or outer hops.
    #[must_use]
    pub const fn supports_udp(self) -> bool {
        match self {
            Self::Direct | Self::Bauta { .. } | Self::Masque => true,
            Self::Reject => false,
            Self::Group { supports_udp, .. } => supports_udp,
            Self::Shadowsocks { udp_relay, .. } => udp_relay,
        }
    }

    /// Returns `true` when this protocol requires an outer proxy that supports UDP (all QUIC
    /// transports).
    #[must_use]
    pub const fn requires_underlying_udp(self) -> bool {
        matches!(self, Self::Bauta { .. } | Self::Masque)
    }

    /// Returns the FEC trailer overhead added by this hop (`14` bytes for `bauta` with FEC).
    #[must_use]
    pub const fn fec_trailer_bytes(self) -> u16 {
        match self {
            Self::Bauta { fec: true } => BAUTA_FEC_TRAILER_OVERHEAD,
            Self::Direct
            | Self::Reject
            | Self::Bauta { fec: false }
            | Self::Masque
            | Self::Group { .. }
            | Self::Shadowsocks { .. } => 0,
        }
    }

    /// Returns the per-packet UDP encapsulation overhead added solely by this hop in bytes.
    #[must_use]
    pub fn own_mtu_overhead(self) -> u16 {
        match self {
            Self::Direct | Self::Reject => 0,
            Self::Bauta { fec } => {
                QUIC_H3_UDP_OVERHEAD + if fec { BAUTA_FEC_TRAILER_OVERHEAD } else { 0 }
            }
            Self::Masque => QUIC_H3_UDP_OVERHEAD,
            Self::Group {
                max_mtu_overhead, ..
            } => max_mtu_overhead,
            Self::Shadowsocks {
                cipher, eih_count, ..
            } => udp_mtu_overhead(cipher, eih_count),
        }
    }
}

/// Declarative specification of one proxy node for DAG validation and overhead planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyChainSpec {
    /// Policy name.
    pub name: String,
    /// Protocol characteristics for UDP and MTU overhead calculation.
    pub protocol: ChainProtocol,
    /// Optional upstream `underlying-proxy` policy name.
    pub underlying_proxy: Option<String>,
}

/// Validation failure returned by [`validate_and_plan_chains`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// Two proxy definitions share the same policy name.
    DuplicateName(String),
    /// A proxy references an `underlying-proxy` that does not exist.
    MissingUnderlying {
        /// Proxy containing the broken reference.
        proxy: String,
        /// Missing target policy name.
        missing: String,
    },
    /// A self-cycle or multi-hop cycle was detected in `underlying-proxy` references; the vector
    /// records the exact cycle path starting and ending on the repeated policy name.
    Cycle(Vec<String>),
    /// A QUIC/UDP proxy (`bauta` or `masque`) chains over a policy whose path lacks UDP relay
    /// support (for example `udp-relay=false` or `REJECT`).
    UnderlyingLacksUdp {
        /// Outer proxy requiring UDP transport.
        proxy: String,
        /// Underlying policy that does not provide UDP relay.
        underlying: String,
    },
    /// A proxy attempted to chain over a terminal `REJECT` policy.
    UnderlyingIsReject {
        /// Outer proxy referencing a reject policy.
        proxy: String,
        /// Referenced reject policy name.
        underlying: String,
    },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateName(name) => write!(f, "duplicate proxy name {name:?}"),
            Self::MissingUnderlying { proxy, missing } => {
                write!(
                    f,
                    "proxy {proxy:?} references unknown underlying-proxy {missing:?}"
                )
            }
            Self::Cycle(chain) => {
                write!(f, "underlying-proxy cycle detected: {}", chain.join(" -> "))
            }
            Self::UnderlyingLacksUdp { proxy, underlying } => write!(
                f,
                "proxy {proxy:?} requires UDP transport but underlying-proxy {underlying:?} does not support UDP"
            ),
            Self::UnderlyingIsReject { proxy, underlying } => write!(
                f,
                "proxy {proxy:?} cannot chain over terminal reject policy {underlying:?}"
            ),
        }
    }
}

impl std::error::Error for ChainError {}

/// Non-fatal startup diagnostic emitted by [`validate_and_plan_chains`] when cumulative chain
/// overhead exceeds the Ethernet IPv4 UDP PMTU budget (V001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainWarning {
    /// `1200 + fec_trailer + total_overhead > 1472`, meaning QUIC Initial or full-size datagrams
    /// may fragment or black-hole on a 1500-byte Ethernet link.
    MtuExceedsEthernetCeiling {
        /// Proxy name whose chain exceeds the 1472-byte ceiling.
        proxy: String,
        /// FEC trailer bytes active on the chain.
        fec_trailer: u16,
        /// Cumulative per-packet encapsulation overhead in bytes across the chain.
        total_overhead: u16,
        /// Total estimated wire UDP payload size (`1200 + fec_trailer + total_overhead`).
        estimated_wire_bytes: u16,
    },
}

impl fmt::Display for ChainWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MtuExceedsEthernetCeiling {
                proxy,
                fec_trailer,
                total_overhead,
                estimated_wire_bytes,
            } => write!(
                f,
                "proxy {proxy:?} chain overhead may exceed 1472-byte IPv4 Ethernet UDP ceiling \
                 (1200 + {fec_trailer} fec + {total_overhead} overhead = {estimated_wire_bytes} bytes)"
            ),
        }
    }
}

/// Computed routing and overhead summary for one validated proxy node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedProxy {
    /// Policy name.
    pub name: String,
    /// Ordered underlying chain from immediate parent to innermost hop (empty when unchained).
    pub underlying_chain: Vec<String>,
    /// Cumulative per-packet UDP encapsulation overhead of the `underlying-proxy` hops alone.
    pub outer_mtu_overhead: u16,
    /// Cumulative per-packet UDP encapsulation overhead including this proxy's own framing.
    pub total_mtu_overhead: u16,
    /// Effective UDP support across this proxy and all underlying hops.
    pub effective_udp_supported: bool,
}

/// Validated topological build order, per-proxy overhead plans, and PMTU warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPlan {
    /// Policy names ordered so every `underlying-proxy` appears strictly before its dependents.
    pub build_order: Vec<String>,
    /// Computed chain metadata keyed by policy name.
    pub nodes: HashMap<String, PlannedProxy>,
    /// Structured PMTU warnings collected during planning.
    pub warnings: Vec<ChainWarning>,
}

/// Validates an arbitrary `underlying-proxy` DAG, checks UDP compatibility, computes cumulative
/// `mtu_overhead()` per node, and emits [`ChainWarning::MtuExceedsEthernetCeiling`] whenever
/// `1200 + fec_trailer + total_overhead > 1472` (V001).
pub fn validate_and_plan_chains(specs: &[ProxyChainSpec]) -> Result<ChainPlan, ChainError> {
    let mut by_name: HashMap<&str, &ProxyChainSpec> = HashMap::with_capacity(specs.len());
    for spec in specs {
        if by_name.insert(spec.name.as_str(), spec).is_some() {
            return Err(ChainError::DuplicateName(spec.name.clone()));
        }
    }

    // Verify all explicit underlying-proxy references exist (allowing built-in "DIRECT").
    for spec in specs {
        if let Some(target) = &spec.underlying_proxy
            && !by_name.contains_key(target.as_str())
            && !is_builtin_direct(target)
        {
            return Err(ChainError::MissingUnderlying {
                proxy: spec.name.clone(),
                missing: target.clone(),
            });
        }
    }

    // Detect cycles and construct a deterministic topological order (underlying before dependent).
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(specs.len());
    let mut stack: Vec<&str> = Vec::new();
    let mut build_order: Vec<String> = Vec::with_capacity(specs.len());

    for spec in specs {
        dfs_visit(
            spec.name.as_str(),
            &by_name,
            &mut state,
            &mut stack,
            &mut build_order,
        )?;
    }

    let mut nodes: HashMap<String, PlannedProxy> = HashMap::with_capacity(specs.len());
    let mut warnings: Vec<ChainWarning> = Vec::new();

    for name in &build_order {
        let spec = by_name[name.as_str()];
        let (underlying_chain, outer_overhead, outer_udp, outer_fec) = match &spec.underlying_proxy
        {
            None => (Vec::new(), 0u16, true, 0u16),
            Some(parent) if is_builtin_direct(parent) && !by_name.contains_key(parent.as_str()) => {
                (vec![parent.clone()], 0u16, true, 0u16)
            }
            Some(parent) => {
                let parent_spec = by_name[parent.as_str()];
                if matches!(parent_spec.protocol, ChainProtocol::Reject) {
                    return Err(ChainError::UnderlyingIsReject {
                        proxy: spec.name.clone(),
                        underlying: parent.clone(),
                    });
                }
                let parent_plan = &nodes[parent];
                let mut chain = Vec::with_capacity(1 + parent_plan.underlying_chain.len());
                chain.push(parent.clone());
                chain.extend(parent_plan.underlying_chain.iter().cloned());
                let parent_fec = chain_max_fec(&chain, &by_name);
                (
                    chain,
                    parent_plan.total_mtu_overhead,
                    parent_plan.effective_udp_supported,
                    parent_fec,
                )
            }
        };

        if spec.protocol.requires_underlying_udp() && !outer_udp {
            let underlying = spec.underlying_proxy.clone().unwrap_or_default();
            return Err(ChainError::UnderlyingLacksUdp {
                proxy: spec.name.clone(),
                underlying,
            });
        }

        let own_overhead = spec.protocol.own_mtu_overhead();
        let total_overhead = outer_overhead.saturating_add(own_overhead);
        let effective_udp_supported = spec.protocol.supports_udp() && outer_udp;
        let fec_trailer = spec.protocol.fec_trailer_bytes().max(outer_fec);

        if spec.protocol.requires_underlying_udp() || !underlying_chain.is_empty() {
            let estimated = QUIC_MIN_INITIAL_PAYLOAD
                .saturating_add(fec_trailer)
                .saturating_add(total_overhead);
            if estimated > ETHERNET_IPV4_UDP_CEILING {
                warnings.push(ChainWarning::MtuExceedsEthernetCeiling {
                    proxy: spec.name.clone(),
                    fec_trailer,
                    total_overhead,
                    estimated_wire_bytes: estimated,
                });
            }
        }

        nodes.insert(
            spec.name.clone(),
            PlannedProxy {
                name: spec.name.clone(),
                underlying_chain,
                outer_mtu_overhead: outer_overhead,
                total_mtu_overhead: total_overhead,
                effective_udp_supported,
            },
        );
    }

    Ok(ChainPlan {
        build_order,
        nodes,
        warnings,
    })
}

fn is_builtin_direct(name: &str) -> bool {
    name.eq_ignore_ascii_case("DIRECT")
}

fn chain_max_fec(chain: &[String], by_name: &HashMap<&str, &ProxyChainSpec>) -> u16 {
    chain
        .iter()
        .filter_map(|hop| by_name.get(hop.as_str()))
        .map(|spec| spec.protocol.fec_trailer_bytes())
        .max()
        .unwrap_or(0)
}

fn dfs_visit<'a>(
    name: &'a str,
    by_name: &HashMap<&'a str, &'a ProxyChainSpec>,
    state: &mut HashMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    order: &mut Vec<String>,
) -> Result<(), ChainError> {
    match state.get(name).copied().unwrap_or(0) {
        2 => return Ok(()),
        1 => {
            let start = stack.iter().position(|entry| *entry == name).unwrap_or(0);
            let mut cycle: Vec<String> = stack[start..].iter().map(|s| (*s).to_owned()).collect();
            cycle.push(name.to_owned());
            return Err(ChainError::Cycle(cycle));
        }
        _ => {}
    }

    state.insert(name, 1);
    stack.push(name);

    if let Some(spec) = by_name.get(name)
        && let Some(parent) = spec.underlying_proxy.as_deref()
        && let Some(parent_spec) = by_name.get(parent)
    {
        dfs_visit(parent_spec.name.as_str(), by_name, state, stack, order)?;
    }

    stack.pop();
    state.insert(name, 2);
    order.push(name.to_owned());
    Ok(())
}

#[derive(Clone)]
enum NetworkChangeTarget {
    Bauta(Arc<BautaOutbound>),
    Masque(Arc<MasqueOutbound>),
}

impl NetworkChangeTarget {
    fn identity_ptr(&self) -> *const () {
        match self {
            Self::Bauta(bauta) => Arc::as_ptr(bauta).cast::<()>(),
            Self::Masque(masque) => Arc::as_ptr(masque).cast::<()>(),
        }
    }

    fn notify_network_changed(&self) -> bool {
        match self {
            Self::Bauta(bauta) => bauta.notify_network_changed(),
            Self::Masque(masque) => masque.notify_network_changed(),
        }
    }
}

/// Immutable or incrementally populated registry of named [`OutboundDialer`] instances.
#[derive(Default, Clone)]
pub struct OutboundRegistry {
    outbounds: HashMap<String, Arc<dyn OutboundDialer>>,
    network_change_targets: HashMap<String, NetworkChangeTarget>,
}

impl OutboundRegistry {
    /// Creates an empty outbound registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `dialer` under its `dialer.name()`, returning any previously registered dialer
    /// with the same name.
    pub fn register(&mut self, dialer: Arc<dyn OutboundDialer>) -> Option<Arc<dyn OutboundDialer>> {
        let name = dialer.name().to_owned();
        self.register_as(name, dialer)
    }

    /// Registers `dialer` under an explicit alias name.
    pub fn register_as(
        &mut self,
        name: impl Into<String>,
        dialer: Arc<dyn OutboundDialer>,
    ) -> Option<Arc<dyn OutboundDialer>> {
        let name = name.into();
        self.network_change_targets.remove(&name);
        self.outbounds.insert(name, dialer)
    }

    /// Registers a [`BautaOutbound`] under its policy name and tracks it for
    /// [`Self::notify_network_changed`] chained QUIC carrier migration (V005).
    pub fn register_bauta(
        &mut self,
        outbound: Arc<BautaOutbound>,
    ) -> Option<Arc<dyn OutboundDialer>> {
        let name = outbound.name().to_owned();
        self.register_bauta_as(name, outbound)
    }

    /// Registers a [`BautaOutbound`] under an explicit alias name and tracks it for
    /// [`Self::notify_network_changed`] chained QUIC carrier migration (V005).
    pub fn register_bauta_as(
        &mut self,
        name: impl Into<String>,
        outbound: Arc<BautaOutbound>,
    ) -> Option<Arc<dyn OutboundDialer>> {
        let name = name.into();
        let cloned = Arc::clone(&outbound);
        let dialer: Arc<dyn OutboundDialer> = cloned;
        self.network_change_targets
            .insert(name.clone(), NetworkChangeTarget::Bauta(outbound));
        self.outbounds.insert(name, dialer)
    }

    /// Registers a [`MasqueOutbound`] under its policy name and tracks it for
    /// [`Self::notify_network_changed`] chained QUIC carrier migration (V005).
    pub fn register_masque(
        &mut self,
        outbound: Arc<MasqueOutbound>,
    ) -> Option<Arc<dyn OutboundDialer>> {
        let name = outbound.name().to_owned();
        self.register_masque_as(name, outbound)
    }

    /// Registers a [`MasqueOutbound`] under an explicit alias name and tracks it for
    /// [`Self::notify_network_changed`] chained QUIC carrier migration (V005).
    pub fn register_masque_as(
        &mut self,
        name: impl Into<String>,
        outbound: Arc<MasqueOutbound>,
    ) -> Option<Arc<dyn OutboundDialer>> {
        let name = name.into();
        let cloned = Arc::clone(&outbound);
        let dialer: Arc<dyn OutboundDialer> = cloned;
        self.network_change_targets
            .insert(name.clone(), NetworkChangeTarget::Masque(outbound));
        self.outbounds.insert(name, dialer)
    }

    /// Notifies every registered [`BautaOutbound`] and [`MasqueOutbound`] that the host network
    /// path changed, migrating chained QUIC carriers onto fresh
    /// [`crate::masque::ChainDatagramTransport`] relays and returning the number of rebound
    /// carriers (V005).
    pub fn notify_network_changed(&self) -> usize {
        let mut seen: Vec<*const ()> = Vec::with_capacity(self.network_change_targets.len());
        let mut rebound = 0usize;
        for target in self.network_change_targets.values() {
            let ptr = target.identity_ptr();
            if seen.iter().any(|&prev| std::ptr::addr_eq(prev, ptr)) {
                continue;
            }
            seen.push(ptr);
            if target.notify_network_changed() {
                rebound += 1;
            }
        }
        rebound
    }

    /// Looks up a registered outbound dialer by exact policy name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn OutboundDialer>> {
        self.outbounds.get(name).cloned()
    }

    /// Returns the number of registered outbounds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.outbounds.len()
    }

    /// Returns `true` when no outbounds are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.outbounds.is_empty()
    }

    /// Returns the set of registered policy names.
    #[must_use]
    pub fn names(&self) -> HashSet<String> {
        self.outbounds.keys().cloned().collect()
    }
}
