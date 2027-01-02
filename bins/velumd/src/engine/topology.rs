//! Unified proxy and policy-group DAG validation, outbound dialer construction with in-place
//! `bauta` hot reload, lock-free [`SwappablePolicyLookup`], and Tier-2 DNS / Global mode target
//! policy selection (V001, V005).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use arc_swap::ArcSwap;
use tracing::warn;
use velum_config_surge::{
    BautaDatapath, BlockQuicMode as CfgBlockQuicMode, BuiltInPolicy, HostValue,
    IpVersionPref as CfgIpVersionPref, MlDsaAlgorithm as CfgMlDsaAlgorithm, NamedProxy,
    ProfileDocument, ProfileWarning, ProxyConfig, ProxyGroupKind, ShadowsocksCipher as CfgSsCipher,
    UdpUnsupportedBehaviour, VelumProfile, WarningCode, compute_policy_priority_multiplier,
    expand_inline_group_members,
};
use velum_core_types::{
    BoxFuture, DialError, OutboundDialer, ProxyDatagram, ProxyStream, TargetAddr, TargetHost,
};
use velum_inbound::{
    BlockQuicMode as InboundBlockQuicMode, LocalHostOverrides, PolicyLookup, ProxyHostTarget,
    RouterConfig,
};
use velum_outbound::{
    BautaConfig, BautaOutbound, ChainProtocol, DestinationInterfaceResolver, DirectOutbound,
    FecSettings, InProcessDatapath, InterfaceIndexProvider, IpVersionPref as OutIpVersionPref,
    MasqueCarrierConfig, MasqueConfig, MasqueOutbound, MlDsaAlgorithm as OutMlDsaAlgorithm,
    OutboundRegistry, PlannedProxy, ProxyChainSpec, RejectOutbound,
    ShadowsocksCipher as OutSsCipher, ShadowsocksConfig, ShadowsocksOutbound,
    parse_obfuscation_key,
};
use velum_platform_apple::PhysicalInterfaceMonitor;
use velum_policy_group::{
    GroupKind, GroupSpec, PolicyNode, PolicyRegistry, ProbeTarget, SmartConfig,
};
use velum_rule_engine::{
    CompiledRuleKind, GeoAsnLookup, RouterSnapshot, RuleAction, RuleResources, RuleSource,
};
use velum_sniff::DEFAULT_SNIFF_TIMEOUT;

use crate::resources::LoadedExternalResources;

use super::DEFAULT_PROBE_HTTP_URL;

/// Immutable policy lookup snapshot swapped atomically on hot reload.
pub(crate) struct PolicySnapshot {
    pub registry: Arc<PolicyRegistry>,
    pub outbound_registry: Arc<OutboundRegistry>,
    pub planned: HashMap<String, PlannedProxy>,
    /// Precomputed `(kind, protocol_chips, underlying_proxy)` metadata across all static and
    /// subscription-loaded proxies so `ListPolicies` renders chips for subscription members too.
    pub proxy_meta: HashMap<String, (String, Vec<String>, Option<String>)>,
}

impl PolicySnapshot {
    /// Resolves `action` to its dialer, full outbound chain labels (`["SMART", "node", "relay"]`),
    /// and effective UDP relay capability.
    pub(crate) fn resolve_with_chain(
        &self,
        action: &RuleAction,
    ) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)> {
        match action {
            RuleAction::Reject => None,
            RuleAction::Direct => {
                let dialer = self.registry.get("DIRECT")?;
                Some((dialer, vec!["DIRECT".to_owned()], true))
            }
            RuleAction::Policy(name) => {
                let dialer = self.registry.get(name)?;
                let mut chain = Vec::new();
                let mut visited = HashSet::new();
                let supports_udp = self.trace_chain_and_udp(name, &mut chain, &mut visited);
                Some((dialer, chain, supports_udp))
            }
        }
    }

    fn trace_chain_and_udp(
        &self,
        name: &str,
        chain: &mut Vec<String>,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(name.to_owned()) {
            return false;
        }
        chain.push(name.to_owned());
        match self.registry.get_node(name) {
            Some(PolicyNode::Select(group)) => {
                let selected = group.selected_name();
                self.trace_chain_and_udp(&selected, chain, visited)
            }
            Some(PolicyNode::Smart(group)) => {
                let selected = group.selected_name();
                let mut any_udp = false;
                for member in group.members() {
                    if self.node_supports_udp(&member, &mut HashSet::new()) {
                        any_udp = true;
                        break;
                    }
                }
                if !selected.is_empty() {
                    let _ = self.trace_chain_and_udp(&selected, chain, visited);
                }
                any_udp
            }
            Some(PolicyNode::Leaf(_)) => {
                if let Some(plan) = self.planned.get(name) {
                    chain.extend(plan.underlying_chain.iter().cloned());
                    plan.effective_udp_supported
                } else {
                    !name.eq_ignore_ascii_case("REJECT")
                }
            }
            None => false,
        }
    }

    fn node_supports_udp(&self, name: &str, visited: &mut HashSet<String>) -> bool {
        if !visited.insert(name.to_owned()) {
            return false;
        }
        match self.registry.get_node(name) {
            Some(PolicyNode::Select(group)) => {
                let selected = group.selected_name();
                self.node_supports_udp(&selected, visited)
            }
            Some(PolicyNode::Smart(group)) => group
                .members()
                .iter()
                .any(|m| self.node_supports_udp(m, visited)),
            Some(PolicyNode::Leaf(_)) => self
                .planned
                .get(name)
                .map(|p| p.effective_udp_supported)
                .unwrap_or_else(|| !name.eq_ignore_ascii_case("REJECT")),
            None => false,
        }
    }
}

/// Lock-free [`PolicyLookup`] backed by [`ArcSwap<PolicySnapshot>`].
pub(crate) struct SwappablePolicyLookup {
    current: ArcSwap<PolicySnapshot>,
}

impl SwappablePolicyLookup {
    pub(crate) fn new(snapshot: Arc<PolicySnapshot>) -> Self {
        Self {
            current: ArcSwap::from(snapshot),
        }
    }

    pub(crate) fn load(&self) -> Arc<PolicySnapshot> {
        self.current.load_full()
    }

    pub(crate) fn swap(&self, next: Arc<PolicySnapshot>) {
        self.current.store(next);
    }
}

impl PolicyLookup for SwappablePolicyLookup {
    fn resolve(&self, action: &RuleAction) -> Option<(Arc<dyn OutboundDialer>, Vec<String>, bool)> {
        self.current.load().resolve_with_chain(action)
    }
}

pub(super) fn collect_all_proxies(
    profile: &VelumProfile,
    sub_proxies: &HashMap<String, Vec<NamedProxy>>,
) -> HashMap<String, NamedProxy> {
    let mut map = HashMap::new();
    for proxy in &profile.proxies {
        map.insert(proxy.name.clone(), proxy.clone());
    }
    for list in sub_proxies.values() {
        for proxy in list {
            map.entry(proxy.name.clone())
                .or_insert_with(|| proxy.clone());
        }
    }
    map
}

pub(crate) fn proxy_kind_str(cfg: &ProxyConfig) -> &'static str {
    match cfg {
        ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => "direct",
        ProxyConfig::BuiltIn(BuiltInPolicy::Reject) => "reject",
        ProxyConfig::BuiltIn(BuiltInPolicy::RejectTinygif) => "reject-tinygif",
        ProxyConfig::BuiltIn(BuiltInPolicy::RejectDrop) => "reject-drop",
        ProxyConfig::Bauta(_) => "bauta",
        ProxyConfig::Masque(_) => "masque",
        ProxyConfig::Shadowsocks(_) => "ss",
    }
}

pub(crate) fn proxy_underlying(cfg: &ProxyConfig) -> Option<&str> {
    match cfg {
        ProxyConfig::BuiltIn(_) => None,
        ProxyConfig::Bauta(b) => b.underlying_proxy.as_deref(),
        ProxyConfig::Masque(m) => m.underlying_proxy.as_deref(),
        ProxyConfig::Shadowsocks(s) => s.underlying_proxy.as_deref(),
    }
}

pub(crate) fn proxy_chips(cfg: &ProxyConfig) -> Vec<String> {
    let mut chips = Vec::new();
    match cfg {
        ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => chips.push("DIRECT".to_owned()),
        ProxyConfig::BuiltIn(_) => chips.push("REJECT".to_owned()),
        ProxyConfig::Bauta(b) => {
            chips.push("bauta".to_owned());
            if b.fec {
                chips.push("FEC".to_owned());
            }
            if b.ech_config.is_some() {
                chips.push("ECH".to_owned());
            }
            if let Some(alg) = b.ml_dsa_algorithm {
                chips.push(alg.as_str().to_ascii_uppercase());
            } else if b.ml_dsa_cert_fingerprint_sha256.is_some() {
                chips.push("ML-DSA".to_owned());
            }
            if b.obfuscation_key.is_some() {
                chips.push("OBFS".to_owned());
            }
        }
        ProxyConfig::Masque(m) => {
            chips.push("masque".to_owned());
            if m.server_cert_fingerprint_sha256.is_some()
                || m.ml_dsa_cert_fingerprint_sha256.is_some()
            {
                chips.push("PINNED".to_owned());
            }
        }
        ProxyConfig::Shadowsocks(s) => {
            if matches!(
                s.cipher,
                CfgSsCipher::Blake3_2022Aes128Gcm
                    | CfgSsCipher::Blake3_2022Aes256Gcm
                    | CfgSsCipher::Blake3_2022ChaCha20Poly1305
            ) {
                chips.push("SS-2022".to_owned());
            } else {
                chips.push("SS".to_owned());
            }
            if s.udp_relay {
                chips.push("UDP".to_owned());
            }
        }
    }
    chips
}

pub(super) fn build_proxy_meta(
    proxies: &HashMap<String, NamedProxy>,
) -> HashMap<String, (String, Vec<String>, Option<String>)> {
    proxies
        .iter()
        .map(|(name, p)| {
            (
                name.clone(),
                (
                    proxy_kind_str(&p.config).to_owned(),
                    proxy_chips(&p.config),
                    proxy_underlying(&p.config).map(str::to_owned),
                ),
            )
        })
        .collect()
}

/// Late-bound [`OutboundDialer`] adapter allowing a `[Proxy]`'s `underlying-proxy` to reference a
/// `[Proxy Group]` (`select` or `smart`) inside the unified policy DAG (V001).
#[derive(Clone)]
struct PolicyGroupCarrierDialer {
    group_name: String,
    policy_lookup: Arc<SwappablePolicyLookup>,
}

impl OutboundDialer for PolicyGroupCarrierDialer {
    fn name(&self) -> &str {
        &self.group_name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyStream>, DialError>> {
        Box::pin(async move {
            let group = self
                .policy_lookup
                .load()
                .registry
                .get(&self.group_name)
                .ok_or_else(|| {
                    DialError::PreConnect(format!(
                        "underlying policy group '{}' not available",
                        self.group_name
                    ))
                })?;
            group.dial_tcp(target, early).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, std::result::Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async move {
            let group = self
                .policy_lookup
                .load()
                .registry
                .get(&self.group_name)
                .ok_or_else(|| {
                    DialError::PreConnect(format!(
                        "underlying policy group '{}' not available",
                        self.group_name
                    ))
                })?;
            group.dial_udp(target).await
        })
    }
}

fn proxy_chain_protocol(cfg: &ProxyConfig) -> (ChainProtocol, Option<String>) {
    match cfg {
        ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => (ChainProtocol::Direct, None),
        ProxyConfig::BuiltIn(
            BuiltInPolicy::Reject | BuiltInPolicy::RejectTinygif | BuiltInPolicy::RejectDrop,
        ) => (ChainProtocol::Reject, None),
        ProxyConfig::Bauta(b) => (
            ChainProtocol::Bauta { fec: b.fec },
            b.underlying_proxy.clone(),
        ),
        ProxyConfig::Masque(m) => (ChainProtocol::Masque, m.underlying_proxy.clone()),
        ProxyConfig::Shadowsocks(s) => {
            let cipher = map_ss_cipher(s.cipher);
            let eih_count = if cipher.is_2022() {
                s.eih.len() + s.password.as_str().matches(':').count()
            } else {
                s.eih.len()
            };
            (
                ChainProtocol::Shadowsocks {
                    cipher,
                    udp_relay: s.udp_relay,
                    eih_count,
                },
                s.underlying_proxy.clone(),
            )
        }
    }
}

pub(super) fn build_chain_specs(
    profile: &VelumProfile,
    sub_proxies: &HashMap<String, Vec<NamedProxy>>,
) -> Result<Vec<ProxyChainSpec>> {
    let mut proxy_order = Vec::new();
    let mut proxy_map: HashMap<String, (ChainProtocol, Option<String>)> = HashMap::new();
    for proxy in profile
        .proxies
        .iter()
        .chain(sub_proxies.values().flat_map(|v| v.iter()))
    {
        if proxy_map.contains_key(&proxy.name) {
            continue;
        }
        proxy_order.push(proxy.name.clone());
        proxy_map.insert(proxy.name.clone(), proxy_chain_protocol(&proxy.config));
    }

    let mut group_map: HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)> =
        HashMap::new();
    for grp in &profile.proxy_groups {
        if proxy_map.contains_key(&grp.name) || group_map.contains_key(grp.name.as_str()) {
            bail!("duplicate policy or group name '{}'", grp.name);
        }
        let mut members = expand_inline_group_members(grp, &profile.proxies);
        if let Some(sub_nodes) = sub_proxies.get(&grp.name) {
            for node in sub_nodes {
                if !members.contains(&node.name) {
                    members.push(node.name.clone());
                }
            }
        }
        group_map.insert(grp.name.as_str(), (grp, members));
    }

    // Validate acyclicity and compute `(supports_udp, max_mtu_overhead)` in postorder across the
    // unified `(Proxies U ProxyGroups)` graph so proxies may chain over `[Proxy Group]`s.
    let mut color: HashMap<String, u8> = HashMap::new();
    let mut computed: HashMap<String, (bool, u16)> = HashMap::new();

    #[allow(clippy::too_many_arguments)]
    fn visit_unified(
        name: &str,
        proxy_map: &HashMap<String, (ChainProtocol, Option<String>)>,
        group_map: &HashMap<&str, (&velum_config_surge::ProxyGroupConfig, Vec<String>)>,
        color: &mut HashMap<String, u8>,
        stack: &mut Vec<String>,
        computed: &mut HashMap<String, (bool, u16)>,
    ) -> Result<(bool, u16)> {
        if name.eq_ignore_ascii_case("DIRECT") && !proxy_map.contains_key(name) {
            return Ok((true, 0));
        }
        if (name.eq_ignore_ascii_case("REJECT")
            || name.eq_ignore_ascii_case("REJECT-TINYGIF")
            || name.eq_ignore_ascii_case("REJECT-DROP"))
            && !proxy_map.contains_key(name)
        {
            return Ok((false, 0));
        }
        if let Some(&cached) = computed.get(name) {
            return Ok(cached);
        }
        match color.get(name).copied().unwrap_or(0) {
            2 => return Ok(computed.get(name).copied().unwrap_or((false, 0))),
            1 => {
                let start = stack.iter().position(|s| s == name).unwrap_or(0);
                let mut cycle = stack[start..].to_vec();
                cycle.push(name.to_owned());
                bail!(
                    "policy/underlying-proxy cycle detected: {}",
                    cycle.join(" -> ")
                );
            }
            _ => {}
        }

        color.insert(name.to_owned(), 1);
        stack.push(name.to_owned());

        let result = if let Some((proto, underlying)) = proxy_map.get(name) {
            let (outer_udp, outer_overhead) = match underlying.as_deref() {
                None => (true, 0),
                Some(up) => {
                    if !proxy_map.contains_key(up)
                        && !group_map.contains_key(up)
                        && !up.eq_ignore_ascii_case("DIRECT")
                    {
                        bail!("proxy '{name}' references unknown underlying-proxy '{up}'");
                    }
                    visit_unified(up, proxy_map, group_map, color, stack, computed)?
                }
            };
            (
                proto.supports_udp() && outer_udp,
                outer_overhead.saturating_add(proto.own_mtu_overhead()),
            )
        } else if let Some((grp, members)) = group_map.get(name) {
            let mut any_child = false;
            let mut any_udp = false;
            let mut max_overhead = 0u16;
            for dep in members.iter().chain(grp.include_other_groups.iter()) {
                let known = dep.eq_ignore_ascii_case("DIRECT")
                    || dep.eq_ignore_ascii_case("REJECT")
                    || dep.eq_ignore_ascii_case("REJECT-TINYGIF")
                    || dep.eq_ignore_ascii_case("REJECT-DROP")
                    || proxy_map.contains_key(dep.as_str())
                    || group_map.contains_key(dep.as_str());
                if !known {
                    continue;
                }
                any_child = true;
                let (c_udp, c_overhead) =
                    visit_unified(dep, proxy_map, group_map, color, stack, computed)?;
                if c_udp {
                    any_udp = true;
                    max_overhead = max_overhead.max(c_overhead);
                }
            }
            if !any_child && !grp.policy_paths.is_empty() {
                // Subscription-backed group before initial remote fetch: conservatively reserve
                // 64 bytes of outer UDP encapsulation budget until cached subscription nodes load.
                (true, 64)
            } else {
                (any_udp, max_overhead)
            }
        } else {
            bail!("unknown policy or group '{name}'");
        };

        stack.pop();
        color.insert(name.to_owned(), 2);
        computed.insert(name.to_owned(), result);
        Ok(result)
    }

    let mut stack = Vec::new();
    for name in &proxy_order {
        let _ = visit_unified(
            name,
            &proxy_map,
            &group_map,
            &mut color,
            &mut stack,
            &mut computed,
        )?;
    }
    for grp in &profile.proxy_groups {
        let _ = visit_unified(
            &grp.name,
            &proxy_map,
            &group_map,
            &mut color,
            &mut stack,
            &mut computed,
        )?;
    }

    let mut specs = Vec::with_capacity(proxy_order.len() + profile.proxy_groups.len());
    for grp in &profile.proxy_groups {
        let (supports_udp, max_mtu_overhead) =
            computed.get(&grp.name).copied().unwrap_or((false, 0));
        specs.push(ProxyChainSpec {
            name: grp.name.clone(),
            protocol: ChainProtocol::Group {
                supports_udp,
                max_mtu_overhead,
            },
            underlying_proxy: None,
        });
    }
    for name in proxy_order {
        let (protocol, underlying_proxy) = proxy_map.remove(&name).expect("proxy entry present");
        specs.push(ProxyChainSpec {
            name,
            protocol,
            underlying_proxy,
        });
    }

    Ok(specs)
}

fn canonical_builtin_policy_name(name: &str) -> Option<&'static str> {
    ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"]
        .into_iter()
        .find(|&builtin| name.eq_ignore_ascii_case(builtin))
}

pub(super) fn validate_group_dag(
    profile: &VelumProfile,
    planned_proxies: &HashMap<String, PlannedProxy>,
) -> Result<Vec<ProfileWarning>> {
    let group_names: HashSet<&str> = profile
        .proxy_groups
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    let mut leaves: Vec<Arc<dyn OutboundDialer>> = Vec::new();
    let mut leaf_names = HashSet::new();
    for builtin in ["DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP"] {
        if !group_names.contains(builtin) && leaf_names.insert(builtin.to_owned()) {
            leaves.push(Arc::new(RejectOutbound::new(builtin)));
        }
    }
    for name in planned_proxies.keys() {
        if !group_names.contains(name.as_str()) && leaf_names.insert(name.clone()) {
            leaves.push(Arc::new(RejectOutbound::new(name.clone())));
        }
    }

    let mut warnings = Vec::new();
    let mut specs = Vec::new();
    for grp in &profile.proxy_groups {
        let raw_members = expand_inline_group_members(grp, &profile.proxies);
        let mut members = Vec::with_capacity(raw_members.len());
        for m in raw_members {
            if leaf_names.contains(m.as_str()) || group_names.contains(m.as_str()) {
                members.push(m);
            } else if let Some(canon) = canonical_builtin_policy_name(&m) {
                members.push(canon.to_owned());
            } else {
                warnings.push(ProfileWarning::new(
                    Some(grp.line),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnknownProxyGroupOption,
                    format!(
                        "omitting undefined member '{m}' from proxy group '{}'",
                        grp.name
                    ),
                ));
            }
        }
        let mut include_other_groups = Vec::with_capacity(grp.include_other_groups.len());
        for inc in &grp.include_other_groups {
            if group_names.contains(inc.as_str()) {
                include_other_groups.push(inc.clone());
            } else {
                warnings.push(ProfileWarning::new(
                    Some(grp.line),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnknownProxyGroupOption,
                    format!(
                        "omitting undefined include-other-group '{inc}' from proxy group '{}'",
                        grp.name
                    ),
                ));
            }
        }
        // Subscription-only groups without static members or groups whose members were all retired
        // fall back fail-closed to REJECT so other referencing groups still validate cleanly.
        if members.is_empty() && include_other_groups.is_empty() {
            members.push("REJECT".to_owned());
        }
        specs.push(GroupSpec {
            name: grp.name.clone(),
            kind: map_group_kind(grp.kind),
            members,
            include_other_groups,
            smart_config: None,
            member_priorities: HashMap::new(),
            priority_resolver: None,
            recovery_probe: None,
            hidden: grp.hidden,
            test_url: grp.test_url.clone(),
            test_udp: None,
            test_udp_domain: None,
        });
    }

    let _ = PolicyRegistry::build(leaves, specs, &BTreeMap::new())
        .map_err(|err| anyhow!("proxy group validation failed: {err}"))?;
    Ok(warnings)
}

pub(super) type BuiltOutbounds = (
    OutboundRegistry,
    HashMap<String, Arc<BautaOutbound>>,
    HashMap<String, Arc<MasqueOutbound>>,
);

#[allow(clippy::too_many_arguments)]
pub(super) async fn build_outbounds(
    general: &velum_config_surge::GeneralConfig,
    proxies: &HashMap<String, NamedProxy>,
    group_names: &HashSet<String>,
    policy_lookup: Arc<SwappablePolicyLookup>,
    plan: &velum_outbound::ChainPlan,
    dns: Arc<dyn velum_core_types::DnsResolver>,
    iface_monitor: Arc<PhysicalInterfaceMonitor>,
    iface_provider: InterfaceIndexProvider,
    dest_iface_resolver: DestinationInterfaceResolver,
    existing_bautas: &HashMap<String, Arc<BautaOutbound>>,
) -> Result<BuiltOutbounds> {
    let mut registry = OutboundRegistry::new();
    let mut next_bautas = HashMap::new();
    let mut next_masques = HashMap::new();

    // Underlay IPv6 invariant: `general.ipv6 == false` restricts local physical underlay dials
    // (`DirectOutbound` and unchained proxy servers with `ip-version = dual`) to IPv4 while inner
    // proxy tunnels always permit IPv6 destinations (V001).
    let direct_ip_pref = if general.ipv6 {
        OutIpVersionPref::Dual
    } else {
        OutIpVersionPref::V4Only
    };
    let builtin_direct: Arc<dyn OutboundDialer> = Arc::new(
        DirectOutbound::new(
            "DIRECT",
            Some(Arc::clone(&dns)),
            direct_ip_pref,
            Some(Arc::clone(&iface_provider)),
        )
        .with_destination_interface_resolver(Some(Arc::clone(&dest_iface_resolver))),
    );
    registry.register(Arc::clone(&builtin_direct));
    registry.register(Arc::new(RejectOutbound::new("REJECT")));
    registry.register(Arc::new(RejectOutbound::new("REJECT-TINYGIF")));
    registry.register(Arc::new(RejectOutbound::new("REJECT-DROP")));

    for g_name in group_names {
        let adapter: Arc<dyn OutboundDialer> = Arc::new(PolicyGroupCarrierDialer {
            group_name: g_name.clone(),
            policy_lookup: Arc::clone(&policy_lookup),
        });
        registry.register_as(g_name.clone(), adapter);
    }

    for name in &plan.build_order {
        let Some(named) = proxies.get(name) else {
            continue;
        };
        let planned = &plan.nodes[name];
        match &named.config {
            ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => {
                let dialer: Arc<dyn OutboundDialer> = Arc::new(
                    DirectOutbound::new(
                        name.clone(),
                        Some(Arc::clone(&dns)),
                        direct_ip_pref,
                        Some(Arc::clone(&iface_provider)),
                    )
                    .with_destination_interface_resolver(Some(Arc::clone(&dest_iface_resolver))),
                );
                registry.register_as(name.clone(), dialer);
            }
            ProxyConfig::BuiltIn(
                BuiltInPolicy::Reject | BuiltInPolicy::RejectTinygif | BuiltInPolicy::RejectDrop,
            ) => {
                registry.register_as(name.clone(), Arc::new(RejectOutbound::new(name.clone())));
            }
            ProxyConfig::Bauta(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let (proxy_iface_provider, proxy_dest_resolver) = make_proxy_interface_hooks(
                    cfg.interface.as_deref(),
                    &iface_provider,
                    &dest_iface_resolver,
                );
                let carrier = build_masque_carrier(
                    cfg.underlying_proxy.as_deref(),
                    planned.outer_mtu_overhead,
                    resolve_in_process_datapath(
                        cfg.datapath,
                        &cfg.host,
                        cfg.interface.as_deref(),
                        &iface_monitor,
                    ),
                    &registry,
                    Arc::clone(&dns),
                    effective_ip_pref,
                    proxy_iface_provider,
                    proxy_dest_resolver,
                )?;
                let obfs_key = cfg
                    .obfuscation_key
                    .as_ref()
                    .map(|raw| parse_obfuscation_key(raw.as_str()))
                    .transpose()
                    .map_err(|err| anyhow!("proxy '{}': {err}", name))?;
                let fec = if cfg.fec {
                    let defaults = FecSettings::default();
                    Some(FecSettings {
                        burst_mb: cfg.fec_burst_mb.unwrap_or(defaults.burst_mb),
                        rate_mbps: cfg.fec_rate_mbps.unwrap_or(defaults.rate_mbps),
                    })
                } else {
                    None
                };
                let bauta_cfg = BautaConfig {
                    name: name.clone(),
                    host: cfg.host.clone(),
                    port: cfg.port,
                    sni: cfg
                        .sni
                        .clone()
                        .unwrap_or_else(|| target_host_to_sni(&cfg.host)),
                    username: cfg.username.clone(),
                    password: cfg.password.clone(),
                    server_cert_fingerprint_sha256: cfg.server_cert_fingerprint_sha256.clone(),
                    ml_dsa_cert_fingerprint_sha256: cfg.ml_dsa_cert_fingerprint_sha256.clone(),
                    ml_dsa_algorithm: cfg.ml_dsa_algorithm.map(map_ml_dsa_alg),
                    ech_config: cfg.ech_config.clone(),
                    obfuscation_key: obfs_key,
                    fec,
                    initial_rtt: Duration::from_millis(cfg.initial_rtt_ms.unwrap_or(333)),
                    carrier,
                };

                let bauta = if let Some(prev) = existing_bautas.get(name)
                    && prev.can_reload_in_place(&bauta_cfg)
                {
                    prev.reload_from_config(&bauta_cfg)
                        .map_err(|err| anyhow!("in-place bauta reload for '{}': {err}", name))?;
                    Arc::clone(prev)
                } else {
                    Arc::new(
                        BautaOutbound::from_config(bauta_cfg)
                            .await
                            .map_err(|err| anyhow!("failed to build bauta '{}': {err}", name))?,
                    )
                };
                next_bautas.insert(name.clone(), Arc::clone(&bauta));
                // Track typed `BautaOutbound` handles for chained carrier roaming recovery (V005).
                registry.register_bauta_as(name.clone(), Arc::clone(&bauta));
            }
            ProxyConfig::Masque(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let (proxy_iface_provider, proxy_dest_resolver) = make_proxy_interface_hooks(
                    cfg.interface.as_deref(),
                    &iface_provider,
                    &dest_iface_resolver,
                );
                let carrier = build_masque_carrier(
                    cfg.underlying_proxy.as_deref(),
                    planned.outer_mtu_overhead,
                    resolve_in_process_datapath(
                        cfg.datapath,
                        &cfg.host,
                        cfg.interface.as_deref(),
                        &iface_monitor,
                    ),
                    &registry,
                    Arc::clone(&dns),
                    effective_ip_pref,
                    proxy_iface_provider,
                    proxy_dest_resolver,
                )?;
                let masque_cfg = MasqueConfig {
                    name: name.clone(),
                    host: cfg.host.clone(),
                    port: cfg.port,
                    sni: cfg
                        .sni
                        .clone()
                        .unwrap_or_else(|| target_host_to_sni(&cfg.host)),
                    username: cfg.username.clone(),
                    password: cfg.password.clone(),
                    server_cert_fingerprint_sha256: cfg.server_cert_fingerprint_sha256.clone(),
                    ml_dsa_cert_fingerprint_sha256: cfg.ml_dsa_cert_fingerprint_sha256.clone(),
                    ml_dsa_algorithm: cfg.ml_dsa_algorithm.map(map_ml_dsa_alg),
                    ech_config: cfg.ech_config.clone(),
                    custom_tls: None,
                    initial_rtt: Duration::from_millis(333),
                    carrier,
                };
                let masque = Arc::new(
                    MasqueOutbound::from_config(masque_cfg)
                        .await
                        .map_err(|err| anyhow!("failed to build masque '{}': {err}", name))?,
                );
                next_masques.insert(name.clone(), Arc::clone(&masque));
                // Track typed `MasqueOutbound` handles for chained carrier roaming recovery (V005).
                registry.register_masque_as(name.clone(), Arc::clone(&masque));
            }
            ProxyConfig::Shadowsocks(cfg) => {
                let effective_ip_pref = effective_underlay_ip_pref(cfg.ip_version, general.ipv6);
                let (proxy_iface_provider, proxy_dest_resolver) = make_proxy_interface_hooks(
                    cfg.interface.as_deref(),
                    &iface_provider,
                    &dest_iface_resolver,
                );
                let carrier: Arc<dyn OutboundDialer> = match cfg.underlying_proxy.as_deref() {
                    Some(up) if !up.eq_ignore_ascii_case("DIRECT") => registry
                        .get(up)
                        .ok_or_else(|| anyhow!("missing underlying-proxy '{up}' for '{name}'"))?,
                    _ => Arc::new(
                        DirectOutbound::new(
                            format!("{name}-underlay"),
                            Some(Arc::clone(&dns)),
                            effective_ip_pref,
                            Some(proxy_iface_provider),
                        )
                        .with_destination_interface_resolver(Some(proxy_dest_resolver)),
                    ),
                };
                let ss_cfg = ShadowsocksConfig {
                    name: name.clone(),
                    host: cfg.host.clone(),
                    port: cfg.port,
                    cipher: map_ss_cipher(cfg.cipher),
                    password: cfg.password.clone(),
                    udp_relay: cfg.udp_relay,
                    eih: cfg.eih.clone(),
                    carrier,
                };
                let dialer: Arc<dyn OutboundDialer> = Arc::new(
                    ShadowsocksOutbound::new(ss_cfg)
                        .map_err(|err| anyhow!("failed to build shadowsocks '{}': {err}", name))?,
                );
                registry.register_as(name.clone(), dialer);
            }
        }
    }

    Ok((registry, next_bautas, next_masques))
}

fn make_proxy_interface_hooks(
    explicit_interface: Option<&str>,
    base_provider: &InterfaceIndexProvider,
    base_dest_resolver: &DestinationInterfaceResolver,
) -> (InterfaceIndexProvider, DestinationInterfaceResolver) {
    let Some(trimmed) = explicit_interface.map(str::trim).filter(|s| !s.is_empty()) else {
        return (Arc::clone(base_provider), Arc::clone(base_dest_resolver));
    };
    let name_for_provider = trimmed.to_owned();
    let name_for_dest = trimmed.to_owned();
    let provider: InterfaceIndexProvider =
        Arc::new(move || velum_platform_apple::resolve_interface_index_by_name(&name_for_provider));
    let dest_resolver: DestinationInterfaceResolver = Arc::new(move |dst: IpAddr| {
        if dst.is_loopback() {
            None
        } else {
            velum_platform_apple::resolve_interface_index_by_name(&name_for_dest)
        }
    });
    (provider, dest_resolver)
}

/// Resolves the direct OS UDP datapath for `bauta` and `masque` outbounds. Under
/// [`BautaDatapath::Auto`], selects [`InProcessDatapath::Socket`] when `host` is a loopback IP,
/// an explicit virtual `bridge*` / `vmenet*` interface is requested, or the destination routes out
/// a secondary/virtual bridge interface where Apple `Network.framework` channels are unavailable
/// (V005).
pub(super) fn resolve_in_process_datapath(
    datapath: BautaDatapath,
    host: &TargetHost,
    explicit_interface: Option<&str>,
    iface_monitor: &PhysicalInterfaceMonitor,
) -> InProcessDatapath {
    match datapath {
        BautaDatapath::NetworkFramework => InProcessDatapath::NetworkFramework,
        BautaDatapath::Socket => InProcessDatapath::Socket,
        BautaDatapath::Auto => {
            if let Some(ifname) = explicit_interface.map(str::trim).filter(|s| !s.is_empty()) {
                let lower = ifname.to_ascii_lowercase();
                if lower.starts_with("bridge")
                    || lower.starts_with("vmenet")
                    || lower.starts_with("lo")
                {
                    return InProcessDatapath::Socket;
                }
            }
            if let TargetHost::Ip(ip) = host {
                if ip.is_loopback() {
                    return InProcessDatapath::Socket;
                }
                if let IpAddr::V4(v4) = ip {
                    let [a, b, c, _] = v4.octets();
                    if a == 192 && b == 168 && (c & 0x80) != 0 {
                        return InProcessDatapath::Socket;
                    }
                }
                if let Some(dst_idx) = iface_monitor.interface_for_destination(*ip) {
                    if velum_platform_apple::is_virtual_bridge_interface_index(dst_idx) {
                        return InProcessDatapath::Socket;
                    }
                    if let Some(primary) = iface_monitor.current()
                        && dst_idx != primary.index
                    {
                        return InProcessDatapath::Socket;
                    }
                }
            }
            InProcessDatapath::default()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_masque_carrier(
    underlying: Option<&str>,
    outer_mtu_overhead: u16,
    datapath: InProcessDatapath,
    registry: &OutboundRegistry,
    dns: Arc<dyn velum_core_types::DnsResolver>,
    ip_version: OutIpVersionPref,
    interface_provider: InterfaceIndexProvider,
    dest_iface_resolver: DestinationInterfaceResolver,
) -> Result<MasqueCarrierConfig> {
    match underlying {
        Some(up) if !up.eq_ignore_ascii_case("DIRECT") => {
            let outer = registry
                .get(up)
                .ok_or_else(|| anyhow!("missing underlying-proxy '{up}'"))?;
            Ok(MasqueCarrierConfig::Chained {
                underlying_name: up.to_owned(),
                outer,
                outer_mtu_overhead,
            })
        }
        _ => Ok(MasqueCarrierConfig::Direct {
            datapath,
            dns: Some(dns),
            ip_version,
            interface_provider: Some(interface_provider),
            destination_interface_resolver: Some(dest_iface_resolver),
        }),
    }
}

pub(super) fn build_policy_registry(
    profile: &VelumProfile,
    loaded_ext: &LoadedExternalResources,
    group_names: &HashSet<String>,
    outbound_registry: &OutboundRegistry,
    persisted_selections: &BTreeMap<String, String>,
    topology_warnings: &mut Vec<String>,
) -> Result<Arc<PolicyRegistry>> {
    let mut leaves = Vec::new();
    let mut known_leaf_names = HashSet::new();
    for name in outbound_registry.names() {
        if group_names.contains(&name) {
            continue;
        }
        if let Some(dialer) = outbound_registry.get(&name) {
            known_leaf_names.insert(name);
            leaves.push(dialer);
        }
    }

    let default_test_url = profile.general.proxy_test_url.clone();
    let default_test_udp_spec = profile
        .general
        .proxy_test_udp
        .as_deref()
        .and_then(parse_udp_probe_spec);
    let default_test_udp = default_test_udp_spec.as_ref().map(|(t, _)| t.clone());
    let default_test_udp_domain = default_test_udp_spec.and_then(|(_, d)| d);

    let mut specs = Vec::with_capacity(profile.proxy_groups.len());
    for grp in &profile.proxy_groups {
        let mut raw_members = expand_inline_group_members(grp, &profile.proxies);
        if let Some(sub_nodes) = loaded_ext.group_subscription_proxies.get(&grp.name) {
            for node in sub_nodes {
                if !raw_members.contains(&node.name) {
                    raw_members.push(node.name.clone());
                }
            }
        }
        let mut members = Vec::with_capacity(raw_members.len());
        for m in raw_members {
            if known_leaf_names.contains(m.as_str()) || group_names.contains(m.as_str()) {
                members.push(m);
            } else if let Some(canon) = canonical_builtin_policy_name(&m)
                && (known_leaf_names.contains(canon) || group_names.contains(canon))
            {
                members.push(canon.to_owned());
            } else {
                topology_warnings.push(format!(
                    "omitting undefined member '{m}' from proxy group '{}'",
                    grp.name
                ));
            }
        }
        let mut include_other_groups = Vec::with_capacity(grp.include_other_groups.len());
        for inc in &grp.include_other_groups {
            if group_names.contains(inc.as_str()) {
                include_other_groups.push(inc.clone());
            } else {
                topology_warnings.push(format!(
                    "omitting undefined include-other-group '{inc}' from proxy group '{}'",
                    grp.name
                ));
            }
        }
        // If a subscription group has zero cached members on an offline first boot (or all static
        // members were retired), fall back to REJECT (fail-closed, never DIRECT) so startup still
        // succeeds cleanly.
        if members.is_empty() && include_other_groups.is_empty() {
            topology_warnings.push(format!(
                "proxy group '{}' has no resolved members yet; using fail-closed REJECT placeholder",
                grp.name
            ));
            members.push("REJECT".to_owned());
        }
        let smart_config = if grp.kind == ProxyGroupKind::Smart {
            let mut cfg = SmartConfig::default();
            if let Some(tol) = grp.tolerance_ms {
                cfg.tolerance_ms = f64::from(u32::try_from(tol).unwrap_or(u32::MAX));
            }
            Some(cfg)
        } else {
            None
        };
        let priority_resolver: Option<velum_policy_group::PriorityMultiplierFn> =
            if grp.kind == ProxyGroupKind::Smart && !grp.policy_priorities.is_empty() {
                let rules = grp.policy_priorities.clone();
                Some(Arc::new(move |member_name: &str| {
                    compute_policy_priority_multiplier(member_name, &rules)
                }))
            } else {
                None
            };
        let has_real_member = members.iter().any(|m| {
            !m.eq_ignore_ascii_case("DIRECT")
                && !m.eq_ignore_ascii_case("REJECT")
                && !m.eq_ignore_ascii_case("REJECT-TINYGIF")
                && !m.eq_ignore_ascii_case("REJECT-DROP")
        }) || !include_other_groups.is_empty();
        let recovery_probe = if grp.kind == ProxyGroupKind::Smart && has_real_member {
            let url = grp
                .test_url
                .clone()
                .or_else(|| default_test_url.clone())
                .unwrap_or_else(|| DEFAULT_PROBE_HTTP_URL.to_owned());
            let timeout = Duration::from_secs(profile.general.test_timeout_secs.max(1));
            let stale_interval = Duration::from_secs(grp.interval_secs.unwrap_or(300).max(60));
            Some((ProbeTarget::TcpHttp { url }, timeout, stale_interval))
        } else {
            None
        };
        specs.push(GroupSpec {
            name: grp.name.clone(),
            kind: map_group_kind(grp.kind),
            members,
            include_other_groups,
            smart_config,
            member_priorities: HashMap::new(),
            priority_resolver,
            recovery_probe,
            hidden: grp.hidden,
            test_url: grp.test_url.clone().or_else(|| default_test_url.clone()),
            test_udp: default_test_udp.clone(),
            test_udp_domain: default_test_udp_domain.clone(),
        });
    }

    let reg = PolicyRegistry::build(leaves, specs, persisted_selections)
        .map_err(|err| anyhow!("failed to build policy groups: {err}"))?;
    Ok(Arc::new(reg))
}

pub(crate) fn pick_tier2_dns_policy(profile: &VelumProfile) -> Option<String> {
    // Prefer an explicit "Proxy" group/policy (including emoji-prefixed Surge groups like
    // "🍃 Proxy"), then the FINAL rule's non-direct/non-reject target, then the first proxy group,
    // then the first non-builtin proxy.
    if profile.proxy_group("Proxy").is_some() || profile.proxy("Proxy").is_some() {
        return Some("Proxy".to_owned());
    }
    if let Some(grp) = profile.proxy_groups.iter().find(|g| {
        let stripped = g
            .name
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
            .trim();
        stripped.eq_ignore_ascii_case("proxy")
    }) {
        return Some(grp.name.clone());
    }
    for rule in &profile.rules {
        if rule.enabled
            && matches!(
                rule.expr,
                velum_config_surge::RuleExpr::Leaf {
                    kind: velum_config_surge::RuleKind::Final,
                    ..
                }
            )
            && !rule.policy.eq_ignore_ascii_case("DIRECT")
            && !rule.policy.eq_ignore_ascii_case("REJECT")
            && !profile
                .proxy(&rule.policy)
                .is_some_and(|p| matches!(p.config, ProxyConfig::BuiltIn(_)))
        {
            return Some(rule.policy.clone());
        }
    }
    if let Some(grp) = profile.proxy_groups.first() {
        return Some(grp.name.clone());
    }
    for p in &profile.proxies {
        if !matches!(p.config, ProxyConfig::BuiltIn(_)) {
            return Some(p.name.clone());
        }
    }
    None
}

/// Picks the default target policy used when `OutboundMode::Global` is activated without an
/// explicit user override: prefer a group named `"Proxy"`/`"PROXY"` (case-insensitive), else the
/// `FINAL` rule's named policy, else the first `[Proxy Group]`, else the first `[Proxy]`, else
/// `"DIRECT"`.
pub(crate) fn pick_default_global_policy(profile: &VelumProfile) -> String {
    if let Some(grp) = profile
        .proxy_groups
        .iter()
        .find(|g| g.name.eq_ignore_ascii_case("proxy"))
    {
        return grp.name.clone();
    }
    for rule in &profile.rules {
        if rule.enabled
            && matches!(
                rule.expr,
                velum_config_surge::RuleExpr::Leaf {
                    kind: velum_config_surge::RuleKind::Final,
                    ..
                }
            )
            && !rule.policy.eq_ignore_ascii_case("DIRECT")
            && !rule.policy.eq_ignore_ascii_case("REJECT")
            && (profile.proxy_group(&rule.policy).is_some()
                || profile.proxy(&rule.policy).is_some())
        {
            return rule.policy.clone();
        }
    }
    if let Some(grp) = profile.proxy_groups.first() {
        return grp.name.clone();
    }
    if let Some(proxy) = profile
        .proxies
        .iter()
        .find(|p| !matches!(p.config, ProxyConfig::BuiltIn(_)))
        .or_else(|| profile.proxies.first())
    {
        return proxy.name.clone();
    }
    "DIRECT".to_owned()
}

pub(super) fn effective_underlay_ip_pref(
    pref: CfgIpVersionPref,
    general_ipv6: bool,
) -> OutIpVersionPref {
    match pref {
        CfgIpVersionPref::Dual => {
            if general_ipv6 {
                OutIpVersionPref::Dual
            } else {
                OutIpVersionPref::V4Only
            }
        }
        CfgIpVersionPref::V4Only => OutIpVersionPref::V4Only,
        CfgIpVersionPref::V6Only => OutIpVersionPref::V6Only,
        CfgIpVersionPref::PreferV4 => {
            if general_ipv6 {
                OutIpVersionPref::PreferV4
            } else {
                OutIpVersionPref::V4Only
            }
        }
        CfgIpVersionPref::PreferV6 => {
            if general_ipv6 {
                OutIpVersionPref::PreferV6
            } else {
                OutIpVersionPref::V4Only
            }
        }
    }
}

fn map_ss_cipher(cipher: CfgSsCipher) -> OutSsCipher {
    match cipher {
        CfgSsCipher::Aes128Gcm => OutSsCipher::Aes128Gcm,
        CfgSsCipher::Aes256Gcm => OutSsCipher::Aes256Gcm,
        CfgSsCipher::ChaCha20IetfPoly1305 => OutSsCipher::ChaCha20IetfPoly1305,
        CfgSsCipher::Blake3_2022Aes128Gcm => OutSsCipher::Blake3_2022Aes128Gcm,
        CfgSsCipher::Blake3_2022Aes256Gcm => OutSsCipher::Blake3_2022Aes256Gcm,
        CfgSsCipher::Blake3_2022ChaCha20Poly1305 => OutSsCipher::Blake3_2022ChaCha20Poly1305,
    }
}

fn map_ml_dsa_alg(alg: CfgMlDsaAlgorithm) -> OutMlDsaAlgorithm {
    match alg {
        CfgMlDsaAlgorithm::MlDsa44 => OutMlDsaAlgorithm::MlDsa44,
        CfgMlDsaAlgorithm::MlDsa65 => OutMlDsaAlgorithm::MlDsa65,
        CfgMlDsaAlgorithm::MlDsa87 => OutMlDsaAlgorithm::MlDsa87,
    }
}

fn map_group_kind(kind: ProxyGroupKind) -> GroupKind {
    match kind {
        ProxyGroupKind::Select => GroupKind::Select,
        ProxyGroupKind::Smart => GroupKind::Smart,
    }
}

fn target_host_to_sni(host: &TargetHost) -> String {
    match host {
        TargetHost::Ip(ip) => ip.to_string(),
        TargetHost::Domain(domain) => domain.to_string(),
    }
}

pub(super) fn build_router_config(general: &velum_config_surge::GeneralConfig) -> RouterConfig {
    RouterConfig {
        block_quic: match general.block_quic {
            CfgBlockQuicMode::Off => InboundBlockQuicMode::Off,
            CfgBlockQuicMode::PerPolicy => InboundBlockQuicMode::PerPolicy,
            CfgBlockQuicMode::Adaptive => InboundBlockQuicMode::Adaptive,
            CfgBlockQuicMode::On => InboundBlockQuicMode::On,
            CfgBlockQuicMode::All => InboundBlockQuicMode::All,
        },
        udp_unsupported_reject: matches!(
            general.udp_policy_not_supported_behaviour,
            UdpUnsupportedBehaviour::Reject
        ),
        sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
        enable_sniff: true,
        exclude_simple_hostnames: general.exclude_simple_hostnames,
    }
}

pub(super) fn build_per_policy_quic_and_direct(
    proxies: &HashMap<String, NamedProxy>,
) -> (
    Arc<HashMap<String, InboundBlockQuicMode>>,
    Arc<HashSet<String>>,
) {
    use velum_config_surge::ProxyBlockQuic;
    let map_proxy = |q: ProxyBlockQuic| match q {
        ProxyBlockQuic::Adaptive => InboundBlockQuicMode::Adaptive,
        ProxyBlockQuic::On => InboundBlockQuicMode::On,
        ProxyBlockQuic::Off => InboundBlockQuicMode::Off,
    };
    let mut quic_overrides = HashMap::new();
    let mut direct_names = HashSet::new();
    for (name, proxy) in proxies {
        match &proxy.config {
            ProxyConfig::Bauta(b) => {
                quic_overrides.insert(name.clone(), map_proxy(b.block_quic));
            }
            ProxyConfig::Masque(m) => {
                quic_overrides.insert(name.clone(), map_proxy(m.block_quic));
            }
            ProxyConfig::Shadowsocks(s) => {
                quic_overrides.insert(name.clone(), map_proxy(s.block_quic));
            }
            ProxyConfig::BuiltIn(BuiltInPolicy::Direct) => {
                direct_names.insert(name.clone());
                quic_overrides.insert(name.clone(), InboundBlockQuicMode::Off);
            }
            ProxyConfig::BuiltIn(_) => {}
        }
    }
    (Arc::new(quic_overrides), Arc::new(direct_names))
}

pub(super) fn build_local_host_overrides(
    profile: &VelumProfile,
) -> Option<Arc<LocalHostOverrides>> {
    if !profile.general.use_local_host_item_for_proxy {
        return None;
    }
    let mut entries = Vec::new();
    for entry in &profile.hosts {
        match &entry.value {
            HostValue::Ips(ips) if !ips.is_empty() => {
                entries.push((entry.host.clone(), ProxyHostTarget::Ips(ips.clone())));
            }
            HostValue::Alias(target) if !target.trim().is_empty() => {
                entries.push((entry.host.clone(), ProxyHostTarget::Alias(target.clone())));
            }
            _ => {}
        }
    }
    if entries.is_empty() {
        return None;
    }
    Some(Arc::new(LocalHostOverrides {
        entries,
        ipv6: profile.general.ipv6 || profile.general.ipv6_vif,
    }))
}

/// Builds a [`RouterSnapshot`] layering ephemeral in-memory `temp_rules` at highest priority,
/// base profile `[Rule]` entries (preserving 1-based source line numbers from `default.conf`),
/// and runtime `.sgmodule` overlay rules spliced right before the first `FINAL` rule (V001, V003).
pub(super) fn build_router_snapshot_with_overlays(
    temp_rules: &[String],
    base_rules_text: &str,
    module_rule_entries: &[(String, String)],
    resources: &RuleResources,
    geo_asn: Arc<dyn GeoAsnLookup>,
) -> Result<RouterSnapshot> {
    let (base_rules, mut warnings) =
        velum_rule_engine::parse_rules_text(base_rules_text, resources)
            .map_err(|err| anyhow!("rule compilation failed: {err}"))?;

    let mut rules =
        Vec::with_capacity(temp_rules.len() + base_rules.len() + module_rule_entries.len());
    let mut sources = Vec::with_capacity(rules.capacity());

    for (idx, raw_line) in temp_rules.iter().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        match velum_rule_engine::parse_rule_line(raw_line, line_no, resources) {
            Ok(velum_rule_engine::ParsedRuleLine::Rule {
                rule,
                warnings: mut rule_warnings,
            }) => {
                rules.push(rule);
                sources.push(RuleSource::Temp);
                warnings.append(&mut rule_warnings);
            }
            Ok(velum_rule_engine::ParsedRuleLine::Warning(w)) => warnings.push(w),
            Ok(velum_rule_engine::ParsedRuleLine::Skip) => {}
            Err(err) => warn!(error = %err, "skipping invalid temp rule line"),
        }
    }

    for rule in base_rules {
        rules.push(rule);
        sources.push(RuleSource::Profile);
    }

    if !module_rule_entries.is_empty() {
        let mut extra_rules = Vec::with_capacity(module_rule_entries.len());
        let mut extra_sources = Vec::with_capacity(module_rule_entries.len());
        for (idx, (mod_id, raw_line)) in module_rule_entries.iter().enumerate() {
            let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            match velum_rule_engine::parse_rule_line(raw_line, line_no, resources) {
                Ok(velum_rule_engine::ParsedRuleLine::Rule {
                    rule,
                    warnings: mut rule_warnings,
                }) => {
                    extra_rules.push(rule);
                    extra_sources.push(RuleSource::Module(Arc::from(mod_id.as_str())));
                    warnings.append(&mut rule_warnings);
                }
                Ok(velum_rule_engine::ParsedRuleLine::Warning(w)) => warnings.push(w),
                Ok(velum_rule_engine::ParsedRuleLine::Skip) => {}
                Err(err) => {
                    warn!(module = %mod_id, error = %err, "skipping invalid runtime module rule line");
                }
            }
        }
        if !extra_rules.is_empty() {
            let insert_pos = rules
                .iter()
                .position(|r| matches!(r.kind, CompiledRuleKind::Final { .. }))
                .unwrap_or(rules.len());
            rules.splice(insert_pos..insert_pos, extra_rules);
            sources.splice(insert_pos..insert_pos, extra_sources);
        }
    }
    Ok(RouterSnapshot::new_with_sources(
        rules, sources, geo_asn, warnings,
    ))
}

pub(super) fn extract_active_rules_text(doc: &ProfileDocument) -> String {
    let mut lines = Vec::new();
    for _ in 0..doc.preamble.len() {
        lines.push(String::new());
    }
    for section in &doc.sections {
        // Keep exact 1-based line alignment with the original `.conf` file so Decision Inspector
        // `rule_line` points directly to the source line.
        lines.push(String::new());
        if section.name.eq_ignore_ascii_case("Rule") {
            for raw in &section.lines {
                lines.push(raw.text.clone());
            }
        } else {
            for _ in 0..section.lines.len() {
                lines.push(String::new());
            }
        }
    }
    lines.join("\n")
}

/// Parses a `host:port`, bare IP, or Surge `domain@server[:port]` `proxy-test-udp` string into a
/// `(TargetAddr, Option<query_domain>)` pair.
#[must_use]
pub(crate) fn parse_udp_probe_spec(raw: &str) -> Option<(TargetAddr, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (query_domain, server_part) = match trimmed.split_once('@') {
        Some((domain, srv)) => {
            let d = domain.trim();
            let s = srv.trim();
            if d.is_empty() || s.is_empty() {
                return None;
            }
            (Some(d.to_owned()), s)
        }
        None => (None, trimmed),
    };
    let target = if let Ok(sa) = server_part.parse::<std::net::SocketAddr>() {
        (sa.port() > 0).then(|| TargetAddr::from_socket_addr(sa))
    } else if let Ok(ip) = server_part.parse::<IpAddr>() {
        Some(TargetAddr::new(TargetHost::from_ip(ip), 53))
    } else if let Some((host, port_s)) = server_part.rsplit_once(':')
        && let Ok(port) = port_s.parse::<u16>()
        && !host.is_empty()
        && port > 0
    {
        Some(TargetAddr::from_domain(host.to_ascii_lowercase(), port))
    } else {
        None
    }?;
    Some((target, query_domain))
}

/// Parses a `host:port`, bare IP, or Surge `domain@server[:port]` `proxy-test-udp` string into a
/// [`TargetAddr`].
#[must_use]
#[cfg(test)]
pub(crate) fn parse_udp_probe_target(raw: &str) -> Option<TargetAddr> {
    parse_udp_probe_spec(raw).map(|(target, _)| target)
}
