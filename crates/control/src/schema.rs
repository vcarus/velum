//! Complete typed control RPC schema supporting `velumctl` and all six `Velum.app` Dashboard
//! pages: Overview, Policies & Groups, Activity, Two-Way CST Configuration, Diagnostics Bench,
//! and Redacted Logs (V001).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use velum_config_surge::{
    BautaDatapath, BlockQuicMode, BuiltInPolicy, ConfigError, HostEntry, ImportReport,
    IpVersionPref, MlDsaAlgorithm, MtProtoSecretMode, ParsedRuleLine, ProfileDocument,
    ProfileWarning, ProxyBlockQuic, ProxyConfig, ProxyGroupKind, SanitizeSummary,
    ShadowsocksCipher, UdpUnsupportedBehaviour, VelumProfile,
};
use velum_core_types::{DomainSource, InboundSource, OutboundMode, TransportProtocol};

use crate::logs::{LogEntry, LogLevel, redact_url_token};

/// Default built-in MaxMind GeoIP Country MMDB download URL used when neither machine-local
/// `daemon-settings.json` nor `[General] geoip-maxmind-url` specifies an override.
pub const DEFAULT_GEOIP_MMDB_URL: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb";

/// Fail-closed `vif-lockdown` and `pf` `com.velum` state reported in [`OverviewSnapshot`] (V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LockdownState {
    /// Enhanced Mode and `pf` anchor are inactive.
    Disarmed,
    /// `vif-lockdown = true` and `utun` are active with all seven `com.velum` rules loaded.
    ArmedLockdown,
    /// `velumd` crashed or disconnected while locked down; non-`_velum` physical egress stays
    /// blocked until `velumd` reconnects or an admin disarms via `helper-admin.sock`.
    LockdownHold,
    /// `vif-lockdown = false`; only the non-`_velum` port `53`/`853` DNS leak guard is active.
    ArmedFailOpen,
    /// Time-bounded captive-portal bypass (`<= 300 s`) for hotel/airport Wi-Fi authentication.
    CaptivePortalBypass {
        /// Seconds remaining before automatic re-arming.
        remaining_secs: u16,
    },
}

/// Cumulative traffic counters reported in [`OverviewSnapshot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTotals {
    /// Cumulative `DIRECT` transmitted bytes.
    pub direct_tx: u64,
    /// Cumulative `DIRECT` received bytes.
    pub direct_rx: u64,
    /// Cumulative proxied transmitted bytes.
    pub proxy_tx: u64,
    /// Cumulative proxied received bytes.
    pub proxy_rx: u64,
    /// Total flows rejected by rules, `block-quic`, or unsupported UDP rejection.
    pub rejected_flows: u64,
    /// Cumulative TCP transmitted bytes.
    pub tcp_tx: u64,
    /// Cumulative TCP received bytes.
    pub tcp_rx: u64,
    /// Cumulative UDP transmitted bytes.
    pub udp_tx: u64,
    /// Cumulative UDP received bytes.
    pub udp_rx: u64,
    /// Cumulative DNS queries served.
    pub dns_queries: u64,
}

/// Real-time telemetry, mode switches, lockdown status, and health snapshot for the Menu Bar
/// Popover and Overview Dashboard page (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewSnapshot {
    /// Running `velumd` semantic version string.
    pub daemon_version: String,
    /// Daemon uptime in seconds.
    pub uptime_secs: u64,
    /// Active profile name.
    pub active_profile: String,
    /// Whether macOS system HTTP/SOCKS5 proxy settings are enabled.
    pub system_proxy_enabled: bool,
    /// Whether Enhanced Mode (`utun` + Fake-IP + DNS takeover) is enabled.
    pub enhanced_mode_enabled: bool,
    /// Current `pf` `com.velum` lockdown state.
    pub lockdown_state: LockdownState,
    /// Active physical egress interface name (for example `"en0"`).
    pub primary_interface: Option<String>,
    /// Active virtual TUN interface name (for example `"utun4"`).
    pub utun_interface: Option<String>,
    /// Configured `utun` MTU in bytes.
    pub utun_mtu: Option<u16>,
    /// Instantaneous aggregate upload throughput in bytes per second.
    pub upload_bps: u64,
    /// Instantaneous aggregate download throughput in bytes per second.
    pub download_bps: u64,
    /// 60-second upload throughput sparkline samples in bytes per second.
    pub sparkline_up_bps: Vec<u64>,
    /// 60-second download throughput sparkline samples in bytes per second.
    pub sparkline_down_bps: Vec<u64>,
    /// Monotonic 1-second sparkline sample counter incremented on every daemon tick.
    #[serde(default)]
    pub sparkline_sample_seq: u64,
    /// Unix epoch seconds timestamp of the most recent sparkline sample.
    #[serde(default)]
    pub sparkline_latest_unix_secs: u64,
    /// Count of currently active TCP flows.
    pub active_tcp_flows: usize,
    /// Count of currently active UDP flows.
    pub active_udp_flows: usize,
    /// Cumulative traffic totals.
    pub traffic_totals: TrafficTotals,
    /// Measured Tier-1 domestic DoQ resolver RTT in milliseconds.
    pub tier1_dns_rtt_ms: Option<u64>,
    /// Measured Tier-2 proxied `rule-dns-server` RTT in milliseconds.
    pub tier2_dns_rtt_ms: Option<u64>,
    /// Whether `pf` anchor `com.velum` is verified active.
    pub pf_anchor_active: bool,
    /// Optional NTP clock-skew warning for `bauta` 2-min / SS-2022 30-s replay windows.
    pub clock_skew_warning: Option<String>,
    /// Optional error message from the most recent failed file-watch, `SIGHUP`, or RPC reload
    /// while the daemon continues serving the previous valid profile (cleared on next success).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reload_error: Option<String>,
    /// Active global outbound routing mode (`rule`, `direct`, or `global`).
    #[serde(default)]
    pub outbound_mode: OutboundMode,
    /// Target policy or group used when `outbound_mode` is `global`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_policy: Option<String>,
    /// Primary local HTTP proxy listen socket (for example `"127.0.0.1:6152"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_listen: Option<String>,
    /// Primary local SOCKS5 proxy listen socket (for example `"127.0.0.1:6153"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_listen: Option<String>,
}

/// Visual summary card for a standalone `[Proxy]` outbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCard {
    /// Policy name.
    pub name: String,
    /// Outbound protocol kind (`"direct"`, `"reject"`, `"bauta"`, `"masque"`, `"ss"`).
    pub kind: String,
    /// UI capability badges (for example `["bauta", "FEC", "ECH", "ML-DSA-44"]`).
    pub protocol_chips: Vec<String>,
    /// Optional `underlying-proxy` chain hop name.
    pub underlying_proxy: Option<String>,
    /// Whether this outbound supports UDP relay.
    pub supports_udp: bool,
    /// Latest measured TCP latency in milliseconds.
    pub tcp_rtt_ms: Option<u64>,
    /// Latest measured UDP latency in milliseconds.
    pub udp_rtt_ms: Option<u64>,
    /// Whether the most recent on-demand or background benchmark failed, separating `Failed` from
    /// never-tested `None` in `Velum.app` and `velumctl` (`V008`).
    #[serde(default)]
    pub last_probe_failed: bool,
    /// Whether this policy is temporarily deprioritized via runtime ephemeral `policy-avoid`
    /// without mutating `.conf` on disk (`V009`).
    #[serde(default)]
    pub avoided: bool,
}

/// Live status of one member inside a `[Proxy Group]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberStatus {
    /// Member policy or nested group name.
    pub name: String,
    /// UI protocol/feature chips (for example `["bauta", "FEC", "SS-2022"]`).
    pub protocol_chips: Vec<String>,
    /// Optional `underlying-proxy` chain hop name.
    pub underlying_proxy: Option<String>,
    /// Latest measured TCP latency in milliseconds.
    pub tcp_rtt_ms: Option<u64>,
    /// Latest measured UDP latency in milliseconds.
    pub udp_rtt_ms: Option<u64>,
    /// `smart` group EWMA score in milliseconds (when applicable).
    pub ewma_score_ms: Option<u64>,
    /// Whether the member is currently penalized in a `smart` failure cooldown.
    pub in_cooldown: bool,
    /// Whether the most recent benchmark failed so `Select` and `Smart` UI badges persist `Failed`
    /// across menu re-opens instead of reverting to untested (`V008`).
    #[serde(default)]
    pub last_probe_failed: bool,
    /// Whether this member is temporarily deprioritized via runtime ephemeral `policy-avoid`
    /// (`V009`).
    #[serde(default)]
    pub avoided: bool,
}

/// Visual summary card for one `[Proxy Group]` (`select` or `smart`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupCard {
    /// Group name.
    pub name: String,
    /// Group strategy (`Select` or `Smart`).
    pub kind: ProxyGroupKind,
    /// Whether the group is hidden from the primary menu bar quick list (`hidden = true`).
    pub hidden: bool,
    /// Currently selected or highest-ranked active member.
    pub selected: Option<String>,
    /// Ordered group members with live telemetry and chips.
    pub members: Vec<GroupMemberStatus>,
}

/// Snapshot returned by [`ControlRequest::ListPolicies`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliciesSnapshot {
    /// Ordered proxy group cards.
    pub groups: Vec<ProxyGroupCard>,
    /// Ordered standalone proxy cards.
    pub proxies: Vec<PolicyCard>,
}

/// Result of an on-demand policy or group latency test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyProbeResult {
    /// Tested policy or member name.
    pub policy: String,
    /// Measured TCP latency in milliseconds.
    pub tcp_rtt_ms: Option<u64>,
    /// Measured UDP latency in milliseconds.
    pub udp_rtt_ms: Option<u64>,
    /// Optional error message if probing failed.
    pub error: Option<String>,
}

/// Filter parameters for [`ControlRequest::ListConnections`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionFilter {
    /// Optional case-insensitive search substring matching process, host, rule, or policy.
    pub query: Option<String>,
    /// When `true`, omit recently closed flows and return only active flows.
    pub active_only: bool,
    /// Optional exact policy or group filter.
    pub policy: Option<String>,
}

/// Activity table row carrying complete Decision Inspector attribution (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    /// Unique monotonic flow identifier.
    pub flow_id: u64,
    /// `true` while the flow is active.
    pub active: bool,
    /// Layer-4 transport protocol (`Tcp` or `Udp`).
    pub protocol: TransportProtocol,
    /// Inbound listener (`Http`, `Socks5`, `MtProto { dc }`, or `Tun`).
    pub inbound: InboundSource,
    /// Client socket address string when known.
    pub src_addr: Option<String>,
    /// Originating process PID.
    pub process_pid: Option<u32>,
    /// Originating process short name.
    pub process_name: Option<String>,
    /// Originating process executable path.
    pub process_path: Option<String>,
    /// Canonical destination host (domain or IP).
    pub target_host: String,
    /// Destination port.
    pub target_port: u16,
    /// Domain recovery mechanism (`FakeIp`, `SniffTlsSni`, `SniffQuicSni`, etc.).
    pub domain_source: Option<DomainSource>,
    /// Matched policy or action label (`DIRECT`, `REJECT`, or policy/group name).
    pub rule_action: String,
    /// Human-readable matched rule summary.
    pub rule_summary: String,
    /// Zero-based rule index in the active snapshot.
    pub rule_index: usize,
    /// One-based profile line number of the matched rule.
    pub rule_line: u32,
    /// Remote `RULE-SET` name when matched via a rule-set.
    pub rule_set_name: Option<String>,
    /// One-based line number inside the matched `RULE-SET`.
    pub rule_set_line: Option<u32>,
    /// Rule evaluation latency in microseconds.
    pub eval_micros: u64,
    /// Full resolved outbound chain labels (`["SMART", "edge-bauta", "RelayNode"]`).
    pub outbound_chain: Vec<String>,
    /// Measured outbound dial handshake duration in milliseconds.
    pub handshake_ms: Option<u64>,
    /// Latest measured path RTT in milliseconds.
    pub rtt_ms: Option<u64>,
    /// Cumulative transmitted bytes.
    pub tx_bytes: u64,
    /// Cumulative received bytes.
    pub rx_bytes: u64,
    /// Start timestamp in Unix epoch milliseconds.
    pub started_unix_ms: u64,
    /// Close timestamp in Unix epoch milliseconds when `active == false`.
    pub closed_unix_ms: Option<u64>,
    /// Resolved destination IP address string when known (`V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    /// ISO 3166-1 alpha-2 country code from `MaxMindGeoAsn` (`V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_country: Option<String>,
    /// Autonomous System Number from `MaxMindGeoAsn` (`V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_asn: Option<u32>,
    /// Autonomous System organization name when available (`V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_as_org: Option<String>,
    /// DNS resolution duration in milliseconds prior to outbound dialing (`V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_resolve_ms: Option<u64>,
    /// Elapsed milliseconds from outbound dial completion to the first response payload byte
    /// (`TTFB`, `V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<u64>,
}

/// Surgical lossless CST mutation operation applied to a [`ProfileDocument`] (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ConfigMutation {
    /// Set or update `key = value` in `[General]`.
    SetGeneralKey {
        /// Key name inside `[General]`.
        key: String,
        /// New value text.
        value: String,
    },
    /// Remove `key` from `[General]`.
    RemoveGeneralKey {
        /// Key name inside `[General]`.
        key: String,
    },
    /// Insert or update proxy `name = spec_rhs` in `[Proxy]`.
    UpsertProxy {
        /// Proxy policy name.
        name: String,
        /// Right-hand-side Surge specification string.
        spec_rhs: String,
    },
    /// Remove proxy `name` from `[Proxy]`.
    RemoveProxy {
        /// Proxy policy name.
        name: String,
    },
    /// Reorder active proxy definitions in `[Proxy]`.
    ReorderProxies {
        /// Desired leading order of proxy names.
        ordered_names: Vec<String>,
    },
    /// Insert or update proxy group `name = spec_rhs` in `[Proxy Group]`.
    UpsertProxyGroup {
        /// Proxy group name.
        name: String,
        /// Right-hand-side Surge specification string.
        spec_rhs: String,
        /// When `true`, preserve existing `policy-path=...` tokens verbatim so redacted UI edits
        /// never clobber secret subscription URLs (`V010`).
        #[serde(default)]
        preserve_policy_paths: bool,
    },
    /// Remove proxy group `name` from `[Proxy Group]`.
    RemoveProxyGroup {
        /// Proxy group name.
        name: String,
    },
    /// Replace the static member list of `group` while keeping options and comments intact.
    SetProxyGroupMembers {
        /// Target proxy group name.
        group: String,
        /// Ordered replacement static member names.
        members: Vec<String>,
    },
    /// Reorder active proxy groups in `[Proxy Group]`.
    ReorderProxyGroups {
        /// Desired leading order of proxy group names.
        ordered_names: Vec<String>,
    },
    /// Insert a new rule line at 0-based `index` in `[Rule]`.
    InsertRule {
        /// Zero-based insertion index.
        index: usize,
        /// Full Surge rule line.
        rule_line: String,
    },
    /// Replace the rule line at 0-based `index` in `[Rule]`.
    UpdateRule {
        /// Zero-based rule index.
        index: usize,
        /// Replacement Surge rule line.
        rule_line: String,
    },
    /// Delete the rule line at 0-based `index` in `[Rule]`.
    RemoveRule {
        /// Zero-based rule index.
        index: usize,
    },
    /// Enable or `#!velum-disabled`-toggle the rule at 0-based `index` in `[Rule]`.
    SetRuleEnabled {
        /// Zero-based rule index.
        index: usize,
        /// `true` to enable, `false` to prefix with `#!velum-disabled `.
        enabled: bool,
    },
    /// Permute all rule entries in `[Rule]` by a bijection of `0..rule_count`.
    ReorderRules {
        /// New index permutation (`new[i] = old[permutation[i]]`).
        permutation: Vec<usize>,
    },
    /// Insert or update `host = value` in `[Host]`.
    UpsertHost {
        /// Hostname or wildcard pattern.
        host: String,
        /// Right-hand-side IP list, alias, or `server:<addr>`.
        value: String,
    },
    /// Remove `host` from `[Host]`.
    RemoveHost {
        /// Hostname or wildcard pattern.
        host: String,
    },
}

/// Applies an ordered batch of [`ConfigMutation`] operations to a [`ProfileDocument`] CST in place.
///
/// If any mutation returns [`ConfigError`], callers should discard their cloned working document
/// so partial edits are never persisted to disk.
pub fn apply_config_mutations(
    doc: &mut ProfileDocument,
    mutations: &[ConfigMutation],
) -> Result<(), ConfigError> {
    for mutation in mutations {
        match mutation {
            ConfigMutation::SetGeneralKey { key, value } => doc.set_general_key(key, value),
            ConfigMutation::RemoveGeneralKey { key } => {
                doc.remove_general_key(key);
            }
            ConfigMutation::UpsertProxy { name, spec_rhs } => doc.upsert_proxy_line(name, spec_rhs),
            ConfigMutation::RemoveProxy { name } => {
                doc.remove_proxy(name);
            }
            ConfigMutation::ReorderProxies { ordered_names } => doc.reorder_proxies(ordered_names),
            ConfigMutation::UpsertProxyGroup {
                name,
                spec_rhs,
                preserve_policy_paths,
            } => {
                if *preserve_policy_paths {
                    doc.upsert_proxy_group_line_preserving_policy_paths(name, spec_rhs);
                } else {
                    doc.upsert_proxy_group_line(name, spec_rhs);
                }
            }
            ConfigMutation::RemoveProxyGroup { name } => {
                doc.remove_proxy_group(name);
            }
            ConfigMutation::SetProxyGroupMembers { group, members } => {
                doc.set_proxy_group_members(group, members)?;
            }
            ConfigMutation::ReorderProxyGroups { ordered_names } => {
                doc.reorder_proxy_groups(ordered_names);
            }
            ConfigMutation::InsertRule { index, rule_line } => {
                doc.insert_rule_line(*index, rule_line);
            }
            ConfigMutation::UpdateRule { index, rule_line } => {
                doc.update_rule_line(*index, rule_line)?;
            }
            ConfigMutation::RemoveRule { index } => {
                doc.remove_rule_line(*index)?;
            }
            ConfigMutation::SetRuleEnabled { index, enabled } => {
                doc.set_rule_enabled(*index, *enabled)?;
            }
            ConfigMutation::ReorderRules { permutation } => {
                doc.reorder_rules(permutation)?;
            }
            ConfigMutation::UpsertHost { host, value } => doc.upsert_host_line(host, value),
            ConfigMutation::RemoveHost { host } => {
                doc.remove_host(host);
            }
        }
    }
    Ok(())
}

/// Redacted UI-safe view of `[General]` settings (omits raw `mtproto-secret` key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralView {
    /// Local HTTP proxy listen socket.
    pub http_listen: Option<String>,
    /// Local SOCKS5 proxy listen socket.
    pub socks5_listen: Option<String>,
    /// Local Telegram MTProto listen socket.
    pub mtproto_listen: Option<String>,
    /// Whether `mtproto-secret` is configured.
    pub mtproto_secret_configured: bool,
    /// Decoded MTProto secret mode when configured.
    pub mtproto_mode: Option<MtProtoSecretMode>,
    /// Fake-TLS cover domain when in `ee` mode.
    pub mtproto_cover_domain: Option<String>,
    /// Optional IPv6 override dedicated to the local Telegram MTProto inbound (`mtproto-ipv6`,
    /// `V010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtproto_ipv6: Option<bool>,
    /// Allow LAN devices to connect (`allow-wifi-access`).
    pub allow_wifi_access: bool,
    /// IPv6 outbound toggle (`ipv6`).
    pub ipv6: bool,
    /// IPv6 virtual TUN toggle (`ipv6-vif`).
    pub ipv6_vif: bool,
    /// Fail-closed `pf` lockdown toggle (`vif-lockdown`).
    pub vif_lockdown: bool,
    /// Route all system networks (`include-all-networks`).
    pub include_all_networks: bool,
    /// Route local LAN subnets (`include-local-networks`).
    pub include_local_networks: bool,
    /// Excluded TUN CIDRs (`tun-excluded-routes`).
    pub tun_excluded_routes: Vec<String>,
    /// System proxy bypass list (`skip-proxy`).
    pub skip_proxy: Vec<String>,
    /// Exclude single-label hostnames (`exclude-simple-hostnames`).
    pub exclude_simple_hostnames: bool,
    /// Hijacked DNS targets (`hijack-dns`).
    pub hijack_dns: Vec<String>,
    /// Plain-IP bootstrap resolvers (`dns-server`).
    pub dns_server: Vec<String>,
    /// Tier-1 encrypted DoQ/DoH resolvers (`encrypted-dns-server`).
    pub encrypted_dns_server: Vec<String>,
    /// Tier-2 proxied rule resolvers (`rule-dns-server`).
    pub rule_dns_server: Vec<String>,
    /// Domains exempt from Fake-IP (`always-real-ip`).
    pub always_real_ip: Vec<String>,
    /// Read `/etc/hosts` toggle.
    pub read_etc_hosts: bool,
    /// Apply `[Host]` entries to proxied traffic toggle.
    pub use_local_host_item_for_proxy: bool,
    /// QUIC blocking policy (`block-quic`).
    pub block_quic: BlockQuicMode,
    /// UDP fallback behaviour (`udp-policy-not-supported-behaviour`).
    pub udp_policy_not_supported_behaviour: UdpUnsupportedBehaviour,
    /// Optional profile log verbosity (`loglevel`, `V010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loglevel: Option<String>,
    /// Optional MaxMind GeoIP MMDB URL (`geoip-maxmind-url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_maxmind_url: Option<String>,
    /// Optional connectivity check URL (`internet-test-url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internet_test_url: Option<String>,
    /// Optional proxy HTTP latency probe URL (`proxy-test-url`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_test_url: Option<String>,
    /// Optional UDP latency probe target (`proxy-test-udp`, `V010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_test_udp: Option<String>,
    /// Latency test timeout in seconds.
    pub test_timeout_secs: u64,
}

/// Redacted UI-safe view of one `[Proxy]` entry (omits passwords, obfuscation keys, and EIH keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyView {
    /// Proxy name.
    pub name: String,
    /// One-based line number in the profile.
    pub line: usize,
    /// Protocol kind (`"direct"`, `"reject"`, `"bauta"`, `"masque"`, `"ss"`).
    pub kind: String,
    /// Server host when applicable.
    pub host: Option<String>,
    /// Server port when applicable.
    pub port: Option<u16>,
    /// TLS SNI when applicable.
    pub sni: Option<String>,
    /// Whether authentication credentials are configured.
    pub has_credentials: bool,
    /// Whether a `bauta` obfuscation key is configured.
    pub has_obfuscation_key: bool,
    /// Whether a classical or ML-DSA leaf pin is configured.
    pub has_cert_pin: bool,
    /// Optional ML-DSA algorithm restriction.
    pub ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    /// Whether an ECH config list is configured.
    pub has_ech: bool,
    /// Whether `bauta` FEC is enabled.
    pub fec: bool,
    /// Optional FEC burst cap in MB.
    pub fec_burst_mb: Option<u32>,
    /// Optional FEC rate cap in Mbit/s.
    pub fec_rate_mbps: Option<u32>,
    /// Optional initial RTT estimate in ms.
    pub initial_rtt_ms: Option<u64>,
    /// Optional Shadowsocks cipher.
    pub cipher: Option<ShadowsocksCipher>,
    /// Optional Shadowsocks `udp-relay` flag.
    pub udp_relay: Option<bool>,
    /// Optional IP version preference.
    pub ip_version: Option<IpVersionPref>,
    /// Optional direct OS datapath preference (`bauta` / `masque`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datapath: Option<BautaDatapath>,
    /// Optional explicit egress network interface name (`interface`, for example `en0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Optional `underlying-proxy` chain hop name.
    pub underlying_proxy: Option<String>,
    /// Optional per-proxy QUIC blocking override (`bauta`, `masque`, and `ss`, `V010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_quic: Option<ProxyBlockQuic>,
    /// Whether SS-2022 Extensible Identity Header keys are configured (`V010`).
    #[serde(default)]
    pub has_eih: bool,
}

/// Redacted UI-safe view of one `[Proxy Group]` entry (redacts subscription URL tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupView {
    /// Group name.
    pub name: String,
    /// One-based line number in the profile.
    pub line: usize,
    /// Strategy (`Select` or `Smart`).
    pub kind: ProxyGroupKind,
    /// Static member names in order.
    pub members: Vec<String>,
    /// Subscription `policy-path` URLs with credential paths/queries redacted.
    pub policy_paths_redacted: Vec<String>,
    /// Optional `policy-regex-filter`.
    pub policy_regex_filter: Option<String>,
    /// Optional `smart` priority multipliers formatted as `"pattern:mult;..."` (`V010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_priority: Option<String>,
    /// Included other proxy group names.
    pub include_other_groups: Vec<String>,
    /// Whether `include-all-proxies` is enabled on this group (`V010`).
    #[serde(default)]
    pub include_all_proxies: bool,
    /// Hidden flag.
    pub hidden: bool,
    /// Optional probe URL.
    pub test_url: Option<String>,
    /// Optional probe interval in seconds.
    pub interval_secs: Option<u64>,
    /// Optional subscription refresh interval in seconds (`update-interval`, `V010`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_secs: Option<u64>,
    /// Optional switching tolerance in milliseconds.
    pub tolerance_ms: Option<u64>,
}

/// Redacted UI-safe view of a compiled [`VelumProfile`] returned by
/// [`ControlRequest::GetCompiledProfile`] (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileView {
    /// Redacted `[General]` view.
    pub general: GeneralView,
    /// Ordered redacted `[Proxy]` entries.
    pub proxies: Vec<ProxyView>,
    /// Ordered redacted `[Proxy Group]` entries.
    pub proxy_groups: Vec<ProxyGroupView>,
    /// Ordered `[Host]` entries.
    pub hosts: Vec<HostEntry>,
    /// Ordered `[Rule]` entries (active and `#!velum-disabled`).
    pub rules: Vec<ParsedRuleLine>,
    /// Total CST rule slots in `[Rule]` (including inert unsupported rules).
    #[serde(default)]
    pub total_cst_rules: usize,
    /// Non-fatal compilation warnings.
    pub warnings: Vec<ProfileWarning>,
}

impl ProfileView {
    /// Projects a compiled [`VelumProfile`] into a secret-redacted [`ProfileView`] safe for GUI
    /// rendering and CLI inspection.
    #[must_use]
    pub fn from_profile(profile: &VelumProfile) -> Self {
        let g = &profile.general;
        let join_addrs = |addrs: &[std::net::SocketAddr],
                          fallback: Option<std::net::SocketAddr>| {
            if addrs.is_empty() {
                fallback.map(|a| a.to_string())
            } else {
                Some(
                    addrs
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            }
        };
        let general = GeneralView {
            http_listen: join_addrs(&g.http_listen_addrs, g.http_listen),
            socks5_listen: join_addrs(&g.socks5_listen_addrs, g.socks5_listen),
            mtproto_listen: g.mtproto_listen.map(|a| a.to_string()),
            mtproto_secret_configured: g.mtproto_secret.is_some(),
            mtproto_mode: g.mtproto_secret.as_ref().map(|s| s.mode()),
            mtproto_cover_domain: g
                .mtproto_secret
                .as_ref()
                .and_then(|s| s.cover_domain().map(str::to_owned)),
            mtproto_ipv6: g.mtproto_ipv6,
            allow_wifi_access: g.allow_wifi_access,
            ipv6: g.ipv6,
            ipv6_vif: g.ipv6_vif,
            vif_lockdown: g.vif_lockdown,
            include_all_networks: g.include_all_networks,
            include_local_networks: g.include_local_networks,
            tun_excluded_routes: g.tun_excluded_routes.clone(),
            skip_proxy: g.skip_proxy.clone(),
            exclude_simple_hostnames: g.exclude_simple_hostnames,
            hijack_dns: g.hijack_dns.clone(),
            dns_server: g.dns_server.clone(),
            encrypted_dns_server: g.encrypted_dns_server.clone(),
            rule_dns_server: g.rule_dns_server.clone(),
            always_real_ip: g.always_real_ip.clone(),
            read_etc_hosts: g.read_etc_hosts,
            use_local_host_item_for_proxy: g.use_local_host_item_for_proxy,
            block_quic: g.block_quic,
            udp_policy_not_supported_behaviour: g.udp_policy_not_supported_behaviour,
            loglevel: g.loglevel.clone(),
            geoip_maxmind_url: g.geoip_maxmind_url.clone(),
            internet_test_url: g.internet_test_url.clone(),
            proxy_test_url: g.proxy_test_url.clone(),
            proxy_test_udp: g.proxy_test_udp.clone(),
            test_timeout_secs: g.test_timeout_secs,
        };

        let proxies = profile
            .proxies
            .iter()
            .map(|p| match &p.config {
                ProxyConfig::BuiltIn(b) => ProxyView {
                    name: p.name.clone(),
                    line: p.line,
                    kind: match b {
                        BuiltInPolicy::Direct => "direct".to_owned(),
                        BuiltInPolicy::Reject => "reject".to_owned(),
                        BuiltInPolicy::RejectTinygif => "reject-tinygif".to_owned(),
                        BuiltInPolicy::RejectDrop => "reject-drop".to_owned(),
                    },
                    host: None,
                    port: None,
                    sni: None,
                    has_credentials: false,
                    has_obfuscation_key: false,
                    has_cert_pin: false,
                    ml_dsa_algorithm: None,
                    has_ech: false,
                    fec: false,
                    fec_burst_mb: None,
                    fec_rate_mbps: None,
                    initial_rtt_ms: None,
                    cipher: None,
                    udp_relay: None,
                    ip_version: None,
                    datapath: None,
                    interface: None,
                    underlying_proxy: None,
                    block_quic: None,
                    has_eih: false,
                },
                ProxyConfig::Bauta(cfg) => ProxyView {
                    name: p.name.clone(),
                    line: p.line,
                    kind: "bauta".to_owned(),
                    host: Some(format_target_host(&cfg.host)),
                    port: Some(cfg.port),
                    sni: cfg.sni.clone(),
                    has_credentials: cfg.username.is_some() || cfg.password.is_some(),
                    has_obfuscation_key: cfg.obfuscation_key.is_some(),
                    has_cert_pin: cfg.server_cert_fingerprint_sha256.is_some()
                        || cfg.ml_dsa_cert_fingerprint_sha256.is_some(),
                    ml_dsa_algorithm: cfg.ml_dsa_algorithm,
                    has_ech: cfg.ech_config.is_some(),
                    fec: cfg.fec,
                    fec_burst_mb: cfg.fec_burst_mb,
                    fec_rate_mbps: cfg.fec_rate_mbps,
                    initial_rtt_ms: cfg.initial_rtt_ms,
                    cipher: None,
                    udp_relay: Some(true),
                    ip_version: Some(cfg.ip_version),
                    datapath: Some(cfg.datapath),
                    interface: cfg.interface.clone(),
                    underlying_proxy: cfg.underlying_proxy.clone(),
                    block_quic: Some(cfg.block_quic),
                    has_eih: false,
                },
                ProxyConfig::Masque(cfg) => ProxyView {
                    name: p.name.clone(),
                    line: p.line,
                    kind: "masque".to_owned(),
                    host: Some(format_target_host(&cfg.host)),
                    port: Some(cfg.port),
                    sni: cfg.sni.clone(),
                    has_credentials: cfg.username.is_some() || cfg.password.is_some(),
                    has_obfuscation_key: false,
                    has_cert_pin: cfg.server_cert_fingerprint_sha256.is_some()
                        || cfg.ml_dsa_cert_fingerprint_sha256.is_some(),
                    ml_dsa_algorithm: cfg.ml_dsa_algorithm,
                    has_ech: cfg.ech_config.is_some(),
                    fec: false,
                    fec_burst_mb: None,
                    fec_rate_mbps: None,
                    initial_rtt_ms: None,
                    cipher: None,
                    udp_relay: Some(true),
                    ip_version: Some(cfg.ip_version),
                    datapath: Some(cfg.datapath),
                    interface: cfg.interface.clone(),
                    underlying_proxy: cfg.underlying_proxy.clone(),
                    block_quic: Some(cfg.block_quic),
                    has_eih: false,
                },
                ProxyConfig::Shadowsocks(cfg) => ProxyView {
                    name: p.name.clone(),
                    line: p.line,
                    kind: "ss".to_owned(),
                    host: Some(format_target_host(&cfg.host)),
                    port: Some(cfg.port),
                    sni: None,
                    has_credentials: true,
                    has_obfuscation_key: false,
                    has_cert_pin: false,
                    ml_dsa_algorithm: None,
                    has_ech: false,
                    fec: false,
                    fec_burst_mb: None,
                    fec_rate_mbps: None,
                    initial_rtt_ms: None,
                    cipher: Some(cfg.cipher),
                    udp_relay: Some(cfg.udp_relay),
                    ip_version: Some(cfg.ip_version),
                    datapath: None,
                    interface: cfg.interface.clone(),
                    underlying_proxy: cfg.underlying_proxy.clone(),
                    block_quic: Some(cfg.block_quic),
                    has_eih: !cfg.eih.is_empty(),
                },
            })
            .collect();

        let proxy_groups = profile
            .proxy_groups
            .iter()
            .map(|grp| ProxyGroupView {
                name: grp.name.clone(),
                line: grp.line,
                kind: grp.kind,
                members: grp.members.clone(),
                policy_paths_redacted: grp
                    .policy_paths
                    .iter()
                    .map(|url| redact_url_token(url))
                    .collect(),
                policy_regex_filter: grp.policy_regex_filter.clone(),
                policy_priority: if grp.policy_priorities.is_empty() {
                    None
                } else {
                    Some(
                        grp.policy_priorities
                            .iter()
                            .map(|(pat, mult)| format!("{pat}:{mult}"))
                            .collect::<Vec<_>>()
                            .join(";"),
                    )
                },
                include_other_groups: grp.include_other_groups.clone(),
                include_all_proxies: grp.include_all_proxies,
                hidden: grp.hidden,
                test_url: grp.test_url.clone(),
                interval_secs: grp.interval_secs,
                update_interval_secs: grp.update_interval_secs,
                tolerance_ms: grp.tolerance_ms,
            })
            .collect();

        Self {
            general,
            proxies,
            proxy_groups,
            hosts: profile.hosts.clone(),
            rules: profile.rules.clone(),
            total_cst_rules: profile.total_cst_rules,
            warnings: profile.warnings.clone(),
        }
    }
}

/// Summary metadata for a stored `.conf` profile listed in the Profiles Manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    /// Profile display name (filename stem).
    pub name: String,
    /// `true` if currently loaded by `velumd`.
    pub active: bool,
    /// Number of configured proxies.
    pub proxy_count: usize,
    /// Number of configured rules.
    pub rule_count: usize,
}

/// Category of cached remote external resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalResourceKind {
    /// Remote `RULE-SET` file.
    RuleSet,
    /// Remote `DOMAIN-SET` file.
    DomainSet,
    /// Remote `policy-path` subscription.
    PolicyPath,
    /// MaxMind GeoIP/ASN MMDB database.
    GeoIpMmdb,
}

/// Parsed `Subscription-Userinfo` quota and expiry telemetry attached to `policy-path` resources
/// (`upload=...; download=...; total=...; expire=...`, V009).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUsage {
    /// Cumulative uploaded bytes reported by the subscription provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    /// Cumulative downloaded bytes reported by the subscription provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    /// Total quota bytes in the current billing window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Subscription expiration timestamp in Unix epoch seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_unix_secs: Option<u64>,
}

/// Cached status row for a remote external resource (redacts URL tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalResourceStatus {
    /// Logical resource name or group identifier.
    pub name: String,
    /// Resource kind.
    pub kind: ExternalResourceKind,
    /// Scheme + host with secret path/query scrubbed (`https://example.com/[REDACTED]`).
    pub url_redacted: String,
    /// Parsed entry/rule/proxy count.
    pub entry_count: usize,
    /// Last successful fetch timestamp in Unix epoch seconds.
    pub fetched_unix_secs: Option<u64>,
    /// Cached HTTP `ETag` validator if provided by the origin server.
    pub etag: Option<String>,
    /// Optional `Subscription-Userinfo` quota and expiration metadata (`V009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_usage: Option<SubscriptionUsage>,
}

/// Redacted runtime view of one installed Surge `.sgmodule` overlay (redacts URL tokens, V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleView {
    /// Stable filesystem identifier (`<id>.sgmodule`).
    pub id: String,
    /// Display name from `#!name` (or fallback `id`).
    pub name: String,
    /// Optional description from `#!desc`.
    pub description: Option<String>,
    /// Whether this module overlay is enabled during runtime profile compilation.
    pub enabled: bool,
    /// Optional redacted remote source URL (`https://host/[REDACTED]`).
    pub url_redacted: Option<String>,
    /// Configured argument overrides for `{{{arg}}}` substitution.
    #[serde(default)]
    pub arguments: BTreeMap<String, String>,
    /// Default arguments declared by `#!arguments` in the `.sgmodule` header (`V010`).
    #[serde(default)]
    pub default_arguments: BTreeMap<String, String>,
    /// Last install or remote refresh timestamp in Unix epoch seconds.
    pub updated_unix_secs: Option<u64>,
    /// `true` when applied on this OS (`false` when disabled or skipped by `#!system`).
    pub applied: bool,
    /// Reason why the module was skipped, if any.
    pub skipped_reason: Option<String>,
    /// Count of `[General]` keys applied from this module.
    pub general_keys_applied: usize,
    /// Count of `[Host]` entries added from this module.
    pub hosts_added: usize,
    /// Count of supported `[Rule]` entries spliced from this module.
    pub rules_added: usize,
    /// Out-of-scope Surge sections ignored inertly (`[MITM]`, `[Script]`, etc.).
    #[serde(default)]
    pub ignored_sections: Vec<String>,
}

/// Response payload for [`ControlRequest::GetTelegramLinks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramLinksResponse {
    /// Configured `mtproto-listen` socket string.
    pub listen: Option<String>,
    /// Configured Fake-TLS cover domain when in `ee` mode.
    pub cover_domain: Option<String>,
    /// Ready-to-click `tg://proxy?server=...&port=...&secret=...` deep links.
    pub links: Vec<String>,
}

/// Preview result returned by [`ControlRequest::PreviewSurgeImport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurgeImportPreview {
    /// Generated Velum `.conf` preview text (losslessly preserving comments).
    pub converted_conf: String,
    /// Detailed migration report and warnings.
    pub report: ImportReport,
    /// Converted companion detached `.dconf` files keyed by filename (`V011`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub converted_detached_files: BTreeMap<String, String>,
}

/// Metadata for one detached `.dconf` fragment stored in the active profile directory (`V011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachedConfigInfo {
    /// Detached filename ending in `.dconf` (for example `"nodes.dconf"`).
    pub filename: String,
    /// File size in bytes on disk.
    pub size_bytes: u64,
    /// `true` when the active `.conf` profile references this file via `#!include`.
    pub referenced_by_active: bool,
}

/// Single notable skipped or near-miss rule recorded by [`ControlRequest::ExplainRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleExplainStepView {
    /// Zero-based rule index inside the compiled snapshot.
    pub index: usize,
    /// Origin layer (`"profile"`, `"temp"`, or `"module:<id>"`).
    pub source: String,
    /// One-based source line number.
    pub line: u32,
    /// Human-readable rule summary.
    pub summary: String,
    /// Concise reason why this rule did not match.
    pub reason: String,
}

/// Complete rule explanation trace returned by [`ControlRequest::ExplainRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleExplainReport {
    /// Queried destination host.
    pub host: String,
    /// Queried destination port.
    pub port: u16,
    /// Queried transport protocol.
    pub protocol: TransportProtocol,
    /// `true` when Tier-2 DNS resolution ran during explanation.
    pub tier2_dns_ran: bool,
    /// Resolved IP addresses used for IP/GeoIP/ASN rule evaluation, if any.
    pub resolved_ips: Vec<String>,
    /// Origin layer of the winning rule (`"profile"`, `"temp"`, or `"module:<id>"`).
    pub winning_source: String,
    /// Zero-based index of the winning rule.
    pub winning_index: usize,
    /// One-based source line number of the winning rule.
    pub winning_line: u32,
    /// Winning rule summary.
    pub winning_summary: String,
    /// Winning action or policy name.
    pub winning_action: String,
    /// Resolved outbound policy chain labels.
    pub outbound_chain: Vec<String>,
    /// Rule evaluation time in microseconds.
    pub eval_micros: u64,
    /// Up to 32 notable skipped/near-miss rules encountered before the winner.
    pub skipped: Vec<RuleExplainStepView>,
}

/// Per-rule hit count row returned by [`ControlRequest::RuleStats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitStatView {
    /// Zero-based rule index inside the active snapshot.
    pub index: usize,
    /// Origin layer (`"profile"`, `"temp"`, or `"module:<id>"`).
    pub source: String,
    /// One-based source line number.
    pub line: u32,
    /// Human-readable rule summary.
    pub summary: String,
    /// Target policy or built-in action.
    pub action: String,
    /// Cumulative hit count since snapshot creation or last reset.
    pub hits: u64,
}

/// One active overlay entry relative to base `default.conf` returned by
/// [`ControlRequest::ConfigDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffOverlayItem {
    /// Entry category (`"general"`, `"host"`, `"rule"`, or `"temp_rule"`).
    pub kind: String,
    /// Origin (`"module:<id>"` or `"temp"`).
    pub source: String,
    /// Redacted human-readable diff summary.
    pub detail: String,
}

/// Active runtime overlay summary returned by [`ControlRequest::ConfigDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffReport {
    /// Active profile name.
    pub profile_name: String,
    /// Enabled runtime `.sgmodule` identifiers applied onto this profile.
    pub active_modules: Vec<String>,
    /// Count of active in-memory ephemeral rules (`velumctl rule temp`).
    pub temp_rule_count: usize,
    /// Ordered overlay deltas applied on top of base `.conf`.
    pub overlays: Vec<ConfigDiffOverlayItem>,
}

/// Single DNS cache, Fake-IP pool, or static `[Host]` entry returned by [`ControlRequest::QueryFakeIp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeIpEntry {
    /// Resolved IP list, allocated Fake-IPv4 (`198.18.x.y`), or `[Host]` target description.
    pub ip: String,
    /// Normalized domain name or `[Host]` pattern mapped to `ip`.
    pub domain: String,
    /// Entry category (`"Real-IP Cache"`, `"Fake-IP"`, or `"Static [Host]"`).
    #[serde(default)]
    pub kind: String,
    /// DNS record type label (`"A"`, `"AAAA"`, or `"HOST"`).
    #[serde(default)]
    pub record_type: String,
    /// Human-readable resolver source (`"Encrypted DNS (Direct)"`, `"Remote Rule DNS"`, etc.).
    #[serde(default)]
    pub source: String,
    /// Remaining positive TTL in seconds for upstream cache entries (`None` for pool/static rows).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Specific DNS server or local table that produced the resolution (for example
    /// `"quic://192.0.2.53"` or `"Profile [Host]"`).
    #[serde(default)]
    pub server: String,
    /// Real resolved IP list, alias, or `[Host]` target (`None` for pure Fake-IP pool entries).
    #[serde(default)]
    pub resolved_result: Option<String>,
    /// Correlated IPv4 Fake-IP (`198.18.x.y`) allocated for `domain`, if present in the Fake-IP
    /// pool.
    #[serde(default)]
    pub fake_ip: Option<String>,
}

/// Phase-timed diagnostic HTTP probe report returned by [`ControlRequest::HttpProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpProbeReport {
    /// Secret-redacted URL (`scheme://host[:port]/[REDACTED]`).
    pub url_redacted: String,
    /// HTTP method sent (`"HEAD"` or `"GET"`).
    pub method: String,
    /// Policy or group name used for dialing.
    pub resolved_policy: String,
    /// Expanded outbound chain labels.
    pub outbound_chain: Vec<String>,
    /// TCP connect time in milliseconds.
    pub tcp_connect_ms: Option<u64>,
    /// TLS handshake time in milliseconds (`None` for loopback `http://`).
    pub tls_handshake_ms: Option<u64>,
    /// Time to first response byte in milliseconds.
    pub ttfb_ms: Option<u64>,
    /// Total end-to-end duration in milliseconds.
    pub total_ms: u64,
    /// Parsed HTTP status code, if received.
    pub status_code: Option<u16>,
    /// Raw HTTP status line, if received.
    pub status_line: Option<String>,
    /// Negotiated TLS ALPN protocol, if any.
    pub alpn: Option<String>,
    /// Error detail if any phase failed.
    pub error: Option<String>,
}

/// Dry-run rule trace returned by [`ControlRequest::DryRunRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunRuleResult {
    /// Matched policy or action label (`DIRECT`, `REJECT`, or policy/group name).
    pub action: String,
    /// Matched rule summary.
    pub rule_summary: String,
    /// Zero-based matched rule index.
    pub rule_index: usize,
    /// One-based matched rule line number.
    pub rule_line: u32,
    /// External `RULE-SET` name if matched inside a rule-set.
    pub rule_set_name: Option<String>,
    /// One-based line number inside the `RULE-SET`.
    pub rule_set_line: Option<u32>,
    /// Rule evaluation time in microseconds.
    pub eval_micros: u64,
    /// Optional resolved IP that satisfied an IP/GeoIP/ASN rule.
    pub resolved_ip: Option<String>,
    /// Resolved outbound policy chain labels.
    pub outbound_chain: Vec<String>,
}

/// Side-by-side Fake-IP, Tier-1 DoQ, and Tier-2 proxied DNS probe result returned by
/// [`ControlRequest::ProbeDns`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProbeResult {
    /// Queried domain name.
    pub domain: String,
    /// Queried DNS record type (`"A"`, `"AAAA"`, `"HTTPS"`, etc.).
    pub record_type: String,
    /// Synthesized Fake-IP mapping if assigned.
    pub fake_ip: Option<String>,
    /// Resolved addresses from Tier-1 domestic DoQ.
    pub tier1_ips: Vec<String>,
    /// Tier-1 query latency in milliseconds.
    pub tier1_rtt_ms: Option<u64>,
    /// Tier-1 query error detail if resolution failed.
    pub tier1_error: Option<String>,
    /// Resolved addresses from Tier-2 proxied `rule-dns-server`.
    pub tier2_ips: Vec<String>,
    /// Tier-2 query latency in milliseconds.
    pub tier2_rtt_ms: Option<u64>,
    /// Tier-2 query error detail if resolution failed.
    pub tier2_error: Option<String>,
}

/// Machine-local daemon settings stored in `<state_dir>/daemon-settings.json` outside synced
/// `.conf` profiles (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSettingsView {
    /// Active profile directory path.
    pub profile_dir: String,
    /// Active profile display name.
    pub active_profile: String,
    /// Whether external on-disk profile modifications trigger debounced auto-reload.
    pub auto_reload_profile: bool,
    /// Effective runtime log verbosity currently applied to [`crate::RedactedLogBuffer`].
    pub effective_log_level: LogLevel,
    /// Optional machine-local log verbosity override (`None` follows `[General] loglevel`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level_override: Option<LogLevel>,
    /// Daemon state directory path holding `daemon-settings.json`, `cache/`, and `Country.mmdb`.
    pub state_dir: String,
    /// Built-in default GeoIP MMDB URL preset.
    pub geoip_default_url: String,
    /// Optional machine-local custom GeoIP MMDB URL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_custom_url: Option<String>,
    /// Effective GeoIP MMDB URL resolved from custom override -> profile -> built-in default.
    pub effective_geoip_url: String,
    /// Whether GeoIP `Country.mmdb` refreshes automatically every 7 days.
    pub auto_update_geoip_weekly: bool,
    /// Last successful GeoIP database refresh timestamp in Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_last_updated_unix_ms: Option<u64>,
    /// `true` when a readable `Country.mmdb` is installed on disk or loaded from profile.
    pub geoip_installed: bool,
}

/// Partial machine-local settings patch sent to [`ControlRequest::UpdateDaemonSettings`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSettingsPatch {
    /// Optional new profile directory path (must exist on disk).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_dir: Option<String>,
    /// Optional toggle gating external file-watcher auto-reload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_reload_profile: Option<bool>,
    /// Optional explicit runtime log level override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level_override: Option<LogLevel>,
    /// When `true`, clears `log_level_override` so runtime logging follows `[General] loglevel`.
    #[serde(default)]
    pub clear_log_level_override: bool,
    /// Optional custom GeoIP MMDB URL (`Some("")` clears the override back to profile/default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_custom_url: Option<String>,
    /// Optional weekly automatic GeoIP refresh toggle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_geoip_weekly: Option<bool>,
}

/// Redacted diagnostics bundle returned by [`ControlRequest::ExportDiagnosticsBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    /// Bundle generation timestamp in Unix epoch seconds.
    pub generated_unix_secs: u64,
    /// Current daemon overview snapshot.
    pub overview: OverviewSnapshot,
    /// Active profile compilation warnings.
    pub profile_warnings: Vec<ProfileWarning>,
    /// Cached external resource statuses (redacted URLs).
    pub external_resources: Vec<ExternalResourceStatus>,
    /// Recent secret-scrubbed daemon log entries.
    pub recent_logs: Vec<LogEntry>,
}

/// Aggregate health classification reported by [`ControlRequest::Doctor`] (V006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorOverallStatus {
    /// Daemon is online and all health checks passed.
    Healthy,
    /// Daemon is online but one or more checks reported warnings or degraded subsystems.
    Degraded,
    /// Daemon is offline or a critical health check failed.
    Unhealthy,
}

/// Outcome of a single diagnostic check in [`DoctorReport`] (V006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    /// Check passed with no operator action required.
    Pass,
    /// Check detected a non-fatal degradation or configuration gap.
    Warn,
    /// Check detected a critical failure requiring operator action.
    Fail,
}

/// One deterministic health check entry in [`DoctorReport`] (V006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Stable check identifier (for example `"daemon"`, `"lockdown"`, or `"dns"`).
    pub id: String,
    /// Outcome severity (`pass`, `warn`, or `fail`).
    pub status: DoctorCheckStatus,
    /// Concise human-readable diagnostic summary or recovery instruction.
    pub summary: String,
}

/// Compact health summary of one `[Proxy Group]` inside [`DoctorReport`] (V006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorGroupSummary {
    /// Proxy group name.
    pub name: String,
    /// Group strategy (`"select"` or `"smart"`).
    pub kind: String,
    /// Currently selected or top-ranked active member, if any.
    pub selected: Option<String>,
    /// Total member count in this group.
    pub member_count: usize,
    /// Count of members currently considered alive.
    pub alive_count: usize,
    /// Latest measured latency in milliseconds for the selected member, if available.
    pub latency_ms: Option<u64>,
}

/// Structured one-command health report returned by [`ControlRequest::Doctor`] and constructed
/// offline by `velumctl doctor` when `velumd` is unreachable (V006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Aggregate health classification (`healthy`, `degraded`, or `unhealthy`).
    pub overall_status: DoctorOverallStatus,
    /// `true` when `velumd` answered the control RPC request.
    pub daemon_online: bool,
    /// Running `velumd` semantic version string when online.
    pub version: Option<String>,
    /// Daemon uptime in seconds when online.
    pub uptime_secs: Option<u64>,
    /// Active profile name when online.
    pub active_profile: Option<String>,
    /// Active profile directory path when online.
    pub profile_dir: Option<String>,
    /// Active global outbound routing mode (`"rule"`, `"direct"`, or `"global"`).
    pub outbound_mode: Option<String>,
    /// Effective runtime log verbosity currently applied to the redacted log buffer.
    pub effective_log_level: Option<String>,
    /// Most recent failed profile reload error while running the previous valid profile.
    pub last_reload_error: Option<String>,
    /// Active physical egress interface name (for example `"en0"`).
    pub primary_interface: Option<String>,
    /// Monotonic host network transition counter from the physical interface monitor.
    pub network_generation: Option<u64>,
    /// Whether Enhanced Mode (`utun` + Fake-IP + DNS takeover) is currently enabled.
    pub enhanced_mode: Option<bool>,
    /// Active virtual `utun` interface name when Enhanced Mode is active.
    pub utun_name: Option<String>,
    /// Configured `utun` MTU in bytes when Enhanced Mode is active.
    pub utun_mtu: Option<u16>,
    /// Whether macOS system HTTP/SOCKS5 proxy settings are currently enabled.
    pub system_proxy: Option<bool>,
    /// Human-readable `pf` `com.velum` lockdown state reported by `velumd` or `velum-helper`.
    pub lockdown_state: Option<String>,
    /// Whether physical underlay IPv6 egress is enabled (`[General] ipv6`).
    pub ipv6_underlay: Option<bool>,
    /// Whether virtual `utun` IPv6 overlay is enabled (`[General] ipv6-vif`).
    pub ipv6_vif: Option<bool>,
    /// Count of currently allocated domains in the Fake-IP LRU pool.
    pub fake_ip_allocated: Option<usize>,
    /// Maximum capacity of the Fake-IP LRU pool.
    pub fake_ip_capacity: Option<usize>,
    /// Configured redacted Tier-1 DNS upstream server entries.
    pub tier1_dns_servers: Vec<String>,
    /// Whether Tier-2 proxied `rule-dns-server` upstreams are configured.
    pub tier2_dns_configured: Option<bool>,
    /// Policy or group name used for Tier-2 proxied DNS queries, if any.
    pub tier2_dns_policy: Option<String>,
    /// Latest observed Tier-1 or Tier-2 DNS probe latency in milliseconds.
    pub last_dns_rtt_ms: Option<u64>,
    /// Compact health summaries for all configured `[Proxy Group]` entries.
    pub policy_groups: Vec<DoctorGroupSummary>,
    /// Total number of external resources referenced by the active profile.
    pub resources_total: usize,
    /// Number of external resources currently cached or loaded.
    pub resources_cached: usize,
    /// Number of external resources missing from cache.
    pub resources_missing: usize,
    /// `true` when a readable GeoIP/ASN database or test override is loaded.
    pub geoip_loaded: bool,
    /// Number of enabled runtime `.sgmodule` overlays loaded into the active profile.
    pub enabled_modules: usize,
    /// Number of warning log entries currently retained in the redacted log buffer.
    pub recent_warn_count: usize,
    /// Number of error log entries currently retained in the redacted log buffer.
    pub recent_error_count: usize,
    /// Recent secret-redacted warning and error log summaries.
    pub recent_alerts: Vec<String>,
    /// Ordered deterministic health check outcomes.
    pub checks: Vec<DoctorCheck>,
}

/// Hard ceiling on a single `utun` `.pcap` capture file (`32 MiB`, V009).
pub const MAX_PCAP_CAPTURE_BYTES: u64 = 32 * 1024 * 1024;

/// Hard ceiling on packets recorded in one `utun` `.pcap` session (`100_000`, V009).
pub const MAX_PCAP_CAPTURE_PACKETS: u64 = 100_000;

/// Hard ceiling on `utun` `.pcap` capture duration in seconds (`300 s`, V009).
pub const MAX_PCAP_CAPTURE_SECS: u32 = 300;

/// GeoIP Country and ASN lookup result returned by [`ControlRequest::LookupGeoIp`] (`V009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoIpLookupView {
    /// Canonicalized queried IP address string.
    pub ip: String,
    /// ISO 3166-1 alpha-2 country code when matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Autonomous System Number when matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// Autonomous System organization name when matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    /// `true` when a GeoIP/ASN database or static map is currently loaded in `velumd`.
    pub database_loaded: bool,
}

/// Single audit record from a `smart` group's 200-entry site-decision ring buffer (`V009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartDecisionEntry {
    /// Decision timestamp in Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
    /// `smart` proxy group name.
    pub group: String,
    /// Canonical destination host or site key evaluated.
    pub target_host: String,
    /// Previously sticky member name for this site, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy: Option<String>,
    /// Chosen member policy name.
    pub chosen_policy: String,
    /// Concise selection reason (`"initial"`, `"sticky"`, `"faster_candidate"`,
    /// `"failover_cooldown"`, or `"avoided_deprioritized"`).
    pub reason: String,
    /// Chosen member EWMA score in milliseconds at selection time, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_ewma_ms: Option<u64>,
}

/// RFC 5389 / RFC 5780 UDP NAT mapping and filtering classification (`V009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunNatType {
    /// Mapped address equals local socket address (no NAT).
    OpenInternet,
    /// RFC 5780 endpoint-independent mapping and endpoint-independent filtering.
    FullCone,
    /// Endpoint-independent mapping with address-dependent filtering.
    RestrictedCone,
    /// Endpoint-independent mapping with address-and-port-dependent filtering.
    PortRestrictedCone,
    /// Address-and-port-dependent mapping across distinct STUN destinations.
    Symmetric,
    /// Primary STUN server answered without RFC 5780 `OTHER-ADDRESS`; UDP relay and mapped external
    /// endpoint succeeded.
    UdpReachableConeOrUnknown,
    /// Policy does not support UDP relay (`supports_udp == false`).
    UdpUnsupported,
    /// UDP STUN packets timed out or were blocked.
    UdpBlocked,
}

/// Low-volume (`< 3 KiB`) active policy diagnostic report combining HTTPS egress IP trace,
/// GeoIP/ASN attribution, and RFC 5389/5780 STUN UDP NAT classification (`V009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiagnosticsReport {
    /// Queried policy or group name.
    pub policy: String,
    /// Resolved outbound chain labels.
    pub outbound_chain: Vec<String>,
    /// Observed external TCP egress IP string, if HTTPS trace succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ip: Option<String>,
    /// Observed trace colo or POP code (for example `"HKG"` or `"NRT"`), if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_colo: Option<String>,
    /// GeoIP ISO country code of `external_ip` (from local MMDB or trace fallback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_country: Option<String>,
    /// ASN of `external_ip` from local MMDB when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_asn: Option<u32>,
    /// AS organization name of `external_ip` from local MMDB when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_as_org: Option<String>,
    /// End-to-end TCP/TLS egress trace duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_rtt_ms: Option<u64>,
    /// Optional error message from the TCP egress IP trace phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_error: Option<String>,
    /// Classified UDP NAT behavior from the STUN probe.
    pub stun_nat_type: StunNatType,
    /// External UDP mapped `ip:port` reported by the primary STUN server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_mapped_addr: Option<String>,
    /// Measured primary STUN UDP round-trip latency in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_rtt_ms: Option<u64>,
    /// Primary STUN server endpoint used for the probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_server: Option<String>,
    /// Optional error message from the UDP STUN phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_error: Option<String>,
}

/// Status and output file summary for bounded `utun` `DLT_RAW` (linktype `101`) `.pcap` packet
/// capture (`V009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapCaptureStatus {
    /// `true` while L3 packets are actively tapped from `tun_bridge`.
    pub active: bool,
    /// Absolute path of the active or most recently completed `.pcap` file (`0600` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Packets written in the current or most recent session.
    pub packets_written: u64,
    /// Bytes written (including 24-byte global header and 16-byte record headers).
    pub bytes_written: u64,
    /// Effective byte limit for the session (`<= 32 MiB`).
    pub max_bytes: u64,
    /// Effective packet limit for the session (`<= 100_000`).
    pub max_packets: u64,
    /// Effective duration limit in seconds (`<= 300 s`).
    pub max_duration_secs: u32,
    /// Session start timestamp in Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_unix_ms: Option<u64>,
    /// Remaining seconds before automatic timer stop when `active == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u32>,
    /// Reason the most recent session stopped (`"manual"`, `"max_bytes"`, `"max_packets"`,
    /// `"max_duration"`, or `"shutdown"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
}

/// Process memory footprint and internal table cardinality snapshot returned by
/// [`ControlRequest::GetEnginePerformance`] (`V009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnginePerformanceReport {
    /// Daemon uptime in seconds.
    pub uptime_secs: u64,
    /// Kernel physical memory footprint in bytes (`ri_phys_footprint` on macOS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phys_footprint_bytes: Option<u64>,
    /// Resident set size (RSS) in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_size_bytes: Option<u64>,
    /// Currently active TCP flow count.
    pub active_tcp_flows: usize,
    /// Currently active UDP flow count.
    pub active_udp_flows: usize,
    /// Retained recently closed flow entries in `ConnectionTracker`.
    pub retained_closed_flows: usize,
    /// Currently allocated domains in the Fake-IP LRU pool.
    pub fake_ip_allocated: usize,
    /// Maximum capacity of the Fake-IP LRU pool.
    pub fake_ip_capacity: usize,
    /// Currently cached positive/negative entries in the DNS response cache.
    pub dns_cache_entries: usize,
    /// Compiled rule count in the active rule engine snapshot.
    pub compiled_rules: usize,
    /// Active ephemeral in-memory rule count (`rule temp`).
    pub temp_rules: usize,
    /// Active runtime-avoided policy count (`policy-avoid`).
    pub avoided_policies: usize,
    /// Retained `smart` group decision audit entries.
    pub smart_decision_entries: usize,
    /// Retained redacted log entries in memory.
    pub retained_logs: usize,
    /// `true` when a GeoIP/ASN database or map is currently loaded.
    pub geoip_loaded: bool,
    /// `true` while a bounded `utun` `.pcap` capture is active.
    pub pcap_active: bool,
}

/// Reporting window selected for persistent Surge-style traffic statistics (`V010`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficStatPeriod {
    /// Local calendar day (`YYYY-MM-DD`).
    #[default]
    Today,
    /// Current local calendar month (`YYYY-MM`).
    ThisMonth,
    /// Immediately preceding local calendar month (`YYYY-MM`).
    LastMonth,
}

/// One local-hour (`0..=23`) traffic bucket for today's stacked direct/proxy chart (`V010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HourlyTrafficBucket {
    /// Local hour of day (`0..=23`).
    pub hour: u8,
    /// Direct transmitted bytes during this hour.
    pub direct_tx: u64,
    /// Direct received bytes during this hour.
    pub direct_rx: u64,
    /// Proxied transmitted bytes during this hour.
    pub proxy_tx: u64,
    /// Proxied received bytes during this hour.
    pub proxy_rx: u64,
}

/// Aggregated traffic row for one policy, process, or host dimension (`V010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficDimensionEntry {
    /// Leaf policy name, process short name, or destination host.
    pub name: String,
    /// Optional local executable path populated for `by_process` rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Cumulative transmitted bytes in the selected period.
    pub tx_bytes: u64,
    /// Cumulative received bytes in the selected period.
    pub rx_bytes: u64,
    /// Completed request count in the selected period.
    pub requests: u64,
}

/// Summary totals for one calendar period (`Today`, `ThisMonth`, or `LastMonth`, `V010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficPeriodSummary {
    /// Calendar label (`"YYYY-MM-DD"` or `"YYYY-MM"`).
    pub label: String,
    /// Cumulative direct transmitted bytes.
    pub direct_tx: u64,
    /// Cumulative direct received bytes.
    pub direct_rx: u64,
    /// Cumulative proxied transmitted bytes.
    pub proxy_tx: u64,
    /// Cumulative proxied received bytes.
    pub proxy_rx: u64,
    /// Completed request count.
    pub requests: u64,
}

/// Persistent Surge-style traffic statistics report returned by [`ControlRequest::GetTrafficStats`]
/// and [`ControlRequest::ResetTrafficStats`] (`V010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStatsReport {
    /// Selected reporting period represented in `by_policy`, `by_process`, and `by_host`.
    pub period: TrafficStatPeriod,
    /// Summary totals for today.
    pub today_summary: TrafficPeriodSummary,
    /// Summary totals for the current calendar month.
    pub this_month_summary: TrafficPeriodSummary,
    /// Summary totals for the previous calendar month (zeroed when unavailable).
    pub last_month_summary: TrafficPeriodSummary,
    /// 24 local-hour buckets (`0..=23`) for today.
    pub today_hourly: Vec<HourlyTrafficBucket>,
    /// Top leaf policies sorted by total bytes descending.
    pub by_policy: Vec<TrafficDimensionEntry>,
    /// Top originating local processes sorted by total bytes descending.
    pub by_process: Vec<TrafficDimensionEntry>,
    /// Top destination hosts sorted by total bytes descending.
    pub by_host: Vec<TrafficDimensionEntry>,
}

/// Structured machine-readable RPC error category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    /// Invalid request parameter or configuration syntax error.
    InvalidRequest,
    /// Requested profile, policy, group, or flow was not found.
    NotFound,
    /// Operation rejected by privilege or peer verification policy.
    Unauthorized,
    /// Requested feature is disabled or unavailable on the current platform.
    Unavailable,
    /// Unexpected internal daemon failure.
    Internal,
}

/// Tagged RPC request enum covering `velumctl` and all six `Velum.app` Dashboard pages (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Health check verifying daemon liveness.
    Ping,
    /// Run a one-command health check across daemon, lockdown, DNS, policy groups, and resources.
    Doctor,
    /// Fetch real-time overview telemetry, mode flags, and lockdown state.
    GetOverview,
    /// Enable or disable macOS system HTTP/SOCKS5 proxy settings.
    SetSystemProxy {
        /// Desired system proxy state.
        enabled: bool,
    },
    /// Enable or disable Enhanced Mode (`utun` + Fake-IP + DNS takeover).
    SetEnhancedMode {
        /// Desired Enhanced Mode state.
        enabled: bool,
    },
    /// Switch the global outbound routing mode (`rule`, `direct`, or `global`) and optionally
    /// update the target policy used by `global` mode.
    SetOutboundMode {
        /// Desired outbound routing mode.
        mode: OutboundMode,
        /// Optional target policy or group name for `global` mode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        global_policy: Option<String>,
    },
    /// Arm or disarm fail-closed `pf` `com.velum` `vif-lockdown`.
    SetLockdown {
        /// Desired lockdown state.
        enabled: bool,
    },
    /// Trigger a time-bounded captive-portal bypass (`<= 300 s`).
    TriggerCaptiveBypass {
        /// Bypass duration in seconds (clamped by helper to `<= 300`).
        duration_secs: u16,
    },
    /// List all `[Proxy Group]` and `[Proxy]` cards with live latency and EWMA status.
    ListPolicies,
    /// Select active member inside a `select` `[Proxy Group]`.
    SelectGroupMember {
        /// Proxy group name.
        group: String,
        /// Target member policy name.
        member: String,
    },
    /// Trigger an on-demand TCP (or UDP) latency probe against a single policy.
    TestPolicyLatency {
        /// Policy name to test.
        policy: String,
        /// Probe UDP latency when `true`, TCP latency when `false`.
        udp: bool,
    },
    /// Trigger on-demand TCP (or UDP) latency probes across all members of a proxy group.
    TestGroupLatency {
        /// Proxy group name to test.
        group: String,
        /// Probe UDP latency when `true`, TCP latency when `false`.
        udp: bool,
    },
    /// List active and recently closed flows matching `filter`.
    ListConnections {
        /// Search/state/policy filter.
        filter: ConnectionFilter,
    },
    /// Terminate one active flow immediately by `flow_id`.
    KillConnection {
        /// Target flow identifier.
        flow_id: u64,
    },
    /// Terminate all active flows currently using `policy`.
    DrainPolicy {
        /// Policy or group name to drain.
        policy: String,
    },
    /// List available profiles under `/Library/Application Support/Velum/`.
    ListProfiles,
    /// Switch the active profile and hot-reload the engine.
    SwitchProfile {
        /// Target profile name.
        name: String,
    },
    /// Reload the active profile from disk without dropping existing flows.
    ReloadProfile,
    /// Return raw text of the active profile for the Raw `.conf` editor tab.
    GetRawProfile,
    /// Validate, atomically persist, and hot-reload raw `.conf` profile text.
    SaveRawProfile {
        /// Full replacement `.conf` text.
        content: String,
    },
    /// Return the redacted compiled [`ProfileView`] and warnings for visual Configuration Pages.
    GetCompiledProfile,
    /// Apply lossless CST mutations to the active profile, validate, save, and hot-reload.
    ApplyConfigMutations {
        /// Ordered batch of surgical CST mutations.
        mutations: Vec<ConfigMutation>,
    },
    /// Retrieve (or regenerate) local Telegram MTProto `tg://proxy` deep links.
    GetTelegramLinks {
        /// Generate a fresh random secret before building links when `true`.
        regenerate_secret: bool,
        /// Optional Fake-TLS cover domain to embed when regenerating an `ee` secret.
        cover_domain: Option<String>,
    },
    /// Preview converting a Surge `.conf` and companion `bauta.toml` files into a Velum profile.
    PreviewSurgeImport {
        /// Raw Surge `.conf` content.
        surge_conf: String,
        /// Companion `bauta.toml` contents keyed by `--config` path.
        bauta_tomls: BTreeMap<String, String>,
        /// Optional companion detached `.dconf` files keyed by filename (`V011`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        detached_files: BTreeMap<String, String>,
    },
    /// Convert and save an imported Surge `.conf` as a new Velum profile.
    ApplySurgeImport {
        /// Destination Velum profile name.
        profile_name: String,
        /// Raw Surge `.conf` content.
        surge_conf: String,
        /// Companion `bauta.toml` contents keyed by `--config` path.
        bauta_tomls: BTreeMap<String, String>,
        /// Optional companion detached `.dconf` files keyed by filename (`V011`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        detached_files: BTreeMap<String, String>,
    },
    /// Physically strip incompatible Surge directives from a stored profile and any referenced
    /// detached `.dconf` fragments, backing up `.prev` and hot-reloading if active (`V011`).
    SanitizeProfile {
        /// Target profile name (defaults to the currently active profile when omitted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// List detached `*.dconf` files in the active profile directory (`V011`).
    ListDetachedConfigs,
    /// Read the raw text of a detached `.dconf` file in the active profile directory (`V011`).
    GetDetachedConfig {
        /// Detached filename ending in `.dconf`.
        filename: String,
    },
    /// Atomically save a detached `.dconf` file (with `.prev` backup), validate, and hot-reload
    /// the active profile (`V011`).
    SaveDetachedConfig {
        /// Detached filename ending in `.dconf`.
        filename: String,
        /// Replacement raw `.dconf` file content.
        content: String,
    },
    /// Delete an unreferenced detached `.dconf` file from the active profile directory (`V011`).
    DeleteDetachedConfig {
        /// Detached filename ending in `.dconf`.
        filename: String,
    },
    /// List cached remote `RULE-SET`, `DOMAIN-SET`, `policy-path`, and MMDB statuses.
    ListExternalResources,
    /// Refresh one named external resource or all external resources (`name == None`).
    RefreshExternalResources {
        /// Optional resource name; refreshes all resources when `None`.
        name: Option<String>,
    },
    /// List all installed runtime `.sgmodule` overlays and their last apply summaries.
    ListModules,
    /// Enable or disable an installed runtime `.sgmodule` overlay and hot-reload.
    SetModuleEnabled {
        /// Stable module identifier.
        id: String,
        /// Desired enabled state.
        enabled: bool,
    },
    /// Install or update a runtime `.sgmodule` overlay from inline content and/or HTTPS URL.
    InstallModule {
        /// Optional explicit module identifier (derived from `#!name`, URL, or filename when
        /// `None`).
        id: Option<String>,
        /// Optional raw `.sgmodule` content (fetched from `url` when `None`).
        content: Option<String>,
        /// Optional remote HTTPS source URL used for installation and periodic updates.
        url: Option<String>,
        /// Initial enabled state (defaults to `true`).
        enabled: bool,
    },
    /// Remove an installed runtime `.sgmodule` overlay and hot-reload.
    RemoveModule {
        /// Stable module identifier.
        id: String,
    },
    /// Replace argument overrides for an installed `.sgmodule` overlay and hot-reload (`V010`).
    SetModuleArguments {
        /// Stable module identifier.
        id: String,
        /// Replacement argument overrides keyed by template parameter name.
        arguments: BTreeMap<String, String>,
    },
    /// Read the raw `.sgmodule` file text of an installed runtime module (`V011`).
    GetModuleContent {
        /// Stable module identifier.
        id: String,
    },
    /// Atomically update the raw `.sgmodule` file text of an installed runtime module, refresh
    /// `#!name`/`#!desc` metadata, validate against the active profile, and hot-reload (`V011`).
    SaveModuleContent {
        /// Stable module identifier.
        id: String,
        /// Replacement raw `.sgmodule` file content.
        content: String,
    },
    /// List active in-memory ephemeral rules (`velumctl rule temp list`).
    ListTempRules,
    /// Prepend a validated ephemeral rule in memory without modifying `default.conf`.
    AddTempRule {
        /// Surge `[Rule]` line to prepend.
        rule_line: String,
    },
    /// Remove an ephemeral rule by 0-based index or exact line text.
    RemoveTempRule {
        /// Zero-based index string or exact rule text.
        target: String,
    },
    /// Clear all active ephemeral in-memory rules.
    ClearTempRules,
    /// Explain rule evaluation with skipped/near-miss diagnostics and winning origin layer.
    ExplainRule {
        /// Destination domain or IP literal.
        host: String,
        /// Destination TCP/UDP port.
        port: u16,
        /// Transport protocol.
        protocol: TransportProtocol,
        /// Optional simulated originating process name.
        process_name: Option<String>,
        /// Optional simulated inbound listener port.
        inbound_port: Option<u16>,
    },
    /// Return per-rule cumulative match counters, optionally resetting counters afterward.
    RuleStats {
        /// Reset all counters to zero after capturing the snapshot when `true`.
        reset: bool,
    },
    /// Report active `.sgmodule` and ephemeral `rule temp` overlays relative to base `.conf`.
    ConfigDiff,
    /// Restore `<active>.conf.prev` backup onto `<active>.conf` and hot-reload.
    RollbackProfile,
    /// Search or list recent entries in the live Fake-IP LRU pool.
    QueryFakeIp {
        /// Optional exact Fake-IP or case-insensitive domain substring filter.
        query: Option<String>,
        /// Maximum entries to return (default `100`).
        limit: usize,
    },
    /// Clear ephemeral DNS / Fake-IP pool mappings without disrupting listeners.
    FlushDns,
    /// Run a phase-timed HTTP/1.1 `HEAD` or `GET` probe through an explicit or rule-matched policy.
    HttpProbe {
        /// Target `https://` URL (or loopback `http://` in test mode).
        url: String,
        /// Optional explicit policy or group name; evaluates `[Rule]` when `None`.
        policy: Option<String>,
        /// Optional HTTP method (`"HEAD"` default or `"GET"`).
        method: Option<String>,
    },
    /// Trace two-phase rule matching and outbound chain selection without sending network traffic.
    DryRunRule {
        /// Destination domain or IP literal.
        host: String,
        /// Destination TCP/UDP port.
        port: u16,
        /// Transport protocol.
        protocol: TransportProtocol,
        /// Optional simulated originating process name.
        process_name: Option<String>,
        /// Optional simulated inbound listener port.
        inbound_port: Option<u16>,
    },
    /// Run a side-by-side Fake-IP, Tier-1 DoQ, and Tier-2 proxied DNS diagnostic probe.
    ProbeDns {
        /// Domain name to query.
        domain: String,
        /// DNS record type (`"A"`, `"AAAA"`, `"HTTPS"`, etc.).
        record_type: String,
    },
    /// Query secret-redacted daemon logs filtered by level, subsystem, cursor, and limit.
    QueryLogs {
        /// Optional minimum severity string (`"error"`, `"warn"`, `"info"`, `"debug"`, `"trace"`).
        min_level: Option<String>,
        /// Optional subsystem prefix filter.
        subsystem: Option<String>,
        /// Optional exclusive sequence cursor for incremental tailing.
        after_seq: Option<u64>,
        /// Maximum entries to return (`0` returns all matching entries).
        limit: usize,
    },
    /// Export a secret-redacted diagnostics bundle for troubleshooting.
    ExportDiagnosticsBundle,
    /// Retrieve machine-local daemon settings (profile folder, auto-reload, runtime log level,
    /// and GeoIP database status).
    GetDaemonSettings,
    /// Update machine-local daemon settings without mutating `.conf` profile files.
    UpdateDaemonSettings(DaemonSettingsPatch),
    /// Create a new minimal `.conf` profile from the built-in default template.
    CreateProfile {
        /// New profile display name (filename stem without `.conf`).
        name: String,
    },
    /// Delete a non-active `.conf` profile from the active profile directory.
    DeleteProfile {
        /// Profile display name to remove.
        name: String,
    },
    /// Download, validate/import, and save a remote `.conf` profile over HTTP(S).
    InstallProfileFromUrl {
        /// Remote profile URL.
        url: String,
        /// Optional explicit profile name (derived from URL filename when omitted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Switch to the newly installed profile immediately when `true`.
        #[serde(default)]
        activate: bool,
    },
    /// Look up GeoIP Country, ASN, and AS organization for an IPv4 or IPv6 literal (`V009`).
    LookupGeoIp {
        /// IPv4 or IPv6 address literal.
        ip: String,
    },
    /// Add (`avoided = true`) or remove (`avoided = false`) a policy in the runtime ephemeral
    /// `policy-avoid` set across all `smart` groups without mutating `.conf` on disk (`V009`).
    SetPolicyAvoided {
        /// Target leaf policy name.
        policy: String,
        /// `true` to deprioritize, `false` to restore normal ranking.
        avoided: bool,
    },
    /// Clear all active runtime `policy-avoid` entries (`V009`).
    ClearAvoidedPolicies,
    /// List all currently avoided policy names sorted lexicographically (`V009`).
    ListAvoidedPolicies,
    /// Return recent `smart` group site-selection decisions ordered newest-first (`V009`).
    ListSmartDecisions {
        /// Optional exact `smart` group filter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<String>,
        /// Maximum entries to return (`0` defaults to `100`).
        #[serde(default)]
        limit: usize,
    },
    /// Run a low-volume (`< 3 KiB`) active policy diagnostic combining external egress IP trace,
    /// GeoIP/ASN lookup, and RFC 5389/5780 STUN UDP NAT classification (`V009`).
    DiagnosePolicy {
        /// Target policy or group name.
        policy: String,
        /// Optional trace URL override (`http://127.0.0.1:...` supported for deterministic tests).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_url: Option<String>,
        /// Optional primary STUN `host:port` override (defaults to `stun.cloudflare.com:3478`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stun_server: Option<String>,
    },
    /// Start a bounded zero-MITM `DLT_RAW` (linktype `101`) `.pcap` packet capture on `utun`
    /// (`V009`).
    StartPcapCapture {
        /// Maximum capture file bytes (clamped to `<= 32 MiB`, default `8 MiB`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        /// Maximum packets captured (clamped to `<= 100_000`, default `10_000`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_packets: Option<u64>,
        /// Automatic stop timeout in seconds (clamped to `1..=300`, default `60`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_secs: Option<u32>,
    },
    /// Stop an active `utun` `.pcap` packet capture session immediately (`V009`).
    StopPcapCapture,
    /// Query current or most recent `utun` `.pcap` capture session status (`V009`).
    GetPcapStatus,
    /// Query daemon physical memory footprint (`phys_footprint`, RSS) and internal table counts
    /// (`V009`).
    GetEnginePerformance,
    /// Query persistent Surge-style traffic statistics for `period` (`V010`).
    GetTrafficStats {
        /// Reporting window (`today`, `this_month`, or `last_month`).
        #[serde(default)]
        period: TrafficStatPeriod,
    },
    /// Zero all persistent traffic statistics immediately and return the fresh empty report
    /// (`V010`).
    ResetTrafficStats,
}

/// Tagged RPC response enum paired with [`ControlRequest`] (V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum ControlResponse {
    /// Generic acknowledgement with no payload.
    Ok,
    /// Response to [`ControlRequest::Ping`].
    Pong {
        /// Running daemon version.
        daemon_version: String,
    },
    /// Response to [`ControlRequest::GetOverview`].
    Overview(OverviewSnapshot),
    /// Response to [`ControlRequest::SetOutboundMode`].
    OutboundModeUpdated {
        /// Active outbound routing mode after the update.
        mode: OutboundMode,
        /// Active target policy name for `global` mode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        global_policy: Option<String>,
    },
    /// Response to [`ControlRequest::ListPolicies`].
    Policies(PoliciesSnapshot),
    /// Response to [`ControlRequest::TestPolicyLatency`] or [`ControlRequest::TestGroupLatency`].
    LatencyResults(Vec<LatencyProbeResult>),
    /// Response to [`ControlRequest::ListConnections`].
    Connections(Vec<ConnectionSnapshot>),
    /// Response to [`ControlRequest::KillConnection`] or [`ControlRequest::DrainPolicy`].
    Killed {
        /// Number of active flows signaled for termination.
        count: usize,
    },
    /// Response to [`ControlRequest::ListProfiles`].
    Profiles(Vec<ProfileInfo>),
    /// Response to [`ControlRequest::GetRawProfile`].
    RawProfile {
        /// Active profile name.
        name: String,
        /// Raw `.conf` file content.
        content: String,
    },
    /// Response to [`ControlRequest::GetCompiledProfile`], [`ControlRequest::SaveRawProfile`],
    /// [`ControlRequest::ApplyConfigMutations`], [`ControlRequest::ReloadProfile`], or
    /// [`ControlRequest::SwitchProfile`].
    CompiledProfile(ProfileView),
    /// Response to [`ControlRequest::GetTelegramLinks`].
    TelegramLinks(TelegramLinksResponse),
    /// Response to [`ControlRequest::PreviewSurgeImport`].
    SurgeImportPreview(SurgeImportPreview),
    /// Response to [`ControlRequest::ApplySurgeImport`].
    SurgeImportApplied {
        /// Saved profile name.
        profile_name: String,
        /// Migration report and warnings.
        report: ImportReport,
    },
    /// Response to [`ControlRequest::SanitizeProfile`] (`V011`).
    ProfileSanitized {
        /// Cleaned profile name.
        profile_name: String,
        /// Summary of stripped Surge sections, keys, proxies, groups, members, and rules.
        summary: SanitizeSummary,
    },
    /// Response to [`ControlRequest::ListDetachedConfigs`] or
    /// [`ControlRequest::DeleteDetachedConfig`] (`V011`).
    DetachedConfigs(Vec<DetachedConfigInfo>),
    /// Response to [`ControlRequest::GetDetachedConfig`] (`V011`).
    DetachedConfig {
        /// Detached filename ending in `.dconf`.
        filename: String,
        /// Raw `.dconf` file content.
        content: String,
    },
    /// Response to [`ControlRequest::ListExternalResources`] or
    /// [`ControlRequest::RefreshExternalResources`].
    ExternalResources(Vec<ExternalResourceStatus>),
    /// Response to [`ControlRequest::ListModules`].
    Modules {
        /// Ordered list of installed runtime `.sgmodule` overlays.
        modules: Vec<ModuleView>,
    },
    /// Response to [`ControlRequest::InstallModule`] or [`ControlRequest::SaveModuleContent`].
    ModuleInstalled {
        /// Installed or updated module summary.
        module: ModuleView,
    },
    /// Response to [`ControlRequest::GetModuleContent`] (`V011`).
    ModuleContent {
        /// Stable module identifier.
        id: String,
        /// Raw `.sgmodule` file text.
        content: String,
    },
    /// Response to [`ControlRequest::ListTempRules`], [`ControlRequest::AddTempRule`],
    /// [`ControlRequest::RemoveTempRule`], or [`ControlRequest::ClearTempRules`].
    TempRules {
        /// Active ephemeral in-memory rule lines in evaluation order.
        rules: Vec<String>,
    },
    /// Response to [`ControlRequest::ExplainRule`].
    RuleExplain(RuleExplainReport),
    /// Response to [`ControlRequest::RuleStats`].
    RuleStats {
        /// Per-rule cumulative match statistics.
        stats: Vec<RuleHitStatView>,
    },
    /// Response to [`ControlRequest::ConfigDiff`].
    ConfigDiff(ConfigDiffReport),
    /// Response to [`ControlRequest::QueryFakeIp`].
    FakeIpEntries {
        /// Matching Fake-IP pool entries ordered most-recent first.
        entries: Vec<FakeIpEntry>,
    },
    /// Response to [`ControlRequest::FlushDns`].
    DnsFlushed {
        /// Count of evicted Fake-IP mappings.
        cleared_fake_ip_entries: usize,
    },
    /// Response to [`ControlRequest::HttpProbe`].
    HttpProbe(HttpProbeReport),
    /// Response to [`ControlRequest::DryRunRule`].
    DryRunRule(DryRunRuleResult),
    /// Response to [`ControlRequest::ProbeDns`].
    DnsProbe(DnsProbeResult),
    /// Response to [`ControlRequest::QueryLogs`].
    Logs(Vec<LogEntry>),
    /// Response to [`ControlRequest::ExportDiagnosticsBundle`].
    DiagnosticsBundle(DiagnosticsBundle),
    /// Response to [`ControlRequest::Doctor`].
    Doctor(Box<DoctorReport>),
    /// Response to [`ControlRequest::GetDaemonSettings`] or
    /// [`ControlRequest::UpdateDaemonSettings`].
    DaemonSettings(DaemonSettingsView),
    /// Response to [`ControlRequest::LookupGeoIp`] (`V009`).
    GeoIpLookup(GeoIpLookupView),
    /// Response to [`ControlRequest::SetPolicyAvoided`], [`ControlRequest::ClearAvoidedPolicies`],
    /// or [`ControlRequest::ListAvoidedPolicies`] (`V009`).
    AvoidedPolicies {
        /// Sorted list of currently avoided policy names.
        policies: Vec<String>,
    },
    /// Response to [`ControlRequest::ListSmartDecisions`] (`V009`).
    SmartDecisions {
        /// Recent `smart` group site-selection audit entries (newest first).
        entries: Vec<SmartDecisionEntry>,
    },
    /// Response to [`ControlRequest::DiagnosePolicy`] (`V009`).
    PolicyDiagnostics(PolicyDiagnosticsReport),
    /// Response to [`ControlRequest::StartPcapCapture`], [`ControlRequest::StopPcapCapture`], or
    /// [`ControlRequest::GetPcapStatus`] (`V009`).
    PcapStatus(PcapCaptureStatus),
    /// Response to [`ControlRequest::GetEnginePerformance`] (`V009`).
    EnginePerformance(EnginePerformanceReport),
    /// Response to [`ControlRequest::GetTrafficStats`] or [`ControlRequest::ResetTrafficStats`]
    /// (`V010`).
    TrafficStats(TrafficStatsReport),
    /// Structured error response.
    Error {
        /// Machine-readable error category.
        code: ControlErrorCode,
        /// Human-readable error message.
        message: String,
    },
}

fn format_target_host(host: &velum_core_types::TargetHost) -> String {
    match host {
        velum_core_types::TargetHost::Ip(ip) => ip.to_string(),
        velum_core_types::TargetHost::Domain(domain) => domain.to_string(),
    }
}
