//! Typed semantic profile model extracted from a [`crate::ProfileDocument`] CST, with secret
//! redaction in `Debug` output and serde round-trip helpers (V001).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use velum_core_types::TargetHost;
use zeroize::Zeroizing;

use crate::error::ProfileWarning;
use crate::mtproto::MtProtoSecret;

/// Default latency probe timeout in seconds when `test-timeout` is omitted.
pub const DEFAULT_TEST_TIMEOUT_SECS: u64 = 5;

/// Sentinel `cst_index` (`u32::MAX`) assigned to runtime `.sgmodule` overlay rules so they never
/// collide with editable `default.conf` CST rule slots and decode safely into 64-bit Swift `Int`
/// (`V003`).
pub const MODULE_OVERLAY_CST_INDEX: usize = 0xFFFF_FFFF;

/// Compiled semantic representation of a Velum Surge-grammar profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VelumProfile {
    /// Parsed `[General]` section settings.
    pub general: GeneralConfig,
    /// Ordered supported proxy definitions from `[Proxy]`.
    pub proxies: Vec<NamedProxy>,
    /// Ordered supported proxy groups (`select` and `smart`) from `[Proxy Group]`.
    pub proxy_groups: Vec<ProxyGroupConfig>,
    /// Ordered static host mappings from `[Host]`.
    pub hosts: Vec<HostEntry>,
    /// Ordered rule lines (both active and `#!velum-disabled `) from `[Rule]`.
    pub rules: Vec<ParsedRuleLine>,
    /// Total number of rule slots in `[Rule]` inside the CST (including inert unsupported rules).
    #[serde(default)]
    pub total_cst_rules: usize,
    /// Non-fatal diagnostics collected while compiling the profile.
    pub warnings: Vec<ProfileWarning>,
}

impl VelumProfile {
    /// Looks up a compiled proxy definition by exact name.
    #[must_use]
    pub fn proxy(&self, name: &str) -> Option<&NamedProxy> {
        self.proxies.iter().find(|p| p.name == name)
    }

    /// Looks up a compiled proxy group by exact name.
    #[must_use]
    pub fn proxy_group(&self, name: &str) -> Option<&ProxyGroupConfig> {
        self.proxy_groups.iter().find(|g| g.name == name)
    }
}

/// Returns the `underlying-proxy` name configured on `cfg`, if any.
#[must_use]
pub fn proxy_underlying_name(cfg: &ProxyConfig) -> Option<&str> {
    match cfg {
        ProxyConfig::BuiltIn(_) => None,
        ProxyConfig::Bauta(b) => b.underlying_proxy.as_deref(),
        ProxyConfig::Masque(m) => m.underlying_proxy.as_deref(),
        ProxyConfig::Shadowsocks(s) => s.underlying_proxy.as_deref(),
    }
}

/// Expands a `[Proxy Group]`'s inline static members, folding in `include-all-proxies` entries
/// filtered by `policy_regex_filter` while omitting built-in aliases and any proxy that chains
/// directly over `group.name`.
#[must_use]
pub fn expand_inline_group_members(
    group: &ProxyGroupConfig,
    proxies: &[NamedProxy],
) -> Vec<String> {
    let mut members = group.members.clone();
    if group.include_all_proxies {
        let mut seen: HashSet<&str> = group.members.iter().map(String::as_str).collect();
        let regex_filter = group
            .policy_regex_filter
            .as_deref()
            .filter(|pat| !pat.trim().is_empty());
        for proxy in proxies {
            if matches!(proxy.config, ProxyConfig::BuiltIn(_)) {
                continue;
            }
            if proxy_underlying_name(&proxy.config) == Some(group.name.as_str()) {
                continue;
            }
            if let Some(pat) = regex_filter
                && !matches_policy_filter(&proxy.name, pat)
            {
                continue;
            }
            if seen.insert(proxy.name.as_str()) {
                members.push(proxy.name.clone());
            }
        }
    }
    members
}

/// Computes the effective `smart` priority multiplier for `member_name` from `policy-priority`
/// `(pattern, multiplier)` rules, multiplying all matching factors and clamping to `[0.05, 20.0]`.
#[must_use]
pub fn compute_policy_priority_multiplier(member_name: &str, rules: &[(String, f64)]) -> f64 {
    let mut factor = 1.0f64;
    for (pattern, mult) in rules {
        if mult.is_finite()
            && (0.05..=20.0).contains(mult)
            && matches_policy_filter(member_name, pattern)
        {
            factor *= *mult;
        }
    }
    factor.clamp(0.05, 20.0)
}

/// Evaluates a Surge `policy-regex-filter` pattern against `candidate` without an external regex
/// crate, supporting `|` alternation, `^`/`$` anchors, `(?i)` case-insensitive flag, `.`/`.*`/`.+`
/// wildcards, `?` optional atoms, and bounded backtracking.
#[must_use]
pub fn matches_policy_filter(candidate: &str, pattern: &str) -> bool {
    let (case_insensitive, raw_pat) = if let Some(rest) = pattern.strip_prefix("(?i)") {
        (true, rest)
    } else {
        (false, pattern)
    };
    let hay = if case_insensitive {
        candidate.to_ascii_lowercase()
    } else {
        candidate.to_owned()
    };

    for alt in raw_pat.split('|') {
        let alt_norm = if case_insensitive {
            alt.to_ascii_lowercase()
        } else {
            alt.to_owned()
        };
        if match_single_filter_branch(&hay, &alt_norm) {
            return true;
        }
    }
    false
}

fn match_single_filter_branch(hay: &str, pat: &str) -> bool {
    let anchored_start = pat.starts_with('^');
    let anchored_end = pat.ends_with('$') && !pat.ends_with("\\$");
    let inner = pat
        .strip_prefix('^')
        .unwrap_or(pat)
        .strip_suffix('$')
        .filter(|_| anchored_end)
        .unwrap_or_else(|| pat.strip_prefix('^').unwrap_or(pat));

    let tokens = tokenize_filter_regex(inner);
    let hay_chars: Vec<char> = hay.chars().collect();
    let start_positions: std::ops::RangeInclusive<usize> = if anchored_start {
        0..=0
    } else {
        0..=hay_chars.len()
    };

    for start in start_positions {
        let mut budget = 10_000usize;
        if eval_filter_tokens(&hay_chars, start, &tokens, 0, anchored_end, &mut budget) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
enum FilterAtom {
    Any,
    Literal(char),
}

#[derive(Debug, Clone, Copy)]
enum FilterQuant {
    One,
    ZeroOrMore,
    OneOrMore,
    Optional,
}

fn tokenize_filter_regex(pat: &str) -> Vec<(FilterAtom, FilterQuant)> {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let atom = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            FilterAtom::Literal(chars[i])
        } else if chars[i] == '.' {
            FilterAtom::Any
        } else {
            FilterAtom::Literal(chars[i])
        };
        i += 1;
        let quant = if i < chars.len() {
            match chars[i] {
                '*' => {
                    i += 1;
                    FilterQuant::ZeroOrMore
                }
                '+' => {
                    i += 1;
                    FilterQuant::OneOrMore
                }
                '?' => {
                    i += 1;
                    FilterQuant::Optional
                }
                _ => FilterQuant::One,
            }
        } else {
            FilterQuant::One
        };
        out.push((atom, quant));
    }
    out
}

fn filter_atom_matches(atom: FilterAtom, ch: char) -> bool {
    match atom {
        FilterAtom::Any => true,
        FilterAtom::Literal(lit) => lit == ch,
    }
}

fn eval_filter_tokens(
    hay: &[char],
    h_idx: usize,
    tokens: &[(FilterAtom, FilterQuant)],
    t_idx: usize,
    anchored_end: bool,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;

    if t_idx == tokens.len() {
        return !anchored_end || h_idx == hay.len();
    }
    let (atom, quant) = tokens[t_idx];
    match quant {
        FilterQuant::One => {
            h_idx < hay.len()
                && filter_atom_matches(atom, hay[h_idx])
                && eval_filter_tokens(hay, h_idx + 1, tokens, t_idx + 1, anchored_end, budget)
        }
        FilterQuant::Optional => {
            (h_idx < hay.len()
                && filter_atom_matches(atom, hay[h_idx])
                && eval_filter_tokens(hay, h_idx + 1, tokens, t_idx + 1, anchored_end, budget))
                || eval_filter_tokens(hay, h_idx, tokens, t_idx + 1, anchored_end, budget)
        }
        FilterQuant::ZeroOrMore => {
            let mut end = h_idx;
            while end < hay.len() && filter_atom_matches(atom, hay[end]) {
                end += 1;
            }
            for pos in (h_idx..=end).rev() {
                if eval_filter_tokens(hay, pos, tokens, t_idx + 1, anchored_end, budget) {
                    return true;
                }
            }
            false
        }
        FilterQuant::OneOrMore => {
            if h_idx >= hay.len() || !filter_atom_matches(atom, hay[h_idx]) {
                return false;
            }
            let mut end = h_idx + 1;
            while end < hay.len() && filter_atom_matches(atom, hay[end]) {
                end += 1;
            }
            for pos in (h_idx + 1..=end).rev() {
                if eval_filter_tokens(hay, pos, tokens, t_idx + 1, anchored_end, budget) {
                    return true;
                }
            }
            false
        }
    }
}

/// QUIC blocking policy controlled by `[General]` `block-quic` (Surge 6.13.1 parity, V001).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockQuicMode {
    /// Allow QUIC UDP/443 traffic (`always-allow` / `off` / `false`).
    Off,
    /// Defer to each proxy's `block-quic` option (`per-policy`, defaulting to `Adaptive`).
    PerPolicy,
    /// Block QUIC initially on proxied flows and allow if the client does not fall back to TCP
    /// within 1 second (`adaptive`, Surge 6.13.1 default).
    #[default]
    Adaptive,
    /// Block QUIC on all proxied policies while allowing `DIRECT` (`all-proxy` / `on` / `true`).
    On,
    /// Block QUIC across all policies including `DIRECT` (`all` / `always`).
    All,
}

/// Per-proxy QUIC blocking override configured via `[Proxy] ..., block-quic=...` (Surge 6.13.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyBlockQuic {
    /// Adaptive 1-second TCP-fallback detection (`auto` / `adaptive`, default).
    #[default]
    Adaptive,
    /// Always block QUIC through this proxy (`on` / `true` / `all-proxy`).
    On,
    /// Always allow QUIC through this proxy (`off` / `false` / `always-allow`).
    Off,
}

/// Fallback behaviour when a UDP flow matches a policy that does not support UDP.
///
/// Defaults to [`Self::Reject`] and never [`Self::Direct`] so UDP traffic cannot silently leak
/// around a proxy (V001).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UdpUnsupportedBehaviour {
    /// Reject UDP traffic when the selected policy lacks UDP relay support (mandatory default).
    #[default]
    Reject,
    /// Explicitly configured fallback to `DIRECT` egress.
    Direct,
}

/// Typed `[General]` configuration keys (Section 2.4 of the Velum plan, V001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralConfig {
    /// Primary local HTTP proxy listen socket (`http-listen`, first address in CSV).
    pub http_listen: Option<SocketAddr>,
    /// All unique configured local HTTP proxy listen sockets (`http-listen`).
    #[serde(default)]
    pub http_listen_addrs: Vec<SocketAddr>,
    /// Primary local SOCKS5 proxy listen socket (`socks5-listen`, first address in CSV).
    pub socks5_listen: Option<SocketAddr>,
    /// All unique configured local SOCKS5 proxy listen sockets (`socks5-listen`).
    #[serde(default)]
    pub socks5_listen_addrs: Vec<SocketAddr>,
    /// Local Telegram MTProto proxy listen socket (`mtproto-listen`).
    pub mtproto_listen: Option<SocketAddr>,
    /// Validated Telegram MTProto secret (`mtproto-secret`, redacted in `Debug`).
    pub mtproto_secret: Option<MtProtoSecret>,
    /// Optional IPv6 override dedicated to the local Telegram MTProto inbound (`mtproto-ipv6`).
    #[serde(default)]
    pub mtproto_ipv6: Option<bool>,
    /// Allow LAN devices to connect to local inbound listeners (`allow-wifi-access`).
    pub allow_wifi_access: bool,
    /// Enable IPv6 outbound resolution and connectivity (`ipv6`).
    pub ipv6: bool,
    /// Assign IPv6 Fake-IP and routes to the virtual TUN interface (`ipv6-vif`).
    pub ipv6_vif: bool,
    /// Enable fail-closed `pf` `com.velum` lockdown (`vif-lockdown`, defaults to `true`, V001).
    pub vif_lockdown: bool,
    /// Route all system networks through the virtual interface (`include-all-networks`).
    pub include_all_networks: bool,
    /// Route local RFC 1918 / link-local subnets through the virtual interface
    /// (`include-local-networks`).
    pub include_local_networks: bool,
    /// CIDRs excluded from TUN routing (`tun-excluded-routes`).
    pub tun_excluded_routes: Vec<String>,
    /// Hosts or CIDRs bypassing system proxy (`skip-proxy`).
    pub skip_proxy: Vec<String>,
    /// Bypass proxy for single-label hostnames (`exclude-simple-hostnames`).
    pub exclude_simple_hostnames: bool,
    /// Additional DNS server targets hijacked by Enhanced Mode (`hijack-dns`).
    pub hijack_dns: Vec<String>,
    /// Plain-IP bootstrap DNS servers (`dns-server`).
    pub dns_server: Vec<String>,
    /// Tier-1 encrypted DoQ/DoH resolvers for `DIRECT` and bootstrap (`encrypted-dns-server`).
    pub encrypted_dns_server: Vec<String>,
    /// Tier-2 proxied resolvers for non-`no-resolve` IP/GeoIP rule checks (`rule-dns-server`).
    pub rule_dns_server: Vec<String>,
    /// Domain patterns exempt from Fake-IP synthesis (`always-real-ip`).
    pub always_real_ip: Vec<String>,
    /// Load `/etc/hosts` into the local resolver (`read-etc-hosts`).
    pub read_etc_hosts: bool,
    /// Apply `[Host]` entries to proxied targets as well (`use-local-host-item-for-proxy`).
    pub use_local_host_item_for_proxy: bool,
    /// QUIC blocking mode (`block-quic`).
    pub block_quic: BlockQuicMode,
    /// UDP fallback behaviour (`udp-policy-not-supported-behaviour`, defaults to `Reject`, V001).
    pub udp_policy_not_supported_behaviour: UdpUnsupportedBehaviour,
    /// Profile log verbosity (`loglevel`, for example `info`, `warning`, `notify`, `verbose`).
    #[serde(default)]
    pub loglevel: Option<String>,
    /// MaxMind GeoLite2/Country MMDB download URL (`geoip-maxmind-url`).
    pub geoip_maxmind_url: Option<String>,
    /// Connectivity check URL (`internet-test-url`).
    pub internet_test_url: Option<String>,
    /// HTTP latency test URL for proxies (`proxy-test-url`).
    pub proxy_test_url: Option<String>,
    /// UDP latency test target (`proxy-test-udp`).
    pub proxy_test_udp: Option<String>,
    /// Latency test timeout in seconds (`test-timeout`).
    pub test_timeout_secs: u64,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            http_listen: None,
            http_listen_addrs: Vec::new(),
            socks5_listen: None,
            socks5_listen_addrs: Vec::new(),
            mtproto_listen: None,
            mtproto_secret: None,
            mtproto_ipv6: None,
            allow_wifi_access: false,
            ipv6: false,
            ipv6_vif: false,
            vif_lockdown: true,
            include_all_networks: false,
            include_local_networks: false,
            tun_excluded_routes: Vec::new(),
            skip_proxy: Vec::new(),
            exclude_simple_hostnames: false,
            hijack_dns: Vec::new(),
            dns_server: Vec::new(),
            encrypted_dns_server: Vec::new(),
            rule_dns_server: Vec::new(),
            always_real_ip: Vec::new(),
            read_etc_hosts: false,
            use_local_host_item_for_proxy: false,
            block_quic: BlockQuicMode::Adaptive,
            udp_policy_not_supported_behaviour: UdpUnsupportedBehaviour::Reject,
            loglevel: None,
            geoip_maxmind_url: None,
            internet_test_url: None,
            proxy_test_url: None,
            proxy_test_udp: None,
            test_timeout_secs: DEFAULT_TEST_TIMEOUT_SECS,
        }
    }
}

/// Direct OS packet datapath selector for a native `bauta` outbound (`datapath`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BautaDatapath {
    /// Use `volto`'s platform default (`network-framework` on Apple, `socket` elsewhere).
    #[default]
    Auto,
    /// Force Apple `Network.framework` UDP flows (`network-framework`).
    NetworkFramework,
    /// Force plain OS UDP sockets (`socket`).
    Socket,
}

impl BautaDatapath {
    /// Returns the canonical lowercase Surge/bauta option string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::NetworkFramework => "network-framework",
            Self::Socket => "socket",
        }
    }
}

/// IP address family preference for dialing a proxy server (`ip-version`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpVersionPref {
    /// Allow both IPv4 and IPv6 (`dual`).
    #[default]
    Dual,
    /// Restrict dialing to IPv4 (`v4-only`).
    V4Only,
    /// Restrict dialing to IPv6 (`v6-only`).
    V6Only,
    /// Prefer IPv4 while allowing IPv6 fallback (`prefer-v4`).
    PreferV4,
    /// Prefer IPv6 while allowing IPv4 fallback (`prefer-v6`).
    PreferV6,
}

/// Post-quantum ML-DSA signature algorithm restriction for pinned `bauta` and `volto` `masque`
/// servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MlDsaAlgorithm {
    /// ML-DSA-44 (`ml-dsa-44`).
    MlDsa44,
    /// ML-DSA-65 (`ml-dsa-65`).
    MlDsa65,
    /// ML-DSA-87 (`ml-dsa-87`).
    MlDsa87,
}

impl MlDsaAlgorithm {
    /// Returns the canonical lowercase Surge/bauta option string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}

/// Supported Shadowsocks AEAD and Shadowsocks-2022 ciphers (all backed by `aws-lc-rs`, V001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShadowsocksCipher {
    /// Classical AEAD `aes-128-gcm`.
    Aes128Gcm,
    /// Classical AEAD `aes-256-gcm`.
    Aes256Gcm,
    /// Classical AEAD `chacha20-ietf-poly1305`.
    ChaCha20IetfPoly1305,
    /// SS-2022 `2022-blake3-aes-128-gcm`.
    Blake3_2022Aes128Gcm,
    /// SS-2022 `2022-blake3-aes-256-gcm`.
    Blake3_2022Aes256Gcm,
    /// SS-2022 `2022-blake3-chacha20-poly1305`.
    Blake3_2022ChaCha20Poly1305,
}

/// Built-in terminal policy aliases allowed in `[Proxy]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BuiltInPolicy {
    /// Direct physical egress (`direct`).
    Direct,
    /// Reject connection (`reject`).
    Reject,
    /// Reject HTTP requests with a 1x1 transparent GIF (`reject-tinygif`).
    RejectTinygif,
    /// Silently drop packets (`reject-drop`).
    RejectDrop,
}

/// Named proxy entry parsed from `[Proxy]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedProxy {
    /// Policy name on the left-hand side of `=`.
    pub name: String,
    /// 1-based line number in the profile.
    pub line: usize,
    /// Typed proxy configuration.
    pub config: ProxyConfig,
}

/// Supported `[Proxy]` policy configurations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyConfig {
    /// Built-in policy alias (`direct`, `reject`, `reject-tinygif`, `reject-drop`).
    BuiltIn(BuiltInPolicy),
    /// Native in-process `bauta` client policy (`bauta`).
    Bauta(BautaProxyConfig),
    /// Standard or pinned HTTP/3 MASQUE proxy (`masque`).
    Masque(MasqueProxyConfig),
    /// Shadowsocks AEAD or SS-2022 proxy (`ss`).
    Shadowsocks(ShadowsocksProxyConfig),
}

/// Native in-process `bauta` outbound policy configuration (`bauta`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BautaProxyConfig {
    /// Server IP literal or hostname.
    #[serde(with = "serde_target_host")]
    pub host: TargetHost,
    /// Server UDP port.
    pub port: u16,
    /// Optional HTTP Basic auth username.
    pub username: Option<String>,
    /// Optional HTTP Basic auth password (zeroized on drop, redacted in `Debug`).
    #[serde(with = "serde_opt_secret")]
    pub password: Option<Zeroizing<String>>,
    /// TLS SNI hostname.
    pub sni: Option<String>,
    /// Classical SHA-256 leaf certificate pin (`server-cert-fingerprint-sha256`).
    pub server_cert_fingerprint_sha256: Option<String>,
    /// ML-DSA SHA-256 leaf certificate pin (`ml-dsa-cert-fingerprint-sha256`).
    pub ml_dsa_cert_fingerprint_sha256: Option<String>,
    /// Optional ML-DSA algorithm restriction (`ml-dsa-algorithm`).
    pub ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    /// Optional Base64 ECHConfigList (`ech-config`).
    pub ech_config: Option<String>,
    /// Optional 32-byte Base64 obfuscation key (`obfuscation-key`, redacted in `Debug`).
    #[serde(with = "serde_opt_secret")]
    pub obfuscation_key: Option<Zeroizing<String>>,
    /// Enable sliding-window forward error correction (`fec`).
    pub fec: bool,
    /// Optional FEC token-bucket burst cap in MB (`fec-burst-mb`, `1..=16`).
    pub fec_burst_mb: Option<u32>,
    /// Optional FEC token-bucket refill cap in Mbit/s (`fec-rate-mbps`, `1..=32`).
    pub fec_rate_mbps: Option<u32>,
    /// Optional initial RTT estimate in milliseconds (`initial-rtt-ms`, `10..=10000`).
    pub initial_rtt_ms: Option<u64>,
    /// Direct OS packet datapath selection (`datapath`, default `Auto`).
    #[serde(default)]
    pub datapath: BautaDatapath,
    /// IP version preference (`ip-version`).
    pub ip_version: IpVersionPref,
    /// Per-proxy QUIC blocking override (`block-quic = auto | adaptive | on | off`).
    #[serde(default)]
    pub block_quic: ProxyBlockQuic,
    /// Optional explicit egress network interface name (`interface`, for example `en0`).
    #[serde(default)]
    pub interface: Option<String>,
    /// Optional chained upstream policy name (`underlying-proxy`).
    pub underlying_proxy: Option<String>,
}

impl fmt::Debug for BautaProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BautaProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redact_opt(&self.password))
            .field("sni", &self.sni)
            .field(
                "server_cert_fingerprint_sha256",
                &self.server_cert_fingerprint_sha256,
            )
            .field(
                "ml_dsa_cert_fingerprint_sha256",
                &self.ml_dsa_cert_fingerprint_sha256,
            )
            .field("ml_dsa_algorithm", &self.ml_dsa_algorithm)
            .field("ech_config", &self.ech_config)
            .field("obfuscation_key", &redact_opt(&self.obfuscation_key))
            .field("fec", &self.fec)
            .field("fec_burst_mb", &self.fec_burst_mb)
            .field("fec_rate_mbps", &self.fec_rate_mbps)
            .field("initial_rtt_ms", &self.initial_rtt_ms)
            .field("datapath", &self.datapath)
            .field("ip_version", &self.ip_version)
            .field("block_quic", &self.block_quic)
            .field("interface", &self.interface)
            .field("underlying_proxy", &self.underlying_proxy)
            .finish()
    }
}

/// Standard or pinned HTTP/3 MASQUE outbound policy configuration (`masque`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasqueProxyConfig {
    /// Server IP literal or hostname.
    #[serde(with = "serde_target_host")]
    pub host: TargetHost,
    /// Server UDP port.
    pub port: u16,
    /// Optional HTTP Basic auth username.
    pub username: Option<String>,
    /// Optional HTTP Basic auth password (zeroized on drop, redacted in `Debug`).
    #[serde(with = "serde_opt_secret")]
    pub password: Option<Zeroizing<String>>,
    /// TLS SNI hostname.
    pub sni: Option<String>,
    /// Classical SHA-256 leaf certificate pin (`server-cert-fingerprint-sha256`).
    pub server_cert_fingerprint_sha256: Option<String>,
    /// ML-DSA SHA-256 leaf certificate pin (`ml-dsa-cert-fingerprint-sha256`).
    pub ml_dsa_cert_fingerprint_sha256: Option<String>,
    /// Optional ML-DSA algorithm restriction (`ml-dsa-algorithm`).
    pub ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    /// Optional Base64 ECHConfigList (`ech-config`).
    #[serde(default)]
    pub ech_config: Option<String>,
    /// Direct OS packet datapath selection (`datapath`, default `Auto`).
    #[serde(default)]
    pub datapath: BautaDatapath,
    /// IP version preference (`ip-version`).
    pub ip_version: IpVersionPref,
    /// Per-proxy QUIC blocking override (`block-quic = auto | adaptive | on | off`).
    #[serde(default)]
    pub block_quic: ProxyBlockQuic,
    /// Optional explicit egress network interface name (`interface`, for example `en0`).
    #[serde(default)]
    pub interface: Option<String>,
    /// Optional chained upstream policy name (`underlying-proxy`).
    pub underlying_proxy: Option<String>,
}

impl fmt::Debug for MasqueProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redact_opt(&self.password))
            .field("sni", &self.sni)
            .field(
                "server_cert_fingerprint_sha256",
                &self.server_cert_fingerprint_sha256,
            )
            .field(
                "ml_dsa_cert_fingerprint_sha256",
                &self.ml_dsa_cert_fingerprint_sha256,
            )
            .field("ml_dsa_algorithm", &self.ml_dsa_algorithm)
            .field("ech_config", &self.ech_config)
            .field("datapath", &self.datapath)
            .field("ip_version", &self.ip_version)
            .field("block_quic", &self.block_quic)
            .field("interface", &self.interface)
            .field("underlying_proxy", &self.underlying_proxy)
            .finish()
    }
}

/// Shadowsocks AEAD or SS-2022 outbound policy configuration (`ss`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksProxyConfig {
    /// Server IP literal or hostname.
    #[serde(with = "serde_target_host")]
    pub host: TargetHost,
    /// Server TCP/UDP port.
    pub port: u16,
    /// Selected AEAD or SS-2022 cipher (`encrypt-method`).
    pub cipher: ShadowsocksCipher,
    /// Pre-shared key or password (zeroized on drop, redacted in `Debug`).
    #[serde(with = "serde_secret")]
    pub password: Zeroizing<String>,
    /// Whether Shadowsocks UDP relay is enabled (`udp-relay`).
    pub udp_relay: bool,
    /// Optional SS-2022 Extensible Identity Header keys (`eih`, redacted in `Debug`).
    #[serde(with = "serde_vec_secret")]
    pub eih: Vec<Zeroizing<String>>,
    /// IP version preference (`ip-version`).
    pub ip_version: IpVersionPref,
    /// Per-proxy QUIC blocking override (`block-quic = auto | adaptive | on | off`).
    #[serde(default)]
    pub block_quic: ProxyBlockQuic,
    /// Optional explicit egress network interface name (`interface`, for example `en0`).
    #[serde(default)]
    pub interface: Option<String>,
    /// Optional chained upstream policy name (`underlying-proxy`).
    pub underlying_proxy: Option<String>,
}

impl fmt::Debug for ShadowsocksProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("cipher", &self.cipher)
            .field("password", &"[REDACTED]")
            .field("udp_relay", &self.udp_relay)
            .field("eih", &format_args!("[REDACTED; len={}]", self.eih.len()))
            .field("ip_version", &self.ip_version)
            .field("block_quic", &self.block_quic)
            .field("interface", &self.interface)
            .field("underlying_proxy", &self.underlying_proxy)
            .finish()
    }
}

/// Supported `[Proxy Group]` selection strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyGroupKind {
    /// User-selected policy group (`select`).
    Select,
    /// Automatic EWMA scoring and failover group (`smart`).
    Smart,
}

/// Compiled `[Proxy Group]` definition (redacting `policy_paths` URLs in `Debug` because
/// subscription URLs commonly carry provider authentication tokens).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyGroupConfig {
    /// Group name on the left-hand side of `=`.
    pub name: String,
    /// 1-based line number in the profile.
    pub line: usize,
    /// Strategy (`Select` or `Smart`).
    pub kind: ProxyGroupKind,
    /// Static member policy names in declaration order.
    pub members: Vec<String>,
    /// External subscription URLs (`policy-path`, redacted in `Debug`).
    pub policy_paths: Vec<String>,
    /// Optional regex filter applied to imported policies (`policy-regex-filter`).
    pub policy_regex_filter: Option<String>,
    /// Optional `smart` scoring multipliers (`policy-priority="pat1:0.8;pat2:1.2"`).
    #[serde(default)]
    pub policy_priorities: Vec<(String, f64)>,
    /// Other proxy group names whose members are included (`include-other-group`).
    pub include_other_groups: Vec<String>,
    /// Include all defined `[Proxy]` entries matching `policy_regex_filter`
    /// (`include-all-proxies`).
    #[serde(default)]
    pub include_all_proxies: bool,
    /// Whether the group is hidden from the primary quick menu (`hidden`).
    pub hidden: bool,
    /// Optional latency probe URL (`url`).
    pub test_url: Option<String>,
    /// Optional probe interval in seconds (`interval`).
    pub interval_secs: Option<u64>,
    /// Optional subscription refresh interval in seconds (`update-interval`).
    #[serde(default)]
    pub update_interval_secs: Option<u64>,
    /// Optional latency switching tolerance in milliseconds (`tolerance`).
    pub tolerance_ms: Option<u64>,
}

impl fmt::Debug for ProxyGroupConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_paths: Vec<String> = self
            .policy_paths
            .iter()
            .map(|url| format!("[REDACTED_URL; len={}]", url.len()))
            .collect();
        f.debug_struct("ProxyGroupConfig")
            .field("name", &self.name)
            .field("line", &self.line)
            .field("kind", &self.kind)
            .field("members", &self.members)
            .field("policy_paths", &redacted_paths)
            .field("policy_regex_filter", &self.policy_regex_filter)
            .field("policy_priorities", &self.policy_priorities)
            .field("include_other_groups", &self.include_other_groups)
            .field("include_all_proxies", &self.include_all_proxies)
            .field("hidden", &self.hidden)
            .field("test_url", &self.test_url)
            .field("interval_secs", &self.interval_secs)
            .field("update_interval_secs", &self.update_interval_secs)
            .field("tolerance_ms", &self.tolerance_ms)
            .finish()
    }
}

/// Right-hand-side target of a `[Host]` mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostValue {
    /// One or more static IPv4/IPv6 addresses.
    Ips(Vec<IpAddr>),
    /// Custom upstream DNS server (`server:<addr>`).
    DnsServer(String),
    /// System resolver delegation (`server:system`).
    System,
    /// Hostname alias or CNAME target.
    Alias(String),
}

/// Static host override parsed from `[Host]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    /// Domain name or wildcard pattern (for example `*.example.com`).
    pub host: String,
    /// 1-based line number in the profile.
    pub line: usize,
    /// Parsed target value.
    pub value: HostValue,
}

/// Supported leaf matcher kinds in `[Rule]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleKind {
    /// Exact domain match (`DOMAIN`).
    Domain,
    /// Domain suffix match (`DOMAIN-SUFFIX`).
    DomainSuffix,
    /// Domain substring match (`DOMAIN-KEYWORD`).
    DomainKeyword,
    /// Domain glob wildcard match (`DOMAIN-WILDCARD`).
    DomainWildcard,
    /// External domain list (`DOMAIN-SET`).
    DomainSet,
    /// External Surge rule set (`RULE-SET`).
    RuleSet,
    /// IPv4 or IPv6 CIDR prefix (`IP-CIDR`).
    IpCidr,
    /// IPv6 CIDR prefix (`IP-CIDR6`).
    IpCidr6,
    /// MaxMind GeoIP country code (`GEOIP`).
    GeoIp,
    /// Autonomous System Number (`IP-ASN`).
    IpAsn,
    /// Destination TCP/UDP port or range (`DEST-PORT`).
    DestPort,
    /// Source client IP or CIDR (`SRC-IP`).
    SrcIp,
    /// Inbound listener port (`IN-PORT`).
    InPort,
    /// Transport or application protocol (`PROTOCOL`).
    Protocol,
    /// Originating local process name (`PROCESS-NAME`).
    ProcessName,
    /// Catch-all fallback rule (`FINAL`).
    Final,
}

/// Optional flags attached to a rule or nested leaf predicate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleOptions {
    /// Do not resolve domains before checking IP/GeoIP/ASN matchers (`no-resolve`).
    pub no_resolve: bool,
    /// Evaluate domain reject rule at DNS query time (`pre-matching`).
    pub pre_matching: bool,
    /// Trigger `FINAL` immediately when DNS lookup fails (`dns-failed`).
    pub dns_failed: bool,
}

/// Recursive rule expression supporting leaf matchers and nested `AND`/`OR`/`NOT` logic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleExpr {
    /// Single leaf matcher (`DOMAIN`, `IP-CIDR`, `GEOIP`, `FINAL`, etc.).
    Leaf {
        /// Matcher kind.
        kind: RuleKind,
        /// Matcher argument (`None` only for `FINAL`).
        pattern: Option<String>,
        /// Predicate-local options (such as `no-resolve` inside a nested logical clause).
        options: RuleOptions,
    },
    /// Conjunction requiring all child expressions to match (`AND`).
    And(Vec<RuleExpr>),
    /// Disjunction requiring at least one child expression to match (`OR`).
    Or(Vec<RuleExpr>),
    /// Negation of a single child expression (`NOT`).
    Not(Box<RuleExpr>),
}

/// Compiled rule entry from `[Rule]`, preserving line number and `#!velum-disabled ` state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRuleLine {
    /// 1-based line number in the profile (or owning `.sgmodule`).
    pub line: usize,
    /// 0-based index of this rule inside `ProfileDocument` `[Rule]` CST slots, or
    /// [`MODULE_OVERLAY_CST_INDEX`] for runtime `.sgmodule` overlay rules (`V003`).
    #[serde(default)]
    pub cst_index: usize,
    /// Owning runtime `.sgmodule` identifier when spliced by `compile_with_modules` (`None` for
    /// base profile rules, `V003`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
    /// `true` when active, `false` when prefixed with `#!velum-disabled `.
    pub enabled: bool,
    /// Parsed leaf or logical matcher expression.
    pub expr: RuleExpr,
    /// Target policy or proxy group name.
    pub policy: String,
    /// Top-level rule options (`no-resolve`, `pre-matching`, `dns-failed`).
    pub options: RuleOptions,
}

fn redact_opt(value: &Option<Zeroizing<String>>) -> &'static str {
    if value.is_some() {
        "Some([REDACTED])"
    } else {
        "None"
    }
}

mod serde_target_host {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        host: &TargetHost,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match host {
            TargetHost::Ip(ip) => serializer.serialize_str(&ip.to_string()),
            TargetHost::Domain(domain) => serializer.serialize_str(domain),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<TargetHost, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if let Ok(ip) = raw.parse::<IpAddr>() {
            Ok(TargetHost::from_ip(ip))
        } else {
            Ok(TargetHost::from_domain(raw))
        }
    }
}

mod serde_secret {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        secret: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(secret.as_str())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        Ok(Zeroizing::new(String::deserialize(deserializer)?))
    }
}

mod serde_opt_secret {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        secret: &Option<Zeroizing<String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match secret {
            Some(s) => serializer.serialize_some(s.as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        Ok(opt.map(Zeroizing::new))
    }
}

mod serde_vec_secret {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        secrets: &[Zeroizing<String>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(secrets.len()))?;
        for item in secrets {
            seq.serialize_element(item.as_str())?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Zeroizing<String>>, D::Error> {
        let items = Vec::<String>::deserialize(deserializer)?;
        Ok(items.into_iter().map(Zeroizing::new).collect())
    }
}
