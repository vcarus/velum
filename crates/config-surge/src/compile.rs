//! Semantic profile compiler turning a [`ProfileDocument`] CST into a typed [`VelumProfile`]
//! (V001).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use velum_core_types::TargetHost;
use zeroize::Zeroizing;

use crate::cst::{
    ProfileDocument, Section, VELUM_DISABLED_PREFIX, is_blank_or_comment, is_rule_entry_line,
    split_csv_respecting_quotes_and_parens, split_inline_comment, split_key_value_line,
    unquote_value,
};
use crate::error::{ConfigError, ProfileWarning, WarningCode};
use crate::model::{
    BautaDatapath, BautaProxyConfig, BlockQuicMode, BuiltInPolicy, GeneralConfig, HostEntry,
    HostValue, IpVersionPref, MasqueProxyConfig, MlDsaAlgorithm, NamedProxy, ParsedRuleLine,
    ProxyBlockQuic, ProxyConfig, ProxyGroupConfig, ProxyGroupKind, RuleExpr, RuleKind, RuleOptions,
    ShadowsocksCipher, ShadowsocksProxyConfig, UdpUnsupportedBehaviour, VelumProfile,
};
use crate::mtproto::MtProtoSecret;

/// Maximum nesting depth allowed for logical `AND`/`OR`/`NOT` rules to prevent stack overflow on
/// pathological profiles.
const MAX_RULE_NESTING_DEPTH: usize = 32;

/// Known v1-ignored `[General]` keys from Section 2.4 of the Velum plan that emit a warning
/// instead of a compile error.
const IGNORED_GENERAL_KEYS: &[&str] = &[
    "http-api",
    "http-api-tls",
    "http-api-web-dashboard",
    "http-api-mcp",
    "wifi-assist",
    "all-hybrid",
    "udp-priority",
    "allow-hotspot-access",
    "force-http-engine-hosts",
    "show-error-page-for-reject",
];

impl ProfileDocument {
    /// Compiles this CST into a validated [`VelumProfile`], collecting non-fatal warnings for
    /// unsupported sections, proxy types, rule types, and v1-ignored `[General]` keys.
    pub fn compile(&self) -> Result<VelumProfile, ConfigError> {
        let mut general = GeneralConfig::default();
        let mut proxies = Vec::new();
        let mut proxy_names = HashSet::new();
        let mut skipped_proxy_names = HashSet::new();
        let mut proxy_groups = Vec::new();
        let mut group_names = HashSet::new();
        let mut skipped_group_names = HashSet::new();
        let mut hosts = Vec::new();
        let mut rules = Vec::new();
        let mut total_cst_rules = 0usize;
        let mut warnings = Vec::new();

        // Track 1-based physical line numbers across preamble and every section.
        let mut line_no = self.preamble.len();

        for section in &self.sections {
            line_no += 1;
            let header_line = line_no;

            if section.name.eq_ignore_ascii_case("General") {
                compile_general_section(section, header_line, &mut general, &mut warnings)?;
            } else if section.name.eq_ignore_ascii_case("Proxy") {
                compile_proxy_section(
                    section,
                    header_line,
                    &mut proxies,
                    &mut proxy_names,
                    &mut skipped_proxy_names,
                    &mut warnings,
                )?;
            } else if section.name.eq_ignore_ascii_case("Proxy Group") {
                compile_proxy_group_section(
                    section,
                    header_line,
                    &mut proxy_groups,
                    &mut group_names,
                    &skipped_proxy_names,
                    &mut skipped_group_names,
                    &mut warnings,
                )?;
            } else if section.name.eq_ignore_ascii_case("Host") {
                compile_host_section(section, header_line, &mut hosts)?;
            } else if section.name.eq_ignore_ascii_case("Rule") {
                compile_rule_section(
                    section,
                    header_line,
                    &mut total_cst_rules,
                    &mut rules,
                    &mut warnings,
                )?;
            } else {
                warnings.push(ProfileWarning::new(
                    Some(header_line),
                    Some(section.name.clone()),
                    WarningCode::UnsupportedSection,
                    format!(
                        "unsupported Surge section '[{}]' preserved inertly in CST and skipped",
                        section.name
                    ),
                ));
            }

            line_no += section.lines.len();
        }

        // Omit references to inertly skipped proxies or proxy groups (for example unsupported
        // `snell`, `external`, `obfs` Shadowsocks, or `url-test`/`fallback` groups), falling back
        // fail-closed to REJECT if a group empties without `policy-path` or `include-all-proxies`.
        for group in &mut proxy_groups {
            let g_name = group.name.clone();
            let g_line = group.line;
            group.members.retain(|member| {
                if skipped_proxy_names.contains(member.as_str())
                    || skipped_group_names.contains(member.as_str())
                {
                    warnings.push(ProfileWarning::new(
                        Some(g_line),
                        Some("Proxy Group".to_owned()),
                        WarningCode::UnsupportedProxyGroupType,
                        format!(
                            "omitting inert unsupported member '{member}' from proxy group '{g_name}'"
                        ),
                    ));
                    return false;
                }
                true
            });
            group.include_other_groups.retain(|inc| {
                if skipped_group_names.contains(inc.as_str()) {
                    warnings.push(ProfileWarning::new(
                        Some(g_line),
                        Some("Proxy Group".to_owned()),
                        WarningCode::UnsupportedProxyGroupType,
                        format!(
                            "omitting inert unsupported include-other-group '{inc}' from proxy group '{g_name}'"
                        ),
                    ));
                    return false;
                }
                true
            });
            if group.members.is_empty()
                && group.include_other_groups.is_empty()
                && group.policy_paths.is_empty()
                && !group.include_all_proxies
            {
                group.members.push("REJECT".to_owned());
            }
        }

        if general.mtproto_listen.is_some() != general.mtproto_secret.is_some() {
            warnings.push(ProfileWarning::new(
                None,
                Some("General".to_owned()),
                WarningCode::IncompleteMtProtoConfig,
                "both mtproto-listen and mtproto-secret are required to enable the local MTProto inbound",
            ));
        }

        Ok(VelumProfile {
            general,
            proxies,
            proxy_groups,
            hosts,
            rules,
            total_cst_rules,
            warnings,
        })
    }
}

fn compile_general_section(
    section: &Section,
    header_line: usize,
    general: &mut GeneralConfig,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<(), ConfigError> {
    let mut ipv6_vif_setting: Option<Ipv6VifSetting> = None;

    for (offset, raw) in section.lines.iter().enumerate() {
        let line_no = header_line + offset + 1;
        if is_blank_or_comment(&raw.text) {
            continue;
        }
        let kv = split_key_value_line(&raw.text)
            .ok_or_else(|| ConfigError::at(line_no, "General", "expected 'key = value' line"))?;
        let key_lower = kv.key.to_ascii_lowercase();
        let val = kv.value;

        match key_lower.as_str() {
            "http-listen" => {
                let addrs = parse_listen_addrs(val, line_no, "http-listen")?;
                general.http_listen = addrs.first().copied();
                general.http_listen_addrs = addrs;
            }
            "socks5-listen" => {
                let addrs = parse_listen_addrs(val, line_no, "socks5-listen")?;
                general.socks5_listen = addrs.first().copied();
                general.socks5_listen_addrs = addrs;
            }
            "mtproto-listen" => {
                general.mtproto_listen = Some(parse_socket_addr(val, line_no, "mtproto-listen")?);
            }
            "mtproto-secret" => {
                let secret = MtProtoSecret::parse(&unquote_value(val))
                    .map_err(|err| ConfigError::at(line_no, "General", err.message))?;
                general.mtproto_secret = Some(secret);
            }
            "mtproto-ipv6" => {
                general.mtproto_ipv6 = Some(parse_bool(val, line_no, "General", "mtproto-ipv6")?);
            }
            "allow-wifi-access" => {
                general.allow_wifi_access =
                    parse_bool(val, line_no, "General", "allow-wifi-access")?;
            }
            "ipv6" => {
                general.ipv6 = parse_bool(val, line_no, "General", "ipv6")?;
            }
            "ipv6-vif" => {
                ipv6_vif_setting = Some(parse_ipv6_vif(val, line_no)?);
            }
            "vif-lockdown" => {
                general.vif_lockdown = parse_bool(val, line_no, "General", "vif-lockdown")?;
            }
            "include-all-networks" => {
                general.include_all_networks =
                    parse_bool(val, line_no, "General", "include-all-networks")?;
            }
            "include-local-networks" => {
                general.include_local_networks =
                    parse_bool(val, line_no, "General", "include-local-networks")?;
            }
            "tun-excluded-routes" => {
                general.tun_excluded_routes = parse_csv_strings(val, line_no, "General")?;
            }
            "skip-proxy" => {
                general.skip_proxy = parse_csv_strings(val, line_no, "General")?;
            }
            "exclude-simple-hostnames" => {
                general.exclude_simple_hostnames =
                    parse_bool(val, line_no, "General", "exclude-simple-hostnames")?;
            }
            "hijack-dns" => {
                general.hijack_dns = parse_csv_strings(val, line_no, "General")?;
            }
            "dns-server" => {
                general.dns_server = parse_csv_strings(val, line_no, "General")?;
            }
            "encrypted-dns-server" => {
                general.encrypted_dns_server = parse_csv_strings(val, line_no, "General")?;
            }
            "rule-dns-server" => {
                general.rule_dns_server = parse_csv_strings(val, line_no, "General")?;
            }
            "always-real-ip" => {
                general.always_real_ip = parse_csv_strings(val, line_no, "General")?;
            }
            "read-etc-hosts" => {
                general.read_etc_hosts = parse_bool(val, line_no, "General", "read-etc-hosts")?;
            }
            "use-local-host-item-for-proxy" => {
                general.use_local_host_item_for_proxy =
                    parse_bool(val, line_no, "General", "use-local-host-item-for-proxy")?;
            }
            "block-quic" => {
                general.block_quic = parse_block_quic(val, line_no)?;
            }
            "udp-policy-not-supported-behaviour" => {
                general.udp_policy_not_supported_behaviour = parse_udp_unsupported(val, line_no)?;
            }
            "loglevel" => {
                general.loglevel = non_empty_opt(val);
            }
            "geoip-maxmind-url" => {
                general.geoip_maxmind_url = non_empty_opt(val);
            }
            "internet-test-url" => {
                general.internet_test_url = non_empty_opt(val);
            }
            "proxy-test-url" => {
                general.proxy_test_url = non_empty_opt(val);
            }
            "proxy-test-udp" => {
                general.proxy_test_udp = non_empty_opt(val);
            }
            "test-timeout" => {
                let secs = val.parse::<u64>().map_err(|_| {
                    ConfigError::at(
                        line_no,
                        "General",
                        format!("invalid test-timeout '{val}': expected positive integer seconds"),
                    )
                })?;
                if secs == 0 {
                    return Err(ConfigError::at(
                        line_no,
                        "General",
                        "test-timeout must be greater than 0",
                    ));
                }
                general.test_timeout_secs = secs;
            }
            other if IGNORED_GENERAL_KEYS.contains(&other) => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("General".to_owned()),
                    WarningCode::IgnoredGeneralKey,
                    format!("ignoring v1 unsupported [General] key '{}'", kv.key),
                ));
            }
            _ => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("General".to_owned()),
                    WarningCode::UnknownGeneralKey,
                    format!("ignoring unrecognized [General] key '{}'", kv.key),
                ));
            }
        }
    }
    // Resolve `ipv6-vif = auto` after the entire `[General]` section so key order never matters:
    // Surge 6.13.1 enables IPv6 VIF under `auto` strictly when `ipv6 = true`.
    if let Some(setting) = ipv6_vif_setting {
        general.ipv6_vif = match setting {
            Ipv6VifSetting::Always => true,
            Ipv6VifSetting::Auto => general.ipv6,
            Ipv6VifSetting::Disable => false,
        };
    }
    Ok(())
}

/// Compiles a single `[Proxy]` line (`name = spec`) in isolation for fault-tolerant subscription
/// parsing, returning `Ok(None)` for comments, blank lines, or inert unsupported proxy types.
pub fn compile_proxy_line(line: &str) -> Result<Option<NamedProxy>, ConfigError> {
    if is_blank_or_comment(line) {
        return Ok(None);
    }
    let mut warnings = Vec::new();
    let kv = split_key_value_line(line)
        .ok_or_else(|| ConfigError::at(1, "Proxy", "expected 'name = spec' line"))?;
    let name = kv.key.to_owned();
    let tokens = split_csv_respecting_quotes_and_parens(kv.value)
        .map_err(|err| ConfigError::at(1, "Proxy", err.message))?;
    let parsed = parse_proxy_spec(&name, &tokens, 1, &mut warnings)?;
    Ok(parsed.map(|config| NamedProxy {
        name,
        line: 1,
        config,
    }))
}

fn parse_proxy_spec(
    name: &str,
    tokens: &[String],
    line_no: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<Option<ProxyConfig>, ConfigError> {
    let kind = tokens
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match kind.as_str() {
        "direct" => Ok(Some(ProxyConfig::BuiltIn(BuiltInPolicy::Direct))),
        "reject" => Ok(Some(ProxyConfig::BuiltIn(BuiltInPolicy::Reject))),
        "reject-tinygif" => Ok(Some(ProxyConfig::BuiltIn(BuiltInPolicy::RejectTinygif))),
        "reject-drop" => Ok(Some(ProxyConfig::BuiltIn(BuiltInPolicy::RejectDrop))),
        "bauta" => Ok(Some(ProxyConfig::Bauta(parse_bauta_proxy(
            name, tokens, line_no, warnings,
        )?))),
        "masque" => Ok(Some(ProxyConfig::Masque(parse_masque_proxy(
            name, tokens, line_no, warnings,
        )?))),
        "ss" => Ok(parse_ss_proxy(name, tokens, line_no, warnings)?.map(ProxyConfig::Shadowsocks)),
        other => {
            warnings.push(ProfileWarning::new(
                Some(line_no),
                Some("Proxy".to_owned()),
                WarningCode::UnsupportedProxyType,
                format!(
                    "unsupported proxy type '{other}' for '{name}' preserved inertly in CST and skipped"
                ),
            ));
            Ok(None)
        }
    }
}

fn compile_proxy_section(
    section: &Section,
    header_line: usize,
    proxies: &mut Vec<NamedProxy>,
    seen_names: &mut HashSet<String>,
    skipped_names: &mut HashSet<String>,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<(), ConfigError> {
    for (offset, raw) in section.lines.iter().enumerate() {
        let line_no = header_line + offset + 1;
        if is_blank_or_comment(&raw.text) {
            continue;
        }
        let kv = split_key_value_line(&raw.text)
            .ok_or_else(|| ConfigError::at(line_no, "Proxy", "expected 'name = spec' line"))?;
        let name = kv.key.to_owned();
        let tokens = split_csv_respecting_quotes_and_parens(kv.value)
            .map_err(|err| ConfigError::at(line_no, "Proxy", err.message))?;

        let parsed = parse_proxy_spec(&name, &tokens, line_no, warnings)?;

        if let Some(config) = parsed {
            if !seen_names.insert(name.clone()) {
                return Err(ConfigError::at(
                    line_no,
                    "Proxy",
                    format!("duplicate proxy name '{name}'"),
                ));
            }
            proxies.push(NamedProxy {
                name,
                line: line_no,
                config,
            });
        } else {
            skipped_names.insert(name);
        }
    }
    Ok(())
}

fn parse_host_and_port(
    proxy_name: &str,
    tokens: &[String],
    line_no: usize,
) -> Result<(TargetHost, u16), ConfigError> {
    if tokens.len() < 3 {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("proxy '{proxy_name}' requires 'type, host, port'"),
        ));
    }
    let host_raw = unquote_value(&tokens[1]);
    let host = parse_target_host(&host_raw, line_no, "Proxy")?;
    let port = tokens[2].trim().parse::<u16>().map_err(|_| {
        ConfigError::at(
            line_no,
            "Proxy",
            format!(
                "proxy '{proxy_name}' has invalid port '{}'",
                tokens[2].trim()
            ),
        )
    })?;
    if port == 0 {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("proxy '{proxy_name}' port must be in 1..=65535"),
        ));
    }
    Ok((host, port))
}

fn parse_bauta_proxy(
    name: &str,
    tokens: &[String],
    line_no: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<BautaProxyConfig, ConfigError> {
    let (host, port) = parse_host_and_port(name, tokens, line_no)?;
    let mut cfg = BautaProxyConfig {
        host,
        port,
        username: None,
        password: None,
        sni: None,
        server_cert_fingerprint_sha256: None,
        ml_dsa_cert_fingerprint_sha256: None,
        ml_dsa_algorithm: None,
        ech_config: None,
        obfuscation_key: None,
        fec: false,
        fec_burst_mb: None,
        fec_rate_mbps: None,
        initial_rtt_ms: None,
        datapath: BautaDatapath::Auto,
        ip_version: IpVersionPref::Dual,
        block_quic: ProxyBlockQuic::Adaptive,
        interface: None,
        underlying_proxy: None,
    };

    for token in &tokens[3..] {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = try_split_option_kv(trimmed) else {
            warnings.push(ProfileWarning::new(
                Some(line_no),
                Some("Proxy".to_owned()),
                WarningCode::UnknownProxyOption,
                format!("ignoring unrecognized bare bauta flag '{trimmed}' on proxy '{name}'"),
            ));
            continue;
        };
        let key_norm = normalize_option_key(k);
        let val = unquote_value(v);

        match key_norm.as_str() {
            "username" => cfg.username = Some(val),
            "password" => cfg.password = Some(Zeroizing::new(val)),
            "sni" => cfg.sni = non_empty_opt(&val),
            "server-cert-fingerprint-sha256" => {
                cfg.server_cert_fingerprint_sha256 = non_empty_opt(&val);
            }
            "ml-dsa-cert-fingerprint-sha256" => {
                cfg.ml_dsa_cert_fingerprint_sha256 = non_empty_opt(&val);
            }
            "ml-dsa-algorithm" => cfg.ml_dsa_algorithm = Some(parse_ml_dsa_alg(&val, line_no)?),
            "ech-config" => cfg.ech_config = non_empty_opt(&val),
            "obfuscation-key" => {
                cfg.obfuscation_key = non_empty_opt(&val).map(Zeroizing::new);
            }
            "fec" => cfg.fec = parse_bool(&val, line_no, "Proxy", "fec")?,
            "fec-burst-mb" => {
                let mb = parse_u32_range(&val, 1, 16, line_no, "Proxy", "fec-burst-mb")?;
                cfg.fec_burst_mb = Some(mb);
            }
            "fec-rate-mbps" => {
                let mbps = parse_u32_range(&val, 1, 32, line_no, "Proxy", "fec-rate-mbps")?;
                cfg.fec_rate_mbps = Some(mbps);
            }
            "initial-rtt-ms" => {
                let ms = parse_u64_range(&val, 10, 10_000, line_no, "Proxy", "initial-rtt-ms")?;
                cfg.initial_rtt_ms = Some(ms);
            }
            "datapath" => {
                cfg.datapath = parse_bauta_datapath(&val, line_no)?;
            }
            "ip-version" => cfg.ip_version = parse_ip_version(&val, line_no)?,
            "block-quic" => cfg.block_quic = parse_proxy_block_quic(&val, line_no)?,
            "interface" => cfg.interface = non_empty_opt(&val),
            "underlying-proxy" => cfg.underlying_proxy = non_empty_opt(&val),
            "tfo" | "fast-open" | "mptcp" | "tos" | "test-url" | "test-timeout" => {}
            _ => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy".to_owned()),
                    WarningCode::UnknownProxyOption,
                    format!("ignoring unrecognized bauta option '{k}' on proxy '{name}'"),
                ));
            }
        }
    }

    validate_cert_pin_options(
        name,
        line_no,
        true,
        cfg.server_cert_fingerprint_sha256.is_some(),
        cfg.ml_dsa_cert_fingerprint_sha256.is_some(),
        cfg.ml_dsa_algorithm.is_some(),
    )?;
    validate_ip_sni(name, line_no, &cfg.host, cfg.sni.as_deref())?;
    validate_basic_auth(
        name,
        line_no,
        cfg.username.as_deref(),
        cfg.password.as_ref().map(|p| p.as_str()),
    )?;
    if cfg.fec && cfg.obfuscation_key.is_none() {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("bauta proxy '{name}' requires obfuscation-key when fec=true"),
        ));
    }
    if !cfg.fec && (cfg.fec_burst_mb.is_some() || cfg.fec_rate_mbps.is_some()) {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("bauta proxy '{name}' cannot set fec-burst-mb or fec-rate-mbps when fec=false"),
        ));
    }

    Ok(cfg)
}

fn parse_masque_proxy(
    name: &str,
    tokens: &[String],
    line_no: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<MasqueProxyConfig, ConfigError> {
    let (host, port) = parse_host_and_port(name, tokens, line_no)?;
    let mut cfg = MasqueProxyConfig {
        host,
        port,
        username: None,
        password: None,
        sni: None,
        server_cert_fingerprint_sha256: None,
        ml_dsa_cert_fingerprint_sha256: None,
        ml_dsa_algorithm: None,
        ech_config: None,
        datapath: BautaDatapath::Auto,
        ip_version: IpVersionPref::Dual,
        block_quic: ProxyBlockQuic::Adaptive,
        interface: None,
        underlying_proxy: None,
    };

    for token in &tokens[3..] {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = try_split_option_kv(trimmed) else {
            warnings.push(ProfileWarning::new(
                Some(line_no),
                Some("Proxy".to_owned()),
                WarningCode::UnknownProxyOption,
                format!("ignoring unrecognized bare masque flag '{trimmed}' on proxy '{name}'"),
            ));
            continue;
        };
        let key_norm = normalize_option_key(k);
        let val = unquote_value(v);

        match key_norm.as_str() {
            "username" => cfg.username = Some(val),
            "password" => cfg.password = Some(Zeroizing::new(val)),
            "sni" => cfg.sni = non_empty_opt(&val),
            "server-cert-fingerprint-sha256" => {
                cfg.server_cert_fingerprint_sha256 = non_empty_opt(&val);
            }
            "ml-dsa-cert-fingerprint-sha256" => {
                cfg.ml_dsa_cert_fingerprint_sha256 = non_empty_opt(&val);
            }
            "ml-dsa-algorithm" => cfg.ml_dsa_algorithm = Some(parse_ml_dsa_alg(&val, line_no)?),
            "ech-config" => cfg.ech_config = non_empty_opt(&val),
            "datapath" => {
                cfg.datapath = parse_bauta_datapath(&val, line_no)?;
            }
            "ip-version" => cfg.ip_version = parse_ip_version(&val, line_no)?,
            "block-quic" => cfg.block_quic = parse_proxy_block_quic(&val, line_no)?,
            "interface" => cfg.interface = non_empty_opt(&val),
            "underlying-proxy" => cfg.underlying_proxy = non_empty_opt(&val),
            "tfo" | "fast-open" | "mptcp" | "tos" | "test-url" | "test-timeout" => {}
            _ => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy".to_owned()),
                    WarningCode::UnknownProxyOption,
                    format!("ignoring unrecognized masque option '{k}' on proxy '{name}'"),
                ));
            }
        }
    }

    validate_cert_pin_options(
        name,
        line_no,
        false,
        cfg.server_cert_fingerprint_sha256.is_some(),
        cfg.ml_dsa_cert_fingerprint_sha256.is_some(),
        cfg.ml_dsa_algorithm.is_some(),
    )?;
    validate_ip_sni(name, line_no, &cfg.host, cfg.sni.as_deref())?;
    validate_basic_auth(
        name,
        line_no,
        cfg.username.as_deref(),
        cfg.password.as_ref().map(|p| p.as_str()),
    )?;

    Ok(cfg)
}

fn parse_ss_proxy(
    name: &str,
    tokens: &[String],
    line_no: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<Option<ShadowsocksProxyConfig>, ConfigError> {
    let (host, port) = parse_host_and_port(name, tokens, line_no)?;
    let mut cipher: Option<ShadowsocksCipher> = None;
    let mut password: Option<Zeroizing<String>> = None;
    let mut udp_relay = false;
    let mut eih: Vec<Zeroizing<String>> = Vec::new();
    let mut ip_version = IpVersionPref::Dual;
    let mut block_quic = ProxyBlockQuic::Adaptive;
    let mut interface = None;
    let mut underlying_proxy = None;

    for token in &tokens[3..] {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = try_split_option_kv(trimmed) else {
            if normalize_option_key(trimmed) == "udp-relay" {
                udp_relay = true;
            } else {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy".to_owned()),
                    WarningCode::UnknownProxyOption,
                    format!("ignoring unrecognized bare ss flag '{trimmed}' on proxy '{name}'"),
                ));
            }
            continue;
        };
        let key_norm = normalize_option_key(k);
        let val = unquote_value(v);

        match key_norm.as_str() {
            "encrypt-method" | "method" | "cipher" => {
                let Some(parsed_cipher) = parse_ss_cipher(&val) else {
                    warnings.push(ProfileWarning::new(
                        Some(line_no),
                        Some("Proxy".to_owned()),
                        WarningCode::UnsupportedProxyType,
                        format!(
                            "unsupported Shadowsocks cipher '{val}' for '{name}' preserved inertly in CST and skipped"
                        ),
                    ));
                    return Ok(None);
                };
                cipher = Some(parsed_cipher);
            }
            "password" => {
                if val.is_empty() {
                    return Err(ConfigError::at(
                        line_no,
                        "Proxy",
                        format!("Shadowsocks proxy '{name}' password must not be empty"),
                    ));
                }
                password = Some(Zeroizing::new(val));
            }
            "udp-relay" => {
                udp_relay = parse_bool(&val, line_no, "Proxy", "udp-relay")?;
            }
            "eih" => {
                for part in val.split(':') {
                    let p = part.trim();
                    if !p.is_empty() {
                        eih.push(Zeroizing::new(p.to_owned()));
                    }
                }
            }
            "ip-version" => ip_version = parse_ip_version(&val, line_no)?,
            "block-quic" => block_quic = parse_proxy_block_quic(&val, line_no)?,
            "interface" => interface = non_empty_opt(&val),
            "underlying-proxy" => underlying_proxy = non_empty_opt(&val),
            // Out-of-scope obfs and ShadowTLS transports cannot run as plain Shadowsocks (V001).
            "obfs" | "obfs-host" | "obfs-uri"
                if !val.is_empty()
                    && !matches!(
                        val.to_ascii_lowercase().as_str(),
                        "none" | "false" | "off" | "0"
                    ) =>
            {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy".to_owned()),
                    WarningCode::UnsupportedProxyType,
                    format!(
                        "Shadowsocks proxy '{name}' uses out-of-scope '{k}' transport; preserved inertly and skipped"
                    ),
                ));
                return Ok(None);
            }
            "shadow-tls-password" | "shadow-tls-version" | "shadow-tls-sni" if !val.is_empty() => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy".to_owned()),
                    WarningCode::UnsupportedProxyType,
                    format!(
                        "Shadowsocks proxy '{name}' uses out-of-scope ShadowTLS ('{k}'); preserved inertly and skipped"
                    ),
                ));
                return Ok(None);
            }
            "obfs" | "obfs-host" | "obfs-uri" | "tfo" | "fast-open" | "mptcp" | "tos"
            | "test-url" | "test-timeout" => {}
            _ => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy".to_owned()),
                    WarningCode::UnknownProxyOption,
                    format!("ignoring unrecognized ss option '{k}' on proxy '{name}'"),
                ));
            }
        }
    }

    let cipher = cipher.ok_or_else(|| {
        ConfigError::at(
            line_no,
            "Proxy",
            format!("Shadowsocks proxy '{name}' is missing required 'encrypt-method'"),
        )
    })?;
    let password = password.ok_or_else(|| {
        ConfigError::at(
            line_no,
            "Proxy",
            format!("Shadowsocks proxy '{name}' is missing required 'password'"),
        )
    })?;

    Ok(Some(ShadowsocksProxyConfig {
        host,
        port,
        cipher,
        password,
        udp_relay,
        eih,
        ip_version,
        block_quic,
        interface,
        underlying_proxy,
    }))
}

fn compile_proxy_group_section(
    section: &Section,
    header_line: usize,
    groups: &mut Vec<ProxyGroupConfig>,
    seen_names: &mut HashSet<String>,
    skipped_proxy_names: &HashSet<String>,
    skipped_group_names: &mut HashSet<String>,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<(), ConfigError> {
    for (offset, raw) in section.lines.iter().enumerate() {
        let line_no = header_line + offset + 1;
        if is_blank_or_comment(&raw.text) {
            continue;
        }
        let kv = split_key_value_line(&raw.text).ok_or_else(|| {
            ConfigError::at(line_no, "Proxy Group", "expected 'name = spec' line")
        })?;
        let name = kv.key.to_owned();
        let tokens = split_csv_respecting_quotes_and_parens(kv.value)
            .map_err(|err| ConfigError::at(line_no, "Proxy Group", err.message))?;
        let kind_raw = tokens
            .first()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let kind = match kind_raw.as_str() {
            "select" => ProxyGroupKind::Select,
            "smart" => ProxyGroupKind::Smart,
            other => {
                skipped_group_names.insert(name.clone());
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Proxy Group".to_owned()),
                    WarningCode::UnsupportedProxyGroupType,
                    format!(
                        "unsupported proxy group type '{other}' for '{name}' preserved inertly in CST and skipped"
                    ),
                ));
                continue;
            }
        };

        let mut group = ProxyGroupConfig {
            name: name.clone(),
            line: line_no,
            kind,
            members: Vec::new(),
            policy_paths: Vec::new(),
            policy_regex_filter: None,
            policy_priorities: Vec::new(),
            include_other_groups: Vec::new(),
            include_all_proxies: false,
            hidden: false,
            test_url: None,
            interval_secs: None,
            update_interval_secs: None,
            tolerance_ms: None,
        };

        for token in &tokens[1..] {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = try_split_option_kv(trimmed) {
                let key_norm = normalize_option_key(k);
                let val = unquote_value(v);
                match key_norm.as_str() {
                    "policy-path" => {
                        if !val.is_empty() {
                            group.policy_paths.push(val);
                        }
                    }
                    "policy-regex-filter" => {
                        group.policy_regex_filter = non_empty_opt(&val);
                    }
                    "policy-priority" => {
                        for pair in val.split(';') {
                            let item = pair.trim();
                            if item.is_empty() {
                                continue;
                            }
                            let Some((pat_raw, factor_raw)) = item.rsplit_once(':') else {
                                return Err(ConfigError::at(
                                    line_no,
                                    "Proxy Group",
                                    format!(
                                        "invalid policy-priority entry '{item}' on group '{name}' (expected 'pattern:multiplier')"
                                    ),
                                ));
                            };
                            let pat = pat_raw.trim();
                            let factor: f64 = factor_raw.trim().parse().map_err(|_| {
                                ConfigError::at(
                                    line_no,
                                    "Proxy Group",
                                    format!(
                                        "invalid policy-priority multiplier '{factor_raw}' on group '{name}'"
                                    ),
                                )
                            })?;
                            if pat.is_empty()
                                || !factor.is_finite()
                                || !(0.05..=20.0).contains(&factor)
                            {
                                return Err(ConfigError::at(
                                    line_no,
                                    "Proxy Group",
                                    format!(
                                        "policy-priority '{item}' on group '{name}' must have non-empty pattern and multiplier in 0.05..=20.0"
                                    ),
                                ));
                            }
                            group.policy_priorities.push((pat.to_owned(), factor));
                        }
                    }
                    "include-other-group" => {
                        for item in val.split(',') {
                            let g = item.trim();
                            if !g.is_empty() {
                                group.include_other_groups.push(g.to_owned());
                            }
                        }
                    }
                    "include-all-proxies" => {
                        group.include_all_proxies =
                            parse_bool(&val, line_no, "Proxy Group", "include-all-proxies")?;
                    }
                    "hidden" => {
                        group.hidden = parse_bool(&val, line_no, "Proxy Group", "hidden")?;
                    }
                    "no-alert" | "evaluate-before-use" => {
                        let _ = parse_bool(&val, line_no, "Proxy Group", &key_norm)?;
                    }
                    "update-interval" => {
                        let secs = val.parse::<u64>().map_err(|_| {
                            ConfigError::at(
                                line_no,
                                "Proxy Group",
                                format!("invalid update-interval '{val}' on group '{name}'"),
                            )
                        })?;
                        group.update_interval_secs = Some(secs);
                    }
                    "url" => {
                        group.test_url = non_empty_opt(&val);
                    }
                    "interval" => {
                        let secs = val.parse::<u64>().map_err(|_| {
                            ConfigError::at(
                                line_no,
                                "Proxy Group",
                                format!("invalid interval '{val}' on group '{name}'"),
                            )
                        })?;
                        group.interval_secs = Some(secs);
                    }
                    "tolerance" => {
                        let ms = val.parse::<u64>().map_err(|_| {
                            ConfigError::at(
                                line_no,
                                "Proxy Group",
                                format!("invalid tolerance '{val}' on group '{name}'"),
                            )
                        })?;
                        group.tolerance_ms = Some(ms);
                    }
                    _ => {
                        warnings.push(ProfileWarning::new(
                            Some(line_no),
                            Some("Proxy Group".to_owned()),
                            WarningCode::UnknownProxyGroupOption,
                            format!("ignoring unrecognized option '{k}' on proxy group '{name}'"),
                        ));
                    }
                }
            } else {
                let member = unquote_value(trimmed);
                if skipped_proxy_names.contains(&member) {
                    warnings.push(ProfileWarning::new(
                        Some(line_no),
                        Some("Proxy Group".to_owned()),
                        WarningCode::UnsupportedProxyType,
                        format!(
                            "omitting inert unsupported proxy '{member}' from active members of group '{name}'"
                        ),
                    ));
                } else {
                    group.members.push(member);
                }
            }
        }

        if group.members.is_empty()
            && group.include_other_groups.is_empty()
            && group.policy_paths.is_empty()
            && !group.include_all_proxies
        {
            group.members.push("REJECT".to_owned());
        }

        if !seen_names.insert(name.clone()) {
            return Err(ConfigError::at(
                line_no,
                "Proxy Group",
                format!("duplicate proxy group name '{name}'"),
            ));
        }
        groups.push(group);
    }
    Ok(())
}

fn compile_host_section(
    section: &Section,
    header_line: usize,
    hosts: &mut Vec<HostEntry>,
) -> Result<(), ConfigError> {
    for (offset, raw) in section.lines.iter().enumerate() {
        let line_no = header_line + offset + 1;
        if is_blank_or_comment(&raw.text) {
            continue;
        }
        let kv = split_key_value_line(&raw.text)
            .ok_or_else(|| ConfigError::at(line_no, "Host", "expected 'host = value' line"))?;
        let host = kv.key.to_owned();
        let val = kv.value.trim();
        if val.is_empty() {
            return Err(ConfigError::at(
                line_no,
                "Host",
                format!("host mapping for '{host}' has empty value"),
            ));
        }

        let value = if val.eq_ignore_ascii_case("server:system") {
            HostValue::System
        } else if let Some(server) = strip_prefix_ignore_ascii_case(val, "server:") {
            let server = server.trim();
            if server.is_empty() {
                return Err(ConfigError::at(
                    line_no,
                    "Host",
                    format!("host mapping for '{host}' has empty server: target"),
                ));
            }
            HostValue::DnsServer(server.to_owned())
        } else {
            let parts: Vec<&str> = val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let parsed_ips: Result<Vec<IpAddr>, _> =
                parts.iter().map(|s| s.parse::<IpAddr>()).collect();
            match parsed_ips {
                Ok(ips) if !ips.is_empty() => HostValue::Ips(ips),
                _ => HostValue::Alias(unquote_value(val)),
            }
        };

        hosts.push(HostEntry {
            host,
            line: line_no,
            value,
        });
    }
    Ok(())
}

fn compile_rule_section(
    section: &Section,
    header_line: usize,
    total_cst_rules: &mut usize,
    rules: &mut Vec<ParsedRuleLine>,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<(), ConfigError> {
    for (offset, raw) in section.lines.iter().enumerate() {
        let line_no = header_line + offset + 1;
        if !is_rule_entry_line(&raw.text) {
            continue;
        }
        // Increment the CST slot counter on every `is_rule_entry_line` entry so `cst_index`
        // stays locked 1-to-1 with `ProfileDocument::rule_slots()` even across inert rules.
        let cst_index = *total_cst_rules;
        *total_cst_rules += 1;

        let trimmed = raw.text.trim_start();
        let (enabled, rule_text) = if let Some(rest) = trimmed.strip_prefix(VELUM_DISABLED_PREFIX) {
            (false, rest)
        } else {
            (true, trimmed)
        };

        let (cleaned_rule, platform_tag) = strip_rule_platform_tag(rule_text);
        if let Some(tag) = platform_tag
            && !tag.matches_current_platform()
        {
            continue;
        }

        let (body, _comment) = split_inline_comment(&cleaned_rule);
        let body = body.trim();
        if body.is_empty() {
            continue;
        }

        if let Some(parsed) = parse_top_level_rule(body, line_no, cst_index, enabled, warnings)? {
            rules.push(parsed);
        }
    }
    Ok(())
}

pub(crate) fn parse_top_level_rule(
    body: &str,
    line_no: usize,
    cst_index: usize,
    enabled: bool,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<Option<ParsedRuleLine>, ConfigError> {
    let tokens = split_csv_respecting_quotes_and_parens(body)
        .map_err(|err| ConfigError::at(line_no, "Rule", err.message))?;
    let head = tokens
        .first()
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();

    if head == "FINAL" {
        if tokens.len() < 2 {
            return Err(ConfigError::at(
                line_no,
                "Rule",
                "FINAL rule requires a target policy",
            ));
        }
        let policy = unquote_value(&tokens[1]);
        if policy.is_empty() {
            return Err(ConfigError::at(
                line_no,
                "Rule",
                "FINAL rule policy must not be empty",
            ));
        }
        let options = parse_rule_options(&tokens[2..], line_no, warnings);
        return Ok(Some(ParsedRuleLine {
            line: line_no,
            cst_index,
            source_module: None,
            enabled,
            expr: RuleExpr::Leaf {
                kind: RuleKind::Final,
                pattern: None,
                options,
            },
            policy,
            options,
        }));
    }

    if matches!(head.as_str(), "AND" | "OR" | "NOT") {
        if tokens.len() < 3 {
            return Err(ConfigError::at(
                line_no,
                "Rule",
                format!("{head} rule requires '((sub-rules)), policy'"),
            ));
        }
        let expr = parse_logical_expr(&head, tokens[1].trim(), line_no, 1, warnings)?;
        let policy = unquote_value(&tokens[2]);
        if policy.is_empty() {
            return Err(ConfigError::at(
                line_no,
                "Rule",
                format!("{head} rule policy must not be empty"),
            ));
        }
        let options = parse_rule_options(&tokens[3..], line_no, warnings);
        return Ok(Some(ParsedRuleLine {
            line: line_no,
            cst_index,
            source_module: None,
            enabled,
            expr,
            policy,
            options,
        }));
    }

    let Some(kind) = parse_leaf_rule_kind(&head) else {
        warnings.push(ProfileWarning::new(
            Some(line_no),
            Some("Rule".to_owned()),
            WarningCode::UnsupportedRuleType,
            format!("unsupported rule type '{head}' preserved inertly in CST and skipped"),
        ));
        return Ok(None);
    };

    if tokens.len() < 3 {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("{head} rule requires 'TYPE, pattern, policy'"),
        ));
    }
    let pattern = unquote_value(&tokens[1]);
    if pattern.is_empty() {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("{head} rule pattern must not be empty"),
        ));
    }
    let policy = unquote_value(&tokens[2]);
    if policy.is_empty() {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("{head} rule policy must not be empty"),
        ));
    }
    let options = parse_rule_options(&tokens[3..], line_no, warnings);

    Ok(Some(ParsedRuleLine {
        line: line_no,
        cst_index,
        source_module: None,
        enabled,
        expr: RuleExpr::Leaf {
            kind,
            pattern: Some(pattern),
            options,
        },
        policy,
        options,
    }))
}

fn parse_logical_expr(
    op: &str,
    group_arg: &str,
    line_no: usize,
    depth: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<RuleExpr, ConfigError> {
    if depth > MAX_RULE_NESTING_DEPTH {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("logical rule exceeds maximum nesting depth {MAX_RULE_NESTING_DEPTH}"),
        ));
    }
    let inner = strip_outer_parens(group_arg).ok_or_else(|| {
        ConfigError::at(
            line_no,
            "Rule",
            format!("{op} rule sub-expression must be enclosed in parentheses"),
        )
    })?;
    if inner.trim().is_empty() {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("{op} rule must contain at least one sub-expression"),
        ));
    }

    let raw_children = split_csv_respecting_quotes_and_parens(inner)
        .map_err(|err| ConfigError::at(line_no, "Rule", err.message))?;
    let mut children = Vec::with_capacity(raw_children.len());
    for raw_child in raw_children {
        let child_inner = strip_outer_parens(raw_child.trim()).ok_or_else(|| {
            ConfigError::at(
                line_no,
                "Rule",
                format!("each {op} child expression must be wrapped in parentheses"),
            )
        })?;
        children.push(parse_predicate_expr(
            child_inner.trim(),
            line_no,
            depth + 1,
            warnings,
        )?);
    }

    match op {
        "AND" => Ok(RuleExpr::And(children)),
        "OR" => Ok(RuleExpr::Or(children)),
        "NOT" => {
            if children.len() != 1 {
                return Err(ConfigError::at(
                    line_no,
                    "Rule",
                    format!(
                        "NOT rule expects exactly 1 sub-expression, found {}",
                        children.len()
                    ),
                ));
            }
            let Some(child) = children.into_iter().next() else {
                unreachable!("children length verified equal to 1");
            };
            Ok(RuleExpr::Not(Box::new(child)))
        }
        _ => unreachable!("caller restricts op to AND, OR, NOT"),
    }
}

fn parse_predicate_expr(
    body: &str,
    line_no: usize,
    depth: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> Result<RuleExpr, ConfigError> {
    let tokens = split_csv_respecting_quotes_and_parens(body)
        .map_err(|err| ConfigError::at(line_no, "Rule", err.message))?;
    let head = tokens
        .first()
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();

    if matches!(head.as_str(), "AND" | "OR" | "NOT") {
        if tokens.len() != 2 {
            return Err(ConfigError::at(
                line_no,
                "Rule",
                format!("nested {head} predicate expects '({head},((...)))'"),
            ));
        }
        return parse_logical_expr(&head, tokens[1].trim(), line_no, depth, warnings);
    }

    let kind = parse_leaf_rule_kind(&head).ok_or_else(|| {
        ConfigError::at(
            line_no,
            "Rule",
            format!("unsupported nested rule predicate '{head}'"),
        )
    })?;
    if tokens.len() < 2 {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("nested {head} predicate requires a pattern"),
        ));
    }
    let pattern = unquote_value(&tokens[1]);
    if pattern.is_empty() {
        return Err(ConfigError::at(
            line_no,
            "Rule",
            format!("nested {head} predicate pattern must not be empty"),
        ));
    }
    let options = parse_rule_options(&tokens[2..], line_no, warnings);
    Ok(RuleExpr::Leaf {
        kind,
        pattern: Some(pattern),
        options,
    })
}

fn parse_leaf_rule_kind(head: &str) -> Option<RuleKind> {
    match head {
        "DOMAIN" => Some(RuleKind::Domain),
        "DOMAIN-SUFFIX" => Some(RuleKind::DomainSuffix),
        "DOMAIN-KEYWORD" => Some(RuleKind::DomainKeyword),
        "DOMAIN-WILDCARD" => Some(RuleKind::DomainWildcard),
        "DOMAIN-SET" => Some(RuleKind::DomainSet),
        "RULE-SET" => Some(RuleKind::RuleSet),
        "IP-CIDR" => Some(RuleKind::IpCidr),
        "IP-CIDR6" => Some(RuleKind::IpCidr6),
        "GEOIP" => Some(RuleKind::GeoIp),
        "IP-ASN" => Some(RuleKind::IpAsn),
        "DEST-PORT" => Some(RuleKind::DestPort),
        "SRC-IP" => Some(RuleKind::SrcIp),
        "IN-PORT" => Some(RuleKind::InPort),
        "PROTOCOL" => Some(RuleKind::Protocol),
        "PROCESS-NAME" => Some(RuleKind::ProcessName),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RulePlatformTag {
    Macos,
    Ios,
    Tvos,
}

impl RulePlatformTag {
    pub(crate) const fn matches_current_platform(self) -> bool {
        // Treat desktop targets (macOS, Linux CI/lab) uniformly as desktop/macOS for Surge's
        // 3-target (`mac`/`ios`/`tvos`) model.
        match self {
            Self::Macos => !cfg!(any(target_os = "ios", target_os = "tvos")),
            Self::Ios => cfg!(target_os = "ios"),
            Self::Tvos => cfg!(target_os = "tvos"),
        }
    }
}

/// Strips trailing Surge platform tags (`#!macos-only`, `#!ios-only`, `#!tvos-only`), whether
/// whitespace-separated (`pre-matching #!macos-only`) or attached (`pre-matching#!macos-only`),
/// stopping before any earlier unquoted inline comment marker (`//`, `;`, or ` # `) and leaving
/// quoted strings intact.
pub(crate) fn strip_rule_platform_tag(rule_text: &str) -> (String, Option<RulePlatformTag>) {
    let bytes = rule_text.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut prev_ws = false;
    let mut seen_non_ws = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            prev_ws = false;
            seen_non_ws = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = true;
            prev_ws = false;
            seen_non_ws = true;
            i += 1;
            continue;
        }
        if b == b'#' && bytes.get(i + 1) == Some(&b'!') {
            let rest = &rule_text[i..];
            let token_end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == ',')
                .unwrap_or(rest.len());
            let token = &rest[..token_end];
            let tag = if token.eq_ignore_ascii_case("#!macos-only") {
                Some(RulePlatformTag::Macos)
            } else if token.eq_ignore_ascii_case("#!ios-only") {
                Some(RulePlatformTag::Ios)
            } else if token.eq_ignore_ascii_case("#!tvos-only") {
                Some(RulePlatformTag::Tvos)
            } else {
                None
            };
            if let Some(matched) = tag {
                let before = rule_text[..i].trim_end();
                let after = &rule_text[i + token_end..];
                let mut combined = String::with_capacity(before.len() + after.len());
                combined.push_str(before);
                combined.push_str(after);
                return (combined, Some(matched));
            }
        }
        // Stop scanning if an earlier unquoted inline comment (` # `, ` ; `, or ` // `) starts so
        // platform tags written inside human comments are never activated.
        if seen_non_ws
            && prev_ws
            && (b == b'#' || b == b';' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')))
        {
            break;
        }
        if b.is_ascii_whitespace() {
            prev_ws = true;
        } else {
            prev_ws = false;
            seen_non_ws = true;
        }
        i += 1;
    }

    (rule_text.to_owned(), None)
}

fn parse_rule_options(
    tokens: &[String],
    line_no: usize,
    warnings: &mut Vec<ProfileWarning>,
) -> RuleOptions {
    let mut opts = RuleOptions::default();
    for token in tokens {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "no-resolve" => opts.no_resolve = true,
            "pre-matching" => opts.pre_matching = true,
            "dns-failed" => opts.dns_failed = true,
            // Velum's sniffer evaluates both TLS SNI and HTTP Host on every domain rule, so Surge's
            // `extended-matching` modifier is already satisfied without warning noise.
            "extended-matching" => {}
            other => {
                warnings.push(ProfileWarning::new(
                    Some(line_no),
                    Some("Rule".to_owned()),
                    WarningCode::UnknownRuleOption,
                    format!("ignoring unrecognized rule option '{other}'"),
                ));
            }
        }
    }
    opts
}

/// Strips one balanced outer pair of parentheses if and only if the opening `(` at index 0 matches
/// the closing `)` at the final byte without closing earlier (rejecting inputs like `"(A),(B)"`).
pub(crate) fn strip_outer_parens(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') || trimmed.len() < 2 {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut in_quotes = false;
    let mut escaped = false;
    let mut depth = 0usize;

    for ch in inner.chars() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            _ => {}
        }
    }

    if !in_quotes && depth == 0 {
        Some(inner)
    } else {
        None
    }
}

fn parse_listen_addrs(
    val: &str,
    line_no: usize,
    key: &str,
) -> Result<Vec<SocketAddr>, ConfigError> {
    let parts = parse_csv_strings(val, line_no, "General")?;
    if parts.is_empty() {
        return Err(ConfigError::at(
            line_no,
            "General",
            format!("{key} must not be empty"),
        ));
    }
    let mut addrs = Vec::with_capacity(parts.len());
    for raw in &parts {
        let sa = parse_socket_addr(raw, line_no, key)?;
        if !addrs.contains(&sa) {
            addrs.push(sa);
        }
    }
    Ok(addrs)
}

fn parse_socket_addr(val: &str, line_no: usize, key: &str) -> Result<SocketAddr, ConfigError> {
    let trimmed = val.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Ok(sa);
    }
    // Surge also accepts bare port numbers (such as `http-listen = 23333`) defaulting to loopback.
    if let Ok(port) = trimmed.parse::<u16>()
        && port > 0
    {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    Err(ConfigError::at(
        line_no,
        "General",
        format!("invalid {key} socket address '{val}'"),
    ))
}

fn parse_bool(val: &str, line_no: usize, section: &str, key: &str) -> Result<bool, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" | "enable" | "enabled" => Ok(true),
        "false" | "no" | "0" | "off" | "disable" | "disabled" => Ok(false),
        other => Err(ConfigError::at(
            line_no,
            section,
            format!("invalid boolean '{other}' for '{key}'"),
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv6VifSetting {
    Always,
    Auto,
    Disable,
}

fn parse_ipv6_vif(val: &str, line_no: usize) -> Result<Ipv6VifSetting, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" | "enable" | "enabled" | "always" => Ok(Ipv6VifSetting::Always),
        "auto" => Ok(Ipv6VifSetting::Auto),
        "false" | "no" | "0" | "off" | "disable" | "disabled" => Ok(Ipv6VifSetting::Disable),
        other => Err(ConfigError::at(
            line_no,
            "General",
            format!(
                "invalid ipv6-vif value '{other}' (expected always/true, auto, or disable/false)"
            ),
        )),
    }
}

fn parse_block_quic(val: &str, line_no: usize) -> Result<BlockQuicMode, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "always-allow" | "false" | "off" | "0" | "disable" | "disabled" => Ok(BlockQuicMode::Off),
        "per-policy" => Ok(BlockQuicMode::PerPolicy),
        "adaptive" => Ok(BlockQuicMode::Adaptive),
        "all-proxy" | "true" | "on" | "1" => Ok(BlockQuicMode::On),
        "all" | "always" => Ok(BlockQuicMode::All),
        other => Err(ConfigError::at(
            line_no,
            "General",
            format!(
                "invalid [General] block-quic value '{other}' (valid values: per-policy, adaptive, all-proxy/on, always-allow/off, all)"
            ),
        )),
    }
}

fn parse_proxy_block_quic(val: &str, line_no: usize) -> Result<ProxyBlockQuic, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "auto" | "adaptive" => Ok(ProxyBlockQuic::Adaptive),
        "on" | "true" | "1" | "all-proxy" => Ok(ProxyBlockQuic::On),
        "off" | "false" | "0" | "always-allow" | "disable" | "disabled" => Ok(ProxyBlockQuic::Off),
        other => Err(ConfigError::at(
            line_no,
            "Proxy",
            format!(
                "invalid [Proxy] block-quic value '{other}' (valid values: auto, adaptive, on, off)"
            ),
        )),
    }
}

fn parse_udp_unsupported(
    val: &str,
    line_no: usize,
) -> Result<UdpUnsupportedBehaviour, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "reject" => Ok(UdpUnsupportedBehaviour::Reject),
        "direct" => Ok(UdpUnsupportedBehaviour::Direct),
        other => Err(ConfigError::at(
            line_no,
            "General",
            format!(
                "invalid udp-policy-not-supported-behaviour '{other}' (expected REJECT or DIRECT)"
            ),
        )),
    }
}

fn parse_csv_strings(val: &str, line_no: usize, section: &str) -> Result<Vec<String>, ConfigError> {
    let tokens = split_csv_respecting_quotes_and_parens(val)
        .map_err(|err| ConfigError::at(line_no, section, err.message))?;
    Ok(tokens
        .into_iter()
        .map(|s| unquote_value(&s))
        .filter(|s| !s.is_empty())
        .collect())
}

fn parse_target_host(raw: &str, line_no: usize, section: &str) -> Result<TargetHost, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::at(
            line_no,
            section,
            "proxy host must not be empty",
        ));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        Ok(TargetHost::from_ip(ip))
    } else if unbracketed.contains(['[', ']', ':']) {
        Err(ConfigError::at(
            line_no,
            section,
            format!("malformed proxy host '{trimmed}': invalid IPv6 literal or domain"),
        ))
    } else {
        Ok(TargetHost::from_domain(unbracketed))
    }
}

pub(crate) fn parse_ml_dsa_alg(val: &str, line_no: usize) -> Result<MlDsaAlgorithm, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "ml-dsa-44" => Ok(MlDsaAlgorithm::MlDsa44),
        "ml-dsa-65" => Ok(MlDsaAlgorithm::MlDsa65),
        "ml-dsa-87" => Ok(MlDsaAlgorithm::MlDsa87),
        other => Err(ConfigError::at(
            line_no,
            "Proxy",
            format!(
                "invalid ml-dsa-algorithm '{other}' (expected ml-dsa-44, ml-dsa-65, or ml-dsa-87)"
            ),
        )),
    }
}

fn parse_ip_version(val: &str, line_no: usize) -> Result<IpVersionPref, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "dual" => Ok(IpVersionPref::Dual),
        "v4-only" => Ok(IpVersionPref::V4Only),
        "v6-only" => Ok(IpVersionPref::V6Only),
        "prefer-v4" => Ok(IpVersionPref::PreferV4),
        "prefer-v6" => Ok(IpVersionPref::PreferV6),
        other => Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("invalid ip-version '{other}'"),
        )),
    }
}

pub(crate) fn parse_bauta_datapath(
    val: &str,
    line_no: usize,
) -> Result<BautaDatapath, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(BautaDatapath::Auto),
        "network-framework" | "network_framework" => Ok(BautaDatapath::NetworkFramework),
        "socket" => Ok(BautaDatapath::Socket),
        other => Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("invalid datapath '{other}' (expected auto, network-framework, or socket)"),
        )),
    }
}

/// Parses a supported Shadowsocks AEAD or Shadowsocks-2022 cipher identifier case-insensitively.
#[must_use]
pub fn parse_ss_cipher(val: &str) -> Option<ShadowsocksCipher> {
    match val.trim().to_ascii_lowercase().as_str() {
        "aes-128-gcm" => Some(ShadowsocksCipher::Aes128Gcm),
        "aes-256-gcm" => Some(ShadowsocksCipher::Aes256Gcm),
        "chacha20-ietf-poly1305" => Some(ShadowsocksCipher::ChaCha20IetfPoly1305),
        "2022-blake3-aes-128-gcm" => Some(ShadowsocksCipher::Blake3_2022Aes128Gcm),
        "2022-blake3-aes-256-gcm" => Some(ShadowsocksCipher::Blake3_2022Aes256Gcm),
        "2022-blake3-chacha20-poly1305" => Some(ShadowsocksCipher::Blake3_2022ChaCha20Poly1305),
        _ => None,
    }
}

fn parse_u32_range(
    val: &str,
    min: u32,
    max: u32,
    line_no: usize,
    section: &str,
    key: &str,
) -> Result<u32, ConfigError> {
    let parsed = val.trim().parse::<u32>().map_err(|_| {
        ConfigError::at(
            line_no,
            section,
            format!("invalid integer '{val}' for '{key}'"),
        )
    })?;
    if parsed < min || parsed > max {
        return Err(ConfigError::at(
            line_no,
            section,
            format!("'{key}' value {parsed} out of range {min}..={max}"),
        ));
    }
    Ok(parsed)
}

fn parse_u64_range(
    val: &str,
    min: u64,
    max: u64,
    line_no: usize,
    section: &str,
    key: &str,
) -> Result<u64, ConfigError> {
    let parsed = val.trim().parse::<u64>().map_err(|_| {
        ConfigError::at(
            line_no,
            section,
            format!("invalid integer '{val}' for '{key}'"),
        )
    })?;
    if parsed < min || parsed > max {
        return Err(ConfigError::at(
            line_no,
            section,
            format!("'{key}' value {parsed} out of range {min}..={max}"),
        ));
    }
    Ok(parsed)
}

fn validate_cert_pin_options(
    name: &str,
    line_no: usize,
    require_pin: bool,
    has_classical: bool,
    has_mldsa: bool,
    has_mldsa_alg: bool,
) -> Result<(), ConfigError> {
    if require_pin && !has_classical && !has_mldsa {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!(
                "bauta proxy '{name}' requires exactly one of server-cert-fingerprint-sha256 or ml-dsa-cert-fingerprint-sha256"
            ),
        ));
    }
    if has_classical && has_mldsa {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!(
                "proxy '{name}' cannot set both server-cert-fingerprint-sha256 and ml-dsa-cert-fingerprint-sha256"
            ),
        ));
    }
    if has_mldsa_alg && !has_mldsa {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("proxy '{name}' sets ml-dsa-algorithm without ml-dsa-cert-fingerprint-sha256"),
        ));
    }
    Ok(())
}

fn validate_ip_sni(
    name: &str,
    line_no: usize,
    host: &TargetHost,
    sni: Option<&str>,
) -> Result<(), ConfigError> {
    if matches!(host, TargetHost::Ip(_)) && sni.map(str::trim).is_none_or(str::is_empty) {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("proxy '{name}' with an IP host requires a non-empty sni"),
        ));
    }
    Ok(())
}

fn validate_basic_auth(
    name: &str,
    line_no: usize,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), ConfigError> {
    match (username, password) {
        (None, None) => Ok(()),
        (Some(user), Some(pass)) => {
            if user.is_empty() || pass.is_empty() {
                return Err(ConfigError::at(
                    line_no,
                    "Proxy",
                    format!("proxy '{name}' username and password must both be non-empty"),
                ));
            }
            // RFC 7617 Section 2 forbids ':' inside HTTP Basic user-id strings.
            if user.contains(':') {
                return Err(ConfigError::at(
                    line_no,
                    "Proxy",
                    format!("proxy '{name}' username must not contain ':' (RFC 7617 Section 2)"),
                ));
            }
            Ok(())
        }
        (Some(_), None) | (None, Some(_)) => Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("proxy '{name}' must set both username and password or neither"),
        )),
    }
}

pub(crate) fn try_split_option_kv(token: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in token.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch == '=' {
            let key = token[..idx].trim();
            let val = token[idx + 1..].trim();
            if key.is_empty() {
                return None;
            }
            return Some((key, val));
        }
    }
    None
}

fn normalize_option_key(k: &str) -> String {
    k.trim().to_ascii_lowercase().replace('_', "-")
}

fn non_empty_opt(s: &str) -> Option<String> {
    let unquoted = unquote_value(s);
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted)
    }
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    if s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}
