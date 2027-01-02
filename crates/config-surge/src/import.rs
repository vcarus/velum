//! Surge `.conf` migration to native Velum profiles, converting `external` `bauta` policies into
//! first-class `bauta` entries while preserving comments, ordering, and safe defaults (V001).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::compile::{
    compile_proxy_line, parse_bauta_datapath, parse_ml_dsa_alg, strip_rule_platform_tag,
    try_split_option_kv,
};
use crate::cst::{
    ProfileDocument, VELUM_DISABLED_PREFIX, format_surge_value, is_blank_or_comment,
    is_rule_entry_line, split_csv_respecting_quotes_and_parens, split_inline_comment,
    split_key_value_line, unquote_value,
};
use crate::error::{ConfigError, ProfileWarning, WarningCode};
use crate::model::{BautaDatapath, MlDsaAlgorithm};
use crate::mtproto::MtProtoSecret;
use crate::sgmodule::{
    parse_sgmodule_meta, sgmodule_system_matches_current_os, substitute_sgmodule_arguments,
};

/// Maximum `#!include` nesting depth permitted during detached Surge profile expansion.
const MAX_INCLUDE_DEPTH: usize = 8;

/// Maximum total included files permitted across one `#!include` expansion to bound DAG fan-out.
const MAX_TOTAL_INCLUDES: usize = 32;

/// Maximum cumulative expanded profile size in bytes (`8 MiB`) during `#!include` expansion.
const MAX_INCLUDE_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// Known supported Velum section names (everything else is reported as a skipped Surge section).
const SUPPORTED_SECTIONS: &[&str] = &["General", "Proxy", "Proxy Group", "Rule", "Host"];

/// Exact set of 29 `[General]` keys supported by Velum (`V011`).
const SUPPORTED_GENERAL_KEYS: &[&str] = &[
    "http-listen",
    "socks5-listen",
    "mtproto-listen",
    "mtproto-secret",
    "mtproto-ipv6",
    "allow-wifi-access",
    "ipv6",
    "ipv6-vif",
    "vif-lockdown",
    "include-all-networks",
    "include-local-networks",
    "tun-excluded-routes",
    "skip-proxy",
    "exclude-simple-hostnames",
    "hijack-dns",
    "dns-server",
    "encrypted-dns-server",
    "rule-dns-server",
    "always-real-ip",
    "read-etc-hosts",
    "use-local-host-item-for-proxy",
    "block-quic",
    "udp-policy-not-supported-behaviour",
    "loglevel",
    "geoip-maxmind-url",
    "internet-test-url",
    "proxy-test-url",
    "proxy-test-udp",
    "test-timeout",
];

/// Supported per-proxy `k=v` option keys for `bauta` proxies (`V011`).
const SUPPORTED_BAUTA_OPTIONS: &[&str] = &[
    "username",
    "password",
    "sni",
    "server-cert-fingerprint-sha256",
    "ml-dsa-cert-fingerprint-sha256",
    "ml-dsa-algorithm",
    "ech-config",
    "obfuscation-key",
    "fec",
    "fec-burst-mb",
    "fec-rate-mbps",
    "initial-rtt-ms",
    "datapath",
    "ip-version",
    "block-quic",
    "interface",
    "underlying-proxy",
];

/// Supported per-proxy `k=v` option keys for `masque` proxies (`V011`).
const SUPPORTED_MASQUE_OPTIONS: &[&str] = &[
    "username",
    "password",
    "sni",
    "server-cert-fingerprint-sha256",
    "ml-dsa-cert-fingerprint-sha256",
    "ml-dsa-algorithm",
    "ech-config",
    "datapath",
    "ip-version",
    "block-quic",
    "interface",
    "underlying-proxy",
];

/// Supported per-proxy `k=v` option keys for Shadowsocks (`ss`) proxies (`V011`).
const SUPPORTED_SS_OPTIONS: &[&str] = &[
    "encrypt-method",
    "method",
    "cipher",
    "password",
    "udp-relay",
    "eih",
    "ip-version",
    "block-quic",
    "interface",
    "underlying-proxy",
];

/// Supported `[Proxy Group]` `k=v` option keys (`V011`).
const SUPPORTED_GROUP_OPTIONS: &[&str] = &[
    "policy-path",
    "policy-regex-filter",
    "policy-priority",
    "include-other-group",
    "include-all-proxies",
    "hidden",
    "url",
    "interval",
    "update-interval",
    "tolerance",
];

/// Surge-only `[General]` keys that have no Velum equivalent and are skipped silently (with an
/// informational module note) when merging or overlaying `.sgmodule` files so third-party modules
/// do not emit spurious `UnknownGeneralKey` or `IgnoredGeneralKey` warnings on clean profiles
/// (`V001`, `V011`).
pub(crate) const SURGE_IGNORED_GENERAL_KEYS: &[&str] = &[
    "always-raw-tcp-keywords",
    "always-raw-tcp-hosts",
    "force-http-engine-hosts",
    "compatibility-mode",
    "wifi-assist",
    "all-hybrid",
    "udp-priority",
    "show-error-page-for-reject",
    "include-apns",
    "include-cellular-services",
    "dns-follow-outbound-mode",
    "http-api",
    "http-api-tls",
    "http-api-web-dashboard",
    "http-api-mcp",
    "allow-hotspot-access",
    "external-controller-access",
    "replica",
    "tls-provider",
    "network-framework",
    "hide-vpn-icon",
    "tun-included-routes",
    "use-default-policy-if-wifi-not-primary",
];

/// Supported `[Rule]` head keywords accepted when merging `.sgmodule` rules into a Velum profile.
const SUPPORTED_SGMODULE_RULE_HEADS: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-SET",
    "RULE-SET",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "IP-ASN",
    "DEST-PORT",
    "SRC-IP",
    "IN-PORT",
    "PROTOCOL",
    "PROCESS-NAME",
    "AND",
    "OR",
    "NOT",
];

/// Parsed summary of a standalone `bauta.toml` configuration file used by [`import_surge_profile`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct BautaTomlSummary {
    /// Server endpoint `"host:port"` or `"[ipv6]:port"` from `[server].address`.
    pub server_address: String,
    /// Optional upstream SOCKS5 proxy `"ip:port"` from `[server].socks5_proxy`.
    pub socks5_proxy: Option<String>,
    /// Optional TLS SNI hostname from `[server].sni`.
    pub sni: Option<String>,
    /// Optional classical SHA-256 leaf fingerprint from `[server].certificate_sha256`.
    pub certificate_sha256: Option<String>,
    /// Optional ML-DSA SHA-256 leaf fingerprint from `[server].ml_dsa_certificate_sha256`.
    pub ml_dsa_certificate_sha256: Option<String>,
    /// Optional ML-DSA algorithm restriction from `[server].ml_dsa_algorithm`.
    pub ml_dsa_algorithm: Option<MlDsaAlgorithm>,
    /// Optional Base64 ECHConfigList from `[server].ech_config`.
    pub ech_config: Option<String>,
    /// Optional 32-byte Base64 obfuscation key from `[server].obfuscation_key` (redacted in
    /// `Debug`).
    pub obfuscation_key: Option<Zeroizing<String>>,
    /// Forward error correction flag from `[server].fec`.
    pub fec: bool,
    /// Optional FEC burst cap in MB from `[server].fec_burst_mb`.
    pub fec_burst_mb: Option<u32>,
    /// Optional FEC rate cap in Mbit/s from `[server].fec_rate_mbps`.
    pub fec_rate_mbps: Option<u32>,
    /// Optional initial RTT estimate in ms from `[server].initial_rtt_ms`.
    pub initial_rtt_ms: Option<u64>,
    /// Optional direct OS packet datapath override from `[server].datapath`.
    pub datapath: Option<BautaDatapath>,
    /// HTTP Basic auth username from `[auth].username`.
    pub username: Option<String>,
    /// HTTP Basic auth password from `[auth].password` (redacted in `Debug`).
    pub password: Option<Zeroizing<String>>,
    /// Local SOCKS5 listen address from `[socks5].listen`.
    pub socks5_listen: Option<String>,
}

impl fmt::Debug for BautaTomlSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BautaTomlSummary")
            .field("server_address", &self.server_address)
            .field("socks5_proxy", &self.socks5_proxy)
            .field("sni", &self.sni)
            .field("certificate_sha256", &self.certificate_sha256)
            .field("ml_dsa_certificate_sha256", &self.ml_dsa_certificate_sha256)
            .field("ml_dsa_algorithm", &self.ml_dsa_algorithm)
            .field("ech_config", &self.ech_config)
            .field(
                "obfuscation_key",
                &if self.obfuscation_key.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .field("fec", &self.fec)
            .field("fec_burst_mb", &self.fec_burst_mb)
            .field("fec_rate_mbps", &self.fec_rate_mbps)
            .field("initial_rtt_ms", &self.initial_rtt_ms)
            .field("datapath", &self.datapath)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .field("socks5_listen", &self.socks5_listen)
            .finish()
    }
}

impl BautaTomlSummary {
    /// Parses a minimal `bauta.toml` file (supporting `[server]`, `[auth]`, and `[socks5]`
    /// tables, `#` comments, quoted strings, booleans, and integers) without an external TOML
    /// crate.
    pub fn from_toml_str(src: &str) -> Result<Self, ConfigError> {
        let mut summary = Self::default();
        let mut table = String::new();

        for (idx, raw_line) in src.lines().enumerate() {
            let line_no = idx + 1;
            let body = strip_toml_comment(raw_line).trim();
            if body.is_empty() {
                continue;
            }
            if let Some(rest) = body.strip_prefix('[')
                && let Some(end) = rest.find(']')
            {
                table = rest[..end].trim().to_ascii_lowercase();
                continue;
            }

            let Some(eq) = body.find('=') else {
                return Err(ConfigError::at(
                    line_no,
                    "bauta.toml",
                    "expected 'key = value' line",
                ));
            };
            let key = body[..eq].trim().to_ascii_lowercase();
            let raw_val = body[eq + 1..].trim();
            let val = unquote_toml_string(raw_val);

            match (table.as_str(), key.as_str()) {
                ("server", "address") => summary.server_address = val,
                ("server", "socks5_proxy") => summary.socks5_proxy = Some(val),
                ("server", "sni") => summary.sni = Some(val),
                ("server", "certificate_sha256") => summary.certificate_sha256 = Some(val),
                ("server", "ml_dsa_certificate_sha256") => {
                    summary.ml_dsa_certificate_sha256 = Some(val);
                }
                ("server", "ml_dsa_algorithm") => {
                    summary.ml_dsa_algorithm = Some(parse_ml_dsa_alg(&val, line_no)?);
                }
                ("server", "ech_config") => summary.ech_config = Some(val),
                ("server", "obfuscation_key") => {
                    summary.obfuscation_key = Some(Zeroizing::new(val));
                }
                ("server", "fec") => {
                    summary.fec = match val.to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(ConfigError::at(
                                line_no,
                                "bauta.toml",
                                format!("invalid boolean '{other}' for server.fec"),
                            ));
                        }
                    };
                }
                ("server", "fec_burst_mb") => {
                    summary.fec_burst_mb = Some(val.parse::<u32>().map_err(|_| {
                        ConfigError::at(
                            line_no,
                            "bauta.toml",
                            format!("invalid integer '{val}' for server.fec_burst_mb"),
                        )
                    })?);
                }
                ("server", "fec_rate_mbps") => {
                    summary.fec_rate_mbps = Some(val.parse::<u32>().map_err(|_| {
                        ConfigError::at(
                            line_no,
                            "bauta.toml",
                            format!("invalid integer '{val}' for server.fec_rate_mbps"),
                        )
                    })?);
                }
                ("server", "initial_rtt_ms") => {
                    summary.initial_rtt_ms = Some(val.parse::<u64>().map_err(|_| {
                        ConfigError::at(
                            line_no,
                            "bauta.toml",
                            format!("invalid integer '{val}' for server.initial_rtt_ms"),
                        )
                    })?);
                }
                ("server", "datapath") => {
                    summary.datapath = Some(
                        parse_bauta_datapath(&val, line_no)
                            .map_err(|err| ConfigError::at(line_no, "bauta.toml", err.message))?,
                    );
                }
                ("auth", "username") => summary.username = Some(val),
                ("auth", "password") => summary.password = Some(Zeroizing::new(val)),
                ("socks5", "listen") => summary.socks5_listen = Some(val),
                _ => {}
            }
        }

        if summary.server_address.is_empty() {
            return Err(ConfigError::in_section(
                "bauta.toml",
                "missing required [server].address",
            ));
        }
        Ok(summary)
    }
}

/// Record of a single Surge `external` `bauta` proxy converted into a native `bauta` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvertedProxy {
    /// Proxy name in `[Proxy]`.
    pub name: String,
    /// Config path referenced by the original Surge `external` policy.
    pub source_config_path: String,
    /// Resolved `underlying-proxy` policy name, if the external `bauta` chained via `socks5_proxy`
    /// or carried an explicit `underlying-proxy`.
    pub underlying_proxy: Option<String>,
}

/// Optional inputs controlling Surge profile migration, including ordered `.sgmodule` merges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SurgeImportOptions {
    /// Ordered `(module_label, module_raw_text)` pairs from Surge `.sgmodule` files merged during
    /// one-shot migration.
    pub module_sources: Vec<(String, String)>,
}

/// Summary of out-of-scope or incompatible Surge directives physically stripped from a profile
/// (`V011`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeSummary {
    /// Unsupported Surge section names removed (for example `MITM`, `Script`).
    pub removed_sections: Vec<String>,
    /// Unsupported or v1-ignored `[General]` keys removed.
    pub removed_general_keys: Vec<String>,
    /// Unsupported `[Proxy]` names removed (for example `snell`, `trojan`, unconverted
    /// `external`).
    pub removed_proxies: Vec<String>,
    /// Unsupported `[Proxy Group]` names removed (for example `ssid`, `subnet`).
    pub removed_groups: Vec<String>,
    /// Dead member references pruned from surviving `[Proxy Group]` lines.
    pub pruned_group_members: usize,
    /// Unsupported `[Rule]` lines removed (for example `SCRIPT`, `URL-REGEX`, `USER-AGENT`).
    pub removed_rules: usize,
}

impl SanitizeSummary {
    /// Merges counts and removed-item lists from `other` into `self`.
    pub fn merge(&mut self, other: Self) {
        self.removed_sections.extend(other.removed_sections);
        self.removed_general_keys.extend(other.removed_general_keys);
        self.removed_proxies.extend(other.removed_proxies);
        self.removed_groups.extend(other.removed_groups);
        self.pruned_group_members = self
            .pruned_group_members
            .saturating_add(other.pruned_group_members);
        self.removed_rules = self.removed_rules.saturating_add(other.removed_rules);
    }
}

/// Migration summary produced by [`import_surge_profile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Proxies converted from Surge `external` `bauta` to native `bauta`.
    pub converted_proxies: Vec<ConvertedProxy>,
    /// Unsupported Surge-only section names stripped or skipped during migration.
    pub skipped_sections: Vec<String>,
    /// `true` when `udp-policy-not-supported-behaviour = REJECT` was added because it was absent.
    pub added_udp_reject_default: bool,
    /// Actionable warnings collected during conversion and compilation.
    pub warnings: Vec<ProfileWarning>,
    /// Informational notes emitted while merging `.sgmodule` files or skipping out-of-scope items.
    #[serde(default)]
    pub notes: Vec<String>,
    /// Summary of incompatible Surge directives physically stripped from the profile (`V011`).
    #[serde(default)]
    pub sanitize: SanitizeSummary,
}

/// Migrates a Surge `.conf` text into a Velum [`ProfileDocument`] and [`ImportReport`].
///
/// Rewrites `external` proxy lines invoking `bauta` into native `bauta` lines when `bauta_configs`
/// contains an entry for the referenced `--config` path, resolves `socks5_proxy` chaining through
/// `[Rule]` `IN-PORT` rules or matching local-port proxies into `underlying-proxy=<Name>`, ensures
/// `udp-policy-not-supported-behaviour = REJECT` if absent, and preserves all comments and order.
pub fn import_surge_profile(
    src: &str,
    bauta_configs: &BTreeMap<String, BautaTomlSummary>,
) -> Result<(ProfileDocument, ImportReport), ConfigError> {
    import_surge_profile_with_options(src, bauta_configs, &SurgeImportOptions::default())
}

/// Migrates a Surge `.conf` text together with [`SurgeImportOptions`] (such as ordered `.sgmodule`
/// merges) into a Velum [`ProfileDocument`] and [`ImportReport`].
pub fn import_surge_profile_with_options(
    src: &str,
    bauta_configs: &BTreeMap<String, BautaTomlSummary>,
    options: &SurgeImportOptions,
) -> Result<(ProfileDocument, ImportReport), ConfigError> {
    let mut doc = ProfileDocument::parse(src)?;
    let mut report = ImportReport::default();

    for (label, module_text) in &options.module_sources {
        merge_sgmodule_into_doc(&mut doc, label, module_text, &mut report)?;
    }

    // Index `IN-PORT,<port>,<Policy>` rules and proxy `local-port` assignments so `socks5_proxy`
    // chaining in bauta.toml maps cleanly onto native `underlying-proxy=<Name>`.
    let in_port_policies = collect_in_port_policies(&doc);
    let local_port_proxies = collect_local_port_proxies(&doc);

    let external_bauta_entries = find_external_bauta_proxies(&doc);
    for entry in external_bauta_entries {
        let Some(cfg_path) = entry.config_path else {
            report.warnings.push(ProfileWarning::new(
                Some(entry.line),
                Some("Proxy".to_owned()),
                WarningCode::MissingBautaToml,
                format!(
                    "external bauta proxy '{}' has no '--config <path>' argument; left unconverted",
                    entry.name
                ),
            ));
            continue;
        };

        let Some(summary) = lookup_bauta_summary(bauta_configs, &cfg_path) else {
            report.warnings.push(ProfileWarning::new(
                Some(entry.line),
                Some("Proxy".to_owned()),
                WarningCode::MissingBautaToml,
                format!(
                    "external bauta proxy '{}' references '{}' which was not supplied; supply its bauta.toml to convert to native bauta",
                    entry.name, cfg_path
                ),
            ));
            continue;
        };

        let (host, port) = split_host_port(&summary.server_address, entry.line)?;
        let mut underlying = entry.explicit_underlying_proxy.clone();

        if let Some(socks_addr) = &summary.socks5_proxy {
            let socks_port = parse_port_from_addr(socks_addr);
            if let Some(p) = socks_port {
                if let Some(policy) = in_port_policies.get(&p) {
                    underlying = Some(policy.clone());
                } else if let Some(proxy_name) = local_port_proxies
                    .get(&p)
                    .filter(|candidate| candidate.as_str() != entry.name.as_str())
                {
                    underlying = Some(proxy_name.clone());
                }
            }
            if underlying.is_none() {
                report.warnings.push(ProfileWarning::new(
                    Some(entry.line),
                    Some("Proxy".to_owned()),
                    WarningCode::UnresolvedUnderlyingProxy,
                    format!(
                        "external bauta proxy '{}' uses socks5_proxy '{}' that matched no IN-PORT rule or local proxy; set underlying-proxy manually",
                        entry.name, socks_addr
                    ),
                ));
            }
        }

        let native_rhs = format_native_bauta_rhs(&host, port, summary, underlying.as_deref());
        doc.upsert_proxy_line(&entry.name, &native_rhs);
        report.converted_proxies.push(ConvertedProxy {
            name: entry.name,
            source_config_path: cfg_path,
            underlying_proxy: underlying,
        });
    }

    if doc
        .get_general_raw("udp-policy-not-supported-behaviour")
        .is_none()
    {
        doc.set_general_key("udp-policy-not-supported-behaviour", "REJECT");
        report.added_udp_reject_default = true;
    }

    migrate_surge_mtproto_section(&mut doc);

    for section in &doc.sections {
        if !SUPPORTED_SECTIONS
            .iter()
            .any(|supported| section.name.eq_ignore_ascii_case(supported))
        {
            report.skipped_sections.push(section.name.clone());
        }
    }

    // Physically strip out-of-scope Surge sections, keys, proxies, groups, dead members, and rules
    // after recording conversion warnings so the imported profile compiles with zero noise (V011).
    let san = sanitize_profile_document(&mut doc, &HashSet::new(), &HashSet::new());
    report.sanitize = san;

    let compiled = doc.compile()?;
    report.warnings.extend(compiled.warnings);

    Ok((doc, report))
}

/// Extracts `(enclosing_section_name, included_filename)` for every `#!include <f1>, <f2>` line in
/// `src` in source order (`V011`).
#[must_use]
pub fn extract_include_targets(src: &str) -> Vec<(Option<String>, String)> {
    let mut targets = Vec::new();
    let mut active_section: Option<String> = None;
    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if let Some(sec) = parse_section_header(trimmed) {
            active_section = Some(sec.to_owned());
            continue;
        }
        if let Some(items) = parse_include_directive(trimmed) {
            for item in items {
                targets.push((active_section.clone(), item));
            }
        }
    }
    targets
}

/// Physically strips out-of-scope or incompatible Surge directives from `doc` in place while
/// preserving comments, blank lines, and `#!include` directives (`V011`).
pub fn sanitize_profile_document(
    doc: &mut ProfileDocument,
    extra_removed_proxies: &HashSet<String>,
    extra_removed_groups: &HashSet<String>,
) -> SanitizeSummary {
    let mut summary = SanitizeSummary::default();

    // 1. Preamble: remove `#!MANAGED-CONFIG ...` lines while keeping comments, blanks, and
    //    `#!include ...`.
    doc.preamble.retain(|line| {
        let trimmed = line.text.trim_start();
        if is_include_line(trimmed) {
            return true;
        }
        !starts_with_ci(trimmed, "#!MANAGED-CONFIG")
    });

    // 2. Sections: retain only supported Velum sections, recording removed section names.
    doc.sections.retain(|section| {
        if SUPPORTED_SECTIONS
            .iter()
            .any(|supported| section.name.eq_ignore_ascii_case(supported))
        {
            true
        } else {
            summary.removed_sections.push(section.name.clone());
            false
        }
    });

    // 3. `[General]`: keep only the 29 supported Velum keys plus comments, blanks, and `#!include`.
    for section in &mut doc.sections {
        if !section.name.eq_ignore_ascii_case("General") {
            continue;
        }
        section.lines.retain(|line| {
            let trimmed = line.text.trim_start();
            if is_include_line(trimmed) || is_blank_or_comment(&line.text) {
                return true;
            }
            let Some(kv) = split_key_value_line(&line.text) else {
                return true;
            };
            let key_lower = kv.key.to_ascii_lowercase();
            if SUPPORTED_GENERAL_KEYS.contains(&key_lower.as_str()) {
                true
            } else {
                summary.removed_general_keys.push(kv.key.to_owned());
                false
            }
        });
    }

    // 4. `[Proxy]`: strip unknown per-proxy options and remove unsupported/invalid proxies.
    for section in &mut doc.sections {
        if !section.name.eq_ignore_ascii_case("Proxy") {
            continue;
        }
        let mut kept_lines = Vec::with_capacity(section.lines.len());
        for mut line in std::mem::take(&mut section.lines) {
            let trimmed = line.text.trim_start();
            if is_include_line(trimmed) || is_blank_or_comment(&line.text) {
                kept_lines.push(line);
                continue;
            }
            let Some(kv) = split_key_value_line(&line.text) else {
                kept_lines.push(line);
                continue;
            };
            let name = kv.key.to_owned();
            let cleaned = clean_proxy_line(&line.text);
            match compile_proxy_line(&cleaned) {
                Ok(Some(_)) => {
                    line.text = cleaned;
                    kept_lines.push(line);
                }
                Ok(None) | Err(_) => {
                    summary.removed_proxies.push(name);
                }
            }
        }
        section.lines = kept_lines;
    }

    let mut removed_proxy_set: HashSet<String> = extra_removed_proxies.clone();
    for name in &summary.removed_proxies {
        removed_proxy_set.insert(name.clone());
    }

    // 5a. `[Proxy Group]` pass 1: upgrade `url-test`/`fallback` to `smart`; remove unsupported
    //     group strategies (such as `ssid`, `subnet`, `load-balance`).
    for section in &mut doc.sections {
        if !section.name.eq_ignore_ascii_case("Proxy Group") {
            continue;
        }
        let mut kept_lines = Vec::with_capacity(section.lines.len());
        for mut line in std::mem::take(&mut section.lines) {
            let trimmed = line.text.trim_start();
            if is_include_line(trimmed) || is_blank_or_comment(&line.text) {
                kept_lines.push(line);
                continue;
            }
            let Some(kv) = split_key_value_line(&line.text) else {
                kept_lines.push(line);
                continue;
            };
            let name = kv.key.to_owned();
            let Ok(tokens) = split_csv_respecting_quotes_and_parens(kv.value) else {
                summary.removed_groups.push(name);
                continue;
            };
            let strategy = tokens
                .first()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                strategy.as_str(),
                "select" | "smart" | "url-test" | "fallback"
            ) {
                if matches!(strategy.as_str(), "url-test" | "fallback") {
                    let mut updated = Vec::with_capacity(tokens.len());
                    updated.push("smart".to_owned());
                    for tok in &tokens[1..] {
                        let t = tok.trim();
                        if !t.is_empty() {
                            updated.push(t.to_owned());
                        }
                    }
                    line.text = rebuild_kv_line(&line.text, &updated.join(", "));
                }
                kept_lines.push(line);
            } else {
                summary.removed_groups.push(name);
            }
        }
        section.lines = kept_lines;
    }

    let mut removed_group_set: HashSet<String> = extra_removed_groups.clone();
    for name in &summary.removed_groups {
        removed_group_set.insert(name.clone());
    }

    // 5a-chain. Prune any surviving `[Proxy]` entry whose `underlying-proxy` target was removed
    // (iterating to fixed point so multi-hop chains over stripped protocols never leave dangling
    // references, `V011`).
    loop {
        let mut newly_removed = Vec::new();
        for section in &mut doc.sections {
            if !section.name.eq_ignore_ascii_case("Proxy") {
                continue;
            }
            section.lines.retain(|line| {
                let trimmed = line.text.trim_start();
                if is_include_line(trimmed) || is_blank_or_comment(&line.text) {
                    return true;
                }
                if let Ok(Some(named)) = compile_proxy_line(&line.text)
                    && let Some(under) = crate::model::proxy_underlying_name(&named.config)
                    && (removed_proxy_set.contains(under) || removed_group_set.contains(under))
                {
                    newly_removed.push(named.name);
                    return false;
                }
                true
            });
        }
        if newly_removed.is_empty() {
            break;
        }
        for name in newly_removed {
            removed_proxy_set.insert(name.clone());
            summary.removed_proxies.push(name);
        }
    }

    // 5b. `[Proxy Group]` pass 2: strip unsupported options, prune dead members and removed
    //     `include-other-group` entries, and append `REJECT` (fail-closed, V001) if the group
    //     would otherwise be empty.
    for section in &mut doc.sections {
        if !section.name.eq_ignore_ascii_case("Proxy Group") {
            continue;
        }
        for line in &mut section.lines {
            let trimmed = line.text.trim_start();
            if is_include_line(trimmed) || is_blank_or_comment(&line.text) {
                continue;
            }
            let Some(kv) = split_key_value_line(&line.text) else {
                continue;
            };
            let Ok(tokens) = split_csv_respecting_quotes_and_parens(kv.value) else {
                continue;
            };
            let Some(strategy_tok) = tokens.first().map(|s| s.trim()) else {
                continue;
            };

            let mut out_members: Vec<String> = Vec::new();
            let mut out_options: Vec<String> = Vec::new();
            let mut has_policy_path = false;
            let mut has_include_other_group = false;
            let mut has_include_all_proxies = false;

            for tok in &tokens[1..] {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                if let Some((k, v)) = try_split_option_kv(t) {
                    let key_norm = k.trim().to_ascii_lowercase().replace('_', "-");
                    if key_norm == "include-other-group" {
                        let val = unquote_value(v);
                        let surviving: Vec<String> = val
                            .split(',')
                            .map(str::trim)
                            .filter(|g| !g.is_empty() && !removed_group_set.contains(*g))
                            .map(str::to_owned)
                            .collect();
                        if !surviving.is_empty() {
                            has_include_other_group = true;
                            let joined = surviving.join(", ");
                            out_options.push(format!(
                                "include-other-group={}",
                                format_surge_value(&joined)
                            ));
                        }
                    } else if SUPPORTED_GROUP_OPTIONS.contains(&key_norm.as_str()) {
                        let val = unquote_value(v);
                        if key_norm == "policy-path" && !val.is_empty() {
                            has_policy_path = true;
                        }
                        if key_norm == "include-all-proxies"
                            && matches!(
                                val.trim().to_ascii_lowercase().as_str(),
                                "true" | "1" | "on" | "yes"
                            )
                        {
                            has_include_all_proxies = true;
                        }
                        out_options.push(t.to_owned());
                    }
                } else {
                    let member = unquote_value(t);
                    if removed_proxy_set.contains(&member) || removed_group_set.contains(&member) {
                        summary.pruned_group_members += 1;
                    } else {
                        out_members.push(t.to_owned());
                    }
                }
            }

            if out_members.is_empty()
                && !has_policy_path
                && !has_include_other_group
                && !has_include_all_proxies
            {
                // Fail closed to `REJECT` when pruning unsupported proxies empties a group,
                // matching `compile.rs` and preventing silent traffic leaks to `DIRECT` (V001).
                out_members.push("REJECT".to_owned());
            }

            let mut parts = Vec::with_capacity(1 + out_members.len() + out_options.len());
            parts.push(strategy_tok.to_owned());
            parts.extend(out_members);
            parts.extend(out_options);
            line.text = rebuild_kv_line(&line.text, &parts.join(", "));
        }
    }

    // 6. `[Rule]`: strip unsupported trailing options and drop unsupported rules or rules targeting
    //    removed policies (rewriting `FINAL` to `DIRECT` if its target was removed).
    for section in &mut doc.sections {
        if !section.name.eq_ignore_ascii_case("Rule") {
            continue;
        }
        let mut kept_lines = Vec::with_capacity(section.lines.len());
        for mut line in std::mem::take(&mut section.lines) {
            let trimmed = line.text.trim_start();
            if is_include_line(trimmed) || !is_rule_entry_line(&line.text) {
                kept_lines.push(line);
                continue;
            }
            if let Some(cleaned_text) =
                sanitize_rule_line(&line.text, &removed_proxy_set, &removed_group_set)
            {
                line.text = cleaned_text;
                kept_lines.push(line);
            } else {
                summary.removed_rules += 1;
            }
        }
        section.lines = kept_lines;
    }

    summary
}

/// Imports and sanitizes a detached Surge profile bundle (`master_src` plus companion `.dconf`
/// files keyed by filename) while keeping `#!include` directives unflattened in the master
/// document (`V011`).
pub fn import_surge_detached_bundle(
    master_src: &str,
    detached_files: &BTreeMap<String, String>,
    bauta_raw_tomls: &BTreeMap<String, String>,
) -> Result<(ProfileDocument, BTreeMap<String, String>, ImportReport), ConfigError> {
    let mut bauta_configs = BTreeMap::new();
    for (path, text) in bauta_raw_tomls {
        let summary = BautaTomlSummary::from_toml_str(text).map_err(|err| {
            ConfigError::new(format!("failed to parse bauta config '{path}': {err}"))
        })?;
        bauta_configs.insert(path.clone(), summary);
    }

    // Map each included filename to the section where master `#!include`s it so sectionless
    // `.dconf` fragments are parsed and sanitized under the right section grammar.
    let mut include_section_map: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (sec, target) in extract_include_targets(master_src) {
        include_section_map.entry(target).or_insert(sec);
    }

    let mut master_doc = ProfileDocument::parse(master_src)?;
    let mut report = ImportReport::default();

    // Parse all detached fragments into CST documents (wrapping sectionless fragments with a
    // synthetic `[Section]` header that is stripped again when serializing).
    struct ParsedFragment {
        filename: String,
        doc: ProfileDocument,
        wrapped_section: bool,
    }
    let mut fragments: Vec<ParsedFragment> = Vec::with_capacity(detached_files.len());
    for (filename, content) in detached_files {
        let raw_doc = ProfileDocument::parse(content)?;
        let (doc, wrapped_section) = if raw_doc.sections.is_empty()
            && let Some(Some(sec_name)) = include_section_map.get(filename)
        {
            let synthetic = format!("[{sec_name}]\n{content}");
            (ProfileDocument::parse(&synthetic)?, true)
        } else {
            (raw_doc, false)
        };
        fragments.push(ParsedFragment {
            filename: filename.clone(),
            doc,
            wrapped_section,
        });
    }

    // Collect `IN-PORT` and `local-port` hints across master and all fragments so `socks5_proxy`
    // chaining resolves even when `external` `bauta` and `IN-PORT` live in separate files.
    let mut in_port_policies = collect_in_port_policies(&master_doc);
    let mut local_port_proxies = collect_local_port_proxies(&master_doc);
    for frag in &fragments {
        for (port, policy) in collect_in_port_policies(&frag.doc) {
            in_port_policies.entry(port).or_insert(policy);
        }
        for (port, proxy) in collect_local_port_proxies(&frag.doc) {
            local_port_proxies.entry(port).or_insert(proxy);
        }
    }

    // Convert `external` `bauta` entries in every detached fragment and in master.
    for frag in &mut fragments {
        convert_external_bauta_in_doc(
            &mut frag.doc,
            &bauta_configs,
            &in_port_policies,
            &local_port_proxies,
            &mut report,
        )?;
    }
    convert_external_bauta_in_doc(
        &mut master_doc,
        &bauta_configs,
        &in_port_policies,
        &local_port_proxies,
        &mut report,
    )?;

    if master_doc
        .get_general_raw("udp-policy-not-supported-behaviour")
        .is_none()
    {
        master_doc.set_general_key("udp-policy-not-supported-behaviour", "REJECT");
        report.added_udp_reject_default = true;
    }

    migrate_surge_mtproto_section(&mut master_doc);

    for section in &master_doc.sections {
        if !SUPPORTED_SECTIONS
            .iter()
            .any(|supported| section.name.eq_ignore_ascii_case(supported))
        {
            report.skipped_sections.push(section.name.clone());
        }
    }

    // Pass 1: sanitize each detached fragment and master independently to collect all removed
    // proxy and group names across the entire bundle.
    let mut all_removed_proxies: HashSet<String> = HashSet::new();
    let mut all_removed_groups: HashSet<String> = HashSet::new();
    let empty_set: HashSet<String> = HashSet::new();

    for frag in &mut fragments {
        let frag_san = sanitize_profile_document(&mut frag.doc, &empty_set, &empty_set);
        for p in &frag_san.removed_proxies {
            all_removed_proxies.insert(p.clone());
        }
        for g in &frag_san.removed_groups {
            all_removed_groups.insert(g.clone());
        }
        report.sanitize.merge(frag_san);
    }

    let master_san =
        sanitize_profile_document(&mut master_doc, &all_removed_proxies, &all_removed_groups);
    for p in &master_san.removed_proxies {
        all_removed_proxies.insert(p.clone());
    }
    for g in &master_san.removed_groups {
        all_removed_groups.insert(g.clone());
    }
    report.sanitize.merge(master_san);

    // Pass 2: propagate cross-file removed proxies and groups back into detached fragments so
    // groups/rules/chains in `.dconf` files never reference removed entries from master or sibling
    // files.
    let mut pass2_added_removed = false;
    let mut sanitized_detached = BTreeMap::new();
    for mut frag in fragments {
        if !all_removed_proxies.is_empty() || !all_removed_groups.is_empty() {
            let pass2_san =
                sanitize_profile_document(&mut frag.doc, &all_removed_proxies, &all_removed_groups);
            for p in &pass2_san.removed_proxies {
                if all_removed_proxies.insert(p.clone()) {
                    pass2_added_removed = true;
                }
            }
            for g in &pass2_san.removed_groups {
                if all_removed_groups.insert(g.clone()) {
                    pass2_added_removed = true;
                }
            }
            report.sanitize.merge(pass2_san);
        }
        let serialized = if frag.wrapped_section {
            serialize_unwrapped_fragment(&frag.doc)
        } else {
            frag.doc.to_string()
        };
        sanitized_detached.insert(frag.filename, serialized);
    }
    if pass2_added_removed {
        let master_pass2 =
            sanitize_profile_document(&mut master_doc, &all_removed_proxies, &all_removed_groups);
        report.sanitize.merge(master_pass2);
    }

    let compiled = master_doc.compile()?;
    report.warnings.extend(compiled.warnings);

    Ok((master_doc, sanitized_detached, report))
}

fn convert_external_bauta_in_doc(
    doc: &mut ProfileDocument,
    bauta_configs: &BTreeMap<String, BautaTomlSummary>,
    in_port_policies: &BTreeMap<u16, String>,
    local_port_proxies: &BTreeMap<u16, String>,
    report: &mut ImportReport,
) -> Result<(), ConfigError> {
    let external_bauta_entries = find_external_bauta_proxies(doc);
    for entry in external_bauta_entries {
        let Some(cfg_path) = entry.config_path else {
            report.warnings.push(ProfileWarning::new(
                Some(entry.line),
                Some("Proxy".to_owned()),
                WarningCode::MissingBautaToml,
                format!(
                    "external bauta proxy '{}' has no '--config <path>' argument; left unconverted",
                    entry.name
                ),
            ));
            continue;
        };

        let Some(summary) = lookup_bauta_summary(bauta_configs, &cfg_path) else {
            report.warnings.push(ProfileWarning::new(
                Some(entry.line),
                Some("Proxy".to_owned()),
                WarningCode::MissingBautaToml,
                format!(
                    "external bauta proxy '{}' references '{}' which was not supplied; supply its bauta.toml to convert to native bauta",
                    entry.name, cfg_path
                ),
            ));
            continue;
        };

        let (host, port) = split_host_port(&summary.server_address, entry.line)?;
        let mut underlying = entry.explicit_underlying_proxy.clone();

        if let Some(socks_addr) = &summary.socks5_proxy {
            let socks_port = parse_port_from_addr(socks_addr);
            if let Some(p) = socks_port {
                if let Some(policy) = in_port_policies.get(&p) {
                    underlying = Some(policy.clone());
                } else if let Some(proxy_name) = local_port_proxies
                    .get(&p)
                    .filter(|candidate| candidate.as_str() != entry.name.as_str())
                {
                    underlying = Some(proxy_name.clone());
                }
            }
            if underlying.is_none() {
                report.warnings.push(ProfileWarning::new(
                    Some(entry.line),
                    Some("Proxy".to_owned()),
                    WarningCode::UnresolvedUnderlyingProxy,
                    format!(
                        "external bauta proxy '{}' uses socks5_proxy '{}' that matched no IN-PORT rule or local proxy; set underlying-proxy manually",
                        entry.name, socks_addr
                    ),
                ));
            }
        }

        let native_rhs = format_native_bauta_rhs(&host, port, summary, underlying.as_deref());
        doc.upsert_proxy_line(&entry.name, &native_rhs);
        report.converted_proxies.push(ConvertedProxy {
            name: entry.name,
            source_config_path: cfg_path,
            underlying_proxy: underlying,
        });
    }
    Ok(())
}

fn serialize_unwrapped_fragment(doc: &ProfileDocument) -> String {
    let mut out = String::new();
    for line in &doc.preamble {
        out.push_str(&line.text);
        out.push_str(&line.ending);
    }
    for (idx, section) in doc.sections.iter().enumerate() {
        if idx > 0 {
            out.push_str(&section.header.text);
            out.push_str(&section.header.ending);
        }
        for line in &section.lines {
            out.push_str(&line.text);
            out.push_str(&line.ending);
        }
    }
    out
}

fn is_include_line(trimmed: &str) -> bool {
    starts_with_ci(trimmed, "#!include")
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn rebuild_kv_line(original_line: &str, new_rhs: &str) -> String {
    let (body, comment) = split_inline_comment(original_line);
    let Some(eq) = body.find('=') else {
        return original_line.to_owned();
    };
    let after_eq = &body[eq + 1..];
    let leading_ws_len = after_eq.len() - after_eq.trim_start().len();
    let sep_ws = if after_eq.is_empty() {
        " "
    } else {
        &after_eq[..leading_ws_len]
    };
    format!("{}{}{}{}", &body[..=eq], sep_ws, new_rhs, comment)
}

fn clean_proxy_line(line: &str) -> String {
    let Some(kv) = split_key_value_line(line) else {
        return line.to_owned();
    };
    let Ok(tokens) = split_csv_respecting_quotes_and_parens(kv.value) else {
        return line.to_owned();
    };
    let kind = tokens
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let allowed_opts: &[&str] = match kind.as_str() {
        "direct" | "reject" | "reject-tinygif" | "reject-drop" => {
            return rebuild_kv_line(line, tokens[0].trim());
        }
        "bauta" => SUPPORTED_BAUTA_OPTIONS,
        "masque" => SUPPORTED_MASQUE_OPTIONS,
        "ss" => SUPPORTED_SS_OPTIONS,
        _ => return line.to_owned(),
    };

    if tokens.len() < 3 {
        return line.to_owned();
    }

    // Keep out-of-scope SS transport options (`obfs`, `shadow-tls-*`) intact so
    // `compile_proxy_line` still rejects the proxy as unsupported instead of silently turning an
    // obfs/ShadowTLS proxy into a broken plain SS proxy (`V011`).
    if kind == "ss" {
        for tok in &tokens[3..] {
            if let Some((k, v)) = try_split_option_kv(tok.trim()) {
                let key_norm = k.trim().to_ascii_lowercase().replace('_', "-");
                let val = unquote_value(v);
                if matches!(key_norm.as_str(), "obfs" | "obfs-host" | "obfs-uri")
                    && !val.is_empty()
                    && !matches!(
                        val.to_ascii_lowercase().as_str(),
                        "none" | "false" | "off" | "0"
                    )
                {
                    return line.to_owned();
                }
                if matches!(
                    key_norm.as_str(),
                    "shadow-tls-password" | "shadow-tls-version" | "shadow-tls-sni"
                ) && !val.is_empty()
                {
                    return line.to_owned();
                }
            }
        }
    }

    let mut out = Vec::with_capacity(tokens.len());
    out.push(tokens[0].trim().to_owned());
    out.push(tokens[1].trim().to_owned());
    out.push(tokens[2].trim().to_owned());

    for tok in &tokens[3..] {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, _v)) = try_split_option_kv(t) {
            let key_norm = k.trim().to_ascii_lowercase().replace('_', "-");
            if allowed_opts.contains(&key_norm.as_str()) {
                out.push(t.to_owned());
            }
        } else if kind == "ss" && t.to_ascii_lowercase().replace('_', "-") == "udp-relay" {
            out.push(t.to_owned());
        }
    }

    rebuild_kv_line(line, &out.join(", "))
}

fn sanitize_rule_line(
    line: &str,
    removed_proxies: &HashSet<String>,
    removed_groups: &HashSet<String>,
) -> Option<String> {
    let leading_ws_len = line.len() - line.trim_start().len();
    let indent = &line[..leading_ws_len];
    let trimmed = &line[leading_ws_len..];

    let (was_disabled, after_prefix) =
        if let Some(rest) = trimmed.strip_prefix(VELUM_DISABLED_PREFIX) {
            (true, rest)
        } else {
            (false, trimmed)
        };

    // Strip any Surge platform tag (`#!macos-only`, `#!ios-only`, `#!tvos-only`) before splitting
    // inline comments so valid cross-platform rules validate cleanly on the host OS (`V011`).
    let (without_tag, platform_tag) = strip_rule_platform_tag(after_prefix);
    let (body_raw, comment) = split_inline_comment(&without_tag);
    let body = body_raw.trim();
    if body.is_empty() {
        return None;
    }

    let tokens = split_csv_respecting_quotes_and_parens(body).ok()?;
    let head = tokens.first()?.trim().to_ascii_uppercase();

    let (is_final, policy_idx, opts_start) = if head == "FINAL" {
        if tokens.len() < 2 {
            return None;
        }
        (true, 1usize, 2usize)
    } else {
        if tokens.len() < 3 {
            return None;
        }
        (false, 2usize, 3usize)
    };

    let raw_policy = tokens[policy_idx].trim();
    let policy_unquoted = unquote_value(raw_policy);
    if policy_unquoted.is_empty() {
        return None;
    }

    let mut policy_rewritten = false;
    let effective_policy_tok = if removed_proxies.contains(&policy_unquoted)
        || removed_groups.contains(&policy_unquoted)
    {
        if is_final {
            policy_rewritten = true;
            "DIRECT".to_owned()
        } else {
            return None;
        }
    } else {
        raw_policy.to_owned()
    };

    let effective_policy_unquoted = if policy_rewritten {
        "DIRECT"
    } else {
        policy_unquoted.as_str()
    };
    let is_reject_policy = effective_policy_unquoted.eq_ignore_ascii_case("REJECT")
        || effective_policy_unquoted.eq_ignore_ascii_case("REJECT-TINYGIF")
        || effective_policy_unquoted.eq_ignore_ascii_case("REJECT-DROP");

    let mut kept_opts: Vec<String> = Vec::new();
    let mut dropped_any_opt = false;
    for tok in &tokens[opts_start..] {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        match t.to_ascii_lowercase().as_str() {
            "no-resolve" => kept_opts.push(t.to_owned()),
            "pre-matching" if is_reject_policy => kept_opts.push(t.to_owned()),
            "dns-failed" if is_final => kept_opts.push(t.to_owned()),
            _ => dropped_any_opt = true,
        }
    }

    let mut candidate_tokens: Vec<String> = Vec::with_capacity(opts_start + kept_opts.len());
    for tok in &tokens[..policy_idx] {
        candidate_tokens.push(tok.trim().to_owned());
    }
    candidate_tokens.push(effective_policy_tok);
    candidate_tokens.extend(kept_opts);
    let candidate_body = candidate_tokens.join(",");

    let test_src = format!("[Rule]\n{candidate_body}\n");
    let compiled = ProfileDocument::parse(&test_src).ok()?.compile().ok()?;
    if compiled.rules.len() != 1 || !compiled.warnings.is_empty() {
        return None;
    }

    // Preserve the original line verbatim (including attached platform tags and spacing) when
    // neither policy nor trailing options needed rewriting.
    if !policy_rewritten && !dropped_any_opt {
        return Some(line.to_owned());
    }

    let mut rebuilt = String::with_capacity(line.len());
    rebuilt.push_str(indent);
    if was_disabled {
        rebuilt.push_str(VELUM_DISABLED_PREFIX);
    }
    rebuilt.push_str(&candidate_body);
    if let Some(tag) = platform_tag {
        let tag_str = match tag {
            crate::compile::RulePlatformTag::Macos => " #!macos-only",
            crate::compile::RulePlatformTag::Ios => " #!ios-only",
            crate::compile::RulePlatformTag::Tvos => " #!tvos-only",
        };
        rebuilt.push_str(tag_str);
    }
    rebuilt.push_str(comment);
    Some(rebuilt)
}

/// Expands Surge detached-profile `#!include <file1>, <file2>` directives relative to `base_dir`,
/// rejecting absolute paths, `..` traversal, symlinks escaping `base_dir`, circular includes, and
/// DAG amplification beyond 32 included files or 8 MiB total output so imported Velum profiles
/// stay self-contained under `/Library/Application Support/Velum/` (V001).
pub fn expand_surge_includes(src: &str, base_dir: &Path) -> Result<String, ConfigError> {
    let canonical_root = std::fs::canonicalize(base_dir).map_err(|err| {
        ConfigError::new(format!(
            "failed to canonicalize #!include root '{}': {err}",
            base_dir.display()
        ))
    })?;
    let mut out = String::with_capacity(src.len().min(MAX_INCLUDE_TOTAL_BYTES));
    let mut active_section: Option<String> = None;
    let mut stack = HashSet::new();
    let mut total_includes = 0usize;
    expand_includes_inner(
        src,
        base_dir,
        &canonical_root,
        &mut active_section,
        None,
        0,
        &mut total_includes,
        &mut stack,
        &mut out,
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn expand_includes_inner(
    src: &str,
    base_dir: &Path,
    canonical_root: &Path,
    active_section: &mut Option<String>,
    enclosing_section: Option<&str>,
    depth: usize,
    total_includes: &mut usize,
    stack: &mut HashSet<PathBuf>,
    out: &mut String,
) -> Result<(), ConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ConfigError::new(format!(
            "#!include nesting exceeds maximum depth {MAX_INCLUDE_DEPTH}"
        )));
    }

    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if let Some(sec) = parse_section_header(trimmed) {
            // Omit a redundant `[Section]` header at the top of an included `.dconf` fragment when
            // it matches the enclosing section so entries merge cleanly into one CST section.
            if enclosing_section.is_some_and(|enc| enc.eq_ignore_ascii_case(sec))
                && active_section
                    .as_deref()
                    .is_some_and(|cur| cur.eq_ignore_ascii_case(sec))
            {
                continue;
            }
            *active_section = Some(sec.to_owned());
            push_expanded_line(out, raw_line)?;
            continue;
        }

        if let Some(include_list) = parse_include_directive(trimmed) {
            let saved_section = active_section.clone();
            for item in include_list {
                *total_includes += 1;
                if *total_includes > MAX_TOTAL_INCLUDES {
                    return Err(ConfigError::new(format!(
                        "#!include count exceeds maximum limit of {MAX_TOTAL_INCLUDES} files"
                    )));
                }
                let rel_path = validate_relative_include_path(&item)?;
                let target = base_dir.join(&rel_path);
                let canonical = std::fs::canonicalize(&target).map_err(|err| {
                    ConfigError::new(format!(
                        "failed to resolve #!include file '{}': {err}",
                        target.display()
                    ))
                })?;
                if !canonical.starts_with(canonical_root) {
                    return Err(ConfigError::new(format!(
                        "#!include path '{}' escapes profile directory via symlink",
                        rel_path.display()
                    )));
                }
                if !stack.insert(canonical.clone()) {
                    return Err(ConfigError::new(format!(
                        "circular #!include detected for '{}'",
                        rel_path.display()
                    )));
                }
                let included_text = std::fs::read_to_string(&canonical).map_err(|err| {
                    ConfigError::new(format!(
                        "failed to read #!include file '{}': {err}",
                        target.display()
                    ))
                })?;
                let child_base = canonical.parent().unwrap_or(canonical_root);
                expand_includes_inner(
                    &included_text,
                    child_base,
                    canonical_root,
                    active_section,
                    saved_section.as_deref(),
                    depth + 1,
                    total_includes,
                    stack,
                    out,
                )?;
                stack.remove(&canonical);
                // Restore the enclosing section header when an included `.dconf` switched sections
                // so subsequent lines in the parent or later `#!include` siblings never bleed into
                // the child's trailing section (V011).
                let same_section = match (active_section.as_deref(), saved_section.as_deref()) {
                    (Some(cur), Some(saved)) => cur.eq_ignore_ascii_case(saved),
                    (None, None) => true,
                    _ => false,
                };
                if !same_section {
                    if let Some(sec) = &saved_section {
                        push_expanded_line(out, &format!("[{sec}]"))?;
                    }
                    *active_section = saved_section.clone();
                }
            }
            continue;
        }

        push_expanded_line(out, raw_line)?;
    }

    Ok(())
}

fn push_expanded_line(out: &mut String, line: &str) -> Result<(), ConfigError> {
    if out.len().saturating_add(line.len()).saturating_add(1) > MAX_INCLUDE_TOTAL_BYTES {
        return Err(ConfigError::new(format!(
            "expanded profile exceeds maximum #!include size of {MAX_INCLUDE_TOTAL_BYTES} bytes"
        )));
    }
    out.push_str(line);
    out.push('\n');
    Ok(())
}

fn parse_section_header(trimmed: &str) -> Option<&str> {
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?.trim();
    (!inner.is_empty()).then_some(inner)
}

fn parse_include_directive(trimmed: &str) -> Option<Vec<String>> {
    if trimmed.len() <= 9 || !trimmed.as_bytes()[..9].eq_ignore_ascii_case(b"#!include") {
        return None;
    }
    let rest_raw = &trimmed[9..];
    if !rest_raw.starts_with(char::is_whitespace) {
        return None;
    }
    let (rest, _) = split_inline_comment(rest_raw);
    let items: Vec<String> = rest
        .split(',')
        .map(unquote_value)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    (!items.is_empty()).then_some(items)
}

fn validate_relative_include_path(item: &str) -> Result<PathBuf, ConfigError> {
    let p = Path::new(item);
    if p.is_absolute() {
        return Err(ConfigError::new(format!(
            "#!include path '{item}' must be relative to the Surge profile directory"
        )));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ConfigError::new(format!(
                "#!include path '{item}' cannot traverse parent directories"
            )));
        }
    }
    Ok(p.to_path_buf())
}

fn lookup_bauta_summary<'a>(
    bauta_configs: &'a BTreeMap<String, BautaTomlSummary>,
    cfg_path: &str,
) -> Option<&'a BautaTomlSummary> {
    if let Some(exact) = bauta_configs.get(cfg_path) {
        return Some(exact);
    }
    let req_name = Path::new(cfg_path).file_name()?.to_str()?;
    let mut matched: Option<&'a BautaTomlSummary> = None;
    for (k, v) in bauta_configs {
        if Path::new(k).file_name().and_then(|n| n.to_str()) == Some(req_name) {
            if let Some(prev) = matched {
                if prev != v {
                    return None;
                }
            } else {
                matched = Some(v);
            }
        }
    }
    matched
}

/// Migrates an enabled Surge `[MTProto]` section (`interface`, `mtproto-port` / `port`, `ipv6`,
/// and hex user secret) into Velum's `[General]` `mtproto-listen`, `mtproto-secret`, and
/// `mtproto-ipv6` keys when not already set.
fn migrate_surge_mtproto_section(doc: &mut ProfileDocument) {
    let mut enabled = true;
    let mut interface_host: Option<String> = None;
    let mut port_num: Option<u16> = None;
    let mut explicit_listen: Option<String> = None;
    let mut mtproto_ipv6: Option<bool> = None;
    let mut secret_hex: Option<Zeroizing<String>> = None;

    for section in doc
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("MTProto"))
    {
        for raw in &section.lines {
            if is_blank_or_comment(&raw.text) {
                continue;
            }
            let Some(kv) = split_key_value_line(&raw.text) else {
                continue;
            };
            let key_lower = kv.key.trim().to_ascii_lowercase();
            let val = unquote_value(kv.value);
            match key_lower.as_str() {
                "enabled" | "enable" | "mtproto-enabled" => {
                    if matches!(
                        val.trim().to_ascii_lowercase().as_str(),
                        "false" | "0" | "off" | "no" | "disable" | "disabled"
                    ) {
                        enabled = false;
                    }
                }
                "interface" | "mtproto-interface" => {
                    let host = val.trim();
                    if !host.is_empty() {
                        interface_host = Some(host.to_owned());
                    }
                }
                "port" | "mtproto-port" => {
                    if let Ok(port) = val.trim().parse::<u16>()
                        && port > 0
                    {
                        port_num = Some(port);
                    }
                }
                "listen" | "mtproto-listen" => {
                    if let Ok(sa) = val.trim().parse::<SocketAddr>() {
                        explicit_listen = Some(sa.to_string());
                    } else if let Ok(port) = val.trim().parse::<u16>()
                        && port > 0
                    {
                        port_num = Some(port);
                    }
                }
                "ipv6" | "mtproto-ipv6" => match val.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "on" | "yes" | "enable" | "enabled" => {
                        mtproto_ipv6 = Some(true);
                    }
                    "false" | "0" | "off" | "no" | "disable" | "disabled" => {
                        mtproto_ipv6 = Some(false);
                    }
                    _ => {}
                },
                _ => {
                    if secret_hex.is_none()
                        && let Ok(parsed) = MtProtoSecret::parse(&val)
                    {
                        secret_hex = Some(parsed.to_hex());
                    }
                }
            }
        }
    }

    if !enabled {
        return;
    }

    if doc.get_general_raw("mtproto-listen").is_none()
        && doc.get_general_raw("mtproto-secret").is_none()
        && let Some(sec) = secret_hex
    {
        let listen = explicit_listen.unwrap_or_else(|| {
            let port = port_num.unwrap_or(1090);
            let raw_host = interface_host.as_deref().unwrap_or("127.0.0.1");
            let unbracketed = raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_host);
            if unbracketed.parse::<Ipv6Addr>().is_ok() {
                format!("[{unbracketed}]:{port}")
            } else {
                format!("{unbracketed}:{port}")
            }
        });
        doc.set_general_key("mtproto-listen", &listen);
        doc.set_general_key("mtproto-secret", &sec);
    }

    if let Some(v6) = mtproto_ipv6
        && doc.get_general_raw("mtproto-ipv6").is_none()
    {
        doc.set_general_key("mtproto-ipv6", if v6 { "true" } else { "false" });
    }
}

/// Merges a single Surge `.sgmodule` text into `doc` (`[General]` `%APPEND%`/`%INSERT%`/plain,
/// `[Host]`, `[Proxy]`, `[Proxy Group]`, and `[Rule]` inserted before the first `FINAL` rule)
/// with full `#!arguments` substitution and `#!macos-only`/`#!ios-only`/`#!tvos-only` platform
/// tag filtering for parity with runtime overlays (`V001`).
fn merge_sgmodule_into_doc(
    doc: &mut ProfileDocument,
    label: &str,
    module_text: &str,
    report: &mut ImportReport,
) -> Result<(), ConfigError> {
    let meta = parse_sgmodule_meta(module_text);
    if let Some(raw_system) = &meta.system
        && !sgmodule_system_matches_current_os(raw_system)
    {
        report.notes.push(format!(
            "skipped module '{label}': #!system={raw_system} does not target this platform"
        ));
        return Ok(());
    }

    let empty_overrides = BTreeMap::new();
    let expanded =
        substitute_sgmodule_arguments(module_text, &meta.default_arguments, &empty_overrides);
    let module_doc = ProfileDocument::parse(&expanded)?;
    let mut existing_hosts: HashSet<String> = doc
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("Host"))
        .flat_map(|s| s.lines.iter())
        .filter_map(|l| split_key_value_line(&l.text))
        .map(|kv| kv.key.to_ascii_lowercase())
        .collect();
    let mut existing_rules: HashSet<String> = doc
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("Rule"))
        .flat_map(|s| s.lines.iter())
        .filter(|l| is_rule_entry_line(&l.text))
        .map(|l| l.text.trim().to_ascii_lowercase())
        .collect();
    let mut rule_insert_idx = find_first_final_rule_slot(doc).unwrap_or_else(|| doc.rule_count());

    for section in &module_doc.sections {
        if section.name.eq_ignore_ascii_case("General") {
            merge_sgmodule_general(doc, label, &section.lines, report)?;
        } else if section.name.eq_ignore_ascii_case("Host") {
            for raw in &section.lines {
                if is_blank_or_comment(&raw.text) {
                    continue;
                }
                let Some(kv) = split_key_value_line(&raw.text) else {
                    continue;
                };
                if existing_hosts.insert(kv.key.to_ascii_lowercase()) {
                    doc.upsert_host_line(kv.key, kv.value);
                }
            }
        } else if section.name.eq_ignore_ascii_case("Proxy") {
            for raw in &section.lines {
                if is_blank_or_comment(&raw.text) {
                    continue;
                }
                if let Some(kv) = split_key_value_line(&raw.text) {
                    doc.upsert_proxy_line(kv.key, kv.value);
                }
            }
        } else if section.name.eq_ignore_ascii_case("Proxy Group") {
            for raw in &section.lines {
                if is_blank_or_comment(&raw.text) {
                    continue;
                }
                if let Some(kv) = split_key_value_line(&raw.text) {
                    doc.upsert_proxy_group_line(kv.key, kv.value);
                }
            }
        } else if section.name.eq_ignore_ascii_case("Rule") {
            let mut pending_rules = Vec::new();
            for raw in &section.lines {
                if !is_rule_entry_line(&raw.text) {
                    continue;
                }
                let trimmed = raw.text.trim();
                if trimmed.starts_with(VELUM_DISABLED_PREFIX) {
                    continue;
                }
                let (cleaned, tag) = strip_rule_platform_tag(trimmed);
                if let Some(platform_tag) = tag
                    && !platform_tag.matches_current_platform()
                {
                    continue;
                }
                let (body, _) = split_inline_comment(&cleaned);
                let body = body.trim();
                if body.is_empty() {
                    continue;
                }
                let Ok(tokens) = split_csv_respecting_quotes_and_parens(body) else {
                    report.notes.push(format!(
                        "module '{label}': skipped malformed [Rule] line '{body}'"
                    ));
                    continue;
                };
                let head = tokens
                    .first()
                    .map(|s| s.trim().to_ascii_uppercase())
                    .unwrap_or_default();
                if !SUPPORTED_SGMODULE_RULE_HEADS.contains(&head.as_str()) {
                    report.notes.push(format!(
                        "module '{label}': skipped unsupported [Rule] type '{head}'"
                    ));
                    continue;
                }
                if existing_rules.insert(trimmed.to_ascii_lowercase()) {
                    pending_rules.push(trimmed.to_owned());
                }
            }
            if !pending_rules.is_empty() {
                doc.insert_rule_lines(rule_insert_idx, &pending_rules);
                rule_insert_idx += pending_rules.len();
            }
        } else {
            report.notes.push(format!(
                "module '{label}': skipped out-of-scope section '[{}]' (V001)",
                section.name
            ));
        }
    }

    Ok(())
}

fn merge_sgmodule_general(
    doc: &mut ProfileDocument,
    label: &str,
    lines: &[crate::cst::RawLine],
    report: &mut ImportReport,
) -> Result<(), ConfigError> {
    for raw in lines {
        if is_blank_or_comment(&raw.text) {
            continue;
        }
        let Some(kv) = split_key_value_line(&raw.text) else {
            continue;
        };
        let key_lower = kv.key.to_ascii_lowercase();
        if SURGE_IGNORED_GENERAL_KEYS.contains(&key_lower.as_str()) {
            report.notes.push(format!(
                "module '{label}': skipped Surge-only [General] key '{}'",
                kv.key
            ));
            continue;
        }

        if let Some(rest) = strip_prefix_ci(kv.value, "%APPEND%") {
            let new_tokens = parse_module_csv_tokens(rest)?;
            let existing_tokens = doc
                .get_general_raw(kv.key)
                .map(parse_module_csv_tokens)
                .transpose()?
                .unwrap_or_default();
            let merged = merge_csv_dedup(&existing_tokens, &new_tokens);
            doc.set_general_key(kv.key, &merged);
        } else if let Some(rest) = strip_prefix_ci(kv.value, "%INSERT%") {
            let new_tokens = parse_module_csv_tokens(rest)?;
            let existing_tokens = doc
                .get_general_raw(kv.key)
                .map(parse_module_csv_tokens)
                .transpose()?
                .unwrap_or_default();
            let merged = merge_csv_dedup(&new_tokens, &existing_tokens);
            doc.set_general_key(kv.key, &merged);
        } else {
            doc.set_general_key(kv.key, kv.value);
        }
    }
    Ok(())
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let trimmed = s.trim_start();
    if trimmed.len() >= prefix.len() && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(trimmed[prefix.len()..].trim_start())
    } else {
        None
    }
}

fn parse_module_csv_tokens(raw: &str) -> Result<Vec<String>, ConfigError> {
    let parts = split_csv_respecting_quotes_and_parens(raw)?;
    Ok(parts
        .into_iter()
        .map(|tok| unquote_value(&tok))
        .filter(|tok| !tok.is_empty())
        .collect())
}

fn merge_csv_dedup(first: &[String], second: &[String]) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(first.len() + second.len());
    for tok in first.iter().chain(second.iter()) {
        if seen.insert(tok.to_ascii_lowercase()) {
            out.push(format_surge_value(tok));
        }
    }
    out.join(", ")
}

fn find_first_final_rule_slot(doc: &ProfileDocument) -> Option<usize> {
    let mut slot = 0usize;
    for section in doc
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("Rule"))
    {
        for raw in &section.lines {
            if !is_rule_entry_line(&raw.text) {
                continue;
            }
            let trimmed = raw.text.trim_start();
            if !trimmed.starts_with(VELUM_DISABLED_PREFIX) {
                let (body, _) = split_inline_comment(trimmed);
                if let Ok(tokens) = split_csv_respecting_quotes_and_parens(body.trim())
                    && tokens
                        .first()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("FINAL"))
                {
                    return Some(slot);
                }
            }
            slot += 1;
        }
    }
    None
}

/// Convenience wrapper around [`import_surge_profile`] accepting raw `bauta.toml` file contents
/// keyed by config path.
pub fn import_surge_profile_with_raw_toml(
    src: &str,
    bauta_toml_texts: &BTreeMap<String, String>,
) -> Result<(ProfileDocument, ImportReport), ConfigError> {
    import_surge_profile_with_raw_toml_and_options(
        src,
        bauta_toml_texts,
        &SurgeImportOptions::default(),
    )
}

/// Convenience wrapper around [`import_surge_profile_with_options`] accepting raw `bauta.toml`
/// file contents keyed by config path together with [`SurgeImportOptions`].
pub fn import_surge_profile_with_raw_toml_and_options(
    src: &str,
    bauta_toml_texts: &BTreeMap<String, String>,
    options: &SurgeImportOptions,
) -> Result<(ProfileDocument, ImportReport), ConfigError> {
    let mut parsed = BTreeMap::new();
    for (path, text) in bauta_toml_texts {
        let summary = BautaTomlSummary::from_toml_str(text).map_err(|err| {
            ConfigError::new(format!("failed to parse bauta config '{path}': {err}"))
        })?;
        parsed.insert(path.clone(), summary);
    }
    import_surge_profile_with_options(src, &parsed, options)
}

struct ExternalBautaEntry {
    name: String,
    line: usize,
    config_path: Option<String>,
    explicit_underlying_proxy: Option<String>,
}

fn find_external_bauta_proxies(doc: &ProfileDocument) -> Vec<ExternalBautaEntry> {
    let mut entries = Vec::new();
    let mut line_no = doc.preamble.len();

    for section in &doc.sections {
        line_no += 1;
        if section.name.eq_ignore_ascii_case("Proxy") {
            for (offset, raw) in section.lines.iter().enumerate() {
                let cur_line = line_no + offset + 1;
                let Some(kv) = split_key_value_line(&raw.text) else {
                    continue;
                };
                let Ok(tokens) = split_csv_respecting_quotes_and_parens(kv.value) else {
                    continue;
                };
                if !tokens
                    .first()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("external"))
                {
                    continue;
                }

                let mut exec_val: Option<String> = None;
                let mut arg_tokens: Vec<String> = Vec::new();
                let mut explicit_underlying: Option<String> = None;

                for tok in &tokens[1..] {
                    let Some((k, v)) = try_split_option_kv(tok.trim()) else {
                        continue;
                    };
                    let key_lower = k.trim().to_ascii_lowercase().replace('_', "-");
                    let val = unquote_value(v);
                    match key_lower.as_str() {
                        "exec" => exec_val = Some(val),
                        "args" => arg_tokens.extend(split_shell_args(&val)),
                        "underlying-proxy" if !val.is_empty() => {
                            explicit_underlying = Some(val);
                        }
                        _ => {}
                    }
                }

                let Some(exec_path) = exec_val else {
                    continue;
                };
                if !exec_invokes_bauta(&exec_path) {
                    continue;
                }

                let config_path = extract_config_arg(&arg_tokens);
                entries.push(ExternalBautaEntry {
                    name: kv.key.to_owned(),
                    line: cur_line,
                    config_path,
                    explicit_underlying_proxy: explicit_underlying,
                });
            }
        }
        line_no += section.lines.len();
    }

    entries
}

fn exec_invokes_bauta(exec_path: &str) -> bool {
    let basename = exec_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(exec_path)
        .to_ascii_lowercase();
    basename.contains("bauta")
}

fn extract_config_arg(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--config" || arg == "-c" {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = arg.strip_prefix("--config=") {
            return Some(rest.to_owned());
        }
        if let Some(rest) = arg.strip_prefix("-c=") {
            return Some(rest.to_owned());
        }
        i += 1;
    }
    None
}

fn split_shell_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in s.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_ascii_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn collect_in_port_policies(doc: &ProfileDocument) -> BTreeMap<u16, String> {
    let mut map = BTreeMap::new();
    for section in doc
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("Rule"))
    {
        for raw in &section.lines {
            if is_blank_or_comment(&raw.text) {
                continue;
            }
            let (body, _) = split_inline_comment(&raw.text);
            let Ok(tokens) = split_csv_respecting_quotes_and_parens(body.trim()) else {
                continue;
            };
            if tokens.len() >= 3
                && tokens[0].trim().eq_ignore_ascii_case("IN-PORT")
                && let Ok(port) = tokens[1].trim().parse::<u16>()
            {
                let policy = unquote_value(&tokens[2]);
                if !policy.is_empty() {
                    map.entry(port).or_insert(policy);
                }
            }
        }
    }
    map
}

fn collect_local_port_proxies(doc: &ProfileDocument) -> BTreeMap<u16, String> {
    let mut map = BTreeMap::new();
    for section in doc
        .sections
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case("Proxy"))
    {
        for raw in &section.lines {
            let Some(kv) = split_key_value_line(&raw.text) else {
                continue;
            };
            let Ok(tokens) = split_csv_respecting_quotes_and_parens(kv.value) else {
                continue;
            };
            for tok in &tokens[1..] {
                if let Some((k, v)) = try_split_option_kv(tok.trim())
                    && k.trim().eq_ignore_ascii_case("local-port")
                    && let Ok(port) = unquote_value(v).parse::<u16>()
                {
                    map.entry(port).or_insert_with(|| kv.key.to_owned());
                }
            }
        }
    }
    map
}

fn parse_port_from_addr(addr: &str) -> Option<u16> {
    if let Ok(sock) = addr.trim().parse::<SocketAddr>() {
        return Some(sock.port());
    }
    addr.trim().rsplit_once(':')?.1.parse::<u16>().ok()
}

fn split_host_port(addr: &str, line_no: usize) -> Result<(String, u16), ConfigError> {
    let trimmed = addr.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        let host = match sock.ip() {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        };
        return Ok((host, sock.port()));
    }
    let Some((host_raw, port_raw)) = trimmed.rsplit_once(':') else {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("invalid bauta server.address '{trimmed}': expected host:port"),
        ));
    };
    let port = port_raw.parse::<u16>().map_err(|_| {
        ConfigError::at(
            line_no,
            "Proxy",
            format!("invalid port in bauta server.address '{trimmed}'"),
        )
    })?;
    if host_raw.is_empty() || port == 0 {
        return Err(ConfigError::at(
            line_no,
            "Proxy",
            format!("invalid bauta server.address '{trimmed}'"),
        ));
    }
    Ok((host_raw.to_owned(), port))
}

fn format_native_bauta_rhs(
    host: &str,
    port: u16,
    summary: &BautaTomlSummary,
    underlying_proxy: Option<&str>,
) -> String {
    let mut parts = vec!["bauta".to_owned(), host.to_owned(), port.to_string()];

    if let Some(username) = &summary.username {
        parts.push(format!("username={}", format_surge_value(username)));
    }
    if let Some(password) = &summary.password {
        parts.push(format!("password={}", format_surge_value(password)));
    }
    if let Some(sni) = &summary.sni {
        parts.push(format!("sni={}", format_surge_value(sni)));
    }
    if let Some(fp) = &summary.certificate_sha256 {
        parts.push(format!(
            "server-cert-fingerprint-sha256={}",
            format_surge_value(fp)
        ));
    }
    if let Some(fp) = &summary.ml_dsa_certificate_sha256 {
        parts.push(format!(
            "ml-dsa-cert-fingerprint-sha256={}",
            format_surge_value(fp)
        ));
    }
    if let Some(alg) = summary.ml_dsa_algorithm {
        parts.push(format!("ml-dsa-algorithm={}", alg.as_str()));
    }
    if let Some(ech) = &summary.ech_config {
        parts.push(format!("ech-config={}", format_surge_value(ech)));
    }
    if let Some(obfs) = &summary.obfuscation_key {
        parts.push(format!("obfuscation-key={}", format_surge_value(obfs)));
    }
    if summary.fec {
        parts.push("fec=true".to_owned());
    }
    if let Some(burst) = summary.fec_burst_mb {
        parts.push(format!("fec-burst-mb={burst}"));
    }
    if let Some(rate) = summary.fec_rate_mbps {
        parts.push(format!("fec-rate-mbps={rate}"));
    }
    if let Some(rtt) = summary.initial_rtt_ms {
        parts.push(format!("initial-rtt-ms={rtt}"));
    }
    if let Some(datapath @ (BautaDatapath::NetworkFramework | BautaDatapath::Socket)) =
        summary.datapath
    {
        parts.push(format!("datapath={}", datapath.as_str()));
    }
    if let Some(up) = underlying_proxy {
        parts.push(format!("underlying-proxy={}", format_surge_value(up)));
    }

    parts.join(", ")
}

/// Strips a TOML `#` comment outside double-quoted (`"..."`) and single-quoted (`'...'`) strings,
/// regardless of whether `#` is preceded by whitespace (for example `fec = true#comment`).
fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_toml_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    unquote_value(trimmed)
}
