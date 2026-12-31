//! Surge `.conf` migration to native Velum profiles, converting `external` `bauta` policies into
//! first-class `bauta` entries while preserving comments, ordering, and safe defaults (V001).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::compile::{parse_ml_dsa_alg, try_split_option_kv};
use crate::cst::{
    ProfileDocument, format_surge_value, is_blank_or_comment,
    split_csv_respecting_quotes_and_parens, split_inline_comment, split_key_value_line,
    unquote_value,
};
use crate::error::{ConfigError, ProfileWarning, WarningCode};
use crate::model::MlDsaAlgorithm;

/// Known supported Velum section names (everything else is reported as a skipped Surge section).
const SUPPORTED_SECTIONS: &[&str] = &["General", "Proxy", "Proxy Group", "Rule", "Host"];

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

/// Migration summary produced by [`import_surge_profile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Proxies converted from Surge `external` `bauta` to native `bauta`.
    pub converted_proxies: Vec<ConvertedProxy>,
    /// Unsupported Surge-only section names kept inert in the output CST.
    pub skipped_sections: Vec<String>,
    /// `true` when `udp-policy-not-supported-behaviour = REJECT` was added because it was absent.
    pub added_udp_reject_default: bool,
    /// Actionable warnings collected during conversion and compilation.
    pub warnings: Vec<ProfileWarning>,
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
    let mut doc = ProfileDocument::parse(src)?;
    let mut report = ImportReport::default();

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

        let Some(summary) = bauta_configs.get(&cfg_path) else {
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

    for section in &doc.sections {
        if !SUPPORTED_SECTIONS
            .iter()
            .any(|supported| section.name.eq_ignore_ascii_case(supported))
        {
            report.skipped_sections.push(section.name.clone());
        }
    }

    // Fold compilation warnings (skipped sections, unsupported proxies, ignored general keys) into
    // the migration report while validating the resulting profile.
    let compiled = doc.compile()?;
    report.warnings.extend(compiled.warnings);

    Ok((doc, report))
}

/// Convenience wrapper around [`import_surge_profile`] accepting raw `bauta.toml` file contents
/// keyed by config path.
pub fn import_surge_profile_with_raw_toml(
    src: &str,
    bauta_toml_texts: &BTreeMap<String, String>,
) -> Result<(ProfileDocument, ImportReport), ConfigError> {
    let mut parsed = BTreeMap::new();
    for (path, text) in bauta_toml_texts {
        let summary = BautaTomlSummary::from_toml_str(text).map_err(|err| {
            ConfigError::new(format!("failed to parse bauta config '{path}': {err}"))
        })?;
        parsed.insert(path.clone(), summary);
    }
    import_surge_profile(src, &parsed)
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
