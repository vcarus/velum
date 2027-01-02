//! First-class Surge `.sgmodule` parser and runtime overlay compiler preserving `default.conf`
//! CST rule slot indices (`V001`, `V003`).

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::compile::{parse_top_level_rule, strip_rule_platform_tag};
use crate::cst::{
    ProfileDocument, RawLine, VELUM_DISABLED_PREFIX, format_surge_value, is_blank_or_comment,
    is_rule_entry_line, split_csv_respecting_quotes_and_parens, split_inline_comment,
    split_key_value_line, unquote_value,
};
use crate::error::ConfigError;
use crate::model::{MODULE_OVERLAY_CST_INDEX, ParsedRuleLine, RuleExpr, RuleKind, VelumProfile};

/// Surge-only L7 HTTP-engine `[General]` keys skipped with a note when applying `.sgmodule`
/// overlays because Velum does not run an L7 MITM/HTTP engine (`V001`).
const SKIPPED_HTTP_ENGINE_GENERAL_KEYS: &[&str] = &[
    "always-raw-tcp-keywords",
    "always-raw-tcp-hosts",
    "force-http-engine-hosts",
];

/// Supported `[Rule]` head keywords accepted from `.sgmodule` overlays.
const SUPPORTED_MODULE_RULE_HEADS: &[&str] = &[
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

/// Parsed `#!` header metadata extracted from a Surge `.sgmodule` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SgModuleMeta {
    /// Display name from `#!name=...`.
    pub name: Option<String>,
    /// Short description from `#!desc=...`.
    pub description: Option<String>,
    /// Target OS restriction from `#!system=...` (for example `mac`, `ios`, `mac,ios`).
    pub system: Option<String>,
    /// Optional category from `#!category=...`.
    pub category: Option<String>,
    /// Default template argument values parsed from `#!arguments=key:default,...`.
    pub default_arguments: BTreeMap<String, String>,
}

/// Input descriptor for one `.sgmodule` overlay passed to
/// [`ProfileDocument::compile_with_modules`].
#[derive(Debug, Clone)]
pub struct SgModuleInput<'a> {
    /// Stable identifier or display label for diagnostics.
    pub id: &'a str,
    /// Raw `.sgmodule` file text.
    pub content: &'a str,
    /// Optional per-module argument overrides taking precedence over `#!arguments` defaults.
    pub arguments: &'a BTreeMap<String, String>,
}

/// Per-module outcome summary emitted by [`ProfileDocument::compile_with_modules`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SgModuleOverlayReport {
    /// Module identifier matching [`SgModuleInput::id`].
    pub id: String,
    /// Parsed `#!` header metadata.
    pub meta: SgModuleMeta,
    /// `true` when the module was evaluated for this platform (not skipped by `#!system`).
    pub applied: bool,
    /// Optional reason why the module was skipped (for example incompatible `#!system`).
    pub skipped_reason: Option<String>,
    /// Number of `[General]` keys applied from this module.
    pub general_keys_applied: usize,
    /// Number of `[Host]` entries added from this module.
    pub hosts_added: usize,
    /// Number of supported `[Rule]` entries spliced from this module.
    pub rules_added: usize,
    /// Out-of-scope Surge section names ignored inertly (`[MITM]`, `[Script]`, etc., `V001`).
    pub ignored_sections: Vec<String>,
    /// Raw active supported `[Rule]` lines contributed by this module for rule-engine compilation.
    #[serde(default)]
    pub rule_lines: Vec<String>,
    /// Informational notes emitted while applying this module.
    pub notes: Vec<String>,
}

/// Parses `#!` metadata header lines (`#!name`, `#!desc`, `#!system`, `#!category`, `#!arguments`)
/// from the preamble of a `.sgmodule` text before the first `[Section]` header.
#[must_use]
pub fn parse_sgmodule_meta(src: &str) -> SgModuleMeta {
    let mut meta = SgModuleMeta::default();
    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            break;
        }
        let Some(rest) = trimmed.strip_prefix("#!") else {
            continue;
        };
        let Some((raw_key, raw_val)) = rest.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "name" => meta.name = Some(val.to_owned()),
            "desc" | "description" => meta.description = Some(unescape_sgmodule_desc(val)),
            "system" => meta.system = Some(val.to_owned()),
            "category" => meta.category = Some(val.to_owned()),
            "arguments" => {
                parse_sgmodule_arguments(val, &mut meta.default_arguments);
            }
            _ => {}
        }
    }
    meta
}

/// Unescapes Surge `.sgmodule` `#!desc` inline escape sequences (`\n`, `\t`, `\\`) so multi-line
/// module descriptions render with real line breaks instead of literal `\n` tokens (`V011`).
#[must_use]
pub fn unescape_sgmodule_desc(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => {}
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns `true` when `#!system=<raw_system>` permits applying the module on the current OS.
#[must_use]
pub fn sgmodule_system_matches_current_os(raw_system: &str) -> bool {
    let tokens: Vec<String> = raw_system
        .split([',', ' ', '\t', '/'])
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return true;
    }
    let has_mac = tokens.iter().any(|t| t == "mac" || t == "macos");
    let has_ios = tokens.iter().any(|t| t == "ios");
    let has_tvos = tokens.iter().any(|t| t == "tvos");
    if cfg!(target_os = "ios") {
        has_ios || (!has_mac && !has_tvos)
    } else if cfg!(target_os = "tvos") {
        has_tvos || (!has_mac && !has_ios)
    } else {
        // Desktop targets (macOS and Linux CI/lab) share Surge's macOS module target model.
        !((has_ios || has_tvos) && !has_mac)
    }
}

/// Expands `{{{arg}}}` placeholders using `#!arguments` defaults overridden by `overrides`,
/// sanitizing any embedded CR/LF bytes to spaces so substitutions cannot inject extra lines.
#[must_use]
pub fn substitute_sgmodule_arguments(
    src: &str,
    defaults: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> String {
    if !src.contains("{{{") {
        return src.to_owned();
    }
    let mut out = String::with_capacity(src.len());
    let mut cursor = src;
    while let Some(open) = cursor.find("{{{") {
        out.push_str(&cursor[..open]);
        let after_open = &cursor[open + 3..];
        if let Some(close) = after_open.find("}}}") {
            let key = after_open[..close].trim();
            if let Some(val) = overrides.get(key).or_else(|| defaults.get(key)) {
                out.push_str(&sanitize_inline_value(val));
            } else {
                out.push_str(&cursor[open..open + 3 + close + 3]);
            }
            cursor = &after_open[close + 3..];
        } else {
            out.push_str(&cursor[open..]);
            return out;
        }
    }
    out.push_str(cursor);
    out
}

impl ProfileDocument {
    /// Compiles this profile CST with ordered `.sgmodule` overlays applied purely in memory without
    /// mutating the on-disk profile CST or shifting any user rule `cst_index` (`V001`, `V003`).
    ///
    /// `[General]` (`%APPEND%`, `%INSERT%`, plain keys), `[Host]`, `[Proxy]`, and `[Proxy Group]`
    /// overlays are merged onto a cloned CST before compilation while `[Rule]` stays untouched in
    /// the clone so every base rule preserves its exact `0..self.rule_count()` `cst_index`.
    /// Supported `[Rule]` entries from enabled modules are then spliced into `VelumProfile.rules`
    /// immediately before the first `FINAL` rule with `cst_index = MODULE_OVERLAY_CST_INDEX` and
    /// `source_module = Some(module.id)`.
    pub fn compile_with_modules(
        &self,
        modules: &[SgModuleInput<'_>],
    ) -> Result<(VelumProfile, Vec<SgModuleOverlayReport>), ConfigError> {
        if modules.is_empty() {
            return Ok((self.compile()?, Vec::new()));
        }

        let mut working = self.clone();
        let mut reports = Vec::with_capacity(modules.len());
        let mut spliced_rules: Vec<ParsedRuleLine> = Vec::new();
        let mut extra_warnings = Vec::new();

        let mut existing_hosts: HashSet<String> = working
            .sections
            .iter()
            .filter(|s| s.name.eq_ignore_ascii_case("Host"))
            .flat_map(|s| s.lines.iter())
            .filter_map(|l| split_key_value_line(&l.text))
            .map(|kv| kv.key.to_ascii_lowercase())
            .collect();
        let mut existing_rules: HashSet<String> = working
            .sections
            .iter()
            .filter(|s| s.name.eq_ignore_ascii_case("Rule"))
            .flat_map(|s| s.lines.iter())
            .filter(|l| is_rule_entry_line(&l.text))
            .map(|l| l.text.trim().to_ascii_lowercase())
            .collect();

        for module in modules {
            let meta = parse_sgmodule_meta(module.content);
            let mut report = SgModuleOverlayReport {
                id: module.id.to_owned(),
                meta: meta.clone(),
                applied: true,
                skipped_reason: None,
                general_keys_applied: 0,
                hosts_added: 0,
                rules_added: 0,
                ignored_sections: Vec::new(),
                rule_lines: Vec::new(),
                notes: Vec::new(),
            };

            if let Some(sys) = &meta.system
                && !sgmodule_system_matches_current_os(sys)
            {
                let reason = format!(
                    "skipped module '{}': #!system={sys} does not target this platform",
                    module.id
                );
                report.applied = false;
                report.skipped_reason = Some(reason.clone());
                report.notes.push(reason);
                reports.push(report);
                continue;
            }

            let expanded = substitute_sgmodule_arguments(
                module.content,
                &meta.default_arguments,
                module.arguments,
            );
            let module_doc = ProfileDocument::parse(&expanded)?;

            for section in &module_doc.sections {
                if section.name.eq_ignore_ascii_case("General") {
                    apply_module_general(&mut working, module.id, &section.lines, &mut report)?;
                } else if section.name.eq_ignore_ascii_case("Host") {
                    for raw in &section.lines {
                        if is_blank_or_comment(&raw.text) {
                            continue;
                        }
                        let Some(kv) = split_key_value_line(&raw.text) else {
                            continue;
                        };
                        if existing_hosts.insert(kv.key.to_ascii_lowercase()) {
                            working.upsert_host_line(kv.key, kv.value);
                            report.hosts_added += 1;
                        }
                    }
                } else if section.name.eq_ignore_ascii_case("Proxy") {
                    for raw in &section.lines {
                        if is_blank_or_comment(&raw.text) {
                            continue;
                        }
                        if let Some(kv) = split_key_value_line(&raw.text) {
                            working.upsert_proxy_line(kv.key, kv.value);
                        }
                    }
                } else if section.name.eq_ignore_ascii_case("Proxy Group") {
                    for raw in &section.lines {
                        if is_blank_or_comment(&raw.text) {
                            continue;
                        }
                        if let Some(kv) = split_key_value_line(&raw.text) {
                            working.upsert_proxy_group_line(kv.key, kv.value);
                        }
                    }
                } else if section.name.eq_ignore_ascii_case("Rule") {
                    for (offset, raw) in section.lines.iter().enumerate() {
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
                                "module '{}': skipped malformed [Rule] line '{body}'",
                                module.id
                            ));
                            continue;
                        };
                        let head = tokens
                            .first()
                            .map(|s| s.trim().to_ascii_uppercase())
                            .unwrap_or_default();
                        if !SUPPORTED_MODULE_RULE_HEADS.contains(&head.as_str()) {
                            report.notes.push(format!(
                                "module '{}': skipped unsupported [Rule] type '{head}'",
                                module.id
                            ));
                            continue;
                        }
                        let key_norm = trimmed.to_ascii_lowercase();
                        if !existing_rules.insert(key_norm) {
                            continue;
                        }
                        // Compile with `cst_index = MODULE_OVERLAY_CST_INDEX` (`u32::MAX`) and
                        // `source_module = Some(module.id)` so Swift `Int` never overflows and
                        // GUI/RPC mutations never confuse overlay rules with `default.conf` slots
                        // (`V003`).
                        match parse_top_level_rule(
                            body,
                            offset + 1,
                            MODULE_OVERLAY_CST_INDEX,
                            true,
                            &mut extra_warnings,
                        ) {
                            Ok(Some(mut parsed_rule)) => {
                                parsed_rule.source_module = Some(module.id.to_owned());
                                spliced_rules.push(parsed_rule);
                                report.rule_lines.push(trimmed.to_owned());
                                report.rules_added += 1;
                            }
                            Ok(None) => {
                                report.notes.push(format!(
                                    "module '{}': skipped unsupported [Rule] type '{head}'",
                                    module.id
                                ));
                            }
                            Err(err) => {
                                report.notes.push(format!(
                                    "module '{}': skipped invalid [Rule] line ({err})",
                                    module.id
                                ));
                            }
                        }
                    }
                } else {
                    report.ignored_sections.push(section.name.clone());
                    report.notes.push(format!(
                        "module '{}': skipped out-of-scope section '[{}]' (V001)",
                        module.id, section.name
                    ));
                }
            }

            reports.push(report);
        }

        let mut profile = working.compile()?;
        profile.warnings.extend(extra_warnings);

        if !spliced_rules.is_empty() {
            let insert_pos = profile
                .rules
                .iter()
                .position(|r| {
                    r.enabled
                        && matches!(
                            r.expr,
                            RuleExpr::Leaf {
                                kind: RuleKind::Final,
                                ..
                            }
                        )
                })
                .unwrap_or(profile.rules.len());
            profile.rules.splice(insert_pos..insert_pos, spliced_rules);
        }

        Ok((profile, reports))
    }
}

fn apply_module_general(
    doc: &mut ProfileDocument,
    label: &str,
    lines: &[RawLine],
    report: &mut SgModuleOverlayReport,
) -> Result<(), ConfigError> {
    for raw in lines {
        if is_blank_or_comment(&raw.text) {
            continue;
        }
        let Some(kv) = split_key_value_line(&raw.text) else {
            continue;
        };
        let key_lower = kv.key.to_ascii_lowercase();
        if SKIPPED_HTTP_ENGINE_GENERAL_KEYS.contains(&key_lower.as_str()) {
            report.notes.push(format!(
                "module '{label}': skipped Surge HTTP-engine [General] key '{}'",
                kv.key
            ));
            continue;
        }

        if let Some(rest) = strip_directive_prefix(kv.value, "%APPEND%") {
            let new_tokens = parse_csv_tokens(rest)?;
            let existing_tokens = doc
                .get_general_raw(kv.key)
                .map(parse_csv_tokens)
                .transpose()?
                .unwrap_or_default();
            let merged = merge_csv_dedup(&existing_tokens, &new_tokens);
            doc.set_general_key(kv.key, &merged);
            report.general_keys_applied += 1;
        } else if let Some(rest) = strip_directive_prefix(kv.value, "%INSERT%") {
            let new_tokens = parse_csv_tokens(rest)?;
            let existing_tokens = doc
                .get_general_raw(kv.key)
                .map(parse_csv_tokens)
                .transpose()?
                .unwrap_or_default();
            let merged = merge_csv_dedup(&new_tokens, &existing_tokens);
            doc.set_general_key(kv.key, &merged);
            report.general_keys_applied += 1;
        } else {
            doc.set_general_key(kv.key, kv.value);
            report.general_keys_applied += 1;
        }
    }
    Ok(())
}

fn parse_sgmodule_arguments(raw: &str, out: &mut BTreeMap<String, String>) {
    let Ok(items) = split_csv_respecting_quotes_and_parens(raw) else {
        return;
    };
    for item in items {
        let trimmed = item.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            if !key.is_empty() {
                out.insert(key.to_owned(), unquote_value(v));
            }
        }
    }
}

fn strip_directive_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let trimmed = s.trim_start();
    if trimmed.len() >= prefix.len() && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(trimmed[prefix.len()..].trim_start())
    } else {
        None
    }
}

fn parse_csv_tokens(raw: &str) -> Result<Vec<String>, ConfigError> {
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

fn sanitize_inline_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_cr = false;
    for ch in s.chars() {
        if ch == '\r' {
            out.push(' ');
            prev_cr = true;
        } else if ch == '\n' {
            if !prev_cr {
                out.push(' ');
            }
            prev_cr = false;
        } else {
            out.push(ch);
            prev_cr = false;
        }
    }
    out
}
