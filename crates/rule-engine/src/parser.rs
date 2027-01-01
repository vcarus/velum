//! Surge `[Rule]`, `RULE-SET`, and `DOMAIN-SET` text parsers into compiled rule structures (V001).

use std::collections::HashMap;
use std::sync::Arc;

use crate::trie::trim_domain;
use crate::{
    CompileWarning, CompiledRule, CompiledRuleKind, Condition, DomainSetMatcher, DomainTrie,
    IpCidrNet, PortSpec, ProtocolPredicate, RuleAction, RuleParseError, RuleSetEntry,
};

/// Built-in Surge `RULE-SET,LAN` entries covering loopback, RFC 1918, RFC 6598 CGNAT, link-local,
/// multicast, and `.local` / `home.arpa` hostnames (excluding `198.18.0.0/15` Fake-IPs).
const BUILTIN_RULESET_LAN: &str = "\
DOMAIN,localhost
DOMAIN-SUFFIX,local
DOMAIN-SUFFIX,home.arpa
IP-CIDR,127.0.0.0/8,no-resolve
IP-CIDR,10.0.0.0/8,no-resolve
IP-CIDR,100.64.0.0/10,no-resolve
IP-CIDR,169.254.0.0/16,no-resolve
IP-CIDR,172.16.0.0/12,no-resolve
IP-CIDR,192.168.0.0/16,no-resolve
IP-CIDR,224.0.0.0/4,no-resolve
IP-CIDR,255.255.255.255/32,no-resolve
IP-CIDR6,::1/128,no-resolve
IP-CIDR6,fc00::/7,no-resolve
IP-CIDR6,fe80::/10,no-resolve
IP-CIDR6,ff00::/8,no-resolve
";

/// Built-in Surge `RULE-SET,SYSTEM` entries covering macOS network/time/push/captive daemons.
const BUILTIN_RULESET_SYSTEM: &str = "\
PROCESS-NAME,mDNSResponder
PROCESS-NAME,apsd
PROCESS-NAME,netbiosd
PROCESS-NAME,timed
PROCESS-NAME,configd
PROCESS-NAME,SystemUIServer
PROCESS-NAME,sharingd
PROCESS-NAME,rapportd
PROCESS-NAME,WiFiAgent
PROCESS-NAME,airportd
DOMAIN,captive.apple.com
DOMAIN,time.apple.com
DOMAIN-SUFFIX,push.apple.com
";

/// Returns the static payload for Surge's built-in `LAN` and `SYSTEM` `RULE-SET` keywords.
#[must_use]
pub fn builtin_rule_set_text(name: &str) -> Option<&'static str> {
    if name.trim().eq_ignore_ascii_case("LAN") {
        Some(BUILTIN_RULESET_LAN)
    } else if name.trim().eq_ignore_ascii_case("SYSTEM") {
        Some(BUILTIN_RULESET_SYSTEM)
    } else {
        None
    }
}

/// Maximum logical combinator (`AND`/`OR`/`NOT`) nesting depth allowed during parsing to prevent
/// stack overflow on crafted or untrusted remote `RULE-SET` payloads.
pub const MAX_RULE_NESTING_DEPTH: usize = 32;

/// Unsupported Surge rule types skipped with a compile warning per Plan Audit M4.
const SKIPPED_RULE_TYPES: [&str; 9] = [
    "URL-REGEX",
    "USER-AGENT",
    "DOMAIN-REGEX",
    "SUBNET",
    "CELLULAR-RADIO",
    "DEST-IP",
    "NETWORK-TYPE",
    "WIFI-SSID",
    "SCRIPT",
];

/// Pre-loaded external `DOMAIN-SET` and `RULE-SET` payloads referenced by `[Rule]` lines.
#[derive(Debug, Default, Clone)]
pub struct RuleResources {
    /// Compiled `DOMAIN-SET` matchers keyed by resource name or URL.
    pub domain_sets: HashMap<String, Arc<DomainSetMatcher>>,
    /// Raw `RULE-SET` text bodies keyed by resource name or URL.
    pub rule_sets: HashMap<String, String>,
}

impl RuleResources {
    /// Creates an empty resource map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a compiled `DOMAIN-SET` matcher under `name`.
    pub fn insert_domain_set(&mut self, name: impl Into<String>, matcher: Arc<DomainSetMatcher>) {
        self.domain_sets.insert(name.into(), matcher);
    }

    /// Parses and inserts a `DOMAIN-SET` payload text under `name`.
    pub fn insert_domain_set_text(&mut self, name: impl Into<String>, text: &str) {
        self.domain_sets
            .insert(name.into(), Arc::new(parse_domain_set_matcher(text)));
    }

    /// Inserts a raw `RULE-SET` text body under `name`.
    pub fn insert_rule_set_text(&mut self, name: impl Into<String>, text: impl Into<String>) {
        self.rule_sets.insert(name.into(), text.into());
    }
}

/// Outcome of parsing one line in a `[Rule]` section.
#[derive(Debug, Clone)]
pub enum ParsedRuleLine {
    /// Blank line or comment.
    Skip,
    /// Unsupported rule type skipped with a non-fatal warning.
    Warning(CompileWarning),
    /// Compiled rule together with any warnings collected while compiling a referenced `RULE-SET`.
    Rule {
        /// Compiled top-level rule (its `index` is finalized when added to a snapshot).
        rule: CompiledRule,
        /// Non-fatal warnings emitted while compiling any embedded `RULE-SET`.
        warnings: Vec<CompileWarning>,
    },
}

/// Compiles a Surge `DOMAIN-SET` text payload into a [`DomainTrie`].
///
/// Lines beginning with `.` (for example `.example.com`) match `example.com` and any subdomain;
/// lines without a leading dot match the exact domain only. Comments (`#`, `//`, `;`) and blank
/// lines are ignored.
#[must_use]
pub fn parse_domain_set(text: &str) -> DomainTrie {
    let mut trie = DomainTrie::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let rank = u32::try_from(idx).unwrap_or(u32::MAX - 1);
        if let Some(suffix) = line.strip_prefix('.') {
            trie.insert_suffix(suffix, rank);
        } else {
            trie.insert_exact(line, rank);
        }
    }
    trie.shrink_to_fit();
    trie
}

/// Compiles a Surge `DOMAIN-SET` text payload into a compact [`DomainSetMatcher`].
///
/// Matches the exact semantics of [`parse_domain_set`] while storing all normalized domains in one
/// contiguous byte slab with open-addressed hash tables (V001).
#[must_use]
pub fn parse_domain_set_matcher(text: &str) -> DomainSetMatcher {
    DomainSetMatcher::from_text(text)
}

/// Compiles a Surge `RULE-SET` text payload into ordered entries and non-fatal warnings.
///
/// Unknown or unsupported Surge rule types (such as `URL-REGEX` or `USER-AGENT`) emit a
/// [`CompileWarning`] and are skipped rather than failing compilation (V001).
#[must_use]
pub fn parse_rule_set(
    name: impl Into<Arc<str>>,
    text: &str,
    force_no_resolve: bool,
) -> (Vec<RuleSetEntry>, Vec<CompileWarning>) {
    let set_name: Arc<str> = name.into();
    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let Some(cleaned) = filter_and_strip_platform_tag(raw_line) else {
            continue;
        };
        let line = strip_inline_comment(&cleaned).trim();
        if line.is_empty() {
            continue;
        }
        match parse_rule_set_entry(line, line_no, &set_name, force_no_resolve) {
            RuleSetLineResult::Entry(entry) => entries.push(entry),
            RuleSetLineResult::Warning(warning) => warnings.push(warning),
        }
    }

    (entries, warnings)
}

/// Parses one line from a Surge `[Rule]` section into a [`ParsedRuleLine`].
pub fn parse_rule_line(
    raw_line: &str,
    source_line: u32,
    resources: &RuleResources,
) -> Result<ParsedRuleLine, RuleParseError> {
    let Some(cleaned) = filter_and_strip_platform_tag(raw_line) else {
        return Ok(ParsedRuleLine::Skip);
    };
    let line = strip_inline_comment(&cleaned).trim();
    if line.is_empty() {
        return Ok(ParsedRuleLine::Skip);
    }

    let tokens =
        split_top_level_commas(line).map_err(|msg| RuleParseError::new(source_line, msg))?;
    let Some(rule_type_raw) = tokens.first() else {
        return Ok(ParsedRuleLine::Skip);
    };
    let rule_type = rule_type_raw.trim().to_ascii_uppercase();

    if is_skipped_rule_type(&rule_type) {
        return Ok(ParsedRuleLine::Warning(CompileWarning {
            line: source_line,
            source: None,
            message: format!("skipped unsupported rule type '{rule_type}'"),
        }));
    }

    if rule_type == "FINAL" {
        if tokens.len() < 2 {
            return Err(RuleParseError::new(
                source_line,
                "FINAL rule requires a policy target",
            ));
        }
        let action = RuleAction::from_policy_name(unquote_token(tokens[1]));
        let dns_failed = tokens[2..]
            .iter()
            .any(|opt| unquote_token(opt).eq_ignore_ascii_case("dns-failed"));
        return Ok(ParsedRuleLine::Rule {
            rule: CompiledRule {
                index: 0,
                source_line,
                summary: Arc::from(line),
                kind: CompiledRuleKind::Final { dns_failed },
                action,
                pre_matching: false,
            },
            warnings: Vec::new(),
        });
    }

    if tokens.len() < 3 {
        return Err(RuleParseError::new(
            source_line,
            format!("rule '{rule_type}' requires operand and policy"),
        ));
    }

    let operand = unquote_token(tokens[1]);
    let action = RuleAction::from_policy_name(unquote_token(tokens[2]));
    let options = &tokens[3..];
    let no_resolve = has_option(options, "no-resolve");
    let pre_matching = has_option(options, "pre-matching");

    if rule_type == "RULE-SET" {
        let mut warnings = Vec::new();
        let rules = if let Some(body) = resources
            .rule_sets
            .get(operand)
            .map(String::as_str)
            .or_else(|| builtin_rule_set_text(operand))
        {
            let (entries, mut set_warnings) = parse_rule_set(operand, body, no_resolve);
            warnings.append(&mut set_warnings);
            entries
        } else {
            warnings.push(CompileWarning {
                line: source_line,
                source: Some(Arc::from(operand)),
                message: format!("RULE-SET '{operand}' payload not loaded; compiled empty"),
            });
            Vec::new()
        };
        return Ok(ParsedRuleLine::Rule {
            rule: CompiledRule {
                index: 0,
                source_line,
                summary: Arc::from(line),
                kind: CompiledRuleKind::RuleSet {
                    name: Arc::from(operand),
                    rules,
                    force_no_resolve: no_resolve,
                },
                action,
                pre_matching,
            },
            warnings,
        });
    }

    if rule_type == "DOMAIN-SET" {
        let mut warnings = Vec::new();
        let matcher = if let Some(existing) = resources.domain_sets.get(operand) {
            Arc::clone(existing)
        } else {
            warnings.push(CompileWarning {
                line: source_line,
                source: Some(Arc::from(operand)),
                message: format!("DOMAIN-SET '{operand}' payload not loaded; compiled empty"),
            });
            Arc::new(DomainSetMatcher::new())
        };
        return Ok(ParsedRuleLine::Rule {
            rule: CompiledRule {
                index: 0,
                source_line,
                summary: Arc::from(line),
                kind: CompiledRuleKind::Match(Condition::DomainSet {
                    name: Arc::from(operand),
                    matcher,
                }),
                action,
                pre_matching,
            },
            warnings,
        });
    }

    let condition = parse_condition(&rule_type, operand, no_resolve, source_line, resources, 0)?;
    Ok(ParsedRuleLine::Rule {
        rule: CompiledRule {
            index: 0,
            source_line,
            summary: Arc::from(line),
            kind: CompiledRuleKind::Match(condition),
            action,
            pre_matching,
        },
        warnings: Vec::new(),
    })
}

/// Parses an entire `[Rule]` section text into compiled rules and compile warnings.
pub fn parse_rules_text(
    text: &str,
    resources: &RuleResources,
) -> Result<(Vec<CompiledRule>, Vec<CompileWarning>), RuleParseError> {
    let mut rules = Vec::new();
    let mut warnings = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        match parse_rule_line(raw_line, line_no, resources)? {
            ParsedRuleLine::Skip => {}
            ParsedRuleLine::Warning(w) => warnings.push(w),
            ParsedRuleLine::Rule {
                mut rule,
                warnings: mut rule_warnings,
            } => {
                rule.index = rules.len();
                rules.push(rule);
                warnings.append(&mut rule_warnings);
            }
        }
    }
    Ok((rules, warnings))
}

enum RuleSetLineResult {
    Entry(RuleSetEntry),
    Warning(CompileWarning),
}

fn parse_rule_set_entry(
    line: &str,
    line_no: u32,
    set_name: &Arc<str>,
    force_no_resolve: bool,
) -> RuleSetLineResult {
    let tokens = match split_top_level_commas(line) {
        Ok(t) => t,
        Err(msg) => {
            return RuleSetLineResult::Warning(CompileWarning {
                line: line_no,
                source: Some(Arc::clone(set_name)),
                message: format!("skipped malformed RULE-SET line: {msg}"),
            });
        }
    };
    let Some(first) = tokens.first() else {
        return RuleSetLineResult::Warning(CompileWarning {
            line: line_no,
            source: Some(Arc::clone(set_name)),
            message: "empty RULE-SET line".to_owned(),
        });
    };

    if tokens.len() < 2 {
        return RuleSetLineResult::Warning(CompileWarning {
            line: line_no,
            source: Some(Arc::clone(set_name)),
            message: format!("skipped unrecognized RULE-SET entry '{line}'"),
        });
    }

    let rule_type = first.trim().to_ascii_uppercase();
    if is_skipped_rule_type(&rule_type) {
        return RuleSetLineResult::Warning(CompileWarning {
            line: line_no,
            source: Some(Arc::clone(set_name)),
            message: format!("skipped unsupported RULE-SET type '{rule_type}'"),
        });
    }

    let operand = unquote_token(tokens[1]);
    let no_resolve = force_no_resolve || has_option(&tokens[2..], "no-resolve");
    let empty_resources = RuleResources::new();

    match parse_condition(
        &rule_type,
        operand,
        no_resolve,
        line_no,
        &empty_resources,
        0,
    ) {
        Ok(condition) => RuleSetLineResult::Entry(RuleSetEntry {
            condition,
            source_line: line_no,
            summary: Arc::from(line),
        }),
        Err(err) => RuleSetLineResult::Warning(CompileWarning {
            line: line_no,
            source: Some(Arc::clone(set_name)),
            message: format!(
                "skipped unsupported or invalid RULE-SET entry: {}",
                err.message
            ),
        }),
    }
}

fn parse_condition(
    rule_type_upper: &str,
    operand: &str,
    no_resolve: bool,
    source_line: u32,
    resources: &RuleResources,
    depth: usize,
) -> Result<Condition, RuleParseError> {
    if depth > MAX_RULE_NESTING_DEPTH {
        return Err(RuleParseError::new(
            source_line,
            format!("rule nesting depth exceeds maximum of {MAX_RULE_NESTING_DEPTH}"),
        ));
    }

    let operand = unquote_token(operand);
    let cond = match rule_type_upper {
        "DOMAIN" => {
            let clean = trim_domain(operand).to_ascii_lowercase();
            if clean.is_empty() {
                return Err(RuleParseError::new(source_line, "empty DOMAIN operand"));
            }
            Condition::Domain(clean)
        }
        "DOMAIN-SUFFIX" => {
            let clean = trim_domain(operand.trim_start_matches('.')).to_ascii_lowercase();
            if clean.is_empty() {
                return Err(RuleParseError::new(
                    source_line,
                    "empty DOMAIN-SUFFIX operand",
                ));
            }
            Condition::DomainSuffix(clean)
        }
        "DOMAIN-KEYWORD" => {
            let clean = operand.trim().to_ascii_lowercase();
            if clean.is_empty() {
                return Err(RuleParseError::new(
                    source_line,
                    "empty DOMAIN-KEYWORD operand",
                ));
            }
            Condition::DomainKeyword(clean)
        }
        "DOMAIN-WILDCARD" => {
            let clean = trim_domain(operand).to_ascii_lowercase();
            if clean.is_empty() {
                return Err(RuleParseError::new(
                    source_line,
                    "empty DOMAIN-WILDCARD operand",
                ));
            }
            Condition::DomainWildcard(clean)
        }
        "DOMAIN-SET" => {
            if operand.is_empty() {
                return Err(RuleParseError::new(source_line, "empty DOMAIN-SET operand"));
            }
            let matcher = resources
                .domain_sets
                .get(operand)
                .map_or_else(|| Arc::new(DomainSetMatcher::new()), Arc::clone);
            Condition::DomainSet {
                name: Arc::from(operand),
                matcher,
            }
        }
        "RULE-SET" => {
            if operand.is_empty() {
                return Err(RuleParseError::new(source_line, "empty RULE-SET operand"));
            }
            let sub_conds = match resources
                .rule_sets
                .get(operand)
                .map(String::as_str)
                .or_else(|| builtin_rule_set_text(operand))
            {
                Some(body) => {
                    let (entries, _warnings) = parse_rule_set(operand, body, no_resolve);
                    entries.into_iter().map(|e| e.condition).collect()
                }
                None => Vec::new(),
            };
            Condition::Or(sub_conds)
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let net = IpCidrNet::parse(operand)
                .map_err(|e| RuleParseError::new(source_line, e.message))?;
            Condition::IpCidr { net, no_resolve }
        }
        "SRC-IP" => {
            let net = IpCidrNet::parse(operand)
                .map_err(|e| RuleParseError::new(source_line, e.message))?;
            Condition::SrcIpCidr(net)
        }
        "GEOIP" => {
            let code = operand.trim().to_ascii_uppercase();
            if code.is_empty() {
                return Err(RuleParseError::new(source_line, "empty GEOIP country code"));
            }
            Condition::GeoIp {
                country_code: code,
                no_resolve,
            }
        }
        "IP-ASN" => {
            let asn = operand.trim().parse::<u32>().map_err(|_| {
                RuleParseError::new(source_line, format!("invalid IP-ASN value '{operand}'"))
            })?;
            Condition::IpAsn { asn, no_resolve }
        }
        "PROCESS-NAME" => {
            let proc_name = operand.trim();
            if proc_name.is_empty() {
                return Err(RuleParseError::new(source_line, "empty PROCESS-NAME value"));
            }
            Condition::ProcessName(proc_name.to_owned())
        }
        "IN-PORT" => {
            let spec = PortSpec::parse(operand)
                .map_err(|e| RuleParseError::new(source_line, e.message))?;
            Condition::InPort(spec)
        }
        "DEST-PORT" => {
            let spec = PortSpec::parse(operand)
                .map_err(|e| RuleParseError::new(source_line, e.message))?;
            Condition::DestPort(spec)
        }
        "PROTOCOL" => {
            let pred = ProtocolPredicate::parse(operand)
                .map_err(|e| RuleParseError::new(source_line, e.message))?;
            Condition::Protocol(pred)
        }
        "AND" => {
            let items = parse_subconditions(operand, source_line, resources, depth)?;
            if items.is_empty() {
                return Err(RuleParseError::new(
                    source_line,
                    "AND rule requires at least one sub-condition",
                ));
            }
            Condition::And(items)
        }
        "OR" => {
            let items = parse_subconditions(operand, source_line, resources, depth)?;
            if items.is_empty() {
                return Err(RuleParseError::new(
                    source_line,
                    "OR rule requires at least one sub-condition",
                ));
            }
            Condition::Or(items)
        }
        "NOT" => {
            let mut items = parse_subconditions(operand, source_line, resources, depth)?;
            if items.len() != 1 {
                return Err(RuleParseError::new(
                    source_line,
                    "NOT rule requires exactly one sub-condition",
                ));
            }
            Condition::Not(Box::new(items.remove(0)))
        }
        other => {
            return Err(RuleParseError::new(
                source_line,
                format!("unknown rule type '{other}'"),
            ));
        }
    };

    Ok(if no_resolve {
        cond.with_no_resolve()
    } else {
        cond
    })
}

fn parse_subconditions(
    operand: &str,
    source_line: u32,
    resources: &RuleResources,
    depth: usize,
) -> Result<Vec<Condition>, RuleParseError> {
    let next_depth = depth + 1;
    if next_depth > MAX_RULE_NESTING_DEPTH {
        return Err(RuleParseError::new(
            source_line,
            format!("rule nesting depth exceeds maximum of {MAX_RULE_NESTING_DEPTH}"),
        ));
    }

    let inner = strip_outer_parens(operand.trim()).ok_or_else(|| {
        RuleParseError::new(source_line, "combinator operand must be parenthesized")
    })?;
    let parts =
        split_top_level_commas(inner).map_err(|msg| RuleParseError::new(source_line, msg))?;
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let sub_inner = strip_outer_parens(part.trim()).ok_or_else(|| {
            RuleParseError::new(
                source_line,
                format!("sub-condition '{part}' must be parenthesized"),
            )
        })?;
        let sub_tokens = split_top_level_commas(sub_inner)
            .map_err(|msg| RuleParseError::new(source_line, msg))?;
        if sub_tokens.len() < 2 {
            return Err(RuleParseError::new(
                source_line,
                format!("sub-condition '{sub_inner}' requires type and operand"),
            ));
        }
        let sub_type = unquote_token(sub_tokens[0]).to_ascii_uppercase();
        let sub_operand = unquote_token(sub_tokens[1]);
        let sub_no_resolve = has_option(&sub_tokens[2..], "no-resolve");
        out.push(parse_condition(
            &sub_type,
            sub_operand,
            sub_no_resolve,
            source_line,
            resources,
            next_depth,
        )?);
    }
    Ok(out)
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('(')?.strip_suffix(')')?;
    // Verify the opening parenthesis matches the closing one at the end rather than earlier.
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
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
                depth = depth.checked_sub(1)?;
            }
            _ => {}
        }
    }
    (depth == 0 && !in_quotes).then_some(inner)
}

fn split_top_level_commas(input: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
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
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| "unmatched closing parenthesis".to_owned())?;
            }
            ',' if depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err("unclosed double quote in rule expression".to_owned());
    }
    if depth != 0 {
        return Err("unclosed parenthesis in rule expression".to_owned());
    }
    parts.push(&input[start..]);
    Ok(parts)
}

/// Strips Surge platform tags (`#!macos-only`, `#!ios-only`, `#!tvos-only`), whether separated by
/// whitespace or directly attached to an option (`pre-matching#!macos-only`). Returns `None` when
/// the tag targets a different OS so callers skip compiling the rule on this platform.
fn filter_and_strip_platform_tag(raw_line: &str) -> Option<String> {
    let trimmed = raw_line.trim_start();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with(';')
    {
        return Some(raw_line.to_owned());
    }

    let bytes = raw_line.as_bytes();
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
            let rest = &raw_line[i..];
            let token_end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == ',')
                .unwrap_or(rest.len());
            let token = &rest[..token_end];
            let target_matches = if token.eq_ignore_ascii_case("#!macos-only") {
                Some(!cfg!(any(target_os = "ios", target_os = "tvos")))
            } else if token.eq_ignore_ascii_case("#!ios-only") {
                Some(cfg!(target_os = "ios"))
            } else if token.eq_ignore_ascii_case("#!tvos-only") {
                Some(cfg!(target_os = "tvos"))
            } else {
                None
            };
            if let Some(matches_os) = target_matches {
                if !matches_os {
                    return None;
                }
                let before = raw_line[..i].trim_end();
                let after = &raw_line[i + token_end..];
                let mut combined = String::with_capacity(before.len() + after.len());
                combined.push_str(before);
                combined.push_str(after);
                return Some(combined);
            }
        }
        // Stop before any earlier unquoted inline comment (` # `, ` ; `, or ` // `) so tags inside
        // human comments are ignored.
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

    Some(raw_line.to_owned())
}

pub(crate) fn strip_inline_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with(';') {
        return "";
    }

    // Scan outside double quotes for the earliest `#`, `;`, or `//` preceded by ASCII whitespace
    // so URLs (`https://...`) and quoted policy names stay intact while matching `config-surge`.
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            idx += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = true;
            idx += 1;
            continue;
        }
        if (b == b' ' || b == b'\t') && idx + 1 < bytes.len() {
            let next = bytes[idx + 1];
            if next == b'#' || next == b';' || (next == b'/' && bytes.get(idx + 2) == Some(&b'/')) {
                return &line[..idx];
            }
        }
        idx += 1;
    }
    line
}

fn unquote_token(token: &str) -> &str {
    let trimmed = token.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn has_option(options: &[&str], target: &str) -> bool {
    options
        .iter()
        .any(|opt| unquote_token(opt).eq_ignore_ascii_case(target))
}

fn is_skipped_rule_type(rule_type_upper: &str) -> bool {
    SKIPPED_RULE_TYPES.contains(&rule_type_upper)
}
