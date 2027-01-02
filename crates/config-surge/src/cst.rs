//! Comment- and order-preserving Concrete Syntax Tree (CST) and surgical in-place mutation API
//! for Surge-grammar `.conf` profiles (V001).

use std::fmt;

use crate::error::ConfigError;

/// Prefix placed before disabled rule lines so toggling preserves position in `[Rule]` (V001).
pub const VELUM_DISABLED_PREFIX: &str = "#!velum-disabled ";

/// Single source line retaining its exact original text and line ending for lossless round-trips.
#[derive(Clone, PartialEq, Eq)]
pub struct RawLine {
    /// Line text excluding the trailing line ending (`\n` or `\r\n`).
    pub text: String,
    /// Original line ending (`""`, `"\n"`, or `"\r\n"`).
    pub ending: String,
}

impl fmt::Debug for RawLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawLine")
            .field("len", &self.text.len())
            .field("ending", &self.ending)
            .field("text", &"[REDACTED]")
            .finish()
    }
}

impl RawLine {
    /// Constructs a [`RawLine`] from text and an explicit line ending.
    #[must_use]
    pub fn new(text: impl Into<String>, ending: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ending: ending.into(),
        }
    }
}

/// Single `[Section]` block inside a [`ProfileDocument`].
#[derive(Clone, PartialEq, Eq)]
pub struct Section {
    /// Trimmed section name inside `[...]` (for example `"General"` or `"Proxy Group"`).
    pub name: String,
    /// Original header line verbatim (including whitespace, comments, and line ending).
    pub header: RawLine,
    /// Lines belonging to this section in exact source order.
    pub lines: Vec<RawLine>,
}

impl fmt::Debug for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Section")
            .field("name", &self.name)
            .field("line_count", &self.lines.len())
            .finish()
    }
}

/// Comment- and order-preserving lossless CST of a Surge-grammar `.conf` file (V001).
///
/// Untouched lines keep their exact text, comments, blank lines, and line endings so
/// `ProfileDocument::parse(src)?.to_string() == src` holds byte-for-byte.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileDocument {
    /// Lines appearing before the first `[Section]` header (for example `#!MANAGED-CONFIG`).
    pub preamble: Vec<RawLine>,
    /// Ordered sections in the document, including unsupported Surge sections kept inert.
    pub sections: Vec<Section>,
    /// Default line ending (`"\n"` or `"\r\n"`) used when inserting new lines or sections.
    pub default_ending: String,
}

impl fmt::Debug for ProfileDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let section_names: Vec<&str> = self.sections.iter().map(|s| s.name.as_str()).collect();
        let total_section_lines: usize = self.sections.iter().map(|s| s.lines.len()).sum();
        f.debug_struct("ProfileDocument")
            .field("preamble_lines", &self.preamble.len())
            .field("sections", &section_names)
            .field("section_lines", &total_section_lines)
            .field("default_ending", &self.default_ending)
            .finish()
    }
}

impl Default for ProfileDocument {
    fn default() -> Self {
        Self {
            preamble: Vec::new(),
            sections: Vec::new(),
            default_ending: "\n".to_owned(),
        }
    }
}

impl ProfileDocument {
    /// Parses a Surge-grammar `.conf` string into a lossless [`ProfileDocument`] CST.
    pub fn parse(src: &str) -> Result<Self, ConfigError> {
        let raw_lines = split_raw_lines(src);
        let default_ending = detect_default_ending(&raw_lines);

        let mut preamble = Vec::new();
        let mut sections: Vec<Section> = Vec::new();

        for line in raw_lines {
            if let Some(name) = parse_section_header(&line.text) {
                sections.push(Section {
                    name: name.to_owned(),
                    header: line,
                    lines: Vec::new(),
                });
            } else if let Some(current) = sections.last_mut() {
                current.lines.push(line);
            } else {
                preamble.push(line);
            }
        }

        Ok(Self {
            preamble,
            sections,
            default_ending,
        })
    }

    /// Returns the first section matching `name` case-insensitively.
    #[must_use]
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// Returns the number of rule entries (both active and `#!velum-disabled `) in `[Rule]`.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.sections
            .iter()
            .filter(|s| s.name.eq_ignore_ascii_case("Rule"))
            .map(|s| {
                s.lines
                    .iter()
                    .filter(|l| is_rule_entry_line(&l.text))
                    .count()
            })
            .sum()
    }

    /// Returns the raw trimmed value (excluding any trailing inline comment) for `key` in
    /// `[General]`, matching keys case-insensitively with last-wins semantics.
    #[must_use]
    pub fn get_general_raw(&self, key: &str) -> Option<&str> {
        let target = key.trim();
        let mut found = None;
        for section in self
            .sections
            .iter()
            .filter(|s| s.name.eq_ignore_ascii_case("General"))
        {
            for line in &section.lines {
                if let Some(kv) = split_key_value_line(&line.text)
                    && kv.key.eq_ignore_ascii_case(target)
                {
                    found = Some(kv.value);
                }
            }
        }
        found
    }

    /// Updates `key` in `[General]` while preserving indentation, key formatting, and any trailing
    /// inline comment, or appends `key = value` (creating `[General]` if absent).
    ///
    /// Embedded CR/LF characters are sanitized to spaces so a single CST line cannot inject extra
    /// profile lines on serialization.
    pub fn set_general_key(&mut self, key: &str, value: &str) {
        let target_clean = sanitize_single_line(key);
        let target = target_clean.trim();
        let val_clean = sanitize_single_line(value);
        let val = val_clean.trim();
        if let Some((sec_idx, line_idx)) = self.find_last_kv_line("General", target, true) {
            let line = &mut self.sections[sec_idx].lines[line_idx];
            line.text = replace_kv_value(&line.text, val);
            return;
        }

        let sec_idx = self.ensure_section("General", true);
        let new_text = format!("{target} = {val}");
        self.append_line_to_section(sec_idx, new_text);
    }

    /// Removes all active lines matching `key` (case-insensitively) in `[General]`.
    pub fn remove_general_key(&mut self, key: &str) -> bool {
        self.remove_kv_lines("General", key.trim(), true)
    }

    /// Updates proxy `name` in `[Proxy]` in place (preserving inline comments) or appends a new
    /// `name = spec_rhs` line (creating `[Proxy]` if absent).
    ///
    /// Embedded CR/LF characters are sanitized to spaces so a single CST line cannot inject extra
    /// profile lines on serialization.
    pub fn upsert_proxy_line(&mut self, name: &str, spec_rhs: &str) {
        let target_clean = sanitize_single_line(name);
        let target = target_clean.trim();
        let rhs_clean = sanitize_single_line(spec_rhs);
        let rhs = rhs_clean.trim();
        if let Some((sec_idx, line_idx)) = self.find_last_kv_line("Proxy", target, false) {
            let line = &mut self.sections[sec_idx].lines[line_idx];
            line.text = replace_kv_value(&line.text, rhs);
            return;
        }

        let sec_idx = self.ensure_section("Proxy", false);
        let new_text = format!("{target} = {rhs}");
        self.append_line_to_section(sec_idx, new_text);
    }

    /// Removes all active lines for proxy `name` in `[Proxy]`.
    pub fn remove_proxy(&mut self, name: &str) -> bool {
        self.remove_kv_lines("Proxy", name.trim(), false)
    }

    /// Reorders active proxy lines in `[Proxy]` to place `ordered_names` first in the given order
    /// while preserving comments, blank lines, and relative order of any unlisted proxies.
    pub fn reorder_proxies(&mut self, ordered_names: &[String]) {
        self.reorder_kv_section("Proxy", ordered_names, false);
    }

    /// Updates proxy group `name` in `[Proxy Group]` in place (preserving inline comments) or
    /// appends a new `name = spec_rhs` line (creating `[Proxy Group]` if absent).
    ///
    /// Embedded CR/LF characters are sanitized to spaces so a single CST line cannot inject extra
    /// profile lines on serialization.
    pub fn upsert_proxy_group_line(&mut self, name: &str, spec_rhs: &str) {
        let target_clean = sanitize_single_line(name);
        let target = target_clean.trim();
        let rhs_clean = sanitize_single_line(spec_rhs);
        let rhs = rhs_clean.trim();
        if let Some((sec_idx, line_idx)) = self.find_last_kv_line("Proxy Group", target, false) {
            let line = &mut self.sections[sec_idx].lines[line_idx];
            line.text = replace_kv_value(&line.text, rhs);
            return;
        }

        let sec_idx = self.ensure_section("Proxy Group", false);
        let new_text = format!("{target} = {rhs}");
        self.append_line_to_section(sec_idx, new_text);
    }

    /// Updates proxy group `name` in `[Proxy Group]` in place while preserving any existing
    /// `policy-path=...` tokens verbatim so redacted UI edits never clobber secret subscription
    /// URLs (`V010`). Falls back to [`Self::upsert_proxy_group_line`] when the group does not yet
    /// exist.
    pub fn upsert_proxy_group_line_preserving_policy_paths(&mut self, name: &str, spec_rhs: &str) {
        let target_clean = sanitize_single_line(name);
        let target = target_clean.trim();
        let rhs_clean = sanitize_single_line(spec_rhs);
        let rhs = rhs_clean.trim();

        let Some((sec_idx, line_idx)) = self.find_last_kv_line("Proxy Group", target, false) else {
            self.upsert_proxy_group_line(name, spec_rhs);
            return;
        };

        let line = &mut self.sections[sec_idx].lines[line_idx];
        let preserved_paths: Vec<String> = split_key_value_line(&line.text)
            .and_then(|kv| split_csv_respecting_quotes_and_parens(kv.value).ok())
            .map(|tokens| {
                tokens
                    .into_iter()
                    .map(|t| t.trim().to_owned())
                    .filter(|t| is_policy_path_token(t))
                    .collect()
            })
            .unwrap_or_default();

        if preserved_paths.is_empty() {
            line.text = replace_kv_value(&line.text, rhs);
            return;
        }

        let mut merged_tokens: Vec<String> = split_csv_respecting_quotes_and_parens(rhs)
            .unwrap_or_else(|_| vec![rhs.to_owned()])
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty() && !is_policy_path_token(t))
            .collect();
        merged_tokens.extend(preserved_paths);
        let merged_rhs = merged_tokens.join(", ");
        line.text = replace_kv_value(&line.text, &merged_rhs);
    }

    /// Removes all active lines for proxy group `name` in `[Proxy Group]`.
    pub fn remove_proxy_group(&mut self, name: &str) -> bool {
        self.remove_kv_lines("Proxy Group", name.trim(), false)
    }

    /// Replaces the static member list of `group_name` in `[Proxy Group]` while preserving its
    /// group type, all `key=value` options (such as `policy-path` or `hidden`), and any trailing
    /// inline comment.
    ///
    /// Member names containing Surge delimiter characters (`=`, `,`, `(`, `)`, `#`, `;`, quotes,
    /// or whitespace) are quoted losslessly. Returns an error if any member contains CR or LF.
    pub fn set_proxy_group_members(
        &mut self,
        group_name: &str,
        members: &[String],
    ) -> Result<(), ConfigError> {
        if group_name.contains(['\r', '\n']) {
            return Err(ConfigError::in_section(
                "Proxy Group",
                "proxy group name must not contain CR or LF newlines",
            ));
        }
        for m in members {
            if m.contains(['\r', '\n']) {
                return Err(ConfigError::in_section(
                    "Proxy Group",
                    "proxy group member name must not contain CR or LF newlines",
                ));
            }
        }

        let target = group_name.trim();
        let (sec_idx, line_idx) = self
            .find_last_kv_line("Proxy Group", target, false)
            .ok_or_else(|| {
                ConfigError::in_section("Proxy Group", format!("proxy group '{target}' not found"))
            })?;

        let line = &mut self.sections[sec_idx].lines[line_idx];
        let kv = split_key_value_line(&line.text).ok_or_else(|| {
            ConfigError::in_section(
                "Proxy Group",
                format!("proxy group '{target}' has malformed syntax"),
            )
        })?;

        let tokens = split_csv_respecting_quotes_and_parens(kv.value)?;
        let group_type = tokens
            .first()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ConfigError::in_section(
                    "Proxy Group",
                    format!("proxy group '{target}' is missing a group type"),
                )
            })?;

        // Retain all `key=value` option tokens verbatim while replacing positional member names.
        let options: Vec<&str> = tokens[1..]
            .iter()
            .map(|s| s.trim())
            .filter(|t| !t.is_empty() && has_unquoted_equals(t))
            .collect();

        let mut parts: Vec<String> = Vec::with_capacity(1 + members.len() + options.len());
        parts.push(group_type.to_owned());
        for m in members {
            let trimmed = m.trim();
            if !trimmed.is_empty() {
                parts.push(format_surge_value(trimmed));
            }
        }
        for opt in options {
            parts.push(opt.to_owned());
        }

        let new_rhs = parts.join(", ");
        line.text = replace_kv_value(&line.text, &new_rhs);
        Ok(())
    }

    /// Reorders active proxy group lines in `[Proxy Group]` according to `ordered_names`,
    /// preserving comments, blank lines, and relative order of any unlisted groups.
    pub fn reorder_proxy_groups(&mut self, ordered_names: &[String]) {
        self.reorder_kv_section("Proxy Group", ordered_names, false);
    }

    /// Inserts a rule line at 0-based rule index `index` in `[Rule]` (appending if `index` is at
    /// or beyond the current rule count, and creating `[Rule]` if missing).
    ///
    /// Embedded CR/LF characters are sanitized to spaces so a single CST line cannot inject extra
    /// profile lines on serialization.
    pub fn insert_rule_line(&mut self, index: usize, rule_line: &str) {
        self.insert_rule_lines(index, &[rule_line]);
    }

    /// Inserts `rule_lines` in order at 0-based rule index `index` in `[Rule]` using a single slot
    /// scan and slice splice (`O(N + K)` instead of `O(K * N)`).
    pub fn insert_rule_lines<S: AsRef<str>>(&mut self, index: usize, rule_lines: &[S]) {
        if rule_lines.is_empty() {
            return;
        }
        let ending = self.default_ending.clone();
        let new_lines: Vec<RawLine> = rule_lines
            .iter()
            .map(|r| RawLine::new(sanitize_single_line(r.as_ref()), ending.clone()))
            .collect();

        let slots = self.rule_slots();
        if let Some(&(sec_idx, line_idx)) = slots.get(index) {
            self.sections[sec_idx]
                .lines
                .splice(line_idx..line_idx, new_lines);
            return;
        }

        let sec_idx = self.ensure_section("Rule", false);
        let section = &mut self.sections[sec_idx];
        let mut insert_at = section.lines.len();
        while insert_at > 0 && section.lines[insert_at - 1].text.trim().is_empty() {
            insert_at -= 1;
        }
        if insert_at > 0 {
            if section.lines[insert_at - 1].ending.is_empty() {
                section.lines[insert_at - 1].ending = ending;
            }
        } else if section.header.ending.is_empty() {
            section.header.ending = ending;
        }
        section.lines.splice(insert_at..insert_at, new_lines);
    }

    /// Updates the rule line at 0-based rule index `index` in `[Rule]`, preserving any existing
    /// trailing inline comment when `rule_line` does not carry one of its own.
    ///
    /// Returns an error if `rule_line` contains CR or LF characters.
    pub fn update_rule_line(&mut self, index: usize, rule_line: &str) -> Result<(), ConfigError> {
        if rule_line.contains(['\r', '\n']) {
            return Err(ConfigError::in_section(
                "Rule",
                "rule line must not contain CR or LF newlines",
            ));
        }
        let slots = self.rule_slots();
        let &(sec_idx, line_idx) = slots.get(index).ok_or_else(|| {
            ConfigError::in_section(
                "Rule",
                format!("rule index {index} out of bounds (len {})", slots.len()),
            )
        })?;

        let line = &mut self.sections[sec_idx].lines[line_idx];
        let (_old_body, old_comment) = split_inline_comment(&line.text);
        let (_new_body, new_comment) = split_inline_comment(rule_line);
        if new_comment.is_empty() && !old_comment.is_empty() {
            line.text = format!("{rule_line}{old_comment}");
        } else {
            line.text = rule_line.to_owned();
        }
        Ok(())
    }

    /// Removes the rule line at 0-based rule index `index` in `[Rule]`.
    pub fn remove_rule_line(&mut self, index: usize) -> Result<(), ConfigError> {
        let slots = self.rule_slots();
        let &(sec_idx, line_idx) = slots.get(index).ok_or_else(|| {
            ConfigError::in_section(
                "Rule",
                format!("rule index {index} out of bounds (len {})", slots.len()),
            )
        })?;
        self.sections[sec_idx].lines.remove(line_idx);
        Ok(())
    }

    /// Toggles the `#!velum-disabled ` prefix on the rule at 0-based rule index `index`,
    /// preserving its exact position, indentation, and inline comment in `[Rule]`.
    pub fn set_rule_enabled(&mut self, index: usize, enabled: bool) -> Result<(), ConfigError> {
        let slots = self.rule_slots();
        let &(sec_idx, line_idx) = slots.get(index).ok_or_else(|| {
            ConfigError::in_section(
                "Rule",
                format!("rule index {index} out of bounds (len {})", slots.len()),
            )
        })?;

        let line = &mut self.sections[sec_idx].lines[line_idx];
        let trimmed_start = line.text.trim_start();
        let indent_len = line.text.len() - trimmed_start.len();
        let indent = &line.text[..indent_len];

        if enabled {
            if let Some(rest) = trimmed_start.strip_prefix(VELUM_DISABLED_PREFIX) {
                line.text = format!("{indent}{rest}");
            }
        } else if !trimmed_start.starts_with(VELUM_DISABLED_PREFIX) {
            line.text = format!("{indent}{VELUM_DISABLED_PREFIX}{trimmed_start}");
        }
        Ok(())
    }

    /// Reorders all rule entries in `[Rule]` according to `permutation`, where the new rule at
    /// position `i` is the previous rule at position `permutation[i]`.
    ///
    /// Comments and blank lines remain at their exact positions. Returns an error without mutating
    /// the document if `permutation` is not a bijection of `0..rule_count()`.
    pub fn reorder_rules(&mut self, permutation: &[usize]) -> Result<(), ConfigError> {
        let slots = self.rule_slots();
        let count = slots.len();
        if permutation.len() != count {
            return Err(ConfigError::in_section(
                "Rule",
                format!(
                    "permutation length {} does not match rule count {count}",
                    permutation.len()
                ),
            ));
        }

        let mut seen = vec![false; count];
        for &src_idx in permutation {
            if src_idx >= count || seen[src_idx] {
                return Err(ConfigError::in_section(
                    "Rule",
                    format!("invalid rule permutation index {src_idx} for {count} rules"),
                ));
            }
            seen[src_idx] = true;
        }

        let original_texts: Vec<String> = slots
            .iter()
            .map(|&(sec_idx, line_idx)| self.sections[sec_idx].lines[line_idx].text.clone())
            .collect();

        // Write permuted texts back into existing slots so every slot keeps its original line
        // ending and non-rule lines never move.
        for (&(sec_idx, line_idx), &src_idx) in slots.iter().zip(permutation.iter()) {
            self.sections[sec_idx].lines[line_idx].text = original_texts[src_idx].clone();
        }
        Ok(())
    }

    /// Updates `host` in `[Host]` in place (preserving inline comments) or appends a new
    /// `host = value` line (creating `[Host]` if absent).
    ///
    /// Embedded CR/LF characters are sanitized to spaces so a single CST line cannot inject extra
    /// profile lines on serialization.
    pub fn upsert_host_line(&mut self, host: &str, value: &str) {
        let target_clean = sanitize_single_line(host);
        let target = target_clean.trim();
        let val_clean = sanitize_single_line(value);
        let val = val_clean.trim();
        if let Some((sec_idx, line_idx)) = self.find_last_kv_line("Host", target, true) {
            let line = &mut self.sections[sec_idx].lines[line_idx];
            line.text = replace_kv_value(&line.text, val);
            return;
        }

        let sec_idx = self.ensure_section("Host", false);
        let new_text = format!("{target} = {val}");
        self.append_line_to_section(sec_idx, new_text);
    }

    /// Removes all active lines matching `host` (case-insensitively) in `[Host]`.
    pub fn remove_host(&mut self, host: &str) -> bool {
        self.remove_kv_lines("Host", host.trim(), true)
    }

    /// Returns `(section_index, line_index)` for every rule entry (active or disabled) in `[Rule]`.
    fn rule_slots(&self) -> Vec<(usize, usize)> {
        let mut slots = Vec::new();
        for (sec_idx, section) in self.sections.iter().enumerate() {
            if section.name.eq_ignore_ascii_case("Rule") {
                for (line_idx, line) in section.lines.iter().enumerate() {
                    if is_rule_entry_line(&line.text) {
                        slots.push((sec_idx, line_idx));
                    }
                }
            }
        }
        slots
    }

    fn find_last_kv_line(
        &self,
        section_name: &str,
        key: &str,
        ignore_case: bool,
    ) -> Option<(usize, usize)> {
        let mut found = None;
        for (sec_idx, section) in self.sections.iter().enumerate() {
            if !section.name.eq_ignore_ascii_case(section_name) {
                continue;
            }
            for (line_idx, line) in section.lines.iter().enumerate() {
                if let Some(kv) = split_key_value_line(&line.text) {
                    let matched = if ignore_case {
                        kv.key.eq_ignore_ascii_case(key)
                    } else {
                        kv.key == key
                    };
                    if matched {
                        found = Some((sec_idx, line_idx));
                    }
                }
            }
        }
        found
    }

    fn remove_kv_lines(&mut self, section_name: &str, key: &str, ignore_case: bool) -> bool {
        let mut removed = false;
        for section in &mut self.sections {
            if !section.name.eq_ignore_ascii_case(section_name) {
                continue;
            }
            let before = section.lines.len();
            section.lines.retain(|line| {
                let Some(kv) = split_key_value_line(&line.text) else {
                    return true;
                };
                let matched = if ignore_case {
                    kv.key.eq_ignore_ascii_case(key)
                } else {
                    kv.key == key
                };
                !matched
            });
            if section.lines.len() < before {
                removed = true;
            }
        }
        removed
    }

    fn reorder_kv_section(
        &mut self,
        section_name: &str,
        ordered_names: &[String],
        ignore_case: bool,
    ) {
        let mut slots: Vec<(usize, usize, String, String)> = Vec::new();
        for (sec_idx, section) in self.sections.iter().enumerate() {
            if !section.name.eq_ignore_ascii_case(section_name) {
                continue;
            }
            for (line_idx, line) in section.lines.iter().enumerate() {
                if let Some(kv) = split_key_value_line(&line.text) {
                    slots.push((sec_idx, line_idx, kv.key.to_owned(), line.text.clone()));
                }
            }
        }
        if slots.len() <= 1 {
            return;
        }

        let mut used = vec![false; slots.len()];
        let mut new_texts: Vec<String> = Vec::with_capacity(slots.len());

        for wanted in ordered_names {
            let wanted = wanted.trim();
            for (idx, (_, _, key, text)) in slots.iter().enumerate() {
                if used[idx] {
                    continue;
                }
                let matched = if ignore_case {
                    key.eq_ignore_ascii_case(wanted)
                } else {
                    key == wanted
                };
                if matched {
                    used[idx] = true;
                    new_texts.push(text.clone());
                    break;
                }
            }
        }

        for (idx, (_, _, _, text)) in slots.iter().enumerate() {
            if !used[idx] {
                new_texts.push(text.clone());
            }
        }

        for ((sec_idx, line_idx, _, _), text) in slots.into_iter().zip(new_texts) {
            self.sections[sec_idx].lines[line_idx].text = text;
        }
    }

    fn ensure_section(&mut self, name: &str, insert_first: bool) -> usize {
        if let Some(idx) = self
            .sections
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(name))
        {
            return idx;
        }

        let ending = self.default_ending.clone();
        if insert_first {
            // Ensure the last preamble line ends with a newline before the new section header.
            if let Some(last) = self.preamble.last_mut()
                && last.ending.is_empty()
            {
                last.ending = ending.clone();
            }
            let mut lines = Vec::new();
            if !self.sections.is_empty() {
                lines.push(RawLine::new("", ending.clone()));
            }
            self.sections.insert(
                0,
                Section {
                    name: name.to_owned(),
                    header: RawLine::new(format!("[{name}]"), ending),
                    lines,
                },
            );
            0
        } else {
            // Ensure the current final line of the document ends with a newline before appending.
            self.ensure_document_ends_with_newline();
            if let Some(prev) = self.sections.last_mut()
                && !prev.lines.last().is_some_and(|l| l.text.trim().is_empty())
            {
                prev.lines.push(RawLine::new("", ending.clone()));
            }
            self.sections.push(Section {
                name: name.to_owned(),
                header: RawLine::new(format!("[{name}]"), ending),
                lines: Vec::new(),
            });
            self.sections.len() - 1
        }
    }

    fn append_line_to_section(&mut self, sec_idx: usize, text: String) {
        let ending = self.default_ending.clone();
        let section = &mut self.sections[sec_idx];

        // Insert before trailing blank lines so inter-section blank separators stay intact.
        let mut insert_at = section.lines.len();
        while insert_at > 0 && section.lines[insert_at - 1].text.trim().is_empty() {
            insert_at -= 1;
        }

        if insert_at > 0 {
            if section.lines[insert_at - 1].ending.is_empty() {
                section.lines[insert_at - 1].ending = ending.clone();
            }
        } else if section.header.ending.is_empty() {
            section.header.ending = ending.clone();
        }

        section.lines.insert(insert_at, RawLine::new(text, ending));
    }

    fn ensure_document_ends_with_newline(&mut self) {
        let ending = self.default_ending.clone();
        if let Some(last_sec) = self.sections.last_mut() {
            if let Some(last_line) = last_sec.lines.last_mut() {
                if last_line.ending.is_empty() {
                    last_line.ending = ending;
                }
            } else if last_sec.header.ending.is_empty() {
                last_sec.header.ending = ending;
            }
        } else if let Some(last_pre) = self.preamble.last_mut()
            && last_pre.ending.is_empty()
        {
            last_pre.ending = ending;
        }
    }
}

impl fmt::Display for ProfileDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.preamble {
            f.write_str(&line.text)?;
            f.write_str(&line.ending)?;
        }
        for section in &self.sections {
            f.write_str(&section.header.text)?;
            f.write_str(&section.header.ending)?;
            for line in &section.lines {
                f.write_str(&line.text)?;
                f.write_str(&line.ending)?;
            }
        }
        Ok(())
    }
}

/// Borrowed view of a `key = value` line with any trailing inline comment separated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyValueParts<'a> {
    pub(crate) key: &'a str,
    pub(crate) value: &'a str,
    pub(crate) comment: &'a str,
}

/// Splits a source string into [`RawLine`]s while preserving exact `\n`, `\r\n`, or missing final
/// line endings.
fn split_raw_lines(src: &str) -> Vec<RawLine> {
    if src.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in src.char_indices() {
        if ch == '\n' {
            let segment = &src[start..idx];
            if let Some(without_cr) = segment.strip_suffix('\r') {
                lines.push(RawLine::new(without_cr, "\r\n"));
            } else {
                lines.push(RawLine::new(segment, "\n"));
            }
            start = idx + 1;
        }
    }
    if start < src.len() {
        lines.push(RawLine::new(&src[start..], ""));
    }
    lines
}

fn detect_default_ending(lines: &[RawLine]) -> String {
    let mut crlf = 0usize;
    let mut lf = 0usize;
    for line in lines {
        if line.ending == "\r\n" {
            crlf += 1;
        } else if line.ending == "\n" {
            lf += 1;
        }
    }
    if crlf > lf {
        "\r\n".to_owned()
    } else {
        "\n".to_owned()
    }
}

/// Recognizes `[Section]` headers (with optional trailing whitespace or `#`/`;`/`//` comment).
pub(crate) fn parse_section_header(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix('[')?;
    let close = rest.find(']')?;
    let name = rest[..close].trim();
    if name.is_empty() || name.contains('[') {
        return None;
    }
    let trailing = rest[close + 1..].trim();
    if trailing.is_empty()
        || trailing.starts_with('#')
        || trailing.starts_with(';')
        || trailing.starts_with("//")
    {
        Some(name)
    } else {
        None
    }
}

/// Returns `true` if `line` is blank or a regular comment (`#`, `;`, or `//`).
pub(crate) fn is_blank_or_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with(';')
        || trimmed.starts_with("//")
}

/// Returns `true` if `line` is a rule entry in `[Rule]` (either active or `#!velum-disabled `).
pub(crate) fn is_rule_entry_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(VELUM_DISABLED_PREFIX) {
        return true;
    }
    !trimmed.starts_with('#') && !trimmed.starts_with(';') && !trimmed.starts_with("//")
}

/// Splits an inline comment (` # ...`, ` ; ...`, or ` // ...`) outside double quotes.
///
/// Requiring preceding whitespace prevents misinterpreting URLs (`https://...`), passwords
/// containing `#`, or regexes containing `;` as comments.
pub(crate) fn split_inline_comment(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut seen_non_ws = false;
    let mut prev_ws = false;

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
            seen_non_ws = true;
            prev_ws = false;
            i += 1;
            continue;
        }

        if b == b'"' {
            in_quotes = true;
            seen_non_ws = true;
            prev_ws = false;
            i += 1;
            continue;
        }

        if seen_non_ws
            && prev_ws
            && (b == b'#' || b == b';' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')))
        {
            // Walk back over the whitespace immediately before the comment marker so the comment
            // slice preserves the original separator spacing.
            let mut ws_start = i;
            while ws_start > 0 && bytes[ws_start - 1].is_ascii_whitespace() {
                ws_start -= 1;
            }
            return (&s[..ws_start], &s[ws_start..]);
        }

        if b.is_ascii_whitespace() {
            prev_ws = true;
        } else {
            seen_non_ws = true;
            prev_ws = false;
        }
        i += 1;
    }

    (s, "")
}

/// Parses an active `key = value` line, ignoring comments and blank lines.
pub(crate) fn split_key_value_line(line: &str) -> Option<KeyValueParts<'_>> {
    if is_blank_or_comment(line) {
        return None;
    }
    let (body, comment) = split_inline_comment(line);
    let eq = body.find('=')?;
    let key = body[..eq].trim();
    if key.is_empty() {
        return None;
    }
    let value = body[eq + 1..].trim();
    Some(KeyValueParts {
        key,
        value,
        comment,
    })
}

/// Replaces the RHS value in an existing `key = value` line while preserving indentation, key
/// spelling, `=` spacing, and any trailing inline comment.
fn replace_kv_value(line: &str, new_value: &str) -> String {
    let (body, comment) = split_inline_comment(line);
    let Some(eq) = body.find('=') else {
        return line.to_owned();
    };
    let after_eq = &body[eq + 1..];
    let leading_ws_len = after_eq.len() - after_eq.trim_start().len();
    let sep_ws = if after_eq.is_empty() {
        " "
    } else {
        &after_eq[..leading_ws_len]
    };
    format!("{}{}{}{}", &body[..=eq], sep_ws, new_value, comment)
}

/// Splits a comma-separated string at parenthesis depth 0 and outside double quotes.
pub(crate) fn split_csv_respecting_quotes_and_parens(
    input: &str,
) -> Result<Vec<String>, ConfigError> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;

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
            '(' => paren_depth += 1,
            ')' => {
                if paren_depth == 0 {
                    return Err(ConfigError::new("unmatched closing parenthesis ')'"));
                }
                paren_depth -= 1;
            }
            ',' if paren_depth == 0 => {
                items.push(input[start..idx].to_owned());
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quotes {
        return Err(ConfigError::new("unterminated double-quoted string"));
    }
    if paren_depth != 0 {
        return Err(ConfigError::new("unmatched opening parenthesis '('"));
    }

    items.push(input[start..].to_owned());
    Ok(items)
}

/// Returns `true` if `s` contains `=` outside double quotes.
pub(crate) fn has_unquoted_equals(s: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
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
            return true;
        }
    }
    false
}

/// Quotes a Surge token value whenever it contains delimiters (`=`, `,`, `(`, `)`, `#`, `;`,
/// quotes, or whitespace) so CST round-trips preserve the exact token boundary.
pub(crate) fn format_surge_value(v: &str) -> String {
    if v.contains([',', '"', ' ', '\t', '#', ';', '(', ')', '=']) {
        let escaped = v.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        v.to_owned()
    }
}

/// Replaces embedded CR/LF sequences with single spaces so a mutated [`RawLine`] never serializes
/// into multiple lines on disk.
fn sanitize_single_line(s: &str) -> String {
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

/// Returns `true` when `token` is a `policy-path=...` or `policy_path=...` option
/// (case-insensitive ASCII key, `V010`).
fn is_policy_path_token(token: &str) -> bool {
    token.trim().split_once('=').is_some_and(|(k, _)| {
        let trimmed = k.trim();
        trimmed.eq_ignore_ascii_case("policy-path") || trimmed.eq_ignore_ascii_case("policy_path")
    })
}

/// Strips one pair of surrounding double quotes and unescapes `\"` / `\\` when quoted.
pub(crate) fn unquote_value(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(next) = chars.next()
            {
                out.push(next);
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        trimmed.to_owned()
    }
}
