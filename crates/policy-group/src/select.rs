//! Lock-free `select` policy group and atomic operator-selection persistence (V001).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use tracing::debug;
use velum_core_types::{
    BoxFuture, DialError, OutboundDialer, ProxyDatagram, ProxyStream, TargetAddr,
};

use crate::GroupError;

/// Monotonic counter used to disambiguate sibling temporary files during atomic saves.
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

struct SelectState {
    selected: Arc<dyn OutboundDialer>,
    members: Vec<Arc<dyn OutboundDialer>>,
}

/// Operator-controlled policy group delegating all TCP and UDP dials lock-free via [`ArcSwap`] to
/// the currently selected member (V001).
pub struct SelectGroup {
    name: Arc<str>,
    state: ArcSwap<SelectState>,
}

impl SelectGroup {
    /// Creates a new `select` group from non-empty `members`, activating `initial_selection` when
    /// it matches a member name and falling back to `members[0]` otherwise.
    pub fn new(
        name: impl Into<Arc<str>>,
        members: Vec<Arc<dyn OutboundDialer>>,
        initial_selection: Option<&str>,
    ) -> Result<Self, GroupError> {
        let name = name.into();
        let selected =
            pick_member(&members, initial_selection).ok_or_else(|| GroupError::EmptyGroup {
                group: name.to_string(),
            })?;
        Ok(Self {
            name,
            state: ArcSwap::from_pointee(SelectState { selected, members }),
        })
    }

    /// Switches the active member to `member_name`, returning [`GroupError::UnknownMember`] if no
    /// member in this group has that name.
    pub fn select(&self, member_name: &str) -> Result<(), GroupError> {
        let mut matched = false;
        self.state.rcu(|current| {
            let Some(found) = current
                .members
                .iter()
                .find(|member| member.name() == member_name)
                .cloned()
            else {
                matched = false;
                return Arc::clone(current);
            };
            matched = true;
            Arc::new(SelectState {
                selected: found,
                members: current.members.clone(),
            })
        });
        if !matched {
            return Err(GroupError::UnknownMember {
                group: self.name.to_string(),
                member: member_name.to_owned(),
            });
        }
        debug!(group = %self.name, member = %member_name, "select group switched active member");
        Ok(())
    }

    /// Returns the name of the currently active member.
    #[must_use]
    pub fn selected_name(&self) -> Arc<str> {
        let state = self.state.load();
        Arc::from(state.selected.name())
    }

    /// Returns a cloned handle to the currently active member dialer.
    #[must_use]
    pub fn selected_dialer(&self) -> Arc<dyn OutboundDialer> {
        Arc::clone(&self.state.load().selected)
    }

    /// Returns the ordered list of member names currently registered in this group.
    #[must_use]
    pub fn members(&self) -> Vec<Arc<str>> {
        let state = self.state.load();
        state.members.iter().map(|m| Arc::from(m.name())).collect()
    }

    /// Returns a snapshot of the member dialers in declaration order.
    #[must_use]
    pub fn member_dialers(&self) -> Vec<Arc<dyn OutboundDialer>> {
        self.state.load().members.clone()
    }

    /// Atomically replaces the member list, preserving the previously selected member name if it
    /// remains present in `new_members` and falling back to the first member otherwise.
    pub fn reload_members(
        &self,
        new_members: Vec<Arc<dyn OutboundDialer>>,
    ) -> Result<Arc<str>, GroupError> {
        if new_members.is_empty() {
            return Err(GroupError::EmptyGroup {
                group: self.name.to_string(),
            });
        }
        let mut active_name: Arc<str> = Arc::from(new_members[0].name());
        self.state.rcu(|current| {
            let preferred = current.selected.name();
            let chosen = new_members
                .iter()
                .find(|member| member.name() == preferred)
                .cloned()
                .unwrap_or_else(|| Arc::clone(&new_members[0]));
            active_name = Arc::from(chosen.name());
            Arc::new(SelectState {
                selected: chosen,
                members: new_members.clone(),
            })
        });
        debug!(group = %self.name, active = %active_name, "reloaded select group members");
        Ok(active_name)
    }
}

impl OutboundDialer for SelectGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        let member = Arc::clone(&self.state.load().selected);
        Box::pin(async move { member.dial_tcp(target, early).await })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        let member = Arc::clone(&self.state.load().selected);
        Box::pin(async move { member.dial_udp(target).await })
    }
}

fn pick_member(
    members: &[Arc<dyn OutboundDialer>],
    preferred: Option<&str>,
) -> Option<Arc<dyn OutboundDialer>> {
    if members.is_empty() {
        return None;
    }
    if let Some(target) = preferred
        && let Some(found) = members.iter().find(|m| m.name() == target)
    {
        return Some(Arc::clone(found));
    }
    Some(Arc::clone(&members[0]))
}

/// Atomic file-backed persistence for `(group_name -> selected_member)` pairs so operator choices
/// survive profile reloads and daemon restarts (V001).
#[derive(Debug, Clone)]
pub struct SelectionPersistence {
    path: PathBuf,
}

impl SelectionPersistence {
    /// Creates a persistence handle targeting `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the filesystem path managed by this persistence handle.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads persisted selections from disk, returning an empty map if the file does not yet exist.
    pub fn load(&self) -> Result<BTreeMap<String, String>, GroupError> {
        let raw = match fs::read_to_string(&self.path) {
            Ok(content) => content,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(GroupError::PersistenceIo(err)),
        };
        parse_string_map_json(&raw)
    }

    /// Atomically writes `selections` to disk using a sibling temporary file and rename so crashes
    /// never leave a truncated selection file.
    pub fn save(&self, selections: &BTreeMap<String, String>) -> Result<(), GroupError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        create_private_dir_all(parent)?;

        let encoded = encode_string_map_json(selections);
        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("selections.json");
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> io::Result<()> {
            let mut file = create_private_file(&temp_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp_path, &self.path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(GroupError::PersistenceIo(err));
        }
        Ok(())
    }

    /// Updates one `(group, member)` pair on disk while preserving other groups' selections.
    pub fn save_single(&self, group: &str, member: &str) -> Result<(), GroupError> {
        let mut map = self.load()?;
        map.insert(group.to_owned(), member.to_owned());
        self.save(&map)
    }
}

#[cfg(unix)]
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path)
}

#[cfg(not(unix))]
fn create_private_dir_all(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_private_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn encode_string_map_json(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{\n");
    for (idx, (key, val)) in map.iter().enumerate() {
        out.push_str("  ");
        push_json_string(&mut out, key);
        out.push_str(": ");
        push_json_string(&mut out, val);
        if idx + 1 < map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Minimal RFC 8259 string-map parser avoiding extra crate dependencies inside `policy-group`.
fn parse_string_map_json(input: &str) -> Result<BTreeMap<String, String>, GroupError> {
    let mut parser = JsonCursor::new(input);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();
    let mut map = BTreeMap::new();
    if parser.peek() == Some(b'}') {
        parser.advance();
        parser.skip_ws();
        parser.expect_eof()?;
        return Ok(map);
    }
    loop {
        parser.skip_ws();
        let key = parser.parse_string()?;
        parser.skip_ws();
        parser.expect_byte(b':')?;
        parser.skip_ws();
        let value = parser.parse_string()?;
        map.insert(key, value);
        parser.skip_ws();
        match parser.peek() {
            Some(b',') => {
                parser.advance();
            }
            Some(b'}') => {
                parser.advance();
                break;
            }
            _ => {
                return Err(GroupError::PersistenceFormat(
                    "expected ',' or '}' in selection object".into(),
                ));
            }
        }
    }
    parser.skip_ws();
    parser.expect_eof()?;
    Ok(map)
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn advance(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.advance();
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), GroupError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.advance();
                Ok(())
            }
            _ => Err(GroupError::PersistenceFormat(format!(
                "expected byte 0x{expected:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn expect_eof(&self) -> Result<(), GroupError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(GroupError::PersistenceFormat(format!(
                "unexpected trailing data at offset {}",
                self.pos
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, GroupError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.advance();
                return Ok(out);
            }
            if b == b'\\' {
                self.advance();
                let esc = self.peek().ok_or_else(|| {
                    GroupError::PersistenceFormat("unterminated escape sequence".into())
                })?;
                self.advance();
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex_u16()?;
                        let ch = if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed by a low surrogate `\uXXXX`.
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(GroupError::PersistenceFormat(
                                    "unpaired UTF-16 high surrogate".into(),
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex_u16()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(GroupError::PersistenceFormat(
                                    "invalid UTF-16 low surrogate".into(),
                                ));
                            }
                            let combined = 0x1_0000
                                + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                            char::from_u32(combined).ok_or_else(|| {
                                GroupError::PersistenceFormat("invalid unicode scalar".into())
                            })?
                        } else {
                            char::from_u32(u32::from(code)).ok_or_else(|| {
                                GroupError::PersistenceFormat("invalid unicode escape".into())
                            })?
                        };
                        out.push(ch);
                    }
                    _ => {
                        return Err(GroupError::PersistenceFormat(format!(
                            "unsupported escape byte 0x{esc:02x}"
                        )));
                    }
                }
                continue;
            }
            if b < 0x20 {
                return Err(GroupError::PersistenceFormat(
                    "unescaped control character in string".into(),
                ));
            }
            // Slice valid UTF-8 chunk directly from the original &str boundary.
            let rest = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| GroupError::PersistenceFormat("invalid UTF-8".into()))?;
            let ch = rest
                .chars()
                .next()
                .ok_or_else(|| GroupError::PersistenceFormat("unexpected EOF".into()))?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(GroupError::PersistenceFormat(
            "unterminated JSON string".into(),
        ))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, GroupError> {
        let hex_bytes = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| GroupError::PersistenceFormat("truncated \\u escape".into()))?;
        let hex_str = std::str::from_utf8(hex_bytes)
            .map_err(|_| GroupError::PersistenceFormat("non-ASCII \\u escape".into()))?;
        let value = u16::from_str_radix(hex_str, 16)
            .map_err(|_| GroupError::PersistenceFormat("invalid hex in \\u escape".into()))?;
        self.pos += 4;
        Ok(value)
    }
}
