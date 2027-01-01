//! Compact slab-backed open-addressed `DOMAIN-SET` matcher with zero-allocation RFC 1035
//! lookups and `O(labels)` suffix probing (V001).

use crate::parser::strip_inline_comment;
use crate::trie::trim_domain;

/// Sentinel stored in empty hash table slots (`u32::MAX` is never a valid slab record offset).
const EMPTY_SLOT: u32 = u32::MAX;

/// Stack lowercase scratch buffer covering every RFC 1035 domain name (`<= 253` bytes) without
/// heap allocation during [`DomainSetMatcher::contains`].
const STACK_LOWER_BUF_LEN: usize = 256;

/// Compact, immutable Surge `DOMAIN-SET` matcher backed by one contiguous byte slab and two
/// open-addressed linear-probing hash tables for exact and label-boundary suffix matches (V001).
///
/// Each slab record encodes a little-endian `u16` byte length followed by ASCII-lowercased domain
/// bytes. Both tables stay at or below a `0.70` load factor and deduplicate repeated lines during
/// construction.
#[derive(Debug, Clone)]
pub struct DomainSetMatcher {
    slab: Box<[u8]>,
    exact_table: Box<[u32]>,
    suffix_table: Box<[u32]>,
    entries: usize,
}

impl Default for DomainSetMatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainSetMatcher {
    /// Creates an empty [`DomainSetMatcher`] holding zero slab and table bytes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slab: Box::new([]),
            exact_table: Box::new([]),
            suffix_table: Box::new([]),
            entries: 0,
        }
    }

    /// Parses a Surge `DOMAIN-SET` text payload into a compact [`DomainSetMatcher`].
    ///
    /// Lines starting with `.` (for example `.example.com`) insert a label-boundary suffix match
    /// covering both the apex (`example.com`) and subdomains (`*.example.com`). All other non-empty
    /// lines insert an exact domain match. Comments (`#`, `//`, `;`), blank lines, and duplicates
    /// are ignored.
    #[must_use]
    pub fn from_text(text: &str) -> Self {
        let mut slab: Vec<u8> = Vec::new();
        let mut exact_table: Vec<u32> = Vec::new();
        let mut suffix_table: Vec<u32> = Vec::new();
        let mut exact_count: usize = 0;
        let mut suffix_count: usize = 0;
        let mut scratch: Vec<u8> = Vec::new();

        for raw_line in text.lines() {
            let line = strip_inline_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            let (is_suffix, normalized) = match line.strip_prefix('.') {
                Some(suffix) => (true, trim_domain(suffix.trim_start_matches('.'))),
                None => (false, trim_domain(line)),
            };
            if normalized.is_empty() || normalized.len() > usize::from(u16::MAX) {
                continue;
            }

            scratch.clear();
            scratch.extend(normalized.bytes().map(|b| b.to_ascii_lowercase()));
            let hash = hash_domain_bytes(&scratch);

            if is_suffix {
                if probe_table(&slab, &suffix_table, &scratch, hash).is_some() {
                    continue;
                }
                // Reuse the existing slab record if the same normalized domain is already indexed
                // in `exact_table` so shared domains consume zero duplicate slab bytes.
                let offset = match probe_table(&slab, &exact_table, &scratch, hash) {
                    Some(existing) => existing,
                    None => match append_slab_record(&mut slab, &scratch) {
                        Some(off) => off,
                        None => continue,
                    },
                };
                insert_table_offset(&slab, &mut suffix_table, &mut suffix_count, offset, hash);
            } else {
                if probe_table(&slab, &exact_table, &scratch, hash).is_some() {
                    continue;
                }
                let offset = match probe_table(&slab, &suffix_table, &scratch, hash) {
                    Some(existing) => existing,
                    None => match append_slab_record(&mut slab, &scratch) {
                        Some(off) => off,
                        None => continue,
                    },
                };
                insert_table_offset(&slab, &mut exact_table, &mut exact_count, offset, hash);
            }
        }

        Self {
            slab: slab.into_boxed_slice(),
            exact_table: exact_table.into_boxed_slice(),
            suffix_table: suffix_table.into_boxed_slice(),
            entries: exact_count.saturating_add(suffix_count),
        }
    }

    /// Returns the number of unique exact and suffix entries stored in this matcher.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries
    }

    /// Returns `true` when this matcher contains no domain entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Returns the total byte length of the packed domain byte slab.
    #[must_use]
    pub const fn slab_bytes(&self) -> usize {
        self.slab.len()
    }

    /// Returns the total byte length of the open-addressed exact and suffix hash tables.
    #[must_use]
    pub const fn table_bytes(&self) -> usize {
        self.exact_table
            .len()
            .saturating_add(self.suffix_table.len())
            .saturating_mul(std::mem::size_of::<u32>())
    }

    /// Returns `true` when `domain` matches any exact or label-boundary suffix entry.
    ///
    /// Performs zero heap allocations for all domains up to `256` bytes (covering every RFC 1035
    /// hostname).
    #[must_use]
    pub fn contains(&self, domain: &str) -> bool {
        if self.exact_table.is_empty() && self.suffix_table.is_empty() {
            return false;
        }
        let trimmed = trim_domain(domain);
        let bytes = trimmed.as_bytes();
        if bytes.is_empty() {
            return false;
        }

        if bytes.len() <= STACK_LOWER_BUF_LEN {
            let mut stack_buf = [0u8; STACK_LOWER_BUF_LEN];
            for (dst, &src) in stack_buf.iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            self.contains_lower(&stack_buf[..bytes.len()])
        } else {
            let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
            self.contains_lower(&lower)
        }
    }

    fn contains_lower(&self, lower: &[u8]) -> bool {
        let full_hash = hash_domain_bytes(lower);
        if !self.exact_table.is_empty()
            && probe_table(&self.slab, &self.exact_table, lower, full_hash).is_some()
        {
            return true;
        }
        if self.suffix_table.is_empty() {
            return false;
        }
        // Check apex match at offset 0 first (`.example.com` matches `example.com`).
        if probe_table(&self.slab, &self.suffix_table, lower, full_hash).is_some() {
            return true;
        }
        // Probe every label boundary immediately following an ASCII dot (`O(labels)` probes).
        for (i, &b) in lower.iter().enumerate() {
            if b == b'.' && i + 1 < lower.len() {
                let candidate = &lower[i + 1..];
                let h = hash_domain_bytes(candidate);
                if probe_table(&self.slab, &self.suffix_table, candidate, h).is_some() {
                    return true;
                }
            }
        }
        false
    }
}

fn append_slab_record(slab: &mut Vec<u8>, lower_bytes: &[u8]) -> Option<u32> {
    let rec_len = u16::try_from(lower_bytes.len()).ok()?;
    let offset = u32::try_from(slab.len()).ok()?;
    if offset == EMPTY_SLOT {
        return None;
    }
    // Guard against slab wrapping past `u32::MAX` after appending this record.
    let end = slab.len().checked_add(2)?.checked_add(lower_bytes.len())?;
    let _ = u32::try_from(end).ok()?;
    slab.extend_from_slice(&rec_len.to_le_bytes());
    slab.extend_from_slice(lower_bytes);
    Some(offset)
}

fn read_slab_record(slab: &[u8], offset: u32) -> &[u8] {
    let Ok(start) = usize::try_from(offset) else {
        return &[];
    };
    let Some(header) = slab.get(start..start + 2) else {
        return &[];
    };
    let len = usize::from(u16::from_le_bytes([header[0], header[1]]));
    slab.get(start + 2..start + 2 + len).unwrap_or(&[])
}

fn next_table_capacity(count: usize) -> usize {
    // Keep load factor `<= 0.70` (`count * 10 <= cap * 7`) with minimum power-of-two size `4`.
    count
        .saturating_mul(10)
        .div_ceil(7)
        .max(4)
        .next_power_of_two()
}

fn probe_table(slab: &[u8], table: &[u32], needle: &[u8], hash: u64) -> Option<u32> {
    let len = table.len();
    if len == 0 {
        return None;
    }
    let mask = len - 1;
    let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
    let mut idx = usize::try_from(hash & mask_u64).unwrap_or(0);
    loop {
        let slot = table[idx];
        if slot == EMPTY_SLOT {
            return None;
        }
        if read_slab_record(slab, slot) == needle {
            return Some(slot);
        }
        idx = (idx + 1) & mask;
    }
}

fn insert_table_offset(
    slab: &[u8],
    table: &mut Vec<u32>,
    count: &mut usize,
    offset: u32,
    hash: u64,
) {
    let next_count = *count + 1;
    if table.is_empty() || next_count.saturating_mul(10) > table.len().saturating_mul(7) {
        let new_cap = next_table_capacity(next_count);
        let mut new_table = vec![EMPTY_SLOT; new_cap];
        let new_mask = new_cap - 1;
        let new_mask_u64 = u64::try_from(new_mask).unwrap_or(u64::MAX);
        for &existing in table.iter() {
            if existing == EMPTY_SLOT {
                continue;
            }
            let h = hash_domain_bytes(read_slab_record(slab, existing));
            let mut idx = usize::try_from(h & new_mask_u64).unwrap_or(0);
            while new_table[idx] != EMPTY_SLOT {
                idx = (idx + 1) & new_mask;
            }
            new_table[idx] = existing;
        }
        *table = new_table;
    }

    let mask = table.len() - 1;
    let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
    let mut idx = usize::try_from(hash & mask_u64).unwrap_or(0);
    while table[idx] != EMPTY_SLOT {
        idx = (idx + 1) & mask;
    }
    table[idx] = offset;
    *count = next_count;
}

/// Deterministic 64-bit FNV-1a hash with final avalanche mixing over lowercase domain bytes.
fn hash_domain_bytes(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash
}
