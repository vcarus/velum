//! Contiguous arena byte-trie for zero-allocation exact `DOMAIN` and label-boundary
//! `DOMAIN-SUFFIX` lookup preserving top-to-bottom rule precedence (V001).

const NONE_NODE: u32 = u32::MAX;
const NONE_VALUE: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
struct TrieNode {
    first_child: u32,
    next_sibling: u32,
    exact_value: u32,
    suffix_value: u32,
    byte: u8,
}

const _: () = assert!(std::mem::size_of::<TrieNode>() == 20);

/// Arena-backed reversed byte-trie for fast `DOMAIN`, `DOMAIN-SUFFIX`, and `DOMAIN-SET` matching.
///
/// All nodes live inside one contiguous `Vec` with a 256-entry byte root dispatch table so
/// lookups perform zero heap allocations across arbitrary UTF-8 bytes with ASCII case folding.
/// Suffix entries enforce DNS label boundaries: suffix `example.com` matches `example.com` and
/// `sub.example.com`, never `notexample.com`.
#[derive(Debug, Clone)]
pub struct DomainTrie {
    root_children: [u32; 256],
    nodes: Vec<TrieNode>,
    entries: usize,
}

impl Default for DomainTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainTrie {
    /// Creates an empty [`DomainTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root_children: [NONE_NODE; 256],
            nodes: Vec::new(),
            entries: 0,
        }
    }

    /// Returns the number of exact and suffix domain patterns inserted into this trie.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries
    }

    /// Returns `true` when no patterns have been inserted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Returns the number of arena nodes allocated inside this trie.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Releases spare capacity in the backing node arena after trie construction completes.
    pub fn shrink_to_fit(&mut self) {
        self.nodes.shrink_to_fit();
    }

    /// Inserts an exact domain match storing the smallest (highest-precedence) `value`.
    ///
    /// Returns `true` when the entry was indexed, or `false` if `domain` is empty, `value` equals
    /// the reserved `u32::MAX` sentinel, or the arena reached its `u32` capacity limit.
    pub fn insert_exact(&mut self, domain: &str, value: u32) -> bool {
        if value == NONE_VALUE {
            return false;
        }
        let normalized = trim_domain(domain);
        if normalized.is_empty() {
            return false;
        }
        let Some(node_idx) = self.insert_reversed_path(normalized) else {
            return false;
        };
        let slot = &mut self.nodes[node_idx].exact_value;
        if *slot == NONE_VALUE || value < *slot {
            *slot = value;
        }
        self.entries += 1;
        true
    }

    /// Inserts a label-boundary suffix match storing the smallest (highest-precedence) `value`.
    ///
    /// Leading dots (such as Surge `DOMAIN-SET` `.example.com`) and trailing dots are stripped.
    /// Returns `true` when the entry was indexed, or `false` if empty, `value` equals the reserved
    /// `u32::MAX` sentinel, or the arena reached its `u32` capacity limit.
    pub fn insert_suffix(&mut self, suffix: &str, value: u32) -> bool {
        if value == NONE_VALUE {
            return false;
        }
        let normalized = trim_domain(suffix.trim_start_matches('.'));
        if normalized.is_empty() {
            return false;
        }
        let Some(node_idx) = self.insert_reversed_path(normalized) else {
            return false;
        };
        let slot = &mut self.nodes[node_idx].suffix_value;
        if *slot == NONE_VALUE || value < *slot {
            *slot = value;
        }
        self.entries += 1;
        true
    }

    /// Looks up `domain` without allocating and returns the lowest matching rule value, if any.
    #[must_use]
    pub fn lookup(&self, domain: &str) -> Option<u32> {
        let trimmed = trim_domain(domain);
        let bytes = trimmed.as_bytes();
        if bytes.is_empty() {
            return None;
        }

        let mut idx = bytes.len() - 1;
        let first_byte = bytes[idx].to_ascii_lowercase();
        let mut cur = self.root_children[usize::from(first_byte)];
        if cur == NONE_NODE {
            return None;
        }

        let mut best: Option<u32> = None;
        loop {
            let node = self.nodes[usize::try_from(cur).ok()?];
            if node.suffix_value != NONE_VALUE {
                // Accept suffix only at the start of the domain or directly after a dot separator.
                if idx == 0 || bytes[idx - 1] == b'.' {
                    best = Some(best.map_or(node.suffix_value, |prev| prev.min(node.suffix_value)));
                }
            }
            if idx == 0 {
                if node.exact_value != NONE_VALUE {
                    best = Some(best.map_or(node.exact_value, |prev| prev.min(node.exact_value)));
                }
                return best;
            }

            idx -= 1;
            let next_byte = bytes[idx].to_ascii_lowercase();
            let Some(child) = self.find_child(cur, next_byte) else {
                return best;
            };
            cur = child;
        }
    }

    /// Returns `true` when `domain` matches any exact or suffix pattern in this trie.
    #[must_use]
    pub fn contains(&self, domain: &str) -> bool {
        self.lookup(domain).is_some()
    }

    fn insert_reversed_path(&mut self, domain: &str) -> Option<usize> {
        let bytes = domain.as_bytes();
        if bytes.is_empty() {
            return None;
        }

        let mut idx = bytes.len() - 1;
        let first_byte = bytes[idx].to_ascii_lowercase();
        let root_slot = usize::from(first_byte);
        let mut cur = if self.root_children[root_slot] == NONE_NODE {
            let created = self.alloc_node(first_byte, NONE_NODE)?;
            self.root_children[root_slot] = created;
            created
        } else {
            self.root_children[root_slot]
        };

        while idx > 0 {
            idx -= 1;
            let b = bytes[idx].to_ascii_lowercase();
            if let Some(child) = self.find_child(cur, b) {
                cur = child;
            } else {
                let parent_idx = usize::try_from(cur).ok()?;
                let prev_first = self.nodes[parent_idx].first_child;
                let created = self.alloc_node(b, prev_first)?;
                self.nodes[parent_idx].first_child = created;
                cur = created;
            }
        }

        usize::try_from(cur).ok()
    }

    fn alloc_node(&mut self, byte: u8, next_sibling: u32) -> Option<u32> {
        let idx = u32::try_from(self.nodes.len()).ok()?;
        if idx == NONE_NODE {
            return None;
        }
        self.nodes.push(TrieNode {
            first_child: NONE_NODE,
            next_sibling,
            exact_value: NONE_VALUE,
            suffix_value: NONE_VALUE,
            byte,
        });
        Some(idx)
    }

    fn find_child(&self, parent: u32, byte: u8) -> Option<u32> {
        let parent_idx = usize::try_from(parent).ok()?;
        let mut cur = self.nodes[parent_idx].first_child;
        while cur != NONE_NODE {
            let node = self.nodes[usize::try_from(cur).ok()?];
            if node.byte == byte {
                return Some(cur);
            }
            cur = node.next_sibling;
        }
        None
    }
}

pub(crate) fn trim_domain(domain: &str) -> &str {
    let trimmed = domain.trim();
    trimmed.strip_suffix('.').unwrap_or(trimmed)
}
