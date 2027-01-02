//! Single-table dual-stack Fake-IP LRU allocator (`198.18.0.0/15`, `fd00:198:18::/48`, and
//! RFC 6052 NAT64 `64:ff9b::/96` reverse lookup) (V001).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

use crate::wire::normalize_domain_name;

/// Base IPv4 network address for `198.18.0.0/15`.
const FAKE_IP_V4_BASE: u32 = 0xC612_0000;

/// Bitmask identifying `198.18.0.0/15`.
const FAKE_IP_V4_MASK: u32 = 0xFFFE_0000;

/// Upper 96 bits of the IPv6 Fake-IP prefix `fd00:0198:0018::/48` with slot encoded in the low 32
/// bits (`fd00:0198:0018:0000:0000:0000:XXXX:YYYY`).
const FAKE_IP_V6_BASE: u128 = 0xfd00_0198_0018_0000_0000_0000_0000_0000;

/// Upper 96 bits of the RFC 6052 Well-Known NAT64 prefix `64:ff9b::/96`.
const NAT64_WKP_PREFIX_BITS: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;

/// Upper 96 bits of the IPv4-mapped IPv6 prefix `::ffff:0:0/96`.
const IPV4_MAPPED_PREFIX_BITS: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;

/// Bitmask selecting the low 32 bits of an IPv6 address.
const LOW_32_MASK: u128 = 0x0000_0000_0000_0000_0000_0000_FFFF_FFFF;

/// First allocatable Fake-IP slot (`198.18.0.3` / `fd00:198:18::3`), skipping `.0.0` network,
/// `.0.1` `utun` gateway, and `.0.2` [`crate::DEFAULT_DNS_LISTEN_V4`].
pub const FAKE_IP_SLOT_MIN: u32 = 3;

/// Last allocatable Fake-IP slot (`198.19.255.254` / `fd00:198:18::1:fffe`), skipping the
/// `198.19.255.255` subnet broadcast address.
pub const FAKE_IP_SLOT_MAX: u32 = 131_070;

/// Total allocatable Fake-IP slots in `3..=131_070`.
pub const MAX_FAKE_IP_CAPACITY: usize = 131_068;

/// Default Fake-IP LRU capacity (`65,536` domains).
pub const DEFAULT_FAKE_IP_CAPACITY: usize = 65_536;

/// Short DNS TTL (1 second) advertised on synthesized Fake-IP `A` and `AAAA` answers so clients
/// refresh mappings promptly after pool eviction or configuration reload (V001).
pub const FAKE_IP_TTL: u32 = 1;

/// Dual-stack Fake-IP pair sharing one slot in [`FakeIpPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FakeIpPair {
    /// Shared slot offset in `3..=131_070`.
    pub slot: u32,
    /// Synthesized IPv4 Fake-IP (`198.18.x.y`).
    pub v4: Ipv4Addr,
    /// Synthesized IPv6 Fake-IP (`fd00:198:18::XXXX:YYYY`).
    pub v6: Ipv6Addr,
}

#[derive(Clone)]
struct LruEntry {
    domain: Arc<str>,
    prev: Option<u32>,
    next: Option<u32>,
}

#[derive(Clone)]
struct PoolInner {
    capacity: usize,
    next_fresh_slot: u32,
    domain_to_slot: HashMap<Arc<str>, u32>,
    slot_to_entry: HashMap<u32, LruEntry>,
    head: Option<u32>,
    tail: Option<u32>,
}

impl PoolInner {
    fn new(capacity: usize) -> Self {
        let clamped = capacity.clamp(1, MAX_FAKE_IP_CAPACITY);
        Self {
            capacity: clamped,
            next_fresh_slot: FAKE_IP_SLOT_MIN,
            domain_to_slot: HashMap::new(),
            slot_to_entry: HashMap::new(),
            head: None,
            tail: None,
        }
    }

    fn allocate(&mut self, domain: &str) -> FakeIpPair {
        if is_normalized_domain(domain) {
            if let Some(&slot) = self.domain_to_slot.get(domain) {
                self.move_to_front(slot);
                return pair_from_slot(slot);
            }
            return self.insert_normalized(Arc::from(domain));
        }

        let normalized = normalize_domain_name(domain);
        if let Some(&slot) = self.domain_to_slot.get(normalized.as_str()) {
            self.move_to_front(slot);
            return pair_from_slot(slot);
        }
        self.insert_normalized(Arc::from(normalized))
    }

    fn insert_normalized(&mut self, domain_arc: Arc<str>) -> FakeIpPair {
        let slot = if self.slot_to_entry.len() < self.capacity {
            let fresh = self.next_fresh_slot;
            self.next_fresh_slot += 1;
            fresh
        } else {
            self.evict_lru_slot()
        };

        self.domain_to_slot.insert(domain_arc.clone(), slot);
        self.slot_to_entry.insert(
            slot,
            LruEntry {
                domain: domain_arc,
                prev: None,
                next: None,
            },
        );
        self.push_front(slot);
        pair_from_slot(slot)
    }

    fn lookup_slot(&mut self, slot: u32) -> Option<Arc<str>> {
        let domain = self.slot_to_entry.get(&slot)?.domain.clone();
        self.move_to_front(slot);
        Some(domain)
    }

    fn evict_lru_slot(&mut self) -> u32 {
        let victim = self
            .tail
            .expect("LRU tail must exist when pool is at capacity");
        self.unlink(victim);
        if let Some(entry) = self.slot_to_entry.remove(&victim) {
            self.domain_to_slot.remove(&entry.domain);
        }
        victim
    }

    fn move_to_front(&mut self, slot: u32) {
        if self.head == Some(slot) {
            return;
        }
        self.unlink(slot);
        self.push_front(slot);
    }

    fn unlink(&mut self, slot: u32) {
        let (prev, next) = match self.slot_to_entry.get_mut(&slot) {
            Some(entry) => {
                let links = (entry.prev, entry.next);
                entry.prev = None;
                entry.next = None;
                links
            }
            None => return,
        };
        if let Some(prev_slot) = prev {
            if let Some(prev_entry) = self.slot_to_entry.get_mut(&prev_slot) {
                prev_entry.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(next_slot) = next {
            if let Some(next_entry) = self.slot_to_entry.get_mut(&next_slot) {
                next_entry.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn push_front(&mut self, slot: u32) {
        let old_head = self.head;
        if let Some(entry) = self.slot_to_entry.get_mut(&slot) {
            entry.prev = None;
            entry.next = old_head;
        }
        if let Some(old_head_slot) = old_head {
            if let Some(head_entry) = self.slot_to_entry.get_mut(&old_head_slot) {
                head_entry.prev = Some(slot);
            }
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
    }
}

/// Thread-safe single-table bidirectional LRU allocator assigning every Fake-IP domain one shared
/// slot across IPv4 (`198.18.0.0/15`), IPv6 (`fd00:198:18::/48`), and NAT64 (`64:ff9b::/96`)
/// (V001).
#[derive(Clone)]
pub struct FakeIpPool {
    inner: Arc<Mutex<PoolInner>>,
}

impl std::fmt::Debug for FakeIpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("FakeIpPool")
            .field("len", &guard.slot_to_entry.len())
            .field("capacity", &guard.capacity)
            .finish()
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new(DEFAULT_FAKE_IP_CAPACITY)
    }
}

impl FakeIpPool {
    /// Creates a new Fake-IP pool capped at `capacity` domains (clamped to `1..=131_068`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner::new(capacity))),
        }
    }

    /// Allocates or retrieves the shared dual-stack [`FakeIpPair`] for `domain`.
    #[must_use]
    pub fn allocate(&self, domain: &str) -> FakeIpPair {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.allocate(domain)
    }

    /// Looks up the dual-stack [`FakeIpPair`] for `domain` in `O(1)` without mutating LRU order or
    /// allocating a new slot.
    #[must_use]
    pub fn peek_by_domain(&self, domain: &str) -> Option<FakeIpPair> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = if is_normalized_domain(domain) {
            guard.domain_to_slot.get(domain).copied()?
        } else {
            let normalized = normalize_domain_name(domain);
            guard.domain_to_slot.get(normalized.as_str()).copied()?
        };
        Some(pair_from_slot(slot))
    }

    /// Reverse-maps an IPv4 Fake-IP (`198.18.0.0/15`), IPv6 Fake-IP (`fd00:198:18::/48`),
    /// IPv4-mapped IPv6 Fake-IP (`::ffff:198.18.x.y`), or RFC 6052 NAT64 Fake-IP
    /// (`64:ff9b::c612:xxxx`) back to its original domain name in one table lookup (V001).
    #[must_use]
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<Arc<str>> {
        let slot = extract_slot(ip)?;
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.lookup_slot(slot)
    }

    /// Searches the Fake-IP LRU pool from most-recent to least-recent, returning up to `limit`
    /// `(ipv4, domain)` pairs matching an exact IP query (`O(1)` via `extract_slot`, covering IPv4,
    /// IPv6, IPv4-mapped, and NAT64 Fake-IPs) or a case-insensitive domain substring (or all
    /// recent entries when `query` is `None` or empty).
    #[must_use]
    pub fn search_entries(&self, query: Option<&str>, limit: usize) -> Vec<(IpAddr, String)> {
        let cap = limit.max(1);
        let q_clean = query.map(str::trim).filter(|s| !s.is_empty());
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ip) = q_clean.and_then(|s| s.parse::<IpAddr>().ok()) {
            return extract_slot(ip)
                .and_then(|slot| {
                    guard
                        .slot_to_entry
                        .get(&slot)
                        .map(|e| vec![(IpAddr::V4(pair_from_slot(slot).v4), e.domain.to_string())])
                })
                .unwrap_or_default();
        }
        let q_lower = q_clean.map(str::to_ascii_lowercase);
        let mut out = Vec::new();
        let mut cursor = guard.head;
        while let Some(slot) = cursor {
            let Some(entry) = guard.slot_to_entry.get(&slot) else {
                break;
            };
            // Domains inserted via `allocate` are already normalized lowercase.
            let matched = q_lower
                .as_deref()
                .is_none_or(|sub| entry.domain.contains(sub));
            if matched {
                out.push((
                    IpAddr::V4(pair_from_slot(slot).v4),
                    entry.domain.to_string(),
                ));
                if out.len() >= cap {
                    break;
                }
            }
            cursor = entry.next;
        }
        out
    }

    /// Clears every entry from the Fake-IP pool and resets slot allocation, returning the number
    /// of evicted mappings.
    pub fn clear(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let count = guard.slot_to_entry.len();
        guard.domain_to_slot.clear();
        guard.slot_to_entry.clear();
        guard.head = None;
        guard.tail = None;
        guard.next_fresh_slot = FAKE_IP_SLOT_MIN;
        count
    }

    /// Returns the number of domains currently stored in the pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .slot_to_entry
            .len()
    }

    /// Returns `true` when the pool contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured maximum number of domains before LRU eviction.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .capacity
    }

    /// Returns `true` when `ip` lies in the IPv4 Fake-IP range (`198.18.0.0/15`), the IPv6 Fake-IP
    /// prefix (`fd00:198:18::/48`), an IPv4-mapped Fake-IP (`::ffff:198.18.x.y`), or an RFC 6052
    /// NAT64-embedded Fake-IP (`64:ff9b::198.18.x.y`).
    #[must_use]
    pub fn is_fake_ip(ip: IpAddr) -> bool {
        is_fake_ip(ip)
    }

    #[cfg(test)]
    pub(crate) fn deep_clone(&self) -> Self {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self {
            inner: Arc::new(Mutex::new(guard.clone())),
        }
    }

    #[cfg(test)]
    pub(crate) fn lru_entries(&self) -> Vec<(Arc<str>, u32)> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::with_capacity(guard.slot_to_entry.len());
        let mut cursor = guard.head;
        let mut prev_seen: Option<u32> = None;
        while let Some(slot) = cursor {
            assert!(
                out.len() <= guard.slot_to_entry.len(),
                "LRU linked list cycle detected"
            );
            let entry = guard
                .slot_to_entry
                .get(&slot)
                .expect("LRU node slot must exist in slot_to_entry");
            assert_eq!(entry.prev, prev_seen, "LRU prev pointer mismatch");
            assert_eq!(
                guard.domain_to_slot.get(&entry.domain).copied(),
                Some(slot),
                "domain_to_slot bijection mismatch"
            );
            out.push((Arc::clone(&entry.domain), slot));
            prev_seen = Some(slot);
            cursor = entry.next;
        }
        assert_eq!(prev_seen, guard.tail, "LRU tail pointer mismatch");
        assert_eq!(out.len(), guard.slot_to_entry.len());
        assert_eq!(out.len(), guard.domain_to_slot.len());
        out
    }
}

/// Returns `true` when `ip` belongs to the IPv4 Fake-IP subnet (`198.18.0.0/15`), IPv6 Fake-IP
/// prefix (`fd00:198:18::/48`), IPv4-mapped Fake-IP (`::ffff:198.18.x.y`), or RFC 6052 NAT64
/// Fake-IP (`64:ff9b::198.18.x.y`) (V001).
///
/// Operates purely on `Copy` integer bit representations with zero heap or slice-equality
/// reachability so Tier-2 Kani proofs verify this function directly (volto D169).
#[must_use]
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_fake_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4_from_v6(v6) {
                return is_fake_v4(v4);
            }
            let segs = v6.segments();
            segs[0] == 0xfd00 && segs[1] == 0x0198 && segs[2] == 0x0018
        }
    }
}

/// Returns `true` when `domain` is already in canonical `normalize_domain_name` form (non-empty,
/// no leading/trailing whitespace, no trailing `.`, and no ASCII uppercase letters) so hot-path
/// lookups avoid allocating a temporary `String`.
fn is_normalized_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.trim().len() == domain.len()
        && !domain.ends_with('.')
        && !domain.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_fake_v4(v4: Ipv4Addr) -> bool {
    (u32::from(v4) & FAKE_IP_V4_MASK) == FAKE_IP_V4_BASE
}

fn low_u32(bits: u128) -> u32 {
    let bytes = bits.to_be_bytes();
    u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]])
}

fn embedded_v4_from_v6(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = u128::from(v6);
    let prefix = bits & !LOW_32_MASK;
    if prefix == IPV4_MAPPED_PREFIX_BITS || prefix == NAT64_WKP_PREFIX_BITS {
        Some(Ipv4Addr::from(low_u32(bits)))
    } else {
        None
    }
}

fn pair_from_slot(slot: u32) -> FakeIpPair {
    FakeIpPair {
        slot,
        v4: Ipv4Addr::from(FAKE_IP_V4_BASE + slot),
        v6: Ipv6Addr::from(FAKE_IP_V6_BASE | u128::from(slot)),
    }
}

fn extract_slot(ip: IpAddr) -> Option<u32> {
    match ip {
        IpAddr::V4(v4) => slot_from_v4(v4),
        IpAddr::V6(v6) => match embedded_v4_from_v6(v6) {
            Some(v4) => slot_from_v4(v4),
            None => slot_from_v6(v6),
        },
    }
}

fn slot_from_v4(v4: Ipv4Addr) -> Option<u32> {
    if !is_fake_v4(v4) {
        return None;
    }
    let slot = u32::from(v4) - FAKE_IP_V4_BASE;
    (FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX)
        .contains(&slot)
        .then_some(slot)
}

fn slot_from_v6(v6: Ipv6Addr) -> Option<u32> {
    let bits = u128::from(v6);
    if (bits & !LOW_32_MASK) != FAKE_IP_V6_BASE {
        return None;
    }
    let slot = low_u32(bits);
    (FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX)
        .contains(&slot)
        .then_some(slot)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves that every allocatable Fake-IP slot in `3..=131_070` avoids reserved addresses and
    /// round-trips bijectively across IPv4, IPv6, IPv4-mapped IPv6, and NAT64 encodings (V001,
    /// volto D169).
    #[kani::proof]
    fn proof_fakeip_slot_bijection_v4_v6_and_nat64() {
        let slot: u32 = kani::any();
        kani::assume((FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX).contains(&slot));

        let pair = pair_from_slot(slot);
        assert!(pair.slot == slot);

        let v4_raw = u32::from(pair.v4);
        assert!(v4_raw != u32::from(Ipv4Addr::new(198, 18, 0, 0)));
        assert!(v4_raw != u32::from(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(v4_raw != u32::from(Ipv4Addr::new(198, 18, 0, 2)));
        assert!(v4_raw != u32::from(Ipv4Addr::new(198, 19, 255, 255)));

        assert!(is_fake_ip(IpAddr::V4(pair.v4)));
        assert!(is_fake_ip(IpAddr::V6(pair.v6)));

        assert!(matches!(slot_from_v4(pair.v4), Some(s) if s == slot));
        assert!(matches!(slot_from_v6(pair.v6), Some(s) if s == slot));
        assert!(matches!(extract_slot(IpAddr::V4(pair.v4)), Some(s) if s == slot));
        assert!(matches!(extract_slot(IpAddr::V6(pair.v6)), Some(s) if s == slot));

        let mapped_v6 = Ipv6Addr::from(IPV4_MAPPED_PREFIX_BITS | u128::from(v4_raw));
        let nat64_v6 = Ipv6Addr::from(NAT64_WKP_PREFIX_BITS | u128::from(v4_raw));

        assert!(is_fake_ip(IpAddr::V6(mapped_v6)));
        assert!(is_fake_ip(IpAddr::V6(nat64_v6)));
        assert!(matches!(extract_slot(IpAddr::V6(mapped_v6)), Some(s) if s == slot));
        assert!(matches!(extract_slot(IpAddr::V6(nat64_v6)), Some(s) if s == slot));
    }

    /// Proves exact subnet boundary completeness for `is_fake_ip`, `extract_slot`, `slot_from_v4`,
    /// and `slot_from_v6` across all `2^32` IPv4 and `2^128` IPv6 bit patterns, including
    /// non-zero `/48` subnet bits and reserved IPv4 offsets inside mapped/NAT64 prefixes (V001,
    /// volto D169).
    #[kani::proof]
    fn proof_fakeip_subnet_boundary_completeness() {
        let raw_v4: u32 = kani::any();
        let v4_addr = Ipv4Addr::from(raw_v4);
        let v4_in_subnet = (raw_v4 & FAKE_IP_V4_MASK) == FAKE_IP_V4_BASE;
        let expected_v4_slot = raw_v4.wrapping_sub(FAKE_IP_V4_BASE);
        let expected_v4_valid =
            v4_in_subnet && (FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX).contains(&expected_v4_slot);
        assert!(is_fake_ip(IpAddr::V4(v4_addr)) == v4_in_subnet);
        match slot_from_v4(v4_addr) {
            Some(s) => {
                assert!(expected_v4_valid);
                assert!(s == expected_v4_slot);
            }
            None => {
                assert!(!expected_v4_valid);
            }
        }
        match extract_slot(IpAddr::V4(v4_addr)) {
            Some(s) => {
                assert!(expected_v4_valid);
                assert!(s == expected_v4_slot);
            }
            None => {
                assert!(!expected_v4_valid);
            }
        }

        let raw_v6: u128 = kani::any();
        let v6_addr = Ipv6Addr::from(raw_v6);
        let hi96 = raw_v6 & !LOW_32_MASK;
        let v6_in_alloc_prefix = hi96 == FAKE_IP_V6_BASE;
        let expected_v6_slot = low_u32(raw_v6);
        let expected_v6_valid =
            v6_in_alloc_prefix && (FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX).contains(&expected_v6_slot);
        match slot_from_v6(v6_addr) {
            Some(s) => {
                assert!(expected_v6_valid);
                assert!(s == expected_v6_slot);
            }
            None => {
                assert!(!expected_v6_valid);
            }
        }

        if hi96 == IPV4_MAPPED_PREFIX_BITS || hi96 == NAT64_WKP_PREFIX_BITS {
            let emb_in_subnet = (expected_v6_slot & FAKE_IP_V4_MASK) == FAKE_IP_V4_BASE;
            let emb_slot = expected_v6_slot.wrapping_sub(FAKE_IP_V4_BASE);
            let emb_valid =
                emb_in_subnet && (FAKE_IP_SLOT_MIN..=FAKE_IP_SLOT_MAX).contains(&emb_slot);
            assert!(is_fake_ip(IpAddr::V6(v6_addr)) == emb_in_subnet);
            match extract_slot(IpAddr::V6(v6_addr)) {
                Some(s) => {
                    assert!(emb_valid);
                    assert!(s == emb_slot);
                }
                None => {
                    assert!(!emb_valid);
                }
            }
        } else {
            let in_fake_v6_slash48 = (raw_v6 >> 80) == 0xfd00_0198_0018_u128;
            assert!(is_fake_ip(IpAddr::V6(v6_addr)) == in_fake_v6_slash48);
            match extract_slot(IpAddr::V6(v6_addr)) {
                Some(s) => {
                    assert!(expected_v6_valid);
                    assert!(s == expected_v6_slot);
                }
                None => {
                    assert!(!expected_v6_valid);
                }
            }
        }
    }
}
