//! RFC 1071 16-bit one's-complement checksums and RFC 793 32-bit modular sequence comparisons
//! (V001).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::wire::IPPROTO_UDP;

/// Accumulates big-endian 16-bit words from `data` into a 64-bit one's-complement sum without
/// folding carries so inputs at or above 131,074 bytes never drop 32-bit carry bits (RFC 1071
/// Section 4.1).
///
/// Unrolls 16-byte chunks into eight `u16` additions per iteration (at most `8 * 65_535` per chunk,
/// guaranteeing overflow-free `u64` accumulation up to 562 TB) so LLVM vectorizes cleanly without
/// `unsafe` or `as` casts (V001).
#[must_use]
pub fn checksum_sum(data: &[u8]) -> u64 {
    let mut sum: u64 = 0;
    let (wide_chunks, tail) = data.as_chunks::<16>();
    for chunk in wide_chunks {
        let w0 = u64::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        let w1 = u64::from(u16::from_be_bytes([chunk[2], chunk[3]]));
        let w2 = u64::from(u16::from_be_bytes([chunk[4], chunk[5]]));
        let w3 = u64::from(u16::from_be_bytes([chunk[6], chunk[7]]));
        let w4 = u64::from(u16::from_be_bytes([chunk[8], chunk[9]]));
        let w5 = u64::from(u16::from_be_bytes([chunk[10], chunk[11]]));
        let w6 = u64::from(u16::from_be_bytes([chunk[12], chunk[13]]));
        let w7 = u64::from(u16::from_be_bytes([chunk[14], chunk[15]]));
        sum = sum.wrapping_add(w0 + w1 + w2 + w3 + w4 + w5 + w6 + w7);
    }
    let (chunks, remainder) = tail.as_chunks::<2>();
    for chunk in chunks {
        sum = sum.wrapping_add(u64::from(u16::from_be_bytes(*chunk)));
    }
    if let [last] = remainder {
        sum = sum.wrapping_add(u64::from(u16::from_be_bytes([*last, 0])));
    }
    sum
}

/// Folds a 64-bit one's-complement accumulator into a 16-bit checksum by adding carry bits and
/// taking the bitwise one's complement (RFC 1071 Section 1).
#[must_use]
pub const fn fold_checksum(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let bytes = sum.to_be_bytes();
    !u16::from_be_bytes([bytes[6], bytes[7]])
}

/// Computes the RFC 1071 16-bit one's-complement Internet checksum over `data`.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum(checksum_sum(data))
}

/// Computes the IPv4 header checksum over `header`, ignoring bytes `10..12` where the checksum
/// field sits so callers may pass either a zeroed or populated header (RFC 791 Section 3.1).
#[must_use]
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    if header.len() < 12 {
        return internet_checksum(header);
    }
    let sum = checksum_sum(&header[..10]).wrapping_add(checksum_sum(&header[12..]));
    fold_checksum(sum)
}

/// Verifies that an IPv4 header has a valid RFC 791 header checksum.
#[must_use]
pub fn verify_ipv4_header_checksum(header: &[u8]) -> bool {
    header.len() >= 20 && internet_checksum(header) == 0
}

fn ipv4_pseudo_header_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload_len: usize) -> u64 {
    let len_u16 = u16::try_from(payload_len).unwrap_or(u16::MAX);
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&len_u16.to_be_bytes());
    checksum_sum(&pseudo)
}

fn ipv6_pseudo_header_sum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    payload_len: usize,
) -> u64 {
    let len_u32 = u32::try_from(payload_len).unwrap_or(u32::MAX);
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&len_u32.to_be_bytes());
    pseudo[39] = next_header;
    checksum_sum(&pseudo)
}

/// Computes the IPv4 upper-layer (TCP or UDP) checksum over the IPv4 pseudo-header and `segment`,
/// mapping a computed UDP checksum of `0x0000` to `0xffff` per RFC 768. Callers should zero the
/// transport checksum bytes in `segment` prior to calling.
#[must_use]
pub fn transport_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let sum =
        ipv4_pseudo_header_sum(src, dst, proto, segment.len()).wrapping_add(checksum_sum(segment));
    let folded = fold_checksum(sum);
    if proto == IPPROTO_UDP && folded == 0 {
        0xffff
    } else {
        folded
    }
}

/// Computes the IPv6 upper-layer (TCP, UDP, or ICMPv6) checksum over the RFC 8200 Section 8.1
/// pseudo-header and `segment`, mapping a computed UDP checksum of `0x0000` to `0xffff`. Callers
/// should zero the transport checksum bytes in `segment` prior to calling.
#[must_use]
pub fn transport_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, segment: &[u8]) -> u16 {
    let sum = ipv6_pseudo_header_sum(src, dst, next_header, segment.len())
        .wrapping_add(checksum_sum(segment));
    let folded = fold_checksum(sum);
    if next_header == IPPROTO_UDP && folded == 0 {
        0xffff
    } else {
        folded
    }
}

/// Verifies an IPv4 transport checksum for `segment`. For UDPv4, a wire checksum of `0x0000`
/// indicates that the sender omitted checksum computation and is accepted per RFC 768.
#[must_use]
pub fn verify_transport_checksum_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    segment: &[u8],
) -> bool {
    if proto == IPPROTO_UDP && segment.len() >= 8 && segment[6] == 0 && segment[7] == 0 {
        return true;
    }
    let sum =
        ipv4_pseudo_header_sum(src, dst, proto, segment.len()).wrapping_add(checksum_sum(segment));
    fold_checksum(sum) == 0
}

/// Verifies an IPv6 transport checksum (TCP, UDP, or ICMPv6) for `segment`. For UDPv6, a wire
/// checksum of `0x0000` is rejected per RFC 8200 Section 8.1.
#[must_use]
pub fn verify_transport_checksum_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    segment: &[u8],
) -> bool {
    if next_header == IPPROTO_UDP && segment.len() >= 8 && segment[6] == 0 && segment[7] == 0 {
        return false;
    }
    let sum = ipv6_pseudo_header_sum(src, dst, next_header, segment.len())
        .wrapping_add(checksum_sum(segment));
    fold_checksum(sum) == 0
}

/// Returns `true` when TCP sequence number `a` strictly precedes `b` modulo `2^32` (RFC 793).
///
/// The distance `b.wrapping_sub(a)` must lie in `1..0x8000_0000` so the relation is strictly
/// irreflexive and asymmetric across the entire `u32` domain including the `2^31` antipode.
#[must_use]
pub const fn seq_lt(a: u32, b: u32) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < 0x8000_0000
}

/// Returns `true` when TCP sequence number `a` precedes or equals `b` modulo `2^32` (RFC 793).
#[must_use]
pub const fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

/// Returns `true` when TCP sequence number `a` strictly follows `b` modulo `2^32` (RFC 793).
#[must_use]
pub const fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}

/// Returns `true` when TCP sequence number `a` follows or equals `b` modulo `2^32` (RFC 793).
#[must_use]
pub const fn seq_ge(a: u32, b: u32) -> bool {
    a == b || seq_gt(a, b)
}

/// Returns `true` when `x` lies in the modular closed interval `[lo, hi]` with `seq_le(lo, hi)`.
///
/// Checking `seq_le(lo, hi)` first prevents antipodal false positives when `lo` follows `hi`.
#[must_use]
pub const fn seq_between(lo: u32, x: u32, hi: u32) -> bool {
    seq_le(lo, hi) && x.wrapping_sub(lo) <= hi.wrapping_sub(lo)
}

#[cfg(kani)]
mod kani_proofs {
    use super::{fold_checksum, internet_checksum};

    // Proves 64-bit RFC 1071 carry folding terminates cleanly across all 2^64 inputs and that
    // embedding the computed checksum into a zeroed 8-byte header yields a zero verification
    // checksum across all 2^48 non-checksum bit patterns (V001, volto D169).
    #[kani::proof]
    #[kani::unwind(10)]
    fn proof_rfc1071_fold_and_header_self_inverse() {
        let sum: u64 = kani::any();
        let folded = fold_checksum(sum);
        if let Ok(small) = u16::try_from(sum) {
            assert!(folded == !small);
        }

        let mut hdr: [u8; 8] = kani::any();
        hdr[2] = 0;
        hdr[3] = 0;
        let cksum = internet_checksum(&hdr).to_be_bytes();
        hdr[2] = cksum[0];
        hdr[3] = cksum[1];
        assert!(internet_checksum(&hdr) == 0);
    }
}
