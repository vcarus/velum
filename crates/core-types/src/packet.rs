//! Zero-copy packet buffer reserving header headroom and trailer tailroom for L3/proxy framing.

use bytes::{Bytes, BytesMut};

/// Leading bytes reserved ahead of packet payloads so IP, UDP, SOCKS5, Shadowsocks, or MASQUE
/// headers can be prepended without reallocating (V001).
pub const HEADROOM: usize = 128;

/// Trailing bytes reserved behind packet payloads so AEAD tags or FEC trailers can be appended
/// without reallocating (V001).
pub const TAILROOM: usize = 32;

/// Contiguous packet buffer backed by [`BytesMut`] with reserved [`HEADROOM`] and [`TAILROOM`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketBuf {
    buf: BytesMut,
    head: usize,
}

impl PacketBuf {
    /// Allocates an empty packet buffer with room for `payload_cap` bytes plus [`HEADROOM`] and
    /// [`TAILROOM`].
    #[must_use]
    pub fn with_capacity(payload_cap: usize) -> Self {
        let total = HEADROOM
            .saturating_add(payload_cap)
            .saturating_add(TAILROOM);
        let mut buf = BytesMut::with_capacity(total);
        // Zero-initialize the headroom slice so safe slicing can write headers in place.
        buf.resize(HEADROOM, 0);
        Self {
            buf,
            head: HEADROOM,
        }
    }

    /// Creates a packet buffer containing `payload` with [`HEADROOM`] ahead and [`TAILROOM`] behind.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Self {
        let mut packet = Self::with_capacity(payload.len());
        packet.buf.extend_from_slice(payload);
        packet
    }

    /// Returns the active payload slice.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.buf[self.head..]
    }

    /// Returns a mutable reference to the active payload slice.
    #[must_use]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.head..]
    }

    /// Returns the active payload length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len().saturating_sub(self.head)
    }

    /// Returns `true` when the active payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of bytes that can be prepended without reallocating.
    #[must_use]
    pub fn headroom(&self) -> usize {
        self.head
    }

    /// Returns the number of bytes that can be appended without reallocating.
    #[must_use]
    pub fn tailroom(&self) -> usize {
        self.buf.capacity().saturating_sub(self.buf.len())
    }

    /// Prepends `prefix` ahead of the active payload, writing in place without reallocating when
    /// `prefix.len() <= self.headroom()`.
    pub fn prepend(&mut self, prefix: &[u8]) {
        if prefix.len() <= self.head {
            let new_head = self.head - prefix.len();
            self.buf[new_head..self.head].copy_from_slice(prefix);
            self.head = new_head;
            return;
        }
        let payload_len = self.len();
        let new_total = HEADROOM
            .saturating_add(prefix.len())
            .saturating_add(payload_len)
            .saturating_add(TAILROOM);
        let mut next = BytesMut::with_capacity(new_total);
        next.resize(HEADROOM, 0);
        next.extend_from_slice(prefix);
        next.extend_from_slice(self.payload());
        self.buf = next;
        self.head = HEADROOM;
    }

    /// Appends `suffix` after the active payload, writing in place without reallocating when
    /// `suffix.len() <= self.tailroom()`.
    pub fn append(&mut self, suffix: &[u8]) {
        if suffix.len() <= self.tailroom() {
            self.buf.extend_from_slice(suffix);
            return;
        }
        let payload_len = self.len();
        let new_total = HEADROOM
            .saturating_add(payload_len)
            .saturating_add(suffix.len())
            .saturating_add(TAILROOM);
        let mut next = BytesMut::with_capacity(new_total);
        next.resize(HEADROOM, 0);
        next.extend_from_slice(self.payload());
        next.extend_from_slice(suffix);
        self.buf = next;
        self.head = HEADROOM;
    }

    /// Advances the front of the active payload by `n` bytes (clamped to `self.len()`) without
    /// copying.
    pub fn trim_front(&mut self, n: usize) {
        let step = n.min(self.len());
        self.head += step;
    }

    /// Freezes the active payload into immutable [`Bytes`] without copying.
    #[must_use]
    pub fn into_bytes(mut self) -> Bytes {
        self.buf.split_off(self.head).freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepend_and_append_within_reserved_room_do_not_reallocate() {
        let mut pkt = PacketBuf::from_payload(b"hello");
        assert_eq!(pkt.headroom(), HEADROOM);
        assert!(pkt.tailroom() >= TAILROOM);
        let base_ptr = pkt.buf.as_ptr();

        pkt.prepend(b"hdr:");
        assert_eq!(pkt.buf.as_ptr(), base_ptr);
        assert_eq!(pkt.headroom(), HEADROOM - 4);
        assert_eq!(pkt.payload(), b"hdr:hello");

        pkt.append(b":tag16bytes12345");
        assert_eq!(pkt.buf.as_ptr(), base_ptr);
        assert_eq!(pkt.payload(), b"hdr:hello:tag16bytes12345");

        pkt.trim_front(4);
        assert_eq!(pkt.payload(), b"hello:tag16bytes12345");
        assert_eq!(pkt.headroom(), HEADROOM);

        let frozen = pkt.into_bytes();
        assert_eq!(&frozen[..], b"hello:tag16bytes12345");
    }

    #[test]
    fn prepend_and_append_beyond_reserved_room_grow_cleanly() {
        let mut pkt = PacketBuf::with_capacity(4);
        assert!(pkt.is_empty());

        let large_prefix = vec![0xAA; HEADROOM + 17];
        pkt.prepend(&large_prefix);
        assert_eq!(pkt.len(), HEADROOM + 17);
        assert_eq!(pkt.headroom(), HEADROOM);

        let large_suffix = vec![0xBB; TAILROOM + 23];
        pkt.append(&large_suffix);
        assert_eq!(pkt.len(), HEADROOM + 17 + TAILROOM + 23);
        assert_eq!(&pkt.payload()[..HEADROOM + 17], &large_prefix[..]);
        assert_eq!(&pkt.payload()[HEADROOM + 17..], &large_suffix[..]);
    }
}
