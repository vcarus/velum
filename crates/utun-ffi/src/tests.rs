//! Unit and async `socket_pair` tests for `velum-utun-ffi` (never opens a real kernel `utun`).

use std::io;
use std::os::fd::AsFd as _;

use bytes::BytesMut;
use socket2::{Domain, Socket, Type};
use velum_core_types::{HEADROOM, PacketBuf, TunDevice};

use crate::{
    AF_INET_FAMILY, AsyncTunDevice, AtomicBatchIoMode, BatchIoMode, DARWIN_AF_INET6_FAMILY,
    DEFAULT_BATCH_CAPACITY, IPV4_MIN_HEADER_LEN, IPV6_MIN_HEADER_LEN, IpFamily,
    LINUX_AF_INET6_FAMILY, MAX_UTUN_MTU, MIN_UTUN_MTU, UTUN_HEADER_LEN, UtunError,
    open_kernel_utun, prepend_utun_header, probe_batch_io_mode, set_interface_mtu,
    strip_utun_header, try_recv_batch, try_send_batch, validate_utun_mtu,
};

fn build_ipv4_packet(total_len: usize, seq: u16) -> PacketBuf {
    assert!(total_len >= IPV4_MIN_HEADER_LEN);
    let mut raw = vec![0u8; total_len];
    raw[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    let len_u16 = u16::try_from(total_len).expect("IPv4 total_len fits in u16");
    raw[2..4].copy_from_slice(&len_u16.to_be_bytes());
    raw[4..6].copy_from_slice(&seq.to_be_bytes());
    raw[8] = 64; // TTL
    raw[9] = 17; // UDP
    raw[12..16].copy_from_slice(&[198, 18, 0, 1]);
    raw[16..20].copy_from_slice(&[198, 18, 0, 2]);
    for (idx, byte) in raw[IPV4_MIN_HEADER_LEN..].iter_mut().enumerate() {
        *byte = u8::try_from((idx + usize::from(seq)) & 0xff).expect("masked byte fits in u8");
    }
    PacketBuf::from_payload(&raw)
}

fn build_ipv6_packet(total_len: usize, seq: u16) -> PacketBuf {
    assert!(total_len >= IPV6_MIN_HEADER_LEN);
    let mut raw = vec![0u8; total_len];
    raw[0] = 0x60; // IPv6 version nibble = 6
    let payload_len =
        u16::try_from(total_len - IPV6_MIN_HEADER_LEN).expect("IPv6 payload_len fits in u16");
    raw[4..6].copy_from_slice(&payload_len.to_be_bytes());
    raw[6] = 17; // Next Header = UDP
    raw[7] = 64; // Hop Limit
    raw[8..24].copy_from_slice(&[0xfd, 0x00, 0x01, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    raw[24..40].copy_from_slice(&[0xfd, 0x00, 0x01, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    if total_len >= IPV6_MIN_HEADER_LEN + 2 {
        raw[IPV6_MIN_HEADER_LEN..IPV6_MIN_HEADER_LEN + 2].copy_from_slice(&seq.to_be_bytes());
    }
    for (idx, byte) in raw[IPV6_MIN_HEADER_LEN..].iter_mut().enumerate().skip(2) {
        *byte = u8::try_from((idx + usize::from(seq) * 3) & 0xff).expect("masked byte fits in u8");
    }
    PacketBuf::from_payload(&raw)
}

#[test]
fn mtu_validation_enforces_inclusive_bounds() {
    assert!(matches!(
        validate_utun_mtu(0),
        Err(UtunError::InvalidMtu(0))
    ));
    assert!(matches!(
        validate_utun_mtu(MIN_UTUN_MTU - 1),
        Err(UtunError::InvalidMtu(1279))
    ));
    assert_eq!(validate_utun_mtu(MIN_UTUN_MTU).unwrap(), 1280);
    assert_eq!(validate_utun_mtu(1500).unwrap(), 1500);
    assert_eq!(validate_utun_mtu(4064).unwrap(), 4064);
    assert_eq!(validate_utun_mtu(9000).unwrap(), 9000);
    assert_eq!(validate_utun_mtu(MAX_UTUN_MTU).unwrap(), 16384);
    assert!(matches!(
        validate_utun_mtu(MAX_UTUN_MTU + 1),
        Err(UtunError::InvalidMtu(16385))
    ));
    assert!(matches!(
        validate_utun_mtu(u16::MAX),
        Err(UtunError::InvalidMtu(u16::MAX))
    ));
}

#[test]
fn ipv4_zero_copy_prepend_and_strip_round_trip() {
    let mut pkt = build_ipv4_packet(64, 7);
    let original = pkt.payload().to_vec();
    let ptr_before = pkt.payload().as_ptr();
    assert_eq!(pkt.headroom(), HEADROOM);

    let family = prepend_utun_header(&mut pkt).unwrap();
    assert_eq!(family, IpFamily::Ipv4);
    assert_eq!(pkt.headroom(), HEADROOM - UTUN_HEADER_LEN);
    assert_eq!(pkt.len(), original.len() + UTUN_HEADER_LEN);
    assert_eq!(
        &pkt.payload()[..UTUN_HEADER_LEN],
        &AF_INET_FAMILY.to_be_bytes()
    );
    // Zero-copy check: payload shifted left by exactly 4 bytes inside the same allocation.
    assert_eq!(pkt.payload()[UTUN_HEADER_LEN..].as_ptr(), ptr_before);

    let stripped = strip_utun_header(&mut pkt).unwrap();
    assert_eq!(stripped, IpFamily::Ipv4);
    assert_eq!(pkt.headroom(), HEADROOM);
    assert_eq!(pkt.payload(), original.as_slice());
    assert_eq!(pkt.payload().as_ptr(), ptr_before);
}

#[test]
fn ipv6_zero_copy_prepend_and_strip_round_trip_and_cross_platform_tags() {
    let mut pkt = build_ipv6_packet(128, 42);
    let original = pkt.payload().to_vec();
    let ptr_before = pkt.payload().as_ptr();
    assert_eq!(pkt.headroom(), HEADROOM);

    let family = prepend_utun_header(&mut pkt).unwrap();
    assert_eq!(family, IpFamily::Ipv6);
    assert_eq!(pkt.headroom(), HEADROOM - UTUN_HEADER_LEN);
    assert_eq!(
        &pkt.payload()[..UTUN_HEADER_LEN],
        &IpFamily::Ipv6.to_utun_header()
    );
    assert_eq!(pkt.payload()[UTUN_HEADER_LEN..].as_ptr(), ptr_before);

    let stripped = strip_utun_header(&mut pkt).unwrap();
    assert_eq!(stripped, IpFamily::Ipv6);
    assert_eq!(pkt.payload(), original.as_slice());
    assert_eq!(pkt.payload().as_ptr(), ptr_before);

    // Both Darwin (30) and Linux (10) AF_INET6 prefixes must decode cleanly for IPv6 payloads.
    for family_tag in [DARWIN_AF_INET6_FAMILY, LINUX_AF_INET6_FAMILY] {
        let mut cross = PacketBuf::from_payload(&original);
        cross.prepend(&family_tag.to_be_bytes());
        assert_eq!(strip_utun_header(&mut cross).unwrap(), IpFamily::Ipv6);
        assert_eq!(cross.payload(), original.as_slice());
    }
}

#[test]
fn framing_rejects_short_frames_unknown_families_and_version_mismatches() {
    // Empty and short frames on prepend.
    let mut empty = PacketBuf::from_payload(&[]);
    assert!(matches!(
        prepend_utun_header(&mut empty),
        Err(UtunError::ShortFrame(0))
    ));

    let mut short_v4 = PacketBuf::from_payload(&[0x45; IPV4_MIN_HEADER_LEN - 1]);
    assert!(matches!(
        prepend_utun_header(&mut short_v4),
        Err(UtunError::ShortFrame(19))
    ));

    let mut short_v6 = PacketBuf::from_payload(&[0x60; IPV6_MIN_HEADER_LEN - 1]);
    assert!(matches!(
        prepend_utun_header(&mut short_v6),
        Err(UtunError::ShortFrame(39))
    ));

    let mut bad_ver = PacketBuf::from_payload(&[0x50; 40]);
    assert!(matches!(
        prepend_utun_header(&mut bad_ver),
        Err(UtunError::UnsupportedFamily(5))
    ));

    // Short frames on strip (0, 3, 4, 23 for IPv4, 43 for IPv6).
    for len in [0usize, 3, 4] {
        let mut buf = vec![0u8; len];
        if len == 4 {
            buf.copy_from_slice(&AF_INET_FAMILY.to_be_bytes());
        }
        let mut pkt = PacketBuf::from_payload(&buf);
        let err = strip_utun_header(&mut pkt).unwrap_err();
        assert!(matches!(err, UtunError::ShortFrame(n) if n == len));
        assert_eq!(pkt.len(), len);
    }

    let mut short_v4_frame = PacketBuf::from_payload(&[0x45; IPV4_MIN_HEADER_LEN - 1]);
    short_v4_frame.prepend(&AF_INET_FAMILY.to_be_bytes());
    let orig_len = short_v4_frame.len();
    assert!(matches!(
        strip_utun_header(&mut short_v4_frame),
        Err(UtunError::ShortFrame(23))
    ));
    assert_eq!(short_v4_frame.len(), orig_len);

    let mut short_v6_frame = PacketBuf::from_payload(&[0x60; IPV6_MIN_HEADER_LEN - 1]);
    short_v6_frame.prepend(&DARWIN_AF_INET6_FAMILY.to_be_bytes());
    assert!(matches!(
        strip_utun_header(&mut short_v6_frame),
        Err(UtunError::ShortFrame(43))
    ));

    // Unsupported family tag.
    let mut bad_family = build_ipv4_packet(40, 1);
    bad_family.prepend(&99u32.to_be_bytes());
    assert!(matches!(
        strip_utun_header(&mut bad_family),
        Err(UtunError::UnsupportedFamily(99))
    ));

    // Header family / IP version mismatch (both directions).
    let mut v4_in_v6 = build_ipv4_packet(40, 2);
    v4_in_v6.prepend(&DARWIN_AF_INET6_FAMILY.to_be_bytes());
    assert!(matches!(
        strip_utun_header(&mut v4_in_v6),
        Err(UtunError::VersionMismatch {
            header_family: DARWIN_AF_INET6_FAMILY,
            ip_version: 4,
        })
    ));

    let mut v6_in_v4 = build_ipv6_packet(60, 3);
    v6_in_v4.prepend(&AF_INET_FAMILY.to_be_bytes());
    assert!(matches!(
        strip_utun_header(&mut v6_in_v4),
        Err(UtunError::VersionMismatch {
            header_family: AF_INET_FAMILY,
            ip_version: 6,
        })
    ));
}

#[test]
fn invalid_mtu_and_ifname_rejected_before_privileged_syscalls() {
    assert!(matches!(
        open_kernel_utun(None, 512),
        Err(UtunError::InvalidMtu(512))
    ));
    assert!(matches!(
        set_interface_mtu("utun0", 20000),
        Err(UtunError::InvalidMtu(20000))
    ));

    #[cfg(target_os = "macos")]
    {
        assert!(matches!(
            set_interface_mtu("", 1500),
            Err(UtunError::Io(err)) if err.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            set_interface_mtu("utun0123456789abcdef", 1500),
            Err(UtunError::Io(err)) if err.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[cfg(not(target_os = "macos"))]
    {
        assert!(matches!(
            open_kernel_utun(None, 1500),
            Err(UtunError::UnsupportedPlatform)
        ));
        assert!(matches!(
            set_interface_mtu("utun0", 1500),
            Err(UtunError::UnsupportedPlatform)
        ));
    }
}

#[test]
fn atomic_batch_mode_downgrade_fires_once() {
    let cell = AtomicBatchIoMode::new(BatchIoMode::SendRecvMsgX);
    assert_eq!(cell.load(), BatchIoMode::SendRecvMsgX);
    assert!(cell.downgrade_to_fallback());
    assert_eq!(cell.load(), BatchIoMode::ReadWriteFallback);
    assert!(!cell.downgrade_to_fallback());
}

#[test]
fn non_socket_pipe_probes_as_fallback_and_transfers_frames() {
    let (read_fd, write_fd) = io::pipe().expect("pipe creation");
    rustix::io::ioctl_fionbio(&read_fd, true).unwrap();
    rustix::io::ioctl_fionbio(&write_fd, true).unwrap();

    assert_eq!(
        probe_batch_io_mode(read_fd.as_fd()),
        BatchIoMode::ReadWriteFallback
    );
    assert_eq!(
        probe_batch_io_mode(write_fd.as_fd()),
        BatchIoMode::ReadWriteFallback
    );

    let mode = AtomicBatchIoMode::new(BatchIoMode::ReadWriteFallback);
    let sent = try_send_batch(write_fd.as_fd(), &mode, &[b"ping".as_slice()]).unwrap();
    assert_eq!(sent, 1);

    let mut received: Vec<BytesMut> = Vec::new();
    let count = try_recv_batch(read_fd.as_fd(), &mode, 4, 64, &mut received).unwrap();
    assert_eq!(count, 1);
    assert_eq!(&received[0][..], b"ping");
}

#[test]
fn enobufs_stops_batch_cleanly_without_corrupting_queued_frames() {
    let (tx, rx) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
    tx.set_nonblocking(true).unwrap();
    rx.set_nonblocking(true).unwrap();
    // Use a small receive buffer so a 32-frame 4 KiB burst reliably hits ENOBUFS/WouldBlock.
    let _ = tx.set_send_buffer_size(32_768);
    let _ = rx.set_recv_buffer_size(32_768);

    let frames: Vec<Vec<u8>> = (0..DEFAULT_BATCH_CAPACITY)
        .map(|i| {
            let mut buf = vec![u8::try_from(i).unwrap(); 4096];
            buf[0] = 0xAA;
            buf[1] = u8::try_from(i).unwrap();
            buf
        })
        .collect();

    for initial_mode in [BatchIoMode::SendRecvMsgX, BatchIoMode::ReadWriteFallback] {
        #[cfg(not(target_os = "macos"))]
        if initial_mode == BatchIoMode::SendRecvMsgX {
            continue;
        }

        let mode = AtomicBatchIoMode::new(initial_mode);
        let mut accepted = 0usize;
        let mut saw_backpressure = false;
        while accepted < frames.len() {
            match try_send_batch(tx.as_fd(), &mode, &frames[accepted..]) {
                Ok(0) => {
                    saw_backpressure = true;
                    break;
                }
                Ok(n) => {
                    accepted += n;
                    if n < frames[accepted - n..].len() {
                        saw_backpressure = true;
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    saw_backpressure = true;
                    break;
                }
                Err(err) => panic!("unexpected send error in {initial_mode:?}: {err}"),
            }
        }
        assert!(
            accepted > 0,
            "at least one frame must fit before backpressure"
        );
        assert!(
            saw_backpressure,
            "expected ENOBUFS/WouldBlock on full 32 KiB buffer"
        );

        // Drain all accepted frames and confirm zero corruption and exact FIFO ordering.
        let mut drained = Vec::new();
        while drained.len() < accepted {
            let n = try_recv_batch(
                rx.as_fd(),
                &mode,
                DEFAULT_BATCH_CAPACITY,
                4096,
                &mut drained,
            )
            .unwrap();
            assert!(n > 0);
        }
        assert_eq!(drained.len(), accepted);
        for (idx, frame) in drained.iter().enumerate() {
            assert_eq!(frame.len(), 4096);
            assert_eq!(frame[0], 0xAA);
            assert_eq!(frame[1], u8::try_from(idx).unwrap());
        }
    }
}

async fn run_burst_transfer(mtu: u16, forced_mode: Option<BatchIoMode>) {
    let (tx, rx) = AsyncTunDevice::socket_pair(mtu).expect("socket_pair");
    assert_eq!(tx.mtu(), mtu);
    assert_eq!(rx.mtu(), mtu);
    assert_eq!(tx.ifname(), "utun-pair0");
    assert_eq!(rx.ifname(), "utun-pair1");

    #[cfg(target_os = "macos")]
    {
        assert_eq!(tx.batch_io_mode(), BatchIoMode::SendRecvMsgX);
        assert_eq!(rx.batch_io_mode(), BatchIoMode::SendRecvMsgX);
    }

    if let Some(mode) = forced_mode {
        tx.set_batch_io_mode(mode);
        rx.set_batch_io_mode(mode);
        assert_eq!(tx.batch_io_mode(), mode);
        assert_eq!(rx.batch_io_mode(), mode);
    }

    // Build 75 mixed IPv4 + IPv6 packets (> 2 full 32-packet batches) up to exact `mtu` size.
    const TOTAL_PACKETS: usize = 75;
    let mtu_usize = usize::from(mtu);
    let expected: Vec<PacketBuf> = (0..TOTAL_PACKETS)
        .map(|i| {
            let seq = u16::try_from(i).unwrap();
            if i % 2 == 0 {
                let len = match i % 6 {
                    0 => mtu_usize,
                    2 => IPV4_MIN_HEADER_LEN + 64,
                    _ => (mtu_usize / 2).max(IPV4_MIN_HEADER_LEN),
                };
                build_ipv4_packet(len, seq)
            } else {
                let len = match i % 6 {
                    1 => mtu_usize,
                    3 => IPV6_MIN_HEADER_LEN + 64,
                    _ => (mtu_usize / 2).max(IPV6_MIN_HEADER_LEN),
                };
                build_ipv6_packet(len, seq)
            }
        })
        .collect();

    let to_send = expected.clone();
    let sender = tokio::spawn(async move {
        let mut sent = 0usize;
        while sent < to_send.len() {
            let n = tx
                .send_packets(&to_send[sent..])
                .await
                .expect("send_packets");
            if n == 0 {
                tokio::task::yield_now().await;
            }
            sent += n;
        }
        sent
    });

    let mut received = Vec::with_capacity(TOTAL_PACKETS);
    while received.len() < TOTAL_PACKETS {
        let remaining = TOTAL_PACKETS - received.len();
        let n = rx
            .recv_packets(&mut received, remaining.min(DEFAULT_BATCH_CAPACITY))
            .await
            .expect("recv_packets");
        assert!(n > 0, "unexpected EOF while waiting for burst packets");
    }

    let sent_total = sender.await.expect("sender task join");
    assert_eq!(sent_total, TOTAL_PACKETS);
    assert_eq!(received.len(), TOTAL_PACKETS);

    for (idx, (got, want)) in received.iter().zip(expected.iter()).enumerate() {
        assert_eq!(
            got.payload(),
            want.payload(),
            "payload mismatch at packet {idx} (mtu={mtu}, mode={forced_mode:?})"
        );
        assert!(
            got.headroom() >= HEADROOM,
            "received PacketBuf must preserve at least {HEADROOM} bytes of headroom"
        );
    }
}

#[tokio::test]
async fn socket_pair_multi_batch_burst_across_mtus_in_default_and_fallback_modes() {
    for mtu in [1500u16, 4064, 9000, 16000] {
        run_burst_transfer(mtu, None).await;
        run_burst_transfer(mtu, Some(BatchIoMode::ReadWriteFallback)).await;
    }
}

#[tokio::test]
async fn recv_packets_skips_malformed_frames_and_returns_following_valid_packet() {
    let (tx, rx) = AsyncTunDevice::socket_pair(1500).unwrap();

    // Inject two malformed raw frames directly on the underlying socket followed by a valid IPv4
    // frame.
    let bad_short = [0x00, 0x00, 0x00, 0x02, 0x45, 0x00];
    let bad_family = [0x00, 0x00, 0x00, 0x7f, 0x45, 0x00, 0x00, 0x14];
    let mut valid = build_ipv4_packet(80, 99);
    let expected_payload = valid.payload().to_vec();
    prepend_utun_header(&mut valid).unwrap();

    let mode = AtomicBatchIoMode::new(tx.batch_io_mode());
    let sent = try_send_batch(
        tx.as_fd(),
        &mode,
        &[bad_short.as_slice(), bad_family.as_slice(), valid.payload()],
    )
    .unwrap();
    assert_eq!(sent, 3);

    let mut out = Vec::new();
    let count = rx
        .recv_packets(&mut out, DEFAULT_BATCH_CAPACITY)
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].payload(), expected_payload.as_slice());
}

#[tokio::test]
async fn async_tun_device_implements_core_tun_device_trait() {
    let (tx, rx) = AsyncTunDevice::socket_pair(4064).unwrap();
    let tx_trait: &dyn TunDevice = &tx;
    let rx_trait: &dyn TunDevice = &rx;
    assert_eq!(tx_trait.mtu(), 4064);
    assert_eq!(rx_trait.mtu(), 4064);

    let batch = vec![build_ipv4_packet(128, 1), build_ipv6_packet(256, 2)];
    let sent = tx_trait.send_batch(&batch).await.unwrap();
    assert_eq!(sent, 2);

    let mut got = Vec::new();
    while got.len() < 2 {
        let n = rx_trait.recv_batch(&mut got).await.unwrap();
        assert!(n > 0);
    }
    assert_eq!(got[0].payload(), batch[0].payload());
    assert_eq!(got[1].payload(), batch[1].payload());
}

#[test]
fn error_display_source_and_io_conversion_cover_all_variants() {
    use std::error::Error as _;

    let cases = [
        (
            UtunError::InvalidMtu(500),
            io::ErrorKind::InvalidData,
            false,
        ),
        (UtunError::ShortFrame(2), io::ErrorKind::InvalidData, false),
        (
            UtunError::UnsupportedFamily(99),
            io::ErrorKind::InvalidData,
            false,
        ),
        (
            UtunError::VersionMismatch {
                header_family: DARWIN_AF_INET6_FAMILY,
                ip_version: 4,
            },
            io::ErrorKind::InvalidData,
            false,
        ),
        (
            UtunError::UnsupportedPlatform,
            io::ErrorKind::Unsupported,
            false,
        ),
        (
            UtunError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
            io::ErrorKind::PermissionDenied,
            true,
        ),
    ];

    for (err, expected_kind, has_source) in cases {
        assert!(!err.to_string().is_empty());
        assert_eq!(err.source().is_some(), has_source);
        let io_err = io::Error::from(err);
        assert_eq!(io_err.kind(), expected_kind);
    }
}

#[tokio::test]
async fn empty_batch_and_wouldblock_and_invalid_send_behave_cleanly() {
    let (tx, rx) = AsyncTunDevice::socket_pair(1500).unwrap();

    // Zero-length send and zero-capacity receive succeed immediately without touching the fd.
    assert_eq!(tx.send_packets(&[]).await.unwrap(), 0);
    let mut out = Vec::new();
    assert_eq!(rx.recv_packets(&mut out, 0).await.unwrap(), 0);
    assert!(out.is_empty());

    // Direct non-blocking receive on an empty socket reports WouldBlock in both modes.
    for mode_val in [BatchIoMode::SendRecvMsgX, BatchIoMode::ReadWriteFallback] {
        #[cfg(not(target_os = "macos"))]
        if mode_val == BatchIoMode::SendRecvMsgX {
            continue;
        }
        let mode = AtomicBatchIoMode::new(mode_val);
        let mut raw = Vec::new();
        let err = try_recv_batch(rx.as_fd(), &mode, 4, 1504, &mut raw).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(raw.is_empty());
        assert_eq!(try_send_batch::<&[u8]>(tx.as_fd(), &mode, &[]).unwrap(), 0);
        assert_eq!(
            try_recv_batch(rx.as_fd(), &mode, 0, 1504, &mut raw).unwrap(),
            0
        );
    }

    // `send_packets` rejects malformed L3 packets before writing anything to the socket.
    let bad = vec![
        build_ipv4_packet(40, 1),
        PacketBuf::from_payload(&[0x45, 0x00]),
    ];
    assert!(matches!(
        tx.send_packets(&bad).await,
        Err(UtunError::ShortFrame(2))
    ));
    let mode = AtomicBatchIoMode::new(rx.batch_io_mode());
    let mut raw = Vec::new();
    assert_eq!(
        try_recv_batch(rx.as_fd(), &mode, 4, 1504, &mut raw)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn send_batch_drops_oversized_packet_without_failing_siblings() {
    for forced_mode in [None, Some(BatchIoMode::ReadWriteFallback)] {
        let (tx, rx) = AsyncTunDevice::socket_pair(1500).unwrap();
        if let Some(mode) = forced_mode {
            tx.set_batch_io_mode(mode);
            rx.set_batch_io_mode(mode);
        }

        let valid_first = build_ipv4_packet(120, 11);
        let oversized = build_ipv4_packet(1600, 12);
        let valid_second = build_ipv6_packet(200, 13);

        let batch = [valid_first.clone(), oversized, valid_second.clone()];
        let tx_trait: &dyn TunDevice = &tx;
        let rx_trait: &dyn TunDevice = &rx;
        let consumed = tx_trait.send_batch(&batch).await.expect("send_batch");
        assert_eq!(
            consumed, 3,
            "oversized packet must be dropped and counted as consumed"
        );

        let mut received = Vec::new();
        while received.len() < 2 {
            let n = rx_trait.recv_batch(&mut received).await.unwrap();
            assert!(n > 0);
        }
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].payload(), valid_first.payload());
        assert_eq!(received[1].payload(), valid_second.payload());

        // A batch containing only an oversized packet must succeed and advance past it.
        let solo_oversized = [build_ipv4_packet(1501, 14)];
        assert_eq!(tx_trait.send_batch(&solo_oversized).await.unwrap(), 1);
    }
}

#[tokio::test]
async fn send_batch_recovers_from_kernel_emsgsize_on_multi_packet_batch() {
    // Configure a socket pair with MTU 16000 and SO_SNDBUF = 1024 B (clamped by Linux to
    // SOCK_MIN_SNDBUF ~4608 B) so a 12000-byte packet passes `pkt.len() <= mtu` yet exceeds
    // `sk_sndbuf` on both macOS and Linux, triggering a real OS `EMSGSIZE` error instead of
    // blocking on `EAGAIN`.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for forced_mode in [None, Some(BatchIoMode::ReadWriteFallback)] {
            let (sock_a, sock_b) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
            let _ = sock_a.set_send_buffer_size(1024);
            let _ = sock_b.set_recv_buffer_size(65_536);
            let tx = AsyncTunDevice::from_owned_fd(sock_a.into(), "utun-emsg0".to_owned(), 16_000)
                .expect("tx");
            let rx = AsyncTunDevice::from_owned_fd(sock_b.into(), "utun-emsg1".to_owned(), 16_000)
                .expect("rx");
            if let Some(mode) = forced_mode {
                tx.set_batch_io_mode(mode);
                rx.set_batch_io_mode(mode);
            }

            let small_a = build_ipv4_packet(80, 21);
            let big_emsg = build_ipv4_packet(12_000, 22);
            let small_b = build_ipv4_packet(96, 23);
            let batch = [small_a.clone(), big_emsg, small_b.clone()];

            let receiver = tokio::spawn(async move {
                let mut got = Vec::new();
                while got.len() < 2 {
                    let n = rx.recv_packets(&mut got, 8).await.unwrap();
                    assert!(n > 0);
                }
                got
            });

            let mut offset = 0usize;
            while offset < batch.len() {
                let n = tx.send_packets(&batch[offset..]).await.expect("send");
                assert!(n > 0);
                offset += n;
            }

            let got = receiver.await.expect("receiver task");
            assert_eq!(got.len(), 2);
            assert_eq!(got[0].payload(), small_a.payload());
            assert_eq!(got[1].payload(), small_b.payload());
        }
    })
    .await
    .expect("EMSGSIZE multi-packet recovery test timed out");
}

#[tokio::test]
async fn descriptor_eof_returns_ok_zero_in_both_modes_within_one_second() {
    // 1. Pipe descriptor (ReadWriteFallback): closing the write end delivers immediate EOF.
    let (read_fd, write_fd) = io::pipe().expect("pipe");
    let pipe_rx =
        AsyncTunDevice::from_owned_fd(read_fd.into(), "utun-pipe".to_owned(), 1500).unwrap();
    assert_eq!(pipe_rx.batch_io_mode(), BatchIoMode::ReadWriteFallback);
    drop(write_fd);

    let mut out = Vec::new();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        pipe_rx.recv_packets(&mut out, DEFAULT_BATCH_CAPACITY),
    )
    .await
    .expect("pipe recv_packets must return EOF within 1 s")
    .expect("pipe EOF must return Ok(0), not Err");
    assert_eq!(res, 0);
    assert!(out.is_empty());

    // 2. Connected stream socket pair (tests SendRecvMsgX on macOS and ReadWriteFallback):
    //    closing the peer end delivers immediate EOF (`Ok(0)`).
    for forced_mode in [None, Some(BatchIoMode::ReadWriteFallback)] {
        let (sock_a, sock_b) = Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
        let rx = AsyncTunDevice::from_owned_fd(sock_b.into(), "utun-eof".to_owned(), 1500).unwrap();
        if let Some(mode) = forced_mode {
            rx.set_batch_io_mode(mode);
        }
        drop(sock_a);

        let mut buf = Vec::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            rx.recv_packets(&mut buf, DEFAULT_BATCH_CAPACITY),
        )
        .await
        .expect("stream socket recv_packets must return EOF within 1 s")
        .expect("socket EOF must return Ok(0), not Err");
        assert_eq!(n, 0);
        assert!(buf.is_empty());
    }
}

#[tokio::test]
async fn scatter_gather_l3_batch_roundtrip_mixed_v4_v6_and_oversized_skip() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        #[cfg(target_os = "macos")]
        let modes = [BatchIoMode::ReadWriteFallback, BatchIoMode::SendRecvMsgX];
        #[cfg(not(target_os = "macos"))]
        let modes = [BatchIoMode::ReadWriteFallback];

        for mode in modes {
            let mtu = 1500u16;
            let (tx, rx) = AsyncTunDevice::socket_pair(mtu).expect("socket_pair");
            tx.set_batch_io_mode(mode);
            rx.set_batch_io_mode(mode);

            let v4_a = build_ipv4_packet(64, 1);
            let v6_a = build_ipv6_packet(128, 2);
            let oversized = build_ipv4_packet(usize::from(mtu) + 128, 3);
            let v4_b = build_ipv4_packet(512, 4);
            let v6_b = build_ipv6_packet(1480, 5);
            let expected: Vec<Vec<u8>> = vec![
                v4_a.payload().to_vec(),
                v6_a.payload().to_vec(),
                v4_b.payload().to_vec(),
                v6_b.payload().to_vec(),
            ];
            let batch = [v4_a, v6_a, oversized, v4_b, v6_b];

            // Verify raw wire frames carry the exact 4-byte utun header and strip cleanly.
            let mut offset = 0usize;
            while offset < batch.len() {
                let sent = tx.send_packets(&batch[offset..]).await.expect("send batch");
                assert!(sent > 0);
                offset += sent;
            }
            assert_eq!(offset, batch.len());

            // Read raw datagrams directly from the peer fd and verify `strip_utun_header` decodes
            // each scatter-gather frame identically to the original L3 packets.
            let mut raw_frames: Vec<BytesMut> = Vec::new();
            let rx_mode = AtomicBatchIoMode::new(mode);
            while raw_frames.len() < expected.len() {
                match try_recv_batch(
                    rx.as_fd(),
                    &rx_mode,
                    DEFAULT_BATCH_CAPACITY,
                    usize::from(mtu) + UTUN_HEADER_LEN,
                    &mut raw_frames,
                ) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        tokio::task::yield_now().await;
                    }
                    Err(err) => panic!("raw recv failed in mode {mode:?}: {err}"),
                }
            }
            assert_eq!(raw_frames.len(), expected.len());
            let expected_families = [
                IpFamily::Ipv4,
                IpFamily::Ipv6,
                IpFamily::Ipv4,
                IpFamily::Ipv6,
            ];
            for ((raw, exp_payload), exp_family) in raw_frames
                .iter()
                .zip(expected.iter())
                .zip(expected_families.iter())
            {
                let mut pkt = PacketBuf::from_payload(raw);
                let fam = strip_utun_header(&mut pkt).expect("strip scatter-gather utun header");
                assert_eq!(fam, *exp_family);
                assert_eq!(pkt.payload(), exp_payload.as_slice());
            }

            // Malformed L3 packet in a batch must fail fast before transmitting any leading frame.
            let valid = build_ipv4_packet(64, 9);
            let malformed = PacketBuf::from_payload(&[0x50; 40]);
            let err = tx
                .send_packets(&[valid, malformed])
                .await
                .expect_err("malformed packet must fail fast");
            assert!(matches!(err, UtunError::UnsupportedFamily(5)));
            let mut probe = Vec::new();
            assert!(matches!(
                try_recv_batch(rx.as_fd(), &rx_mode, 4, 2048, &mut probe),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock
            ));
        }
    })
    .await
    .expect("scatter-gather batch roundtrip timed out");
}
