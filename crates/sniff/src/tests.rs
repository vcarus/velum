use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, UnboundKey};
use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use proptest::prelude::*;
use tokio::io::AsyncWriteExt;
use velum_core_types::DomainSource;

use crate::quic::{QuicVersion, derive_client_initial_keys, make_nonce};
use crate::{
    DEFAULT_SNIFF_TIMEOUT, MAX_QUIC_INITIAL_DATAGRAMS, MAX_SNIFF_BYTES, QuicInitialSniffer,
    SniffOutcome, SniffVerdict, TcpSniffVerdict, normalize_domain, sniff_quic_initial,
    sniff_tcp_bytes, sniff_tcp_stream,
};

fn build_client_hello(sni: Option<&str>, leading_pqc_pad: usize) -> Vec<u8> {
    let mut extensions = Vec::new();
    if leading_pqc_pad > 0 {
        // Simulate a large X25519MLKEM768 key_share extension placed before server_name.
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        let pad_len = u16::try_from(leading_pqc_pad).expect("pad fits u16");
        extensions.extend_from_slice(&pad_len.to_be_bytes());
        extensions.resize(extensions.len() + leading_pqc_pad, 0xab);
    }
    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        let name_len = u16::try_from(host_bytes.len()).expect("sni fits u16");
        let list_len = u16::try_from(host_bytes.len() + 3).expect("list fits u16");
        let ext_len = u16::try_from(host_bytes.len() + 5).expect("ext fits u16");
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&ext_len.to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&name_len.to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }

    let mut body = Vec::new();
    // Legacy version TLS 1.2 (0x0303) + 32-byte random.
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    // 32-byte legacy session ID.
    body.push(32);
    body.extend_from_slice(&[0x22; 32]);
    // Two cipher suites (TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256).
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x03]);
    // Single null compression method.
    body.push(1);
    body.push(0);
    // Extensions block.
    if !extensions.is_empty() {
        let ext_total = u16::try_from(extensions.len()).expect("extensions fit u16");
        body.extend_from_slice(&ext_total.to_be_bytes());
        body.extend_from_slice(&extensions);
    }

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let len_be = u32::try_from(body.len())
        .expect("body fits u32")
        .to_be_bytes();
    handshake.extend_from_slice(&len_be[1..4]);
    handshake.extend_from_slice(&body);
    handshake
}

fn wrap_tls_records(handshake: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in handshake.chunks(chunk_size) {
        out.push(0x16);
        out.extend_from_slice(&[0x03, 0x01]);
        let len = u16::try_from(chunk.len()).expect("chunk fits u16");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(u8::try_from(val).expect("6-bit varint"));
    } else if val < (1 << 14) {
        let v = u16::try_from(val).expect("14-bit varint") | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = u32::try_from(val).expect("30-bit varint") | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn build_crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.push(0x06);
    encode_varint(offset, &mut out);
    encode_varint(u64::try_from(data.len()).expect("len fits u64"), &mut out);
    out.extend_from_slice(data);
    out
}

fn encrypt_quic_initial_packet(
    version: QuicVersion,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    mut plaintext: Vec<u8>,
) -> Vec<u8> {
    // Pad plaintext so pn_len + ciphertext + tag >= 20 bytes for header protection sampling.
    while pn_len + plaintext.len() < 4 {
        plaintext.push(0x00);
    }

    let keys = derive_client_initial_keys(version, dcid).expect("derive keys");
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).expect("aead key"));
    let hp = EncryptingKey::ecb(UnboundCipherKey::new(&AES_128, &keys.hp).expect("hp key"))
        .expect("ecb key");

    let type_bits = match version {
        QuicVersion::V1 => 0b00u8,
        QuicVersion::V2 => 0b01u8,
    };
    let wire_version = match version {
        QuicVersion::V1 => 0x0000_0001u32,
        QuicVersion::V2 => 0x6b33_43cfu32,
    };
    let pn_len_bits = u8::try_from(pn_len - 1).expect("pn_len in 1..=4");
    let first_byte = 0xc0 | (type_bits << 4) | pn_len_bits;

    let mut header = Vec::new();
    header.push(first_byte);
    header.extend_from_slice(&wire_version.to_be_bytes());
    header.push(u8::try_from(dcid.len()).expect("dcid len"));
    header.extend_from_slice(dcid);
    header.push(u8::try_from(scid.len()).expect("scid len"));
    header.extend_from_slice(scid);
    encode_varint(u64::try_from(token.len()).expect("token len"), &mut header);
    header.extend_from_slice(token);

    let payload_len = pn_len + plaintext.len() + 16;
    encode_varint(
        u64::try_from(payload_len).expect("payload len"),
        &mut header,
    );
    let pn_offset = header.len();

    let pn_be = pn.to_be_bytes();
    header.extend_from_slice(&pn_be[8 - pn_len..8]);

    let nonce = make_nonce(&keys.iv, pn);
    let mut in_out = plaintext;
    aead.seal_in_place_append_tag(nonce, Aad::from(&header), &mut in_out)
        .expect("seal initial packet");

    let mut packet = header;
    packet.extend_from_slice(&in_out);

    let mut sample = [0u8; 16];
    sample.copy_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
    hp.encrypt(&mut sample).expect("hp encrypt");

    packet[0] ^= sample[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= sample[1 + i];
    }
    packet
}

#[test]
fn domain_normalization_and_rejection() {
    assert_eq!(
        normalize_domain("Example.COM.").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        normalize_domain("sub-1.api_v2.example.org").as_deref(),
        Some("sub-1.api_v2.example.org")
    );
    assert_eq!(normalize_domain(""), None);
    assert_eq!(normalize_domain("."), None);
    assert_eq!(normalize_domain("example.com.."), None);
    assert_eq!(normalize_domain(".example.com"), None);
    assert_eq!(normalize_domain("a..example.com"), None);
    assert_eq!(normalize_domain("-bad.example.com"), None);
    assert_eq!(normalize_domain("bad-.example.com"), None);
    assert_eq!(normalize_domain("192.0.2.10"), None);
    assert_eq!(normalize_domain("2001:db8::1"), None);
    assert_eq!(normalize_domain("[2001:db8::1]"), None);
    assert_eq!(normalize_domain("192.0.2.999"), None);
    assert_eq!(normalize_domain("bad host.example.com"), None);
    assert_eq!(normalize_domain("bad/path.example.com"), None);
    let too_long_label = format!("{}.example.com", "a".repeat(64));
    assert_eq!(normalize_domain(&too_long_label), None);
    let too_long_name = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    assert_eq!(normalize_domain(&too_long_name), None);

    let outcome = SniffOutcome::new(Arc::from("example.com"), DomainSource::SniffTlsSni);
    assert_eq!(
        outcome.into_tuple(),
        (Arc::from("example.com"), DomainSource::SniffTlsSni)
    );
}

#[test]
fn tcp_tls_single_and_multi_record_pqc_client_hello() {
    let simple = wrap_tls_records(&build_client_hello(Some("API.Example.COM."), 0), 1024);
    assert_eq!(
        sniff_tcp_bytes(&simple),
        TcpSniffVerdict::Matched {
            domain: Arc::from("api.example.com"),
            source: DomainSource::SniffTlsSni,
        }
    );

    // PQC X25519MLKEM768 ClientHello exceeding 2 KiB split across 3 TLS records.
    let pqc_hs = build_client_hello(Some("pqc.example.net"), 2800);
    assert!(pqc_hs.len() > 2048 && pqc_hs.len() < MAX_SNIFF_BYTES);
    let pqc_wire = wrap_tls_records(&pqc_hs, 1100);

    // Prefix cuts inside the PQC key_share extension before server_name arrives.
    assert_eq!(
        sniff_tcp_bytes(&pqc_wire[..1200]),
        TcpSniffVerdict::NeedMore
    );
    assert_eq!(
        sniff_tcp_bytes(&pqc_wire[..2400]),
        TcpSniffVerdict::NeedMore
    );
    assert_eq!(
        sniff_tcp_bytes(&pqc_wire),
        TcpSniffVerdict::Matched {
            domain: Arc::from("pqc.example.net"),
            source: DomainSource::SniffTlsSni,
        }
    );
}

#[test]
fn tcp_tls_rejects_ip_sni_missing_sni_and_oversized_buffers() {
    let ip_sni = wrap_tls_records(&build_client_hello(Some("192.0.2.55"), 0), 1024);
    assert_eq!(sniff_tcp_bytes(&ip_sni), TcpSniffVerdict::NoMatch);

    let no_sni = wrap_tls_records(&build_client_hello(None, 0), 1024);
    assert_eq!(sniff_tcp_bytes(&no_sni), TcpSniffVerdict::NoMatch);

    // Oversized buffer hitting MAX_SNIFF_BYTES without SNI returns NoMatch rather than NeedMore.
    let huge_hs = build_client_hello(Some("late.example.com"), MAX_SNIFF_BYTES + 128);
    let huge_wire = wrap_tls_records(&huge_hs, 4096);
    assert_eq!(
        sniff_tcp_bytes(&huge_wire[..MAX_SNIFF_BYTES]),
        TcpSniffVerdict::NoMatch
    );
}

#[test]
fn tcp_tls_coalesced_change_cipher_spec_and_zero_rtt_app_data() {
    // TLS 1.3 first flight: ClientHello (0x16) + ChangeCipherSpec (0x14) + 0-RTT AppData (0x17).
    let mut single_coalesced =
        wrap_tls_records(&build_client_hello(Some("zero-rtt.example.com"), 0), 1024);
    single_coalesced.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    single_coalesced.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        sniff_tcp_bytes(&single_coalesced),
        TcpSniffVerdict::Matched {
            domain: Arc::from("zero-rtt.example.com"),
            source: DomainSource::SniffTlsSni,
        }
    );

    // Multi-record PQC ClientHello followed by ChangeCipherSpec and 0-RTT ApplicationData.
    let mut multi_coalesced = wrap_tls_records(
        &build_client_hello(Some("pqc-0rtt.example.org"), 2400),
        1000,
    );
    multi_coalesced.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    multi_coalesced.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 9, 8, 7, 6]);
    assert_eq!(
        sniff_tcp_bytes(&multi_coalesced),
        TcpSniffVerdict::Matched {
            domain: Arc::from("pqc-0rtt.example.org"),
            source: DomainSource::SniffTlsSni,
        }
    );

    // Truncated ClientHello immediately followed by ChangeCipherSpec fails cleanly without stall.
    let full_ch = build_client_hello(Some("truncated.example.com"), 600);
    let mut truncated_then_ccs = wrap_tls_records(&full_ch[..120], 120);
    truncated_then_ccs.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    assert_eq!(
        sniff_tcp_bytes(&truncated_then_ccs),
        TcpSniffVerdict::NoMatch
    );
}

#[test]
fn tcp_http_methods_host_parsing_and_ip_rejection() {
    for method in [
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT",
    ] {
        let req = format!(
            "{method} /health HTTP/1.1\r\nUser-Agent: test\r\nhOsT: App.Example.ORG:8080\r\n\r\n"
        );
        assert_eq!(
            sniff_tcp_bytes(req.as_bytes()),
            TcpSniffVerdict::Matched {
                domain: Arc::from("app.example.org"),
                source: DomainSource::SniffHttpHost,
            }
        );
    }

    assert_eq!(sniff_tcp_bytes(b"GE"), TcpSniffVerdict::NeedMore);
    assert_eq!(
        sniff_tcp_bytes(b"GET / HTTP/1.1\r\nAccept: */*\r\n"),
        TcpSniffVerdict::NeedMore
    );
    assert_eq!(
        sniff_tcp_bytes(b"GET / HTTP/1.1\r\nHost: 198.51.100.7:80\r\n\r\n"),
        TcpSniffVerdict::NoMatch
    );
    assert_eq!(
        sniff_tcp_bytes(b"GET / HTTP/1.1\r\nHost: [2001:db8::42]:8080\r\n\r\n"),
        TcpSniffVerdict::NoMatch
    );
    assert_eq!(
        sniff_tcp_bytes(b"GET / HTTP/1.1\r\nUser-Agent: none\r\n\r\n"),
        TcpSniffVerdict::NoMatch
    );
    assert_eq!(
        sniff_tcp_bytes(b"SSH-2.0-OpenSSH_9.8\r\n"),
        TcpSniffVerdict::NoMatch
    );
}

#[tokio::test]
async fn tcp_stream_sniff_chunked_pqc_timeout_and_eof_replay() {
    // 1. Chunked multi-segment PQC TLS ClientHello.
    let pqc_wire = wrap_tls_records(&build_client_hello(Some("stream.example.com"), 2600), 1000);
    let (mut client, mut server) = tokio::io::duplex(32 * 1024);
    let expected = pqc_wire.clone();
    let writer = tokio::spawn(async move {
        for chunk in pqc_wire.chunks(700) {
            client.write_all(chunk).await.expect("write chunk");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let (found, buffered) = sniff_tcp_stream(&mut server, Duration::from_secs(1))
        .await
        .expect("sniff stream");
    writer.await.expect("writer task");
    assert_eq!(
        found,
        Some((Arc::from("stream.example.com"), DomainSource::SniffTlsSni))
    );
    assert_eq!(buffered.as_ref(), expected.as_slice());

    // 2. Server-speaks-first protocol (0 bytes arrive before timeout) returns empty without error.
    let (_hold_client, mut idle_server) = tokio::io::duplex(1024);
    let (found, buffered) = sniff_tcp_stream(&mut idle_server, Duration::from_millis(25))
        .await
        .expect("timeout is non-error");
    assert_eq!(found, None);
    assert!(buffered.is_empty());

    // 3. Partial slow HTTP prefix times out and preserves exact early bytes for replay.
    let (mut slow_client, mut slow_server) = tokio::io::duplex(1024);
    let partial = b"GET /slow HTTP/1.1\r\nUser-Agent: slow\r\n";
    slow_client.write_all(partial).await.expect("write partial");
    let (found, buffered) = sniff_tcp_stream(&mut slow_server, Duration::from_millis(25))
        .await
        .expect("partial timeout is non-error");
    assert_eq!(found, None);
    assert_eq!(buffered.as_ref(), partial);

    // 4. Non-TLS/non-HTTP bytes short-circuit immediately without waiting for timeout.
    let (mut ssh_client, mut ssh_server) = tokio::io::duplex(1024);
    let banner = b"SSH-2.0-VelumTest\r\n";
    ssh_client.write_all(banner).await.expect("write banner");
    let start = tokio::time::Instant::now();
    let (found, buffered) = sniff_tcp_stream(&mut ssh_server, Duration::from_secs(2))
        .await
        .expect("ssh short-circuit");
    assert!(start.elapsed() < DEFAULT_SNIFF_TIMEOUT * 5);
    assert_eq!(found, None);
    assert_eq!(buffered.as_ref(), banner);
}

#[test]
fn quic_v1_rfc9001_appendix_a1_key_derivation_vector() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let keys = derive_client_initial_keys(QuicVersion::V1, &dcid).expect("v1 keys");
    assert_eq!(
        keys.key,
        [
            0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1,
            0xa2, 0x2d
        ]
    );
    assert_eq!(
        keys.iv,
        [
            0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c
        ]
    );
    assert_eq!(
        keys.hp,
        [
            0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad,
            0xed, 0xd2
        ]
    );

    // QUIC v2 derives distinct key material from the same DCID using RFC 9369 salt and labels.
    let v2_keys = derive_client_initial_keys(QuicVersion::V2, &dcid).expect("v2 keys");
    assert_ne!(v2_keys.key, keys.key);
    assert_ne!(v2_keys.iv, keys.iv);
    assert_ne!(v2_keys.hp, keys.hp);
}

#[test]
fn quic_v1_and_v2_single_and_multidatagram_out_of_order_pqc() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let scid = [0x01, 0x02, 0x03, 0x04];

    for (version, host) in [
        (QuicVersion::V1, "quic-v1.example.com"),
        (QuicVersion::V2, "quic-v2.example.org"),
    ] {
        // Single-datagram Initial with interleaved PADDING, PING, ACK, and CRYPTO frames.
        let ch = build_client_hello(Some(host), 0);
        let mut frames = vec![0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00];
        frames.extend_from_slice(&build_crypto_frame(0, &ch));
        let single_pkt = encrypt_quic_initial_packet(version, &dcid, &scid, &[], 0, 2, frames);
        assert_eq!(
            sniff_quic_initial(&single_pkt),
            SniffVerdict::Matched {
                domain: Arc::from(host),
                source: DomainSource::SniffQuicSni,
            }
        );

        // Multi-datagram PQC ClientHello (> 2 KiB) split across 3 datagrams.
        let pqc_ch = build_client_hello(Some(host), 2500);
        assert!(pqc_ch.len() > 2048);
        let c0 = &pqc_ch[..900];
        let c1 = &pqc_ch[850..1800]; // Intentional 50-byte overlap to test merge safety.
        let c2 = &pqc_ch[1800..];

        let pkt0 = encrypt_quic_initial_packet(
            version,
            &dcid,
            &scid,
            &[0xaa, 0xbb],
            0,
            2,
            build_crypto_frame(0, c0),
        );
        let pkt1 = encrypt_quic_initial_packet(
            version,
            &dcid,
            &scid,
            &[0xaa, 0xbb],
            1,
            2,
            build_crypto_frame(850, c1),
        );
        let pkt2 = encrypt_quic_initial_packet(
            version,
            &dcid,
            &scid,
            &[0xaa, 0xbb],
            2,
            2,
            build_crypto_frame(1800, c2),
        );

        // In-order arrival: pkt0, pkt1, pkt2.
        let mut in_order = QuicInitialSniffer::new();
        assert_eq!(in_order.feed(&pkt0), SniffVerdict::NeedMore);
        assert_eq!(in_order.contiguous_crypto_bytes(), 900);
        assert_eq!(in_order.feed(&pkt1), SniffVerdict::NeedMore);
        assert_eq!(in_order.contiguous_crypto_bytes(), 1800);
        assert_eq!(
            in_order.feed(&pkt2),
            SniffVerdict::Matched {
                domain: Arc::from(host),
                source: DomainSource::SniffQuicSni,
            }
        );

        // Out-of-order arrival: pkt2, pkt0, pkt1.
        let mut out_of_order = QuicInitialSniffer::new();
        assert_eq!(out_of_order.feed(&pkt2), SniffVerdict::NeedMore);
        assert_eq!(out_of_order.contiguous_crypto_bytes(), 0);
        assert_eq!(out_of_order.feed(&pkt0), SniffVerdict::NeedMore);
        assert_eq!(out_of_order.contiguous_crypto_bytes(), 900);
        assert_eq!(
            out_of_order.feed(&pkt1),
            SniffVerdict::Matched {
                domain: Arc::from(host),
                source: DomainSource::SniffQuicSni,
            }
        );
    }
}

#[test]
fn quic_coalesced_packets_dcid_binding_and_datagram_cap() {
    let dcid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let other_dcid = [0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88];
    let scid = [0x01, 0x02];

    let ch = build_client_hello(Some("coalesced.example.net"), 600);
    let p0 = encrypt_quic_initial_packet(
        QuicVersion::V1,
        &dcid,
        &scid,
        &[],
        0,
        1,
        build_crypto_frame(0, &ch[..300]),
    );
    let p1 = encrypt_quic_initial_packet(
        QuicVersion::V1,
        &dcid,
        &scid,
        &[],
        1,
        1,
        build_crypto_frame(300, &ch[300..]),
    );

    // Prepend a synthetic QUIC v1 0-RTT long-header packet before the two coalesced Initials.
    let mut coalesced = Vec::new();
    coalesced.push(0xd0); // Long header + fixed bit + v1 0-RTT type (0b01).
    coalesced.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    coalesced.push(u8::try_from(dcid.len()).expect("dcid len"));
    coalesced.extend_from_slice(&dcid);
    coalesced.push(u8::try_from(scid.len()).expect("scid len"));
    coalesced.extend_from_slice(&scid);
    encode_varint(8, &mut coalesced);
    coalesced.extend_from_slice(&[0x55; 8]);
    coalesced.extend_from_slice(&p0);
    coalesced.extend_from_slice(&p1);

    assert_eq!(
        sniff_quic_initial(&coalesced),
        SniffVerdict::Matched {
            domain: Arc::from("coalesced.example.net"),
            source: DomainSource::SniffQuicSni,
        }
    );

    // Non-QUIC datagram rejects immediately on datagram 1.
    assert_eq!(
        sniff_quic_initial(b"not-a-quic-packet-at-all"),
        SniffVerdict::NoMatch
    );

    // DCID binding ignores subsequent mismatched DCIDs and enforces MAX_QUIC_INITIAL_DATAGRAMS.
    let mut sniffer = QuicInitialSniffer::new();
    assert_eq!(sniffer.feed(&p0), SniffVerdict::NeedMore);
    let foreign = encrypt_quic_initial_packet(
        QuicVersion::V1,
        &other_dcid,
        &scid,
        &[],
        1,
        1,
        build_crypto_frame(300, &ch[300..]),
    );
    for step in 2..MAX_QUIC_INITIAL_DATAGRAMS {
        assert_eq!(sniffer.feed(&foreign), SniffVerdict::NeedMore);
        assert_eq!(sniffer.datagrams_seen(), step);
    }
    assert_eq!(sniffer.feed(&foreign), SniffVerdict::NoMatch);
    assert_eq!(sniffer.datagrams_seen(), MAX_QUIC_INITIAL_DATAGRAMS);
}

proptest! {
    #[test]
    fn fuzz_tcp_sniffer_never_panics_and_returns_valid_domains(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let verdict = sniff_tcp_bytes(&data);
        if let TcpSniffVerdict::Matched { domain, source } = verdict {
            prop_assert!(matches!(source, DomainSource::SniffTlsSni | DomainSource::SniffHttpHost));
            prop_assert_eq!(normalize_domain(&domain), Some(domain));
        }
    }

    #[test]
    fn fuzz_quic_sniffer_never_panics_and_stays_bounded(
        datagrams in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..512), 1..8)
    ) {
        let mut sniffer = QuicInitialSniffer::new();
        for dgram in datagrams {
            let verdict = sniffer.feed(&dgram);
            prop_assert!(sniffer.datagrams_seen() <= MAX_QUIC_INITIAL_DATAGRAMS);
            prop_assert!(sniffer.contiguous_crypto_bytes() <= MAX_SNIFF_BYTES);
            if let SniffVerdict::Matched { domain, source } = verdict {
                prop_assert_eq!(source, DomainSource::SniffQuicSni);
                prop_assert_eq!(normalize_domain(&domain), Some(domain));
            }
        }
    }
}
