//! Shadowsocks classical AEAD and SS-2022 TCP client streams (V001).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aws_lc_rs::aead::LessSafeKey;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use velum_core_types::{DialError, ProxyStream, TargetAddr};
use zeroize::Zeroizing;

use super::addr::{encode_target_addr, encoded_addr_len};
use super::crypto::{
    NONCE_LEN, TAG_LEN, aes_ecb_encrypt_block, blake3_identity_hash, build_aead_key,
    constant_time_eq, derive_2022_identity_subkey, derive_2022_session_subkey,
    derive_classical_subkey, fill_random, increment_le_nonce, open_in_place,
    random_ss2022_padding_len, seal_append, timestamp_within_window, unix_timestamp_secs,
};
use crate::ShadowsocksCipher;

/// Classical Shadowsocks AEAD maximum TCP chunk payload length (`0x3FFF` = 16,383 bytes, SIP004).
pub const CLASSICAL_MAX_CHUNK_LEN: usize = 0x3FFF;

/// Shadowsocks-2022 maximum TCP chunk payload length (`0xFFFF` = 65,535 bytes, SIP022).
pub const SS2022_MAX_CHUNK_LEN: usize = 0xFFFF;

/// SS-2022 TCP client request stream type byte (`0x00`).
const SS2022_TCP_CLIENT_TYPE: u8 = 0x00;

/// SS-2022 TCP server response stream type byte (`0x01`).
const SS2022_TCP_SERVER_TYPE: u8 = 0x01;

/// Validates a decrypted SS-2022 TCP fixed response header, checking stream type `1`, wall-clock
/// timestamp within `±30 s`, and exact request-salt echo, returning the first response chunk size.
pub fn validate_ss2022_tcp_response_header(
    plain: &[u8],
    expected_request_salt: &[u8],
    now_unix_secs: u64,
) -> io::Result<usize> {
    let salt_len = expected_request_salt.len();
    let expected_len = 1 + 8 + salt_len + 2;
    if plain.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid SS-2022 TCP response header length: expected {expected_len}, got {}",
                plain.len()
            ),
        ));
    }

    if plain[0] != SS2022_TCP_SERVER_TYPE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected SS-2022 TCP response stream type: expected {SS2022_TCP_SERVER_TYPE:#x}, got {:#x}",
                plain[0]
            ),
        ));
    }

    let remote_ts = u64::from_be_bytes([
        plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7], plain[8],
    ]);
    if !timestamp_within_window(remote_ts, now_unix_secs) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SS-2022 TCP response timestamp {remote_ts} skews beyond 30 s from local {now_unix_secs}"
            ),
        ));
    }

    let echoed_salt = &plain[9..9 + salt_len];
    if !constant_time_eq(echoed_salt, expected_request_salt) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 TCP response request-salt echo mismatch",
        ));
    }

    let first_len = u16::from_be_bytes([plain[9 + salt_len], plain[10 + salt_len]]);
    Ok(usize::from(first_len))
}

/// Advances `nonce` by 1, failing closed if the 96-bit AEAD stream nonce space is exhausted.
fn advance_nonce(nonce: &mut [u8; NONCE_LEN]) -> io::Result<()> {
    if increment_le_nonce(nonce) {
        Ok(())
    } else {
        Err(io::Error::other(
            "Shadowsocks AEAD 96-bit stream nonce exhausted",
        ))
    }
}

/// Appends an AEAD TCP length chunk plus payload chunk to `dst`, advancing `nonce` twice.
fn append_aead_chunk(
    key: &LessSafeKey,
    nonce: &mut [u8; NONCE_LEN],
    payload: &[u8],
    dst: &mut Vec<u8>,
) -> io::Result<()> {
    let len_u16 = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TCP chunk exceeds u16::MAX"))?;
    seal_append(key, *nonce, &len_u16.to_be_bytes(), dst)?;
    advance_nonce(nonce)?;
    seal_append(key, *nonce, payload, dst)?;
    advance_nonce(nonce)?;
    Ok(())
}

struct FirstFlight {
    bytes: Vec<u8>,
    req_salt: Vec<u8>,
    tx_key: LessSafeKey,
    tx_nonce: [u8; NONCE_LEN],
}

/// Builds the coalesced first TCP flight for a classical AEAD cipher (`salt || addr || early`).
fn build_classical_first_flight(
    cipher: ShadowsocksCipher,
    master_key: &[u8],
    target: &TargetAddr,
    early: &[u8],
) -> Result<FirstFlight, DialError> {
    let salt_len = cipher.salt_len();
    let mut req_salt = vec![0u8; salt_len];
    fill_random(&mut req_salt).map_err(|err| DialError::PreConnect(err.to_string()))?;

    let subkey = derive_classical_subkey(master_key, &req_salt, cipher.key_len())
        .map_err(|err| DialError::PreConnect(err.to_string()))?;
    let tx_key =
        build_aead_key(cipher, &subkey).map_err(|err| DialError::PreConnect(err.to_string()))?;
    let mut tx_nonce = [0u8; NONCE_LEN];

    let addr_len = encoded_addr_len(target)?;
    let mut initial_plain = Vec::with_capacity(addr_len + early.len());
    encode_target_addr(target, &mut initial_plain)?;
    initial_plain.extend_from_slice(early);

    let mut flight = Vec::with_capacity(salt_len + initial_plain.len() + 64);
    flight.extend_from_slice(&req_salt);
    for chunk in initial_plain.chunks(CLASSICAL_MAX_CHUNK_LEN) {
        append_aead_chunk(&tx_key, &mut tx_nonce, chunk, &mut flight)
            .map_err(|err| DialError::PreConnect(err.to_string()))?;
    }

    Ok(FirstFlight {
        bytes: flight,
        req_salt,
        tx_key,
        tx_nonce,
    })
}

/// Builds the coalesced first TCP flight for an SS-2022 cipher (`salt || [EIH] || fixed_hdr ||
/// var_hdr(addr, pad, early)`).
fn build_ss2022_first_flight(
    cipher: ShadowsocksCipher,
    user_key: &[u8],
    identity_keys: &[Zeroizing<Vec<u8>>],
    target: &TargetAddr,
    early: &[u8],
) -> Result<FirstFlight, DialError> {
    let salt_len = cipher.salt_len();
    let key_len = cipher.key_len();
    let mut req_salt = vec![0u8; salt_len];
    fill_random(&mut req_salt).map_err(|err| DialError::PreConnect(err.to_string()))?;

    let subkey = derive_2022_session_subkey(user_key, &req_salt, key_len);
    let tx_key =
        build_aead_key(cipher, &subkey).map_err(|err| DialError::PreConnect(err.to_string()))?;
    let mut tx_nonce = [0u8; NONCE_LEN];

    // Assemble variable header: addr || padding_len (2B BE) || padding || initial early payload.
    let addr_len = encoded_addr_len(target)?;
    let max_first_early = SS2022_MAX_CHUNK_LEN.saturating_sub(addr_len + 2);
    let first_early_len = early.len().min(max_first_early);
    let padding_len = if first_early_len == 0 {
        // SIP022 requires non-zero padding when no initial application payload accompanies the
        // request header.
        random_ss2022_padding_len().map_err(|err| DialError::PreConnect(err.to_string()))?
    } else {
        0
    };
    let padding_len_u16 = u16::try_from(padding_len)
        .map_err(|_| DialError::PreConnect("SS-2022 padding length overflow".into()))?;

    let mut var_hdr = Vec::with_capacity(addr_len + 2 + padding_len + first_early_len);
    encode_target_addr(target, &mut var_hdr)?;
    var_hdr.extend_from_slice(&padding_len_u16.to_be_bytes());
    if padding_len > 0 {
        let pad_start = var_hdr.len();
        var_hdr.resize(pad_start + padding_len, 0);
        fill_random(&mut var_hdr[pad_start..])
            .map_err(|err| DialError::PreConnect(err.to_string()))?;
    }
    var_hdr.extend_from_slice(&early[..first_early_len]);

    let var_hdr_len_u16 = u16::try_from(var_hdr.len())
        .map_err(|_| DialError::PreConnect("SS-2022 variable header exceeds u16::MAX".into()))?;

    // Fixed header: type (1B = 0) || unix_secs (8B BE) || var_hdr_len (2B BE).
    let mut fixed_hdr = [0u8; 11];
    fixed_hdr[0] = SS2022_TCP_CLIENT_TYPE;
    fixed_hdr[1..9].copy_from_slice(&unix_timestamp_secs().to_be_bytes());
    fixed_hdr[9..11].copy_from_slice(&var_hdr_len_u16.to_be_bytes());

    let eih_bytes = identity_keys.len() * 16;
    let mut flight =
        Vec::with_capacity(salt_len + eih_bytes + fixed_hdr.len() + TAG_LEN + var_hdr.len() + 64);
    flight.extend_from_slice(&req_salt);

    // Emit chained Extensible Identity Header blocks when iPSKs are configured on AES-2022.
    if !identity_keys.is_empty() {
        let mut prev_subkey: Option<Zeroizing<Vec<u8>>> = None;
        for ipsk in identity_keys {
            if let Some(sub) = prev_subkey.as_ref() {
                let mut block = blake3_identity_hash(ipsk);
                aes_ecb_encrypt_block(sub, &mut block)
                    .map_err(|err| DialError::PreConnect(err.to_string()))?;
                flight.extend_from_slice(&block);
            }
            prev_subkey = Some(derive_2022_identity_subkey(ipsk, &req_salt, key_len));
        }
        if let Some(sub) = prev_subkey.as_ref() {
            let mut block = blake3_identity_hash(user_key);
            aes_ecb_encrypt_block(sub, &mut block)
                .map_err(|err| DialError::PreConnect(err.to_string()))?;
            flight.extend_from_slice(&block);
        }
    }

    // Nonce 0 seals fixed header; nonce 1 seals variable header.
    seal_append(&tx_key, tx_nonce, &fixed_hdr, &mut flight)
        .map_err(|err| DialError::PreConnect(err.to_string()))?;
    advance_nonce(&mut tx_nonce).map_err(|err| DialError::PreConnect(err.to_string()))?;

    seal_append(&tx_key, tx_nonce, &var_hdr, &mut flight)
        .map_err(|err| DialError::PreConnect(err.to_string()))?;
    advance_nonce(&mut tx_nonce).map_err(|err| DialError::PreConnect(err.to_string()))?;

    // Coalesce any overflow early bytes (> 65 KiB) into standard AEAD chunks in the same write.
    for chunk in early[first_early_len..].chunks(SS2022_MAX_CHUNK_LEN) {
        append_aead_chunk(&tx_key, &mut tx_nonce, chunk, &mut flight)
            .map_err(|err| DialError::PreConnect(err.to_string()))?;
    }

    Ok(FirstFlight {
        bytes: flight,
        req_salt,
        tx_key,
        tx_nonce,
    })
}

/// Establishes a Shadowsocks classical AEAD or SS-2022 TCP tunnel over an already-connected
/// `transport`, transmitting the coalesced request header and optional `early` payload in one
/// write while preserving the `PreConnect` vs `PostConnect` failover boundary (V001).
pub async fn establish_shadowsocks_tcp(
    mut transport: Box<dyn ProxyStream>,
    cipher: ShadowsocksCipher,
    user_key: Zeroizing<Vec<u8>>,
    identity_keys: &[Zeroizing<Vec<u8>>],
    target: &TargetAddr,
    early: &[u8],
) -> Result<Box<dyn ProxyStream>, DialError> {
    let FirstFlight {
        bytes: flight,
        req_salt,
        tx_key,
        tx_nonce,
    } = if cipher.is_2022() {
        build_ss2022_first_flight(cipher, &user_key, identity_keys, target, early)?
    } else {
        build_classical_first_flight(cipher, &user_key, target, early)?
    };

    let mut pos = 0usize;
    let mut written_any = false;
    while pos < flight.len() {
        match transport.write(&flight[pos..]).await {
            Ok(0) => {
                let err = io::Error::new(
                    io::ErrorKind::WriteZero,
                    "underlying Shadowsocks TCP transport closed during handshake write",
                );
                return Err(classify_handshake_write_error(early, written_any, err));
            }
            Ok(n) => {
                pos += n;
                written_any = true;
            }
            Err(err) => {
                return Err(classify_handshake_write_error(early, written_any, err));
            }
        }
    }

    if let Err(err) = transport.flush().await {
        return Err(classify_handshake_write_error(early, written_any, err));
    }

    let rx_state = if cipher.is_2022() {
        let salt_len = cipher.salt_len();
        RxState::Reading2022Header {
            buf: vec![0u8; salt_len + 1 + 8 + salt_len + 2 + TAG_LEN],
            pos: 0,
        }
    } else {
        RxState::ReadingClassicalSalt {
            buf: vec![0u8; cipher.salt_len()],
            pos: 0,
        }
    };

    let boxed: Box<dyn ProxyStream> = Box::new(ShadowsocksTcpStream {
        inner: transport,
        cipher,
        user_key,
        request_salt: req_salt,
        tx_key,
        tx_nonce,
        tx_buf: Vec::new(),
        tx_pos: 0,
        rx_key: None,
        rx_nonce: [0u8; NONCE_LEN],
        rx_scratch: Vec::new(),
        rx_state,
    });
    Ok(boxed)
}

/// Maps write failures during handshake according to whether any non-empty `early` application
/// bytes may have reached the server (`PostConnect`) or zero application bytes were transmitted
/// (`PreConnect`) (V001).
fn classify_handshake_write_error(early: &[u8], written_any: bool, err: io::Error) -> DialError {
    if !early.is_empty() && written_any {
        DialError::PostConnect(err)
    } else {
        DialError::PreConnect(format!("Shadowsocks TCP handshake write failed: {err}"))
    }
}

enum RxState {
    ReadingClassicalSalt { buf: Vec<u8>, pos: usize },
    Reading2022Header { buf: Vec<u8>, pos: usize },
    ReadingChunkLen { buf: [u8; 2 + TAG_LEN], pos: usize },
    ReadingChunkPayload { pos: usize, payload_len: usize },
    BufferedPlaintext { pos: usize, len: usize },
    Eof,
}

/// Bidirectional Shadowsocks AEAD / SS-2022 TCP stream implementing [`AsyncRead`] + [`AsyncWrite`].
struct ShadowsocksTcpStream {
    inner: Box<dyn ProxyStream>,
    cipher: ShadowsocksCipher,
    user_key: Zeroizing<Vec<u8>>,
    request_salt: Vec<u8>,
    tx_key: LessSafeKey,
    tx_nonce: [u8; NONCE_LEN],
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_key: Option<LessSafeKey>,
    rx_nonce: [u8; NONCE_LEN],
    /// Persistent scratch buffer reused across incoming AEAD payload chunks so steady-state reads
    /// avoid per-chunk heap allocations (V001).
    rx_scratch: Vec<u8>,
    rx_state: RxState,
}

impl ShadowsocksTcpStream {
    fn max_chunk_len(&self) -> usize {
        if self.cipher.is_2022() {
            SS2022_MAX_CHUNK_LEN
        } else {
            CLASSICAL_MAX_CHUNK_LEN
        }
    }

    /// Reads bytes from `self.inner` until `buf` is filled, returning `Ok(false)` on a clean EOF
    /// at offset `0` and `Err(UnexpectedEof)` on a truncated frame.
    fn poll_fill(
        inner: &mut Box<dyn ProxyStream>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        pos: &mut usize,
    ) -> Poll<io::Result<bool>> {
        while *pos < buf.len() {
            let mut read_buf = ReadBuf::new(&mut buf[*pos..]);
            std::task::ready!(Pin::new(inner.as_mut()).poll_read(cx, &mut read_buf))?;
            let n = read_buf.filled().len();
            if n == 0 {
                return if *pos == 0 {
                    Poll::Ready(Ok(false))
                } else {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated Shadowsocks TCP AEAD frame",
                    )))
                };
            }
            *pos += n;
        }
        Poll::Ready(Ok(true))
    }

    /// Flushes any pending encrypted bytes in `tx_buf` into `self.inner`.
    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            let n = std::task::ready!(
                Pin::new(self.inner.as_mut()).poll_write(cx, &self.tx_buf[self.tx_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Shadowsocks TCP transport returned zero bytes written",
                )));
            }
            self.tx_pos += n;
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ShadowsocksTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        loop {
            match &mut this.rx_state {
                RxState::Eof => return Poll::Ready(Ok(())),
                RxState::BufferedPlaintext { pos, len } => {
                    let avail = &this.rx_scratch[*pos..*len];
                    let take = avail.len().min(out.remaining());
                    out.put_slice(&avail[..take]);
                    *pos += take;
                    if *pos >= *len {
                        this.rx_state = RxState::ReadingChunkLen {
                            buf: [0u8; 2 + TAG_LEN],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                RxState::ReadingClassicalSalt { buf, pos } => {
                    let got = std::task::ready!(Self::poll_fill(&mut this.inner, cx, buf, pos))?;
                    if !got {
                        this.rx_state = RxState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    // Reject any response echoing our own request salt to block active MitM
                    // reflection attacks against symmetric Shadowsocks keys (V001).
                    if constant_time_eq(buf, &this.request_salt) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks TCP response salt reflects client request salt",
                        )));
                    }
                    let subkey =
                        derive_classical_subkey(&this.user_key, buf, this.cipher.key_len())?;
                    this.rx_key = Some(build_aead_key(this.cipher, &subkey)?);
                    this.rx_nonce = [0u8; NONCE_LEN];
                    this.rx_state = RxState::ReadingChunkLen {
                        buf: [0u8; 2 + TAG_LEN],
                        pos: 0,
                    };
                }
                RxState::Reading2022Header { buf, pos } => {
                    let got = std::task::ready!(Self::poll_fill(&mut this.inner, cx, buf, pos))?;
                    if !got {
                        this.rx_state = RxState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    let salt_len = this.cipher.salt_len();
                    let (resp_salt, hdr_ct) = buf.split_at_mut(salt_len);
                    // Reject any response echoing our own request salt before deriving the
                    // response session subkey (V001).
                    if constant_time_eq(resp_salt, &this.request_salt) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks-2022 TCP response salt reflects client request salt",
                        )));
                    }
                    let subkey = derive_2022_session_subkey(
                        &this.user_key,
                        resp_salt,
                        this.cipher.key_len(),
                    );
                    let key = build_aead_key(this.cipher, &subkey)?;
                    let mut nonce = [0u8; NONCE_LEN];
                    let plain_len = open_in_place(&key, nonce, hdr_ct)?;
                    advance_nonce(&mut nonce)?;

                    let first_len = validate_ss2022_tcp_response_header(
                        &hdr_ct[..plain_len],
                        &this.request_salt,
                        unix_timestamp_secs(),
                    )?;
                    this.rx_key = Some(key);
                    this.rx_nonce = nonce;
                    if first_len == 0 {
                        this.rx_state = RxState::ReadingChunkLen {
                            buf: [0u8; 2 + TAG_LEN],
                            pos: 0,
                        };
                    } else {
                        this.rx_scratch.clear();
                        this.rx_scratch.resize(first_len + TAG_LEN, 0);
                        this.rx_state = RxState::ReadingChunkPayload {
                            pos: 0,
                            payload_len: first_len,
                        };
                    }
                }
                RxState::ReadingChunkLen { buf, pos } => {
                    let got = std::task::ready!(Self::poll_fill(&mut this.inner, cx, buf, pos))?;
                    if !got {
                        this.rx_state = RxState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    let key = this
                        .rx_key
                        .as_ref()
                        .ok_or_else(|| io::Error::other("missing Shadowsocks RX key"))?;
                    let plain_len = open_in_place(key, this.rx_nonce, buf)?;
                    advance_nonce(&mut this.rx_nonce)?;
                    if plain_len != 2 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Shadowsocks length chunk size",
                        )));
                    }
                    let payload_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                    if !this.cipher.is_2022() && payload_len > CLASSICAL_MAX_CHUNK_LEN {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "classical AEAD chunk length {payload_len} exceeds 0x3FFF limit"
                            ),
                        )));
                    }
                    if payload_len == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zero-length Shadowsocks TCP data chunk",
                        )));
                    }
                    this.rx_scratch.clear();
                    this.rx_scratch.resize(payload_len + TAG_LEN, 0);
                    this.rx_state = RxState::ReadingChunkPayload {
                        pos: 0,
                        payload_len,
                    };
                }
                RxState::ReadingChunkPayload { pos, payload_len } => {
                    let frame_len = *payload_len + TAG_LEN;
                    let got = std::task::ready!(Self::poll_fill(
                        &mut this.inner,
                        cx,
                        &mut this.rx_scratch[..frame_len],
                        pos,
                    ))?;
                    if !got {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF while reading Shadowsocks TCP payload chunk",
                        )));
                    }
                    let key = this
                        .rx_key
                        .as_ref()
                        .ok_or_else(|| io::Error::other("missing Shadowsocks RX key"))?;
                    let decrypted_len =
                        open_in_place(key, this.rx_nonce, &mut this.rx_scratch[..frame_len])?;
                    advance_nonce(&mut this.rx_nonce)?;
                    if decrypted_len != *payload_len {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "decrypted chunk length mismatch",
                        )));
                    }
                    this.rx_state = RxState::BufferedPlaintext {
                        pos: 0,
                        len: decrypted_len,
                    };
                }
            }
        }
    }
}

impl AsyncWrite for ShadowsocksTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_tx(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(this.max_chunk_len());
        this.tx_buf.clear();
        this.tx_pos = 0;
        this.tx_buf.reserve(2 + TAG_LEN + take + TAG_LEN);
        append_aead_chunk(
            &this.tx_key,
            &mut this.tx_nonce,
            &buf[..take],
            &mut this.tx_buf,
        )?;
        // Drive the first write immediately so small writes do not wait for an explicit flush.
        let _ = this.poll_drain_tx(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_tx(cx))?;
        Pin::new(this.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_tx(cx))?;
        std::task::ready!(Pin::new(this.inner.as_mut()).poll_flush(cx))?;
        Pin::new(this.inner.as_mut()).poll_shutdown(cx)
    }
}
