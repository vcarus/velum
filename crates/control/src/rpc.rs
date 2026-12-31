//! Transport-agnostic length-prefixed JSON RPC framing (`4 B` big-endian length + UTF-8 JSON,
//! capped at `4 MiB`) and [`ControlHandler`] trait (V001).

use std::fmt;
use std::io;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use velum_core_types::BoxFuture;

use crate::schema::{ControlRequest, ControlResponse};

/// Maximum control RPC JSON payload size accepted or sent (`4 MiB`, V001).
pub const MAX_CONTROL_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum time allowed to finish reading a frame once its first header byte has arrived so a
/// stalled mid-frame client cannot pin a control RPC slot forever (V001).
pub const CONTROL_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Failure returned by control RPC framing, client calls, or server loops.
#[derive(Debug)]
pub enum RpcError {
    /// Underlying transport I/O error.
    Io(io::Error),
    /// Peer sent a zero-length frame header.
    FrameEmpty,
    /// Frame payload exceeded [`MAX_CONTROL_FRAME_BYTES`].
    FrameTooLarge {
        /// Declared or encoded payload length in bytes.
        len: usize,
        /// Maximum permitted payload length in bytes.
        max: usize,
    },
    /// JSON serialization or deserialization failure.
    Json(serde_json::Error),
    /// Peer failed authentication before frame exchange.
    PeerRejected(String),
    /// Server closed the stream before returning a response.
    Closed,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "RPC transport I/O error: {err}"),
            Self::FrameEmpty => f.write_str("RPC frame length must be at least 1 byte"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "RPC frame length {len} exceeds maximum {max} bytes")
            }
            Self::Json(err) => write!(f, "RPC JSON codec error: {err}"),
            Self::PeerRejected(reason) => write!(f, "RPC peer rejected: {reason}"),
            Self::Closed => f.write_str("RPC connection closed before response"),
        }
    }
}

impl std::error::Error for RpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::FrameEmpty
            | Self::FrameTooLarge { .. }
            | Self::PeerRejected(_)
            | Self::Closed => None,
        }
    }
}

impl From<io::Error> for RpcError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for RpcError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Async handler implemented by `velumd` to serve [`ControlRequest`] calls over any transport.
pub trait ControlHandler: Send + Sync {
    /// Processes one decoded [`ControlRequest`] and produces a [`ControlResponse`].
    fn handle(&self, req: ControlRequest) -> BoxFuture<'_, ControlResponse>;
}

/// Serializes `msg` as UTF-8 JSON and writes a 4-byte big-endian length-prefixed frame to `writer`.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), RpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.is_empty() {
        return Err(RpcError::FrameEmpty);
    }
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(RpcError::FrameTooLarge {
            len: payload.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| RpcError::FrameTooLarge {
        len: payload.len(),
        max: MAX_CONTROL_FRAME_BYTES,
    })?;
    writer.write_all(&len_u32.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one 4-byte big-endian length-prefixed JSON frame from `reader`.
///
/// Returns `Ok(None)` when `reader` reaches clean EOF before the first header byte. Enforces
/// `1..=MAX_CONTROL_FRAME_BYTES` before allocating the payload buffer so untrusted peers cannot
/// trigger oversized allocations, and bounds mid-frame reads with [`CONTROL_FRAME_READ_TIMEOUT`].
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, RpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_with_timeout(reader, CONTROL_FRAME_READ_TIMEOUT).await
}

pub(crate) async fn read_frame_with_timeout<R, T>(
    reader: &mut R,
    mid_frame_timeout: Duration,
) -> Result<Option<T>, RpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let first = reader.read(&mut len_buf[..1]).await?;
    if first == 0 {
        return Ok(None);
    }

    let payload = tokio::time::timeout(mid_frame_timeout, async {
        reader.read_exact(&mut len_buf[1..]).await?;

        let len =
            usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| RpcError::FrameTooLarge {
                len: usize::MAX,
                max: MAX_CONTROL_FRAME_BYTES,
            })?;
        if len == 0 {
            return Err(RpcError::FrameEmpty);
        }
        if len > MAX_CONTROL_FRAME_BYTES {
            return Err(RpcError::FrameTooLarge {
                len,
                max: MAX_CONTROL_FRAME_BYTES,
            });
        }

        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        Ok::<Vec<u8>, RpcError>(payload)
    })
    .await
    .map_err(|_| {
        RpcError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "control RPC frame read timed out",
        ))
    })??;

    let decoded = serde_json::from_slice(&payload)?;
    Ok(Some(decoded))
}
