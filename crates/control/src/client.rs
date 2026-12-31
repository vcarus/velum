//! Transport-agnostic control RPC client with Unix domain socket connection helper (V001).

use tokio::io::{AsyncRead, AsyncWrite};

use crate::rpc::{RpcError, read_frame, write_frame};
use crate::schema::{ControlRequest, ControlResponse};

#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use tokio::net::UnixStream;

/// Persistent length-prefixed JSON RPC client over any bidirectional async stream.
pub struct ControlClient<S> {
    stream: S,
}

impl<S> ControlClient<S> {
    /// Wraps an already connected async stream as a [`ControlClient`].
    #[must_use]
    pub const fn new(stream: S) -> Self {
        Self { stream }
    }

    /// Consumes this client and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }
}

#[cfg(unix)]
impl ControlClient<UnixStream> {
    /// Connects to a local control RPC Unix domain socket at `path`.
    pub async fn connect_unix(path: impl AsRef<Path>) -> Result<Self, RpcError> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self { stream })
    }
}

impl<S> ControlClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Sends one [`ControlRequest`] frame and awaits the corresponding [`ControlResponse`] frame.
    pub async fn request(&mut self, req: ControlRequest) -> Result<ControlResponse, RpcError> {
        write_frame(&mut self.stream, &req).await?;
        read_frame(&mut self.stream).await?.ok_or(RpcError::Closed)
    }
}
