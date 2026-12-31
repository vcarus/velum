//! Transport-agnostic control RPC stream server and Unix domain socket listener with optional
//! pre-frame peer verification (for `LOCAL_PEERTOKEN` / CDHash checks on macOS, V001).

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::rpc::{ControlHandler, RpcError, read_frame, write_frame};
use crate::schema::ControlRequest;

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::sync::{Semaphore, watch};

/// Maximum concurrent local control RPC clients accepted simultaneously.
#[cfg(unix)]
pub const MAX_CONTROL_CONNS: usize = 64;

/// Optional peer-verification callback invoked on every accepted [`UnixStream`] before reading
/// any RPC frame (for example `LOCAL_PEERTOKEN` UID/CDHash verification on macOS, V001).
#[cfg(unix)]
pub type PeerVerifier = Arc<dyn Fn(&UnixStream) -> Result<(), String> + Send + Sync>;

/// Serves length-prefixed JSON [`ControlRequest`] frames sequentially on `stream` until EOF,
/// framing error, or I/O error.
pub async fn serve_control_stream<S>(
    mut stream: S,
    handler: Arc<dyn ControlHandler>,
) -> Result<(), RpcError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(req) = read_frame::<S, ControlRequest>(&mut stream).await? {
        let resp = handler.handle(req).await;
        write_frame(&mut stream, &resp).await?;
    }
    Ok(())
}

/// Accepts local control RPC connections on `listener` until `shutdown_rx` becomes `true`.
///
/// When `peer_verifier` is supplied, every accepted stream is verified before reading a single
/// frame and dropped immediately on rejection.
#[cfg(unix)]
pub async fn serve_unix_socket(
    listener: UnixListener,
    handler: Arc<dyn ControlHandler>,
    peer_verifier: Option<PeerVerifier>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONTROL_CONNS));

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _addr) = accepted?;
                if let Some(ref verify) = peer_verifier
                    && let Err(reason) = verify(&stream)
                {
                    tracing::warn!(%reason, "rejected unauthorized control RPC peer");
                    drop(stream);
                    continue;
                }

                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!("control RPC connection limit reached; dropping connection");
                    drop(stream);
                    continue;
                };

                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = serve_control_stream(stream, handler).await {
                        tracing::debug!(error = %err, "control RPC stream ended with error");
                    }
                });
            }
            () = wait_shutdown(&mut shutdown_rx) => {
                return Ok(());
            }
        }
    }
}

#[cfg(unix)]
async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}
