//! Typed inbound TCP using the shared transport and async contracts.

use std::{
    future::{Future, poll_fn},
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
    time::{Duration, Instant},
};

use async_lattice::{
    io::{AsyncRead, AsyncWrite},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use dns_lattice_core::{Error, Result};
use futures_util::{Stream, stream::FuturesUnordered};
use transport_lattice::platform::{TcpConnection, TcpListener};

use super::RequestHandler;
use crate::upstream::framing::{Frames, write_frame};

pub(super) fn deadline(clock: &impl Clock, timeout: Duration) -> Result<Instant> {
    clock
        .now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Transport("stream deadline exceeds clock range".into()))
}

fn transport(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

pub(super) fn outcome<T>(result: TimeoutResult<Result<T>>) -> Result<T> {
    match result {
        TimeoutResult::Value(result) => result,
        TimeoutResult::Elapsed => Err(Error::Timeout),
    }
}

// The same framed session loop serves raw TCP and authenticated TLS. This
// adapter transfers the two transport halves without allocating.
struct SplitIo<R, W> {
    reader: R,
    writer: W,
}

impl<R: AsyncRead, W: AsyncWrite> AsyncRead for SplitIo<R, W> {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> std::io::Result<usize> {
        self.reader.read_append(buffer).await
    }
}

impl<R: AsyncRead, W: AsyncWrite> AsyncWrite for SplitIo<R, W> {
    async fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.writer.write(buffer).await
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush().await
    }
}

impl RequestHandler {
    /// Serves DNS frames on typed read/write halves using the caller's clock.
    /// The prefix and body share one read deadline; resolution has its own,
    /// and the entire response and flush share a write deadline. Each phase
    /// uses `io_timeout`. EOF, malformed frames and timeouts terminate only
    /// this connection. No connection or I/O future is boxed.
    pub async fn serve_transport_stream(
        &self,
        reader: impl AsyncRead,
        writer: impl AsyncWrite,
        clock: &impl Clock,
        io_timeout: Duration,
    ) -> Result<()> {
        self.serve_framed_session(SplitIo { reader, writer }, clock, io_timeout)
            .await
    }

    async fn serve_framed_session(
        &self,
        mut session: impl AsyncRead + AsyncWrite,
        clock: &impl Clock,
        io_timeout: Duration,
    ) -> Result<()> {
        let mut frames = Frames::default();
        loop {
            let end = deadline(clock, io_timeout)?;
            let payload = outcome(timeout_at(clock, end, frames.next(&mut session)).await)?;
            // A stalled resolver must not hold the connection permit after
            // this phase expires, even when all request bytes arrived in time.
            let end = deadline(clock, io_timeout)?;
            let response = outcome(
                timeout_at(clock, end, async {
                    self.handle_stream_message(payload).await.ok_or_else(|| {
                        Error::Transport("malformed or unencodable DNS message".into())
                    })
                })
                .await,
            )?;
            let end = deadline(clock, io_timeout)?;
            outcome(timeout_at(clock, end, write_frame(&mut session, &response)).await)?;
            // A stream with continuously ready frames must yield to other
            // connections and shutdown, even if its handler is synchronous.
            yield_connection().await;
        }
    }

    /// Serves a typed Transport Lattice TCP listener with bounded concurrent
    /// connections. At capacity, acceptance pauses; shutdown drops all
    /// pending connections. Accept errors are returned, while a connection's
    /// I/O or protocol failure does not terminate the listener.
    pub async fn serve_transport_streams_until<L: TcpListener>(
        &self,
        listener: &L,
        clock: &impl Clock,
        max_connections: NonZeroUsize,
        io_timeout: Duration,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        serve_connections_until(
            listener,
            max_connections,
            shutdown,
            |connection| async move {
                let (reader, writer) = connection.split();
                let _ = self
                    .serve_transport_stream(reader, writer, clock, io_timeout)
                    .await;
            },
        )
        .await
    }

    /// Serves DNS-over-TLS with an injected secure-session engine. The
    /// connection limit includes handshakes, and shutdown cancels them.
    /// Each handshake has its own absolute deadline; subsequent frames use
    /// the same I/O limits as plain TCP. Handshake failures close only the
    /// affected connection and never fall back to plaintext.
    #[cfg(feature = "lattice-tls")]
    pub async fn serve_transport_tls_until<L, H>(
        &self,
        listener: &L,
        handshake: &H,
        clock: &impl Clock,
        max_connections: NonZeroUsize,
        timeouts: TlsListenerTimeouts,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()>
    where
        L: TcpListener,
        H: tls_lattice::platform::ServerHandshake<
                <L::Connection as TcpConnection>::Reader,
                <L::Connection as TcpConnection>::Writer,
            >,
    {
        serve_connections_until(
            listener,
            max_connections,
            shutdown,
            |connection| async move {
                let Ok(end) = deadline(clock, timeouts.handshake) else {
                    return;
                };
                let (reader, writer) = connection.split();
                let established =
                    timeout_at(clock, end, async { handshake.accept(reader, writer).await }).await;
                if let TimeoutResult::Value(Ok(session)) = established {
                    let _ = self.serve_framed_session(session, clock, timeouts.io).await;
                }
            },
        )
        .await
    }
}

/// Server-side TLS time budgets.
#[cfg(feature = "lattice-tls")]
#[derive(Debug, Clone, Copy)]
pub struct TlsListenerTimeouts {
    /// Maximum duration of a TLS handshake after acceptance.
    pub handshake: Duration,
    /// Maximum duration of each complete frame read, DNS resolution or write.
    pub io: Duration,
}

pub(super) async fn yield_connection() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

pub(super) async fn serve_connections_until<L, H, F>(
    listener: &L,
    max_connections: NonZeroUsize,
    shutdown: impl Future<Output = ()> + Send,
    mut handle: H,
) -> Result<()>
where
    L: TcpListener,
    H: FnMut(L::Connection) -> F + Send,
    F: Future<Output = ()> + Send,
{
    let mut shutdown = std::pin::pin!(shutdown);
    let mut connections = FuturesUnordered::new();
    loop {
        let accepted = {
            let mut accept = std::pin::pin!(listener.accept());
            poll_fn(|cx| {
                if shutdown.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(None));
                }
                while let Poll::Ready(Some(())) = Pin::new(&mut connections).poll_next(cx) {}
                if connections.len() < max_connections.get() {
                    return accept
                        .as_mut()
                        .poll(cx)
                        .map(|result| result.map(Some).map_err(transport));
                }
                Poll::Pending
            })
            .await?
        };
        let Some(connection) = accepted else {
            return Ok(());
        };
        connections.push(handle(connection));
    }
}

#[cfg(all(
    test,
    feature = "native-transport",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
mod tests;
