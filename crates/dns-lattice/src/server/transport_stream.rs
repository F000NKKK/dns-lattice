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

fn deadline(clock: &impl Clock, timeout: Duration) -> Result<Instant> {
    clock
        .now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Transport("stream deadline exceeds clock range".into()))
}

fn transport(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

fn outcome<T>(result: TimeoutResult<Result<T>>) -> Result<T> {
    match result {
        TimeoutResult::Value(result) => result,
        TimeoutResult::Elapsed => Err(Error::Timeout),
    }
}

impl RequestHandler {
    /// Serves DNS frames on typed read/write halves using the caller's clock.
    /// The prefix and body share one read deadline; the entire response and
    /// flush share one write deadline. EOF, malformed frames, and incomplete
    /// I/O terminate the connection. No connection or I/O future is boxed.
    pub async fn serve_transport_stream(
        &self,
        mut reader: impl AsyncRead,
        mut writer: impl AsyncWrite,
        clock: &impl Clock,
        io_timeout: Duration,
    ) -> Result<()> {
        let mut frames = Frames::default();
        loop {
            let end = deadline(clock, io_timeout)?;
            let payload = outcome(timeout_at(clock, end, frames.next(&mut reader)).await)?;
            let response = self
                .handle_stream_message(payload)
                .await
                .ok_or_else(|| Error::Transport("malformed or unencodable DNS message".into()))?;
            let end = deadline(clock, io_timeout)?;
            outcome(timeout_at(clock, end, write_frame(&mut writer, &response)).await)?;
            // A stream with continuously ready frames must yield to other
            // connections and shutdown, even if its handler is synchronous.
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
            let (reader, writer) = connection.split();
            connections.push(async move {
                let _ = self
                    .serve_transport_stream(reader, writer, clock, io_timeout)
                    .await;
            });
        }
    }
}

#[cfg(all(test, feature = "native-transport", target_os = "linux"))]
mod tests;
