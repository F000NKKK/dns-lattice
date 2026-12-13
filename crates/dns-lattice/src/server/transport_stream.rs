//! Typed inbound TCP using the shared transport and async contracts.

use std::{
    future::{Future, poll_fn},
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
    time::{Duration, Instant},
};

use async_lattice::{
    io::{AsyncRead, AsyncWrite, write_all},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use dns_lattice_core::{Error, Result};
use futures_util::{Stream, stream::FuturesUnordered};
use transport_lattice::platform::{TcpConnection, TcpListener};

use super::RequestHandler;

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

/// One owned receive buffer. Complete frames are borrowed in place; only
/// an incomplete suffix is compacted before additional socket reads.
#[derive(Default)]
struct Frames {
    bytes: Vec<u8>,
    consumed: usize,
}

impl Frames {
    async fn next<'a>(&'a mut self, reader: &mut impl AsyncRead) -> Result<&'a [u8]> {
        loop {
            let start = self.consumed;
            let rest = &self.bytes[start..];
            if let Some(prefix) = rest.first_chunk::<2>() {
                let length = usize::from(u16::from_be_bytes(*prefix));
                if rest.len() >= length + 2 {
                    self.consumed = start + length + 2;
                    return Ok(&self.bytes[start + 2..self.consumed]);
                }
            }
            if self.consumed != 0 {
                self.bytes.drain(..self.consumed);
                self.consumed = 0;
            }
            // Bound growth by the maximum incomplete DNS frame and one
            // read increment; the allocation is reused across requests.
            self.bytes.reserve(8192);
            let before = self.bytes.len();
            let count = reader.read_append(&mut self.bytes).await.map_err(transport)?;
            if self.bytes.len().checked_sub(before) != Some(count) {
                return Err(Error::Transport("invalid stream read length".into()));
            }
            if count == 0 {
                return Err(Error::Transport("DNS stream closed".into()));
            }
        }
    }
}

async fn write_frame(writer: &mut impl AsyncWrite, response: &[u8]) -> Result<()> {
    let length = u16::try_from(response.len()).map_err(|_| Error::MessageTooLong)?;
    write_all(writer, &length.to_be_bytes())
        .await
        .map_err(transport)?;
    write_all(writer, response).await.map_err(transport)?;
    writer.flush().await.map_err(transport)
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
