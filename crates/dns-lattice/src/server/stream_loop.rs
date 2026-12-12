//! Bounded concurrent stream handling without spawning runtime tasks.

use std::{
    future::{Future, poll_fn},
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
    time::Duration,
};

use dns_lattice_core::Result;
use futures_util::{Stream, stream::FuturesUnordered};

use super::{RequestHandler, StreamListener};

impl RequestHandler {
    /// Serves concurrent stream connections until `shutdown` completes.
    ///
    /// Accepting pauses at `max_connections`; accepted connections are
    /// polled within this future, without spawning tasks. Each connection
    /// uses `io_timeout` for each complete frame read or write and is closed on an
    /// I/O error, timeout, malformed query or EOF. Such per-connection errors
    /// do not stop the listener; an accept error is returned to the caller.
    /// Dropping this future or completing `shutdown` cancels all connections.
    pub async fn serve_streams_until(
        &self,
        listener: &dyn StreamListener,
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
                        return accept.as_mut().poll(cx).map(|result| result.map(Some));
                    }
                    Poll::Pending
                })
                .await?
            };
            let Some((stream, _peer)) = accepted else {
                return Ok(());
            };
            connections.push(async move {
                let _ = self.serve_stream(stream, io_timeout).await;
            });
        }
    }
}
