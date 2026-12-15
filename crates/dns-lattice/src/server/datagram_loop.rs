//! Bounded concurrent datagram handling without spawning runtime tasks.

use std::{
    future::{Future, poll_fn},
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
};

use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;
use futures_util::{Stream, stream::FuturesUnordered};

use super::{DatagramListener, RequestHandler};

impl RequestHandler {
    /// Serves datagrams concurrently until `shutdown` completes.
    ///
    /// At most `max_in_flight` queries are processed at once. When the limit
    /// is reached, socket reads pause until a query finishes. Requests are
    /// polled within this future; no executor or background tasks are created.
    /// Dropping the future or completing `shutdown` cancels outstanding work.
    /// Receive and send errors stop the loop and are returned to the caller.
    pub async fn serve_datagrams_until(
        &self,
        socket: &dyn DatagramListener,
        max_in_flight: NonZeroUsize,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        let mut shutdown = std::pin::pin!(shutdown);
        let mut in_flight = FuturesUnordered::new();
        // Only one receive is in progress. Keep its scratch buffer for the
        // whole listener lifetime. Decode into an owned DNS message before
        // reusing the scratch buffer; in-flight work keeps no copy of UDP bytes.
        let mut buffer = vec![0; 65535];
        loop {
            let received = {
                let mut receive = std::pin::pin!(socket.recv_from(&mut buffer));
                poll_fn(|cx| {
                    if shutdown.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Ok(None));
                    }
                    while let Poll::Ready(Some(result)) = Pin::new(&mut in_flight).poll_next(cx) {
                        if let Err(error) = result {
                            return Poll::Ready(Err(error));
                        }
                    }
                    if in_flight.len() < max_in_flight.get() {
                        return receive.as_mut().poll(cx).map(|result| result.map(Some));
                    }
                    Poll::Pending
                })
                .await?
            };
            let Some((length, peer)) = received else {
                return Ok(());
            };
            if length > buffer.len() {
                return Err(Error::Transport(
                    "invalid datagram length from listener".into(),
                ));
            }
            let Ok(query) = Message::decode(&buffer[..length]) else {
                continue;
            };
            in_flight.push(async move {
                if let Some(response) = self.answer_datagram(&query).await {
                    socket.send_to(&response, peer).await?;
                }
                Ok(())
            });
        }
    }
}
