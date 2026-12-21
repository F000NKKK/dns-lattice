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
        serve_accepted_until(
            || async { listener.accept().await.map(|(stream, _peer)| Some(stream)) },
            max_connections,
            shutdown,
            |stream| async move {
                let _ = self.serve_stream(stream, io_timeout).await;
            },
        )
        .await
    }
}

// One owner polls admission and all accepted connections. Accepting `None`
// terminates the listener, just like explicit shutdown.
pub(super) async fn serve_accepted_until<C, A, AF, H, HF>(
    mut accept_one: A,
    max_connections: NonZeroUsize,
    shutdown: impl Future<Output = ()> + Send,
    mut handle: H,
) -> Result<()>
where
    C: Send,
    A: FnMut() -> AF + Send,
    AF: Future<Output = Result<Option<C>>> + Send,
    H: FnMut(C) -> HF + Send,
    HF: Future<Output = ()> + Send,
{
    let mut shutdown = std::pin::pin!(shutdown);
    let mut connections = FuturesUnordered::new();
    loop {
        let accepted = {
            let mut accept = std::pin::pin!(async { accept_one().await });
            poll_fn(|cx| {
                if shutdown.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(None));
                }
                if !connections.is_empty() {
                    while let Poll::Ready(Some(())) = Pin::new(&mut connections).poll_next(cx) {}
                    // A connection can signal shutdown while being polled.
                    // Check again before admitting another queued connection.
                    if shutdown.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Ok(None));
                    }
                }
                if connections.len() < max_connections.get() {
                    return accept.as_mut().poll(cx);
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    use super::*;

    struct Closed<'a>(&'a AtomicUsize);

    impl Drop for Closed<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn bounded_accept_is_not_started_until_there_is_capacity() {
        let accepted = AtomicUsize::new(0);
        let dropped = AtomicUsize::new(0);
        let stopped = AtomicBool::new(false);
        let finish = AtomicBool::new(false);
        let mut serve = std::pin::pin!(serve_accepted_until(
            || {
                let id = accepted.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Ok(Some(id)))
            },
            NonZeroUsize::MIN,
            poll_fn(|_| if stopped.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }),
            |id| {
                let closed = Closed(&dropped);
                let finish = &finish;
                async move {
                    let _close = closed;
                    poll_fn(|cx| {
                        if id == 0 && finish.load(Ordering::SeqCst) {
                            Poll::Ready(())
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                }
            },
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(serve.as_mut().poll(&mut cx).is_pending());
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert!(serve.as_mut().poll(&mut cx).is_pending());
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        finish.store(true, Ordering::SeqCst);
        assert!(serve.as_mut().poll(&mut cx).is_pending());
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        stopped.store(true, Ordering::SeqCst);
        assert_eq!(serve.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn finishing_a_connection_can_stop_the_listener_before_it_accepts_again() {
        let accepted = AtomicUsize::new(0);
        let stopped = AtomicBool::new(false);
        let mut serve = std::pin::pin!(serve_accepted_until(
            || {
                accepted.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Ok(Some(())))
            },
            NonZeroUsize::MIN,
            poll_fn(|_| if stopped.load(Ordering::SeqCst) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }),
            |()| async {
                stopped.store(true, Ordering::SeqCst);
            },
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(serve.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }
}
