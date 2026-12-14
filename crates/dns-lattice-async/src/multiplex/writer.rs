//! Pipelined DNS writer with a caller-provided clock and timer.

use std::{sync::Arc, time::Duration};

use async_lattice::{
    io as lattice_io,
    runtime::{
        fifo,
        timer::{Clock, TimeoutResult, timeout_at},
    },
};
use dns_lattice_core::Error;

use super::{ConnShared, Failure};

/// Most frames coalesced into one write.
const WRITE_BATCH: usize = 64;

pub async fn run_writer<W, C>(
    mut write: W,
    mut queue: fifo::Receiver<Vec<u8>>,
    shared: Arc<ConnShared>,
    write_timeout: Duration,
    clock: C,
) where
    W: lattice_io::AsyncWrite,
    C: Clock,
{
    let mut out: Vec<u8> = Vec::new();
    loop {
        let received = async_lattice::select! {
            () = shared.wait_closed() => return,
            frame = queue.recv() => frame,
        };
        let Some(first) = received else { return };
        // The common one-frame case writes directly from the owned frame.
        // For a burst, coalesce into the reusable buffer without allocating
        // a separate list of frame owners.
        let bytes = if let Ok(second) = queue.try_recv() {
            out.clear();
            out.extend_from_slice(&first);
            out.extend_from_slice(&second);
            for _ in 2..WRITE_BATCH {
                let Ok(frame) = queue.try_recv() else { break };
                out.extend_from_slice(&frame);
            }
            out.as_slice()
        } else {
            first.as_slice()
        };
        let Some(deadline) = clock.now().checked_add(write_timeout) else {
            shared.fail(&Failure::terminal(Error::Timeout));
            return;
        };
        let written = async_lattice::select! {
            () = shared.wait_closed() => return,
            result = timeout_at(
                &clock,
                deadline,
                async {
                    lattice_io::write_all(&mut write, bytes).await?;
                    write.flush().await
                },
            ) => result,
        };
        match written {
            TimeoutResult::Value(Ok(())) => {}
            TimeoutResult::Value(Err(err)) => {
                shared.fail(&Failure::closed(err.to_string()));
                return;
            }
            TimeoutResult::Elapsed => {
                shared.fail(&Failure::terminal(Error::Timeout));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{Future, pending},
        io,
        task::{Context, Poll, Waker},
        time::Instant,
    };

    use super::super::Connection;

    struct TestClock {
        fire: bool,
    }

    impl Clock for TestClock {
        fn now(&self) -> Instant {
            Instant::now()
        }

        fn sleep_until(&self, _: Instant) -> impl Future<Output = ()> + Send + '_ {
            std::future::poll_fn(|_| {
                if self.fire {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
        }
    }

    struct Collect<'a>(&'a mut Vec<u8>);

    impl lattice_io::AsyncWrite for Collect<'_> {
        async fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let count = bytes.len().min(2);
            self.0.extend_from_slice(&bytes[..count]);
            Ok(count)
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct PendingWrite;

    impl lattice_io::AsyncWrite for PendingWrite {
        async fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            pending().await
        }

        async fn flush(&mut self) -> io::Result<()> {
            panic!("flush before write completion")
        }
    }

    #[test]
    fn writer_drains_owned_frames_with_short_writes_on_async_lattice() {
        let (sender, queue) = fifo::bounded(3);
        sender.try_send(vec![0, 1, 7]).unwrap();
        sender.try_send(vec![0, 2, 8, 9]).unwrap();
        sender.try_send(vec![0, 1, 10]).unwrap();
        drop(sender);

        let (core, _unused_queue) = Connection::new(3, Duration::from_secs(5));
        let mut bytes = Vec::new();
        crate::test_runtime::run(run_writer(
            Collect(&mut bytes),
            queue,
            Arc::clone(&core.shared),
            Duration::from_secs(5),
            TestClock { fire: false },
        ));
        assert_eq!(bytes, [0, 1, 7, 0, 2, 8, 9, 0, 1, 10]);
    }

    #[test]
    fn closing_connection_cancels_pending_write_without_waiting_for_timer() {
        let (core, queue) = Connection::new(1, Duration::from_secs(60));
        let submitted = core.submit(vec![0, 2, 0, 0], Instant::now).unwrap();
        let mut writer = async_lattice::pin!(run_writer(
            PendingWrite,
            queue,
            Arc::clone(&core.shared),
            Duration::from_secs(60),
            TestClock { fire: false },
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        core.shutdown();
        assert!(writer.as_mut().poll(&mut cx).is_ready());
        assert!(matches!(crate::test_runtime::run(submitted.rx), Ok(Err(_))));
    }

    #[test]
    fn elapsed_timer_fails_waiters_and_closes_writer() {
        let (core, queue) = Connection::new(1, Duration::from_secs(60));
        let submitted = core.submit(vec![0, 2, 0, 0], Instant::now).unwrap();
        crate::test_runtime::run(run_writer(
            PendingWrite,
            queue,
            Arc::clone(&core.shared),
            Duration::from_secs(60),
            TestClock { fire: true },
        ));
        assert!(matches!(
            crate::test_runtime::run(submitted.rx),
            Ok(Err(Failure {
                error: Error::Timeout,
                connection_level: false,
            }))
        ));
        assert!(core.shared.is_dead());
    }
}
