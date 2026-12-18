//! Shared DoQ message framing, transport errors and EDNS policy.

use std::{future::poll_fn, io, task::Poll, time::Instant};

use async_lattice::{
    io::{AsyncWrite, write_all},
    runtime::timer::Clock,
};
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, RecordType};
use quic_lattice::{
    model::ApplicationErrorCode,
    platform::{ReceiveStream, SendStream},
};

pub(crate) const NO_ERROR: ApplicationErrorCode = ApplicationErrorCode::new(0).unwrap();
pub(crate) const INTERNAL_ERROR: ApplicationErrorCode = ApplicationErrorCode::new(1).unwrap();
pub(crate) const PROTOCOL_ERROR: ApplicationErrorCode = ApplicationErrorCode::new(2).unwrap();
pub(crate) const REQUEST_CANCELLED: ApplicationErrorCode = ApplicationErrorCode::new(3).unwrap();
const DNS_HEADER: usize = 12;
// Bound uninterrupted stream work while keeping short exchanges on one poll.
const IO_PER_YIELD: usize = 64;

async fn yield_to_runtime() {
    let mut first = true;
    poll_fn(|cx| {
        if std::mem::take(&mut first) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Keep Async Lattice's short-write and interruption handling, but yield
/// between batches and don't start a short write after the deadline, even
/// when the previous provider call returned ready in this same poll.
pub(crate) async fn send_frame(
    stream: &mut impl SendStream,
    frame: &[u8],
    clock: &impl Clock,
    deadline: Instant,
) -> io::Result<()> {
    struct CooperativeWriter<'a, W, C> {
        stream: &'a mut W,
        clock: &'a C,
        deadline: Instant,
        writes: usize,
    }

    impl<W: AsyncWrite, C: Clock> AsyncWrite for CooperativeWriter<'_, W, C> {
        async fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.writes == IO_PER_YIELD {
                self.writes = 0;
                yield_to_runtime().await;
            }
            if self.clock.now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.writes += 1;
            self.stream.write(data).await
        }

        async fn flush(&mut self) -> io::Result<()> {
            if self.clock.now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream.flush().await
        }
    }

    write_all(
        &mut CooperativeWriter {
            stream,
            clock,
            deadline,
            writes: 0,
        },
        frame,
    )
    .await
}

pub(crate) const TCP_KEEPALIVE: u16 = 11;

pub(crate) struct Active<S: SendStream, R: ReceiveStream> {
    pub(crate) send: Option<S>,
    pub(crate) receive: Option<R>,
    pub(crate) code: ApplicationErrorCode,
}

impl<S: SendStream, R: ReceiveStream> Drop for Active<S, R> {
    fn drop(&mut self) {
        if let Some(send) = self.send.take() {
            let _ = send.reset(self.code);
        }
        if let Some(receive) = self.receive.take() {
            let _ = receive.stop(self.code);
        }
    }
}

pub(crate) fn is_zone_transfer(query: &Message) -> bool {
    query
        .questions
        .iter()
        .any(|q| matches!(q.qtype, RecordType::Other(251 | 252)))
}

pub(crate) async fn receive_message(
    stream: &mut impl ReceiveStream,
    frame: &mut Vec<u8>,
    clock: &impl Clock,
    deadline: Instant,
) -> std::result::Result<Message, (ApplicationErrorCode, Error)> {
    debug_assert!(frame.is_empty());
    let bad = |message: &str| (PROTOCOL_ERROR, Error::Transport(message.into()));
    let mut end = None;
    let mut reads = 0;
    loop {
        // Count attempts, including interruption, so a ready provider that
        // keeps interrupting cannot monopolize the deadline's poll.
        if reads == IO_PER_YIELD {
            reads = 0;
            yield_to_runtime().await;
        }
        // Inspect the length and DNS ID before reserving space for the
        // payload and one byte to distinguish a clean FIN from extra data.
        let wanted = match end {
            Some(end) if frame.len() >= 4 => end + 1,
            _ => 4,
        };
        if frame.capacity() < wanted {
            frame.reserve_exact(wanted - frame.len());
        }
        let before = frame.len();
        let spare = frame.capacity() - before;
        let contract = || {
            (
                INTERNAL_ERROR,
                Error::Transport("DoQ endpoint violated read contract".into()),
            )
        };
        // A ready short read can consume the remaining budget without yielding
        // back to the caller's timeout. Don't begin another provider call.
        if clock.now() >= deadline {
            return Err((REQUEST_CANCELLED, Error::Timeout));
        }
        reads += 1;
        let n = match stream.read_append(frame).await {
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                if frame.len() != before {
                    return Err(contract());
                }
                continue;
            }
            Err(error) => return Err((REQUEST_CANCELLED, io_error(error))),
        };
        if n > spare || before.checked_add(n) != Some(frame.len()) {
            return Err(contract());
        }
        if n == 0 {
            break;
        }
        if end.is_none()
            && let Some(prefix) = frame.first_chunk::<2>()
        {
            let length = usize::from(u16::from_be_bytes(*prefix));
            if length < DNS_HEADER {
                return Err(bad("DoQ DNS message shorter than its header"));
            }
            end = Some(2 + length);
        }
        if end.is_some_and(|end| frame.len() > end) {
            return Err(bad("DoQ stream contains bytes after its DNS message"));
        }
        if before < 4 && frame.get(2..4).is_some_and(|id| id != [0, 0]) {
            return Err(bad("DoQ message ID is not zero"));
        }
    }
    // A provider can return FIN in the same poll that runs out the
    // budget. Don't decode a late frame or classify it as a peer error.
    if clock.now() >= deadline {
        return Err((REQUEST_CANCELLED, Error::Timeout));
    }
    if end != Some(frame.len()) {
        return Err(bad("DoQ stream ended before a complete DNS message"));
    }

    let payload = &frame[2..];
    let message = Message::decode_exact(payload).map_err(|error| {
        (
            PROTOCOL_ERROR,
            Error::Transport(format!("invalid DoQ message: {error}")),
        )
    })?;
    reject_keepalive(&message).map_err(|error| (PROTOCOL_ERROR, error))?;
    Ok(message)
}

pub(crate) fn reject_keepalive(message: &Message) -> Result<()> {
    if message
        .has_edns_option(TCP_KEEPALIVE)
        .map_err(|error| Error::Transport(format!("invalid DoQ EDNS options: {error}")))?
    {
        return Err(Error::Transport(
            "EDNS TCP keepalive is not allowed over DoQ".into(),
        ));
    }
    Ok(())
}

pub(crate) fn io_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else {
        Error::Transport(format!("DoQ I/O: {error}"))
    }
}
