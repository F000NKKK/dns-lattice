//! Shared DNS-over-stream framing, independent of the I/O driver.

use super::ByteStream;
use dns_lattice_core::{Error, Result};
use std::time::{Duration, Instant};

fn remaining(deadline: Instant) -> Result<Duration> {
    let budget = deadline.saturating_duration_since(Instant::now());
    if budget.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(budget)
    }
}

/// Reads a length-prefixed payload into caller-owned storage. The prefix,
/// allocation, body and completion check all share the absolute deadline.
/// A failed or cancelled read must not be resumed on the same connection.
pub(crate) async fn read_payload(
    stream: &mut dyn ByteStream,
    payload: &mut Vec<u8>,
    deadline: Instant,
) -> Result<()> {
    let mut prefix = [0; 2];
    stream.read_exact(&mut prefix, remaining(deadline)?).await?;
    remaining(deadline)?;
    payload.resize(usize::from(u16::from_be_bytes(prefix)), 0);
    stream.read_exact(payload, remaining(deadline)?).await?;
    remaining(deadline)?;
    Ok(())
}

/// Visits complete length-prefixed frames in arrival order, retaining the
/// incomplete suffix. The callback borrows each payload without copying.
/// A false result stops processing; the caller must discard the connection.
pub(super) fn visit_frames(buffer: &mut Vec<u8>, mut visit: impl FnMut(&[u8]) -> bool) -> bool {
    let mut consumed = 0;
    while let Some(rest) = buffer.get(consumed..) {
        let Some(prefix) = rest.first_chunk::<2>() else {
            break;
        };
        let len = usize::from(u16::from_be_bytes(*prefix));
        let Some(payload) = rest.get(2..2 + len) else {
            break;
        };
        if !visit(payload) {
            return false;
        }
        consumed += 2 + len;
    }
    if consumed > 0 {
        buffer.drain(..consumed);
    }
    true
}

#[cfg(feature = "lattice-transport")]
mod typed;
#[cfg(feature = "lattice-transport")]
pub(crate) use typed::{Frames, write_frame};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_two_chunk_boundaries_preserve_frame_order() {
        let wire = [0, 3, 1, 2, 3, 0, 0, 0, 2, 4, 5];
        let expected = vec![vec![1, 2, 3], vec![], vec![4, 5]];
        for split in 0..=wire.len() {
            let mut buffer = wire[..split].to_vec();
            let mut frames = Vec::new();
            assert!(visit_frames(&mut buffer, |payload| {
                frames.push(payload.to_vec());
                true
            }));
            buffer.extend_from_slice(&wire[split..]);
            assert!(visit_frames(&mut buffer, |payload| {
                frames.push(payload.to_vec());
                true
            }));
            assert_eq!(frames, expected, "split at {split}");
            assert!(buffer.is_empty());
        }
    }

    #[test]
    fn incomplete_maximum_frame_remains_buffered_until_complete() {
        let mut buffer = u16::MAX.to_be_bytes().to_vec();
        buffer.resize(usize::from(u16::MAX) + 1, 7);
        assert!(visit_frames(&mut buffer, |_| panic!("incomplete frame")));
        buffer.push(8);
        let mut frames = 0;
        assert!(visit_frames(&mut buffer, |payload| {
            assert_eq!(payload.len(), usize::from(u16::MAX));
            assert_eq!(payload.last(), Some(&8));
            frames += 1;
            true
        }));
        assert_eq!(frames, 1);
        assert!(buffer.is_empty());
    }

    #[test]
    fn visitor_stops_at_first_terminal_frame() {
        let mut buffer = vec![0, 1, 1, 0, 1, 2, 0, 1, 3];
        let mut visited = Vec::new();
        assert!(!visit_frames(&mut buffer, |payload| {
            visited.push(payload[0]);
            payload[0] != 2
        }));
        assert_eq!(visited, [1, 2]);
    }
}
