//! Shared DNS stream wire framing and reply decoding.

use dns_lattice_core::{Error, Result};
use dns_lattice_model::Message;

/// Encodes directly after the TCP/DoT length prefix. The frame owns the
/// wire bytes from their creation; no intermediate payload is copied.
pub fn encode_frame(message: &Message) -> Result<Vec<u8>> {
    encode_frame_with_id(message, message.header.id)
}

/// Encodes the DNS message once and overwrites just its transaction ID.
pub fn encode_frame_with_id(message: &Message, id: u16) -> Result<Vec<u8>> {
    let mut frame = Vec::new();
    encode_frame_into_with_id(message, id, &mut frame)?;
    Ok(frame)
}

/// Appends a length-prefixed frame into existing storage, with an explicit
/// transaction ID. An encoding error leaves the existing prefix untouched.
pub fn encode_frame_into_with_id(message: &Message, id: u16, frame: &mut Vec<u8>) -> Result<()> {
    let start = frame.len();
    frame.extend_from_slice(&[0; 2]);
    let result = message.encode_into(frame).and_then(|()| {
        let len = u16::try_from(frame.len() - start - 2).map_err(|_| Error::MessageTooLong)?;
        frame[start..start + 2].copy_from_slice(&len.to_be_bytes());
        frame[start + 2..start + 4].copy_from_slice(&id.to_be_bytes());
        Ok(())
    });
    if result.is_err() {
        frame.truncate(start);
    }
    result
}

/// A malformed response is an upstream failure, not a caller-input error.
pub fn decode_upstream_response(bytes: &[u8]) -> Result<Message> {
    Message::decode(bytes)
        .map_err(|err| Error::Transport(format!("undecodable upstream response: {err}")))
}

/// Visits complete length-prefixed frames in arrival order, retaining the
/// incomplete suffix. The callback borrows each payload without copying.
/// A false result stops processing; the caller must discard the connection.
pub(crate) fn visit_frames(buffer: &mut Vec<u8>, mut visit: impl FnMut(&[u8]) -> bool) -> bool {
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
