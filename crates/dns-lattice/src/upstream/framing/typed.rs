//! Borrowed framed messages over the shared asynchronous stream contracts.

use async_lattice::io::{AsyncRead, AsyncWrite, write_all};
use dns_lattice_core::{Error, Result};

fn transport(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

const READ_INCREMENT: usize = 8192;

/// One owned receive buffer. Complete frames and partial successors stay
/// in place while there is room to finish the current read.
#[derive(Default)]
pub(crate) struct Frames {
    bytes: Vec<u8>,
    consumed: usize,
}

impl Frames {
    #[cfg(feature = "lattice-tls")]
    pub(crate) fn prepare_for_idle(&mut self) -> bool {
        // Never reuse a connection with an unsolicited buffered frame.
        if self.consumed != self.bytes.len() {
            return false;
        }
        self.bytes.clear();
        self.consumed = 0;
        if self.bytes.capacity() > READ_INCREMENT {
            self.bytes = Vec::new();
        }
        true
    }

    fn spare_capacity(&self) -> usize {
        self.bytes.capacity() - self.bytes.len()
    }

    pub(crate) async fn next<'a>(&'a mut self, reader: &mut impl AsyncRead) -> Result<&'a [u8]> {
        loop {
            let start = self.consumed;
            let rest = &self.bytes[start..];
            let missing = if let Some(prefix) = rest.first_chunk::<2>() {
                let frame_len = usize::from(u16::from_be_bytes(*prefix)) + 2;
                if rest.len() >= frame_len {
                    self.consumed = start + frame_len;
                    return Ok(&self.bytes[start + 2..self.consumed]);
                }
                (frame_len - rest.len()).min(READ_INCREMENT)
            } else {
                2 - rest.len()
            };
            let unread = rest.len();
            // The backend writes directly into spare capacity. Keep a
            // fragmented successor at its current offset when there is room
            // for the pending bytes (or the next large-frame increment).
            if start != 0 && (unread == 0 || self.spare_capacity() < missing) {
                if unread != 0 {
                    self.bytes.copy_within(start.., 0);
                }
                self.bytes.truncate(unread);
                self.consumed = 0;
            }
            // Grow only after reclaiming any consumed prefix, so obsolete
            // bytes never cause a larger allocation.
            if self.spare_capacity() < missing {
                self.bytes.reserve(READ_INCREMENT);
            }
            let before = self.bytes.len();
            let count = reader
                .read_append(&mut self.bytes)
                .await
                .map_err(transport)?;
            if self.bytes.len().checked_sub(before) != Some(count) {
                return Err(Error::Transport("invalid stream read length".into()));
            }
            if count == 0 {
                return Err(Error::Transport("DNS stream closed".into()));
            }
        }
    }
}

pub(crate) async fn write_frame(writer: &mut impl AsyncWrite, response: &[u8]) -> Result<()> {
    let length = u16::try_from(response.len()).map_err(|_| Error::MessageTooLong)?;
    write_all(writer, &length.to_be_bytes())
        .await
        .map_err(transport)?;
    write_all(writer, response).await.map_err(transport)?;
    writer.flush().await.map_err(transport)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io, slice};

    struct Chunks<'a>(slice::Iter<'a, &'a [u8]>);

    impl AsyncRead for Chunks<'_> {
        async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
            let bytes = self.0.next().copied().unwrap_or_default();
            assert!(buffer.capacity() - buffer.len() >= bytes.len());
            buffer.extend_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    #[test]
    fn fragmented_successor_stays_at_its_original_offset_when_there_is_room() {
        for first in [b"\x00\x01a\x00".as_slice(), b"\x00\x01a\x00\x03b"] {
            let last: &[u8] = if first.len() == 4 { b"\x03bcd" } else { b"cd" };
            let chunks = [first, last];
            let mut reader = Chunks(chunks.iter());
            let mut frames = Frames::default();
            crate::test_runtime::run(async {
                assert_eq!(frames.next(&mut reader).await.unwrap(), b"a");
                let allocation = frames.bytes.as_ptr();
                let second = frames.next(&mut reader).await.unwrap();
                assert_eq!(second, b"bcd");
                assert_eq!(second.as_ptr(), allocation.wrapping_add(5));
                assert!(matches!(
                    frames.next(&mut reader).await,
                    Err(Error::Transport(_))
                ));
            });
        }
    }

    #[test]
    fn reclaims_consumed_prefix_instead_of_growing_the_buffer() {
        let chunks = [b"e".as_slice()];
        let mut reader = Chunks(chunks.iter());
        let mut frames = Frames {
            bytes: Vec::from(*b"\x00\x01a\x00\x04bcd"),
            consumed: 0,
        };
        let allocation = frames.bytes.as_ptr();
        let capacity = frames.bytes.capacity();
        crate::test_runtime::run(async {
            assert_eq!(frames.next(&mut reader).await.unwrap(), b"a");
            let second = frames.next(&mut reader).await.unwrap();
            assert_eq!(second, b"bcde");
            assert_eq!(second.as_ptr(), allocation.wrapping_add(2));
            assert_eq!(frames.bytes.capacity(), capacity);
        });
    }
}
