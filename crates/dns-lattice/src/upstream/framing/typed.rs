//! Borrowed framed messages over the shared asynchronous stream contracts.

use async_lattice::io::{AsyncRead, AsyncWrite, write_all};
use dns_lattice_core::{Error, Result};

fn transport(error: std::io::Error) -> Error {
    Error::Transport(error.to_string())
}

/// One owned receive buffer. Complete frames are borrowed in place; only
/// an incomplete suffix is compacted before additional socket reads.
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
        if self.bytes.capacity() > 8192 {
            self.bytes = Vec::new();
        }
        true
    }

    pub(crate) async fn next<'a>(&'a mut self, reader: &mut impl AsyncRead) -> Result<&'a [u8]> {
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
