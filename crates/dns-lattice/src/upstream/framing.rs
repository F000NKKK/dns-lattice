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

#[cfg(feature = "lattice-transport")]
mod typed;
#[cfg(feature = "lattice-transport")]
pub(crate) use typed::{Frames, write_frame};
