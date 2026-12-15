//! DNS over an application-provided, executor-neutral datagram socket.

use super::{
    IdCheck, UDP_RECV_BUFFER_LEN, UdpBackendConfig, UpstreamBackend, rejects_edns,
    unspecified_like, validate_response,
};
use crate::executor::{
    BoxTask,
    runtime::timer::{TimeoutResult, timeout_with_timer},
};
use async_trait::async_trait;
use dns_lattice_core::{Error, Result};
use dns_lattice_model::{Message, Name, RData};
use std::{
    future::poll_fn,
    net::SocketAddr,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

/// A connected datagram socket used for one DNS exchange.
///
/// The implementation must accept datagrams only from the connected server,
/// honour the supplied time limits, and make pending operations cancellation
/// safe. `recv` must not report a length greater than `buffer.len()`.
#[async_trait]
pub trait DatagramSocket: Send + Sync {
    /// Sends one complete datagram within `timeout`.
    async fn send(&self, data: &[u8], timeout: Duration) -> Result<()>;
    /// Receives one datagram before the absolute deadline.
    async fn recv(&self, buffer: &mut [u8], deadline: Instant) -> Result<usize>;
}

/// Creates connected datagram sockets using the application's I/O driver.
#[async_trait]
pub trait DatagramProvider: Send + Sync {
    /// Monotonic time in the same domain as the timers and socket deadlines.
    fn now(&self) -> Instant {
        Instant::now()
    }

    /// Creates a cancellation-safe timer that wakes the caller no earlier than `duration`.
    /// This timer bounds the entire DNS exchange, including the stream fallback.
    fn sleep(&self, duration: Duration) -> BoxTask;

    /// Creates a timer for an absolute point in this provider's clock.
    fn sleep_until(&self, deadline: Instant) -> BoxTask {
        self.sleep(deadline.saturating_duration_since(self.now()))
    }

    /// Binds locally and connects to `server`, respecting `timeout`.
    async fn connect(
        &self,
        local: SocketAddr,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<Box<dyn DatagramSocket>>;
}

// Bound one poll's work when a provider returns a succession of ready but
// unusable datagrams. No timer, task spawn or allocation is necessary.
pub(super) async fn yield_after_discard() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

// Compare an expanded wire name directly against borrowed model labels.
// Backward-only pointers plus a finite expected label iterator bound the
// traversal, including cycles that contain ordinary labels.
fn matches_name(data: &[u8], position: &mut usize, expected: &Name) -> bool {
    let mut cursor = *position;
    let mut end = None;
    let mut labels = expected.labels();
    loop {
        let Some(&length) = data.get(cursor) else {
            return false;
        };
        match length {
            0 => {
                *position = end.unwrap_or(cursor + 1);
                return labels.next().is_none();
            }
            0xc0..=0xff => {
                let Some(&low) = data.get(cursor + 1) else {
                    return false;
                };
                let pointer = (usize::from(length & 0x3f) << 8) | usize::from(low);
                if pointer >= cursor {
                    return false;
                }
                end.get_or_insert(cursor + 2);
                cursor = pointer;
            }
            1..=63 => {
                let start = cursor + 1;
                let next = start + usize::from(length);
                let Some(label) = data.get(start..next) else {
                    return false;
                };
                if !labels
                    .next()
                    .is_some_and(|expected| expected.eq_ignore_ascii_case(label))
                {
                    return false;
                }
                cursor = next;
            }
            _ => return false,
        }
    }
}

fn matches_questions(sent: &Message, data: &[u8]) -> bool {
    let mut position = 12;
    for question in &sent.questions {
        if !matches_name(data, &mut position, &question.name) {
            return false;
        }
        let Some(fields) = data.get(position..position + 4) else {
            return false;
        };
        if fields[..2] != question.qtype.to_u16().to_be_bytes()
            || fields[2..] != question.qclass.to_u16().to_be_bytes()
        {
            return false;
        }
        position += 4;
    }
    true
}

fn decode_candidate(
    sent: &Message,
    data: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<Message>,
) -> Option<Message> {
    // Only reject here: a matching wire header is not a validated answer.
    // The full decoder and question validation still own acceptance.
    const DNS_HEADER_LEN: usize = 12;
    if data.len() < DNS_HEADER_LEN
        || data[..2] != sent.header.id.to_be_bytes()
        || data[2] & 0x80 == 0
        || usize::from(u16::from_be_bytes([data[4], data[5]])) != sent.questions.len()
        || !matches_questions(sent, data)
    {
        return None;
    }
    let response = decode(data).ok()?;
    validate_response(sent, &response, IdCheck::Match).ok()?;
    Some(response)
}

// Encode directly into the exchange's reusable storage. An advertised EDNS
// size requires only the empty OPT wire record, not a second Message owner.
fn encode_query(query: &Message, advertise: Option<u16>, buffer: &mut Vec<u8>) -> Result<()> {
    buffer.clear();
    query.encode_into(buffer)?;
    if let Some(size) = advertise {
        const EMPTY_OPT_LEN: usize = 11;
        if buffer.len() > UDP_RECV_BUFFER_LEN - EMPTY_OPT_LEN {
            return Err(Error::MessageTooLong);
        }
        let count = u16::from_be_bytes([buffer[10], buffer[11]])
            .checked_add(1)
            .ok_or(Error::MessageTooLong)?;
        buffer[10..12].copy_from_slice(&count.to_be_bytes());
        let [high, low] = size.to_be_bytes();
        // Root owner, TYPE OPT (41), CLASS payload size, zero TTL/RDLENGTH.
        buffer.extend_from_slice(&[0, 0, 41, high, low, 0, 0, 0, 0, 0, 0]);
    }
    Ok(())
}

/// Runtime-independent UDP DNS backend with an application-provided driver.
///
/// Truncated responses are sent to `fallback`, which must address the same
/// upstream using a stream transport. The driver owns I/O and timer policy;
/// the backend validates response IDs and questions and discards mismatches.
pub struct DatagramBackend {
    config: UdpBackendConfig,
    provider: Arc<dyn DatagramProvider>,
    fallback: Arc<dyn UpstreamBackend>,
    edns_udp_payload_size: Option<u16>,
}

impl DatagramBackend {
    /// Creates a DNS datagram backend and its stream fallback.
    pub fn new(
        config: UdpBackendConfig,
        provider: Arc<dyn DatagramProvider>,
        fallback: Arc<dyn UpstreamBackend>,
    ) -> Self {
        Self {
            config,
            provider,
            fallback,
            edns_udp_payload_size: None,
        }
    }

    /// Adds EDNS to queries without it, with a minimum payload size of 512.
    /// EDNS rejection triggers one retry without the added OPT record.
    #[must_use]
    pub fn with_edns_udp_payload_size(mut self, size: u16) -> Self {
        self.edns_udp_payload_size = Some(size.max(512));
        self
    }

    async fn exchange(
        &self,
        socket: &dyn DatagramSocket,
        sent: &Message,
        advertise: Option<u16>,
        deadline: Instant,
        buffer: &mut Vec<u8>,
    ) -> Result<Message> {
        if self.provider.now() >= deadline {
            return Err(Error::Timeout);
        }
        encode_query(sent, advertise, buffer)?;
        let remaining = deadline.saturating_duration_since(self.provider.now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        socket.send(buffer, remaining).await?;
        // The send has completed. Reuse its allocation for receiving the
        // answer and for any subsequent EDNS retry.
        buffer.resize(UDP_RECV_BUFFER_LEN, 0);
        loop {
            if self.provider.now() >= deadline {
                return Err(Error::Timeout);
            }
            let len = socket.recv(buffer, deadline).await?;
            let data = buffer.get(..len).ok_or_else(|| {
                Error::Transport("datagram driver returned an invalid length".into())
            })?;
            if let Some(response) = decode_candidate(sent, data, Message::decode) {
                return Ok(response);
            }
            yield_after_discard().await;
        }
    }
    async fn resolve_until(&self, query: &Message, deadline: Instant) -> Result<Message> {
        let remaining = deadline.saturating_duration_since(self.provider.now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        let local = self
            .config
            .bind_addr
            .unwrap_or_else(|| unspecified_like(self.config.server));
        let socket = self
            .provider
            .connect(local, self.config.server, remaining)
            .await?;
        // A pre-existing OPT (including malformed or duplicate OPTs) must
        // pass through unchanged. Inspect the record type without parsing or
        // allocating its options.
        let advertise = self.edns_udp_payload_size.filter(|_| {
            !query
                .additionals
                .iter()
                .any(|record| matches!(&record.rdata, RData::Unknown { rtype: 41, .. }))
        });
        let mut buffer = Vec::with_capacity(UDP_RECV_BUFFER_LEN);
        let response = match advertise {
            Some(size) => {
                let first = self
                    .exchange(socket.as_ref(), query, Some(size), deadline, &mut buffer)
                    .await?;
                if rejects_edns(&first) {
                    self.exchange(socket.as_ref(), query, None, deadline, &mut buffer)
                        .await?
                } else {
                    let mut answer = first;
                    if let Ok(Some(edns)) = answer.edns()
                        && edns.extended_rcode() != 0
                        && !answer.header.truncated
                    {
                        return Err(Error::Transport(
                            "upstream returned an extended RCODE to a non-EDNS client".into(),
                        ));
                    }
                    answer.set_edns(None);
                    answer
                }
            }
            None => {
                self.exchange(socket.as_ref(), query, None, deadline, &mut buffer)
                    .await?
            }
        };
        // Do not retain UDP resources throughout a potentially long TCP fallback.
        drop(buffer);
        drop(socket);
        if response.header.truncated {
            if self.provider.now() >= deadline {
                return Err(Error::Timeout);
            }
            let answer = self.fallback.resolve(query).await?;
            super::validate_stream_response(query, &answer, IdCheck::Match)?;
            return Ok(answer);
        }
        Ok(response)
    }
}

#[async_trait]
impl UpstreamBackend for DatagramBackend {
    fn allows_shared_cache(&self) -> bool {
        self.fallback.allows_shared_cache()
    }

    async fn resolve(&self, query: &Message) -> Result<Message> {
        let started = self.provider.now();
        let deadline = started
            .checked_add(self.config.timeout)
            .ok_or_else(|| Error::Transport("datagram timeout exceeds clock range".into()))?;
        if self.provider.now() >= deadline {
            return Err(Error::Timeout);
        }
        let timer = self.provider.sleep_until(deadline);
        match timeout_with_timer(timer, self.resolve_until(query, deadline)).await {
            TimeoutResult::Value(result) if self.provider.now() < deadline => result,
            TimeoutResult::Value(_) | TimeoutResult::Elapsed => Err(Error::Timeout),
        }
    }
}

#[cfg(test)]
mod tests;
