//! Executor-independent handling of DNS messages received by a listener.

use std::sync::Arc;

use dns_lattice_model::Message;

use super::answer::answer;
use crate::engine::Resolver;
use crate::upstream::DEFAULT_EDNS_UDP_PAYLOAD_SIZE;

const MIN_UDP_PAYLOAD_SIZE: u16 = 512;

/// Processes DNS wire messages received by application-provided listeners.
///
/// The caller owns socket I/O, concurrency, timeouts, and shutdown. UDP
/// responses respect the client's EDNS payload limit; stream responses are
/// returned without a length prefix, so the caller supplies framing.
#[derive(Clone)]
pub struct RequestHandler {
    resolver: Arc<Resolver>,
    edns_max: u16,
}

impl RequestHandler {
    /// Creates a handler advertising the default 1232-byte EDNS UDP limit.
    pub fn new(resolver: Arc<Resolver>) -> Self {
        Self {
            resolver,
            edns_max: DEFAULT_EDNS_UDP_PAYLOAD_SIZE,
        }
    }

    /// Sets the advertised UDP payload limit, with a minimum of 512 bytes.
    #[must_use]
    pub fn with_edns_udp_payload_size(mut self, size: u16) -> Self {
        self.edns_max = size.max(MIN_UDP_PAYLOAD_SIZE);
        self
    }

    /// Handles one UDP datagram. Malformed or unencodable messages return
    /// `None` and must be dropped by the listener.
    pub async fn handle_datagram(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let query = Message::decode(payload).ok()?;
        self.answer_datagram(&query).await
    }

    pub(super) async fn answer_datagram(&self, query: &Message) -> Option<Vec<u8>> {
        encode_udp_response(query, &self.resolver, self.edns_max).await
    }

    /// Handles one stream message without its transport-specific framing.
    /// Malformed or unencodable messages return `None`.
    pub async fn handle_stream_message(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let query = Message::decode(payload).ok()?;
        self.answer_message(&query).await.encode().ok()
    }

    pub(super) async fn answer_message(&self, query: &Message) -> Message {
        answer(query, &self.resolver, self.edns_max).await
    }
}

pub(super) async fn encode_udp_response(
    query: &Message,
    resolver: &Resolver,
    edns_max: u16,
) -> Option<Vec<u8>> {
    let mut response = answer(query, resolver, edns_max).await;
    let mut encoded = response.encode().ok()?;
    let limit = udp_response_limit(query, edns_max);
    if encoded.len() > limit {
        let edns = response.edns().ok().flatten();
        response.answers.clear();
        response.authorities.clear();
        response.additionals.clear();
        response.header.truncated = true;
        response.set_edns(edns);
        encoded = response.encode().ok()?;
        if encoded.len() > limit {
            if let Ok(Some(mut edns)) = response.edns() {
                edns.clear_options();
                response.set_edns(Some(edns));
            }
            encoded = response.encode().ok()?;
        }
    }
    // Never send a datagram larger than the negotiated payload limit.
    (encoded.len() <= limit).then_some(encoded)
}

pub(super) fn udp_response_limit(query: &Message, edns_max: u16) -> usize {
    match query.edns() {
        Ok(Some(edns)) => usize::from(
            edns.udp_payload_size()
                .max(MIN_UDP_PAYLOAD_SIZE)
                .min(edns_max),
        ),
        Ok(None) | Err(_) => usize::from(MIN_UDP_PAYLOAD_SIZE),
    }
}

#[cfg(test)]
mod tests;
