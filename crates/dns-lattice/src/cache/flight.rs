//! Connect DNS cache outcomes to the shared query coordinator.

use std::sync::Arc;

use dns_lattice_core::Error;
use dns_lattice_model::Message;

use super::store::CachedAnswer;

pub(crate) type Flights = dns_lattice_async::flight::Flights<Outcome>;
pub(crate) type Follower = dns_lattice_async::flight::Follower<Outcome>;
pub(crate) type Join = dns_lattice_async::flight::Join<Outcome>;
pub(crate) type LeaderGuard = dns_lattice_async::flight::LeaderGuard<Outcome>;
pub(crate) type Wait = dns_lattice_async::flight::Wait<Outcome>;

/// What a finished leader hands to its followers.
pub(crate) enum Outcome {
    /// A cacheable answer, already normalised for the cache.
    Cached(Arc<CachedAnswer>),
    /// An answer that is not cacheable (for example `SERVFAIL`), as received.
    Raw(Box<Message>),
    /// The leader's resolution error.
    Failed(Error),
    /// The refresh failed and the leader answers from this expired entry
    /// (serve-stale); followers do the same.
    Stale(Arc<CachedAnswer>),
}
