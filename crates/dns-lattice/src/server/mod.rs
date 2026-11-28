//! Inbound DNS request handling and optional network listeners.
//!
//! [`RequestHandler`] handles wire-format DNS messages without requiring an
//! executor or network implementation. Applications can use it with their
//! own UDP, TCP, or encrypted listeners. The existing network listeners are
//! available with the temporary `tokio-runtime` feature.

mod answer;
mod handler;
pub use handler::RequestHandler;

#[cfg(feature = "tokio-runtime")]
mod legacy;
#[cfg(feature = "tokio-runtime")]
pub use legacy::{DohListenerConfig, Server, ServerBuilder};
