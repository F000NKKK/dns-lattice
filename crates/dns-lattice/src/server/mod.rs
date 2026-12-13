//! Inbound DNS request handling and optional network listeners.
//!
//! [`RequestHandler`] handles wire-format DNS messages without requiring an
//! executor or network implementation. Applications can use it with their
//! own UDP, TCP, or encrypted listeners; `async-io` supplies UDP/TCP socket
//! implementations. The existing high-level network listeners are
//! available with the temporary `tokio-runtime` feature.

mod answer;
mod datagram_loop;
mod handler;
mod listener;
mod stream_loop;
pub use handler::RequestHandler;
pub use listener::{DatagramListener, StreamListener};

#[cfg(feature = "async-io")]
mod async_io;
#[cfg(feature = "async-io")]
pub use async_io::{AsyncIoDatagramListener, AsyncIoStreamListener};

#[cfg(feature = "lattice-transport")]
mod lattice_transport;
#[cfg(feature = "lattice-transport")]
mod transport_stream;
#[cfg(feature = "lattice-tls")]
pub use transport_stream::TlsListenerTimeouts;
#[cfg(feature = "lattice-transport")]
pub use lattice_transport::TransportDatagramListener;

#[cfg(feature = "tls-stream")]
mod tls;
#[cfg(feature = "tls-stream")]
pub use tls::{RawStreamListener, TlsAcceptor};

#[cfg(feature = "tokio-runtime")]
mod legacy;
#[cfg(feature = "doh")]
pub use legacy::DohListenerConfig;
#[cfg(feature = "tokio-runtime")]
pub use legacy::{Server, ServerBuilder};
