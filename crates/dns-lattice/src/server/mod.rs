//! Inbound DNS request handling and optional network listeners.
//!
//! [`RequestHandler`] handles wire-format DNS messages without requiring an
//! executor or network implementation. Applications can use it with their
//! own UDP, TCP, or encrypted listeners, or the shared Transport Lattice
//! implementations. The previous high-level network listeners are
//! available with the temporary `tokio-runtime` feature.

mod answer;
mod datagram_loop;
mod handler;
#[cfg(feature = "lattice-doq")]
mod lattice_doq;
mod listener;
mod stream_loop;
pub use handler::RequestHandler;
pub use listener::{DatagramListener, StreamListener};

#[cfg(feature = "lattice-transport")]
mod lattice_transport;
#[cfg(feature = "lattice-transport")]
mod transport_stream;
#[cfg(feature = "lattice-transport")]
pub use lattice_transport::TransportDatagramListener;
#[cfg(feature = "lattice-tls")]
pub use transport_stream::TlsListenerTimeouts;

#[cfg(all(
    test,
    feature = "native-transport",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
mod native_tests;

#[cfg(feature = "tokio-runtime")]
mod legacy;
#[cfg(feature = "doh")]
pub use legacy::DohListenerConfig;
#[cfg(feature = "tokio-runtime")]
pub use legacy::{Server, ServerBuilder};

#[cfg(feature = "lattice-http")]
mod lattice_http;
#[cfg(feature = "lattice-http")]
pub use lattice_http::{DohHttp1Config, NativeDohListenerSettings};
