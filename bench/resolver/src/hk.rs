//! The hickory contestant.
//!
//! One `TokioResolver` with a single name server, queried through
//! `Resolver::lookup`. Fairness settings, matching [`crate::dl`]:
//!
//! - **one resolver attempt**: [`ONE_ATTEMPT`]. Hickory's `attempts`
//!   counts resolver retries. Its UDP transport can still retransmit; the
//!   short-timeout regression expires before the transport retry floor;
//! - `timeout` equal to the dns-lattice per-query timeout (default 2 s);
//! - `edns0` with a 1232-byte payload;
//! - `max_active_requests = 256` for multiplexed TCP/TLS, not UDP.
//!   Hickory's separate bounded request and
//!   write queues can still report `busy` or `channel-full` during a burst;
//!   both are counted, not retried;
//! - `num_concurrent_reqs = 1`, `try_tcp_on_error = false`,
//!   `case_randomization = false`, the hosts file disabled, and no system
//!   configuration is read;
//! - the TLS configuration from [`crate::fixture::client_config`], handed
//!   over unchanged (hickory fills in ALPN per protocol when it is empty);
//! - the default 8,192-entry answer cache.
//!
//! hickory pools and multiplexes its connections, as dns-lattice now does on
//! TCP, DoT and DoH over HTTP/2; dns-lattice still opens a connection per
//! query on DoH3 and DoQ. The responder's connection counters show it.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
    ServerOrderingStrategy,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};

use crate::Proto;
use crate::dl::Connect;
use crate::fixture::{self, SERVER_NAME};
use crate::loadgen::{Contestant, Outcome};
use crate::wire::{self, Mix};

/// The number of Hickory resolver retries after the first attempt.
/// UDP transport retransmissions are separate.
pub const ONE_ATTEMPT: usize = 0;
/// In-flight requests allowed by Hickory's TCP/TLS multiplexer.
pub const MAX_ACTIVE_REQUESTS: usize = 256;

/// A query prepared once per name.
pub struct Prepared {
    name: Name,
    rtype: RecordType,
    mix: Mix,
}

/// A hickory `TokioResolver` with one name server.
pub struct HkContestant {
    resolver: TokioResolver,
}

/// The resolver options both sides of the comparison use.
pub fn options(timeout: std::time::Duration) -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    opts.attempts = ONE_ATTEMPT;
    opts.timeout = timeout;
    opts.edns0 = true;
    opts.edns_payload_len = wire::EDNS_PAYLOAD;
    opts.num_concurrent_reqs = 1;
    opts.max_active_requests = MAX_ACTIVE_REQUESTS;
    opts.try_tcp_on_error = false;
    opts.case_randomization = false;
    opts.server_ordering_strategy = ServerOrderingStrategy::UserProvidedOrder;
    opts.use_hosts_file = ResolveHosts::Never;
    opts
}

impl HkContestant {
    /// Builds the contestant for `connect`.
    ///
    /// # Errors
    ///
    /// Returns a message if the TLS configuration or the resolver is
    /// invalid.
    pub fn new(connect: &Connect) -> Result<Self, String> {
        Self::with_options(connect, |_| {})
    }

    /// Like [`new`](Self::new), after `tweak` has adjusted the options; the
    /// tests use it to compare `attempts` and `max_active_requests`.
    ///
    /// # Errors
    ///
    /// Returns a message if the TLS configuration or the resolver is
    /// invalid.
    pub fn with_options(
        connect: &Connect,
        tweak: impl FnOnce(&mut ResolverOpts),
    ) -> Result<Self, String> {
        let name: Arc<str> = Arc::from(SERVER_NAME);
        let mut connection = match connect.proto {
            Proto::Udp => ConnectionConfig::udp(),
            Proto::Tcp => ConnectionConfig::tcp(),
            Proto::Dot => ConnectionConfig::tls(name),
            Proto::Doh2 => ConnectionConfig::https(name, None),
            Proto::Doh3 => ConnectionConfig::h3(name, None),
            Proto::Doq => ConnectionConfig::quic(name),
        };
        connection.port = connect.port;
        let mut connections = vec![connection];
        if connect.proto == Proto::Udp {
            let mut fallback = ConnectionConfig::tcp();
            fallback.port = connect.port;
            connections.push(fallback);
        }
        let server = NameServerConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), true, connections);
        let tls = fixture::client_config(&connect.ca_der).map_err(|e| e.to_string())?;
        let mut opts = options(connect.timeout);
        tweak(&mut opts);
        let resolver = TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(vec![server]),
            TokioRuntimeProvider::default(),
        )
        .with_options(opts)
        .with_tls_config(tls)
        .build()
        .map_err(|e| format!("hickory resolver: {e}"))?;
        Ok(Self { resolver })
    }

    /// The underlying resolver.
    pub fn resolver(&self) -> &TokioResolver {
        &self.resolver
    }
}

impl Contestant for HkContestant {
    type Prepared = Prepared;

    fn prepare(&self, fqdn: &str, mix: Mix) -> Prepared {
        Prepared {
            name: Name::from_ascii(fqdn).expect("harness names are valid"),
            rtype: match mix {
                Mix::A | Mix::Nx => RecordType::A,
                Mix::Aaaa => RecordType::AAAA,
                Mix::Txt => RecordType::TXT,
            },
            mix,
        }
    }

    async fn query(&self, prepared: &Prepared) -> Outcome {
        match self
            .resolver
            .lookup(prepared.name.clone(), prepared.rtype)
            .await
        {
            Ok(lookup) => {
                let [one] = lookup.answers() else {
                    return Outcome::Mismatch;
                };
                if one.name != prepared.name || one.dns_class != DNSClass::IN {
                    return Outcome::Mismatch;
                }
                let matches = match (prepared.mix, &one.data) {
                    (Mix::A, RData::A(addr)) => addr.0.octets() == wire::A_ADDR,
                    (Mix::Aaaa, RData::AAAA(addr)) => addr.0.octets() == wire::AAAA_ADDR,
                    (Mix::Txt, RData::TXT(txt)) => {
                        wire::matches_txt(txt.txt_data.iter().map(AsRef::as_ref))
                    }
                    _ => false,
                };
                if matches {
                    Outcome::Ok
                } else {
                    Outcome::Mismatch
                }
            }
            Err(err) if err.is_nx_domain() => {
                if prepared.mix == Mix::Nx {
                    Outcome::Ok
                } else {
                    Outcome::Mismatch
                }
            }
            Err(NetError::Timeout) => Outcome::Timeout,
            Err(NetError::Busy) => Outcome::Error("busy"),
            Err(NetError::NoConnections) => Outcome::Error("no-connections"),
            Err(NetError::Msg(msg)) if msg.contains("channel is full") => {
                Outcome::Error("channel-full")
            }
            Err(_) => Outcome::Error("other"),
        }
    }
}
