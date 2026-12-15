//! Programmable Rust DNS control plane for the Lattice networking stack:
//! split DNS, Fake IP, address pools, and dynamic routing hooks.
//!
//! # Quick start
//!
//! Enable `lattice-transport` and your platform feature (`linux`,
//! `windows` or `macos`) for native UDP with TCP fallback. The application
//! explicitly owns its Async Lattice runtime and Transport Lattice provider.
//!
//! ```no_run
//! # #[cfg(all(feature = "lattice-transport", any(all(target_os = "linux", feature = "linux"), all(target_os = "windows", feature = "windows"), all(target_os = "macos", feature = "macos"), all(feature = "native-transport", any(target_os = "linux", target_os = "windows", target_os = "macos")))))]
//! # fn example() -> std::result::Result<(), Box<dyn std::error::Error>> {
//! use std::{sync::Arc, time::Duration};
//! use async_lattice::native::Runtime;
//! use transport_lattice::NativeProvider;
//! use dns_lattice::{
//!     engine::Resolver,
//!     model::{SplitDnsPolicy, UpstreamGroupId},
//!     upstream::{DatagramBackend, PoolConfig, UdpBackendConfig},
//! };
//!
//! let runtime = Runtime::new()?;
//! let clock = Arc::new(runtime.handle());
//! let provider = NativeProvider::new(clock.reactor().clone());
//! let group = UpstreamGroupId::new("default");
//! let backend = DatagramBackend::with_transport(
//!     UdpBackendConfig {
//!         server: "1.1.1.1:53".parse()?,
//!         timeout: Duration::from_secs(5),
//!         bind_addr: None,
//!     },
//!     PoolConfig::new(),
//!     provider,
//!     clock.clone(),
//! )?;
//! let resolver = Resolver::builder(SplitDnsPolicy::builder().default_group(group.clone()).build())
//!     .executor(clock)
//!     .backend(group, backend)
//!     .build();
//! // Drive resolver queries with runtime.block_on_until(...).
//! # let _ = (runtime, resolver);
//! # Ok(())
//! # }
//! ```
//!
//! # Fake IP
//!
//! [`fakeip::FakeIpPool`] and [`fakeip::FakeIpPolicy`] are opt-in through
//! [`engine::ResolverBuilder::fake_ip`]. Matching IN A/AAAA and canonical,
//! in-range IN PTR questions receive local synthetic answers that bypass the
//! ordinary cache and upstreams. The emitted DNS TTL never exceeds the
//! mapping's remaining lifetime; pools remain caller-owned and have no
//! durable persistence built in.
//!
//! [`engine::ResolverBuilder::fake_ip_https_svcb_nodata`] is an independent,
//! default-off opt-in that suppresses address-hint leakage: when enabled, a
//! policy-matched IN HTTPS (or SVCB) question is answered locally with an
//! empty NOERROR (NODATA) before the route hook, cache, and any upstream, so
//! real `ipv4hint`/`ipv6hint` values never bypass the Fake IP mapping. When
//! it is off (the default), or the name does not match or the class is not
//! IN, those questions resolve normally.
//!
//! # Dynamic routing hooks
//!
//! [`hooks::RouteHook`] is an opt-in, selection-only extension point for an
//! ordinary query. The resolver first obtains the static split-DNS candidate,
//! then invokes one configured hook, validates the resulting group, looks in
//! that group's cache scope, and finally tries that group's upstreams in
//! order. A local Fake IP answer is terminal before this sequence.
//!
//! This in-process example installs a hook and an in-process backend; it
//! opens no socket. Add `async-trait` to an application's dependencies when
//! implementing [`hooks::RouteHook`].
//!
//! ```no_run
//! use async_trait::async_trait;
//! use dns_lattice::{
//!     core::Result,
//!     engine::Resolver,
//!     hooks::{RouteDecision, RouteHook, RouteHookError, RouteRequest},
//!     model::{Message, SplitDnsPolicy, UpstreamGroupId},
//!     upstream::UpstreamBackend,
//! };
//!
//! struct PreferFiltered;
//!
//! #[async_trait]
//! impl RouteHook for PreferFiltered {
//!     async fn select(
//!         &self,
//!         request: RouteRequest<'_>,
//!     ) -> std::result::Result<RouteDecision, RouteHookError> {
//!         let _question = request.question();
//!         let _static_candidate = request.static_group();
//!         Ok(RouteDecision::Use(UpstreamGroupId::new("filtered")))
//!     }
//! }
//!
//! struct InProcessBackend;
//!
//! #[async_trait]
//! impl UpstreamBackend for InProcessBackend {
//!     async fn resolve(&self, query: &Message) -> Result<Message> {
//!         Ok(query.clone())
//!     }
//! }
//!
//! let resolver = Resolver::builder(SplitDnsPolicy::builder().build())
//!     .backend(UpstreamGroupId::new("filtered"), InProcessBackend)
//!     .route_hook(PreferFiltered)
//!     .build();
//! # let _ = resolver;
//! ```
//!
//! A hook error, an unknown selected group, or an empty selected group is a
//! resolver error: it never falls back to static routing, touches the cache,
//! or calls an upstream. Cache entries are scoped by the validated effective
//! group, so equal DNS questions selected to different groups cannot share an
//! answer. The hook implementation owns timeout, retry, and cancellation
//! cleanup; dropping [`engine::Resolver::resolve`] drops its in-flight hook
//! future. A hook must not re-enter the same resolver directly or indirectly.
//! Hooks receive neither resolver/backend handles nor client metadata, and
//! DNS Lattice gives them no OS or networking side-effect capability; a host
//! application composes such work outside this crate.
//!
//! # Transport features
//!
//! No runtime or crypto provider is selected by default. UDP and TCP are
//! available through `lattice-transport`. The legacy default-off `dot`,
//! `doh`, and `doq` features respectively add DNS-over-TLS,
//! DNS-over-HTTPS (including HTTP/3 over QUIC), and DNS-over-QUIC. `doh`
//! therefore includes HTTP/3/QUIC dependencies; `doq` remains an independent
//! feature for DNS-over-QUIC without the HTTP stack.
//!
//! # Canonical module imports
//!
//! ```
//! use dns_lattice::model::{DomainPattern, Name, SplitDnsPolicy, UpstreamGroupId};
//!
//! let policy = SplitDnsPolicy::builder()
//!     .rule(
//!         DomainPattern::suffix(Name::from_ascii("corp.internal").unwrap()),
//!         UpstreamGroupId::new("corp"),
//!     )
//!     .build();
//!
//! let name = Name::from_ascii("host.corp.internal").unwrap();
//! assert_eq!(policy.resolve_group(&name), Some(&UpstreamGroupId::new("corp")));
//! ```
//!
//! # Facade design
//!
//! The canonical imports are domain-scoped: [`model`] for message, matcher,
//! and policy types; [`engine`] for query orchestration; [`cache`] for the
//! bounded answer-cache configuration; [`upstream`] for
//! outbound transports; `server` for inbound listeners; and [`fakeip`] for
//! synthetic-address pools, policies, and snapshots. `Error` and `Result` are
//! shared across those domains. [`engine::ResolverBuilder::fake_ip`] explicitly
//! connects a pool and policy to local Fake IP DNS synthesis.
//!
//! There are no flat root aliases. Use the domain-scoped module paths above,
//! which make ownership and responsibility explicit.
//!
//! Each legacy root import is intentionally rejected. These compile-fail
//! examples are checked in every supported feature documentation build; the
//! encrypted transport checks therefore also run with all transport features.
//!
//! ```compile_fail
//! use dns_lattice::Error;
//! ```
//! ```compile_fail
//! use dns_lattice::Result;
//! ```
//! ```compile_fail
//! use dns_lattice::Name;
//! ```
//! ```compile_fail
//! use dns_lattice::Class;
//! ```
//! ```compile_fail
//! use dns_lattice::Message;
//! ```
//! ```compile_fail
//! use dns_lattice::Header;
//! ```
//! ```compile_fail
//! use dns_lattice::Question;
//! ```
//! ```compile_fail
//! use dns_lattice::RData;
//! ```
//! ```compile_fail
//! use dns_lattice::ResourceRecord;
//! ```
//! ```compile_fail
//! use dns_lattice::RecordType;
//! ```
//! ```compile_fail
//! use dns_lattice::Rcode;
//! ```
//! ```compile_fail
//! use dns_lattice::Opcode;
//! ```
//! ```compile_fail
//! use dns_lattice::DomainMatcher;
//! ```
//! ```compile_fail
//! use dns_lattice::DomainPattern;
//! ```
//! ```compile_fail
//! use dns_lattice::SplitDnsPolicy;
//! ```
//! ```compile_fail
//! use dns_lattice::SplitDnsPolicyBuilder;
//! ```
//! ```compile_fail
//! use dns_lattice::UpstreamGroupId;
//! ```
//! ```compile_fail
//! use dns_lattice::Resolver;
//! ```
//! ```compile_fail
//! use dns_lattice::ResolverBuilder;
//! ```
//! ```compile_fail
//! use dns_lattice::FakeIpPool;
//! ```
//! ```compile_fail
//! use dns_lattice::FakeIpPoolBuilder;
//! ```
//! ```compile_fail
//! use dns_lattice::FakeIpPoolSnapshot;
//! ```
//! ```compile_fail
//! use dns_lattice::FakeIpPolicy;
//! ```
//! ```compile_fail
//! use dns_lattice::FakeIpPolicyBuilder;
//! ```
//! ```compile_fail
//! use dns_lattice::FakeIpMappingSnapshot;
//! ```
//! ```compile_fail
//! use dns_lattice::Server;
//! ```
//! ```compile_fail
//! use dns_lattice::ServerBuilder;
//! ```
//! ```compile_fail
//! use dns_lattice::UpstreamBackend;
//! ```
//! ```compile_fail
//! use dns_lattice::UdpBackend;
//! ```
//! ```compile_fail
//! use dns_lattice::UdpBackendConfig;
//! ```
//! ```compile_fail
//! use dns_lattice::TcpBackend;
//! ```
//! ```compile_fail
//! use dns_lattice::TcpBackendConfig;
//! ```
//! ```compile_fail
//! use dns_lattice::DotBackend;
//! ```
//! ```compile_fail
//! use dns_lattice::DotBackendConfig;
//! ```
//! ```compile_fail
//! use dns_lattice::DohBackend;
//! ```
//! ```compile_fail
//! use dns_lattice::DohBackendConfig;
//! ```
//! ```compile_fail
//! use dns_lattice::DohMethod;
//! ```
//! ```compile_fail
//! use dns_lattice::Doh3Backend;
//! ```
//! ```compile_fail
//! use dns_lattice::Doh3BackendConfig;
//! ```
//! ```compile_fail
//! use dns_lattice::DohListenerConfig;
//! ```
//! ```compile_fail
//! use dns_lattice::DoqBackend;
//! ```
//! ```compile_fail
//! use dns_lattice::DoqBackendConfig;
//! ```

#![warn(missing_docs)]

pub mod cache;
#[cfg(feature = "lattice-doq")]
mod doq;
pub mod engine;
/// Executor-neutral background task and timer interfaces.
pub mod executor;
pub mod fakeip;
/// Shared error and result types.
///
/// This is the canonical facade path for [`dns_lattice_core::Error`] and
/// [`dns_lattice_core::Result`], supplied by `dns-lattice-core`.
pub mod core {
    pub use dns_lattice_core::{Error, Result};
}
/// Caller-supplied dynamic upstream-group selection types.
///
/// This is the canonical facade path for [`hooks::RouteHook`] and its
/// request, decision, and error types. Route hooks are intentionally not
/// re-exported from the crate root.
pub mod hooks;
/// Optional, non-authoritative resolver event sink.
pub mod observability;
/// DNS message, domain-matching, and split-DNS policy types.
///
/// This is the canonical facade path for types supplied by
/// `dns-lattice-model`; for example, import [`dns_lattice_model::Name`] as
/// `dns_lattice::model::Name`.
pub mod model {
    pub use dns_lattice_model::dnssec;
    pub use dns_lattice_model::{
        CaaRdata, Class, DomainMatcher, DomainPattern, Edns, EdnsOption, Header, Message,
        MessageRef, Name, NameRef, Opcode, Question, QuestionRef, RData, Rcode, RecordRef,
        RecordType, ResourceRecord, SplitDnsPolicy, SplitDnsPolicyBuilder, SvcParam, SvcbRdata,
        TlsaRdata, UpstreamGroupId,
    };
}
pub mod server;
pub mod upstream;

#[cfg(all(
    any(feature = "dot", feature = "doh", feature = "doq"),
    not(any(feature = "tls-aws-lc", feature = "tls-ring"))
))]
compile_error!("TLS transports require either the tls-aws-lc or tls-ring feature");

#[cfg(any(feature = "dot", feature = "doh", feature = "doq"))]
fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "tls-aws-lc")]
    {
        std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }
    #[cfg(all(not(feature = "tls-aws-lc"), feature = "tls-ring"))]
    {
        std::sync::Arc::new(rustls::crypto::ring::default_provider())
    }
    #[cfg(not(any(feature = "tls-aws-lc", feature = "tls-ring")))]
    {
        unreachable!("a TLS provider feature is required")
    }
}

#[cfg(all(test, feature = "tokio-runtime"))]
mod facade_path_tests {
    use super::{cache, core, engine, fakeip, hooks, model, observability, server, upstream};

    #[test]
    fn canonical_module_paths_expose_the_public_surface() {
        let _: fn() -> cache::CacheConfig = cache::CacheConfig::new;
        let _: fn() -> cache::CacheConfig = cache::CacheConfig::disabled;
        let _: fn(engine::ResolverBuilder, cache::CacheConfig) -> engine::ResolverBuilder =
            engine::ResolverBuilder::cache;
        let _: fn(cache::CacheConfig, bool) -> cache::CacheConfig = cache::CacheConfig::coalesce;
        let _: Option<cache::CacheStats> = None;
        let _: fn() -> cache::Prefetch = cache::Prefetch::new;
        let _: fn(cache::Prefetch, u8) -> cache::Prefetch = cache::Prefetch::threshold_percent;
        let _: fn(cache::Prefetch, u32) -> cache::Prefetch = cache::Prefetch::min_hits;
        let _: fn(cache::CacheConfig, Option<cache::Prefetch>) -> cache::CacheConfig =
            cache::CacheConfig::prefetch;
        let _: fn(&cache::CacheStats) -> u64 = cache::CacheStats::refreshes;
        let _: fn() -> cache::ServeStale = cache::ServeStale::new;
        let _: fn(cache::ServeStale, std::time::Duration) -> cache::ServeStale =
            cache::ServeStale::max_stale;
        let _: fn(cache::ServeStale, std::time::Duration) -> cache::ServeStale =
            cache::ServeStale::reply_ttl;
        let _: fn(cache::ServeStale, std::time::Duration) -> cache::ServeStale =
            cache::ServeStale::failure_recheck;
        let _: fn(cache::ServeStale, Option<std::time::Duration>) -> cache::ServeStale =
            cache::ServeStale::client_timeout;
        let _: fn(cache::CacheConfig, Option<cache::ServeStale>) -> cache::CacheConfig =
            cache::CacheConfig::serve_stale;
        let _: fn() -> cache::FailureCache = cache::FailureCache::new;
        let _: fn(cache::FailureCache, std::time::Duration) -> cache::FailureCache =
            cache::FailureCache::initial;
        let _: fn(cache::FailureCache, std::time::Duration) -> cache::FailureCache =
            cache::FailureCache::max;
        let _: fn(cache::CacheConfig, Option<cache::FailureCache>) -> cache::CacheConfig =
            cache::CacheConfig::failure_cache;
        let _: fn(&cache::CacheStats) -> u64 = cache::CacheStats::stale_hits;
        let _: fn(&cache::CacheStats) -> u64 = cache::CacheStats::failure_hits;
        let _: fn(&engine::Resolver) -> usize = engine::Resolver::clear_cache;
        let _: fn(&engine::Resolver, &model::Name, Option<model::RecordType>) -> usize =
            engine::Resolver::purge;
        let _: fn(&engine::Resolver, &model::Name) -> usize = engine::Resolver::purge_subtree;
        let _: fn(&engine::Resolver) -> cache::CacheStats = engine::Resolver::cache_stats;
        let _: Option<observability::CacheEvent> = None;
        let _: Option<observability::PoolEvent> = None;
        let _: Option<observability::PoolCloseReason> = None;
        let _: fn(
            upstream::PoolConfig,
            std::sync::Arc<dyn observability::ObservabilitySink>,
        ) -> upstream::PoolConfig = upstream::PoolConfig::observability_sink;
        let _: Option<&dyn observability::ObservabilitySink> = None;
        let _: model::Name = model::Name::root();
        let _: Option<model::DomainMatcher<()>> = Some(model::DomainMatcher::new());
        let _: fn(model::Name) -> model::DomainPattern = model::DomainPattern::suffix;
        let _: fn(model::SplitDnsPolicy) -> engine::ResolverBuilder = engine::Resolver::builder;
        let _: model::Edns = model::Edns::new(1232);
        let _: fn(u16, Vec<u8>) -> core::Result<model::EdnsOption> = model::EdnsOption::new;
        let _: fn(&model::Message) -> core::Result<Option<model::Edns>> = model::Message::edns;
        let _: fn(&mut model::Message, Option<model::Edns>) = model::Message::set_edns;

        let _: Option<hooks::RouteDecision> = Some(hooks::RouteDecision::Abstain);
        let _: Option<&dyn hooks::RouteHook> = None;
        let _: Option<fakeip::FakeIpPool> = None;
        let _: Option<server::Server> = None;
        let _: Option<upstream::UdpBackend> = None;
        let _: fn() -> upstream::PoolConfig = upstream::PoolConfig::new;
        let _: fn() -> upstream::PoolConfig = upstream::PoolConfig::disabled;
        let _: fn(&upstream::PoolConfig) -> bool = upstream::PoolConfig::is_enabled;
        let _: Option<upstream::PoolStats> = None;
        let _: fn(&upstream::PoolStats) -> u64 = upstream::PoolStats::connections_open;
        let _: Option<core::Error> = None;
        let _: Option<core::Result<()>> = None;
    }
}

#[cfg(test)]
mod test_runtime;
