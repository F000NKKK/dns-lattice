use std::fmt;

/// The single error type surfaced across the DNS Lattice workspace.
///
/// DNS message and domain-pattern operations return `Result<T, Error>` —
/// never a bare `String`, panic, or ad hoc per-module error type. See
/// `ARCHITECTURE.md`'s cross-cutting concerns for why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The message buffer ended before a length-prefixed field or a
    /// declared record/section could be fully read.
    Truncated {
        /// The number of bytes actually available.
        len: usize,
    },
    /// A DNS name compression pointer is out of bounds, or two pointers
    /// form a loop.
    BadNamePointer {
        /// The byte offset of the offending pointer.
        offset: usize,
    },
    /// A name label's length byte exceeds the 63-byte maximum (RFC 1035
    /// §2.3.4).
    LabelTooLong {
        /// The byte offset of the offending label.
        offset: usize,
    },
    /// An encoded or decoded name exceeds the 255-byte maximum (RFC 1035
    /// §2.3.4).
    NameTooLong,
    /// A name label was empty (two consecutive dots) or contained bytes
    /// not permitted in that position.
    InvalidName,
    /// The header's declared section count does not match the number of
    /// records actually present after parsing, or a message holds more
    /// records of a kind than the protocol permits (for example more than
    /// one EDNS(0) OPT pseudo-record).
    CountMismatch,
    /// A resource record's declared `RDLENGTH` does not match the number
    /// of bytes actually available or consumed for its `RDATA`.
    RDataLengthMismatch {
        /// The declared `RDLENGTH` value.
        declared: u16,
    },
    /// A question or resource record's class value is not a value this
    /// crate recognizes as well-formed.
    InvalidClass(u16),
    /// The RDATA of a record type this crate interprets is structurally
    /// invalid (for example an SVCB parameter list out of key order, a CAA tag
    /// that is not 1 to 15 alphanumeric bytes, or a record whose type does not
    /// match its RDATA variant).
    InvalidRData {
        /// The wire `RTYPE` value of the record.
        rtype: u16,
    },
    /// Encoding a message would exceed the 65535-byte maximum a DNS
    /// message can address.
    MessageTooLong,
    /// A domain pattern's wildcard label (`*`) appeared somewhere other
    /// than the leftmost position.
    WildcardPosition,
    /// No split-DNS rule matched the queried name and no default upstream
    /// group is configured.
    NoRoute,
    /// An upstream backend did not produce a response within its
    /// configured timeout (stage 0.3, `upstream::UpstreamBackend`).
    Timeout,
    /// An upstream backend's transport (socket connect/send/receive)
    /// failed. Carries a human-readable description of the underlying I/O
    /// error; not `PartialEq`-sensitive to that error's exact kind since
    /// `std::io::Error` is not itself comparable (stage 0.3,
    /// `upstream::UpstreamBackend`).
    Transport(String),
    /// A TLS handshake, certificate validation, or hostname verification
    /// failure while establishing or maintaining an encrypted upstream
    /// connection (stage 0.3, DoT `upstream::DotBackend`/DoH
    /// `upstream::DohBackend`). Carries a human-readable description; not
    /// `PartialEq`-sensitive to the underlying TLS library's exact error
    /// type, matching `Transport`'s existing precedent.
    Tls(String),
    /// A response failed DNSSEC validation or is outside the validator's scope.
    Dnssec(String),
    /// A caller-supplied dynamic route-selection hook failed. Carries the
    /// hook's human-readable failure message; resolver integration does not
    /// fall back to static routing, retry an upstream, or cache this error.
    Hook(String),
    /// A Fake IP pool range was empty because its start address was greater
    /// than its end address.
    InvalidFakeIpRange,
    /// A Fake IP pool was built without an IPv4 or IPv6 range.
    FakeIpPoolUnconfigured,
    /// An operation requested an address family not configured on a Fake IP
    /// pool.
    FakeIpFamilyDisabled,
    /// A Fake IP pool mapping lifetime was zero or did not contain a whole
    /// positive number of seconds.
    InvalidFakeIpTtl,
    /// A valid Fake IP TTL could not be represented as either a pool
    /// monotonic-clock expiry instant or a 32-bit DNS record TTL.
    FakeIpTtlOutOfRange,
    /// A caller-provided Fake IP pool snapshot was structurally invalid or
    /// incompatible with its declared pool configuration.
    InvalidFakeIpSnapshot,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated { len } => write!(f, "message truncated: {len} bytes available"),
            Error::BadNamePointer { offset } => {
                write!(f, "invalid name compression pointer at offset {offset}")
            }
            Error::LabelTooLong { offset } => {
                write!(f, "label exceeds 63 bytes at offset {offset}")
            }
            Error::NameTooLong => write!(f, "name exceeds 255 bytes"),
            Error::InvalidName => write!(f, "invalid domain name"),
            Error::CountMismatch => {
                write!(f, "header section count does not match parsed records")
            }
            Error::RDataLengthMismatch { declared } => {
                write!(
                    f,
                    "rdlength {declared} does not match available rdata bytes"
                )
            }
            Error::InvalidClass(class) => write!(f, "invalid class value {class}"),
            Error::InvalidRData { rtype } => {
                write!(f, "invalid rdata for record type {rtype}")
            }
            Error::MessageTooLong => write!(f, "encoded message would exceed 65535 bytes"),
            Error::WildcardPosition => {
                write!(f, "wildcard label may only appear as the leftmost label")
            }
            Error::NoRoute => write!(
                f,
                "no split-dns rule matched and no default upstream group is configured"
            ),
            Error::Timeout => write!(f, "upstream backend timed out"),
            Error::Transport(message) => write!(f, "upstream transport error: {message}"),
            Error::Tls(message) => write!(f, "upstream tls error: {message}"),
            Error::Dnssec(message) => write!(f, "DNSSEC validation error: {message}"),
            Error::Hook(message) => write!(f, "route hook error: {message}"),
            Error::InvalidFakeIpRange => write!(f, "fake ip range start exceeds its end"),
            Error::FakeIpPoolUnconfigured => {
                write!(f, "fake ip pool requires an ipv4 or ipv6 range")
            }
            Error::FakeIpFamilyDisabled => write!(f, "fake ip address family is not configured"),
            Error::InvalidFakeIpTtl => {
                write!(f, "fake ip ttl must be a non-zero whole number of seconds")
            }
            Error::FakeIpTtlOutOfRange => {
                write!(
                    f,
                    "fake ip ttl cannot be represented by the pool clock or dns wire ttl"
                )
            }
            Error::InvalidFakeIpSnapshot => write!(f, "invalid fake ip pool snapshot"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_has_a_stable_non_empty_display_message() {
        let cases = [
            (
                Error::Truncated { len: 3 },
                "message truncated: 3 bytes available",
            ),
            (
                Error::BadNamePointer { offset: 12 },
                "invalid name compression pointer at offset 12",
            ),
            (
                Error::LabelTooLong { offset: 5 },
                "label exceeds 63 bytes at offset 5",
            ),
            (Error::NameTooLong, "name exceeds 255 bytes"),
            (Error::InvalidName, "invalid domain name"),
            (
                Error::CountMismatch,
                "header section count does not match parsed records",
            ),
            (
                Error::RDataLengthMismatch { declared: 200 },
                "rdlength 200 does not match available rdata bytes",
            ),
            (Error::InvalidClass(9999), "invalid class value 9999"),
            (
                Error::InvalidRData { rtype: 257 },
                "invalid rdata for record type 257",
            ),
            (
                Error::MessageTooLong,
                "encoded message would exceed 65535 bytes",
            ),
            (
                Error::WildcardPosition,
                "wildcard label may only appear as the leftmost label",
            ),
            (
                Error::NoRoute,
                "no split-dns rule matched and no default upstream group is configured",
            ),
            (Error::Timeout, "upstream backend timed out"),
            (
                Error::Transport("connection refused".to_string()),
                "upstream transport error: connection refused",
            ),
            (
                Error::Tls("certificate expired".to_string()),
                "upstream tls error: certificate expired",
            ),
            (
                Error::Hook("policy service unavailable".to_string()),
                "route hook error: policy service unavailable",
            ),
            (
                Error::InvalidFakeIpRange,
                "fake ip range start exceeds its end",
            ),
            (
                Error::FakeIpPoolUnconfigured,
                "fake ip pool requires an ipv4 or ipv6 range",
            ),
            (
                Error::FakeIpFamilyDisabled,
                "fake ip address family is not configured",
            ),
            (
                Error::InvalidFakeIpTtl,
                "fake ip ttl must be a non-zero whole number of seconds",
            ),
            (
                Error::FakeIpTtlOutOfRange,
                "fake ip ttl cannot be represented by the pool clock or dns wire ttl",
            ),
            (
                Error::InvalidFakeIpSnapshot,
                "invalid fake ip pool snapshot",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn error_implements_std_error() {
        fn assert_std_error<E: std::error::Error>(_: &E) {}
        assert_std_error(&Error::NameTooLong);
    }
}
