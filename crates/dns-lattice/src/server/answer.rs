//! Runtime-independent DNS response and EDNS handling.

use dns_lattice_model::{Edns, Message, Rcode};

use crate::engine::Resolver;

const BADVERS_EXTENDED_RCODE: u8 = 1;

/// Answers one decoded query; every transport (UDP, TCP, DoT, DoH over
/// HTTP/1.1, HTTP/2 and HTTP/3, DoQ) goes through this helper, so EDNS(0)
/// handling is identical everywhere. `edns_max` is the server's maximum
/// EDNS UDP payload size.
///
/// 1. A query whose OPT record is malformed (a non-root owner name, an
///    option that overruns the record data, or more than one OPT record)
///    gets `FORMERR` with one bare OPT record: payload size `edns_max`,
///    version 0, DO clear and no options. RFC 6891 §7 requires the OPT so
///    an EDNS client can tell a format error within EDNS from a server
///    that does not implement EDNS.
/// 2. A well-formed OPT record with a version above 0 gets `BADVERS`
///    (RFC 6891 §6.1.3): header RCODE 0 and an OPT record with extended
///    RCODE 1, version 0, payload size `edns_max`, the query's DO bit and no
///    options.
///
/// Neither of these calls the resolver. Otherwise the resolver answers;
/// its `Err` becomes `SERVFAIL`. Finally the response carries exactly one
/// OPT record when the query had one — the resolver's own (keeping its DO
/// bit, extended RCODE and options) or a fresh one — always advertising
/// `edns_max` with version 0, and none otherwise.
pub(super) async fn answer(query: &Message, resolver: &Resolver, edns_max: u16) -> Message {
    let query_edns = match query.edns() {
        Ok(edns) => edns,
        Err(_) => {
            // RFC 6891 §7: a FORMERR caused by the OPT record must itself
            // carry an OPT record. The query's DO bit is unknown, so it
            // stays clear.
            let mut response = local_response(query, Rcode::FormErr);
            response.set_edns(Some(Edns::new(edns_max)));
            return response;
        }
    };
    if let Some(query_edns) = &query_edns
        && query_edns.version() > 0
    {
        let mut response = local_response(query, Rcode::NoError);
        let mut edns = Edns::new(edns_max);
        edns.set_extended_rcode(BADVERS_EXTENDED_RCODE)
            .set_dnssec_ok(query_edns.dnssec_ok());
        response.set_edns(Some(edns));
        return response;
    }

    let mut response = match resolver.resolve(query).await {
        Ok(answer) => answer,
        Err(_) => local_response(query, Rcode::ServFail),
    };
    let response_edns = query_edns.map(|query_edns| {
        let mut edns = match response.edns() {
            Ok(Some(edns)) => edns,
            Ok(None) | Err(_) => {
                let mut edns = Edns::new(edns_max);
                edns.set_dnssec_ok(query_edns.dnssec_ok());
                edns
            }
        };
        edns.set_udp_payload_size(edns_max).set_version(0);
        edns
    });
    response.set_edns(response_edns);
    response
}

/// Synthesizes a response with `rcode` echoing `query`'s header (with `QR`
/// set) and question section, and no records: used for [`Rcode::ServFail`]
/// whenever [`Resolver::resolve`](crate::engine::Resolver::resolve) returns
/// `Err(_)` for a query that *did* decode successfully, and for the
/// `FORMERR` and `BADVERS` answers [`answer`] gives without the resolver.
pub(super) fn local_response(query: &Message, rcode: Rcode) -> Message {
    let mut header = query.header;
    header.qr = true;
    header.authenticated_data = false;
    header.rcode = rcode;
    Message {
        header,
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}
