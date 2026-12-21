//! Shared HTTP Lattice request and reply policy for RFC 8484.

use std::{
    io,
    time::{Duration, Instant},
};

use dns_lattice_core::{Error, Result};
use http_lattice::model::{Method, Request, RequestTarget, Response};

use super::{DohMethod, DohResponse, MAX_DNS_MESSAGE};

pub(super) fn validate_endpoint(authority: &str, target: &str) -> Result<()> {
    RequestTarget::new(target).map_err(transport)?;
    if !http_lattice::model::semantics::valid_authority(authority.as_bytes()) {
        return Err(Error::Transport("invalid DoH authority".into()));
    }
    Ok(())
}

pub(super) fn transport(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::TimedOut {
        Error::Timeout
    } else {
        Error::Transport(error.to_string())
    }
}

pub(super) fn request(
    method: DohMethod,
    authority: &str,
    target: &str,
    query: Vec<u8>,
    now: Instant,
    timeout: Duration,
) -> Result<(Request, Instant)> {
    let deadline = now
        .checked_add(timeout)
        .ok_or_else(|| Error::Transport("DoH deadline exceeds clock range".into()))?;
    if timeout.is_zero() {
        return Err(Error::Timeout);
    }
    if query.len() > MAX_DNS_MESSAGE {
        return Err(Error::MessageTooLong);
    }
    let (verb, target, body) = match method {
        DohMethod::Post => ("POST", target.to_owned(), query),
        DohMethod::Get => {
            let path = target.split_once('?').map_or(target, |(path, _)| path);
            let mut target = String::with_capacity(path.len() + 5 + query.len().div_ceil(3) * 4);
            target.push_str(path);
            target.push_str("?dns=");
            append_base64url(&query, &mut target);
            ("GET", target, Vec::new())
        }
    };
    let mut request = Request::new(
        Method::new(verb).map_err(transport)?,
        RequestTarget::new(target).map_err(transport)?,
        body,
    );
    request
        .headers
        .insert("host", authority.as_bytes())
        .map_err(transport)?;
    if method == DohMethod::Post {
        request
            .headers
            .insert("content-type", b"application/dns-message".as_slice())
            .map_err(transport)?;
    }
    request
        .headers
        .insert("accept", b"application/dns-message".as_slice())
        .map_err(transport)?;
    request
        .headers
        .insert("accept-encoding", b"identity".as_slice())
        .map_err(transport)?;
    Ok((request, deadline))
}

pub(super) fn response(response: Response) -> Result<DohResponse> {
    let mut types = response.headers.values("content-type");
    let content_type = types
        .next()
        .map(|value| std::str::from_utf8(value).map(str::to_owned))
        .transpose()
        .map_err(|_| Error::Transport("invalid DoH Content-Type".into()))?;
    if types.next().is_some()
        || response
            .headers
            .values("content-encoding")
            .any(|value| !value.eq_ignore_ascii_case(b"identity"))
    {
        return Err(Error::Transport("ambiguous or encoded DoH response".into()));
    }
    Ok(DohResponse {
        status: response.status.as_u16(),
        content_type,
        body: response.body,
    })
}

/// RFC 4648 URL-safe alphabet, with no trailing padding (RFC 8484).
fn append_base64url(query: &[u8], target: &mut String) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for chunk in query.chunks(3) {
        let bits = u32::from(chunk[0]) << 16
            | u32::from(chunk.get(1).copied().unwrap_or(0)) << 8
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            target.push(char::from(ALPHABET[((bits >> shift) & 63) as usize]));
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn encodes_url_safe_base64_without_padding() {
        for (input, expected) in [
            (b"".as_slice(), ""),
            (b"f".as_slice(), "Zg"),
            (b"fo".as_slice(), "Zm8"),
            (b"foo".as_slice(), "Zm9v"),
            (&[0xfb, 0xff], "-_8"),
            (&[0xff, 0xff, 0xff], "____"),
        ] {
            let mut actual = String::from("/dns-query?dns=");
            super::append_base64url(input, &mut actual);
            assert_eq!(actual, format!("/dns-query?dns={expected}"));
        }
    }
}
