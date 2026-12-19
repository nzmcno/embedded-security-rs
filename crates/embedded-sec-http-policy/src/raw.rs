//! Raw HTTP/1.x response head analysis via `httparse` (feature `httparse`).
//!
//! API used (verified against `httparse` 1.10.1 source, `src/lib.rs`):
//! `EMPTY_HEADER`, `Response::new(&mut [Header])`,
//! `Response::parse(&[u8]) -> Result<Status<usize>, Error>`, and the public
//! fields `Response::code` / `Response::headers` (`headers` is shrunk to the
//! parsed headers on `Status::Complete`).

use crate::analyze::{evaluate_headers, HeaderSummary};
use crate::finding::Findings;
use crate::policy::{HttpPolicy, ResponseContext};
use crate::Error;

/// Number of header lines the stack parse buffer holds. Each
/// `httparse::Header` is two fat pointers (≈ 32 bytes on 64-bit hosts,
/// ≈ 16 bytes on 32-bit targets; estimate).
pub const MAX_RAW_HEADERS: usize = 64;

/// Result of [`evaluate_response_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ResponseSummary {
    /// Status code from the status line.
    pub status: Option<u16>,
    /// Header analysis summary.
    pub headers: HeaderSummary,
}

fn map_error(e: httparse::Error) -> Error {
    match e {
        httparse::Error::HeaderName => Error::InvalidHeaderName,
        httparse::Error::HeaderValue => Error::InvalidHeaderValue,
        httparse::Error::NewLine => Error::InvalidNewLine,
        httparse::Error::Status => Error::InvalidStatus,
        httparse::Error::Token => Error::InvalidToken,
        httparse::Error::TooManyHeaders => Error::TooManyHeaders,
        httparse::Error::Version => Error::InvalidVersion,
    }
}

/// Parses a raw HTTP/1.x response head (status line + headers + blank line;
/// a body may follow and is ignored) and analyses its headers.
///
/// # Errors
///
/// [`Error::Incomplete`] if the head is not complete, or the mapped
/// `httparse` error. No findings are appended on error.
pub fn evaluate_response_bytes<const N: usize>(
    raw: &[u8],
    ctx: &ResponseContext<'_>,
    policy: &HttpPolicy,
    out: &mut Findings<N>,
) -> Result<ResponseSummary, Error> {
    let mut storage = [httparse::EMPTY_HEADER; MAX_RAW_HEADERS];
    let mut response = httparse::Response::new(&mut storage);
    match response.parse(raw) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err(Error::Incomplete),
        Err(e) => return Err(map_error(e)),
    }
    let status = response.code;
    let headers = evaluate_headers(
        response.headers.iter().map(|h| (h.name.as_bytes(), h.value)),
        ctx,
        policy,
        out,
    );
    Ok(ResponseSummary { status, headers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FindingKind;

    #[test]
    fn parses_and_analyses() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: synthetic-httpd/1.2\r\nX-Content-Type-Options: nosniff\r\n\r\nbody";
        let mut out = Findings::<16>::new();
        let s = evaluate_response_bytes(raw, &ResponseContext::new(false, None), &HttpPolicy::recommended(), &mut out)
            .unwrap();
        assert_eq!(s.status, Some(200));
        assert_eq!(s.headers.headers_examined, 2);
        assert!(out.contains(&FindingKind::VersionDisclosure(crate::HeaderId::Server)));
        assert!(!out.contains(&FindingKind::XContentTypeOptionsMissing));
    }

    #[test]
    fn incomplete_and_invalid() {
        let mut out = Findings::<4>::new();
        let ctx = ResponseContext::new(true, None);
        let p = HttpPolicy::recommended();
        assert_eq!(evaluate_response_bytes(b"HTTP/1.1 200 OK\r\nServer: x", &ctx, &p, &mut out), Err(Error::Incomplete));
        assert_eq!(evaluate_response_bytes(b"", &ctx, &p, &mut out), Err(Error::Incomplete));
        assert!(evaluate_response_bytes(b"NOTHTTP\r\n\r\n", &ctx, &p, &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn too_many_headers() {
        let mut raw = std::vec::Vec::from(&b"HTTP/1.1 200 OK\r\n"[..]);
        for _ in 0..=MAX_RAW_HEADERS {
            raw.extend_from_slice(b"X-A: b\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        let mut out = Findings::<4>::new();
        assert_eq!(
            evaluate_response_bytes(&raw, &ResponseContext::new(true, None), &HttpPolicy::recommended(), &mut out),
            Err(Error::TooManyHeaders)
        );
    }
}
