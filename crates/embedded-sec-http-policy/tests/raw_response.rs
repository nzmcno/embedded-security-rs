//! Raw response-head analysis (feature `httparse`).
#![cfg(feature = "httparse")]

use embedded_sec_http_policy::{
    evaluate_response_bytes, Error, FindingKind, Findings, HttpPolicy, ResponseContext,
};

#[test]
fn analyses_raw_head() {
    let raw = b"HTTP/1.1 200 OK\r\n\
Strict-Transport-Security: max-age=60\r\n\
Set-Cookie: sid=synthetic; Path=/\r\n\
X-Content-Type-Options: nosniff\r\n\
\r\n";
    let mut out = Findings::<16>::new();
    let summary = evaluate_response_bytes(raw, &ResponseContext::new(true, None), &HttpPolicy::recommended(), &mut out)
        .expect("complete head");
    assert_eq!(summary.status, Some(200));
    assert_eq!(summary.headers.cookies, 1);
    assert!(out.contains(&FindingKind::HstsMaxAgeTooShort { max_age: 60, min: 31_536_000 }));
    assert!(out.contains(&FindingKind::CookieMissingSecure { cookie: 0 }));
}

#[test]
fn partial_head_is_incomplete() {
    let mut out = Findings::<4>::new();
    assert_eq!(
        evaluate_response_bytes(b"HTTP/1.1 200 OK\r\nServer: x\r\n", &ResponseContext::new(true, None), &HttpPolicy::recommended(), &mut out),
        Err(Error::Incomplete)
    );
    assert!(out.is_empty());
}
