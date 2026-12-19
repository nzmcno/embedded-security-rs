//! Fuzz target: value parsers and the analyzer must never panic. Input is
//! split into lines; each line is split at the first ':' into name/value.
#![no_main]

use embedded_sec_http_policy::{
    assess_policy, evaluate_headers, parse_hsts, parse_set_cookie, Findings, HttpPolicy,
    ResponseContext, MAX_HEADERS,
};
use libfuzzer_sys::fuzz_target;

fn split_line(line: &[u8]) -> (&[u8], &[u8]) {
    match line.iter().position(|&b| b == b':') {
        Some(i) => (&line[..i], &line[i + 1..]),
        None => (line, &[]),
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_hsts(data);
    let _ = parse_set_cookie(data);
    let _ = assess_policy(data);

    let https = data.first().is_some_and(|b| b & 1 == 1);
    let mut out = Findings::<16>::new();
    let summary = evaluate_headers(
        data.split(|&b| b == b'\n').map(split_line),
        &ResponseContext::new(https, Some(&b"device.example.test"[..])),
        &HttpPolicy::recommended(),
        &mut out,
    );
    assert!(out.len() <= 16);
    assert!(usize::from(summary.headers_examined) <= MAX_HEADERS);
});
