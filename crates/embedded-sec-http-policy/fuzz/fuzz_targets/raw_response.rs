//! Fuzz target: raw response heads through `httparse` and the analyzer.
#![no_main]

use embedded_sec_http_policy::{evaluate_response_bytes, Findings, HttpPolicy, ResponseContext};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut out = Findings::<16>::new();
    let result = evaluate_response_bytes(data, &ResponseContext::new(true, None), &HttpPolicy::recommended(), &mut out);
    if result.is_err() {
        assert!(out.is_empty());
    }
});
