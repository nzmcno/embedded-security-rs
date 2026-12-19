//! Property tests: parsing and analysis never panic on arbitrary bytes.

use embedded_sec_http_policy::{
    assess_policy, evaluate_headers, parse_hsts, parse_set_cookie, Findings, HttpPolicy,
    ResponseContext,
};
use proptest::prelude::*;

fn header_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"Set-Cookie".to_vec()),
        Just(b"Strict-Transport-Security".to_vec()),
        Just(b"Content-Security-Policy".to_vec()),
        Just(b"X-Frame-Options".to_vec()),
        Just(b"Referrer-Policy".to_vec()),
        Just(b"Access-Control-Allow-Origin".to_vec()),
        Just(b"Access-Control-Allow-Credentials".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..32),
    ]
}

proptest! {
    #[test]
    fn value_parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = parse_hsts(&bytes);
        let _ = parse_set_cookie(&bytes);
        let _ = assess_policy(&bytes);
    }

    #[test]
    fn analysis_never_panics(
        headers in proptest::collection::vec((header_name(), proptest::collection::vec(any::<u8>(), 0..256)), 0..160),
        https in any::<bool>(),
        host in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
    ) {
        let mut out = Findings::<8>::new();
        let ctx = ResponseContext::new(https, host.as_deref());
        let summary = evaluate_headers(
            headers.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
            &ctx,
            &HttpPolicy::recommended(),
            &mut out,
        );
        prop_assert!(out.len() <= 8);
        prop_assert!(usize::from(summary.headers_examined) <= embedded_sec_http_policy::MAX_HEADERS);
    }
}
