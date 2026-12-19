//! Property tests: evaluation never panics and respects capacity.

use embedded_sec_tls_policy::{
    evaluate_certificate, evaluate_session, hostname_matches, validate_reference_hostname,
    CertificateContext, CertificateFacts, ChainPosition, Findings, NegotiatedParams,
    PublicKeyInfo, SignatureAlgorithm, TlsPolicy,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn session_never_panics(
        version in any::<u16>(),
        suite in any::<u16>(),
        group in proptest::option::of(any::<u16>()),
        scheme in proptest::option::of(any::<u16>()),
        alpn in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..300)),
        sni in any::<bool>(),
    ) {
        let mut params = NegotiatedParams::new(version, suite).with_sni(sni);
        if let Some(g) = group { params = params.with_named_group(g); }
        if let Some(s) = scheme { params = params.with_signature_scheme(s); }
        if let Some(a) = alpn.as_deref() { params = params.with_alpn(a); }
        let mut out = Findings::<4>::new();
        evaluate_session(&params, &TlsPolicy::recommended(), &mut out);
        prop_assert!(out.len() <= 4);
    }

    #[test]
    fn certificate_never_panics(
        not_before in any::<i64>(),
        not_after in any::<i64>(),
        now in any::<i64>(),
        bits in any::<u32>(),
        skew in any::<u32>(),
        host in ".{0,300}",
        pattern in ".{0,300}",
    ) {
        let names = [pattern.as_str()];
        let cert = CertificateFacts::new(not_before, not_after, SignatureAlgorithm::Sha1WithRsa, PublicKeyInfo::Rsa { bits })
            .with_dns_names(&names);
        let mut policy = TlsPolicy::recommended();
        policy.clock_skew_secs = skew;
        policy.max_leaf_validity_secs = Some(u64::MAX);
        let ctx = CertificateContext::new(now, ChainPosition::Leaf, Some(host.as_str()));
        let mut out = Findings::<8>::new();
        evaluate_certificate(&cert, &ctx, &policy, &mut out);
        prop_assert!(out.len() <= 8);
    }

    #[test]
    fn hostname_functions_never_panic(a in ".{0,300}", b in ".{0,300}") {
        let _ = hostname_matches(&a, &b);
        let _ = validate_reference_hostname(&a);
        // Matching is symmetric for wildcard-free, valid ASCII names.
        if !a.contains('*') && !b.contains('*') {
            prop_assert_eq!(hostname_matches(&a, &b), hostname_matches(&b, &a));
        }
    }
}
