//! Header analysis through the public API. All values are synthetic.

use embedded_sec_http_policy::{
    evaluate_headers, FindingKind, Findings, HeaderId, HeaderSummary, HttpPolicy,
    ResponseContext, Severity, MAX_COOKIE_ATTRIBUTES, MAX_HEADERS, MAX_VALUE_LEN,
};

type Pair<'a> = (&'a [u8], &'a [u8]);

fn run(pairs: &[Pair<'_>], https: bool) -> (Findings<64>, HeaderSummary) {
    run_with(pairs, ResponseContext::new(https, None), &HttpPolicy::recommended())
}

fn run_with(pairs: &[Pair<'_>], ctx: ResponseContext<'_>, policy: &HttpPolicy) -> (Findings<64>, HeaderSummary) {
    let mut out = Findings::<64>::new();
    let summary = evaluate_headers(pairs.iter().copied(), &ctx, policy, &mut out);
    assert_eq!(out.dropped(), 0);
    (out, summary)
}

const GOOD: &[Pair<'static>] = &[
    (b"Strict-Transport-Security", b"max-age=31536000; includeSubDomains"),
    (b"Content-Security-Policy", b"default-src 'self'; frame-ancestors 'none'"),
    (b"X-Content-Type-Options", b"nosniff"),
    (b"X-Frame-Options", b"DENY"),
    (b"Referrer-Policy", b"strict-origin-when-cross-origin"),
    (b"Server", b"synthetic-httpd"),
    (b"Set-Cookie", b"__Host-sid=synthetic; Path=/; Secure; HttpOnly; SameSite=Lax"),
];

#[test]
fn hardened_response_is_clean() {
    let (out, summary) = run(GOOD, true);
    assert!(out.is_empty(), "{:?}", out);
    assert_eq!(usize::from(summary.headers_examined), GOOD.len());
    assert_eq!(summary.cookies, 1);
    assert_eq!(summary.hsts.map(|h| h.max_age), Some(31_536_000));
    assert_eq!(summary.csp.policies, 1);
}

#[test]
fn empty_https_response_reports_baseline() {
    let (out, _) = run(&[], true);
    for kind in [
        FindingKind::HstsMissing,
        FindingKind::CspMissing,
        FindingKind::XContentTypeOptionsMissing,
        FindingKind::ClickjackingProtectionMissing,
    ] {
        assert!(out.contains(&kind), "{kind:?}");
    }
    assert_eq!(out.max_severity(), Some(Severity::High));
}

#[test]
fn http_response_does_not_require_hsts() {
    let (out, _) = run(&[], false);
    assert!(!out.contains(&FindingKind::HstsMissing));
    let (out, _) = run(&[(b"strict-transport-security", b"max-age=31536000")], false);
    assert!(out.contains(&FindingKind::HstsOverHttp));
}

#[test]
fn hsts_variants() {
    let (out, s) = run(&[(b"Strict-Transport-Security", b"max-age=300")], true);
    assert!(out.contains(&FindingKind::HstsMaxAgeTooShort { max_age: 300, min: 31_536_000 }));
    assert_eq!(s.hsts.map(|h| h.max_age), Some(300));

    let (out, s) = run(&[(b"Strict-Transport-Security", b"includeSubDomains")], true);
    assert!(out.contains(&FindingKind::HstsInvalid));
    assert!(s.hsts.is_none());

    let mut policy = HttpPolicy::recommended();
    policy.require_hsts_include_subdomains = true;
    let (out, _) = run_with(
        &[(b"Strict-Transport-Security", b"max-age=63072000")],
        ResponseContext::new(true, None),
        &policy,
    );
    assert!(out.contains(&FindingKind::HstsMissingIncludeSubDomains));
}

#[test]
fn duplicate_hsts_first_wins_and_conflict_reported() {
    let (out, s) = run(
        &[
            (b"Strict-Transport-Security", b"max-age=31536000"),
            (b"strict-transport-security", b"max-age=0"),
        ],
        true,
    );
    assert_eq!(s.hsts.map(|h| h.max_age), Some(31_536_000));
    assert!(out.contains(&FindingKind::DuplicateConflictingHeader(HeaderId::StrictTransportSecurity)));

    let (out, _) = run(
        &[(b"X-Frame-Options", b"DENY"), (b"X-Frame-Options", b"deny")],
        true,
    );
    assert!(out.contains(&FindingKind::DuplicateHeader(HeaderId::XFrameOptions)));
}

#[test]
fn csp_weaknesses() {
    let (out, _) = run(&[(b"Content-Security-Policy", b"script-src 'self' 'unsafe-inline' 'unsafe-eval' *")], true);
    assert!(out.contains(&FindingKind::CspUnsafeInline));
    assert!(out.contains(&FindingKind::CspUnsafeEval));
    assert!(out.contains(&FindingKind::CspWildcardScriptSource));

    let (out, _) = run(&[(b"Content-Security-Policy", b"script-src 'nonce-synthetic' 'unsafe-inline'")], true);
    assert!(!out.contains(&FindingKind::CspUnsafeInline));

    for value in [
        &b"script-src 'self'; script-src-elem 'unsafe-inline'"[..],
        b"script-src 'self'; script-src-attr 'unsafe-inline'",
    ] {
        let (out, _) = run(&[(b"Content-Security-Policy", value)], true);
        assert!(out.contains(&FindingKind::CspUnsafeInline));
        assert!(!out.contains(&FindingKind::CspUnsafeEval));
    }

    let (out, _) = run(&[(b"Content-Security-Policy", b"img-src 'self'")], true);
    assert!(out.contains(&FindingKind::CspNoScriptRestriction));

    let (out, _) = run(&[(b"Content-Security-Policy-Report-Only", b"default-src 'self'")], true);
    assert!(out.contains(&FindingKind::CspReportOnlyOnly));
    assert!(!out.contains(&FindingKind::CspMissing));
}

#[test]
fn csp_multiple_policies_intersect() {
    let (out, s) = run(
        &[
            (b"Content-Security-Policy", b"script-src 'self' 'unsafe-eval'"),
            (b"Content-Security-Policy", b"script-src 'self'"),
        ],
        true,
    );
    assert_eq!(s.csp.policies, 2);
    assert!(!out.contains(&FindingKind::CspUnsafeEval));
    // Multiple CSP headers are legitimate, so no duplicate finding.
    assert!(!out.iter().any(|f| matches!(f.kind, FindingKind::DuplicateHeader(_) | FindingKind::DuplicateConflictingHeader(_))));
}

#[test]
fn frame_ancestors_satisfies_clickjacking() {
    let (out, _) = run(&[(b"Content-Security-Policy", b"default-src 'self'; frame-ancestors 'self'")], true);
    assert!(!out.contains(&FindingKind::ClickjackingProtectionMissing));
    let (out, _) = run(&[(b"X-Frame-Options", b"ALLOW-FROM https://example.test")], true);
    assert!(out.contains(&FindingKind::XFrameOptionsInvalid));
    assert!(out.contains(&FindingKind::ClickjackingProtectionMissing));
}

#[test]
fn nosniff_and_referrer() {
    let (out, _) = run(&[(b"X-Content-Type-Options", b"sniff")], true);
    assert!(out.contains(&FindingKind::XContentTypeOptionsInvalid));
    let (out, _) = run(&[(b"Referrer-Policy", b"no-referrer, unsafe-url")], true);
    assert!(out.contains(&FindingKind::ReferrerPolicyUnsafeUrl));
    // Last recognised token wins; unknown tokens are ignored.
    let (out, _) = run(&[(b"Referrer-Policy", b"unsafe-url, no-referrer, made-up")], true);
    assert!(!out.contains(&FindingKind::ReferrerPolicyUnsafeUrl));
    let (out, _) = run(
        &[(b"Referrer-Policy", b"no-referrer"), (b"Referrer-Policy", b"unsafe-url")],
        true,
    );
    assert!(out.contains(&FindingKind::ReferrerPolicyUnsafeUrl));
}

#[test]
fn version_disclosure() {
    let (out, _) = run(&[(b"Server", b"synthetic-httpd/1.2.3"), (b"X-Powered-By", b"synthetic-runtime 7")], true);
    assert!(out.contains(&FindingKind::VersionDisclosure(HeaderId::Server)));
    assert!(out.contains(&FindingKind::VersionDisclosure(HeaderId::XPoweredBy)));
    let mut policy = HttpPolicy::recommended();
    policy.flag_version_disclosure = false;
    let (out, _) = run_with(&[(b"Server", b"synthetic-httpd/1.2.3")], ResponseContext::new(true, None), &policy);
    assert!(!out.iter().any(|f| matches!(f.kind, FindingKind::VersionDisclosure(_))));
}

#[test]
fn cors() {
    let (out, _) = run(
        &[(b"Access-Control-Allow-Origin", b"*"), (b"Access-Control-Allow-Credentials", b"true")],
        true,
    );
    assert!(out.contains(&FindingKind::CorsWildcardWithCredentials));
    let (out, _) = run(&[(b"Access-Control-Allow-Origin", b"*")], true);
    assert!(!out.contains(&FindingKind::CorsWildcardWithCredentials));
    let (out, _) = run(&[(b"Access-Control-Allow-Origin", b"null")], true);
    assert!(out.contains(&FindingKind::CorsNullOrigin));
}

#[test]
fn cookie_findings() {
    let (out, _) = run(&[(b"Set-Cookie", b"sid=synthetic")], true);
    assert!(out.contains(&FindingKind::CookieMissingSecure { cookie: 0 }));
    assert!(out.contains(&FindingKind::CookieMissingHttpOnly { cookie: 0 }));

    let (out, _) = run(
        &[
            (b"Set-Cookie", b"a=1; Secure; HttpOnly"),
            (b"Set-Cookie", b"b=2; SameSite=None; HttpOnly"),
            (b"Set-Cookie", b"c=3; Secure; HttpOnly; SameSite=sometimes"),
            (b"Set-Cookie", b"broken"),
        ],
        true,
    );
    assert!(out.contains(&FindingKind::CookieSameSiteNoneWithoutSecure { cookie: 1 }));
    assert!(out.contains(&FindingKind::CookieMissingSecure { cookie: 1 }));
    assert!(out.contains(&FindingKind::CookieInvalidSameSite { cookie: 2 }));
    assert!(out.contains(&FindingKind::CookieMalformed { cookie: 3 }));
    assert!(!out.iter().any(|f| matches!(f.kind, FindingKind::CookieMissingSecure { cookie: 0 })));
}

#[test]
fn frame_ancestors_overrides_x_frame_options() {
    let (out, _) = run(
        &[(b"X-Frame-Options", b"DENY"), (b"Content-Security-Policy", b"default-src 'self'; frame-ancestors *")],
        true,
    );
    assert!(out.contains(&FindingKind::ClickjackingProtectionMissing));
    // Without frame-ancestors, X-Frame-Options counts.
    let (out, _) = run(
        &[(b"X-Frame-Options", b"DENY"), (b"Content-Security-Policy", b"default-src 'self'")],
        true,
    );
    assert!(!out.contains(&FindingKind::ClickjackingProtectionMissing));
}

#[test]
fn values_that_browsers_do_not_accept() {
    let (out, s) = run(&[(b"Strict-Transport-Security", b"max-age=31536000; includeSubDomains=true")], true);
    assert!(out.contains(&FindingKind::HstsInvalid));
    assert!(s.hsts.is_none());
    // A form feed is not HTTP whitespace.
    let (out, _) = run(&[(b"X-Content-Type-Options", b"nosniff\x0c")], true);
    assert!(out.contains(&FindingKind::XContentTypeOptionsInvalid));
    // A line that starts with whitespace continues the previous one.
    let (out, _) = run(&[(b" X-Content-Type-Options", b"nosniff")], true);
    assert!(out.contains(&FindingKind::XContentTypeOptionsMissing));
}

#[test]
fn cookie_without_name_is_judged() {
    let (out, _) = run(&[(b"Set-Cookie", b"synthetic; HttpOnly")], true);
    assert!(out.contains(&FindingKind::CookieMalformed { cookie: 0 }));
    assert!(out.contains(&FindingKind::CookieMissingSecure { cookie: 0 }));
    assert!(!out.contains(&FindingKind::CookieMissingHttpOnly { cookie: 0 }));
}

#[test]
fn cookie_attributes_after_the_limit_are_reported() {
    let mut value = b"sid=synthetic; Secure; HttpOnly".to_vec();
    for _ in 0..MAX_COOKIE_ATTRIBUTES {
        value.extend_from_slice(b"; x");
    }
    value.extend_from_slice(b"; SameSite=None; Domain=test");
    let (out, _) = run(&[(b"Set-Cookie", value.as_slice())], true);
    assert!(out.contains(&FindingKind::CookieTooComplex { cookie: 0 }));
}

#[test]
fn cookie_on_http_does_not_require_secure() {
    let (out, _) = run(&[(b"Set-Cookie", b"sid=synthetic; HttpOnly")], false);
    assert!(!out.contains(&FindingKind::CookieMissingSecure { cookie: 0 }));
}

#[test]
fn cookie_domain_scope() {
    let host: &[u8] = b"device.example.test";
    let ctx = ResponseContext::new(true, Some(host));
    let policy = HttpPolicy::recommended();
    let (out, _) = run_with(&[(b"Set-Cookie", b"a=1; Secure; HttpOnly; Domain=test")], ctx, &policy);
    assert!(out.contains(&FindingKind::CookieDomainTooBroad { cookie: 0 }));
    let (out, _) = run_with(&[(b"Set-Cookie", b"a=1; Secure; HttpOnly; Domain=.example.test")], ctx, &policy);
    assert!(out.contains(&FindingKind::CookieDomainWiderThanHost { cookie: 0 }));
    let (out, _) = run_with(&[(b"Set-Cookie", b"a=1; Secure; HttpOnly; Domain=Device.Example.Test")], ctx, &policy);
    assert!(!out.iter().any(|f| matches!(f.kind, FindingKind::CookieDomainWiderThanHost { .. } | FindingKind::CookieDomainTooBroad { .. })));
}

#[test]
fn cookie_prefixes() {
    let (out, _) = run(&[(b"Set-Cookie", b"__Host-a=1; Secure; HttpOnly; Path=/; Domain=example.test")], true);
    assert!(out.contains(&FindingKind::CookiePrefixViolation { cookie: 0 }));
    let (out, _) = run(&[(b"Set-Cookie", b"__Host-a=1; Secure; HttpOnly; Path=/app")], true);
    assert!(out.contains(&FindingKind::CookiePrefixViolation { cookie: 0 }));
    let (out, _) = run(&[(b"Set-Cookie", b"__Secure-a=1; HttpOnly")], true);
    assert!(out.contains(&FindingKind::CookiePrefixViolation { cookie: 0 }));
    let (out, _) = run(&[(b"Set-Cookie", b"__Secure-a=1; Secure; HttpOnly")], true);
    assert!(!out.contains(&FindingKind::CookiePrefixViolation { cookie: 0 }));
    let (out, _) = run(&[(b"Set-Cookie", b"__Secure-a=1; Secure; HttpOnly")], false);
    assert!(out.contains(&FindingKind::CookiePrefixViolation { cookie: 0 }));
}

#[test]
fn optional_cookie_policies() {
    let mut policy = HttpPolicy::recommended();
    policy.require_cookie_samesite = true;
    policy.flag_cookie_missing_path = true;
    let (out, _) = run_with(&[(b"Set-Cookie", b"a=1; Secure; HttpOnly")], ResponseContext::new(true, None), &policy);
    assert!(out.contains(&FindingKind::CookieMissingSameSite { cookie: 0 }));
    assert!(out.contains(&FindingKind::CookieMissingPath { cookie: 0 }));
}

#[test]
fn header_limit() {
    let pairs: Vec<Pair<'static>> = (0..MAX_HEADERS + 5).map(|_| (&b"X-Other"[..], &b"v"[..])).collect();
    let (out, s) = run(&pairs, false);
    assert!(out.contains(&FindingKind::TooManyHeaders));
    assert_eq!(usize::from(s.headers_examined), MAX_HEADERS);

    let exact: Vec<Pair<'static>> = (0..MAX_HEADERS).map(|_| (&b"X-Other"[..], &b"v"[..])).collect();
    let (out, _) = run(&exact, false);
    assert!(!out.contains(&FindingKind::TooManyHeaders));
}

#[test]
fn oversized_values_are_skipped() {
    let big = vec![b'a'; MAX_VALUE_LEN + 1];
    let (out, _) = run(&[(b"Content-Security-Policy", &big)], true);
    assert!(out.contains(&FindingKind::OversizedHeader));
    assert!(out.contains(&FindingKind::CspMissing));

    let max = vec![b'a'; MAX_VALUE_LEN];
    let (out, _) = run(&[(b"X-Content-Type-Options", &max)], true);
    assert!(!out.contains(&FindingKind::OversizedHeader));
    assert!(out.contains(&FindingKind::XContentTypeOptionsInvalid));
}

#[test]
fn finding_display_never_contains_cookie_value() {
    let (out, _) = run(&[(b"Set-Cookie", b"sid=SYNTHETIC-SECRET-VALUE")], true);
    for f in out.iter() {
        let text = format!("{f} {f:?}");
        assert!(!text.contains("SYNTHETIC-SECRET-VALUE"));
    }
}
