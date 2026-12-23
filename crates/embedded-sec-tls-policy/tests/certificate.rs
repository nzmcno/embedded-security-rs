//! Certificate-metadata evaluation through the public API.
//! All names are synthetic (`.test`, RFC 2606).

use embedded_sec_tls_policy::{
    evaluate_certificate, CertificateContext, CertificateFacts, ChainPosition, FindingKind,
    Findings, PublicKeyInfo, Severity, SignatureAlgorithm, TlsPolicy,
};

// 2025-01-01T00:00:00Z = 1_735_689_600 (20089 days * 86400).
const T0: i64 = 1_735_689_600;
const DAY: i64 = 86_400;

const NAMES: &[&str] = &["example.test", "*.example.test"];

fn leaf() -> CertificateFacts<'static> {
    CertificateFacts::new(
        T0,
        T0 + 90 * DAY,
        SignatureAlgorithm::Sha256WithRsa,
        PublicKeyInfo::Rsa { bits: 2048 },
    )
    .with_dns_names(NAMES)
}

fn eval(cert: &CertificateFacts<'_>, ctx: &CertificateContext<'_>, policy: &TlsPolicy) -> Findings<32> {
    let mut out = Findings::<32>::new();
    evaluate_certificate(cert, ctx, policy, &mut out);
    assert_eq!(out.dropped(), 0);
    out
}

fn leaf_ctx(now: i64, host: Option<&str>) -> CertificateContext<'_> {
    CertificateContext::new(now, ChainPosition::Leaf, host)
}

#[test]
fn good_leaf_is_clean() {
    let out = eval(&leaf(), &leaf_ctx(T0 + DAY, Some("www.example.test")), &TlsPolicy::recommended());
    assert!(out.is_empty(), "{:?}", out);
    let out = eval(&leaf(), &leaf_ctx(T0 + DAY, Some("EXAMPLE.test.")), &TlsPolicy::recommended());
    assert!(out.is_empty(), "{:?}", out);
}

#[test]
fn hostname_mismatch_cases() {
    let policy = TlsPolicy::recommended();
    for host in ["a.b.example.test", "example.org.test", "other.test"] {
        let out = eval(&leaf(), &leaf_ctx(T0 + DAY, Some(host)), &policy);
        assert!(out.contains(&FindingKind::HostnameMismatch), "{host}");
    }
}

#[test]
fn invalid_and_ip_reference_hosts() {
    let policy = TlsPolicy::recommended();
    let out = eval(&leaf(), &leaf_ctx(T0 + DAY, Some("bad_host.test")), &policy);
    assert!(out.contains(&FindingKind::InvalidReferenceHostname));
    let out = eval(&leaf(), &leaf_ctx(T0 + DAY, Some("192.0.2.10")), &policy);
    assert!(out.contains(&FindingKind::IpIdentityNotChecked));
    assert!(!out.contains(&FindingKind::HostnameMismatch));
}

#[test]
fn truncated_name_list_is_inconclusive() {
    let mut cert = leaf();
    cert.dns_names_complete = false;
    let out = eval(&cert, &leaf_ctx(T0 + DAY, Some("zzz.other.test")), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::HostnameCheckInconclusive));
    assert!(!out.contains(&FindingKind::HostnameMismatch));
}

#[test]
fn cn_fallback_only_without_san_and_when_allowed() {
    let no_san = CertificateFacts::new(
        T0,
        T0 + 90 * DAY,
        SignatureAlgorithm::EcdsaWithSha256,
        PublicKeyInfo::Ec { bits: 256 },
    )
    .with_common_name("device.example.test");
    let ctx = leaf_ctx(T0 + DAY, Some("device.example.test"));

    let out = eval(&no_san, &ctx, &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::MissingSubjectAltName));
    assert!(out.contains(&FindingKind::HostnameMismatch));

    let mut legacy = TlsPolicy::recommended();
    legacy.allow_common_name_fallback = true;
    legacy.require_san = false;
    let out = eval(&no_san, &ctx, &legacy);
    assert!(out.is_empty(), "{:?}", out);

    // With a SAN present, the CN is never consulted.
    let with_san = leaf().with_common_name("device.example.test");
    let out = eval(&with_san, &leaf_ctx(T0 + DAY, Some("device.other.test")), &legacy);
    assert!(out.contains(&FindingKind::HostnameMismatch));
}

#[test]
fn validity_window_with_skew() {
    let policy = TlsPolicy::recommended(); // 300 s skew
    let cert = leaf();
    let not_after = T0 + 90 * DAY;

    // Exactly at the inclusive bounds and within skew: clean.
    for now in [T0, not_after, not_after + 300, T0 - 300] {
        let out = eval(&cert, &leaf_ctx(now, None), &policy);
        assert!(out.is_empty(), "now={now}: {:?}", out);
    }
    let out = eval(&cert, &leaf_ctx(not_after + 301, None), &policy);
    assert!(out.contains(&FindingKind::Expired { not_after, now: not_after + 301 }));
    let out = eval(&cert, &leaf_ctx(T0 - 301, None), &policy);
    assert!(out.contains(&FindingKind::NotYetValid { not_before: T0, now: T0 - 301 }));
}

#[test]
fn extreme_times_do_not_overflow() {
    let cert = CertificateFacts::new(
        i64::MIN,
        i64::MAX,
        SignatureAlgorithm::Sha256WithRsa,
        PublicKeyInfo::Rsa { bits: 4096 },
    )
    .with_dns_names(NAMES);
    let out = eval(&cert, &leaf_ctx(0, None), &TlsPolicy::recommended());
    assert!(out.iter().any(|f| matches!(f.kind, FindingKind::ValidityTooLong { .. })));
    let out = eval(&cert, &leaf_ctx(i64::MAX, None), &TlsPolicy::recommended());
    assert!(!out.iter().any(|f| matches!(f.kind, FindingKind::Expired { .. })));
}

#[test]
fn inverted_validity() {
    let cert = CertificateFacts::new(
        T0,
        T0 - 1,
        SignatureAlgorithm::Sha256WithRsa,
        PublicKeyInfo::Rsa { bits: 2048 },
    )
    .with_dns_names(NAMES);
    let out = eval(&cert, &leaf_ctx(T0, None), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::InvalidValidityPeriod));
}

#[test]
fn validity_too_long_only_for_leaf() {
    let mut cert = leaf();
    cert.not_after = T0 + 399 * DAY;
    let policy = TlsPolicy::recommended();
    let out = eval(&cert, &leaf_ctx(T0 + DAY, None), &policy);
    assert!(out.contains(&FindingKind::ValidityTooLong {
        period_secs: (399 * DAY) as u64,
        max_secs: (398 * DAY) as u64
    }));
    let ica = CertificateContext::new(T0 + DAY, ChainPosition::Intermediate, None);
    let out = eval(&cert.with_ca(true), &ica, &policy);
    assert!(out.is_empty(), "{:?}", out);
    // Exactly 398 days is allowed.
    cert.not_after = T0 + 398 * DAY;
    assert!(eval(&cert, &leaf_ctx(T0 + DAY, None), &policy).is_empty());
}

#[test]
fn key_sizes() {
    let policy = TlsPolicy::recommended();
    let mut cert = leaf();
    cert.public_key = PublicKeyInfo::Rsa { bits: 1024 };
    let out = eval(&cert, &leaf_ctx(T0 + DAY, None), &policy);
    assert!(out.contains(&FindingKind::ShortRsaKey { bits: 1024, min: 2048 }));
    cert.public_key = PublicKeyInfo::Rsa { bits: 2047 };
    assert!(eval(&cert, &leaf_ctx(T0 + DAY, None), &policy)
        .contains(&FindingKind::ShortRsaKey { bits: 2047, min: 2048 }));
    cert.public_key = PublicKeyInfo::Ec { bits: 224 };
    assert!(eval(&cert, &leaf_ctx(T0 + DAY, None), &policy)
        .contains(&FindingKind::WeakEcKey { bits: 224, min: 256 }));
    cert.public_key = PublicKeyInfo::Ed25519;
    assert!(eval(&cert, &leaf_ctx(T0 + DAY, None), &policy).is_empty());
    cert.public_key = PublicKeyInfo::Unknown;
    assert!(eval(&cert, &leaf_ctx(T0 + DAY, None), &policy).contains(&FindingKind::UnknownKeyAlgorithm));
}

#[test]
fn weak_signature_hash() {
    let policy = TlsPolicy::recommended();
    let mut cert = leaf();
    cert.signature_algorithm = SignatureAlgorithm::Sha1WithRsa;
    let out = eval(&cert, &leaf_ctx(T0 + DAY, None), &policy);
    let f = out
        .iter()
        .find(|f| f.kind == FindingKind::WeakSignatureHash(SignatureAlgorithm::Sha1WithRsa))
        .expect("reported");
    assert_eq!(f.severity, Severity::High);

    cert.signature_algorithm = SignatureAlgorithm::Md5WithRsa;
    let out = eval(&cert, &leaf_ctx(T0 + DAY, None), &policy);
    assert_eq!(out.max_severity(), Some(Severity::Critical));

    // RSASSA-PSS names the hash in parameters that the facts do not carry.
    cert.signature_algorithm = SignatureAlgorithm::RsaPss;
    let out = eval(&cert, &leaf_ctx(T0 + DAY, None), &policy);
    assert_eq!(out.len(), 1);
    assert!(out.contains(&FindingKind::SignatureHashNotEvaluated));
    assert_eq!(out.max_severity(), Some(Severity::Info));

    // Self-issued root: its own signature hash is not assessed.
    let mut root = CertificateFacts::new(
        T0,
        T0 + 3650 * DAY,
        SignatureAlgorithm::Sha1WithRsa,
        PublicKeyInfo::Rsa { bits: 4096 },
    )
    .with_ca(true)
    .with_self_issued(true);
    let ctx = CertificateContext::new(T0 + DAY, ChainPosition::Root, None);
    assert!(eval(&root, &ctx, &policy).is_empty());
    root.signature_algorithm = SignatureAlgorithm::RsaPss;
    assert!(eval(&root, &ctx, &policy).is_empty());
}

#[test]
fn leaf_structure_checks() {
    let policy = TlsPolicy::recommended();
    let out = eval(&leaf().with_ca(true), &leaf_ctx(T0 + DAY, None), &policy);
    assert!(out.contains(&FindingKind::CaCertificateAsLeaf));

    let out = eval(&leaf().with_self_issued(true), &leaf_ctx(T0 + DAY, None), &policy);
    assert!(out.contains(&FindingKind::SelfIssuedLeaf));

    let mut lab = TlsPolicy::recommended();
    lab.allow_self_issued_leaf = true;
    assert!(eval(&leaf().with_self_issued(true), &leaf_ctx(T0 + DAY, None), &lab).is_empty());
}

#[test]
fn san_present_but_no_dns_names() {
    let empty: &[&str] = &[];
    let cert = leaf().with_dns_names(empty);
    let out = eval(&cert, &leaf_ctx(T0 + DAY, Some("example.test")), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::HostnameMismatch));
    assert!(!out.contains(&FindingKind::MissingSubjectAltName));
}
