//! Example: assess one observed TLS session and its leaf certificate.
//! All values are synthetic. Not executed in this phase.

use embedded_sec_tls_policy::{
    evaluate_certificate, evaluate_session, CertificateContext, CertificateFacts, ChainPosition,
    Findings, NegotiatedParams, PublicKeyInfo, SignatureAlgorithm, TlsPolicy,
};

fn main() {
    let policy = TlsPolicy::recommended();
    let mut findings = Findings::<16>::new();

    // TLS 1.2, TLS_RSA_WITH_AES_128_CBC_SHA, secp256r1, rsa_pkcs1_sha1.
    let params = NegotiatedParams::new(0x0303, 0x002F)
        .with_named_group(23)
        .with_signature_scheme(0x0201)
        .with_sni(true);
    evaluate_session(&params, &policy, &mut findings);

    // 2025-01-01 .. 2027-01-01 (730 days), RSA-1024, SHA-1, SAN for a .test name.
    let names = ["device.example.test"];
    let cert = CertificateFacts::new(
        1_735_689_600,
        1_735_689_600 + 730 * 86_400,
        SignatureAlgorithm::Sha1WithRsa,
        PublicKeyInfo::Rsa { bits: 1024 },
    )
    .with_dns_names(&names);
    let ctx = CertificateContext::new(1_740_000_000, ChainPosition::Leaf, Some("other.example.test"));
    evaluate_certificate(&cert, &ctx, &policy, &mut findings);

    for f in findings.iter() {
        println!("{f}");
    }
    if findings.dropped() > 0 {
        println!("... {} more findings did not fit", findings.dropped());
    }
}
