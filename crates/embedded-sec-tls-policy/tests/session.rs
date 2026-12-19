//! Session-parameter evaluation through the public API.

use embedded_sec_tls_policy::{
    evaluate_session, FindingKind, Findings, NegotiatedParams, ProtocolVersion, Severity,
    TlsPolicy,
};

fn run(params: NegotiatedParams<'_>, policy: &TlsPolicy) -> Findings<32> {
    let mut out = Findings::<32>::new();
    evaluate_session(&params, policy, &mut out);
    assert_eq!(out.dropped(), 0);
    out
}

#[test]
fn modern_tls13_session_is_clean() {
    let params = NegotiatedParams::new(0x0304, 0x1301)
        .with_named_group(0x001D)
        .with_signature_scheme(0x0804)
        .with_alpn(b"h2")
        .with_sni(true);
    let out = run(params, &TlsPolicy::recommended());
    assert!(out.is_empty(), "{:?}", out);
}

#[test]
fn modern_tls12_ecdhe_gcm_is_clean() {
    let params = NegotiatedParams::new(0x0303, 0xC02F)
        .with_named_group(23)
        .with_signature_scheme(0x0403);
    assert!(run(params, &TlsPolicy::recommended()).is_empty());
}

#[test]
fn deprecated_protocols() {
    for (wire, version, severity) in [
        (0x0300u16, ProtocolVersion::Ssl3, Severity::Critical),
        (0x0301, ProtocolVersion::Tls10, Severity::High),
        (0x0302, ProtocolVersion::Tls11, Severity::High),
        (0xFEFF, ProtocolVersion::Dtls10, Severity::High),
    ] {
        let out = run(NegotiatedParams::new(wire, 0xC02F), &TlsPolicy::recommended());
        let f = out
            .iter()
            .find(|f| f.kind == FindingKind::DeprecatedProtocol(version))
            .expect("deprecated protocol reported");
        assert_eq!(f.severity, severity);
        assert!(!out.iter().any(|f| matches!(f.kind, FindingKind::BelowMinimumProtocol(_))));
    }
}

#[test]
fn below_policy_minimum() {
    let mut policy = TlsPolicy::recommended();
    policy.min_protocol = ProtocolVersion::Tls13;
    let out = run(NegotiatedParams::new(0x0303, 0xC02F), &policy);
    assert!(out.contains(&FindingKind::BelowMinimumProtocol(ProtocolVersion::Tls12)));
    // DTLS 1.2 ranks with TLS 1.2.
    let out = run(NegotiatedParams::new(0xFEFD, 0xC02F), &policy);
    assert!(out.contains(&FindingKind::BelowMinimumProtocol(ProtocolVersion::Dtls12)));
}

#[test]
fn unknown_protocol_is_info() {
    let out = run(NegotiatedParams::new(0x7F1C, 0x1301), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::UnknownProtocol(0x7F1C)));
    assert_eq!(out.max_severity(), Some(Severity::Info));
}

#[test]
fn rc4_suite() {
    let out = run(NegotiatedParams::new(0x0303, 0x0005), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::Rc4Cipher(0x0005)));
    assert!(out.contains(&FindingKind::NoForwardSecrecy(0x0005)));
    assert_eq!(out.max_severity(), Some(Severity::Critical));
}

#[test]
fn export_and_null_and_anon() {
    let out = run(NegotiatedParams::new(0x0303, 0x0003), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::ExportCipher(0x0003)));
    assert!(out.contains(&FindingKind::Rc4Cipher(0x0003)));
    assert!(out.contains(&FindingKind::Md5Mac(0x0003)));

    let out = run(NegotiatedParams::new(0x0303, 0x0002), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::NullCipher(0x0002)));

    let out = run(NegotiatedParams::new(0x0303, 0x00A6), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::AnonymousKeyExchange(0x00A6)));
}

#[test]
fn des_and_triple_des() {
    let out = run(NegotiatedParams::new(0x0303, 0x0009), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::DesCipher(0x0009)));
    let out = run(NegotiatedParams::new(0x0303, 0xC012), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::TripleDesCipher(0xC012)));
    assert!(!out.contains(&FindingKind::NoForwardSecrecy(0xC012)));
}

#[test]
fn cbc_sha1_advisory_is_policy_controlled() {
    let params = NegotiatedParams::new(0x0303, 0x002F);
    let out = run(params, &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::CbcWithSha1(0x002F)));
    assert!(out.contains(&FindingKind::NoForwardSecrecy(0x002F)));

    let mut quiet = TlsPolicy::recommended();
    quiet.flag_cbc_sha1 = false;
    quiet.flag_no_forward_secrecy = false;
    assert!(run(params, &quiet).is_empty());
}

#[test]
fn not_recommended_is_opt_in() {
    let params = NegotiatedParams::new(0x0303, 0xC0AE); // ECDHE_ECDSA AES_128_CCM_8, IANA N
    assert!(run(params, &TlsPolicy::recommended()).is_empty());
    let mut strict = TlsPolicy::recommended();
    strict.flag_not_recommended = true;
    assert!(run(params, &strict).contains(&FindingKind::NotRecommendedCipherSuite(0xC0AE)));
}

#[test]
fn protocol_cipher_mismatch_both_directions() {
    let out = run(NegotiatedParams::new(0x0304, 0xC02F), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::ProtocolCipherMismatch {
        protocol: ProtocolVersion::Tls13,
        cipher_suite: 0xC02F
    }));
    let out = run(NegotiatedParams::new(0x0303, 0x1302), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::ProtocolCipherMismatch {
        protocol: ProtocolVersion::Tls12,
        cipher_suite: 0x1302
    }));
}

#[test]
fn unknown_and_signaling_suites() {
    let out = run(NegotiatedParams::new(0x0303, 0xFAFA), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::UnknownCipherSuite(0xFAFA)));
    let out = run(NegotiatedParams::new(0x0303, 0x00FF), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::SignalingCipherSuite(0x00FF)));
    assert_eq!(out.len(), 1);
}

#[test]
fn groups_and_signature_schemes() {
    let params = NegotiatedParams::new(0x0303, 0xC02F)
        .with_named_group(21) // secp224r1: 224 < 256
        .with_signature_scheme(0x0201); // rsa_pkcs1_sha1
    let out = run(params, &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::WeakNamedGroup { group: 21, bits: 224 }));
    assert!(out.contains(&FindingKind::WeakSignatureScheme(0x0201)));

    let params = NegotiatedParams::new(0x0303, 0xC02F)
        .with_named_group(0x9999)
        .with_signature_scheme(0x0999);
    let out = run(params, &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::UnknownNamedGroup(0x9999)));
    assert!(out.contains(&FindingKind::UnknownSignatureScheme(0x0999)));
}

#[test]
fn hybrid_pq_group_is_clean() {
    let params = NegotiatedParams::new(0x0304, 0x1302).with_named_group(0x11EC);
    assert!(run(params, &TlsPolicy::recommended()).is_empty());
}

#[test]
fn alpn_and_sni_requirements() {
    let mut policy = TlsPolicy::recommended();
    policy.require_alpn = true;
    policy.require_sni = true;
    let out = run(NegotiatedParams::new(0x0304, 0x1301), &policy);
    assert!(out.contains(&FindingKind::AlpnMissing));
    assert!(out.contains(&FindingKind::SniMissing));

    let empty: &[u8] = &[];
    let out = run(NegotiatedParams::new(0x0304, 0x1301).with_alpn(empty), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::MalformedAlpn));

    let long = [b'a'; 256];
    let out = run(NegotiatedParams::new(0x0304, 0x1301).with_alpn(&long), &TlsPolicy::recommended());
    assert!(out.contains(&FindingKind::MalformedAlpn));

    let max = [b'a'; 255];
    let out = run(NegotiatedParams::new(0x0304, 0x1301).with_alpn(&max), &TlsPolicy::recommended());
    assert!(out.is_empty());
}

#[test]
fn capacity_exhaustion_counts_drops() {
    let mut out = Findings::<1>::new();
    evaluate_session(&NegotiatedParams::new(0x0300, 0x0003), &TlsPolicy::recommended(), &mut out);
    assert_eq!(out.len(), 1);
    assert!(out.dropped() >= 3);
}
