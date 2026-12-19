//! Integration tests over the public API using synthetic certificates.

mod common;

use common::*;
use embedded_sec_certificate_summary::{
    parse_certificate, CertificateVersion, Error, KeyUsage, NamedCurve, PublicKeyAlgorithm,
    SignatureAlgorithm, MAX_CN_LEN, MAX_DNS_NAMES, MAX_EXTENSIONS,
};

// 2025-01-01T00:00:00Z: 55 years after 1970 with 14 leap days (1972..=2024)
// → 20089 days → 1_735_689_600 s.
const T_2025: i64 = 1_735_689_600;
// 2026-01-01T00:00:00Z: + 365 days → 1_767_225_600 s.
const T_2026: i64 = 1_767_225_600;

#[test]
fn full_rsa_leaf_summary() {
    let der = CertSpec::leaf().build();
    let s = parse_certificate(&der).expect("synthetic leaf parses");

    assert_eq!(s.version, CertificateVersion::V3);
    assert_eq!(s.serial.as_slice(), &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(s.signature_algorithm, SignatureAlgorithm::Sha256WithRsa);
    assert_eq!(s.signature_algorithm_oid.as_slice(), OID_SHA256_RSA);
    assert!(s.signature_algorithms_match);

    assert_eq!(
        s.issuer.common_name.and_then(|c| c.as_str().map(|x| x == "Synthetic Test CA")),
        Some(true)
    );
    assert_eq!(s.issuer.attribute_count, 2);
    assert_eq!(s.subject.common_name.unwrap().as_slice(), b"example.test");
    assert!(!s.self_issued);

    assert_eq!(s.validity.not_before, T_2025);
    assert_eq!(s.validity.not_after, T_2026);

    assert_eq!(s.public_key.algorithm, PublicKeyAlgorithm::Rsa);
    assert_eq!(s.public_key.key_bits, Some(2048));
    assert_eq!(s.public_key.curve, None);

    let bc = s.basic_constraints.expect("basicConstraints present");
    assert!(!bc.ca);
    assert!(bc.critical);
    assert_eq!(bc.path_len, None);
    assert!(!s.is_ca());

    let ku = s.key_usage.expect("keyUsage present");
    assert_eq!(ku.bits, KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_ENCIPHERMENT);
    assert!(ku.critical);

    let eku = s.extended_key_usage.expect("eku present");
    assert!(eku.server_auth && eku.client_auth);
    assert!(!eku.code_signing && !eku.any);
    assert_eq!(eku.other_count, 0);

    let san = s.subject_alt_names.expect("san present");
    assert_eq!(san.total, 2);
    assert_eq!(san.dns_count, 2);
    assert_eq!(san.dns_names().len(), 2);
    assert_eq!(san.dns_names()[0].as_str(), Some("example.test"));
    assert_eq!(san.dns_names()[1].as_str(), Some("www.example.test"));
    assert!(!san.dns_names_truncated());

    assert_eq!(s.extension_count, 4);
    assert_eq!(s.uninterpreted_critical_extensions, 0);

    #[cfg(not(feature = "fingerprint"))]
    assert_eq!(s.fingerprint_sha256, None);
}

#[cfg(feature = "fingerprint")]
#[test]
fn fingerprint_matches_sha256_of_der() {
    use sha2::{Digest, Sha256};
    let der = CertSpec::leaf().build();
    let s = parse_certificate(&der).unwrap();
    let expected = Sha256::digest(&der);
    assert_eq!(s.fingerprint_sha256.as_ref().map(|f| &f[..]), Some(expected.as_slice()));
    assert_eq!(
        embedded_sec_certificate_summary::sha256_fingerprint(&der)[..],
        expected[..]
    );
}

#[test]
fn ec_p256_key() {
    let mut spec = CertSpec::leaf();
    spec.spki = ec_spki(OID_P256);
    spec.tbs_sig_oid = OID_ECDSA_SHA256.to_vec();
    spec.outer_sig_oid = OID_ECDSA_SHA256.to_vec();
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(s.public_key.algorithm, PublicKeyAlgorithm::Ec);
    assert_eq!(s.public_key.curve, Some(NamedCurve::P256));
    assert_eq!(s.public_key.key_bits, Some(256));
    assert_eq!(s.signature_algorithm, SignatureAlgorithm::EcdsaWithSha256);
}

#[test]
fn ec_unknown_curve_has_no_size() {
    let mut spec = CertSpec::leaf();
    spec.spki = ec_spki(&[0x2B, 0x06, 0x01]);
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(s.public_key.curve, Some(NamedCurve::Unknown));
    assert_eq!(s.public_key.key_bits, None);
}

#[test]
fn ed25519_key() {
    let mut spec = CertSpec::leaf();
    spec.spki = ed25519_spki();
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(s.public_key.algorithm, PublicKeyAlgorithm::Ed25519);
    assert_eq!(s.public_key.key_bits, Some(256));
}

#[test]
fn short_rsa_key_size_reported() {
    let mut spec = CertSpec::leaf();
    spec.spki = rsa_spki(1024);
    assert_eq!(parse_certificate(&spec.build()).unwrap().public_key.key_bits, Some(1024));
}

#[test]
fn v1_without_extensions() {
    let mut spec = CertSpec::leaf();
    spec.version = None;
    spec.extensions.clear();
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(s.version, CertificateVersion::V1);
    assert_eq!(s.extension_count, 0);
    assert!(s.basic_constraints.is_none());
    assert!(s.subject_alt_names.is_none());
}

#[test]
fn unknown_version_value_is_kept() {
    let mut spec = CertSpec::leaf();
    spec.version = Some(vec![0x05]);
    assert_eq!(
        parse_certificate(&spec.build()).unwrap().version,
        CertificateVersion::Other(5)
    );
}

#[test]
fn version_out_of_range_is_rejected() {
    let mut spec = CertSpec::leaf();
    spec.version = Some(vec![0x01, 0x00]); // 256
    assert_eq!(parse_certificate(&spec.build()), Err(Error::InvalidVersion));
    spec.version = Some(vec![0xFF]); // -1
    assert_eq!(parse_certificate(&spec.build()), Err(Error::InvalidVersion));
}

#[test]
fn self_issued_ca() {
    let mut spec = CertSpec::leaf();
    spec.subject = spec.issuer.clone();
    spec.extensions = vec![extension(
        OID_BASIC_CONSTRAINTS,
        true,
        &basic_constraints(true, Some(1)),
    )];
    let s = parse_certificate(&spec.build()).unwrap();
    assert!(s.self_issued);
    assert!(s.is_ca());
    assert_eq!(s.basic_constraints.unwrap().path_len, Some(1));
}

#[test]
fn generalized_time_after_2049() {
    let mut spec = CertSpec::leaf();
    spec.not_after = gen_time("20500101000000Z");
    // 1970..2050: 80*365 + 20 leap days = 29220 days → 2_524_608_000 s.
    assert_eq!(
        parse_certificate(&spec.build()).unwrap().validity.not_after,
        2_524_608_000
    );
}

#[test]
fn invalid_time_is_rejected() {
    let mut spec = CertSpec::leaf();
    spec.not_before = utc("251301000000Z");
    assert_eq!(parse_certificate(&spec.build()), Err(Error::InvalidTime));
    let mut spec = CertSpec::leaf();
    spec.not_before = tlv(0x04, b"250101000000Z");
    assert!(matches!(
        parse_certificate(&spec.build()),
        Err(Error::UnexpectedTag { .. })
    ));
}

#[test]
fn signature_algorithm_mismatch_is_flagged() {
    let mut spec = CertSpec::leaf();
    spec.outer_sig_oid = OID_SHA1_RSA.to_vec();
    let s = parse_certificate(&spec.build()).unwrap();
    assert!(!s.signature_algorithms_match);
    assert_eq!(s.signature_algorithm, SignatureAlgorithm::Sha1WithRsa);
}

#[test]
fn unknown_signature_oid_is_kept_raw() {
    let mut spec = CertSpec::leaf();
    let unknown = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x7F];
    spec.outer_sig_oid = unknown.to_vec();
    spec.tbs_sig_oid = unknown.to_vec();
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(s.signature_algorithm, SignatureAlgorithm::Unknown);
    assert_eq!(s.signature_algorithm_oid.as_slice(), &unknown);
}

#[test]
fn duplicate_san_is_rejected() {
    let mut spec = CertSpec::leaf();
    spec.extensions
        .push(extension(OID_SAN, false, &san_dns(&[b"other.example.test"])));
    assert_eq!(parse_certificate(&spec.build()), Err(Error::DuplicateExtension));
}

#[test]
fn unknown_critical_extension_is_counted() {
    let mut spec = CertSpec::leaf();
    spec.extensions.push(extension(OID_CERT_POLICIES, true, &[0x30, 0x00]));
    spec.extensions.push(extension(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0x01], false, &[0x05, 0x00]));
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(s.extension_count, 6);
    assert_eq!(s.uninterpreted_critical_extensions, 1);
}

#[test]
fn many_dns_names_are_counted_and_truncated() {
    let names: Vec<Vec<u8>> = (0..MAX_DNS_NAMES + 3)
        .map(|i| format!("host{i}.example.test").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = names.iter().map(|n| n.as_slice()).collect();
    let mut spec = CertSpec::leaf();
    spec.extensions = vec![extension(OID_SAN, false, &san_dns(&refs))];
    let s = parse_certificate(&spec.build()).unwrap();
    let san = s.subject_alt_names.unwrap();
    assert_eq!(usize::from(san.dns_count), MAX_DNS_NAMES + 3);
    assert_eq!(san.dns_names().len(), MAX_DNS_NAMES);
    assert!(san.dns_names_truncated());
    assert_eq!(san.dns_names()[0].as_str(), Some("host0.example.test"));
}

#[test]
fn long_common_name_is_truncated() {
    let long = vec![b'a'; MAX_CN_LEN + 1];
    let mut spec = CertSpec::leaf();
    spec.subject = name_cn(&long);
    let s = parse_certificate(&spec.build()).unwrap();
    let cn = s.subject.common_name.unwrap();
    assert_eq!(cn.len(), MAX_CN_LEN);
    assert!(cn.is_truncated());
    // Raw name (> MAX_NAME_LEN? no: 65 + headers < 128) kept untruncated.
    assert!(!s.subject.raw.is_truncated());
}

#[test]
fn too_many_extensions_hit_limit() {
    let mut spec = CertSpec::leaf();
    spec.extensions = (0..=MAX_EXTENSIONS)
        .map(|i| extension(&[0x2B, 0x06, 0x01, 0x04, 0x01, (i % 100) as u8], false, &[0x05, 0x00]))
        .collect();
    assert_eq!(parse_certificate(&spec.build()), Err(Error::LimitExceeded));
}

#[test]
fn exactly_max_extensions_is_accepted() {
    let mut spec = CertSpec::leaf();
    spec.extensions = (0..MAX_EXTENSIONS)
        .map(|i| extension(&[0x2B, 0x06, 0x01, 0x04, 0x01, (i % 100) as u8], false, &[0x05, 0x00]))
        .collect();
    let s = parse_certificate(&spec.build()).unwrap();
    assert_eq!(usize::from(s.extension_count), MAX_EXTENSIONS);
}

#[test]
fn every_truncation_is_an_error() {
    let der = CertSpec::leaf().build();
    for cut in 0..der.len() {
        assert!(
            parse_certificate(&der[..cut]).is_err(),
            "prefix of length {cut} must not parse"
        );
    }
}

#[test]
fn trailing_data_is_rejected() {
    let mut der = CertSpec::leaf().build();
    der.push(0x00);
    assert_eq!(parse_certificate(&der), Err(Error::TrailingData));
}

#[test]
fn indefinite_and_non_minimal_lengths() {
    assert_eq!(parse_certificate(&[0x30, 0x80, 0x00, 0x00]), Err(Error::IndefiniteLength));
    assert_eq!(parse_certificate(&[0x30, 0x81, 0x01, 0x00]), Err(Error::NonMinimalLength));
    assert_eq!(parse_certificate(&[0x3F, 0x00]), Err(Error::UnsupportedTag));
    assert_eq!(parse_certificate(&[]), Err(Error::Truncated));
    assert_eq!(
        parse_certificate(&[0x31, 0x00]),
        Err(Error::UnexpectedTag { expected: 0x30, found: 0x31 })
    );
}

#[test]
fn debug_output_redacts_names() {
    let der = CertSpec::leaf().build();
    let s = parse_certificate(&der).unwrap();
    let text = format!("{s:?}");
    assert!(!text.contains("example.test"));
    assert!(!text.contains("Synthetic Test CA"));
}
