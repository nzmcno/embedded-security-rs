//! Every finding, present and absent.

mod common;

use common::*;
use embedded_sec_crl_inspect::{
    assess, parse_crl, AssessPolicy, DuplicateCheck, Finding, SignatureAlgorithm,
};

/// Typed empty list for comparisons.
const NONE: [Finding; 0] = [];

fn findings_with(spec: &CrlSpec, policy: &AssessPolicy<'_>) -> Vec<Finding> {
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assess(&crl, policy).iter().copied().collect()
}

fn findings(spec: &CrlSpec) -> Vec<Finding> {
    findings_with(spec, &AssessPolicy::new(NOW))
}

/// The "off" case for every finding.
#[test]
fn clean_crl_has_no_findings() {
    let issuer = crl_issuer();
    let policy = AssessPolicy::new(NOW).with_expected_issuer(&issuer);
    assert_eq!(findings_with(&CrlSpec::clean(), &policy), NONE);
}

#[test]
fn stale_boundary_and_skew() {
    let spec = CrlSpec::clean();
    let at = |now: i64, skew: u32| {
        findings_with(&spec, &AssessPolicy::new(now).with_clock_skew(skew))
    };
    assert_eq!(at(NEXT_UPDATE, 0), NONE);
    let now = NEXT_UPDATE + 1;
    let stale = Finding::Stale { next_update: NEXT_UPDATE, now };
    assert_eq!(at(now, 0), [stale]);
    assert_eq!(at(now, 1), NONE);
}

#[test]
fn this_update_in_the_future() {
    let spec = CrlSpec::clean();
    let at = |now: i64, skew: u32| {
        findings_with(&spec, &AssessPolicy::new(now).with_clock_skew(skew))
    };
    assert_eq!(at(THIS_UPDATE, 0), NONE);
    let now = THIS_UPDATE - 1;
    let future = Finding::ThisUpdateInFuture { this_update: THIS_UPDATE, now };
    assert_eq!(at(now, 0), [future]);
    assert_eq!(at(now, 1), NONE);
}

#[test]
fn next_update_missing() {
    let mut spec = CrlSpec::clean();
    spec.next_update = None;
    assert_eq!(findings(&spec), [Finding::NextUpdateMissing]);
}

#[test]
fn next_update_before_this_update() {
    let mut spec = CrlSpec::clean();
    spec.next_update = Some(utc("251231000000Z"));
    let next_update = THIS_UPDATE - 86_400;
    assert_eq!(
        findings(&spec),
        [
            Finding::Stale { next_update, now: NOW },
            Finding::NextUpdateBeforeThisUpdate { this_update: THIS_UPDATE, next_update },
        ]
    );
    // Equal times are consistent (and stale at NOW).
    spec.next_update = Some(spec.this_update.clone());
    assert_eq!(
        findings(&spec),
        [Finding::Stale { next_update: THIS_UPDATE, now: NOW }]
    );
}

#[test]
fn invalid_version() {
    let mut spec = CrlSpec::clean();
    spec.version = Some(vec![0]);
    assert_eq!(findings(&spec), [Finding::InvalidVersion(0)]);
}

#[test]
fn v1_with_extensions() {
    let mut spec = CrlSpec::clean();
    spec.version = None;
    assert_eq!(
        findings(&spec),
        [Finding::ExtensionsInV1 { crl_extensions: true, entries: 1 }]
    );
    // Entry extensions alone are enough.
    spec.extensions.clear();
    assert_eq!(
        findings(&spec),
        [Finding::ExtensionsInV1 { crl_extensions: false, entries: 1 }]
    );
    // With a crlExtensions field, its missing members are reported.
    spec.extensions = vec![crl_number(7)];
    assert_eq!(
        findings(&spec),
        [
            Finding::ExtensionsInV1 { crl_extensions: true, entries: 1 },
            Finding::KeyIdentifierMissing,
        ]
    );
}

#[test]
fn genuine_v1_gets_one_version_finding() {
    let mut spec = CrlSpec::clean();
    spec.version = None;
    spec.extensions.clear();
    spec.revoked = vec![entry(&[5], &[])];
    // Not also CRL-NO-CRL-NUMBER and CRL-NO-KEY-ID: v1 has no field for them.
    assert_eq!(findings(&spec), [Finding::Version1]);
    // The same content as v2 does lack them.
    spec.version = Some(vec![1]);
    assert_eq!(
        findings(&spec),
        [Finding::CrlNumberMissing, Finding::KeyIdentifierMissing]
    );
}

#[test]
fn unknown_critical_extension() {
    let critical = extension(OID_PRIVATE, true, &[0x05, 0x00]);
    let mut spec = CrlSpec::with_extension(critical.clone());
    assert_eq!(
        findings(&spec),
        [Finding::UnknownCriticalExtension { crl_extensions: 1, entries: 0 }]
    );
    spec.revoked = vec![entry(&[5], &[critical])];
    assert_eq!(
        findings(&spec),
        [Finding::UnknownCriticalExtension { crl_extensions: 1, entries: 1 }]
    );
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let oid = crl.first_unprocessed_critical_extension().unwrap();
    assert_eq!(oid.to_string(), "2.999.1");

    let spec = CrlSpec::with_extension(extension(OID_PRIVATE, false, &[0x05, 0x00]));
    assert_eq!(findings(&spec), NONE);
}

#[test]
fn wrong_criticality() {
    // CRL Number must be non-critical, the Delta CRL Indicator critical.
    let mut spec = CrlSpec::clean();
    spec.extensions = vec![aki(), extension(OID_CRL_NUMBER, true, &[0x02, 0x01, 0x07])];
    assert_eq!(
        findings(&spec),
        [Finding::WrongCriticality { crl_extensions: 1, entries: 0 }]
    );
    let spec = CrlSpec::with_extension(extension(OID_DELTA, false, &[0x02, 0x01, 0x03]));
    assert_eq!(
        findings(&spec),
        [
            Finding::WrongCriticality { crl_extensions: 1, entries: 0 },
            Finding::DeltaCrl,
        ]
    );
    // A critical reasonCode, on one of two entries.
    let critical = extension(OID_REASON, true, &[0x0A, 0x01, 0x01]);
    let spec = CrlSpec::with_entries(vec![entry(&[5], &[critical]), entry(&[6], &[reason(1)])]);
    assert_eq!(
        findings(&spec),
        [Finding::WrongCriticality { crl_extensions: 0, entries: 1 }]
    );
}

#[test]
fn critical_freshest_crl_is_both_wrong_and_unprocessed() {
    let spec = CrlSpec::with_extension(extension(OID_FRESHEST, true, &[0x30, 0x00]));
    assert_eq!(
        findings(&spec),
        [
            Finding::UnknownCriticalExtension { crl_extensions: 1, entries: 0 },
            Finding::WrongCriticality { crl_extensions: 1, entries: 0 },
        ]
    );
    let spec = CrlSpec::with_extension(extension(OID_FRESHEST, false, &[0x30, 0x00]));
    assert_eq!(findings(&spec), NONE);
    let der = spec.build();
    assert!(parse_crl(&der).unwrap().extensions().has_freshest_crl);
}

#[test]
fn duplicate_serials() {
    // Sorted: neighbours 1 and 2 are equal, with different encodings.
    let spec = CrlSpec::with_entries(vec![
        entry(&[4], &[]),
        entry(&[5], &[]),
        entry(&[0x00, 0x05], &[]),
    ]);
    assert_eq!(
        findings(&spec),
        [
            Finding::DuplicateSerial { first: 1, second: 2 },
            Finding::NonMinimalSerial { entries: 1 },
        ]
    );
    // Unsorted: 0 and 2.
    let spec = CrlSpec::with_entries(vec![entry(&[9], &[]), entry(&[5], &[]), entry(&[9], &[])]);
    assert_eq!(
        findings(&spec),
        [Finding::DuplicateSerial { first: 0, second: 2 }]
    );
    // Unsorted without duplicates is fine: RFC 5280 requires no order.
    let spec = CrlSpec::with_entries(vec![entry(&[9], &[]), entry(&[5], &[]), entry(&[7], &[])]);
    assert_eq!(findings(&spec), NONE);
}

#[test]
fn duplicate_check_budget() {
    // Three unsorted unique entries need 2 + 1 = 3 comparisons.
    let spec = CrlSpec::with_entries(vec![entry(&[9], &[]), entry(&[5], &[]), entry(&[7], &[])]);
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.find_duplicate(3), DuplicateCheck::Unique);
    assert_eq!(crl.find_duplicate(2), DuplicateCheck::BudgetExhausted);
    assert_eq!(crl.find_duplicate(0), DuplicateCheck::BudgetExhausted);
    let policy = AssessPolicy::new(NOW).with_duplicate_check_budget(2);
    assert_eq!(
        findings_with(&spec, &policy),
        [Finding::DuplicateCheckIncomplete]
    );
    // Sorted CRLs need no budget.
    let crl = parse_crl(&HAND_BUILT).unwrap();
    assert_eq!(crl.find_duplicate(0), DuplicateCheck::Unique);
}

#[test]
fn same_serial_under_different_issuers_is_not_a_duplicate() {
    let mut spec = CrlSpec::with_entries(vec![
        entry(&[5], &[]),
        entry(&[5], &[certificate_issuer(&name("CA B"))]),
    ]);
    spec.extensions.push(idp(&IDP_INDIRECT));
    assert_eq!(
        findings(&spec),
        [Finding::ScopedByIdp, Finding::IndirectCrl]
    );
    // Naming the CRL issuer explicitly is the same as the default.
    spec.revoked = vec![
        entry(&[5], &[]),
        entry(&[5], &[certificate_issuer(&crl_issuer())]),
    ];
    assert_eq!(
        findings(&spec),
        [
            Finding::DuplicateSerial { first: 0, second: 1 },
            Finding::ScopedByIdp,
            Finding::IndirectCrl,
        ]
    );
}

#[test]
fn delta_crl_and_remove_from_crl() {
    let mut spec = CrlSpec::with_entries(vec![entry(&[5], &[reason(8)])]);
    assert_eq!(
        findings(&spec),
        [Finding::RemoveFromCrlInBase { entries: 1 }]
    );
    spec.extensions.push(delta_indicator(3));
    assert_eq!(findings(&spec), [Finding::DeltaCrl]);
}

#[test]
fn issuer_mismatch() {
    let other = name("Other CA");
    let policy = AssessPolicy::new(NOW).with_expected_issuer(&other);
    assert_eq!(
        findings_with(&CrlSpec::clean(), &policy),
        [Finding::IssuerMismatch]
    );
}

#[test]
fn signature_algorithms() {
    let mut spec = CrlSpec::clean();
    spec.outer_algorithm = alg(OID_ECDSA_SHA384);
    assert_eq!(findings(&spec), [Finding::SignatureAlgorithmMismatch]);
    for (oid, algorithm) in [
        (OID_SHA1_RSA, SignatureAlgorithm::Sha1WithRsa),
        (OID_MD5_RSA, SignatureAlgorithm::Md5WithRsa),
    ] {
        spec.tbs_algorithm = alg(oid);
        spec.outer_algorithm = alg(oid);
        assert_eq!(
            findings(&spec),
            [Finding::WeakSignatureAlgorithm(algorithm)]
        );
    }
}

#[test]
fn signature_hash_that_cannot_be_told() {
    for (oid, algorithm) in [
        (OID_RSA_PSS, SignatureAlgorithm::RsaPss),
        (OID_PRIVATE, SignatureAlgorithm::Unknown),
    ] {
        let mut spec = CrlSpec::clean();
        spec.tbs_algorithm = alg(oid);
        spec.outer_algorithm = alg(oid);
        assert_eq!(findings(&spec), [Finding::SignatureHashUnknown(algorithm)]);
    }
}

#[test]
fn missing_crl_number_and_key_identifier() {
    let mut spec = CrlSpec::clean();
    spec.extensions = vec![aki()];
    assert_eq!(findings(&spec), [Finding::CrlNumberMissing]);
    spec.extensions = vec![crl_number(7)];
    assert_eq!(findings(&spec), [Finding::KeyIdentifierMissing]);
    // An AKI without keyIdentifier does not satisfy §5.2.1.
    spec.extensions = vec![extension(OID_AKI, false, &[0x30, 0x00]), crl_number(7)];
    assert_eq!(findings(&spec), [Finding::KeyIdentifierMissing]);
}

#[test]
fn time_encoding() {
    let mut spec = CrlSpec::clean();
    spec.this_update = gen_time("20260101000000Z");
    assert_eq!(
        findings(&spec),
        [Finding::TimeEncoding { update_times: true, entries: 0 }]
    );
    let spec = CrlSpec::with_entries(vec![entry_with(&[5], &gen_time("20251201000000Z"), &[])]);
    assert_eq!(
        findings(&spec),
        [Finding::TimeEncoding { update_times: false, entries: 1 }]
    );
    // GeneralizedTime for 2049-12-31 is wrong, for 2050-01-01 it is required.
    let mut spec = CrlSpec::clean();
    spec.next_update = Some(gen_time("20491231235959Z"));
    assert_eq!(
        findings(&spec),
        [Finding::TimeEncoding { update_times: true, entries: 0 }]
    );
    spec.next_update = Some(gen_time("20500101000000Z"));
    assert_eq!(findings(&spec), NONE);
}

#[test]
fn unknown_reason() {
    let spec = CrlSpec::with_entries(vec![entry(&[5], &[reason(7)]), entry(&[6], &[reason(11)])]);
    assert_eq!(findings(&spec), [Finding::UnknownReason { entries: 2 }]);
}

#[test]
fn issuing_distribution_point_scope() {
    // onlyContainsCACerts.
    let spec = CrlSpec::with_extension(idp(&[0x82, 0x01, 0xFF]));
    assert_eq!(findings(&spec), [Finding::ScopedByIdp]);
    // onlyContainsUserCerts and onlyContainsCACerts.
    let spec = CrlSpec::with_extension(idp(&[0x81, 0x01, 0xFF, 0x82, 0x01, 0xFF]));
    assert_eq!(
        findings(&spec),
        [Finding::ScopedByIdp, Finding::ConflictingIdpScope]
    );
}

#[test]
fn certificate_issuer_outside_indirect_crl() {
    let spec = CrlSpec::with_entries(vec![entry(&[5], &[certificate_issuer(&name("CA B"))])]);
    assert_eq!(
        findings(&spec),
        [Finding::CertificateIssuerOutsideIndirect { entries: 1 }]
    );
}

#[test]
fn long_entries_cost_more_budget() {
    // One comparison (unsorted pair). The later entry has 3 + (3 + 128) + 15 =
    // 149 octets, which adds 149 / 64 = 2 units.
    let spec = CrlSpec::with_entries(vec![entry(&[0x02; 128], &[]), entry(&[0x01; 128], &[])]);
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.find_duplicate(3), DuplicateCheck::Unique);
    assert_eq!(crl.find_duplicate(2), DuplicateCheck::BudgetExhausted);

    // Redundant octets are decoded too: serial 5 with 127 leading zeros.
    let mut padded = [0u8; 128];
    padded[127] = 5;
    let spec = CrlSpec::with_entries(vec![entry(&[9], &[]), entry(&padded, &[])]);
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.find_duplicate(3), DuplicateCheck::Unique);
    assert_eq!(crl.find_duplicate(2), DuplicateCheck::BudgetExhausted);
}

#[test]
fn issuers_without_a_directory_name() {
    // certificateIssuer { URI "u" } and { URI "v" }.
    let uri = |c: u8| extension(OID_CERT_ISSUER, true, &[0x30, 0x03, 0x86, 0x01, c]);
    let mut spec = CrlSpec::with_entries(vec![
        entry(&[5], &[uri(b'u')]),
        entry(&[5], &[uri(b'v')]),
    ]);
    spec.extensions.push(idp(&IDP_INDIRECT));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.find_duplicate(100), DuplicateCheck::Unique);

    // The third entry inherits "v" and repeats the serial of the second.
    spec.revoked.push(entry(&[5], &[]));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(
        crl.find_duplicate(100),
        DuplicateCheck::Duplicate { first: 1, second: 2 }
    );
}
