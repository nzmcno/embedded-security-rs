//! Revocation lookup: every caveat, issuer attribution, entry selection.

mod common;

use common::*;
use embedded_sec_crl_inspect::{
    parse_crl, Caveat, CrlReason, Integer, Lookup, LookupQuery,
};

/// Typed empty list for comparisons.
const NONE: [Caveat; 0] = [];
const LISTED: &[u8] = &[0x05];
const UNLISTED: &[u8] = &[0x06];

/// A query for which the clean CRL raises no caveat.
fn query<'q>(serial: &'q [u8], issuer: &'q [u8]) -> LookupQuery<'q> {
    LookupQuery::new(Integer::from_unsigned_be(serial), issuer, NOW).signature_verified_by_caller()
}

/// Caveats of a lookup for an unlisted serial, with everything else in order.
fn caveats_of(spec: &CrlSpec) -> Vec<Caveat> {
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let issuer = crl_issuer();
    let answer = crl.lookup(&query(UNLISTED, &issuer));
    let caveats: Vec<Caveat> = answer.caveats().iter().collect();
    // The clean answer and "no caveats" must always coincide.
    assert_eq!(matches!(answer, Lookup::NotListed), caveats.is_empty());
    assert_eq!(
        matches!(answer, Lookup::Inconclusive { .. }),
        !caveats.is_empty()
    );
    caveats
}

#[test]
fn clean_crl_gives_a_clean_not_listed() {
    assert_eq!(caveats_of(&CrlSpec::clean()), NONE);
}

#[test]
fn listed_serial_is_found_with_its_reason() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let issuer = crl_issuer();
    match crl.lookup(&query(LISTED, &issuer)) {
        Lookup::Listed { entry, caveats } => {
            assert_eq!(entry.reason, Some(CrlReason::KeyCompromise));
            assert_eq!(entry.revocation_date.unix_seconds, REVOKED_AT_1);
            assert!(caveats.is_empty());
        }
        other => panic!("unexpected answer {other:?}"),
    }
}

#[test]
fn serial_comparison_is_canonical() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let issuer = crl_issuer();
    let ask = |serial: Integer<'_>| {
        let query = LookupQuery::new(serial, &issuer, NOW).signature_verified_by_caller();
        matches!(crl.lookup(&query), Lookup::Listed { .. })
    };
    // The CRL lists 128 as DER content 00 80.
    assert!(ask(Integer::from_unsigned_be(&[0x80])));
    assert!(ask(Integer::from_unsigned_be(&[0x00, 0x00, 0x80])));
    assert!(ask(Integer::from_der_content(&[0x00, 0x80]).unwrap()));
    // DER content 80 is -128, a different serial (see the next test).
    assert!(!ask(Integer::from_der_content(&[0x80]).unwrap()));
    // 05 00 is 1280, not 5.
    assert!(!ask(Integer::from_unsigned_be(&[0x05, 0x00])));
}

#[test]
fn forgotten_sign_octet_is_never_a_false_all_clear() {
    let issuer = crl_issuer();
    let lookup = |listed: &[u8], queried: Integer<'_>| -> (bool, Vec<Caveat>) {
        let der = CrlSpec::with_entries(vec![entry(listed, &[reason(1)])]).build();
        let crl = parse_crl(&der).unwrap();
        let query = LookupQuery::new(queried, &issuer, NOW).signature_verified_by_caller();
        let answer = crl.lookup(&query);
        let not_listed = matches!(answer, Lookup::NotListed);
        assert!(not_listed || matches!(answer, Lookup::Inconclusive { .. }));
        (not_listed, answer.caveats().iter().collect())
    };
    // (without, with the sign octet), both as DER INTEGER content.
    let pairs: [(&[u8], &[u8]); 5] = [
        (&[0x80], &[0x00, 0x80]),
        (&[0x9A, 0x01], &[0x00, 0x9A, 0x01]),
        (&[0xFF, 0x7F], &[0x00, 0xFF, 0x7F]),
        // Over-long negative forms, reduced to 80 when parsed.
        (&[0xFF, 0x80], &[0x00, 0xFF, 0x80]),
        (&[0xFF, 0xFF, 0x80], &[0x00, 0xFF, 0xFF, 0x80]),
    ];
    let expected = (false, vec![Caveat::SerialSignMismatch]);
    for (short, full) in pairs {
        // Either side can be the badly encoded one.
        assert_eq!(lookup(short, Integer::from_der_content(full).unwrap()), expected);
        assert_eq!(lookup(full, Integer::from_der_content(short).unwrap()), expected);
        // Hex output of a tool, read as a magnitude.
        assert_eq!(lookup(short, Integer::from_unsigned_be(short)), expected);
    }
    // Other octets are still a plain "not listed".
    let clear = (true, Vec::new());
    assert_eq!(lookup(&[0x80], Integer::from_unsigned_be(&[0x81])), clear);
    assert_eq!(lookup(&[0xFF, 0x7F], Integer::from_unsigned_be(&[0x7F])), clear);
}

#[test]
fn sign_mismatch_accompanies_an_exact_match() {
    let issuer = crl_issuer();
    let entries = vec![entry(&[0x80], &[reason(4)]), entry(&[0x00, 0x80], &[reason(1)])];
    let der = CrlSpec::with_entries(entries).build();
    let crl = parse_crl(&der).unwrap();
    match crl.lookup(&query(&[0x80], &issuer)) {
        Lookup::Listed { entry, caveats } => {
            assert_eq!(entry.reason, Some(CrlReason::KeyCompromise));
            assert_eq!(
                caveats.iter().collect::<Vec<_>>(),
                [Caveat::SerialSignMismatch]
            );
        }
        other => panic!("unexpected answer {other:?}"),
    }
}

#[test]
fn sign_mismatch_follows_the_entry_issuer() {
    // Serial 80 without its sign octet, listed under "CA B" only.
    let mut spec = CrlSpec::with_entries(vec![
        entry(&[5], &[]),
        entry(&[0x80], &[certificate_issuer(&name("CA B"))]),
    ]);
    spec.extensions.push(idp(&IDP_INDIRECT));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let has_caveat = |issuer: &[u8]| {
        crl.lookup(&query(&[0x80], issuer))
            .caveats()
            .contains(Caveat::SerialSignMismatch)
    };
    assert!(has_caveat(&name("CA B")));
    assert!(!has_caveat(&name("CA C")));
    assert!(!has_caveat(&crl_issuer()));
}

#[test]
fn unverified_signature_never_yields_not_listed() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let issuer = crl_issuer();
    let query = LookupQuery::new(Integer::from_unsigned_be(UNLISTED), &issuer, NOW);
    let answer = crl.lookup(&query);
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert_eq!(
        answer.caveats().iter().collect::<Vec<_>>(),
        [Caveat::SignatureNotVerified]
    );
    assert!(answer.entry().is_none());
    assert!(crl.lookup(&query.signature_verified_by_caller()).caveats().is_empty());
}

#[test]
fn serial_only_query_finds_entries_but_never_clears_a_certificate() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let expected = [Caveat::TimeNotChecked, Caveat::IssuerNotChecked];

    let query = LookupQuery::serial_only(Integer::from_unsigned_be(UNLISTED))
        .signature_verified_by_caller();
    let answer = crl.lookup(&query);
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert_eq!(answer.caveats().iter().collect::<Vec<_>>(), expected);

    let query = LookupQuery::serial_only(Integer::from_unsigned_be(LISTED))
        .signature_verified_by_caller();
    let answer = crl.lookup(&query);
    assert!(matches!(answer, Lookup::Listed { .. }));
    assert_eq!(answer.caveats().iter().collect::<Vec<_>>(), expected);
}

#[test]
fn freshness_boundaries_and_skew() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let issuer = crl_issuer();
    let caveats = |now: i64, skew: u32| -> Vec<Caveat> {
        let query = LookupQuery::new(Integer::from_unsigned_be(UNLISTED), &issuer, now)
            .signature_verified_by_caller()
            .with_clock_skew(skew);
        crl.lookup(&query).caveats().iter().collect()
    };
    assert_eq!(caveats(NEXT_UPDATE, 0), NONE);
    assert_eq!(caveats(NEXT_UPDATE + 1, 0), [Caveat::Stale]);
    assert_eq!(caveats(NEXT_UPDATE + 60, 60), NONE);
    assert_eq!(caveats(NEXT_UPDATE + 61, 60), [Caveat::Stale]);
    assert_eq!(caveats(THIS_UPDATE, 0), NONE);
    assert_eq!(caveats(THIS_UPDATE - 1, 0), [Caveat::ThisUpdateInFuture]);
    assert_eq!(caveats(THIS_UPDATE - 60, 60), NONE);
    assert_eq!(caveats(THIS_UPDATE - 61, 60), [Caveat::ThisUpdateInFuture]);
}

#[test]
fn missing_and_inconsistent_next_update() {
    let mut spec = CrlSpec::clean();
    spec.next_update = None;
    assert_eq!(caveats_of(&spec), [Caveat::NextUpdateMissing]);
    // nextUpdate one day before thisUpdate; NOW is after both.
    spec.next_update = Some(utc("251231000000Z"));
    assert_eq!(caveats_of(&spec), [Caveat::Stale, Caveat::InconsistentTimes]);
}

#[test]
fn delta_crl() {
    let spec = CrlSpec::with_extension(delta_indicator(3));
    assert_eq!(caveats_of(&spec), [Caveat::DeltaCrl]);
}

#[test]
fn issuing_distribution_point_limits_the_scope() {
    // onlyContainsUserCerts TRUE.
    let spec = CrlSpec::with_extension(idp(&[0x81, 0x01, 0xFF]));
    assert_eq!(caveats_of(&spec), [Caveat::ScopedByIdp]);

    // A caller that matched the scope itself can clear just that caveat.
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let issuer = crl_issuer();
    let caveats = crl.lookup(&query(UNLISTED, &issuer)).caveats();
    assert!(caveats.without(Caveat::ScopedByIdp).is_empty());
}

#[test]
fn unknown_critical_extensions() {
    let spec = CrlSpec::with_extension(extension(OID_PRIVATE, true, &[0x05, 0x00]));
    assert_eq!(caveats_of(&spec), [Caveat::UnsupportedCriticalExtension]);
    let spec = CrlSpec::with_extension(extension(OID_PRIVATE, false, &[0x05, 0x00]));
    assert_eq!(caveats_of(&spec), NONE);

    // On an unrelated entry: RFC 5280 §5.3 rules out the CRL as a whole.
    let critical = extension(OID_PRIVATE, true, &[0x05, 0x00]);
    let spec = CrlSpec::with_entries(vec![entry(LISTED, &[critical])]);
    assert_eq!(caveats_of(&spec), [Caveat::UnsupportedCriticalExtension]);

    // Recognised but not processed, marked critical.
    let spec = CrlSpec::with_extension(extension(OID_ISSUER_ALT_NAME, true, &[0x30, 0x00]));
    assert_eq!(caveats_of(&spec), [Caveat::UnsupportedCriticalExtension]);
}

#[test]
fn unknown_version_and_algorithm_mismatch() {
    let mut spec = CrlSpec::clean();
    spec.version = Some(vec![2]);
    assert_eq!(caveats_of(&spec), [Caveat::UnknownVersion]);

    let mut spec = CrlSpec::clean();
    spec.outer_algorithm = alg(OID_ECDSA_SHA384);
    assert_eq!(caveats_of(&spec), [Caveat::SignatureAlgorithmMismatch]);
}

#[test]
fn issuer_mismatch() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let other = name("Other CA");

    let answer = crl.lookup(&query(UNLISTED, &other));
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert_eq!(
        answer.caveats().iter().collect::<Vec<_>>(),
        [Caveat::IssuerMismatch]
    );

    // Serial 5 of another CA is not revoked by this CRL, but the hit is
    // reported because names are only compared as bytes.
    let answer = crl.lookup(&query(LISTED, &other));
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert_eq!(
        answer.caveats().iter().collect::<Vec<_>>(),
        [Caveat::IssuerMismatch, Caveat::SerialListedElsewhere]
    );
}

#[test]
fn same_name_in_another_string_type_is_never_a_false_all_clear() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let printable = name_as(0x13, "CRL Test CA");
    let answer = crl.lookup(&query(LISTED, &printable));
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert!(answer.caveats().contains(Caveat::SerialListedElsewhere));
}

/// Entries of an indirect CRL:
/// 0: serial 5, no certificateIssuer         → CRL issuer
/// 1: serial 5, certificateIssuer "CA B"     → CA B
/// 2: serial 7, no certificateIssuer         → CA B (inherited)
/// 3: serial 7, certificateIssuer "CA C"     → CA C
fn indirect_spec() -> CrlSpec {
    let mut spec = CrlSpec::with_entries(vec![
        entry(&[5], &[reason(1)]),
        entry(&[5], &[certificate_issuer(&name("CA B")), reason(3)]),
        entry(&[7], &[reason(4)]),
        entry(&[7], &[certificate_issuer(&name("CA C")), reason(5)]),
    ]);
    spec.extensions.push(idp(&IDP_INDIRECT));
    spec
}

#[test]
fn indirect_crl_attributes_entries_to_their_issuer() {
    let der = indirect_spec().build();
    let crl = parse_crl(&der).unwrap();
    assert!(crl.is_indirect());
    let reason_for = |issuer: &str, serial: u8| -> Option<CrlReason> {
        let issuer = name(issuer);
        let serial = [serial];
        let answer = crl.lookup(&query(&serial, &issuer));
        assert!(answer.caveats().contains(Caveat::IndirectCrl));
        assert!(answer.caveats().contains(Caveat::ScopedByIdp));
        assert!(!answer.caveats().contains(Caveat::IssuerMismatch));
        assert!(!answer.caveats().contains(Caveat::MultipleEntries));
        answer.entry().and_then(|entry| entry.reason)
    };
    assert_eq!(reason_for("CRL Test CA", 5), Some(CrlReason::KeyCompromise));
    assert_eq!(reason_for("CA B", 5), Some(CrlReason::AffiliationChanged));
    // Inherited from the preceding entry (RFC 5280 §5.3.3).
    assert_eq!(reason_for("CA B", 7), Some(CrlReason::Superseded));
    assert_eq!(reason_for("CA C", 7), Some(CrlReason::CessationOfOperation));
    // The same serials under other issuers are not hits.
    assert_eq!(reason_for("CRL Test CA", 7), None);
    assert_eq!(reason_for("CA C", 5), None);
}

#[test]
fn indirect_crl_never_clears_a_certificate_on_its_own() {
    let der = indirect_spec().build();
    let crl = parse_crl(&der).unwrap();
    let issuer = name("CA B");
    let answer = crl.lookup(&query(UNLISTED, &issuer));
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert_eq!(
        answer.caveats().iter().collect::<Vec<_>>(),
        [Caveat::ScopedByIdp, Caveat::IndirectCrl]
    );
}

#[test]
fn entry_issuer_without_a_directory_name_is_ambiguous() {
    // certificateIssuer { URI "u" }: no DN to compare.
    let uri_only = extension(OID_CERT_ISSUER, true, &[0x30, 0x03, 0x86, 0x01, 0x75]);
    let mut spec = CrlSpec::with_entries(vec![entry(&[5], &[uri_only])]);
    spec.extensions.push(idp(&IDP_INDIRECT));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let issuer = crl_issuer();
    let answer = crl.lookup(&query(LISTED, &issuer));
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert!(answer.caveats().contains(Caveat::SerialListedElsewhere));
    // Another serial is unaffected.
    let answer = crl.lookup(&query(UNLISTED, &issuer));
    assert!(!answer.caveats().contains(Caveat::SerialListedElsewhere));
}

#[test]
fn certificate_issuer_in_a_crl_not_marked_indirect() {
    let spec = CrlSpec::with_entries(vec![entry(
        &[5],
        &[certificate_issuer(&name("CA B"))],
    )]);
    assert_eq!(
        caveats_of(&spec),
        [Caveat::CertificateIssuerOutsideIndirect]
    );
    // The attribution itself is doubtful, so a hit on the serial is reported.
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let issuer = crl_issuer();
    let answer = crl.lookup(&query(LISTED, &issuer));
    assert!(matches!(answer, Lookup::Inconclusive { .. }));
    assert!(answer.caveats().contains(Caveat::SerialListedElsewhere));
}

#[test]
fn remove_from_crl_is_not_reported_as_listed() {
    let mut spec = CrlSpec::with_entries(vec![entry(&[5], &[reason(8)])]);
    let issuer = crl_issuer();

    // In a base CRL the reason is invalid.
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let answer = crl.lookup(&query(LISTED, &issuer));
    assert!(matches!(answer, Lookup::RemovedFromCrl { .. }));
    assert_eq!(
        answer.caveats().iter().collect::<Vec<_>>(),
        [Caveat::RemoveFromCrlInBase]
    );

    // In a delta CRL it is regular.
    spec.extensions.push(delta_indicator(3));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    let answer = crl.lookup(&query(LISTED, &issuer));
    assert!(matches!(answer, Lookup::RemovedFromCrl { .. }));
    assert_eq!(
        answer.caveats().iter().collect::<Vec<_>>(),
        [Caveat::DeltaCrl]
    );
}

#[test]
fn a_revoking_entry_wins_over_remove_from_crl() {
    let issuer = crl_issuer();
    for reasons in [[8, 1], [1, 8]] {
        let entries = reasons.iter().map(|&r| entry(&[5], &[reason(r)])).collect();
        let der = CrlSpec::with_entries(entries).build();
        let crl = parse_crl(&der).unwrap();
        match crl.lookup(&query(LISTED, &issuer)) {
            Lookup::Listed { entry, caveats } => {
                assert_eq!(entry.reason, Some(CrlReason::KeyCompromise));
                assert!(caveats.contains(Caveat::MultipleEntries));
            }
            other => panic!("unexpected answer {other:?}"),
        }
    }
}

#[test]
fn first_of_several_revoking_entries_is_returned() {
    let issuer = crl_issuer();
    let entries = vec![entry(&[5], &[reason(4)]), entry(&[5], &[reason(1)])];
    let der = CrlSpec::with_entries(entries).build();
    let crl = parse_crl(&der).unwrap();
    let answer = crl.lookup(&query(LISTED, &issuer));
    assert_eq!(
        answer.entry().and_then(|e| e.reason),
        Some(CrlReason::Superseded)
    );
}

#[test]
fn hold_counts_as_listed() {
    let issuer = crl_issuer();
    let der = CrlSpec::with_entries(vec![entry(&[5], &[reason(6)])]).build();
    let crl = parse_crl(&der).unwrap();
    assert!(matches!(
        crl.lookup(&query(LISTED, &issuer)),
        Lookup::Listed { .. }
    ));
}

#[test]
fn debug_output_hides_the_issuer() {
    let issuer = crl_issuer();
    let text = format!("{:?}", query(LISTED, &issuer));
    assert!(text.contains("has_issuer: true") && text.contains("signature_verified: true"));
    // 67 is 'C', the first octet of the common name.
    assert!(!text.contains("67"));
}
