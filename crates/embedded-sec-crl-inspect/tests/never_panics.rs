//! Property tests: no input makes the public API panic, and the lookup
//! invariant holds for everything that parses.

mod common;

use common::*;
use embedded_sec_crl_inspect::{
    assess, parse_crl, AssessPolicy, Integer, Lookup, LookupQuery, MAX_FINDINGS,
};
use proptest::prelude::*;

/// A CRL that uses every extension and entry form the crate decodes.
fn rich_crl() -> Vec<u8> {
    let mut spec = CrlSpec::with_entries(vec![
        entry(&[5], &[reason(1)]),
        entry(
            &[5],
            &[
                certificate_issuer(&name("CA B")),
                reason(6),
                extension(OID_INVALIDITY, false, &gen_time("20251115000000Z")),
            ],
        ),
        entry(&[0x00, 0x80], &[extension(OID_PRIVATE, true, &[0x05, 0x00])]),
    ]);
    spec.extensions.push(delta_indicator(3));
    spec.extensions.push(idp(&[
        0xA0, 0x05, 0xA0, 0x03, 0x86, 0x01, 0x75, // distributionPoint
        0x83, 0x02, 0x06, 0x40, // onlySomeReasons
        0x84, 0x01, 0xFF, // indirectCRL
    ]));
    spec.extensions
        .push(extension(OID_FRESHEST, false, &[0x30, 0x00]));
    spec.build()
}

fn exercise(bytes: &[u8], serial: &[u8], now: i64) {
    let Ok(crl) = parse_crl(bytes) else {
        return;
    };
    assert_eq!(crl.raw_der(), bytes);
    let entries = crl.revoked().count();
    assert_eq!(u32::try_from(entries), Ok(crl.entry_stats().count));
    let _ = format!("{crl:?}");

    let findings = assess(&crl, &AssessPolicy::new(now).with_duplicate_check_budget(1000));
    assert!(findings.len() <= MAX_FINDINGS);

    let serial = Integer::from_unsigned_be(serial);
    let unverified = LookupQuery::new(serial, crl.issuer_der(), now);
    assert!(!matches!(crl.lookup(&unverified), Lookup::NotListed));
    let answer = crl.lookup(&unverified.signature_verified_by_caller());
    match answer {
        Lookup::NotListed => assert!(answer.entry().is_none()),
        Lookup::Inconclusive { caveats } => assert!(!caveats.is_empty()),
        _ => assert!(answer.entry().is_some_and(|e| e.serial == serial)),
    }

    // The octets of a listed serial never clear a certificate, whatever sign
    // they are read with.
    if let Some(last) = crl.revoked().last() {
        let octets = Integer::from_unsigned_be(last.serial.canonical_octets());
        let query = LookupQuery::new(octets, crl.issuer_der(), now).signature_verified_by_caller();
        assert!(!matches!(crl.lookup(&query), Lookup::NotListed));
    }
}

#[test]
fn rich_crl_parses() {
    let der = rich_crl();
    let crl = parse_crl(&der).unwrap();
    assert!(crl.is_delta() && crl.is_indirect());
    assert_eq!(crl.entry_stats().count, 3);
    exercise(&der, &[5], NOW);
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        now in any::<i64>(),
    ) {
        exercise(&bytes, &[5], now);
    }

    #[test]
    fn mutated_crl(
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..4),
        serial in proptest::collection::vec(any::<u8>(), 0..24),
        now in any::<i64>(),
    ) {
        let mut der = rich_crl();
        for (index, value) in flips {
            let at = index % der.len();
            der[at] = value;
        }
        exercise(&der, &serial, now);
    }

    #[test]
    fn truncated_crl_with_garbage(
        cut in any::<usize>(),
        tail in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut der = rich_crl();
        der.truncate(cut % (der.len() + 1));
        der.extend_from_slice(&tail);
        exercise(&der, &[0x80], NOW);
    }

    /// Random TBS contents behind valid outer lengths reach deeper code.
    #[test]
    fn arbitrary_tbs_tail(tail in proptest::collection::vec(any::<u8>(), 0..512)) {
        // Keep version, algorithm, issuer and thisUpdate (54 octets).
        let mut tbs = HAND_BUILT[TBS_CONTENT_START..TBS_CONTENT_START + 54].to_vec();
        tbs.extend_from_slice(&tail);
        exercise(&wrap(&tbs, &alg(OID_ECDSA_SHA256)), &[5], NOW);
    }

    /// One side of the comparison lost its sign octet, or neither did.
    #[test]
    fn sign_octet_never_decides_for_not_listed(
        content in proptest::collection::vec(any::<u8>(), 1..24),
    ) {
        let mut signed = vec![0u8];
        signed.extend_from_slice(&content);
        let issuer = crl_issuer();
        for (listed, queried) in [(&content, &signed), (&signed, &content)] {
            let der = CrlSpec::with_entries(vec![entry(listed, &[])]).build();
            let crl = parse_crl(&der).unwrap();
            let serial = Integer::from_der_content(queried).unwrap();
            let query = LookupQuery::new(serial, &issuer, NOW).signature_verified_by_caller();
            prop_assert!(!matches!(crl.lookup(&query), Lookup::NotListed), "false all-clear");
        }
    }

    /// Lookup agrees with a plain u64 comparison for minimal and padded serials.
    #[test]
    fn listed_serial_is_always_found(value in any::<u64>(), padding in 0usize..4) {
        let mut content = vec![0u8; padding + 1];
        content.extend_from_slice(&value.to_be_bytes());
        let der = CrlSpec::with_entries(vec![entry(&content, &[])]).build();
        let crl = parse_crl(&der).unwrap();
        let issuer = crl_issuer();
        let magnitude = value.to_be_bytes();
        let hit = LookupQuery::new(Integer::from_unsigned_be(&magnitude), &issuer, NOW);
        prop_assert!(matches!(crl.lookup(&hit), Lookup::Listed { .. }), "serial not found");
        let other = value.wrapping_add(1).to_be_bytes();
        let miss = LookupQuery::new(Integer::from_unsigned_be(&other), &issuer, NOW)
            .signature_verified_by_caller();
        prop_assert!(matches!(crl.lookup(&miss), Lookup::NotListed), "false hit");
    }
}
