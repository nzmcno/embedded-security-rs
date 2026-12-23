//! Decoding, encoding rules and truncation.

mod common;

use common::*;
use embedded_sec_crl_inspect::{
    parse_crl, CrlReason, CrlVersion, EntryIssuer, Error, Integer, SignatureAlgorithm,
    TimeEncoding, MAX_EXTENSIONS,
};

#[test]
fn builder_reproduces_the_hand_built_crl() {
    assert_eq!(CrlSpec::clean().build(), HAND_BUILT);
}

#[test]
fn hand_built_crl_decodes() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    assert_eq!(crl.raw_der(), &HAND_BUILT[..]);
    assert_eq!(crl.tbs_der(), &HAND_BUILT[3..165]);
    assert_eq!(crl.signature_value(), &[0xAA, 0xBB, 0xCC, 0xDD][..]);
    assert_eq!(crl.version(), CrlVersion::V2);
    assert_eq!(crl.signature_algorithm(), SignatureAlgorithm::EcdsaWithSha256);
    assert_eq!(crl.signature_algorithm_oid().as_bytes(), OID_ECDSA_SHA256);
    assert_eq!(crl.signature_algorithm_oid().to_string(), "1.2.840.10045.4.3.2");
    assert_eq!(crl.signature_algorithm_der(), &HAND_BUILT[165..177]);
    assert!(crl.signature_algorithms_match());
    assert_eq!(crl.issuer_der(), &HAND_BUILT[21..45]);
    assert_eq!(crl.issuer_der(), &crl_issuer()[..]);
    assert_eq!(crl.this_update().unix_seconds, THIS_UPDATE);
    assert_eq!(crl.this_update().encoding, TimeEncoding::UtcTime);
    assert_eq!(crl.next_update().map(|t| t.unix_seconds), Some(NEXT_UPDATE));
    assert!(!crl.is_delta());
    assert!(!crl.is_indirect());
    assert!(crl.first_unprocessed_critical_extension().is_none());

    let extensions = crl.extensions();
    assert!(crl.has_extensions());
    assert_eq!(extensions.count, 2);
    assert_eq!(extensions.crl_number.and_then(|n| n.to_u64()), Some(7));
    let key_id = extensions
        .authority_key_identifier
        .and_then(|aki| aki.key_identifier);
    assert_eq!(key_id, Some(&[0x11, 0x22, 0x33, 0x44][..]));
}

#[test]
fn hand_built_entries_decode() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let entries: Vec<_> = crl.revoked().collect();
    assert_eq!(entries.len(), 2);

    assert_eq!(entries[0].serial, Integer::from_unsigned_be(&[0x05]));
    assert_eq!(entries[0].revocation_date.unix_seconds, REVOKED_AT_1);
    assert_eq!(entries[0].reason, Some(CrlReason::KeyCompromise));
    assert!(entries[0].has_extensions);
    assert_eq!(entries[0].issuer, EntryIssuer::CrlIssuer);

    assert_eq!(entries[1].serial, Integer::from_unsigned_be(&[0x80]));
    assert!(entries[1].serial_is_minimal);
    assert_eq!(entries[1].revocation_date.unix_seconds, REVOKED_AT_2);
    assert_eq!(entries[1].reason, None);
    assert_eq!(entries[1].invalidity_date, None);
    assert!(!entries[1].has_extensions);

    assert_eq!(crl.entry_stats().count, 2);
    assert_eq!(crl.entry_stats().with_extensions, 1);
}

#[test]
fn minimal_v1_crl_without_optional_fields() {
    let spec = CrlSpec {
        version: None,
        next_update: None,
        revoked: Vec::new(),
        extensions: Vec::new(),
        ..CrlSpec::clean()
    };
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.version(), CrlVersion::V1);
    assert_eq!(crl.next_update(), None);
    assert!(!crl.has_extensions());
    assert_eq!(crl.extensions().count, 0);
    assert_eq!(crl.revoked().count(), 0);
}

#[test]
fn empty_revoked_list_is_accepted() {
    let mut spec = CrlSpec::clean();
    spec.revoked.clear();
    // `revokedCertificates` present but empty: put it where the field belongs.
    spec.next_update = Some([utc("260201000000Z"), tlv(0x30, &[])].concat());
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.entry_stats().count, 0);
    assert_eq!(crl.extensions().count, 2);
}

#[test]
fn version_values() {
    let mut spec = CrlSpec::clean();
    spec.version = Some(vec![0]);
    let der = spec.build();
    assert_eq!(parse_crl(&der).unwrap().version(), CrlVersion::Unknown(0));
    spec.version = Some(vec![2]);
    let der = spec.build();
    assert_eq!(parse_crl(&der).unwrap().version(), CrlVersion::Unknown(2));
    spec.version = Some(vec![0x01, 0x00]);
    assert_eq!(parse_crl(&spec.build()).err(), Some(Error::InvalidVersion));
    spec.version = Some(vec![0xFF]);
    assert_eq!(parse_crl(&spec.build()).err(), Some(Error::InvalidVersion));
    spec.version = Some(Vec::new());
    assert_eq!(parse_crl(&spec.build()).err(), Some(Error::InvalidInteger));
}

#[test]
fn times_across_the_2050_boundary() {
    // 2050-01-01T00:00:00Z = 2_524_608_000 (80 * 365 + 20 days).
    let mut spec = CrlSpec::clean();
    spec.this_update = utc("491231235959Z");
    spec.next_update = Some(gen_time("20500101000000Z"));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.this_update().unix_seconds, 2_524_607_999);
    assert_eq!(crl.this_update().encoding, TimeEncoding::UtcTime);
    let next = crl.next_update().unwrap();
    assert_eq!(next.unix_seconds, 2_524_608_000);
    assert_eq!(next.encoding, TimeEncoding::GeneralizedTime);

    // UTCTime year 50 is 1950, not 2050.
    spec.next_update = Some(utc("500101000000Z"));
    let der = spec.build();
    let crl = parse_crl(&der).unwrap();
    assert_eq!(crl.next_update().map(|t| t.unix_seconds), Some(-631_152_000));
}

#[test]
fn malformed_times_are_rejected() {
    for bad in ["2601010000Z", "260101000000+0000", "261301000000Z", "260230000000Z"] {
        let mut spec = CrlSpec::clean();
        spec.this_update = utc(bad);
        assert_eq!(parse_crl(&spec.build()).err(), Some(Error::InvalidTime), "{bad}");
    }
    let mut spec = CrlSpec::clean();
    spec.this_update = tlv(0x0C, b"260101000000Z");
    assert_eq!(
        parse_crl(&spec.build()).err(),
        Some(Error::UnexpectedTag { expected: 0x17, found: 0x0C })
    );
}

#[test]
fn every_prefix_is_truncated() {
    for len in 0..HAND_BUILT.len() {
        assert_eq!(parse_crl(&HAND_BUILT[..len]).err(), Some(Error::Truncated), "{len}");
    }
}

/// Cuts the TBS content everywhere and repairs the outer lengths, so the cut
/// is only visible to the inner parser. Legal cuts are the ends of thisUpdate,
/// nextUpdate, revokedCertificates and crlExtensions.
#[test]
fn tbs_truncated_at_every_offset() {
    let content = &HAND_BUILT[TBS_CONTENT_START..TBS_CONTENT_START + TBS_CONTENT_LEN];
    for cut in 0..=TBS_CONTENT_LEN {
        let der = wrap(&content[..cut], &alg(OID_ECDSA_SHA256));
        let result = parse_crl(&der);
        if [54, 69, 126, 159].contains(&cut) {
            assert!(result.is_ok(), "{cut}");
        } else {
            assert_eq!(result.err(), Some(Error::Truncated), "{cut}");
        }
    }
}

/// Same for one entry: legal ends are after revocationDate (3 + 15) and after
/// the extensions (+ 14).
#[test]
fn entry_truncated_at_every_offset() {
    let full = entry(&[0x05], &[reason(1)]);
    let content = &full[2..];
    assert_eq!(content.len(), 32);
    for cut in 0..=content.len() {
        let der = CrlSpec::with_entries(vec![tlv(0x30, &content[..cut])]).build();
        let result = parse_crl(&der);
        if cut == 18 || cut == 32 {
            assert!(result.is_ok(), "{cut}");
        } else {
            assert_eq!(result.err(), Some(Error::Truncated), "{cut}");
        }
    }
}

/// Same for one critical extension (OID 5, BOOLEAN 3, OCTET STRING 5): no
/// shorter form is legal.
#[test]
fn extension_truncated_at_every_offset() {
    let full = extension(OID_DELTA, true, &[0x02, 0x01, 0x01]);
    let content = &full[2..];
    assert_eq!(content.len(), 13);
    for cut in 0..content.len() {
        let der = CrlSpec::with_extension(tlv(0x30, &content[..cut])).build();
        assert_eq!(parse_crl(&der).err(), Some(Error::Truncated), "{cut}");
    }
}

/// Cutting inside an extension value is reported as a malformed extension.
#[test]
fn extension_values_truncated_at_every_offset() {
    let idp_value = tlv(
        0x30,
        &[
            &[0xA0, 0x05, 0xA0, 0x03, 0x86, 0x01, 0x75][..],
            &IDP_INDIRECT[..],
        ]
        .concat(),
    );
    let values: [(&[u8], &[u8]); 4] = [
        (OID_AKI, &[0x30, 0x06, 0x80, 0x04, 0x11, 0x22, 0x33, 0x44]),
        (OID_CRL_NUMBER, &[0x02, 0x01, 0x07]),
        (OID_DELTA, &[0x02, 0x01, 0x07]),
        (OID_IDP, &idp_value),
    ];
    for (oid, value) in values {
        for cut in 0..=value.len() {
            let mut spec = CrlSpec::clean();
            spec.extensions = vec![extension(oid, false, &value[..cut])];
            let result = parse_crl(&spec.build()).err();
            let expected = (cut < value.len()).then_some(Error::InvalidExtension);
            assert_eq!(result, expected, "{oid:?} {cut}");
        }
    }
}

#[test]
fn trailing_data_is_rejected_at_every_level() {
    let mut der = HAND_BUILT.to_vec();
    der.push(0x00);
    assert_eq!(parse_crl(&der).err(), Some(Error::TrailingData));

    // After signatureValue, inside CertificateList.
    let inner = [&HAND_BUILT[3..], &[0x05, 0x00][..]].concat();
    assert_eq!(parse_crl(&tlv(0x30, &inner)).err(), Some(Error::TrailingData));

    // After crlExtensions, inside TBSCertList.
    let mut tbs = CrlSpec::clean().tbs_content();
    tbs.extend_from_slice(&[0x05, 0x00]);
    let der = wrap(&tbs, &alg(OID_ECDSA_SHA256));
    assert_eq!(parse_crl(&der).err(), Some(Error::TrailingData));

    // After crlEntryExtensions, inside an entry.
    let mut content = entry(&[0x05], &[reason(1)])[2..].to_vec();
    content.extend_from_slice(&[0x05, 0x00]);
    let der = CrlSpec::with_entries(vec![tlv(0x30, &content)]).build();
    assert_eq!(parse_crl(&der).err(), Some(Error::TrailingData));
}

#[test]
fn long_form_lengths() {
    // HAND_BUILT already uses 81 B5 and 81 9F. A 9000-octet private extension
    // needs 82 xx xx.
    let der = CrlSpec::with_extension(extension(OID_PRIVATE, false, &[0u8; 9000])).build();
    assert_eq!(der[1], 0x82);
    assert_eq!(parse_crl(&der).unwrap().extensions().count, 3);
}

#[test]
fn non_minimal_lengths_are_rejected() {
    // 82 00 B5 instead of 81 B5.
    let der = [&[0x30, 0x82, 0x00, 0xB5][..], &HAND_BUILT[3..]].concat();
    assert_eq!(parse_crl(&der).err(), Some(Error::NonMinimalLength));
    // Version INTEGER with length 81 01 instead of 01.
    let mut tbs = vec![0x02, 0x81, 0x01, 0x01];
    tbs.extend_from_slice(&CrlSpec::clean().tbs_content()[3..]);
    let der = wrap(&tbs, &alg(OID_ECDSA_SHA256));
    assert_eq!(parse_crl(&der).err(), Some(Error::NonMinimalLength));
}

#[test]
fn indefinite_and_oversized_lengths_are_rejected() {
    // Outer level, with end-of-contents octets as BER would have them.
    let der = [&[0x30, 0x80][..], &HAND_BUILT[3..], &[0x00, 0x00][..]].concat();
    assert_eq!(parse_crl(&der).err(), Some(Error::IndefiniteLength));
    // An entry with indefinite length.
    let der = CrlSpec::with_entries(vec![vec![0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00]]).build();
    assert_eq!(parse_crl(&der).err(), Some(Error::IndefiniteLength));
    // Five length octets; and a 4 GiB claim without the data.
    assert_eq!(
        parse_crl(&[0x30, 0x85, 1, 0, 0, 0, 0]).err(),
        Some(Error::LengthTooLarge)
    );
    assert_eq!(
        parse_crl(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]).err(),
        Some(Error::Truncated)
    );
}

#[test]
fn non_minimal_serial_is_accepted_and_flagged() {
    let der = CrlSpec::with_entries(vec![entry(&[0x00, 0x00, 0x05], &[])]).build();
    let crl = parse_crl(&der).unwrap();
    let first = crl.revoked().next().unwrap();
    assert_eq!(first.serial, Integer::from_unsigned_be(&[0x05]));
    assert!(!first.serial_is_minimal);
    assert_eq!(crl.entry_stats().non_minimal_serial, 1);
    // No content octets at all is not an INTEGER.
    let der = CrlSpec::with_entries(vec![entry(&[], &[])]).build();
    assert_eq!(parse_crl(&der).err(), Some(Error::InvalidInteger));
}

#[test]
fn signature_with_unused_bits_is_rejected() {
    let mut der = HAND_BUILT;
    // The unused-bits octet of signatureValue is the fifth from the end.
    let at = der.len() - 5;
    assert_eq!(der[at], 0x00);
    der[at] = 0x01;
    assert_eq!(parse_crl(&der).err(), Some(Error::InvalidBitString));
}

#[test]
fn entry_extensions_decode() {
    let extensions = [
        reason(6),
        extension(OID_INVALIDITY, false, &gen_time("20251115000000Z")),
        extension(OID_PRIVATE, false, &[0x05, 0x00]),
    ];
    let der = CrlSpec::with_entries(vec![entry(&[0x05], &extensions)]).build();
    let crl = parse_crl(&der).unwrap();
    let first = crl.revoked().next().unwrap();
    assert_eq!(first.reason, Some(CrlReason::CertificateHold));
    // 2025-11-15 is 47 days before 2026-01-01: 16 to December 1, then 31.
    assert_eq!(first.invalidity_date, Some(THIS_UPDATE - 47 * 86_400));
    assert_eq!(first.unprocessed_critical, None);
    assert!(!first.wrong_criticality);
}

#[test]
fn malformed_entry_extensions_are_errors() {
    let bad = [
        // reasonCode as INTEGER.
        extension(OID_REASON, false, &[0x02, 0x01, 0x01]),
        // invalidityDate as UTCTime.
        extension(OID_INVALIDITY, false, &utc("251115000000Z")),
        // certificateIssuer without any name.
        extension(OID_CERT_ISSUER, true, &[0x30, 0x00]),
    ];
    for extension in bad {
        let der = CrlSpec::with_entries(vec![entry(&[0x05], &[extension])]).build();
        assert_eq!(parse_crl(&der).err(), Some(Error::InvalidExtension));
    }
}

#[test]
fn duplicate_known_extensions_are_errors() {
    let der = CrlSpec::with_extension(crl_number(8)).build();
    assert_eq!(parse_crl(&der).err(), Some(Error::DuplicateExtension));
    let der = CrlSpec::with_entries(vec![entry(&[0x05], &[reason(1), reason(1)])]).build();
    assert_eq!(parse_crl(&der).err(), Some(Error::DuplicateExtension));
}

#[test]
fn extension_count_limit() {
    let max = MAX_EXTENSIONS as usize;
    let mut spec = CrlSpec::clean();
    spec.extensions = vec![extension(OID_PRIVATE, false, &[]); max];
    let der = spec.build();
    assert_eq!(parse_crl(&der).unwrap().extensions().count, MAX_EXTENSIONS);
    spec.extensions = vec![extension(OID_PRIVATE, false, &[]); max + 1];
    assert_eq!(parse_crl(&spec.build()).err(), Some(Error::LimitExceeded));
}

#[test]
fn malformed_issuer_name_is_an_error() {
    let mut spec = CrlSpec::clean();
    // Name whose RDN is a SEQUENCE instead of a SET.
    spec.issuer = tlv(0x30, &tlv(0x30, &[]));
    assert_eq!(
        parse_crl(&spec.build()).err(),
        Some(Error::UnexpectedTag { expected: 0x31, found: 0x30 })
    );
}

#[test]
fn debug_output_hides_names_and_serials() {
    let crl = parse_crl(&HAND_BUILT).unwrap();
    let text = format!("{crl:?}");
    assert!(text.contains("entries: 2"));
    assert!(!text.contains("Test"));
    let first = crl.revoked().next().unwrap();
    assert!(format!("{:?}", first.serial).contains("octets: 1"));
}
