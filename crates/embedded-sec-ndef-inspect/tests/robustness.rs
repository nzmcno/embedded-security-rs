//! Property tests: no panics and basic invariants on arbitrary input.

use embedded_sec_ndef_inspect::policy::{assess_message, Findings, NdefPolicy};
use embedded_sec_ndef_inspect::rtd::{parse_smart_poster, parse_text, parse_uri};
use embedded_sec_ndef_inspect::tlv::{find_ndef_message, tlvs};
use embedded_sec_ndef_inspect::{records, validate_message, Limits};
use proptest::prelude::*;

proptest! {
    #[test]
    fn validate_never_panics_and_consumes_all(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(summary) = validate_message(&bytes, &Limits::new()) {
            prop_assert_eq!(summary.total_len, bytes.len());
            prop_assert!(summary.record_count >= 1);
            prop_assert!(summary.record_count <= Limits::DEFAULT_MAX_RECORDS);
        }
    }

    #[test]
    fn records_stay_in_bounds(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut consumed = 0_usize;
        let mut count = 0_usize;
        for record in records(&bytes, &Limits::new()) {
            match record {
                Ok(r) => {
                    prop_assert_eq!(r.offset(), consumed);
                    consumed += r.encoded_len();
                    prop_assert!(consumed <= bytes.len());
                    count += 1;
                }
                Err(_) => break,
            }
        }
        prop_assert!(count <= usize::from(Limits::DEFAULT_MAX_RECORDS));
    }

    #[test]
    fn assess_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut findings: Findings<8> = Findings::new();
        let result = assess_message(&bytes, &Limits::new(), &NdefPolicy::new(), &mut findings);
        prop_assert!(findings.len() <= 8);
        if result.is_err() {
            prop_assert!(findings.is_empty());
        }
    }

    #[test]
    fn rtd_parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(t) = parse_text(&bytes) {
            let _ = (t.is_text_encoding_valid(), t.language_is_well_formed(), t.text_utf8());
            prop_assert!(t.language().len() <= 63);
        }
        if let Ok(u) = parse_uri(&bytes) {
            prop_assert_eq!(u.remainder().len() + 1, bytes.len());
        }
        let _ = parse_smart_poster(&bytes, &Limits::new());
    }

    #[test]
    fn tlv_walk_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let mut steps = 0_usize;
        for tlv in tlvs(&bytes) {
            steps += 1;
            prop_assert!(steps <= bytes.len());
            if let Ok(t) = tlv {
                prop_assert!(t.offset() < bytes.len());
                // Non-minimal only applies to the 3-octet length form.
                prop_assert!(!t.has_non_minimal_length() || t.uses_three_octet_length());
            }
        }
        let _ = find_ndef_message(&bytes);
    }

    /// Valid single short records round-trip through the parser.
    #[test]
    fn single_short_record_round_trip(
        tnf in 1_u8..=4,
        ty in proptest::collection::vec(0x21_u8..0x7F, 1..16),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut msg = vec![0xD0 | tnf, ty.len() as u8, payload.len() as u8];
        msg.extend_from_slice(&ty);
        msg.extend_from_slice(&payload);
        let summary = validate_message(&msg, &Limits::new()).unwrap();
        prop_assert_eq!(summary.record_count, 1);
        let record = records(&msg, &Limits::new()).next().unwrap().unwrap();
        prop_assert_eq!(record.type_field(), ty.as_slice());
        prop_assert_eq!(record.payload(), payload.as_slice());
    }
}
