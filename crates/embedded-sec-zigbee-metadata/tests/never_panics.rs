//! Property tests: arbitrary input never panics and basic invariants hold.

use embedded_sec_zigbee_metadata::{
    crc16_kermit, parse_aps_frame, parse_beacon, parse_mac_frame, parse_nwk_frame, Analyzer,
    FcsMode, Policy, MAX_FINDINGS,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn mac_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..160)) {
        for mode in [FcsMode::Absent, FcsMode::Present] {
            if let Ok(f) = parse_mac_frame(&bytes, mode) {
                // Views never exceed the input.
                prop_assert!(f.header.header_len + f.payload.len() + f.mic.len() <= bytes.len());
            }
        }
    }

    #[test]
    fn upper_layer_parsers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        let _ = parse_nwk_frame(&bytes);
        let _ = parse_aps_frame(&bytes);
        let _ = parse_beacon(&bytes);
    }

    #[test]
    fn analyzer_never_panics_and_is_bounded(
        frames in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..128), 0..24)
    ) {
        let mut a = Analyzer::<4>::new(Policy::new());
        for f in &frames {
            for mode in [FcsMode::Absent, FcsMode::Present] {
                let r = a.analyze(f, mode);
                prop_assert!(r.findings.len() <= MAX_FINDINGS);
            }
        }
        prop_assert!(a.mac_counters().len() <= 4);
        prop_assert!(a.nwk_counters().len() <= 4);
    }

    #[test]
    fn appended_fcs_always_validates(body in proptest::collection::vec(any::<u8>(), 0..64)) {
        let mut framed = body.clone();
        framed.extend_from_slice(&crc16_kermit(&body).to_le_bytes());
        // Residue property of a reflected CRC with zero xorout.
        prop_assert_eq!(crc16_kermit(&framed), 0);
    }
}
