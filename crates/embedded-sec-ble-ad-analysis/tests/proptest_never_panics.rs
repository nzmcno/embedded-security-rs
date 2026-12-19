//! Property tests: arbitrary input never panics and invariants hold.

use embedded_sec_ble_ad_analysis::{analyze, classify, iter_ad, AdType, Findings, PayloadKind};
use proptest::prelude::*;

proptest! {
    #[test]
    fn analyze_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2000)) {
        let mut f = Findings::<16>::new();
        let s = analyze(&bytes, PayloadKind::Legacy, &mut f);
        prop_assert!(s.analyzed_len <= 1650);
        prop_assert!(s.significant_len <= s.analyzed_len);
        let mut g = Findings::<16>::new();
        let _ = analyze(&bytes, PayloadKind::Extended, &mut g);
    }

    #[test]
    fn iterator_bounded_and_in_range(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let mut count = 0usize;
        let mut errors = 0usize;
        for item in iter_ad(&bytes) {
            count += 1;
            match item {
                Ok(s) => {
                    prop_assert!(s.offset() + s.encoded_len() <= bytes.len());
                    let _ = s.decode();
                    let _ = classify(&s);
                }
                Err(_) => errors += 1,
            }
        }
        prop_assert!(errors <= 1);
        prop_assert!(count <= bytes.len() / 2 + 1);
    }

    #[test]
    fn ad_type_round_trip(v in any::<u8>()) {
        prop_assert_eq!(AdType::from_u8(v).to_u8(), v);
    }
}
