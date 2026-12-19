//! Property tests: arbitrary input never panics and invariants hold.

use embedded_sec_wifi_ie_analysis::{validate, validate_with, Elements, ValidationConfig};
use proptest::prelude::*;

proptest! {
    #[test]
    fn iterator_never_panics_and_stays_in_bounds(
        ies in proptest::collection::vec(any::<u8>(), 0..600),
        limit in 0u16..400,
    ) {
        let mut it = Elements::with_limit(&ies, limit);
        let mut ok = 0u32;
        let mut errors = 0u32;
        let mut covered = 0usize;
        for item in it.by_ref() {
            match item {
                Ok(e) => {
                    ok += 1;
                    prop_assert_eq!(e.offset(), covered);
                    covered += 2 + e.body().len();
                    prop_assert!(covered <= ies.len());
                }
                Err(_) => errors += 1,
            }
        }
        prop_assert!(errors <= 1);
        prop_assert!(ok <= u32::from(limit));
        prop_assert_eq!(it.offset(), covered);
        prop_assert_eq!(it.fully_consumed(), covered == ies.len());
        // Fused.
        prop_assert!(it.next().is_none());
    }

    #[test]
    fn validation_never_panics_and_counts_are_consistent(
        ies in proptest::collection::vec(any::<u8>(), 0..600),
        max in 0u16..300,
    ) {
        let mut cfg = ValidationConfig::new();
        cfg.max_elements = max;
        let report = validate::<4>(&ies, &cfg);
        let s = report.summary();
        prop_assert_eq!(
            usize::from(s.finding_count),
            report.findings().len() + usize::from(report.dropped())
        );
        prop_assert!(s.element_count <= max);
        prop_assert!(s.bytes_walked <= ies.len());
        prop_assert!(s.unknown_count + s.vendor_count + s.extension_count <= s.element_count);
        let mut streamed = 0u16;
        let s2 = validate_with(&ies, &cfg, |_| streamed += 1);
        prop_assert_eq!(s2, *s);
        prop_assert_eq!(streamed, s.finding_count);
    }

    #[test]
    fn well_formed_regions_are_complete(
        elements in proptest::collection::vec(
            (any::<u8>(), proptest::collection::vec(any::<u8>(), 0..40)),
            0..20,
        )
    ) {
        let mut ies = Vec::new();
        for (id, body) in &elements {
            ies.push(*id);
            ies.push(u8::try_from(body.len()).unwrap());
            ies.extend_from_slice(body);
        }
        let report = validate::<0>(&ies, &ValidationConfig::new());
        prop_assert!(report.summary().complete);
        prop_assert_eq!(usize::from(report.summary().element_count), elements.len());
        prop_assert_eq!(report.summary().bytes_walked, ies.len());
    }
}
