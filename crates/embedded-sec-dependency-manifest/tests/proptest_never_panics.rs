//! Property tests: no panics on arbitrary input, fused readers, and
//! evaluation consistent with a reference for single-operator expressions.

use embedded_sec_dependency_manifest::{
    LicenseExpression, LicensePolicy, LicenseVerdict, LockLimits, LockReader, SpdxLimits,
};
use proptest::prelude::*;

const IDS: [&str; 4] = ["MIT", "Apache-2.0", "GPL-3.0-only", "Zlib"];

fn policy() -> LicensePolicy<'static> {
    const ALLOW: &[&[u8]] = &[b"MIT", b"Apache-2.0"];
    const DENY: &[&[u8]] = &[b"GPL-3.0-only"];
    LicensePolicy::new(ALLOW, DENY)
}

fn reference(id: &str) -> LicenseVerdict {
    match id {
        "MIT" | "Apache-2.0" => LicenseVerdict::Allowed,
        "GPL-3.0-only" => LicenseVerdict::Denied,
        _ => LicenseVerdict::NotAllowed,
    }
}

proptest! {
    #[test]
    fn lock_reader_never_panics_and_fuses(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let mut r = LockReader::new(&data, LockLimits::new(128, 256, 32, 32));
        let mut errors = 0;
        for item in &mut r {
            if item.is_err() {
                errors += 1;
            }
        }
        prop_assert!(errors <= 1);
        prop_assert!(r.next().is_none());
    }

    #[test]
    fn spdx_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = LicenseExpression::<'_, 32>::parse(&data, &SpdxLimits::DEFAULT)
            .map(|e| e.evaluate(&policy()));
    }

    #[test]
    fn spdx_token_soup_never_panics(parts in proptest::collection::vec(
        prop_oneof![
            Just("("), Just(")"), Just(" AND "), Just(" OR "), Just(" WITH "), Just("MIT"),
            Just("X+"), Just("/"), Just(" and "), Just(" Or "), Just(" AND+ "),
        ],
        0..64,
    ), lowercase in any::<bool>()) {
        let text: String = parts.concat();
        let limits = SpdxLimits::DEFAULT
            .with_slash_as_or(true)
            .with_lowercase_operators(lowercase);
        let _ = LicenseExpression::<'_, 64>::parse(text.as_bytes(), &limits)
            .map(|e| e.evaluate(&policy()));
    }

    #[test]
    fn mixed_case_operator_words_never_parse_as_ids(word in "[aA][nN][dD]|[oO][rR]|[wW][iI][tT][hH]", plus in any::<bool>()) {
        // Only exact `AND`/`OR`/`WITH` (and, in lowercase mode, `and`/`or`/`with`)
        // are operators; no spelling of these words is ever a license id.
        let text = if plus { format!("MIT OR {word}+") } else { format!("MIT OR {word}") };
        for lowercase in [false, true] {
            let limits = SpdxLimits::DEFAULT.with_lowercase_operators(lowercase);
            if let Ok(e) = LicenseExpression::<'_, 8>::parse(text.as_bytes(), &limits) {
                prop_assert!(e.leaves().all(|l| !l.id.eq_ignore_ascii_case(word.as_bytes())));
            }
        }
    }

    #[test]
    fn and_is_min_or_is_max(a in 0usize..4, b in 0usize..4) {
        let p = policy();
        let and = format!("{} AND {}", IDS[a], IDS[b]);
        let or = format!("{} OR {}", IDS[a], IDS[b]);
        let e_and = LicenseExpression::<'_, 8>::parse(and.as_bytes(), &SpdxLimits::DEFAULT).unwrap();
        let e_or = LicenseExpression::<'_, 8>::parse(or.as_bytes(), &SpdxLimits::DEFAULT).unwrap();
        prop_assert_eq!(e_and.evaluate(&p), reference(IDS[a]).min(reference(IDS[b])));
        prop_assert_eq!(e_or.evaluate(&p), reference(IDS[a]).max(reference(IDS[b])));
    }
}
