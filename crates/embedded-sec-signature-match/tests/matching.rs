//! Integration tests through the public API only.

use embedded_sec_signature_match::{
    parse_hex_into, Condition, FeedStatus, OffsetConstraint, Pattern, PatternBuf, PatternByte,
    Rule, Scanner, Verdict,
};
use proptest::prelude::*;

/// Synthetic "license header" marker and a synthetic config magic.
static LICENSE: [PatternByte; 7] = [
    PatternByte::exact(b'L'),
    PatternByte::exact(b'I'),
    PatternByte::exact(b'C'),
    PatternByte::exact(b'E'),
    PatternByte::exact(b'N'),
    PatternByte::exact(b'S'),
    PatternByte::exact(b'E'),
];
static CFG_MAGIC: [PatternByte; 4] = [
    PatternByte::exact(0xC0),
    PatternByte::exact(0xF1),
    PatternByte::ANY,
    PatternByte::masked(0x01, 0x0F),
];
static PATTERNS: [Pattern<'static>; 2] = [Pattern::new(&LICENSE), Pattern::new(&CFG_MAGIC).within(0, 64)];
static RULES: [Rule<'static>; 2] = [
    Rule::new(100, &PATTERNS, Condition::Any),
    Rule::new(101, &PATTERNS, Condition::All),
];

fn synthetic_artifact() -> Vec<u8> {
    let mut v = vec![0xFFu8; 40];
    v[10..14].copy_from_slice(&[0xC0, 0xF1, 0x42, 0x31]);
    v.extend_from_slice(b"... SPDX LICENSE text ...");
    v
}

#[test]
fn static_rules_over_chunked_artifact() {
    let data = synthetic_artifact();
    for chunk_size in 1..=data.len() {
        let mut s = Scanner::<4, 6>::new(&RULES, u64::MAX).unwrap();
        for chunk in data.chunks(chunk_size) {
            assert_eq!(s.feed(chunk).unwrap(), FeedStatus::Continue);
        }
        let summary = s.finish();
        assert_eq!(summary.rules_matched, 2, "chunk size {chunk_size}");
        assert_eq!(s.first_match(0, 1), Some(10));
        // "... SPDX LICENSE text ..." starts at 40; "LICENSE" is at index 9 of it.
        assert_eq!(s.first_match(0, 0), Some(49));
    }
}

#[test]
fn budget_makes_result_inconclusive() {
    let data = synthetic_artifact();
    let mut s = Scanner::<4, 6>::new(&RULES, 20).unwrap();
    assert_eq!(s.feed(&data).unwrap(), FeedStatus::BudgetExhausted);
    let summary = s.finish();
    assert!(summary.budget_exhausted);
    assert_eq!(summary.bytes_scanned, 20);
    // Any: config magic found within budget.
    assert_eq!(s.verdict(0), Some(Verdict::Matched));
    // All: license text lies beyond the budget.
    assert_eq!(s.verdict(1), Some(Verdict::Inconclusive));
}

#[test]
fn runtime_parsed_patterns() {
    let mut buf = [PatternByte::ANY; 8];
    let n = parse_hex_into("7F 45 4C 46", &mut buf).unwrap();
    let p = PatternBuf::<4>::parse("?? 02 ?1 ??").unwrap();
    let pats = [
        Pattern::new(&buf[..n]).at(0),
        Pattern::new(p.as_slice()).at(3),
    ];
    let rules = [Rule::new(9, &pats, Condition::AtLeast(2))];
    let mut s = Scanner::<2, 3>::new(&rules, 1024).unwrap();
    s.scan_all(&[0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x00]).unwrap();
    assert_eq!(s.verdict(0), Some(Verdict::Matched));
    assert_eq!(s.first_match(0, 1), Some(3));
}

/// Reference: smallest start offset satisfying pattern and constraint.
fn naive_first(data: &[u8], pat: &[PatternByte], c: OffsetConstraint) -> Option<u64> {
    if pat.is_empty() || pat.len() > data.len() {
        return None;
    }
    (0..=data.len() - pat.len())
        .find(|&s| {
            let ok_offset = match c {
                OffsetConstraint::Anywhere => true,
                OffsetConstraint::At(x) => s as u64 == x,
                OffsetConstraint::Within { start, end } => {
                    s as u64 >= start && (s + pat.len()) as u64 <= end
                }
                // `OffsetConstraint` is `#[non_exhaustive]`; `constraint()`
                // only generates the three variants above.
                _ => unreachable!("unknown OffsetConstraint variant in test"),
            };
            ok_offset && pat.iter().zip(&data[s..]).all(|(p, &b)| p.matches(b))
        })
        .map(|s| s as u64)
}

fn pattern_byte() -> impl Strategy<Value = PatternByte> {
    prop_oneof![
        3 => (0u8..4).prop_map(PatternByte::exact),
        1 => Just(PatternByte::ANY),
        1 => (0u8..4).prop_map(|v| PatternByte::masked(v, 0x0F)),
    ]
}

fn constraint() -> impl Strategy<Value = OffsetConstraint> {
    prop_oneof![
        2 => Just(OffsetConstraint::Anywhere),
        1 => (0u64..40).prop_map(OffsetConstraint::At),
        1 => (0u64..40, 0u64..48).prop_map(|(a, b)| OffsetConstraint::Within {
            start: a.min(b),
            end: a.max(b),
        }),
    ]
}

proptest! {
    #[test]
    fn chunked_equals_reference(
        data in prop::collection::vec(0u8..4, 0..64),
        raw_pattern in prop::collection::vec(pattern_byte(), 1..6),
        c in constraint(),
        cuts in prop::collection::vec(0usize..64, 0..6),
    ) {
        // Ensure at least one non-wildcard byte.
        let mut pat = raw_pattern;
        if pat.iter().all(|p| p.is_any()) {
            pat[0] = PatternByte::exact(1);
        }
        let pattern = match c {
            OffsetConstraint::Anywhere => Pattern::new(&pat),
            OffsetConstraint::At(x) => Pattern::new(&pat).at(x),
            OffsetConstraint::Within { start, end } => Pattern::new(&pat).within(start, end),
            // `#[non_exhaustive]`: only the three variants above are generated.
            _ => unreachable!("unknown OffsetConstraint variant in test"),
        };
        let pats = [pattern];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let expected = naive_first(&data, &pat, c);

        let mut whole = Scanner::<1, 5>::new(&rules, u64::MAX).unwrap();
        whole.scan_all(&data).unwrap();
        prop_assert_eq!(whole.first_match(0, 0), expected);

        let mut cut_points: Vec<usize> = cuts.into_iter().map(|x| x.min(data.len())).collect();
        cut_points.sort_unstable();
        let mut chunked = Scanner::<1, 5>::new(&rules, u64::MAX).unwrap();
        let mut prev = 0;
        for cp in cut_points {
            chunked.feed(&data[prev..cp]).unwrap();
            prev = cp;
        }
        chunked.feed(&data[prev..]).unwrap();
        chunked.finish();
        prop_assert_eq!(chunked.first_match(0, 0), expected);
        let v = chunked.verdict(0).unwrap();
        prop_assert_eq!(v == Verdict::Matched, expected.is_some());
    }

    #[test]
    fn budget_equals_truncated_input(
        data in prop::collection::vec(0u8..3, 0..64),
        budget in 0u64..80,
    ) {
        static P: [PatternByte; 2] = [PatternByte::exact(1), PatternByte::exact(2)];
        static PATS: [Pattern<'static>; 1] = [Pattern::new(&P)];
        static R: [Rule<'static>; 1] = [Rule::new(1, &PATS, Condition::Any)];
        let mut s = Scanner::<1, 1>::new(&R, budget).unwrap();
        for chunk in data.chunks(7) {
            s.feed(chunk).unwrap();
        }
        let summary = s.finish();
        let limit = (budget as usize).min(data.len());
        prop_assert_eq!(summary.bytes_scanned, limit as u64);
        prop_assert_eq!(summary.budget_exhausted, (budget as usize) < data.len());
        prop_assert_eq!(s.first_match(0, 0), naive_first(&data[..limit], &P, OffsetConstraint::Anywhere));
    }

    #[test]
    fn parser_never_panics(text in "[0-9a-fA-F? x]{0,40}") {
        let _ = PatternBuf::<8>::parse(&text);
        let mut buf = [PatternByte::ANY; 8];
        if let Ok(n) = parse_hex_into(&text, &mut buf) {
            prop_assert!((1..=8).contains(&n));
            prop_assert!(buf[..n].iter().any(|b| !b.is_any()));
            // Valid text has the exact shape 3n - 1.
            prop_assert_eq!(text.len(), 3 * n - 1);
        }
    }

    #[test]
    fn display_round_trips_for_nibble_patterns(bytes in prop::collection::vec(pattern_byte(), 1..8)) {
        let mut bytes = bytes;
        bytes[0] = PatternByte::exact(0xAB);
        let text: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
        let text = text.join(" ");
        let parsed = PatternBuf::<8>::parse(&text).unwrap();
        prop_assert_eq!(parsed.as_slice(), &bytes[..]);
    }
}
