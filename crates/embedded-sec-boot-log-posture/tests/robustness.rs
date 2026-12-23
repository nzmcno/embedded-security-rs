//! Property tests: no panic and basic invariants for arbitrary input.

mod common;

use common::*;
use embedded_sec_boot_log_posture::{BootLogAnalyzer, Confidence, FindingCode};
use proptest::collection::vec;
use proptest::prelude::*;

fn check<const N: usize>(analyzer: &BootLogAnalyzer<N>) {
    let stats = analyzer.stats();
    assert_eq!(
        stats.total,
        stats.blank + stats.log + stats.plain + stats.noisy
    );
    assert!(analyzer.facts().count() <= N);
    let stored: u32 = analyzer.facts().map(|r| r.occurrences).sum();
    assert_eq!(stored + stats.facts_dropped, stats.recognised);
    for record in analyzer.facts() {
        assert!(record.line >= 1 && record.line <= stats.total);
        assert!(record.boot <= analyzer.boots());
        if record.fact.is_security_claim() {
            assert!(record.confidence < Confidence::High);
            assert!(!record.stage.is_application() || record.confidence == Confidence::Low);
        }
    }
    let report = analyzer.report();
    assert!(report.len() <= FindingCode::ALL.len());
    for code in [
        FindingCode::SecureBootNotReported,
        FindingCode::FlashEncryptionNotReported,
    ] {
        if let Some(finding) = report.get(code) {
            assert!(finding.evidence.confidence < Confidence::High);
        }
    }
}

/// Lines that exercise the matchers, plus arbitrary bytes.
fn any_line() -> impl Strategy<Value = Vec<u8>> {
    let genuine: Vec<String> = (protected_boot() + "waiting for download\nplain\n\n")
        .lines()
        .map(String::from)
        .collect();
    prop_oneof![
        4 => proptest::sample::select(genuine).prop_map(String::into_bytes),
        1 => vec(any::<u8>(), 0..300),
        1 => "[EWIDV] \\([0-9 :.-]{0,26}\\) [a-z_.0-9]{0,34}: [ -~]{0,80}"
            .prop_map(String::into_bytes),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in vec(any::<u8>(), 0..2_000)) {
        let mut analyzer = Analyzer::default();
        analyzer.push_log(&bytes);
        check(&analyzer);
    }

    #[test]
    fn shuffled_lines_keep_invariants(
        lines in vec((any_line(), any::<bool>()), 0..80),
    ) {
        let mut analyzer = BootLogAnalyzer::<5>::default();
        for (line, truncated) in &lines {
            if *truncated {
                analyzer.push_truncated_line(line);
            } else {
                analyzer.push_line(line);
            }
        }
        check(&analyzer);
        prop_assert_eq!(analyzer.stats().total as usize, lines.len());
    }

    #[test]
    fn cut_log_never_panics(cut in 0usize..2_000) {
        let text = protected_boot();
        let mut analyzer = Analyzer::default();
        analyzer.push_log(&text.as_bytes()[..cut.min(text.len())]);
        check(&analyzer);
    }

    #[test]
    fn log_and_lines_agree(lines in vec("[ -~]{0,60}", 1..20)) {
        let mut by_line = Analyzer::default();
        for line in &lines {
            by_line.push_line(line.as_bytes());
        }
        let mut by_log = Analyzer::default();
        by_log.push_log((lines.join("\r\n") + "\r\n").as_bytes());
        prop_assert!(by_line.facts().eq(by_log.facts()));
        prop_assert_eq!(by_line.stats(), by_log.stats());
        prop_assert_eq!(by_line.report(), by_log.report());
    }
}
