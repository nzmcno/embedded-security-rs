#![no_main]

use embedded_sec_boot_log_posture::{BootLogAnalyzer, Confidence};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut analyzer = BootLogAnalyzer::<16>::default();
    analyzer.push_log(data);
    let stats = analyzer.stats();
    assert_eq!(
        stats.total,
        stats.blank + stats.log + stats.plain + stats.noisy
    );
    for record in analyzer.facts() {
        if record.fact.is_security_claim() {
            assert!(record.confidence < Confidence::High);
            assert!(!record.stage.is_application() || record.confidence == Confidence::Low);
        }
    }
    let _ = analyzer.report().highest_severity();
});
