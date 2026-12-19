#![no_main]

use embedded_sec_wifi_ie_analysis::{validate, Elements, ValidationConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Use the first octet (if any) to vary the element budget.
    let (limit, ies) = match data.split_first() {
        Some((first, rest)) => (u16::from(*first), rest),
        None => (0, data),
    };

    let mut covered = 0usize;
    let mut errors = 0u32;
    for item in Elements::with_limit(ies, limit) {
        match item {
            Ok(e) => {
                assert_eq!(e.offset(), covered);
                covered += 2 + e.body().len();
                assert!(covered <= ies.len());
            }
            Err(_) => errors += 1,
        }
    }
    assert!(errors <= 1);

    let mut cfg = ValidationConfig::new();
    cfg.max_elements = limit;
    let report = validate::<8>(ies, &cfg);
    let s = report.summary();
    assert!(s.bytes_walked <= ies.len());
    assert_eq!(
        usize::from(s.finding_count),
        report.findings().len() + usize::from(report.dropped())
    );
});
