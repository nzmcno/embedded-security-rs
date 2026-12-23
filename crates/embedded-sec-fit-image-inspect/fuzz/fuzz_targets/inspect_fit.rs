#![no_main]

use embedded_sec_fit_image_inspect::{inspect, Policy, MAX_FINDINGS};
use libfuzzer_sys::fuzz_target;

/// Small, so that inputs which use it up are found quickly.
const MAX_WORK: u64 = 100_000;

// The first two bytes say where the FIT ends. The rest is the control tree, or nothing.
fuzz_target!(|data: &[u8]| {
    let Some((split, rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let split = usize::from(u16::from_le_bytes(*split));
    let (fit, control) = match rest.split_at_checked(split) {
        Some((fit, control)) => (fit, Some(control)),
        None => (rest, None),
    };
    let policy = Policy::DEFAULT.with_max_work(MAX_WORK);
    let Ok(report) = inspect(fit, control, &policy) else {
        return;
    };
    let summary = report.summary();
    assert!(summary.images_with_signature <= summary.images);
    assert!(summary.configurations_with_signature <= summary.configurations);
    assert!(report.findings().count() <= MAX_FINDINGS);
    for finding in report.findings() {
        assert!(finding.count > 0);
        assert!(finding.to_string().is_ascii());
    }
    for image in report.fit().images() {
        let data = report.fit().image_data(&image);
        assert_eq!(data.inside_input.is_some(), data.len.is_some());
    }
});
