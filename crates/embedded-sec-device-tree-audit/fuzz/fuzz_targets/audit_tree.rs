#![no_main]

use embedded_sec_device_tree_audit::{audit, find_trees, Context, Purpose, MAX_FINDINGS};
use libfuzzer_sys::fuzz_target;

/// Small, so that inputs which use it up are found quickly.
const MAX_WORK: u64 = 100_000;

fuzz_target!(|data: &[u8]| {
    for place in find_trees(data) {
        assert!(place.offset < data.len());
        assert!(place.bytes.len() <= data.len() - place.offset);
    }
    let context = Context::new().with_max_work(MAX_WORK);
    for purpose in [Purpose::ControlTree, Purpose::LinuxTree, Purpose::Both] {
        let Ok(report) = audit(data, purpose, &context) else {
            return;
        };
        assert!(report.findings().count() <= MAX_FINDINGS);
        for finding in report.findings() {
            assert!(finding.count > 0);
            assert!(finding.to_string().is_ascii());
        }
        for key in report.keys() {
            let _ = (key.required(), key.algorithm(), key.rsa_bits());
        }
    }
});
