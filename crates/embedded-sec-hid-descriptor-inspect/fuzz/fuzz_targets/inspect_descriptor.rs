#![no_main]

use embedded_sec_hid_descriptor_inspect::{inspect, items, Findings, Limits, Summary};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Tokenizer invariant: offsets strictly increase.
    let mut last: Option<usize> = None;
    for item in items(data).flatten() {
        if let Some(prev) = last {
            assert!(item.offset() > prev);
        }
        last = Some(item.offset());
    }

    let mut findings: Findings<16> = Findings::new();
    let summary: Summary<8, 4> = inspect(data, &Limits::new(), &mut findings);
    assert!(summary.reports().len() <= 8);
    assert!(summary.applications().len() <= 4);
    assert!(findings.len() <= 16);
});
