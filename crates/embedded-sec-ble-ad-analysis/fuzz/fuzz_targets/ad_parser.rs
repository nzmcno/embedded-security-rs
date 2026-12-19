#![no_main]

use embedded_sec_ble_ad_analysis::{analyze, classify, iter_ad, Findings, PayloadKind};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut items = 0usize;
    for item in iter_ad(data) {
        items += 1;
        if let Ok(s) = item {
            assert!(s.offset() + s.encoded_len() <= data.len());
            let _ = s.decode();
            let _ = classify(&s);
        }
    }
    assert!(items <= data.len() / 2 + 1);

    let mut findings = Findings::<32>::new();
    let summary = analyze(data, PayloadKind::Legacy, &mut findings);
    assert!(summary.significant_len <= summary.analyzed_len);
    let mut findings = Findings::<32>::new();
    let _ = analyze(data, PayloadKind::Extended, &mut findings);
});
