#![no_main]

use embedded_sec_zigbee_metadata::{
    parse_aps_frame, parse_beacon, parse_mac_frame, parse_nwk_frame, Analyzer, FcsMode, Policy,
    MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for mode in [FcsMode::Absent, FcsMode::Present] {
        if let Ok(f) = parse_mac_frame(data, mode) {
            assert!(f.header.header_len + f.payload.len() + f.mic.len() <= data.len());
        }
    }
    let _ = parse_nwk_frame(data);
    let _ = parse_aps_frame(data);
    let _ = parse_beacon(data);

    // Feed the input as a short stream of frames split on 0x7E to exercise the tables.
    let mut analyzer = Analyzer::<4>::new(Policy::new());
    for chunk in data.split(|b| *b == 0x7E).take(64) {
        let report = analyzer.analyze(chunk, FcsMode::Absent);
        assert!(report.findings.len() <= MAX_FINDINGS);
    }
});
