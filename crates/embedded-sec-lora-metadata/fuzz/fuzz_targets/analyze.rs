#![no_main]

use embedded_sec_lora_metadata::{
    mac_commands, parse_phy_payload, Analyzer, Direction, LorawanVersion, Policy, MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for version in [LorawanVersion::V1_0, LorawanVersion::V1_1] {
        let _ = parse_phy_payload(data, version);
    }
    for dir in [Direction::Uplink, Direction::Downlink] {
        assert!(mac_commands(data, dir).count() <= data.len());
    }
    // Treat 0xFF-separated chunks as a stream of messages to exercise the tables.
    let mut analyzer = Analyzer::<4, 2, 3>::new(Policy::new());
    for chunk in data.split(|b| *b == 0xFF).take(64) {
        let report = analyzer.analyze(chunk);
        assert!(report.findings.len() <= MAX_FINDINGS);
    }
});
