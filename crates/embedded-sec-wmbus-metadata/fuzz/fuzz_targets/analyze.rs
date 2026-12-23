#![no_main]

use embedded_sec_wmbus_metadata::{analyze, probe_framing, Framing, Tracker, MAX_FINDINGS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for framing in [Framing::FormatA, Framing::FormatB, Framing::CrcRemoved, Framing::Unknown] {
        let report = analyze(data, framing);
        assert!(report.findings.len() <= MAX_FINDINGS);
        assert_eq!(report.findings.dropped(), 0);
    }
    let _ = probe_framing(data);

    // Chunks separated by FF become frames with a right length byte.
    let mut tracker = Tracker::<3>::default();
    for chunk in data.split(|byte| *byte == 0xFF).take(64) {
        let mut frame = [0u8; 200];
        let len = chunk.len().min(frame.len() - 1);
        frame[1..=len].copy_from_slice(&chunk[..len]);
        frame[0] = len as u8;
        let report = analyze(&frame[..=len], Framing::CrcRemoved);
        let observation = tracker.observe(&report);
        assert_eq!(observation.findings.dropped(), 0);
    }
    assert!(tracker.len() <= 3);
});
