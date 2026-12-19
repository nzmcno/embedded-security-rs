//! Fuzz target: arbitrary bytes through the reader and the analyzer.
//! Asserts "no panic" plus cheap invariants.
#![no_main]

use embedded_sec_dns_observation::{analyze, Entry, Limits, Message, Policy, MAX_NAME_WIRE_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let report = analyze::<16>(data, &Policy::default());
    assert!(report.len() <= 16);

    if let Ok(msg) = Message::parse(data, Limits::default()) {
        let mut text = [0u8; 1020];
        for entry in msg.entries().flatten() {
            let name = match entry {
                Entry::Question { question, .. } => question.name,
                Entry::Record { record, .. } => {
                    let _ = record.data();
                    let _ = record.edns();
                    record.name
                }
            };
            assert!(name.wire_len() <= MAX_NAME_WIRE_LEN);
            assert!(name.write_text(&mut text).is_ok());
        }
    }
});
