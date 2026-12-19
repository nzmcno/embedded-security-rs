//! Analyse a synthetic advertising payload and print findings.
//!
//! Run later (not executed in the authoring phase):
//! `cargo run --example analyze_payload`

use embedded_sec_ble_ad_analysis::{analyze, iter_ad, Findings, PayloadKind};

fn main() {
    // Flags 0x06, duplicate Flags, Complete Local Name with invalid UTF-8,
    // then zero-length termination followed by a non-zero octet.
    let payload = [
        0x02, 0x01, 0x06, 0x02, 0x01, 0x06, 0x03, 0x09, 0xC3, 0x28, 0x00, 0x7F,
    ];

    for item in iter_ad(&payload) {
        match item {
            Ok(s) => println!("structure: {s:?} -> {:?}", s.decode()),
            Err(e) => println!("error: {e}"),
        }
    }

    let mut findings = Findings::<8>::new();
    let summary = analyze(&payload, PayloadKind::Legacy, &mut findings);
    println!("summary: {summary:?}");
    for f in findings.as_slice() {
        println!("{f}");
    }
    if findings.dropped() > 0 {
        println!("{} findings dropped (buffer full)", findings.dropped());
    }
}
