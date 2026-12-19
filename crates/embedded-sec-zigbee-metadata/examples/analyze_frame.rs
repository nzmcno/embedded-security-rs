//! Analyse one synthetic Zigbee frame and print the findings.
//!
//! Run later (not run in the authoring phase): `cargo run --example analyze_frame`.

use embedded_sec_zigbee_metadata::{Analyzer, FcsMode, Policy};

fn main() {
    // Synthetic frame: MAC data (2003, PAN 0x1A2B, 0x0001 -> 0x0000), NWK data
    // without NWK security, APS unicast data. No FCS in the buffer.
    let frame: [u8; 25] = [
        0x41, 0x88, 0x05, 0x2B, 0x1A, 0x00, 0x00, 0x01, 0x00, // MAC header
        0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1E, 0x07, // NWK header
        0x00, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x10, // APS header
    ];
    let mut analyzer = Analyzer::<16>::new(Policy::new());
    let report = analyzer.analyze(&frame, FcsMode::Absent);
    if let Some(mac) = report.mac {
        println!("MAC frame type: {:?}, seq: {:?}", mac.frame_control.frame_type(), mac.sequence_number);
    }
    for finding in report.findings.iter() {
        println!(
            "{:?} [{:?}/{:?}]: {} ({:?})",
            finding.code,
            finding.severity,
            finding.class,
            finding.code.description(),
            finding.evidence
        );
    }
}
