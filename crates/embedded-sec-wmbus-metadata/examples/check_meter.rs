//! Judges a few synthetic frames of one's own meter.

use embedded_sec_wmbus_metadata::{
    analyze, DeviceType, Framing, Manufacturer, MeterAddress, Protection, Tracker,
};

/// Link layer: SND-NR, manufacturer AAA, number 1, version 1, water meter.
/// Then CI 7A, access number, status, configuration field.
fn frame(access: u8, status: u8, configuration: u16, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0x44, 0x21, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07];
    out.extend_from_slice(&[0x7A, access, status]);
    out.extend_from_slice(&configuration.to_le_bytes());
    out.extend_from_slice(data);
    out[0] = u8::try_from(out.len() - 1).expect("short frame");
    out
}

fn main() {
    // From the label of the meter.
    let maker = Manufacturer::from_letters(*b"AAA").expect("three capital letters");
    let own = MeterAddress::new(maker, 1, 1, DeviceType::new(0x07)).expect("eight digits");

    let mut tracker = Tracker::<8>::default();
    tracker.add_known(own, Some(Protection::EncryptedOnly)).expect("room");

    let frames = [
        frame(1, 0x00, 0x0510, &[0x99; 16]), // mode 5, one encrypted block
        frame(2, 0x04, 0x0510, &[0x98; 16]), // the same, low power
        frame(3, 0x00, 0x0000, &[0xAA; 16]), // mode 0
    ];
    for bytes in &frames {
        // This receiver removes the CRCs.
        let report = analyze(bytes, Framing::CrcRemoved);
        println!("protection: {:?}, mode: {:?}", report.protection, report.security_mode());
        for finding in report.findings.iter() {
            println!("  frame: {:?}: {}", finding.severity(), finding.code);
        }
        for finding in tracker.observe(&report).findings.iter() {
            println!("  over time: {:?}: {}", finding.severity(), finding.code);
        }
    }
}
