//! Inspect a synthetic composite report descriptor and print the summary.
//!
//! Host-side example (uses `std` for printing); the library itself is `no_std`.

use embedded_sec_hid_descriptor_inspect::{
    inspect, ApplicationKind, Findings, Limits, ReportKind, Summary,
};

/// Keyboard (report ID 1) plus a vendor-defined feature channel (report ID 2).
const DESCRIPTOR: [u8; 43] = [
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, // Usage Page (Generic Desktop), Usage (Keyboard), Collection (Application)
    0x85, 0x01, // Report ID (1)
    0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, // Usage Page (Key Codes), Usage Min 224, Usage Max 231
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, // Logical 0..1, Size 1, Count 8
    0x81, 0x02, // Input (Data, Variable, Absolute): 8 bits
    0xC0, // End Collection
    0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, // Usage Page (0xFF00), Usage 1, Collection (Application)
    0x85, 0x02, // Report ID (2)
    0x75, 0x08, 0x95, 0x08, // Size 8, Count 8
    0x09, 0x01, 0xB1, 0x02, // Usage 1, Feature (Data, Variable, Absolute): 64 bits
    0xC0, // End Collection
];

fn main() {
    let mut findings: Findings<16> = Findings::new();
    let summary: Summary<8, 4> = inspect(&DESCRIPTOR, &Limits::new(), &mut findings);

    for usage in summary.applications() {
        let kind = usage.kind();
        println!("application {:#06x}/{:#06x}: {kind:?}", usage.page, usage.id);
        if kind == ApplicationKind::Keyboard {
            println!("  -> device can inject keystrokes; confirm this is expected");
        }
    }
    for report in summary.reports() {
        println!(
            "report {:?}: input {} B, output {} B, feature {} B",
            report.report_id,
            report.bytes(ReportKind::Input),
            report.bytes(ReportKind::Output),
            report.bytes(ReportKind::Feature)
        );
    }
    for finding in findings.iter() {
        println!("{finding}");
    }
    println!("complete: {}", summary.complete());
}
