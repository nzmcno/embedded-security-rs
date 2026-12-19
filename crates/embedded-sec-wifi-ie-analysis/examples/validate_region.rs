//! Walk and validate a synthetic IE region, printing findings.
//!
//! Host-only example (uses `std` for printing). Not executed in this phase.

use embedded_sec_wifi_ie_analysis::{validate, Elements, ValidationConfig};

fn main() {
    // Synthetic region: SSID "lab", Supported Rates, DSSS channel 15 (invalid
    // for 2.4 GHz), a duplicate DSSS element and a truncated vendor element.
    let ies: [u8; 18] = [
        0x00, 0x03, b'l', b'a', b'b', // SSID
        0x01, 0x01, 0x82, // Supported Rates
        0x03, 0x01, 0x0f, // DSSS channel 15
        0x03, 0x01, 0x06, // duplicate DSSS
        0xdd, 0x06, 0x02, 0x00, // vendor element declaring 6 octets, 2 present
    ];

    for element in Elements::new(&ies) {
        match element {
            Ok(e) => println!(
                "offset {:3}: {} ({} octets)",
                e.offset(),
                e.id(),
                e.body_len()
            ),
            Err(err) => println!("framing error: {err}"),
        }
    }

    let report = validate::<8>(&ies, &ValidationConfig::new());
    for finding in report.findings() {
        println!("{finding}");
    }
    println!(
        "{} finding(s), {} dropped, complete: {}",
        report.summary().finding_count,
        report.dropped(),
        report.summary().complete
    );
}
