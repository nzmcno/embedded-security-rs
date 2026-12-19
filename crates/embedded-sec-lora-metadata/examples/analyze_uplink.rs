//! Analyse two synthetic uplinks and print the findings.
//!
//! Run later (not run in the authoring phase): `cargo run --example analyze_uplink`.

use embedded_sec_lora_metadata::{Analyzer, PhyPayload, Policy};

fn main() {
    // Synthetic unconfirmed data up: DevAddr 0x26010203, FCnt 10, FOpts
    // LinkCheckReq, FPort 1, 2-octet FRMPayload, arbitrary MIC.
    let uplink: [u8; 16] = [
        0x40, // MHDR: unconfirmed data up
        0x03, 0x02, 0x01, 0x26, // DevAddr (LE)
        0x01, // FCtrl: FOptsLen 1
        0x0A, 0x00, // FCnt 10
        0x02, // FOpts: LinkCheckReq
        0x01, // FPort 1
        0xAA, 0xBB, // FRMPayload (opaque)
        0x11, 0x22, 0x33, 0x44, // MIC (not verified)
    ];
    let mut analyzer = Analyzer::<64, 32, 8>::new(Policy::new());
    for round in 0..2 {
        // The second round repeats FCnt 10 and yields a counter finding.
        let report = analyzer.analyze(&uplink);
        if let Some(PhyPayload::Data(d)) = report.phy {
            println!("round {round}: FCnt {} FPort {:?} ({:?})", d.fcnt, d.fport, d.dev_addr);
        }
        for kind in report.mac_commands.iter() {
            println!("  MAC command: {kind:?}");
        }
        for f in report.findings.iter() {
            println!("  {:?} [{:?}]: {}", f.code, f.severity, f.code.description());
        }
    }
}
