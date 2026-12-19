//! Inspect a synthetic Type 2 Tag data area: locate the NDEF TLV, validate the
//! message and print findings (codes and record indices only).
//!
//! The bytes are hand-built; on a device they would come from an external NFC
//! reader front end. Not executed in the authoring phase.

use embedded_sec_ndef_inspect::policy::{assess_message, Findings, NdefPolicy};
use embedded_sec_ndef_inspect::tlv::find_ndef_message;
use embedded_sec_ndef_inspect::Limits;

fn main() {
    // NDEF message: one short well-known "U" record, MB|ME|SR|TNF1 = 0xD1,
    // type length 1, payload length 13 = 1 (code 0x03 "http://") + 12 ("example.test").
    let mut area = vec![0x03, 17]; // NDEF Message TLV, length 4 + 13 = 17
    area.extend_from_slice(&[0xD1, 0x01, 0x0D, b'U', 0x03]);
    area.extend_from_slice(b"example.test");
    area.push(0xFE); // Terminator TLV

    let tlv = match find_ndef_message(&area) {
        Ok(Some(tlv)) => tlv,
        Ok(None) => {
            println!("no NDEF message TLV");
            return;
        }
        Err(e) => {
            println!("TLV error: {e}");
            return;
        }
    };

    let mut findings: Findings<16> = Findings::new();
    match assess_message(tlv.value(), &Limits::new(), &NdefPolicy::new(), &mut findings) {
        Ok(summary) => println!("records: {}", summary.record_count),
        Err(e) => {
            println!("invalid NDEF message: {e}");
            return;
        }
    }
    for finding in findings.iter() {
        println!(
            "{} severity={:?} record={} nested={:?}",
            finding.kind,
            finding.severity(),
            finding.location.record,
            finding.location.nested_record
        );
    }
    if findings.dropped() > 0 {
        println!("{} findings dropped (sink full)", findings.dropped());
    }
}
