//! Fuzz the Type 2 Tag TLV walker and the NDEF path behind it.
#![no_main]

use embedded_sec_ndef_inspect::policy::{assess_message, Findings, NdefPolicy};
use embedded_sec_ndef_inspect::tlv::{find_ndef_message, parse_control_tlv, tlvs, TlvTag};
use embedded_sec_ndef_inspect::Limits;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for tlv in tlvs(data) {
        let Ok(tlv) = tlv else { break };
        assert!(tlv.offset() < data.len());
        if matches!(tlv.tag(), TlvTag::LockControl | TlvTag::MemoryControl) {
            let _ = parse_control_tlv(tlv.value());
        }
    }
    if let Ok(Some(tlv)) = find_ndef_message(data) {
        let mut findings: Findings<8> = Findings::new();
        let _ = assess_message(tlv.value(), &Limits::new(), &NdefPolicy::new(), &mut findings);
    }
});
