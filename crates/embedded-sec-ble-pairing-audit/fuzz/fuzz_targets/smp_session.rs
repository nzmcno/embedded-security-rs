#![no_main]

//! Input format: a sequence of records `[header, bytes...]` where header bit 7
//! selects the direction and bits 6..0 give the record length (0..=127).
//! Every record is parsed and fed; the summary is assessed. Asserts no panic
//! and cheap invariants.

use embedded_sec_ble_pairing_audit::{
    assess, parse_pdu, Direction, Findings, Outcome, PairingSession, Policy,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Whole input as a single PDU.
    if let Ok(pdu) = parse_pdu(data) {
        assert_eq!(pdu.encoded_len(), data.len());
    }

    let mut session = PairingSession::new();
    let mut rest = data;
    let mut records = 0usize;
    while let Some((&header, tail)) = rest.split_first() {
        let len = usize::from(header & 0x7F);
        let (record, next) = tail.split_at(len.min(tail.len()));
        let direction = if header & 0x80 == 0 {
            Direction::InitiatorToResponder
        } else {
            Direction::ResponderToInitiator
        };
        let _ = session.feed_bytes(direction, record);
        records += 1;
        rest = next;
    }
    assert!(records <= data.len());

    let summary = session.summary();
    assert_eq!(summary.pdus as usize, records.min(u32::MAX as usize));
    for policy in [
        Policy::new(),
        Policy::new()
            .with_allow_just_works(true)
            .with_assume_oob_authenticated(true)
            .with_minimum_key_size(7),
    ] {
        let mut findings = Findings::<8>::new();
        let result = assess(&summary, &policy, &mut findings);
        assert_eq!(result.emitted, findings.len() + result.dropped);
        if result.security_level.is_some() {
            assert_eq!(summary.outcome, Outcome::Negotiated);
        }
    }
});
