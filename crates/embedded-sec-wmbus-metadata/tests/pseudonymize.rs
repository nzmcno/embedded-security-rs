//! Feature `pseudonymize`. The keys are test values, not secrets.
#![cfg(feature = "pseudonymize")]

mod common;

use common::*;
use embedded_sec_wmbus_metadata::{analyze, Framing, PseudonymKey, Pseudonymizer, KEY_LEN};

#[test]
fn tokens_link_frames_of_one_meter() {
    let tokens = Pseudonymizer::new(PseudonymKey::new([0x5A; KEY_LEN]));
    let token = |frame: &[u8]| {
        let meter = analyze(frame, Framing::CrcRemoved).meter_address().expect("a meter");
        tokens.meter_token(&meter).expect("hmac")
    };
    // Directly, and through an adapter with the address in the long header.
    let direct = sent(&short_header(1, 0, &[0xAA]));
    let mut upper = vec![0x72];
    upper.extend_from_slice(&METER_IN_HEADER);
    upper.extend_from_slice(&[1, 0, 0, 0, 0xAA]);
    let adapted = frame(RSP_UD, ADAPTER, &upper);
    let adapter = frame(SND_NR, ADAPTER, &short_header(1, 0, &[0xAA]));
    assert_eq!(token(&direct), token(&adapted));
    assert_ne!(token(&direct), token(&adapter));
}
