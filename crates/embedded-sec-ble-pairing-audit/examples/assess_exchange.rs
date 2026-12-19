//! Assess a synthetic SMP exchange (as if exported from an authorized capture
//! of the operator's own devices) and print the result.
//!
//! Run later with `cargo run --example assess_exchange` (not run in the
//! authoring phase).

use embedded_sec_ble_pairing_audit::{assess, Direction, Findings, PairingSession, Policy};

fn main() {
    // Synthetic PDUs. Key-bearing PDUs are filled with a constant; the crate
    // never reads their contents anyway.
    let exchange: [(Direction, &[u8]); 6] = [
        // Pairing Request: KeyboardDisplay, no OOB, Bonding|MITM|SC (0x0D),
        // max key 16, initiator keys IdKey, responder keys EncKey|IdKey.
        (
            Direction::InitiatorToResponder,
            &[0x01, 0x04, 0x00, 0x0D, 0x10, 0x02, 0x03],
        ),
        // Pairing Response: NoInputNoOutput, no OOB, Bonding|SC (0x09), max 16.
        (
            Direction::ResponderToInitiator,
            &[0x02, 0x03, 0x00, 0x09, 0x10, 0x02, 0x02],
        ),
        (Direction::InitiatorToResponder, &[0x0C; 65]),
        (Direction::ResponderToInitiator, &[0x0C; 65]),
        (Direction::ResponderToInitiator, &[0x03; 17]),
        (Direction::ResponderToInitiator, &[0x08; 17]),
    ];

    let mut session = PairingSession::new();
    for (direction, pdu) in exchange {
        match session.feed_bytes(direction, pdu) {
            Ok(parsed) => println!("{direction:?}: {}", parsed.command()),
            Err(e) => println!("{direction:?}: malformed ({e})"),
        }
    }

    let summary = session.summary();
    if let Some(method) = summary.method {
        println!("method: {method}");
    }
    if let Some(model) = summary.association {
        println!("association model: {model}");
    }
    if let Some(size) = summary.effective_key_size {
        println!("effective key size: {size} octets");
    }
    println!("bonding: {}", summary.bonding);

    let mut findings = Findings::<16>::new();
    let result = assess(&summary, &Policy::new(), &mut findings);
    match result.security_level {
        Some(level) => println!("security: {level}"),
        None => println!("security: not established"),
    }
    for finding in findings.as_slice() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("({} findings dropped)", findings.dropped());
    }
}
