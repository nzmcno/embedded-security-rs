//! Inspect a synthetic SNMPv2c GetRequest and print metadata and findings.
//!
//! Authoring-phase example: not executed. Run later with
//! `cargo run --example inspect`.

use embedded_sec_snmp_metadata::{evaluate, Limits, Message, ParseOptions, Policy};

/// Synthetic v2c GetRequest for sysDescr.0 with community "public"
/// (derivation in `tests/messages.rs`).
const DATAGRAM: [u8; 40] = [
    0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, 0xA0, 0x19,
    0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08,
    0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
];

const KNOWN_DEFAULTS: &[&[u8]] = &[b"public", b"private"];

fn main() {
    let options = ParseOptions::new(Limits::DEFAULT).with_known_default_communities(KNOWN_DEFAULTS);
    let message = match Message::parse(&DATAGRAM, &options) {
        Ok(message) => message,
        Err(error) => {
            println!("malformed: {error}");
            return;
        }
    };
    // Debug output is redacted: no community bytes are stored.
    println!("{message:?}");
    if let Some(pdu) = message.pdu() {
        for binding in pdu.varbinds() {
            match binding {
                Ok(binding) => println!("oid {} value {:?}", binding.name(), binding.value()),
                Err(error) => println!("binding error: {error}"),
            }
        }
    }
    for finding in evaluate(&message, &Policy::DEFAULT).iter() {
        println!("[{:?}] {} {}", finding.severity(), finding.code(), finding);
    }
}
