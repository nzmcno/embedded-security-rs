//! Feeds a synthetic session and prints the findings. The server first offers
//! EAP-TLS, the client refuses and falls back to MD5-Challenge.

use embedded_sec_eap_policy::{assess, EapPolicy, Error, Exchange};

/// EAPOL frames, version 2, type 0. All values are invented.
const FRAMES: &[&[u8]] = &[
    // Identity Request 1.
    &[2, 0, 0, 5, 1, 1, 0, 5, 1],
    // Identity Response 1: "alice".
    &[2, 0, 0, 10, 2, 1, 0, 10, 1, b'a', b'l', b'i', b'c', b'e'],
    // Request 2: EAP-TLS start.
    &[2, 0, 0, 6, 1, 2, 0, 6, 13, 0x20],
    // Response 2: Nak, asking for MD5-Challenge.
    &[2, 0, 0, 6, 2, 2, 0, 6, 3, 4],
    // Request 3: MD5-Challenge. A real value has 16 bytes.
    &[2, 0, 0, 8, 1, 3, 0, 8, 4, 2, 0xAA, 0xAA],
    // Response 3.
    &[2, 0, 0, 8, 2, 3, 0, 8, 4, 2, 0xBB, 0xBB],
    // Success 3.
    &[2, 0, 0, 4, 3, 3, 0, 4],
];

fn main() -> Result<(), Error> {
    let mut exchange = Exchange::new();
    for frame in FRAMES {
        exchange.observe_eapol(frame)?;
    }
    assess(&exchange, &EapPolicy::new(), |finding| {
        println!("{:?} {finding}", finding.severity());
    });
    Ok(())
}
