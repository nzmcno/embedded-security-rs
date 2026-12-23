//! Payload bytes must not reach any result. Each test changes only the bytes
//! that are worth protecting and compares everything the crate returns.

mod common;

use common::*;
use embedded_sec_eap_policy::{parse_eap, parse_eapol, Exchange};

/// Packets in which `secret` fills challenges, responses, nonces and codes.
fn packets(secret: u8, name: &[u8]) -> Vec<Vec<u8>> {
    let block = [secret; 16];
    // EAP-SIM: subtype 11, AT_RAND (1) and AT_MAC (11), five words each.
    let mut sim = vec![11, 0, 0];
    for kind in [1, 11] {
        sim.extend([kind, 5, 0, 0]);
        sim.extend(block);
    }
    // EAP-pwd: exchange 1, group 19, function 1, PRF 1, token, preparation.
    let mut pwd = vec![1, 0, 19, 1, 1, secret, secret, secret, secret, 0];
    pwd.extend(name);
    // The random of the hello starts behind record header, handshake header and
    // version: 5 + 4 + 2.
    let mut hello = client_hello(0x0303, &[0x0304]);
    hello[11..43].fill(secret);

    vec![
        typed(RESPONSE, 1, IDENTITY, name),
        typed(REQUEST, 2, MD5, &[&[16][..], &block, name].concat()),
        typed(RESPONSE, 2, MD5, &[&[16][..], &block, name].concat()),
        typed(REQUEST, 3, LEAP, &[&[1, 0, 16][..], &block, name].concat()),
        typed(REQUEST, 4, MSCHAPV2, &[&[1, 4, 0, 21, 16][..], &block].concat()),
        typed(RESPONSE, 5, GTC, &block),
        typed(REQUEST, 6, SIM, &sim),
        typed(RESPONSE, 7, PWD, &pwd),
        typed(RESPONSE, 8, TLS, &framed(0, &hello)),
        typed(RESPONSE, 9, 48, &block),
        typed(REQUEST, 10, NOTIFICATION, name),
        expanded(RESPONSE, 11, 0x37_2A, 1, &block),
    ]
}

/// Results for the packet, for all its beginnings, and for wrong lengths.
fn results(packet: &[u8]) -> Vec<String> {
    let mut variants: Vec<Vec<u8>> = (0..=packet.len())
        .map(|end| packet[..end].to_vec())
        .collect();
    for length in 0..=u8::try_from(packet.len() + 1).unwrap() {
        let mut variant = packet.to_vec();
        variant[2] = 0;
        variant[3] = length;
        variants.push(variant);
    }
    variants
        .iter()
        .map(|variant| {
            let mut exchange = Exchange::new();
            let observed = exchange.observe_eap(variant);
            assert_eq!(observed, parse_eap(variant));
            format!("{observed:?} {exchange:?} {:?}", codes(&exchange))
        })
        .collect()
}

#[test]
fn results_do_not_depend_on_secret_bytes() {
    let first = packets(0xA1, b"alice@example.org");
    let second = packets(0x5E, b"robin@example.org");
    for (first, second) in first.iter().zip(&second) {
        assert_ne!(first, second);
        assert_eq!(results(first), results(second));
    }
}

#[test]
fn key_frames_are_only_counted() {
    let observe_key = |secret: u8| {
        let frame = eapol(3, &[secret; 95]);
        let mut exchange = Exchange::new();
        let info = exchange.observe_eapol(&frame);
        assert_eq!(info, parse_eapol(&frame));
        format!("{info:?} {exchange:?}")
    };
    assert_eq!(observe_key(0xA1), observe_key(0x5E));
}
