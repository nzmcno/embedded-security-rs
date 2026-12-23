//! Fuzz all parsers: no panics, printable output, and choices that both sides
//! offer. The input is tried as a stream, as a packet and as a payload, because
//! random bytes rarely get past the framing.
#![no_main]

use embedded_sec_ssh_policy::{
    assess_identification, assess_offer, negotiate, Choice, Finding, Identification, KexInit,
    Packet, Role, SshPolicy,
};
use libfuzzer_sys::fuzz_target;

fn check(finding: Finding<'_>) {
    assert!(finding.to_string().bytes().all(|b| (b' '..=b'~').contains(&b)));
}

fn check_payload(payload: &[u8]) {
    let Ok(offer) = KexInit::parse(payload) else {
        return;
    };
    for role in [Role::Client, Role::Server] {
        assess_offer(&offer, role, &SshPolicy::new(), check);
    }
    let result = negotiate(&offer, &offer);
    if let Choice::Algorithm(name) = result.key_exchange {
        // Both sides are equal, so the first guess is binding.
        assert_eq!(offer.key_exchange.first(), Some(name));
    }
}

fn check_packet(bytes: &[u8]) {
    if let Ok((packet, rest)) = Packet::parse(bytes) {
        assert!(packet.payload().len() + rest.len() < bytes.len());
        check_payload(packet.payload());
    }
}

fuzz_target!(|data: &[u8]| {
    for role in [Role::Client, Role::Server] {
        if let Ok((identification, rest)) = Identification::parse(data, role) {
            assess_identification(&identification, check);
            check_packet(rest);
        }
    }
    check_packet(data);
    check_payload(data);
});
