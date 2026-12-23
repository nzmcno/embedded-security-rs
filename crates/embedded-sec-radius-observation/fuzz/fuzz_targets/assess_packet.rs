//! Fuzz framing and assessment: no panics, bounded findings, and no plain
//! response without Message-Authenticator that passes in silence.
//!
//! The first byte selects the context. The rest is tried as it is, and once more
//! with a length field that fits, because random bytes rarely have one.
#![no_main]

use embedded_sec_radius_observation::{
    assess, Context, Direction, Packet, Ports, Protection, Summary, Transport,
};
use libfuzzer_sys::fuzz_target;

fn context(selector: u8) -> Context {
    let transport = match selector & 7 {
        0 => Transport::Unknown,
        1 => Transport::Udp,
        2 => Transport::Tcp,
        3 => Transport::Tls,
        4 => Transport::Dtls,
        _ => Transport::RadiusV11,
    };
    let protection = match (selector >> 3) & 3 {
        0 => Protection::Unknown,
        1 => Protection::None,
        _ => Protection::Tunnel,
    };
    let direction = match (selector >> 5) & 3 {
        0 => Direction::Unknown,
        1 => Direction::ClientToServer,
        _ => Direction::ServerToClient,
    };
    Context::new()
        .with_transport(transport)
        .with_protection(protection)
        .with_direction(direction)
        .with_ports(Ports {
            source: 1812,
            destination: 3799,
        })
}

fn check(payload: &[u8], context: &Context) {
    let mut count = 0;
    let mut reported = false;
    assess(payload, context, |finding| {
        count += 1;
        reported |= matches!(finding.code(), "RADIUS-RESPONSE-NO-MA" | "RADIUS-EAP-NO-MA");
        assert!(!finding.to_string().is_empty());
    });
    assert!(count <= 40);

    let Ok(packet) = Packet::parse(payload) else {
        assert_eq!(count, 1);
        return;
    };
    let length: usize = packet.attributes().map(|a| a.value_len() + 2).sum();
    assert_eq!(length + 20, packet.packet_len());

    let present = Summary::of(&packet).message_authenticator.is_present();
    if packet.code().is_access_response() && context.exposure().is_plain() {
        assert_eq!(reported, !present);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, payload)) = data.split_first() else {
        return;
    };
    let context = context(selector);
    check(payload, &context);

    let mut fitted = payload.to_vec();
    if let (Ok(length), Some(field)) = (u16::try_from(payload.len()), fitted.get_mut(2..4)) {
        field.copy_from_slice(&length.to_be_bytes());
        check(&fitted, &context);
    }
});
