//! Properties for arbitrary input.

mod common;

use common::{codes, findings, Wire};
use embedded_sec_radius_observation::{
    Context, Error, Finding, Packet, Protection, Transport,
};
use proptest::collection::vec;
use proptest::prelude::*;

const TRANSPORTS: [Transport; 6] = [
    Transport::Unknown,
    Transport::Udp,
    Transport::Tcp,
    Transport::Tls,
    Transport::Dtls,
    Transport::RadiusV11,
];

/// Types and values, with the types this crate knows more often.
fn attributes() -> impl Strategy<Value = Vec<(u8, Vec<u8>)>> {
    let kind = prop_oneof![
        any::<u8>(),
        proptest::sample::select(vec![1u8, 2, 3, 26, 33, 55, 69, 79, 80, 121, 241, 245, 246]),
    ];
    let value = prop_oneof![
        vec(any::<u8>(), 0..=40),
        vec(any::<u8>(), 16),
        vec(any::<u8>(), 253),
        // Microsoft, so that the sub-attributes are reached.
        vec(any::<u8>(), 0..=20).prop_map(|data| [&[0u8, 0, 1, 55][..], &data].concat()),
    ];
    vec((kind, value), 0..12)
}

fn build(code: u8, attributes: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut wire = Wire::new(code);
    for (kind, value) in attributes {
        wire = wire.attr(*kind, value);
    }
    wire.bytes()
}

fn check(payload: &[u8]) {
    for transport in TRANSPORTS {
        for protection in [Protection::Unknown, Protection::None, Protection::Tunnel] {
            let context = Context::new()
                .with_transport(transport)
                .with_protection(protection);
            let found = findings(payload, &context);
            assert!(found.len() <= 40);
            for finding in &found {
                assert!(!finding.to_string().is_empty());
                assert!(finding.code().starts_with("RADIUS-"));
                let _ = (finding.severity(), finding.basis());
            }
            if let Err(error) = Packet::parse(payload) {
                assert_eq!(found, [Finding::Malformed(error)]);
            }
        }
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(payload in vec(any::<u8>(), 0..300)) {
        check(&payload);
    }

    #[test]
    fn arbitrary_attribute_areas_never_panic(
        code in any::<u8>(),
        area in vec(any::<u8>(), 0..300),
    ) {
        check(&Wire::new(code).raw(&area).bytes());
    }

    #[test]
    fn well_framed_packets_parse(code in any::<u8>(), attributes in attributes()) {
        let payload = build(code, &attributes);
        check(&payload);
        let packet = Packet::parse(&payload).unwrap();
        prop_assert_eq!(packet.code().to_u8(), code);
        prop_assert_eq!(packet.packet_len(), payload.len());
        let listed: Vec<(u8, usize)> = packet
            .attributes()
            .map(|attribute| (attribute.id().kind(), attribute.value_len()))
            .collect();
        let expected: Vec<(u8, usize)> = attributes
            .iter()
            .map(|(kind, value)| (*kind, value.len()))
            .collect();
        prop_assert_eq!(listed, expected);
    }

    /// The central promise: no plain response passes in silence.
    #[test]
    fn a_response_without_the_attribute_is_always_reported(
        code in proptest::sample::select(vec![2u8, 3, 11, 52]),
        attributes in attributes(),
        transport in proptest::sample::select(TRANSPORTS[..3].to_vec()),
    ) {
        let present = attributes
            .iter()
            .any(|(kind, value)| *kind == 80 && value.len() == 16);
        let context = Context::new().with_transport(transport);
        let found = codes(&build(code, &attributes), &context);
        let reported = found.contains(&"RADIUS-RESPONSE-NO-MA")
            || found.contains(&"RADIUS-EAP-NO-MA");
        prop_assert_eq!(reported, !present);
    }

    /// Findings do not depend on the bytes of a password.
    #[test]
    fn password_bytes_have_no_influence(
        code in any::<u8>(),
        one in vec(any::<u8>(), 16),
        other in vec(any::<u8>(), 16),
    ) {
        for kind in [2u8, 69, 70, 80, 121, 143] {
            let first = Wire::new(code).attr(kind, &one).bytes();
            let second = Wire::new(code).attr(kind, &other).bytes();
            prop_assert_eq!(
                findings(&first, &Context::new()),
                findings(&second, &Context::new())
            );
        }
    }

    #[test]
    fn a_cut_packet_is_never_assessed(
        attributes in attributes(),
        cut in 1usize..=20,
    ) {
        let payload = build(1, &attributes);
        let end = payload.len() - cut;
        let short = matches!(
            Packet::parse(&payload[..end]),
            Err(Error::TooShort { .. } | Error::LengthExceedsInput { .. })
        );
        prop_assert!(short);
    }
}
