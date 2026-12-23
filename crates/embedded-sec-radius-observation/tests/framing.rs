//! Header and attribute framing: limits, damage, truncation.

mod common;

use common::{codes, findings, tls, udp, Wire, ACCESS_ACCEPT, ACCESS_REQUEST};
use embedded_sec_radius_observation::{Code, Error, Finding, Packet, HEADER_LEN};

/// The error for a payload that must not parse.
fn error(payload: &[u8]) -> Error {
    match Packet::parse(payload) {
        Ok(packet) => panic!("unexpectedly parsed: {packet:?}"),
        Err(error) => error,
    }
}

#[test]
fn header_needs_twenty_bytes() {
    let minimal = Wire::new(ACCESS_ACCEPT).bytes();
    assert_eq!(minimal.len(), HEADER_LEN);
    assert_eq!(error(&[]), Error::TooShort { available: 0 });
    assert_eq!(error(&minimal[..19]), Error::TooShort { available: 19 });

    let packet = Packet::parse(&minimal).unwrap();
    assert_eq!(packet.code(), Code::AccessAccept);
    assert_eq!(packet.identifier(), 0x11);
    assert_eq!(packet.packet_len(), 20);
    assert_eq!(packet.trailing_len(), 0);
    assert_eq!(packet.attributes().count(), 0);
}

#[test]
fn length_field_limits() {
    let mut payload = Wire::new(ACCESS_ACCEPT).attr(18, b"hi").bytes();
    assert_eq!(payload.len(), 24);

    payload[3] = 0;
    assert_eq!(error(&payload), Error::LengthTooSmall { length: 0 });
    payload[3] = 19;
    assert_eq!(error(&payload), Error::LengthTooSmall { length: 19 });
    payload[3] = 25;
    assert_eq!(
        error(&payload),
        Error::LengthExceedsInput {
            length: 25,
            available: 24
        }
    );
    // The high byte counts: 0x0118 is 280.
    payload[2] = 1;
    payload[3] = 24;
    assert_eq!(
        error(&payload),
        Error::LengthExceedsInput {
            length: 280,
            available: 24
        }
    );
}

#[test]
fn bytes_after_the_length_are_ignored_and_reported() {
    let mut payload = Wire::new(ACCESS_ACCEPT).ma().bytes();
    // Would be a broken attribute if it were read.
    payload.push(1);
    let packet = Packet::parse(&payload).unwrap();
    assert_eq!(packet.trailing_len(), 1);
    assert_eq!(packet.attributes().count(), 1);
    assert_eq!(codes(&payload, &tls()), ["RADIUS-TRAILING-BYTES"]);
}

#[test]
fn a_message_authenticator_after_the_packet_does_not_count() {
    let mut payload = Wire::new(ACCESS_ACCEPT).bytes();
    payload.extend_from_slice(&[80, 18]);
    payload.extend_from_slice(&[0xA5; 16]);
    assert_eq!(
        codes(&payload, &udp()),
        [
            "RADIUS-TRAILING-BYTES",
            "RADIUS-PLAIN-TRANSPORT",
            "RADIUS-RESPONSE-NO-MA"
        ]
    );
}

#[test]
fn attribute_length_limits() {
    let one_byte = Wire::new(ACCESS_REQUEST).ma().raw(&[1]).bytes();
    assert_eq!(error(&one_byte), Error::AttributeTruncated { offset: 38 });

    for length in [0, 1] {
        let payload = Wire::new(ACCESS_REQUEST).raw(&[1, length, 9]).bytes();
        assert_eq!(error(&payload), Error::AttributeLength { offset: 20 });
    }

    // Length 2 is an attribute without value.
    let empty = Wire::new(ACCESS_REQUEST).raw(&[25, 2]).bytes();
    let sizes: Vec<usize> = Packet::parse(&empty)
        .unwrap()
        .attributes()
        .map(|attribute| attribute.value_len())
        .collect();
    assert_eq!(sizes, [0]);

    let too_long = Wire::new(ACCESS_REQUEST).raw(&[25, 4, 9]).bytes();
    assert_eq!(
        error(&too_long),
        Error::AttributeExceedsPacket { offset: 20 }
    );

    let longest = Wire::new(ACCESS_REQUEST).attr(25, &[0; 253]).bytes();
    assert_eq!(longest.len(), 275);
    assert!(Packet::parse(&longest).is_ok());
}

#[test]
fn an_attribute_may_not_reach_into_trailing_bytes() {
    let mut payload = Wire::new(ACCESS_REQUEST).raw(&[25, 4, 9]).bytes();
    payload.push(9);
    assert_eq!(
        error(&payload),
        Error::AttributeExceedsPacket { offset: 20 }
    );
}

#[test]
fn attributes_are_listed_in_order() {
    let payload = Wire::new(ACCESS_REQUEST)
        .attr(1, b"x")
        .attr(241, &[4, 0, 0, 0, 1])
        .attr(80, &[0; 16])
        .bytes();
    let packet = Packet::parse(&payload).unwrap();
    let listed: Vec<(String, usize, usize)> = packet
        .attributes()
        .map(|attribute| {
            (
                attribute.id().to_string(),
                attribute.offset(),
                attribute.value_len(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("1".to_string(), 20, 1),
            ("241.4".to_string(), 23, 5),
            ("80".to_string(), 30, 16)
        ]
    );
}

#[test]
fn oversize_starts_above_4096() {
    // 20 + 15 * 255 = 3845, and 251 more bytes make 4096.
    let mut wire = Wire::new(ACCESS_ACCEPT);
    for _ in 0..15 {
        wire = wire.attr(25, &[0; 253]);
    }
    let payload = wire.attr(25, &[0; 249]).bytes();
    assert_eq!(payload.len(), 4096);
    assert!(codes(&payload, &tls()).is_empty());

    let mut wire = Wire::new(ACCESS_ACCEPT);
    for _ in 0..15 {
        wire = wire.attr(25, &[0; 253]);
    }
    let payload = wire.attr(25, &[0; 250]).bytes();
    assert_eq!(
        findings(&payload, &tls()),
        [Finding::Oversize { length: 4097 }]
    );
}

#[test]
fn largest_packet_with_most_attributes() {
    // 65535 - 20 = 65515 = 32756 * 2 + 3.
    let mut wire = Wire::new(ACCESS_ACCEPT).attr(200, b"x");
    for _ in 0..32_756 {
        wire = wire.attr(200, b"");
    }
    let payload = wire.bytes();
    assert_eq!(payload.len(), 65_535);
    assert_eq!(Packet::parse(&payload).unwrap().attributes().count(), 32_757);
    assert_eq!(
        codes(&payload, &tls()),
        ["RADIUS-OVERSIZE", "RADIUS-ATTRIBUTE-UNKNOWN"]
    );
}

#[test]
fn every_truncation_is_an_error() {
    let payload = Wire::new(ACCESS_REQUEST)
        .ma()
        .attr(1, b"@example.org")
        .attr(79, &[2, 1, 0, 5, 1])
        .bytes();
    assert!(Packet::parse(&payload).is_ok());
    for end in 0..payload.len() {
        let cut = &payload[..end];
        let expected = if end < 20 {
            Error::TooShort { available: end }
        } else {
            Error::LengthExceedsInput {
                length: 59,
                available: end,
            }
        };
        assert_eq!(error(cut), expected);
        // Exactly one finding: the rest is not known.
        assert_eq!(findings(cut, &udp()), [Finding::Malformed(expected)]);
    }
}
