//! Decoding and protocol-validation tests through the public API.
//! Every packet is synthetic.

mod common;

use common::{frame, publish, subscribe, unsubscribe, ConnectSpec};
use embedded_sec_mqtt_policy::{
    parse_packet, validate_frame, Error, FindingKind, Findings, Packet, PacketType, ParseOptions,
    ProtocolName, ProtocolVersion, QoS, TopicError, Violation,
};

const V3: ProtocolVersion = ProtocolVersion::V3_1_1;
const V5: ProtocolVersion = ProtocolVersion::V5;

fn violations(bytes: &[u8], version: ProtocolVersion) -> Findings<32> {
    let frame = parse_packet(bytes, version, &ParseOptions::new()).expect("decodes");
    let mut findings = Findings::new();
    validate_frame(&frame, version, &mut findings);
    findings
}

fn has(findings: &Findings<32>, v: Violation) -> bool {
    findings.contains(FindingKind::ProtocolViolation(v))
}

// ---------------------------------------------------------------- CONNECT

#[test]
fn hand_encoded_connect_v311() {
    let bytes: [u8; 16] = [
        0x10, // CONNECT (type 1), flags 0000
        0x0E, // remaining length 14
        0x00, 0x04, b'M', b'Q', b'T', b'T', // protocol name "MQTT"
        0x04, // protocol level 4 = 3.1.1
        0x02, // connect flags: clean session only
        0x00, 0x3C, // keep alive 60 s
        0x00, 0x02, b'c', b'1', // client id "c1"
    ];
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    assert_eq!(f.header.packet_type, PacketType::Connect);
    assert_eq!(f.encoded_len(), 16);
    let Packet::Connect(c) = f.packet else {
        panic!("not a connect");
    };
    assert_eq!(c.protocol_name, ProtocolName::Mqtt);
    assert_eq!(c.keep_alive_secs, 60);
    assert_eq!(c.client_id_len, 2);
    assert!(violations(&bytes, V3).is_empty());
}

#[test]
fn hand_encoded_connect_v5_with_properties() {
    // Body: name 6 + level 1 + flags 1 + keep alive 2 + property length 1
    //       + properties 5 + client id 3 = 19 (0x13). Total 21 bytes.
    let bytes: [u8; 21] = [
        0x10, // CONNECT
        0x13, // remaining length 19
        0x00, 0x04, b'M', b'Q', b'T', b'T', // "MQTT"
        0x05, // level 5
        0x02, // clean start
        0x00, 0x0A, // keep alive 10 s
        0x05, // property length 5
        0x11, 0x00, 0x00, 0x00, 0x0A, // Session Expiry Interval (id 0x11) = 10; skipped
        0x00, 0x01, b'x', // client id "x"
    ];
    // The version argument is ignored for CONNECT: the packet's level wins.
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Connect(c) = f.packet else {
        panic!("not a connect");
    };
    assert_eq!(c.version, ProtocolVersion::V5);
    assert_eq!(c.properties_len, 5);
    assert_eq!(c.client_id_len, 1);
    assert!(violations(&bytes, V5).is_empty());

    // Same packet declaring 20 body bytes with one extra byte at the end.
    let mut longer = bytes.to_vec();
    longer[1] = 0x14;
    longer.push(0xAA);
    assert_eq!(
        parse_packet(&longer, V5, &ParseOptions::new()),
        Err(Error::TrailingBytes)
    );
}

#[test]
fn connect_v5_property_length_overrun() {
    // Property length 0x7F but only a few bytes follow.
    let body = [
        0x00, 0x04, b'M', b'Q', b'T', b'T', 0x05, 0x02, 0x00, 0x0A, 0x7F, 0x00, 0x01, b'x',
    ];
    let bytes = frame(0x10, &body);
    assert_eq!(
        parse_packet(&bytes, V5, &ParseOptions::new()),
        Err(Error::FieldOverrun)
    );
}

#[test]
fn connect_with_will_v311() {
    let bytes = ConnectSpec {
        flags: 0x02 | 0x04 | 0x08 | 0x20, // clean, will, will QoS 1, will retain
        will: Some(("status/dev-1", "offline")),
        ..ConnectSpec::v311()
    }
    .build();
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Connect(c) = f.packet else {
        panic!("not a connect");
    };
    let will = c.will.expect("will present");
    assert_eq!(will.topic, "status/dev-1");
    assert_eq!(will.message_len, 7);
    assert_eq!(c.will_qos_bits(), 1);
    assert!(c.will_retain());
    assert!(violations(&bytes, V3).is_empty());
}

#[test]
fn connect_with_will_v5() {
    let bytes = ConnectSpec {
        level: 5,
        flags: 0x02 | 0x04,
        will: Some(("lwt", "bye")),
        ..ConnectSpec::v311()
    }
    .build();
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Connect(c) = f.packet else {
        panic!("not a connect");
    };
    assert_eq!(c.version, ProtocolVersion::V5);
    assert_eq!(c.will.map(|w| w.topic), Some("lwt"));
}

#[test]
fn connect_reserved_flag_and_will_inconsistency() {
    // 0x01 reserved bit, 0x18 will QoS 3, 0x20 will retain, will flag 0.
    let bytes = ConnectSpec {
        flags: 0x02 | 0x01 | 0x18 | 0x20,
        ..ConnectSpec::v311()
    }
    .build();
    let v = violations(&bytes, V3);
    assert!(has(&v, Violation::ConnectReservedFlagSet));
    assert!(has(&v, Violation::WillFieldsWithoutWillFlag));
    assert!(has(&v, Violation::InvalidWillQos));
}

#[test]
fn password_without_username_is_311_only() {
    let v311 = ConnectSpec {
        flags: 0x02 | 0x40,
        password: Some("pw"),
        ..ConnectSpec::v311()
    }
    .build();
    assert!(has(&violations(&v311, V3), Violation::PasswordWithoutUsername));

    let v5 = ConnectSpec {
        level: 5,
        flags: 0x02 | 0x40,
        password: Some("pw"),
        ..ConnectSpec::v311()
    }
    .build();
    assert!(!has(&violations(&v5, V5), Violation::PasswordWithoutUsername));
}

#[test]
fn empty_client_id_rules() {
    let no_clean = ConnectSpec {
        flags: 0x00,
        client_id: "",
        ..ConnectSpec::v311()
    }
    .build();
    assert!(has(&violations(&no_clean, V3), Violation::EmptyClientIdWithoutCleanSession));

    let clean = ConnectSpec {
        client_id: "",
        ..ConnectSpec::v311()
    }
    .build();
    assert!(violations(&clean, V3).is_empty());

    // MQTT 5.0 does not tie an empty client id to Clean Start.
    let v5 = ConnectSpec {
        level: 5,
        flags: 0x00,
        client_id: "",
        ..ConnectSpec::v311()
    }
    .build();
    assert!(violations(&v5, V5).is_empty());
}

#[test]
fn mqtt31_client_id_length_bounds() {
    for (id, bad) in [("", true), ("a", false), ("abcdefghijklmnopqrstuvw", false), ("abcdefghijklmnopqrstuvwx", true)] {
        let bytes = ConnectSpec {
            name: "MQIsdp",
            level: 3,
            client_id: id,
            ..ConnectSpec::v311()
        }
        .build();
        let v = violations(&bytes, V3);
        let len = u16::try_from(id.len()).unwrap();
        assert_eq!(has(&v, Violation::ClientIdLengthOutOfRange { len }), bad, "id {id:?}");
        assert!(!has(&v, Violation::ProtocolNameLevelMismatch { level: 3 }));
    }
}

#[test]
fn protocol_name_level_mismatch() {
    let bytes = ConnectSpec {
        name: "MQTT",
        level: 3,
        ..ConnectSpec::v311()
    }
    .build();
    assert!(has(&violations(&bytes, V3), Violation::ProtocolNameLevelMismatch { level: 3 }));
}

#[test]
fn will_topic_with_wildcard() {
    let bytes = ConnectSpec {
        flags: 0x02 | 0x04,
        will: Some(("a/#", "x")),
        ..ConnectSpec::v311()
    }
    .build();
    assert!(has(
        &violations(&bytes, V3),
        Violation::InvalidWillTopic(TopicError::WildcardInTopicName)
    ));
}

#[test]
fn connect_strings_must_be_valid_utf8_without_nul() {
    // client id "a\0" (contains U+0000)
    let body = [
        0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3C, 0x00, 0x02, b'a', 0x00,
    ];
    assert_eq!(
        parse_packet(&frame(0x10, &body), V3, &ParseOptions::new()),
        Err(Error::NullCharacter)
    );
    // client id with a lone continuation byte 0x80
    let body = [
        0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3C, 0x00, 0x01, 0x80,
    ];
    assert_eq!(
        parse_packet(&frame(0x10, &body), V3, &ParseOptions::new()),
        Err(Error::InvalidUtf8)
    );
}

#[test]
fn password_bytes_never_reach_debug_output() {
    let bytes = ConnectSpec {
        flags: 0x02 | 0x80 | 0x40,
        username: Some("operator"),
        password: Some("Zq9-synthetic-pw"),
        ..ConnectSpec::v311()
    }
    .build();
    for opts in [ParseOptions::new(), ParseOptions::new().with_username_capture(true)] {
        let f = parse_packet(&bytes, V3, &opts).unwrap();
        let text = format!("{f:?} {f:#?}");
        assert!(!text.contains("Zq9"), "password leaked");
        assert!(!text.contains("operator"), "user name leaked");
        let Packet::Connect(c) = f.packet else {
            panic!("not a connect");
        };
        assert!(c.password_present);
        assert_eq!(c.username_len, Some(8));
        assert_eq!(c.username.is_some(), opts.username_capture_enabled());
    }
}

#[test]
fn long_username_capture_is_bounded() {
    let long = "u".repeat(300);
    let bytes = ConnectSpec {
        flags: 0x02 | 0x80,
        username: Some(long.as_str()),
        ..ConnectSpec::v311()
    }
    .build();
    let f = parse_packet(&bytes, V3, &ParseOptions::new().with_username_capture(true)).unwrap();
    let Packet::Connect(c) = f.packet else {
        panic!("not a connect");
    };
    let captured = c.username.unwrap();
    assert_eq!(captured.len(), embedded_sec_mqtt_policy::USERNAME_CAPTURE_CAPACITY);
    assert!(captured.is_truncated());
    assert_eq!(c.username_len, Some(300));
}

// ---------------------------------------------------------------- CONNACK

#[test]
fn connack_v311() {
    // 0x20 CONNACK, length 2, flags 0x00, return code 0x05 (not authorized).
    let f = parse_packet(&[0x20, 0x02, 0x00, 0x05], V3, &ParseOptions::new()).unwrap();
    let Packet::Connack(c) = f.packet else {
        panic!("not a connack");
    };
    assert!(!c.session_present());
    assert_eq!(c.code, 5);
    assert!(violations(&[0x20, 0x02, 0x00, 0x05], V3).is_empty());
}

#[test]
fn connack_violations() {
    // Reserved ack flag bit 1 set, session present with refusal 0x04.
    let v = violations(&[0x20, 0x02, 0x03, 0x04], V3);
    assert!(has(&v, Violation::ConnackReservedFlagsSet));
    assert!(has(&v, Violation::SessionPresentWithRefusal));
    // Undefined return code 0x06.
    assert!(has(&violations(&[0x20, 0x02, 0x00, 0x06], V3), Violation::InvalidConnackCode(6)));
    // 3.1.1 CONNACK with three body bytes.
    assert!(has(
        &violations(&[0x20, 0x03, 0x00, 0x00, 0x00], V3),
        Violation::UnexpectedRemainingLength {
            packet_type: PacketType::Connack,
            expected: 2,
            actual: 3
        }
    ));
}

#[test]
fn connack_v5_with_and_without_properties() {
    // flags 0, reason 0x87 Not authorized, property length 0.
    let f = parse_packet(&[0x20, 0x03, 0x00, 0x87, 0x00], V5, &ParseOptions::new()).unwrap();
    let Packet::Connack(c) = f.packet else {
        panic!("not a connack");
    };
    assert_eq!(c.code, 0x87);
    // Property block omitted.
    assert!(parse_packet(&[0x20, 0x02, 0x00, 0x00], V5, &ParseOptions::new()).is_ok());
    // Extra byte after an empty property block.
    assert_eq!(
        parse_packet(&[0x20, 0x04, 0x00, 0x00, 0x00, 0xAA], V5, &ParseOptions::new()),
        Err(Error::TrailingBytes)
    );
    // Too short: only the flags byte.
    assert_eq!(
        parse_packet(&[0x20, 0x01, 0x00], V5, &ParseOptions::new()),
        Err(Error::FieldOverrun)
    );
}

// ---------------------------------------------------------------- PUBLISH

#[test]
fn hand_encoded_publish_qos1_retain() {
    let bytes: [u8; 11] = [
        0x33, // PUBLISH, flags 0011: QoS 1, RETAIN
        0x09, // remaining length 9
        0x00, 0x03, b'a', b'/', b'b', // topic "a/b"
        0x00, 0x0A, // packet id 10
        b'h', b'i', // payload (length only is kept)
    ];
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Publish(p) = f.packet else {
        panic!("not a publish");
    };
    assert_eq!(p.topic, "a/b");
    assert_eq!(p.qos(), Some(QoS::AtLeastOnce));
    assert!(p.retain());
    assert!(!p.dup());
    assert_eq!(p.packet_id, Some(10));
    assert_eq!(p.payload_len, 2);
    assert!(violations(&bytes, V3).is_empty());
}

#[test]
fn publish_violations() {
    // QoS 3 (flags 0110).
    let q3 = publish(0b0110, "t", Some(1), false, b"");
    assert!(has(&violations(&q3, V3), Violation::InvalidPublishQos));
    // DUP with QoS 0 (flags 1000).
    let dup = publish(0b1000, "t", None, false, b"");
    assert!(has(&violations(&dup, V3), Violation::DupFlagWithQos0));
    // Wildcard in topic name.
    let wc = publish(0, "a/+/c", None, false, b"");
    assert!(has(
        &violations(&wc, V3),
        Violation::InvalidTopicName(TopicError::WildcardInTopicName)
    ));
    // Packet id 0 with QoS 1.
    let zero = publish(0b0010, "t", Some(0), false, b"");
    assert!(has(&violations(&zero, V3), Violation::ZeroPacketIdentifier));
}

#[test]
fn empty_topic_rule_depends_on_version() {
    let v3 = publish(0, "", None, false, b"x");
    assert!(has(&violations(&v3, V3), Violation::InvalidTopicName(TopicError::Empty)));
    let v5 = publish(0, "", None, true, b"x");
    assert!(!has(&violations(&v5, V5), Violation::InvalidTopicName(TopicError::Empty)));
}

#[test]
fn publish_v5_properties_are_skipped() {
    let bytes = publish(0b0010, "t", Some(7), true, b"abc");
    let f = parse_packet(&bytes, V5, &ParseOptions::new()).unwrap();
    let Packet::Publish(p) = f.packet else {
        panic!("not a publish");
    };
    assert_eq!(p.properties_len, 0);
    assert_eq!(p.payload_len, 3);
}

#[test]
fn publish_topic_overrun() {
    // Topic length 0x00FF but only 1 byte in the body.
    assert_eq!(
        parse_packet(&[0x30, 0x03, 0x00, 0xFF, b'a'], V3, &ParseOptions::new()),
        Err(Error::FieldOverrun)
    );
}

// ---------------------------------------------------------------- SUBSCRIBE

#[test]
fn hand_encoded_subscribe() {
    let bytes: [u8; 8] = [
        0x82, // SUBSCRIBE, required flags 0010
        0x06, // remaining length 6
        0x00, 0x01, // packet id 1
        0x00, 0x01, b'#', // filter "#"
        0x00, // requested QoS 0
    ];
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Subscribe(s) = f.packet else {
        panic!("not a subscribe");
    };
    assert_eq!(s.packet_id, 1);
    assert_eq!(s.filter_count, 1);
    let subs: Vec<_> = s.subscriptions().collect();
    assert_eq!(subs.len(), 1);
    let first = subs[0].unwrap();
    assert_eq!(first.filter, "#");
    assert_eq!(first.qos_bits(), 0);
    assert!(violations(&bytes, V3).is_empty());
}

#[test]
fn subscribe_violations() {
    let bytes = subscribe(
        0,
        false,
        &[("a/#/b", 0x00), ("a+", 0x01), ("ok/+", 0x03), ("x", 0x04)],
    );
    let v = violations(&bytes, V3);
    assert!(has(&v, Violation::ZeroPacketIdentifier));
    assert!(has(&v, Violation::InvalidTopicFilter(TopicError::MultiLevelWildcardNotLast)));
    assert!(has(
        &v,
        Violation::InvalidTopicFilter(TopicError::SingleLevelWildcardNotWholeLevel)
    ));
    assert!(has(&v, Violation::InvalidSubscriptionQos));
    assert!(has(&v, Violation::SubscriptionOptionsReservedBits(0x04)));
}

#[test]
fn subscribe_v5_options() {
    // 0x04 No Local is legal in 5.0; 0x30 retain handling 3 is not; 0x40 reserved.
    let bytes = subscribe(5, true, &[("a", 0x04), ("b", 0x30), ("c", 0x40), ("$share/g/d", 0x04)]);
    let v = violations(&bytes, V5);
    assert!(!has(&v, Violation::SubscriptionOptionsReservedBits(0x04)));
    assert!(has(&v, Violation::InvalidRetainHandling));
    assert!(has(&v, Violation::SubscriptionOptionsReservedBits(0x40)));
    assert!(has(&v, Violation::NoLocalOnSharedSubscription));
}

#[test]
fn subscribe_wrong_flags_and_empty_list() {
    // 0x80: SUBSCRIBE with flags 0000 instead of 0010; packet id 1; no filters.
    let bytes = frame(0x80, &[0x00, 0x01]);
    let v = violations(&bytes, V3);
    assert!(has(
        &v,
        Violation::InvalidFixedHeaderFlags {
            packet_type: PacketType::Subscribe,
            flags: 0
        }
    ));
    assert!(has(&v, Violation::EmptySubscriptionList));
}

#[test]
fn subscribe_missing_options_byte() {
    // Filter "a" without its options byte.
    let bytes = frame(0x82, &[0x00, 0x01, 0x00, 0x01, b'a']);
    assert_eq!(parse_packet(&bytes, V3, &ParseOptions::new()), Err(Error::FieldOverrun));
}

#[test]
fn many_filters_are_counted_with_saturation_safe_types() {
    let filters: Vec<String> = (0..500).map(|i| format!("f/{i}")).collect();
    let entries: Vec<(&str, u8)> = filters.iter().map(|s| (s.as_str(), 1)).collect();
    let bytes = subscribe(9, false, &entries);
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Subscribe(s) = f.packet else {
        panic!("not a subscribe");
    };
    assert_eq!(s.filter_count, 500);
    assert_eq!(s.subscriptions().count(), 500);
}

// ---------------------------------------------------------------- UNSUBSCRIBE

#[test]
fn unsubscribe_filters() {
    let bytes = unsubscribe(3, &["a/b", "c/#"]);
    let f = parse_packet(&bytes, V3, &ParseOptions::new()).unwrap();
    let Packet::Unsubscribe(u) = f.packet else {
        panic!("not an unsubscribe");
    };
    assert_eq!(u.filter_count, 2);
    let filters: Vec<&str> = u.filters().map(Result::unwrap).collect();
    assert_eq!(filters, ["a/b", "c/#"]);
    assert!(violations(&bytes, V3).is_empty());

    let bad = unsubscribe(0, &["x#"]);
    let v = violations(&bad, V3);
    assert!(has(&v, Violation::ZeroPacketIdentifier));
    assert!(has(
        &v,
        Violation::InvalidTopicFilter(TopicError::MultiLevelWildcardNotWholeLevel)
    ));
}

// ---------------------------------------------------------------- framing

#[test]
fn stream_of_packets_advances_by_encoded_len() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&[0xC0, 0x00]); // PINGREQ
    stream.extend_from_slice(&publish(0, "t", None, false, b"p"));
    stream.extend_from_slice(&[0xE0, 0x00]); // DISCONNECT
    let mut rest: &[u8] = &stream;
    let mut types = Vec::new();
    while !rest.is_empty() {
        let f = parse_packet(rest, V3, &ParseOptions::new()).unwrap();
        types.push(f.header.packet_type);
        rest = &rest[f.encoded_len()..];
    }
    assert_eq!(types, [PacketType::Pingreq, PacketType::Publish, PacketType::Disconnect]);
}

#[test]
fn remaining_length_larger_than_input() {
    // Declares 268,435,455 bytes; only a few present.
    assert_eq!(
        parse_packet(&[0x30, 0xFF, 0xFF, 0xFF, 0x7F, 0x00], V3, &ParseOptions::new()),
        Err(Error::Truncated)
    );
}
