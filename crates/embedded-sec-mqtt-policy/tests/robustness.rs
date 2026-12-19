//! "Never panics" property tests and VBI round trips.

mod common;

use common::{encode_vbi, ConnectSpec};
use embedded_sec_mqtt_policy::{
    assess_frame, decode_variable_byte_integer, parse_packet, validate_frame,
    validate_topic_filter, ConnectionContext, Findings, MqttPolicy, ParseOptions,
    ProtocolVersion, SessionMonitor, Transport, MAX_VARIABLE_BYTE_INTEGER,
};
use proptest::prelude::*;

const VERSIONS: [ProtocolVersion; 3] = [
    ProtocolVersion::V3_1,
    ProtocolVersion::V3_1_1,
    ProtocolVersion::V5,
];

fn exercise(bytes: &[u8]) {
    let prefixes = ["a"];
    let policy = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);
    for version in VERSIONS {
        let opts = ParseOptions::new().with_username_capture(true);
        if let Ok(frame) = parse_packet(bytes, version, &opts) {
            assert!(frame.encoded_len() <= bytes.len());
            let mut findings: Findings<8> = Findings::new();
            validate_frame(&frame, version, &mut findings);
            let ctx = ConnectionContext::new(Transport::Plaintext, version);
            assess_frame(&frame, &ctx, &policy, &mut findings);
            assert!(findings.len() <= 8);
        }
        let mut monitor = SessionMonitor::new(ConnectionContext::new(Transport::Unknown, version));
        let mut findings: Findings<4> = Findings::new();
        let _ = monitor.observe(bytes, 0, &policy, &opts, &mut findings);
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        exercise(&bytes);
    }

    #[test]
    fn packets_with_valid_framing_never_panic(
        first in any::<u8>(),
        body in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let bytes = common::frame(first, &body);
        exercise(&bytes);
    }

    #[test]
    fn vbi_round_trip(value in 0u32..=MAX_VARIABLE_BYTE_INTEGER) {
        let mut out = Vec::new();
        encode_vbi(value, &mut out);
        let (decoded, used) = decode_variable_byte_integer(&out).unwrap();
        prop_assert_eq!(decoded, value);
        prop_assert_eq!(usize::from(used), out.len());
    }

    #[test]
    fn topic_filter_never_panics(filter in "[a-z/+#$]{0,32}") {
        let _ = validate_topic_filter(&filter);
    }
}

#[test]
fn every_prefix_of_valid_connect_is_handled() {
    let bytes = ConnectSpec {
        flags: 0xC2 | 0x04 | 0x20,
        will: Some(("w/t", "m")),
        username: Some("u"),
        password: Some("p"),
        ..ConnectSpec::v311()
    }
    .build();
    for cut in 0..=bytes.len() {
        exercise(&bytes[..cut]);
    }
}
