//! Fuzz target: decoding, validation, assessment and the session monitor must
//! never panic on arbitrary bytes. Not executed in the authoring phase.
#![no_main]

use embedded_sec_mqtt_policy::{
    assess_frame, parse_packet, validate_frame, ConnectionContext, Findings, MqttPolicy,
    ParseOptions, ProtocolVersion, SessionMonitor, Transport,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let prefixes = ["cfg/", "$SYS"];
    let policy = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);
    let opts = ParseOptions::new().with_username_capture(true);
    for version in [ProtocolVersion::V3_1, ProtocolVersion::V3_1_1, ProtocolVersion::V5] {
        if let Ok(frame) = parse_packet(data, version, &opts) {
            // Invariant: a decoded packet never claims more bytes than supplied.
            assert!(frame.encoded_len() <= data.len());
            let mut findings: Findings<16> = Findings::new();
            validate_frame(&frame, version, &mut findings);
            let ctx = ConnectionContext::new(Transport::Plaintext, version);
            assess_frame(&frame, &ctx, &policy, &mut findings);
            assert!(findings.len() <= 16);
        }
    }
    // Treat the input as a stream of packets on one connection.
    let mut monitor = SessionMonitor::new(ConnectionContext::new(
        Transport::Unknown,
        ProtocolVersion::V3_1_1,
    ));
    let mut findings: Findings<8> = Findings::new();
    let mut rest = data;
    let mut now_ms = 0u64;
    // Bounded: each successful step consumes at least two bytes.
    while !rest.is_empty() {
        let Ok(frame) = monitor.observe(rest, now_ms, &policy, &opts, &mut findings) else {
            break;
        };
        let Some(next) = rest.get(frame.encoded_len()..) else {
            break;
        };
        rest = next;
        now_ms = now_ms.wrapping_add(7);
    }
});
