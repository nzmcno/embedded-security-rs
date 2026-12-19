//! Audits a short synthetic MQTT 3.1.1 session observed on a plaintext
//! connection and prints the findings. Host example (uses `std`); not run in
//! the authoring phase.

use embedded_sec_mqtt_policy::{
    ConnectionContext, Findings, MqttPolicy, ParseOptions, ProtocolVersion, SessionMonitor,
    Transport,
};

fn main() {
    // CONNECT: "MQTT" level 4, flags 0xC2 (user name, password, clean session),
    // keep alive 0, client id "d1", user name "u", password "p" (synthetic).
    // Remaining length: 10 + 4 + 3 + 3 = 20 (0x14).
    let connect: &[u8] = &[
        0x10, 0x14, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0xC2, 0x00, 0x00, //
        0x00, 0x02, b'd', b'1', 0x00, 0x01, b'u', 0x00, 0x01, b'p',
    ];
    // SUBSCRIBE packet id 1 to "#" with QoS 0. Remaining length 6.
    let subscribe: &[u8] = &[0x82, 0x06, 0x00, 0x01, 0x00, 0x01, b'#', 0x00];
    // PUBLISH retained (flags 0001) on "cfg/x" with payload "1". Remaining length 8.
    let publish: &[u8] = &[0x31, 0x08, 0x00, 0x05, b'c', b'f', b'g', b'/', b'x', b'1'];

    let prefixes = ["cfg/"];
    let policy = MqttPolicy::new().with_sensitive_topic_prefixes(&prefixes);
    let ctx = ConnectionContext::new(Transport::Plaintext, ProtocolVersion::V3_1_1);
    let mut monitor = SessionMonitor::new(ctx);
    let mut findings: Findings<16> = Findings::new();

    for (i, packet) in [connect, subscribe, publish].into_iter().enumerate() {
        let now_ms = u64::try_from(i).unwrap_or(0) * 10;
        if let Err(e) = monitor.observe(packet, now_ms, &policy, &ParseOptions::new(), &mut findings) {
            println!("packet {i}: decode error: {e}");
        }
    }

    for finding in findings.iter() {
        println!("{:?}: {:?}", finding.severity, finding.kind);
    }
    println!("counters: {:?}", monitor.counters());
}
