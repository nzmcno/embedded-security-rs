//! Classify a few synthetic payloads and print the ranked evidence.
//!
//! Authoring-phase example: not executed. Run later with
//! `cargo run --example classify`.

use embedded_sec_protocol_identify::{identify, Config, Input, Transport};

fn main() {
    let samples: [(&str, &[u8], Option<Transport>, Option<u16>); 4] = [
        ("ssh banner", b"SSH-2.0-ExampleSSH_1.0\r\n", Some(Transport::Tcp), Some(22)),
        ("http request", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", Some(Transport::Tcp), Some(8080)),
        ("empty, port only", b"", Some(Transport::Tcp), Some(443)),
        ("ssh banner, no transport", b"SSH-2.0-ExampleSSH_1.0\r\n", None, None),
    ];
    for (label, payload, transport, port) in samples {
        let mut input = Input::new(payload);
        if let Some(t) = transport {
            input = input.with_transport(t);
        }
        if let Some(p) = port {
            input = input.with_port_hint(p);
        }
        let id = identify(&input, &Config::DEFAULT);
        if id.is_unknown() {
            println!("{label}: unknown (port hint {:?})", id.port_hint());
            continue;
        }
        for candidate in id.candidates() {
            println!(
                "{label}: {} {:?} rule=\"{}\" bytes={}..{} value={:?} port_consistent={:?}",
                candidate.protocol,
                candidate.confidence,
                candidate.evidence.rule,
                candidate.evidence.start,
                candidate.evidence.end,
                candidate.evidence.value,
                candidate.port_hint_consistent,
            );
        }
    }
}
