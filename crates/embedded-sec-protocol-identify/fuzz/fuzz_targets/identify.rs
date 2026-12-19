#![no_main]

use embedded_sec_protocol_identify::{
    check, identify, Config, Input, Protocol, Transport, MAX_CANDIDATES,
};
use libfuzzer_sys::fuzz_target;

// Byte 0 selects the transport, bytes 1..3 a port hint, the rest is payload.
fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let (port, payload) = match rest.first_chunk::<2>() {
        Some(chunk) => (Some(u16::from_be_bytes(*chunk)), &rest[2..]),
        None => (None, rest),
    };
    let mut input = Input::new(payload);
    match selector % 3 {
        0 => input = input.with_transport(Transport::Tcp),
        1 => input = input.with_transport(Transport::Udp),
        _ => {}
    }
    if let Some(p) = port {
        input = input.with_port_hint(p);
    }

    let id = identify(&input, &Config::DEFAULT);
    assert!(id.len() <= MAX_CANDIDATES);
    let mut previous = None;
    for candidate in id.candidates() {
        assert!(candidate.evidence.start <= candidate.evidence.end);
        assert!(candidate.evidence.end <= payload.len());
        if let Some(prev) = previous {
            assert!(candidate.confidence <= prev);
        }
        previous = Some(candidate.confidence);
    }
    for protocol in Protocol::ALL {
        let _ = check(protocol, &input);
    }
});
