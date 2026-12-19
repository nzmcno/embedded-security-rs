//! Fuzz the TCP and RTU parsers, the field validators and the stateful observer.
//! Asserts "no panic" plus cheap invariants.
#![no_main]

use embedded_sec_modbus_observation::{
    parse_rtu_adu, parse_tcp_adu, validate_request, validate_response, Direction, Observer,
    MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // TCP: walk every ADU in the input.
    let mut rest = data;
    while let Ok((adu, tail)) = parse_tcp_adu(rest) {
        assert!(tail.len() < rest.len());
        let _ = validate_request(adu.pdu());
        let _ = validate_response(adu.pdu());
        rest = tail;
    }

    // RTU: the whole input is one candidate frame.
    if let Ok(adu) = parse_rtu_adu(data) {
        let _ = validate_request(adu.pdu());
        let _ = validate_response(adu.pdu());
    }

    // Observer: split the input into variable-sized frames. The first byte of each chunk
    // selects transport/direction and length.
    let mut observer: Observer<4, 4> = Observer::default();
    let mut input = data;
    let mut now: u64 = 0;
    while let Some((&ctl, tail)) = input.split_first() {
        let len = usize::from(ctl >> 2).min(tail.len());
        let (frame, next) = tail.split_at(len);
        let direction = if ctl & 1 == 0 { Direction::Request } else { Direction::Response };
        let findings = if ctl & 2 == 0 {
            observer.observe_tcp(frame, direction, now)
        } else {
            observer.observe_rtu(frame, direction, now)
        };
        assert!(findings.len() <= MAX_FINDINGS);
        assert!(observer.pending_len() <= 4);
        now = now.wrapping_add(u64::from(ctl) * 1_000);
        input = next;
    }
});
