//! Integration tests for Modbus TCP observation through the public API.
//! All frames are synthetic and annotated byte by byte.

use embedded_sec_modbus_observation::{
    parse_tcp_adu, Direction, Error, ExceptionCode, FieldIssue, Finding, FindingClass,
    FunctionCategory, FunctionSet, ObservationPolicy, Observer, Severity,
};

type Obs = Observer<4, 8>;

/// Build a TCP ADU: txn, protocol 0, length = 1 + pdu.len(), unit, pdu.
fn tcp(buf: &mut [u8; 260], txn: u16, unit: u8, pdu: &[u8]) -> usize {
    let len = 1 + pdu.len();
    buf[0..2].copy_from_slice(&txn.to_be_bytes());
    buf[2..4].copy_from_slice(&[0, 0]);
    buf[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    buf[6] = unit;
    buf[7..7 + pdu.len()].copy_from_slice(pdu);
    6 + len
}

fn has(findings: &embedded_sec_modbus_observation::Findings, want: Finding) -> bool {
    findings.iter().any(|f| *f == want)
}

#[test]
fn read_request_response_pair_is_clean() {
    let mut o = Obs::default();
    // 00 07 | 00 00 | 00 06 | 01 | 01 00 13 00 13  -> read coils start 0x13 qty 19
    let req = [0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x01, 0x01, 0x00, 0x13, 0x00, 0x13];
    // 19 coils -> ceil(19/8) = 3 bytes: 00 07 | 00 00 | 00 06 | 01 | 01 03 CD 6B 05
    let resp = [0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x01, 0x01, 0x03, 0xCD, 0x6B, 0x05];
    assert!(o.observe_tcp(&req, Direction::Request, 100).is_empty());
    assert!(o.observe_tcp(&resp, Direction::Response, 200).is_empty());
    assert_eq!(o.stats().requests, 1);
    assert_eq!(o.stats().responses, 1);
    assert_eq!(o.stats().matched, 1);
}

#[test]
fn write_is_not_permitted_by_default() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC16 write multiple registers: start 0x0001, qty 2, byte count 4, values 000A 0102.
    let n = tcp(&mut b, 9, 0x05, &[0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(has(
        &f,
        Finding::FunctionNotPermitted {
            unit: 0x05,
            function: 0x10,
            category: FunctionCategory::Write
        }
    ));
    assert_eq!(f.max_severity(), Some(Severity::High));
    assert!(!f.contains_code("MODBUS-BROADCAST-WRITE"));
}

#[test]
fn permitted_write_produces_no_policy_finding() {
    let mut policy = ObservationPolicy::read_only();
    policy.permitted = FunctionSet::reads().with(6);
    let mut o: Obs = Observer::new(policy);
    let mut b = [0u8; 260];
    // FC6 write single register addr 1 value 3.
    let n = tcp(&mut b, 1, 0x11, &[0x06, 0x00, 0x01, 0x00, 0x03]);
    assert!(o.observe_tcp(&b[..n], Direction::Request, 0).is_empty());
    // Echo response.
    assert!(o.observe_tcp(&b[..n], Direction::Response, 5).is_empty());
}

#[test]
fn echo_mismatch_detected() {
    let mut policy = ObservationPolicy::read_only();
    policy.permitted = FunctionSet::reads().with(6);
    let mut o: Obs = Observer::new(policy);
    let mut b = [0u8; 260];
    let n = tcp(&mut b, 1, 0x11, &[0x06, 0x00, 0x01, 0x00, 0x03]);
    o.observe_tcp(&b[..n], Direction::Request, 0);
    let n = tcp(&mut b, 1, 0x11, &[0x06, 0x00, 0x01, 0x00, 0x04]);
    let f = o.observe_tcp(&b[..n], Direction::Response, 1);
    assert!(has(
        &f,
        Finding::InvalidResponse {
            unit: 0x11,
            function: 0x06,
            issue: FieldIssue::EchoMismatch
        }
    ));
}

#[test]
fn diagnostics_force_listen_only() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC8 sub-function 0x0004 (force listen only), data 0000.
    let n = tcp(&mut b, 3, 0x02, &[0x08, 0x00, 0x04, 0x00, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(has(
        &f,
        Finding::FunctionNotPermitted {
            unit: 0x02,
            function: 0x08,
            category: FunctionCategory::Diagnostic
        }
    ));
    assert!(has(
        &f,
        Finding::StateChangingDiagnostic {
            unit: 0x02,
            sub_function: 0x0004
        }
    ));
}

#[test]
fn diagnostics_change_ascii_delimiter_is_state_changing() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC8 sub-function 0x0003 (change ASCII input delimiter), data CHAR 00 with CHAR = ':'
    // (Application Protocol V1.1b3 §6.8.1).
    let n = tcp(&mut b, 4, 0x02, &[0x08, 0x00, 0x03, 0x3A, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(has(
        &f,
        Finding::StateChangingDiagnostic {
            unit: 0x02,
            sub_function: 0x0003
        }
    ));
    assert!(f.contains_code("MODBUS-STATE-CHANGING-DIAGNOSTIC"));
}

#[test]
fn every_state_changing_sub_function_is_reported() {
    // Sub-functions 0x01, 0x03, 0x04, 0x0A, 0x14, each with data 00 00 (§6.8.1).
    for (i, sub) in [0x0001u16, 0x0003, 0x0004, 0x000A, 0x0014].into_iter().enumerate() {
        let mut o = Obs::default();
        let mut b = [0u8; 260];
        let [hi, lo] = sub.to_be_bytes();
        let n = tcp(&mut b, i as u16, 0x07, &[0x08, hi, lo, 0x00, 0x00]);
        let f = o.observe_tcp(&b[..n], Direction::Request, 0);
        assert!(
            has(&f, Finding::StateChangingDiagnostic { unit: 0x07, sub_function: sub }),
            "sub-function {sub:#06x}"
        );
    }
}

#[test]
fn diagnostics_counter_reads_are_not_state_changing() {
    // 0x0002 (return diagnostic register) and 0x000B..=0x0012 (return ... count) only read.
    for sub in core::iter::once(0x0002u16).chain(0x000B..=0x0012) {
        let mut o = Obs::default();
        let mut b = [0u8; 260];
        let [hi, lo] = sub.to_be_bytes();
        let n = tcp(&mut b, 1, 0x07, &[0x08, hi, lo, 0x00, 0x00]);
        let f = o.observe_tcp(&b[..n], Direction::Request, 0);
        assert!(
            !f.contains_code("MODBUS-STATE-CHANGING-DIAGNOSTIC"),
            "sub-function {sub:#06x}"
        );
    }
}

#[test]
fn diagnostics_return_query_data_is_not_state_changing() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC8 sub-function 0x0000 (return query data), data A5 37.
    let n = tcp(&mut b, 3, 0x02, &[0x08, 0x00, 0x00, 0xA5, 0x37]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(!f.contains_code("MODBUS-STATE-CHANGING-DIAGNOSTIC"));
}

#[test]
fn unknown_and_user_defined_functions() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC 0x41 (65): user-defined.
    let n = tcp(&mut b, 1, 1, &[0x41, 0xAA]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(has(
        &f,
        Finding::FunctionNotPermitted {
            unit: 1,
            function: 0x41,
            category: FunctionCategory::UserDefined
        }
    ));
    // FC 0x5A (90): not public, not user-defined.
    let n = tcp(&mut b, 2, 1, &[0x5A]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(has(
        &f,
        Finding::FunctionNotPermitted {
            unit: 1,
            function: 0x5A,
            category: FunctionCategory::Unknown
        }
    ));
}

#[test]
fn device_identification_category() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC43 MEI 14, read device id code 1 (basic), object 0.
    let n = tcp(&mut b, 1, 1, &[0x2B, 0x0E, 0x01, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    assert!(has(
        &f,
        Finding::FunctionNotPermitted {
            unit: 1,
            function: 0x2B,
            category: FunctionCategory::Identification
        }
    ));
}

#[test]
fn invalid_request_quantity() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // FC3 qty 0 is invalid.
    let n = tcp(&mut b, 1, 1, &[0x03, 0x00, 0x00, 0x00, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 0);
    let hit = f.iter().find(|x| x.code() == "MODBUS-INVALID-REQUEST");
    assert_eq!(
        hit,
        Some(&Finding::InvalidRequest {
            unit: 1,
            function: 3,
            issue: FieldIssue::QuantityOutOfRange { quantity: 0, max: 125 }
        })
    );
    assert_eq!(hit.map(Finding::class), Some(FindingClass::Malformed));
}

#[test]
fn exception_response_and_storm() {
    let mut policy = ObservationPolicy::read_only();
    policy.exception_storm_threshold = 3;
    policy.exception_window_us = 1_000;
    let mut o: Obs = Observer::new(policy);
    let mut b = [0u8; 260];
    let mut storms = 0;
    for i in 0..5u16 {
        // 0x83 = exception for FC3; code 02 illegal data address.
        let n = tcp(&mut b, i, 0x11, &[0x83, 0x02]);
        let f = o.observe_tcp(&b[..n], Direction::Response, u64::from(i) * 10);
        assert!(has(
            &f,
            Finding::ExceptionResponse {
                unit: 0x11,
                function: 3,
                code: ExceptionCode::IllegalDataAddress
            }
        ));
        if f.contains_code("MODBUS-EXCEPTION-STORM") {
            storms += 1;
            assert_eq!(i, 2, "storm must fire exactly when the 3rd exception arrives");
        }
    }
    assert_eq!(storms, 1);
    assert_eq!(o.stats().exceptions, 5);
    // A new window (> 1000 µs later) restarts the count.
    for i in 0..3u16 {
        let n = tcp(&mut b, 100 + i, 0x11, &[0x83, 0x02]);
        let f = o.observe_tcp(&b[..n], Direction::Response, 10_000 + u64::from(i));
        if i == 2 {
            assert!(has(&f, Finding::ExceptionStorm { unit: 0x11, count: 3 }));
        }
    }
}

#[test]
fn unknown_exception_code_preserved() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    let n = tcp(&mut b, 1, 1, &[0x81, 0x7E]);
    let f = o.observe_tcp(&b[..n], Direction::Response, 0);
    assert!(has(
        &f,
        Finding::ExceptionResponse {
            unit: 1,
            function: 1,
            code: ExceptionCode::Unknown(0x7E)
        }
    ));
}

#[test]
fn response_function_mismatch() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    // Request FC3 qty 1.
    let n = tcp(&mut b, 5, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    o.observe_tcp(&b[..n], Direction::Request, 0);
    // Response with FC4 (byte count 2) for the same transaction.
    let n = tcp(&mut b, 5, 1, &[0x04, 0x02, 0x00, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Response, 1);
    assert!(has(
        &f,
        Finding::ResponseFunctionMismatch {
            unit: 1,
            expected: 3,
            observed: 4
        }
    ));
}

#[test]
fn unmatched_response_and_wrong_unit() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    let n = tcp(&mut b, 5, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    o.observe_tcp(&b[..n], Direction::Request, 0);
    // Same txn, different unit: not a match.
    let n = tcp(&mut b, 5, 2, &[0x03, 0x02, 0x00, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Response, 1);
    assert!(has(
        &f,
        Finding::UnmatchedResponse {
            unit: 2,
            transaction_id: Some(5)
        }
    ));
    assert_eq!(o.pending_len(), 1);
}

#[test]
fn pairing_table_eviction() {
    let mut o: Observer<1, 2> = Observer::default();
    let mut b = [0u8; 260];
    for txn in 0..2u16 {
        let n = tcp(&mut b, txn, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
        assert!(o.observe_tcp(&b[..n], Direction::Request, u64::from(txn)).is_empty());
    }
    let n = tcp(&mut b, 2, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    let f = o.observe_tcp(&b[..n], Direction::Request, 2);
    assert!(has(&f, Finding::PairingTableFull { capacity: 2 }));
    assert_eq!(o.stats().evicted, 1);
    // Oldest (txn 0) was evicted; its response is now unmatched.
    let n = tcp(&mut b, 0, 1, &[0x03, 0x02, 0x00, 0x00]);
    let f = o.observe_tcp(&b[..n], Direction::Response, 3);
    assert!(f.contains_code("MODBUS-UNMATCHED-RESPONSE"));
    // txn 2 is still pending and matches.
    let n = tcp(&mut b, 2, 1, &[0x03, 0x02, 0x00, 0x00]);
    assert!(o.observe_tcp(&b[..n], Direction::Response, 4).is_empty());
}

#[test]
fn malformed_frames() {
    let mut o = Obs::default();
    // Protocol id 0x0001.
    let f = o.observe_tcp(
        &[0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01],
        Direction::Request,
        0,
    );
    assert!(has(&f, Finding::Malformed(Error::ProtocolId(1))));
    // Length 6 declared, only 3 PDU bytes present.
    let f = o.observe_tcp(
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00],
        Direction::Request,
        0,
    );
    assert!(has(&f, Finding::Malformed(Error::Truncated)));
    // Empty input.
    let f = o.observe_tcp(&[], Direction::Response, 0);
    assert!(has(&f, Finding::Malformed(Error::Truncated)));
    assert_eq!(o.stats().malformed, 3);
    assert_eq!(o.stats().frames, 3);
}

#[test]
fn multiple_adus_in_one_segment() {
    let mut o = Obs::default();
    let mut seg = [0u8; 24];
    // Two read requests (txn 1 and 2), 12 bytes each.
    let one = [0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01];
    seg[..12].copy_from_slice(&one);
    seg[12..].copy_from_slice(&one);
    seg[13] = 0x02;
    let mut rest: &[u8] = &seg;
    let mut count = 0;
    while !rest.is_empty() {
        let (adu, tail) = parse_tcp_adu(rest).unwrap();
        assert!(o.observe_tcp_adu(&adu, Direction::Request, 0).is_empty());
        rest = tail;
        count += 1;
    }
    assert_eq!(count, 2);
    assert_eq!(o.pending_len(), 2);
    // observe_tcp on the whole segment reports the trailing ADU as trailing bytes.
    let f = Obs::default().observe_tcp(&seg, Direction::Request, 0);
    assert!(has(&f, Finding::Malformed(Error::TrailingBytes { extra: 12 })));
}

#[test]
fn clock_going_backwards_does_not_expire() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    let n = tcp(&mut b, 1, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    o.observe_tcp(&b[..n], Direction::Request, 5_000_000);
    let n = tcp(&mut b, 1, 1, &[0x03, 0x02, 0x00, 0x00]);
    assert!(o.observe_tcp(&b[..n], Direction::Response, 0).is_empty());
}

#[test]
fn clear_state_forgets_pending() {
    let mut o = Obs::default();
    let mut b = [0u8; 260];
    let n = tcp(&mut b, 1, 1, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    o.observe_tcp(&b[..n], Direction::Request, 0);
    o.clear_state();
    assert_eq!(o.pending_len(), 0);
    assert_eq!(o.stats().requests, 1);
}
