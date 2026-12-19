//! Integration tests for Modbus RTU observation through the public API.
//!
//! RTU frames need a CRC. The helper below appends `crc16_modbus` (low byte first), and that
//! function is checked against the public catalogue value 0x4B37 in `crc_known_answer`.

use embedded_sec_modbus_observation::{
    crc16_modbus, parse_rtu_adu, Direction, Error, Finding, FunctionCategory, Observer,
    MAX_RTU_ADU_LEN,
};

fn rtu(buf: &mut [u8; MAX_RTU_ADU_LEN], address: u8, pdu: &[u8]) -> usize {
    buf[0] = address;
    buf[1..=pdu.len()].copy_from_slice(pdu);
    let n = 1 + pdu.len();
    let crc = crc16_modbus(&buf[..n]);
    buf[n..n + 2].copy_from_slice(&crc.to_le_bytes());
    n + 2
}

#[test]
fn crc_known_answer() {
    // Public CRC catalogue, CRC-16/MODBUS check value.
    assert_eq!(crc16_modbus(b"123456789"), 0x4B37);
}

#[test]
fn rtu_read_pair_is_clean() {
    let mut o: Observer<4, 4> = Observer::default();
    let mut b = [0u8; MAX_RTU_ADU_LEN];
    // Address 0x11, FC4 read input registers start 0x0008 qty 1.
    let n = rtu(&mut b, 0x11, &[0x04, 0x00, 0x08, 0x00, 0x01]);
    assert!(o.observe_rtu(&b[..n], Direction::Request, 0).is_empty());
    // Response: byte count 2, value 000A.
    let n = rtu(&mut b, 0x11, &[0x04, 0x02, 0x00, 0x0A]);
    assert!(o.observe_rtu(&b[..n], Direction::Response, 50).is_empty());
    assert_eq!(o.stats().matched, 1);
}

#[test]
fn broadcast_write_is_flagged_and_not_paired() {
    let mut o: Observer<4, 4> = Observer::default();
    let mut b = [0u8; MAX_RTU_ADU_LEN];
    // Address 0 (broadcast), FC5 write single coil 0x00AC ON (FF00).
    let n = rtu(&mut b, 0x00, &[0x05, 0x00, 0xAC, 0xFF, 0x00]);
    let f = o.observe_rtu(&b[..n], Direction::Request, 0);
    assert!(f.iter().any(|x| *x == Finding::BroadcastWrite { function: 5 }));
    assert!(f.iter().any(|x| *x
        == Finding::FunctionNotPermitted {
            unit: 0,
            function: 5,
            category: FunctionCategory::Write
        }));
    // Serial broadcasts are never answered, so nothing is pending.
    assert_eq!(o.pending_len(), 0);
}

#[test]
fn crc_error_is_malformed() {
    let mut o: Observer<4, 4> = Observer::default();
    let mut b = [0u8; MAX_RTU_ADU_LEN];
    let n = rtu(&mut b, 0x11, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    b[2] ^= 0x01; // corrupt one bit of the PDU
    let f = o.observe_rtu(&b[..n], Direction::Request, 0);
    assert!(f
        .iter()
        .any(|x| matches!(x, Finding::Malformed(Error::CrcMismatch { .. }))));
    assert_eq!(o.stats().malformed, 1);
}

#[test]
fn reserved_address_reported() {
    let mut o: Observer<4, 4> = Observer::default();
    let mut b = [0u8; MAX_RTU_ADU_LEN];
    let n = rtu(&mut b, 248, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    let f = o.observe_rtu(&b[..n], Direction::Request, 0);
    assert!(f.iter().any(|x| *x == Finding::ReservedAddress { address: 248 }));
    let n = rtu(&mut b, 247, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    let f = o.observe_rtu(&b[..n], Direction::Request, 0);
    assert!(!f.contains_code("MODBUS-RESERVED-ADDRESS"));
}

#[test]
fn repeated_request_to_same_address_counts_unanswered() {
    let mut o: Observer<4, 4> = Observer::default();
    let mut b = [0u8; MAX_RTU_ADU_LEN];
    let n = rtu(&mut b, 0x11, &[0x03, 0x00, 0x00, 0x00, 0x01]);
    o.observe_rtu(&b[..n], Direction::Request, 0);
    let f = o.observe_rtu(&b[..n], Direction::Request, 10);
    // RTU has no transaction id: not a duplicate-transaction finding, just an unanswered poll.
    assert!(!f.contains_code("MODBUS-DUPLICATE-TRANSACTION"));
    assert_eq!(o.stats().unanswered, 1);
    assert_eq!(o.pending_len(), 1);
}

#[test]
fn parse_rtu_boundaries() {
    assert_eq!(parse_rtu_adu(&[]), Err(Error::Truncated));
    assert_eq!(parse_rtu_adu(&[0x01, 0x03, 0x00]), Err(Error::Truncated));
    let big = [0u8; MAX_RTU_ADU_LEN + 1];
    assert_eq!(parse_rtu_adu(&big), Err(Error::TooLong { len: 257 }));
}
