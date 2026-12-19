//! Property tests: no panics on arbitrary input, plus structural invariants.

use embedded_sec_modbus_observation::{
    crc16_modbus, parse_rtu_adu, parse_tcp_adu, validate_request, validate_response, Direction,
    Observer, Pdu, MAX_FINDINGS,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn tcp_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut rest: &[u8] = &bytes;
        // Each successful parse consumes >= 8 bytes, so this loop is bounded.
        while let Ok((adu, tail)) = parse_tcp_adu(rest) {
            prop_assert!(tail.len() + 8 <= rest.len());
            prop_assert_eq!(adu.header().protocol_id, 0);
            let _ = validate_request(adu.pdu());
            let _ = validate_response(adu.pdu());
            rest = tail;
        }
    }

    #[test]
    fn rtu_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(adu) = parse_rtu_adu(&bytes) {
            let _ = validate_request(adu.pdu());
            let _ = validate_response(adu.pdu());
        }
    }

    #[test]
    fn crc_residue_is_zero(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        // CRC catalogue residue for CRC-16/MODBUS is 0x0000.
        let crc = crc16_modbus(&bytes);
        let mut framed = bytes.clone();
        framed.extend_from_slice(&crc.to_le_bytes());
        prop_assert_eq!(crc16_modbus(&framed), 0);
    }

    #[test]
    fn valid_rtu_frames_always_parse(address in any::<u8>(), pdu in proptest::collection::vec(any::<u8>(), 1..=253)) {
        let mut frame = Vec::with_capacity(pdu.len() + 3);
        frame.push(address);
        frame.extend_from_slice(&pdu);
        let crc = crc16_modbus(&frame);
        frame.extend_from_slice(&crc.to_le_bytes());
        let adu = parse_rtu_adu(&frame);
        prop_assert!(adu.is_ok());
        if let Ok(adu) = adu {
            prop_assert_eq!(adu.address(), address);
            prop_assert_eq!(adu.pdu().data().len(), pdu.len() - 1);
        }
    }

    #[test]
    fn pdu_validators_never_panic(bytes in proptest::collection::vec(any::<u8>(), 1..=253)) {
        let pdu = Pdu::parse(&bytes).unwrap();
        let _ = validate_request(&pdu);
        let _ = validate_response(&pdu);
    }

    #[test]
    fn observer_never_panics_and_stays_bounded(
        frames in proptest::collection::vec(
            (proptest::collection::vec(any::<u8>(), 0..64), any::<bool>(), any::<bool>(), any::<u32>()),
            0..64,
        )
    ) {
        let mut o: Observer<2, 3> = Observer::default();
        for (bytes, tcp, request, t) in frames {
            let dir = if request { Direction::Request } else { Direction::Response };
            let f = if tcp {
                o.observe_tcp(&bytes, dir, u64::from(t))
            } else {
                o.observe_rtu(&bytes, dir, u64::from(t))
            };
            prop_assert!(f.len() <= MAX_FINDINGS);
            prop_assert!(o.pending_len() <= 3);
        }
    }

    #[test]
    fn observer_accepts_well_formed_tcp(
        txn in any::<u16>(),
        unit in any::<u8>(),
        pdu in proptest::collection::vec(any::<u8>(), 1..=253),
        request in any::<bool>(),
    ) {
        let mut frame = Vec::with_capacity(pdu.len() + 7);
        frame.extend_from_slice(&txn.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
        frame.push(unit);
        frame.extend_from_slice(&pdu);
        prop_assert!(parse_tcp_adu(&frame).is_ok());
        let mut o: Observer<4, 4> = Observer::default();
        let dir = if request { Direction::Request } else { Direction::Response };
        let f = o.observe_tcp(&frame, dir, 0);
        // A well-framed ADU is never reported as truncated or having trailing bytes.
        prop_assert!(!f.iter().any(|x| matches!(
            x,
            embedded_sec_modbus_observation::Finding::Malformed(
                embedded_sec_modbus_observation::Error::Truncated
                    | embedded_sec_modbus_observation::Error::TrailingBytes { .. }
            )
        )));
    }
}
