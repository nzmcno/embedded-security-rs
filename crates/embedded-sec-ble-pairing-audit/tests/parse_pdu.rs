//! `parse_pdu` through the public API: lengths, truncation, reserved codes
//! and fields, and the guarantee that key-bearing PDUs expose no payload.

use embedded_sec_ble_pairing_audit::{
    parse_pdu, AuthReq, BondingFlags, Command, Error, FailureReason, IoCapability,
    KeyDistribution, KeypressType, OobDataFlag, PairingFeatures, SmpPdu,
};

/// (code, total length) from the field sizes in Core Vol 3 Part H §3.5–§3.6:
/// 0x01/0x02 code + 6 parameters; 0x03/0x04/0x06/0x08/0x0A/0x0D code + 16;
/// 0x05/0x0B/0x0E code + 1; 0x07 code + EDIV(2) + Rand(8); 0x09 code +
/// type(1) + address(6); 0x0C code + X(32) + Y(32).
const LENGTHS: [(u8, usize); 14] = [
    (0x01, 7),
    (0x02, 7),
    (0x03, 17),
    (0x04, 17),
    (0x05, 2),
    (0x06, 17),
    (0x07, 11),
    (0x08, 17),
    (0x09, 8),
    (0x0A, 17),
    (0x0B, 2),
    (0x0C, 65),
    (0x0D, 17),
    (0x0E, 2),
];

const WITHHELD: [u8; 9] = [0x03, 0x04, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0C, 0x0D];

fn pdu(code: u8, len: usize, fill: u8) -> Vec<u8> {
    let mut v = vec![fill; len];
    if let Some(first) = v.first_mut() {
        *first = code;
    }
    v
}

#[test]
fn empty_input() {
    assert_eq!(parse_pdu(&[]), Err(Error::Empty));
}

#[test]
fn truncated_at_every_length_for_every_code() {
    for (code, expected) in LENGTHS {
        for actual in 1..expected {
            assert_eq!(
                parse_pdu(&pdu(code, actual, 0)),
                Err(Error::Truncated {
                    code,
                    expected,
                    actual
                }),
                "code 0x{code:02X} len {actual}"
            );
        }
    }
}

#[test]
fn trailing_data_rejected_for_every_code() {
    for (code, expected) in LENGTHS {
        for extra in [1usize, 2, 64] {
            let actual = expected + extra;
            assert_eq!(
                parse_pdu(&pdu(code, actual, 0)),
                Err(Error::TrailingData {
                    code,
                    expected,
                    actual
                })
            );
        }
    }
}

#[test]
fn exact_length_parses_for_every_code() {
    for (code, expected) in LENGTHS {
        let parsed = parse_pdu(&pdu(code, expected, 0));
        let Ok(p) = parsed else {
            panic!("code 0x{code:02X} should parse");
        };
        assert_eq!(p.command().to_u8(), code);
        assert_eq!(p.encoded_len(), expected);
    }
}

#[test]
fn reserved_codes_are_ignored_not_errors() {
    for code in core::iter::once(0x00u8).chain(0x0F..=0xFF) {
        for len in [1usize, 2, 7, 100] {
            assert_eq!(
                parse_pdu(&pdu(code, len, 0xEE)),
                Ok(SmpPdu::Reserved { code, len }),
                "code 0x{code:02X}"
            );
        }
        assert_eq!(Command::from_u8(code), Command::Reserved(code));
    }
}

#[test]
fn key_bearing_pdus_expose_only_kind_and_length() {
    for code in WITHHELD {
        let (_, expected) = LENGTHS
            .iter()
            .copied()
            .find(|(c, _)| *c == code)
            .unwrap_or((code, 0));
        // Distinctive synthetic filler 0xA5 (decimal 165).
        let bytes = pdu(code, expected, 0xA5);
        let parsed = parse_pdu(&bytes).expect("exact length");
        // Exhaustive destructuring (no `..`): if a payload field were ever
        // added to this variant, this test would stop compiling.
        let SmpPdu::Withheld { command, len } = parsed else {
            panic!("0x{code:02X} must be withheld");
        };
        assert_eq!(command.to_u8(), code);
        assert!(command.is_withheld());
        assert_eq!(len, expected);
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("165"), "{dbg}");
        assert!(!dbg.contains("A5") && !dbg.contains("a5"), "{dbg}");
    }
}

#[test]
fn decoded_pdu_cannot_hold_a_128_bit_value() {
    // A 16-octet confirm/random/LTK value plus a discriminant would need at
    // least 17 octets; the decoded representation is at most 16 octets on
    // 32- and 64-bit targets (largest variants: Command + usize length).
    assert!(core::mem::size_of::<SmpPdu>() <= 16);
}

#[test]
fn pairing_response_all_fields() {
    // Synthetic: DisplayYesNo, OOB present, Bonding|MITM|SC|Keypress|CT2 (0x3D),
    // max 12, initiator keys Id|Link (0x0A), responder keys Enc|Id|Sign|Link.
    let bytes = [0x02, 0x01, 0x01, 0x3D, 0x0C, 0x0A, 0x0F];
    let Ok(SmpPdu::PairingResponse(f)) = parse_pdu(&bytes) else {
        panic!("expected Pairing Response");
    };
    assert_eq!(
        f,
        PairingFeatures {
            io_capability: IoCapability::DisplayYesNo,
            oob: OobDataFlag::Present,
            auth_req: AuthReq::from_bits(0x3D),
            max_key_size: 12,
            initiator_keys: KeyDistribution::from_bits(0x0A),
            responder_keys: KeyDistribution::from_bits(0x0F),
        }
    );
    assert!(f.auth_req.keypress() && f.auth_req.ct2());
    let payload = f.to_payload();
    assert_eq!(payload, [0x01, 0x01, 0x3D, 0x0C, 0x0A, 0x0F]);
    assert_eq!(PairingFeatures::from_payload(&payload), f);
}

#[test]
fn reserved_field_values_are_preserved() {
    // IO 0x07, OOB 0x02, AuthReq 0xC2 (reserved bonding 0b10 + bits 7..6),
    // key size 0, key distribution 0xF0/0xFF.
    let bytes = [0x01, 0x07, 0x02, 0xC2, 0x00, 0xF0, 0xFF];
    let Ok(SmpPdu::PairingRequest(f)) = parse_pdu(&bytes) else {
        panic!("expected Pairing Request");
    };
    assert_eq!(f.io_capability, IoCapability::Reserved(7));
    assert_eq!(f.oob, OobDataFlag::Reserved(2));
    assert_eq!(f.auth_req.bonding_flags(), BondingFlags::Reserved(2));
    assert_eq!(f.auth_req.reserved_bits(), 0xC0);
    assert_eq!(f.max_key_size, 0);
    assert_eq!(f.initiator_keys.reserved_bits(), 0xF0);
    assert!(f.initiator_keys.is_empty());
    assert_eq!(f.responder_keys.reserved_bits(), 0xF0);
}

#[test]
fn failure_reasons_all_codes() {
    let named: [(u8, FailureReason); 15] = [
        (0x01, FailureReason::PasskeyEntryFailed),
        (0x02, FailureReason::OobNotAvailable),
        (0x03, FailureReason::AuthenticationRequirements),
        (0x04, FailureReason::ConfirmValueFailed),
        (0x05, FailureReason::PairingNotSupported),
        (0x06, FailureReason::EncryptionKeySize),
        (0x07, FailureReason::CommandNotSupported),
        (0x08, FailureReason::UnspecifiedReason),
        (0x09, FailureReason::RepeatedAttempts),
        (0x0A, FailureReason::InvalidParameters),
        (0x0B, FailureReason::DhKeyCheckFailed),
        (0x0C, FailureReason::NumericComparisonFailed),
        (0x0D, FailureReason::BrEdrPairingInProgress),
        (0x0E, FailureReason::CrossTransportKeyDerivationNotAllowed),
        (0x0F, FailureReason::KeyRejected),
    ];
    for (code, reason) in named {
        assert_eq!(parse_pdu(&[0x05, code]), Ok(SmpPdu::PairingFailed(reason)));
    }
    for code in [0x00u8, 0x10, 0x80, 0xFF] {
        assert_eq!(
            parse_pdu(&[0x05, code]),
            Ok(SmpPdu::PairingFailed(FailureReason::Reserved(code)))
        );
    }
}

#[test]
fn keypress_types() {
    let named: [(u8, KeypressType); 7] = [
        (0, KeypressType::EntryStarted),
        (1, KeypressType::DigitEntered),
        (2, KeypressType::DigitErased),
        (3, KeypressType::Cleared),
        (4, KeypressType::EntryCompleted),
        (5, KeypressType::Reserved(5)),
        (255, KeypressType::Reserved(255)),
    ];
    for (v, t) in named {
        assert_eq!(parse_pdu(&[0x0E, v]), Ok(SmpPdu::KeypressNotification(t)));
    }
}

#[test]
fn security_request_auth_req() {
    let Ok(SmpPdu::SecurityRequest(a)) = parse_pdu(&[0x0B, 0x0D]) else {
        panic!("expected Security Request");
    };
    assert!(a.bonding() && a.mitm() && a.secure_connections());
    assert!(!a.keypress() && !a.ct2());
}

#[test]
fn error_display_has_no_payload() {
    let e = parse_pdu(&[0x0C, 0xA5, 0xA5]).unwrap_err();
    let s = e.to_string();
    assert_eq!(s, "SMP command 0x0C truncated: 3 of 65 octets");
}
