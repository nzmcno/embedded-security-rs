//! Lengths, types and field decoding through the public API. All octets are
//! synthetic.

use embedded_sec_ble_mesh_provisioning_audit::{
    parse_pdu, Error, FailureReason, Pdu, PduType, RecordId, RecordStatus, Role,
};

/// Type, name, and whether a length (with the type octet) is valid.
const LENGTHS: [(u8, PduType, fn(usize) -> bool); 14] = [
    (0x00, PduType::Invite, |n| n == 2),
    (0x01, PduType::Capabilities, |n| n == 12),
    (0x02, PduType::Start, |n| n == 6),
    (0x03, PduType::PublicKey, |n| n == 65),
    (0x04, PduType::InputComplete, |n| n == 1),
    (0x05, PduType::Confirmation, |n| n == 17 || n == 33),
    (0x06, PduType::Random, |n| n == 17 || n == 33),
    (0x07, PduType::Data, |n| n == 34),
    (0x08, PduType::Complete, |n| n == 1),
    (0x09, PduType::Failed, |n| n == 2),
    (0x0A, PduType::RecordRequest, |n| n == 7),
    (0x0B, PduType::RecordResponse, |n| n >= 8),
    (0x0C, PduType::RecordsGet, |n| n == 1),
    (0x0D, PduType::RecordsList, |n| n >= 3 && n % 2 == 1),
];

#[test]
fn every_type_at_every_length() {
    for (raw, pdu_type, valid) in LENGTHS {
        for length in 1..=80 {
            let mut bytes = vec![0; length];
            bytes[0] = raw;
            match parse_pdu(&bytes) {
                Ok(pdu) => {
                    assert!(valid(length), "{pdu_type} accepted {length} octets");
                    assert_eq!(pdu.pdu_type(), pdu_type);
                }
                Err(
                    Error::Truncated { actual, .. }
                    | Error::TrailingData { actual, .. }
                    | Error::InvalidLength { actual, .. },
                ) => {
                    assert!(!valid(length), "{pdu_type} rejected {length} octets");
                    assert_eq!(actual, length);
                }
                Err(other) => panic!("{pdu_type}, {length} octets: {other}"),
            }
        }
    }
}

#[test]
fn length_errors_name_the_limit() {
    assert_eq!(parse_pdu(&[]), Err(Error::Empty));
    assert_eq!(
        parse_pdu(&[0x02, 0, 0]),
        Err(Error::Truncated {
            pdu_type: 0x02,
            minimum: 6,
            actual: 3
        })
    );
    assert_eq!(
        parse_pdu(&[0x08, 0]),
        Err(Error::TrailingData {
            pdu_type: 0x08,
            maximum: 1,
            actual: 2
        })
    );
    assert_eq!(
        parse_pdu(&[0x05; 16]),
        Err(Error::Truncated {
            pdu_type: 0x05,
            minimum: 17,
            actual: 16
        })
    );
    assert_eq!(
        parse_pdu(&[0x06; 25]),
        Err(Error::InvalidLength {
            pdu_type: 0x06,
            actual: 25
        })
    );
    assert_eq!(
        parse_pdu(&[0x06; 34]),
        Err(Error::TrailingData {
            pdu_type: 0x06,
            maximum: 33,
            actual: 34
        })
    );
}

#[test]
fn padding_bits_are_prohibited() {
    for first_octet in 0x40..=0xFF {
        assert_eq!(
            parse_pdu(&[first_octet, 0]),
            Err(Error::PaddingBits { first_octet })
        );
    }
}

#[test]
fn undefined_types_are_kept_as_unknown() {
    for raw in 0x0E..=0x3F {
        assert_eq!(
            parse_pdu(&[raw, 1, 2]),
            Ok(Pdu::Unknown {
                pdu_type: raw,
                len: 3
            })
        );
    }
}

#[test]
fn withheld_pdus_show_type_and_length_only() {
    for (raw, length) in [
        (0x03, 65),
        (0x05, 17),
        (0x05, 33),
        (0x06, 17),
        (0x06, 33),
        (0x07, 34),
    ] {
        let mut bytes = vec![0xC5; length];
        bytes[0] = raw;
        let pdu = parse_pdu(&bytes).unwrap();
        let Pdu::Withheld { pdu_type, len } = pdu else {
            panic!("type {raw} is not withheld");
        };
        assert_eq!(pdu_type.raw(), raw);
        assert_eq!(len, length);
        // 0xC5 = 197
        let text = format!("{pdu:?}").to_lowercase();
        assert!(!text.contains("197") && !text.contains("c5"));
    }
}

#[test]
fn errors_of_withheld_pdus_show_no_contents() {
    for raw in [0x03, 0x05, 0x06, 0x07] {
        for length in 1..=80 {
            let mut bytes = vec![0xC5; length];
            bytes[0] = raw;
            if let Err(error) = parse_pdu(&bytes) {
                // 0xC5 = 197
                let text = format!("{error:?} {error}").to_lowercase();
                assert!(!text.contains("197") && !text.contains("c5"), "{text}");
            }
        }
    }
}

#[test]
fn single_field_pdus() {
    assert_eq!(
        parse_pdu(&[0x00, 5]),
        Ok(Pdu::Invite {
            attention_seconds: 5
        })
    );
    assert_eq!(parse_pdu(&[0x04]), Ok(Pdu::InputComplete));
    assert_eq!(parse_pdu(&[0x08]), Ok(Pdu::Complete));
    assert_eq!(parse_pdu(&[0x0C]), Ok(Pdu::RecordsGet));
    for (code, reason) in [
        (0, FailureReason::Prohibited),
        (4, FailureReason::ConfirmationFailed),
        (9, FailureReason::InvalidData),
        (10, FailureReason::Reserved(10)),
    ] {
        assert_eq!(parse_pdu(&[0x09, code]), Ok(Pdu::Failed { reason }));
    }
}

#[test]
fn record_pdus() {
    assert_eq!(
        parse_pdu(&[0x0A, 0x00, 0x01, 0x01, 0x02, 0x00, 0x40]),
        Ok(Pdu::RecordRequest {
            record: RecordId::DeviceCertificate,
            offset: 0x0102,
            max_size: 0x40,
        })
    );
    assert_eq!(
        parse_pdu(&[0x0B, 0, 0x00, 0x12, 0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB]),
        Ok(Pdu::RecordResponse {
            status: RecordStatus::Success,
            record: RecordId::Appearance,
            offset: 0,
            total_len: 2,
            data_len: 2,
        })
    );
}

#[test]
fn senders() {
    for (pdu_type, sender) in [
        (PduType::Invite, Some(Role::Provisioner)),
        (PduType::Capabilities, Some(Role::Device)),
        (PduType::Start, Some(Role::Provisioner)),
        (PduType::PublicKey, None),
        (PduType::InputComplete, Some(Role::Device)),
        (PduType::Confirmation, None),
        (PduType::Random, None),
        (PduType::Data, Some(Role::Provisioner)),
        (PduType::Complete, Some(Role::Device)),
        (PduType::Failed, None),
        (PduType::RecordRequest, Some(Role::Provisioner)),
        (PduType::RecordResponse, Some(Role::Device)),
        (PduType::RecordsGet, Some(Role::Provisioner)),
        (PduType::RecordsList, Some(Role::Device)),
    ] {
        assert_eq!(pdu_type.only_sender(), sender, "{pdu_type}");
    }
}
