//! Integration tests: message parsing through the public API.

mod common;

use common::*;
use embedded_sec_snmp_metadata::{
    EngineIdFormat, Error, ErrorStatus, GenericTrap, Limits, Message, ParseOptions, PduFields,
    PduType, ScopedPduInfo, SecurityLevel, SecurityModel, Value, Version,
};

/// Hand-derived SNMPv2c GetRequest (RFC 1901 framing, RFC 3416 PDU):
///
/// ```text
/// 30 26                      SEQUENCE, 38 octets
///   02 01 01                 version 1 (v2c)
///   04 06 70 75 62 6C 69 63  community "public" (synthetic default string)
///   A0 19                    GetRequest, 25 octets
///     02 01 01               request-id 1
///     02 01 00               error-status 0
///     02 01 00               error-index 0
///     30 0E                  VarBindList, 14 octets
///       30 0C                VarBind, 12 octets
///         06 08 2B 06 01 02 01 01 01 00   OID 1.3.6.1.2.1.1.1.0 (43 = 40*1+3)
///         05 00              NULL
/// ```
/// Lengths: PDU content 3+3+3+16 = 25 (0x19); message content 3+8+27 = 38 (0x26).
const V2C_GET_PUBLIC: [u8; 40] = [
    0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, 0xA0, 0x19,
    0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08,
    0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
];

const DEFAULTS: &[&[u8]] = &[b"public", b"private"];

fn options() -> ParseOptions<'static> {
    ParseOptions::new(Limits::DEFAULT).with_known_default_communities(DEFAULTS)
}

#[test]
fn hand_derived_vector_matches_encoder() {
    assert_eq!(v2c_get(b"public"), V2C_GET_PUBLIC.to_vec());
}

#[test]
fn parses_v2c_get_request() {
    let message = Message::parse(&V2C_GET_PUBLIC, &options()).unwrap();
    assert_eq!(message.version(), Version::V2c);
    let community = message.community().unwrap();
    assert_eq!(community.len(), 6);
    assert!(community.matches_known_default());
    assert!(message.v3().is_none());

    let pdu = message.pdu().unwrap();
    assert_eq!(pdu.pdu_type(), PduType::GetRequest);
    assert_eq!(pdu.request_id(), Some(1));
    assert_eq!(
        pdu.fields(),
        PduFields::Standard {
            request_id: 1,
            error_status: ErrorStatus::NoError,
            error_index: 0
        }
    );
    assert_eq!(pdu.varbinds().len(), 1);
    let binding = pdu.varbinds().iter().next().unwrap().unwrap();
    assert!(binding.name().eq_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]));
    assert_eq!(binding.value(), Value::Null);

    let mut text = [0u8; 64];
    let n = binding.name().write_dotted(&mut text).unwrap();
    assert_eq!(&text[..n], b"1.3.6.1.2.1.1.1.0");
}

#[test]
fn community_not_in_list() {
    const PRIVATE_ONLY: &[&[u8]] = &[b"private"];
    let options = ParseOptions::new(Limits::DEFAULT).with_known_default_communities(PRIVATE_ONLY);
    let message = Message::parse(&V2C_GET_PUBLIC, &options).unwrap();
    assert!(!message.community().unwrap().matches_known_default());

    let no_list = ParseOptions::default();
    let message = Message::parse(&V2C_GET_PUBLIC, &no_list).unwrap();
    assert!(!message.community().unwrap().matches_known_default());
}

#[test]
fn debug_output_never_contains_community() {
    let message = Message::parse(&V2C_GET_PUBLIC, &options()).unwrap();
    let rendered = format!("{message:?}");
    assert!(!rendered.contains("public"));
    // "public" as decimal bytes would start with 112, 117.
    assert!(!rendered.contains("112, 117"));
    assert!(rendered.contains("len: 6"));
}

#[test]
fn every_truncation_fails_without_panic() {
    for cut in 0..V2C_GET_PUBLIC.len() {
        assert!(
            Message::parse(&V2C_GET_PUBLIC[..cut], &options()).is_err(),
            "prefix of length {cut} must not parse"
        );
    }
}

#[test]
fn trailing_byte_after_message() {
    let mut bytes = V2C_GET_PUBLIC.to_vec();
    bytes.push(0x00);
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::TrailingData)
    );
}

#[test]
fn indefinite_length_rejected() {
    let mut bytes = V2C_GET_PUBLIC.to_vec();
    bytes[1] = 0x80;
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::IndefiniteLength)
    );
}

#[test]
fn five_length_octets_rejected() {
    let bytes = [0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00];
    assert_eq!(Message::parse(&bytes, &options()), Err(Error::LengthTooLong));
}

#[test]
fn non_minimal_version_integer() {
    // version encoded as 02 02 00 01.
    let bytes = seq(&[
        tlv(INTEGER, &[0x00, 0x01]),
        octets(b"x"),
        pdu(GET, 1, 0, 0, &[]),
    ]);
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::NonMinimalInteger)
    );
}

#[test]
fn long_form_lengths_accepted() {
    // A 200-octet community forces 0x81 length forms on the string and the
    // outer SEQUENCE.
    let community = [b'c'; 200];
    let bytes = v2c_get(&community);
    let message = Message::parse(&bytes, &options()).unwrap();
    assert_eq!(message.community().unwrap().len(), 200);
}

#[test]
fn v1_set_request_and_trap() {
    let set = community_message(
        0,
        b"private",
        pdu(SET, 77, 0, 0, &[varbind(&[1, 3, 6, 1, 2, 1, 1, 5, 0], octets(b"name"))]),
    );
    let message = Message::parse(&set, &options()).unwrap();
    assert_eq!(message.version(), Version::V1);
    let pdu = message.pdu().unwrap();
    assert_eq!(pdu.pdu_type(), PduType::SetRequest);
    let binding = pdu.varbinds().iter().next().unwrap().unwrap();
    assert_eq!(binding.value(), Value::OctetString { len: 4 });

    // Trap-PDU: enterprise 1.3.6.1.4.1.32473, agent-addr 192.0.2.1
    // (documentation range), generic 6, specific 1, time-stamp 100.
    let trap_body = [
        oid(&[1, 3, 6, 1, 4, 1, 32473]),
        tlv(0x40, &[192, 0, 2, 1]),
        int(6),
        int(1),
        tlv(0x43, &encode_u64(100)),
        seq(&[]),
    ]
    .concat();
    let trap = community_message(0, b"public", tlv(TRAP_V1, &trap_body));
    let message = Message::parse(&trap, &options()).unwrap();
    let pdu = message.pdu().unwrap();
    assert_eq!(pdu.pdu_type(), PduType::TrapV1);
    assert_eq!(pdu.request_id(), None);
    match pdu.fields() {
        PduFields::TrapV1 {
            enterprise,
            generic_trap,
            specific_trap,
            time_stamp,
        } => {
            assert!(enterprise.eq_arcs(&[1, 3, 6, 1, 4, 1, 32473]));
            assert_eq!(generic_trap, GenericTrap::EnterpriseSpecific);
            assert_eq!(specific_trap, 1);
            assert_eq!(time_stamp, 100);
        }
        other => panic!("unexpected fields {other:?}"),
    }
}

#[test]
fn trap_with_bad_agent_addr() {
    let trap_body = [
        oid(&[1, 3, 6, 1, 4, 1, 32473]),
        tlv(0x40, &[192, 0, 2]),
        int(0),
        int(0),
        tlv(0x43, &[0x00]),
        seq(&[]),
    ]
    .concat();
    let trap = community_message(0, b"public", tlv(TRAP_V1, &trap_body));
    assert_eq!(
        Message::parse(&trap, &options()),
        Err(Error::InvalidIpAddress)
    );
}

#[test]
fn v2c_get_bulk_and_response_values() {
    let bulk = community_message(
        1,
        b"monitor",
        pdu(GET_BULK, 9, 0, 1000, &[varbind(&[1, 3, 6, 1, 2, 1, 2, 2], null())]),
    );
    let message = Message::parse(&bulk, &options()).unwrap();
    assert_eq!(
        message.pdu().unwrap().fields(),
        PduFields::Bulk {
            request_id: 9,
            non_repeaters: 0,
            max_repetitions: 1000
        }
    );

    let response = community_message(
        1,
        b"monitor",
        pdu(
            RESPONSE,
            9,
            2,
            1,
            &[
                varbind(&[1, 3, 6, 1, 2, 1, 1, 3, 0], tlv(0x43, &encode_u64(123_456))),
                varbind(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1], tlv(0x41, &encode_u64(u64::from(u32::MAX)))),
                varbind(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 1], tlv(0x46, &encode_u64(u64::MAX))),
                varbind(&[1, 3, 6, 1, 2, 1, 4, 20, 1, 1], tlv(0x40, &[192, 0, 2, 1])),
                varbind(&[1, 3, 6, 1, 2, 1, 1, 2, 0], oid(&[1, 3, 6, 1, 4, 1, 32473])),
                varbind(&[1, 3, 6, 1, 2, 1, 1, 9, 0], vec![0x81, 0x00]),
            ],
        ),
    );
    let message = Message::parse(&response, &options()).unwrap();
    let pdu = message.pdu().unwrap();
    assert_eq!(
        pdu.fields(),
        PduFields::Standard {
            request_id: 9,
            error_status: ErrorStatus::NoSuchName,
            error_index: 1
        }
    );
    let values: Vec<Value<'_>> = pdu.varbinds().iter().map(|b| b.unwrap().value()).collect();
    assert_eq!(values.len(), 6);
    assert_eq!(values[0], Value::TimeTicks(123_456));
    assert_eq!(values[1], Value::Counter32(u32::MAX));
    assert_eq!(values[2], Value::Counter64(u64::MAX));
    assert_eq!(values[3], Value::IpAddress);
    match values[4] {
        Value::ObjectIdentifier(oid) => assert!(oid.eq_arcs(&[1, 3, 6, 1, 4, 1, 32473])),
        other => panic!("unexpected value {other:?}"),
    }
    assert_eq!(values[5], Value::NoSuchInstance);
}

#[test]
fn varbind_limit_boundaries() {
    let bindings: Vec<Vec<u8>> = (0..4u32)
        .map(|i| varbind(&[1, 3, 6, 1, 2, 1, 1, i], null()))
        .collect();
    let bytes = community_message(1, b"x", pdu(GET, 1, 0, 0, &bindings));
    let mut limits = Limits::DEFAULT;
    limits.max_varbinds = 4;
    assert_eq!(
        Message::parse(&bytes, &ParseOptions::new(limits))
            .unwrap()
            .pdu()
            .unwrap()
            .varbinds()
            .len(),
        4
    );
    limits.max_varbinds = 3;
    assert_eq!(
        Message::parse(&bytes, &ParseOptions::new(limits)),
        Err(Error::TooManyVarBinds)
    );
    limits.max_varbinds = 0;
    assert_eq!(
        Message::parse(&bytes, &ParseOptions::new(limits)),
        Err(Error::TooManyVarBinds)
    );
}

#[test]
fn oid_arc_limit_applies_to_varbind_names() {
    let bytes = v2c_get(b"x"); // name has 9 arcs
    let mut limits = Limits::DEFAULT;
    limits.max_oid_arcs = 9;
    assert!(Message::parse(&bytes, &ParseOptions::new(limits)).is_ok());
    limits.max_oid_arcs = 8;
    assert_eq!(
        Message::parse(&bytes, &ParseOptions::new(limits)),
        Err(Error::TooManyOidArcs)
    );
}

#[test]
fn oid_arc_overflow_in_name() {
    // Name content 2B 90 80 80 80 00 = 1.3.(2^32) -> overflow.
    let name = tlv(0x06, &[0x2B, 0x90, 0x80, 0x80, 0x80, 0x00]);
    let bytes = community_message(1, b"x", tlv(GET, &[int(1), int(0), int(0), seq(&[seq(&[name, null()])])].concat()));
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::OidArcOverflow)
    );
}

#[test]
fn nested_constructed_value_is_not_descended() {
    // Values are never descended into: a 20-deep SEQUENCE tower in value
    // position is reported as Unknown { tag: 0x30 } without recursion.
    let mut value = null();
    for _ in 0..20 {
        value = seq(&[value]);
    }
    let bytes = community_message(1, b"x", pdu(GET, 1, 0, 0, &[varbind(&[1, 3], value)]));
    let message = Message::parse(&bytes, &options()).unwrap();
    let binding = message.pdu().unwrap().varbinds().iter().next().unwrap().unwrap();
    assert!(matches!(binding.value(), Value::Unknown { tag: 0x30, .. }));
}

#[test]
fn unknown_pdu_tag() {
    let bytes = community_message(1, b"x", tlv(0xA9, &[0x01, 0x02]));
    let message = Message::parse(&bytes, &options()).unwrap();
    assert_eq!(message.pdu().unwrap().pdu_type(), PduType::Unknown(0xA9));
}

#[test]
fn non_pdu_tag_rejected() {
    let bytes = community_message(1, b"x", seq(&[]));
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::UnexpectedTag {
            expected: 0xA0,
            found: 0x30
        })
    );
}

#[test]
fn v3_no_auth_discovery() {
    let get = pdu(GET, 5, 0, 0, &[]);
    let bytes = v3_message(&[0x04], 3, &usm(&[], &[], &[], &[]), scoped(&[], &[], get));
    let message = Message::parse(&bytes, &options()).unwrap();
    assert_eq!(message.version(), Version::V3);
    assert!(message.community().is_none());
    let v3 = message.v3().unwrap();
    assert_eq!(v3.msg_id(), 42);
    assert_eq!(v3.max_size(), 65_507);
    assert_eq!(v3.flags().security_level(), SecurityLevel::NoAuthNoPriv);
    assert!(v3.flags().reportable());
    assert_eq!(v3.security_model(), SecurityModel::Usm);
    let usm_info = v3.usm().unwrap();
    assert!(usm_info.is_discovery());
    assert_eq!(usm_info.engine_id().format(), EngineIdFormat::Empty);
    assert_eq!(usm_info.engine_boots(), 7);
    assert_eq!(usm_info.engine_time(), 1234);
    assert_eq!(usm_info.user_name_len(), 0);
    assert!(matches!(v3.scoped_pdu(), ScopedPduInfo::Plaintext { context_name_len: 0, .. }));
    assert_eq!(message.pdu().unwrap().request_id(), Some(5));
}

#[test]
fn v3_auth_priv_encrypted() {
    let usm_params = usm(&ENGINE_ID, b"operator", &[0xAA; 12], &[0x01; 8]);
    let bytes = v3_message(&[0x07], 3, &usm_params, octets(&[0x5A; 48]));
    let message = Message::parse(&bytes, &options()).unwrap();
    let v3 = message.v3().unwrap();
    assert_eq!(v3.flags().security_level(), SecurityLevel::AuthPriv);
    assert_eq!(v3.scoped_pdu(), ScopedPduInfo::Encrypted { len: 48 });
    assert!(message.pdu().is_none());
    let usm_info = v3.usm().unwrap();
    assert_eq!(usm_info.user_name_len(), 8);
    assert_eq!(usm_info.auth_params_len(), 12);
    assert_eq!(usm_info.priv_params_len(), 8);
    assert_eq!(usm_info.engine_id().format(), EngineIdFormat::Text);
    assert_eq!(usm_info.engine_id().enterprise(), Some(32473));

    let rendered = format!("{message:?}");
    assert!(!rendered.contains("operator"));
}

#[test]
fn v3_non_usm_model_keeps_parameters_opaque() {
    let get = pdu(GET, 5, 0, 0, &[]);
    let bytes = v3_message(&[0x00], 4, &[0xDE, 0xAD], scoped(&ENGINE_ID, b"ctx", get));
    let message = Message::parse(&bytes, &options()).unwrap();
    let v3 = message.v3().unwrap();
    assert_eq!(v3.security_model(), SecurityModel::Tsm);
    assert!(v3.usm().is_none());
    assert_eq!(v3.security_parameters_len(), 2);
    match v3.scoped_pdu() {
        ScopedPduInfo::Plaintext {
            context_engine_id,
            context_name_len,
        } => {
            assert_eq!(context_engine_id.len(), ENGINE_ID.len());
            assert_eq!(context_name_len, 3);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn v3_invalid_flags_length() {
    let get = pdu(GET, 5, 0, 0, &[]);
    let bytes = v3_message(&[0x00, 0x00], 3, &usm(&[], &[], &[], &[]), scoped(&[], &[], get));
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::InvalidMsgFlags)
    );
    let get = pdu(GET, 5, 0, 0, &[]);
    let bytes = v3_message(&[], 3, &usm(&[], &[], &[], &[]), scoped(&[], &[], get));
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::InvalidMsgFlags)
    );
}

#[test]
fn v3_malformed_usm_parameters() {
    let get = pdu(GET, 5, 0, 0, &[]);
    // msgSecurityParameters content is not a SEQUENCE.
    let bytes = v3_message(&[0x00], 3, &[0x04, 0x00], scoped(&[], &[], get));
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::UnexpectedTag {
            expected: 0x30,
            found: 0x04
        })
    );
}

#[test]
fn v3_bad_msg_data_tag() {
    let bytes = v3_message(&[0x00], 3, &usm(&[], &[], &[], &[]), null());
    assert_eq!(
        Message::parse(&bytes, &options()),
        Err(Error::UnexpectedTag {
            expected: 0x30,
            found: 0x05
        })
    );
}

#[test]
fn v2c_trap_and_report_types() {
    for (tag, expected) in [
        (TRAP_V2, PduType::TrapV2),
        (REPORT, PduType::Report),
        (GET_NEXT, PduType::GetNextRequest),
    ] {
        let bytes = community_message(1, b"x", pdu(tag, 3, 0, 0, &[]));
        let message = Message::parse(&bytes, &options()).unwrap();
        assert_eq!(message.pdu().unwrap().pdu_type(), expected);
    }
}
