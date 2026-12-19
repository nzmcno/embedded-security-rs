//! Parsing and validation through the public API. All datagrams are synthetic.

mod common;

use common::{message, opt, ACK, CON, NON, RST};
use embedded_sec_coap_policy::{
    parse_message, validate_message, validate_message_with_policy, BlockValue, CoapPolicy, Code,
    CodeKind, Error, FindingKind, Findings, MessageType, Method, OptionKind, Severity, Violation,
};

const GET: u8 = 0x01;
const POST: u8 = 0x02;
const CONTENT: u8 = 0x45; // 2.05

fn violations(bytes: &[u8]) -> Findings<32> {
    let msg = parse_message(bytes).expect("parses");
    let mut f = Findings::new();
    validate_message(&msg, &mut f);
    f
}

/// Validation with `strict_elective_options = true`.
fn violations_strict(bytes: &[u8]) -> Findings<32> {
    let msg = parse_message(bytes).expect("parses");
    let mut f = Findings::new();
    let policy = CoapPolicy::new().with_strict_elective_options(true);
    validate_message_with_policy(&msg, &policy, &mut f);
    f
}

fn has(f: &Findings<32>, v: Violation) -> bool {
    f.contains(FindingKind::ProtocolViolation(v))
}

fn ignored(f: &Findings<32>, v: Violation) -> bool {
    f.contains(FindingKind::IgnoredElectiveOption(v))
}

#[test]
fn hand_encoded_observe_get() {
    let bytes = [
        0x42, // ver 1, CON, TKL 2
        0x01, // 0.01 GET
        0xBE, 0xEF, // message id
        0x0A, 0x0B, // token
        0x60, // Observe (delta 6), length 0 => value 0 (register)
        0x54, b'r', b'o', b'o', b'm', // Uri-Path (delta 5 => 11) "room"
        0x03, b't', b'm', b'p', // Uri-Path (delta 0 => 11) "tmp"
    ];
    let m = parse_message(&bytes).unwrap();
    assert_eq!(m.header.message_id, 0xBEEF);
    assert_eq!(m.token, &[0x0A, 0x0B]);
    assert_eq!(m.code().kind(), CodeKind::Request(Method::Get));
    let kinds: Vec<OptionKind> = m.options().map(|o| o.unwrap().kind()).collect();
    assert_eq!(kinds, [OptionKind::Observe, OptionKind::UriPath, OptionKind::UriPath]);
    assert_eq!(m.first_option(OptionKind::Observe).unwrap().uint_value(), Some(0));
    assert!(violations(&bytes).is_empty());
}

#[test]
fn hand_encoded_piggybacked_block2_response() {
    let bytes = [
        0x60, // ver 1, ACK, TKL 0
        0x45, // 2.05 Content
        0x00, 0x10, // message id
        0xC1, 0x00, // Content-Format (delta 12) = 0
        0xB1, 0x1E, // Block2 (delta 11 => 23), value 0x1E: NUM 1, M 1, SZX 6
        0xFF, 0x01, 0x02, 0x03, // payload
    ];
    let m = parse_message(&bytes).unwrap();
    let block = m.first_option(OptionKind::Block2).unwrap();
    let b = BlockValue::parse(block.value).unwrap();
    assert_eq!((b.num, b.more, b.szx), (1, true, 6));
    assert_eq!(m.payload.map(<[u8]>::len), Some(3));
    assert!(violations(&bytes).is_empty());
}

#[test]
fn builder_round_trip() {
    let bytes = message(
        CON,
        POST,
        7,
        &[1, 2, 3, 4],
        &[opt(3, b"dev.example"), opt(11, b"a"), opt(12, &[0x32]), opt(60, &[0x04, 0x00])],
        b"{\"v\":1}",
    );
    let m = parse_message(&bytes).unwrap();
    assert_eq!(m.message_type(), MessageType::Confirmable);
    assert_eq!(m.code(), Code::from_raw(POST));
    assert_eq!(m.token.len(), 4);
    let numbers: Vec<u16> = m.options().map(|o| o.unwrap().number).collect();
    assert_eq!(numbers, [3, 11, 12, 60]);
    assert_eq!(
        m.first_option(OptionKind::Size1).and_then(|o| o.uint_value()),
        Some(1024)
    );
    assert!(violations(&bytes).is_empty());
}

#[test]
fn extended_option_numbers_via_builder() {
    // 11 -> 2048: delta 2037 => nibble 14, extended 2037 - 269 = 1768 (0x06E8).
    let bytes = message(NON, GET, 1, &[], &[opt(11, b"x"), opt(2048, b"")], &[]);
    let m = parse_message(&bytes).unwrap();
    let last = m.options().last().unwrap().unwrap();
    assert_eq!(last.number, 2048);
    // 2048 is even: elective, so unknown but not a violation.
    assert!(violations(&bytes).is_empty());
}

#[test]
fn format_errors() {
    assert_eq!(parse_message(&[0x40, 0x01, 0x00]), Err(Error::Truncated));
    assert_eq!(parse_message(&[0xC0, 0x01, 0x00, 0x00]), Err(Error::UnsupportedVersion(3)));
    assert_eq!(parse_message(&[0x4C, 0x01, 0x00, 0x00]), Err(Error::InvalidTokenLength(12)));
    // Option header 0xF5: delta 15 but not the marker.
    assert_eq!(
        parse_message(&[0x40, 0x01, 0x00, 0x00, 0xF5]),
        Err(Error::ReservedOptionDelta)
    );
    // Option header 0xBF: length 15.
    assert_eq!(
        parse_message(&[0x40, 0x01, 0x00, 0x00, 0xBF]),
        Err(Error::ReservedOptionLength)
    );
    // Marker followed by nothing.
    assert_eq!(
        parse_message(&[0x40, 0x01, 0x00, 0x00, 0xB1, b'a', 0xFF]),
        Err(Error::EmptyPayloadAfterMarker)
    );
    // Uri-Path claims 4 bytes, 2 present.
    assert_eq!(
        parse_message(&[0x40, 0x01, 0x00, 0x00, 0xB4, b'a', b'b']),
        Err(Error::Truncated)
    );
    // Accumulated number overflow: 0xE0 0xFF 0xFF => 65_535 + 269.
    assert_eq!(
        parse_message(&[0x40, 0x01, 0x00, 0x00, 0xE0, 0xFF, 0xFF]),
        Err(Error::OptionNumberOverflow)
    );
}

#[test]
fn unknown_critical_option() {
    // 65_001 is odd (critical) and unassigned.
    let bytes = message(CON, GET, 1, &[], &[opt(65_001, b"")], &[]);
    assert!(has(&violations(&bytes), Violation::UnknownCriticalOption(65_001)));
    // 65_000 is even (elective): ignored.
    let bytes = message(CON, GET, 1, &[], &[opt(65_000, b"")], &[]);
    assert!(violations(&bytes).is_empty());
}

#[test]
fn repeated_non_repeatable() {
    let bytes = message(CON, GET, 1, &[], &[opt(3, b"a"), opt(3, b"b")], &[]);
    assert!(has(&violations(&bytes), Violation::RepeatedNonRepeatableOption(3)));
    // Uri-Path is repeatable.
    let bytes = message(CON, GET, 1, &[], &[opt(11, b"a"), opt(11, b"b")], &[]);
    assert!(violations(&bytes).is_empty());
    // Critical non-repeatable repeated: a violation in strict mode too.
    let bytes = message(CON, GET, 1, &[], &[opt(3, b"a"), opt(3, b"b")], &[]);
    assert!(has(&violations_strict(&bytes), Violation::RepeatedNonRepeatableOption(3)));
}

#[test]
fn repeated_elective_option_follows_policy() {
    // Elective non-repeatable (Content-Format, 12) repeated. RFC 7252 §5.4.5:
    // the second occurrence is treated like an unrecognized (elective, hence
    // ignored) option. Default: Info note only.
    let bytes = message(CON, POST, 1, &[], &[opt(12, &[0]), opt(12, &[50])], b"x");
    let v = Violation::RepeatedNonRepeatableOption(12);
    let f = violations(&bytes);
    assert!(!has(&f, v));
    assert!(ignored(&f, v));
    assert_eq!(f.len(), 1);
    assert_eq!(f.max_severity(), Some(Severity::Info));
    let msg = parse_message(&bytes).expect("parses");
    let mut g: Findings<4> = Findings::new();
    // The return value counts violations only.
    assert_eq!(validate_message(&msg, &mut g), 0);
    // Strict: a violation, no Info note.
    let f = violations_strict(&bytes);
    assert!(has(&f, v));
    assert!(!ignored(&f, v));
    let mut g: Findings<4> = Findings::new();
    let strict = CoapPolicy::new().with_strict_elective_options(true);
    assert_eq!(validate_message_with_policy(&msg, &strict, &mut g), 1);
}

#[test]
fn option_length_ranges() {
    // ETag (4, elective) 9 bytes (max 8): ignored by default (§5.4.3),
    // a violation in strict mode.
    let bytes = message(ACK, CONTENT, 1, &[], &[opt(4, &[0; 9])], &[]);
    let v = Violation::OptionLengthOutOfRange { number: 4, len: 9 };
    assert!(ignored(&violations(&bytes), v));
    assert!(!has(&violations(&bytes), v));
    assert!(has(&violations_strict(&bytes), v));
    // ETag 0 bytes (min 1).
    let bytes = message(ACK, CONTENT, 1, &[], &[opt(4, &[])], &[]);
    let v = Violation::OptionLengthOutOfRange { number: 4, len: 0 };
    assert!(ignored(&violations(&bytes), v));
    assert!(has(&violations_strict(&bytes), v));
    // Uri-Host empty (min 1).
    let bytes = message(CON, GET, 1, &[], &[opt(3, b"")], &[]);
    assert!(has(
        &violations(&bytes),
        Violation::OptionLengthOutOfRange { number: 3, len: 0 }
    ));
    // If-None-Match must be empty.
    let bytes = message(CON, GET, 1, &[], &[opt(5, &[1])], &[]);
    assert!(has(
        &violations(&bytes),
        Violation::OptionLengthOutOfRange { number: 5, len: 1 }
    ));
    // Uri-Host (3, critical) empty: also a violation in strict mode.
    let bytes = message(CON, GET, 1, &[], &[opt(3, b"")], &[]);
    assert!(has(
        &violations_strict(&bytes),
        Violation::OptionLengthOutOfRange { number: 3, len: 0 }
    ));
    // Observe (6, elective) 4 bytes (max 3): ignored by default, violation
    // when strict.
    let bytes = message(CON, GET, 1, &[], &[opt(6, &[0, 0, 0, 1])], &[]);
    let v = Violation::OptionLengthOutOfRange { number: 6, len: 4 };
    assert!(ignored(&violations(&bytes), v));
    assert!(!has(&violations(&bytes), v));
    assert!(has(&violations_strict(&bytes), v));
    // Proxy-Uri at 1034 bytes is fine; 1035 is too long.
    let ok = vec![b'a'; 1034];
    let bytes = message(CON, GET, 1, &[], &[opt(35, &ok)], &[]);
    assert!(!violations(&bytes).iter().any(|f| matches!(
        f.kind,
        FindingKind::ProtocolViolation(Violation::OptionLengthOutOfRange { .. })
    )));
    let long = vec![b'a'; 1035];
    let bytes = message(CON, GET, 1, &[], &[opt(35, &long)], &[]);
    assert!(has(
        &violations(&bytes),
        Violation::OptionLengthOutOfRange { number: 35, len: 1035 }
    ));
}

#[test]
fn invalid_string_option() {
    let bytes = message(CON, GET, 1, &[], &[opt(11, &[0xFF, 0xFE])], &[]);
    assert!(has(&violations(&bytes), Violation::InvalidStringOption(11)));
}

#[test]
fn block_szx_7_reserved() {
    // Block1 value 0x0F: NUM 0, M 1, SZX 7.
    let bytes = message(CON, POST, 1, &[], &[opt(27, &[0x0F])], b"x");
    assert!(has(&violations(&bytes), Violation::ReservedBlockSize(27)));
}

#[test]
fn reserved_option_number_zero() {
    // 0x00: delta 0 (option 0), length 0.
    let bytes = [0x40, 0x01, 0x00, 0x01, 0x00];
    assert!(has(&violations(&bytes), Violation::ReservedOptionNumber(0)));
}

#[test]
fn message_type_semantics() {
    // Empty with a token.
    let bytes = message(CON, 0x00, 1, &[9], &[], &[]);
    assert!(has(&violations(&bytes), Violation::EmptyMessageNotEmpty));
    // Empty with payload.
    let bytes = message(ACK, 0x00, 1, &[], &[], b"p");
    assert!(has(&violations(&bytes), Violation::EmptyMessageNotEmpty));
    // RST carrying a response.
    let bytes = message(RST, CONTENT, 1, &[], &[], &[]);
    assert!(has(&violations(&bytes), Violation::ResetNotEmpty));
    // ACK carrying GET.
    let bytes = message(ACK, GET, 1, &[], &[], &[]);
    assert!(has(&violations(&bytes), Violation::AckCarriesRequest));
    // NON Empty.
    let bytes = message(NON, 0x00, 1, &[], &[], &[]);
    assert!(has(&violations(&bytes), Violation::NonConfirmableEmpty));
    // Reserved class 6 (0xC0 = 6.00).
    let bytes = message(CON, 0xC0, 1, &[], &[], &[]);
    assert!(has(
        &violations(&bytes),
        Violation::ReservedCodeClass(Code::from_raw(0xC0))
    ));
}

#[test]
fn debug_output_never_contains_payload_or_option_bytes() {
    let bytes = message(CON, POST, 1, &[0x11], &[opt(11, b"private-path")], b"private-body");
    let m = parse_message(&bytes).unwrap();
    let text = format!("{m:?} {:?}", m.options().next());
    assert!(!text.contains("private"));
}
