//! Single frames and packets.

mod common;

use common::*;
use embedded_sec_eap_policy::{
    parse_eap, parse_eapol, Body, Code, EapInfo, EapolKind, Error, IdentityClass, Method,
    MethodInfo, NakInfo, TlsHello, TlsInfo, TlsVersion,
};

fn method(info: &EapInfo) -> MethodInfo {
    match info.body {
        Body::Method(method) => method,
        other => panic!("{other:?}"),
    }
}

fn nak(info: &EapInfo) -> NakInfo {
    match info.body {
        Body::Nak(nak) => nak,
        other => panic!("{other:?}"),
    }
}

fn tls(info: &EapInfo) -> TlsInfo {
    method(info).tls.unwrap()
}

#[test]
fn eapol_header_and_padding() {
    // Version 2, type 0, length 5, identity request 9, then padding as on
    // Ethernet.
    let frame = [2, 0, 0, 5, 1, 9, 0, 5, 1, 0, 0, 0, 0];
    let info = parse_eapol(&frame).unwrap();
    assert_eq!((info.version, info.kind, info.length), (2, EapolKind::Eap, 5));
    let eap = info.eap.unwrap();
    assert_eq!((eap.code, eap.identifier, eap.length), (Code::Request, 9, 5));
    assert_eq!(eap.body, Body::Identity(None));
}

#[test]
fn eapol_kinds() {
    for (value, kind) in [
        (1, EapolKind::Start),
        (2, EapolKind::Logoff),
        (3, EapolKind::Key),
        (4, EapolKind::AsfAlert),
        (5, EapolKind::Mka),
        (8, EapolKind::Announcement(8)),
        (9, EapolKind::Unknown(9)),
    ] {
        let info = parse_eapol(&eapol(value, &[0xAA; 3])).unwrap();
        assert_eq!((info.kind, info.eap), (kind, None));
    }
}

#[test]
fn incomplete_headers() {
    let frame = eapol(0, &typed(REQUEST, 1, IDENTITY, b""));
    for end in 0..frame.len() {
        assert_eq!(parse_eapol(&frame[..end]), Err(Error::Truncated), "{end}");
    }
    // The EAP length is longer than the EAPOL body, although bytes follow.
    assert_eq!(
        parse_eapol(&[2, 0, 0, 5, 1, 1, 0, 6, 1, 0]),
        Err(Error::Truncated)
    );
    assert_eq!(parse_eap(&[1, 1, 0, 3]), Err(Error::InvalidLength(3)));
    assert_eq!(parse_eap(&eap(REQUEST, 1, b"")), Err(Error::MissingType));
    assert_eq!(
        parse_eap(&eap(REQUEST, 1, &[254, 0, 0, 0, 0, 0, 0])),
        Err(Error::TruncatedExpandedType)
    );
}

#[test]
fn codes_without_a_type() {
    let info = parse_eap(&eap(SUCCESS, 7, b"")).unwrap();
    assert_eq!((info.code, info.body, info.defect), (Code::Success, Body::None, None));
    let info = parse_eap(&eap(FAILURE, 7, b"x")).unwrap();
    assert_eq!(info.defect, Some(Error::UnexpectedData));
    assert_eq!(parse_eap(&eap(5, 7, b"x")).unwrap().code, Code::Initiate);
    assert_eq!(parse_eap(&eap(6, 7, b"")).unwrap().code, Code::Finish);
    assert_eq!(parse_eap(&eap(10, 7, b"x")).unwrap().code, Code::Unknown(10));
}

#[test]
fn expanded_ietf_types_are_unified() {
    let info = parse_eap(&expanded(REQUEST, 1, 0, 4, &[1, 0xAA])).unwrap();
    assert_eq!(method(&info).method, Method::MD5_CHALLENGE);
    let info = parse_eap(&expanded(RESPONSE, 1, 0, 1, b"alice")).unwrap();
    assert_eq!(info.body, Body::Identity(Some(IdentityClass::UserPart)));
    let info = parse_eap(&expanded(REQUEST, 1, 0x37_2A, 1, b"")).unwrap();
    assert_eq!(method(&info).method, Method::expanded(0x37_2A, 1));
    assert!(!method(&info).has_data);
}

#[test]
fn legacy_nak() {
    let info = parse_eap(&typed(RESPONSE, 1, NAK, &[25, 13])).unwrap();
    assert!(nak(&info).methods.iter().eq([Method::EAP_TLS, Method::PEAP]));
    assert!(!nak(&info).no_alternative && !nak(&info).wants_expanded);

    let info = parse_eap(&typed(RESPONSE, 1, NAK, &[0, 254])).unwrap();
    assert!(nak(&info).no_alternative && nak(&info).wants_expanded);
    assert_eq!(info.defect, None);
}

#[test]
fn malformed_nak_keeps_what_is_readable() {
    let info = parse_eap(&typed(RESPONSE, 1, NAK, &[])).unwrap();
    assert_eq!(info.defect, Some(Error::MalformedNak));
    let info = parse_eap(&typed(RESPONSE, 1, NAK, &[1, 4])).unwrap();
    assert_eq!(info.defect, Some(Error::MalformedNak));
    assert!(nak(&info).methods.contains(Method::MD5_CHALLENGE));
}

/// The example of RFC 3748 section 5.3.2: OTP and type 6 of vendor 20.
#[test]
fn expanded_nak() {
    let list = [expanded_type(0, 5), expanded_type(20, 6)].concat();
    let packet = expanded(RESPONSE, 1, 0, 3, &list);
    assert_eq!(packet.len(), 28);
    let info = parse_eap(&packet).unwrap();
    assert!(nak(&info).methods.iter().eq([Method::OTP, Method::expanded(20, 6)]));

    let none = parse_eap(&expanded(RESPONSE, 1, 0, 3, &expanded_type(0, 0))).unwrap();
    assert!(nak(&none).no_alternative && nak(&none).methods.is_empty());

    let cut = parse_eap(&expanded(RESPONSE, 1, 0, 3, &list[..12])).unwrap();
    assert_eq!(cut.defect, Some(Error::MalformedNak));
    assert!(nak(&cut).methods.contains(Method::OTP));

    // One-byte entries do not belong into an expanded Nak.
    let legacy = parse_eap(&expanded(RESPONSE, 1, 0, 3, &[4; 8])).unwrap();
    assert_eq!(legacy.defect, Some(Error::MalformedNak));
}

#[test]
fn tls_framing() {
    // L and M set, PEAP version 1, total length 0x1000.
    let mut data = vec![0xC1, 0, 0, 0x10, 0];
    data.extend(client_hello(0x0303, &[]));
    let info = tls(&parse_eap(&typed(RESPONSE, 1, PEAP, &data)).unwrap());
    assert!(info.more_fragments && !info.start && info.has_tls_data);
    assert_eq!(info.method_version, Some(1));
    assert!(matches!(info.hello, TlsHello::Client(_)));

    let ack = tls(&parse_eap(&typed(RESPONSE, 1, TLS, &[0])).unwrap());
    assert!(!ack.has_tls_data);
    assert_eq!((ack.method_version, ack.hello), (None, TlsHello::NotSeen));
}

#[test]
fn malformed_tls_framing_keeps_the_method() {
    for data in [
        vec![],                           // no flags
        vec![0x80, 0, 0, 1],              // length cut
        vec![0x80, 0, 0, 0, 1, 22, 3, 1], // total too small
    ] {
        let info = parse_eap(&typed(RESPONSE, 1, PEAP, &data)).unwrap();
        assert_eq!(info.defect, Some(Error::MalformedTlsFraming));
        assert_eq!(method(&info).method, Method::PEAP);
        assert_eq!(method(&info).tls, None);
    }
}

#[test]
fn start_packets_carry_no_tls() {
    // EAP-FAST puts an authority identifier here; its bytes must not be taken
    // for a hello message.
    let data = framed(0x21, &server_hello(0x0301));
    let info = tls(&parse_eap(&typed(REQUEST, 1, FAST, &data)).unwrap());
    assert!(info.start && !info.has_tls_data);
    assert_eq!(info.hello, TlsHello::NotSeen);

    // A client cannot hide its hello behind the start flag.
    let data = framed(0x20, &client_hello(0x0301, &[]));
    let info = tls(&parse_eap(&typed(RESPONSE, 1, TLS, &data)).unwrap());
    assert!(!info.start && matches!(info.hello, TlsHello::Client(_)));
}

#[test]
fn teap_outer_data_is_not_tls() {
    let hello = server_hello(0x0304);
    // Flag O, outer length 3, TLS data, then three bytes of outer data.
    let mut data = vec![0x11, 0, 0, 0, 3];
    data.extend(&hello);
    data.extend([0xAA; 3]);
    let info = tls(&parse_eap(&typed(REQUEST, 2, TEAP, &data)).unwrap());
    assert_eq!(info.hello, TlsHello::Server(TlsVersion::Tls13));

    let info = parse_eap(&typed(REQUEST, 2, TEAP, &[0x11, 0, 0, 0, 1])).unwrap();
    assert_eq!(info.defect, Some(Error::MalformedTlsFraming));
}

/// A SIM or AKA attribute. `value` must fill whole words with its header.
fn attribute(kind: u8, value: &[u8]) -> Vec<u8> {
    let words = u8::try_from((value.len() + 2) / 4).unwrap();
    assert_eq!(usize::from(words) * 4, value.len() + 2);
    [&[kind, words][..], value].concat()
}

#[test]
fn sim_identity_attribute() {
    // Length 16, "1" and the IMSI 001011234567890 of the test network 001-01.
    let identity = attribute(14, b"\x00\x101001011234567890");
    let mut data = vec![10, 0, 0];
    data.extend(attribute(7, &[0xAA; 18])); // skipped
    data.extend(&identity);
    let info = parse_eap(&typed(RESPONSE, 1, SIM, &data)).unwrap();
    assert_eq!(info.defect, None);
    assert!(method(&info).identities.contains(IdentityClass::SimPermanent));

    // The same bytes in a Request are not an identity of the client.
    let info = parse_eap(&typed(REQUEST, 1, SIM, &data)).unwrap();
    assert!(method(&info).identities.is_empty());

    let mut request = vec![5, 0, 0];
    request.extend(attribute(10, &[0, 0]));
    let info = parse_eap(&typed(REQUEST, 1, AKA, &request)).unwrap();
    assert!(method(&info).permanent_identity_requested);
}

#[test]
fn malformed_sim_attributes() {
    for data in [
        vec![10, 0],                 // header cut
        vec![10, 0, 0, 14],          // attribute header cut
        vec![10, 0, 0, 14, 0],       // length zero
        vec![10, 0, 0, 14, 2, 0, 0], // attribute cut
        vec![10, 0, 0, 14, 1, 0, 9], // identity longer than attribute
    ] {
        let info = parse_eap(&typed(RESPONSE, 1, SIM, &data)).unwrap();
        assert_eq!(info.defect, Some(Error::MalformedAttribute), "{data:?}");
        assert_eq!(method(&info).method, Method::EAP_SIM);
    }
}

#[test]
fn pwd_identity() {
    // Exchange 1, group 19, function 1, PRF 1, token, preparation 0, identity.
    let mut data = vec![1, 0, 19, 1, 1, 9, 9, 9, 9, 0];
    data.extend(b"alice@example.org");
    let info = parse_eap(&typed(RESPONSE, 1, PWD, &data)).unwrap();
    assert!(method(&info).identities.contains(IdentityClass::UserPart));

    // The name of the server is not judged.
    let info = parse_eap(&typed(REQUEST, 1, PWD, &data)).unwrap();
    assert!(method(&info).identities.is_empty());

    // The commit exchange (2) holds no identity.
    data[0] = 2;
    let info = parse_eap(&typed(RESPONSE, 1, PWD, &data)).unwrap();
    assert!(method(&info).identities.is_empty() && info.defect.is_none());

    let info = parse_eap(&typed(RESPONSE, 1, PWD, &[1, 0, 19])).unwrap();
    assert_eq!(info.defect, Some(Error::MalformedPwdIdentity));

    // The flags octet alone acknowledges a fragment.
    let info = parse_eap(&typed(RESPONSE, 1, PWD, &[1])).unwrap();
    assert!(method(&info).identities.is_empty() && info.defect.is_none());

    // More fragments follow: the name may be cut.
    data[0] = 0x41;
    let info = parse_eap(&typed(RESPONSE, 1, PWD, &data)).unwrap();
    assert!(method(&info).identities.iter().eq([IdentityClass::Unknown]));
}
