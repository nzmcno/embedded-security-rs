//! Integration tests for policy assessment through the public API.
//!
//! All byte sequences are synthetic and hand-built; comments show the
//! derivation. Hosts use reserved documentation names/addresses
//! (`example.test`, 192.0.2.0/24 from RFC 5737, 2001:db8::/32 from RFC 3849).

use embedded_sec_ndef_inspect::policy::{
    assess_message, FindingClass, FindingKind, Findings, NdefPolicy, Severity,
};
use embedded_sec_ndef_inspect::rtd::SmartPosterAction;
use embedded_sec_ndef_inspect::tlv::find_ndef_message;
use embedded_sec_ndef_inspect::{Error, Limits};

const TNF_WELL_KNOWN: u8 = 0x01;
const TNF_MEDIA: u8 = 0x02;
const TNF_ABSOLUTE_URI: u8 = 0x03;
const TNF_EXTERNAL: u8 = 0x04;
const TNF_UNKNOWN: u8 = 0x05;

/// Builds a message of short records (SR set), setting MB on the first and ME
/// on the last record. Payloads must be shorter than 256 bytes.
#[derive(Default)]
struct Msg {
    records: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

impl Msg {
    fn new() -> Self {
        Self::default()
    }

    /// Adds a record (TNF, type, payload).
    fn rec(mut self, tnf: u8, ty: &[u8], payload: &[u8]) -> Self {
        self.records.push((tnf, ty.to_vec(), payload.to_vec()));
        self
    }

    fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, (tnf, ty, payload)) in self.records.iter().enumerate() {
            let mut header = 0x10 | tnf; // SR | TNF
            if i == 0 {
                header |= 0x80; // MB
            }
            if i + 1 == self.records.len() {
                header |= 0x40; // ME
            }
            out.push(header);
            out.push(u8::try_from(ty.len()).unwrap());
            out.push(u8::try_from(payload.len()).unwrap());
            out.extend_from_slice(ty);
            out.extend_from_slice(payload);
        }
        out
    }
}

/// URI payload: identifier code followed by the remainder.
fn uri_payload(code: u8, rest: &str) -> Vec<u8> {
    let mut v = vec![code];
    v.extend_from_slice(rest.as_bytes());
    v
}

fn assess(msg: &[u8], policy: &NdefPolicy<'_>) -> Findings<32> {
    let mut findings = Findings::new();
    assess_message(msg, &Limits::new(), policy, &mut findings).expect("structurally valid");
    findings
}

#[test]
fn https_uri_produces_no_findings() {
    let p = uri_payload(0x04, "example.test/page"); // 0x04 = "https://"
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn http_uri_is_flagged_for_review() {
    let p = uri_payload(0x03, "example.test/"); // 0x03 = "http://"
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::UriNonHttpsScheme));
    let finding = f.iter().next().unwrap();
    assert_eq!(finding.location.record, 0);
    assert_eq!(finding.location.nested_record, None);
    assert_eq!(finding.kind.class(), FindingClass::Policy);

    let mut policy = NdefPolicy::new();
    policy.flag_non_https = false;
    assert!(assess(&msg, &policy).is_empty());
}

#[test]
fn ip_literal_hosts_are_flagged() {
    let p = uri_payload(0x04, "192.0.2.10/login");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::UriIpLiteralHost));
    assert!(!f.contains(FindingKind::UriNonHttpsScheme));

    let p = uri_payload(0x04, "[2001:db8::5]/");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UriIpLiteralHost));
}

#[test]
fn userinfo_prefix_code_is_flagged() {
    // 0x07 = "ftp://anonymous:anonymous@"
    let p = uri_payload(0x07, "files.example.test/");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::UriUserinfo));
    assert!(f.contains(FindingKind::UriNonHttpsScheme));
    assert_eq!(f.max_severity(), Some(Severity::Medium));
}

#[test]
fn long_uri_boundary() {
    // "https://" (8) + "abcd" (4) = 12 bytes.
    let p = uri_payload(0x04, "abcd");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let mut policy = NdefPolicy::new();
    policy.max_uri_len = 12;
    assert!(!assess(&msg, &policy).contains(FindingKind::UriTooLong));
    policy.max_uri_len = 11;
    assert!(assess(&msg, &policy).contains(FindingKind::UriTooLong));
}

#[test]
fn reserved_prefix_code_is_flagged() {
    let p = uri_payload(0x24, "https://example.test/");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::UriUnknownPrefix { code: 0x24 }));
    // The remainder itself carries an https scheme.
    assert!(!f.contains(FindingKind::UriNonHttpsScheme));
}

#[test]
fn empty_uri_payload_and_missing_scheme() {
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &[]).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UriEmpty));
    let p = uri_payload(0x00, "");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UriEmpty));
    let p = uri_payload(0x00, "example.test");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UriMissingScheme));
}

#[test]
fn control_characters_and_bad_utf8() {
    let p = [0x04, b'a', 0x0A, b'b'];
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UriControlCharacter));
    let p = [0x04, b'a', 0xFF];
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UriInvalidUtf8));
}

#[test]
fn text_record_findings() {
    // 0x42: reserved bit set, language length 2, "e" 0xFF (not ASCII), "x"
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"T", &[0x42, b'e', 0xFF, b'x']).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::TextReservedBitSet));
    assert!(f.contains(FindingKind::TextLanguageMalformed));
    // language overruns payload
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"T", &[0x09, b'e']).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::TextMalformed));
    // UTF-16 odd length
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"T", &[0x82, b'e', b'n', 0x00]).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::TextInvalidEncoding));
    // Valid text: no findings
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"T", &[0x02, b'e', b'n', b'h', b'i']).build();
    assert!(assess(&msg, &NdefPolicy::new()).is_empty());
}

#[test]
fn smart_poster_action_and_nested_uri() {
    let uri = uri_payload(0x03, "example.test/"); // http
    let nested = Msg::new().rec(TNF_WELL_KNOWN, b"U", &uri).rec(TNF_WELL_KNOWN, b"act", &[0x01]).rec(TNF_WELL_KNOWN, b"T", &[0x02, b'e', b'n', b'h', b'i']).build();
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"Sp", &nested).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::SmartPosterAction {
        action: SmartPosterAction::Save
    }));
    let non_https = f
        .iter()
        .find(|x| x.kind == FindingKind::UriNonHttpsScheme)
        .expect("nested URI assessed");
    assert_eq!(non_https.location.record, 0);
    assert_eq!(non_https.location.nested_record, Some(0));
    assert!(!f.contains(FindingKind::UnrecognizedWellKnownType));
}

#[test]
fn smart_poster_uri_count_rules() {
    let uri = uri_payload(0x04, "example.test/");
    let two = Msg::new().rec(TNF_WELL_KNOWN, b"U", &uri).rec(TNF_WELL_KNOWN, b"U", &uri).build();
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"Sp", &two).build();
    assert!(assess(&msg, &NdefPolicy::new())
        .contains(FindingKind::SmartPosterUriCount { count: 2 }));

    let none = Msg::new().rec(TNF_WELL_KNOWN, b"T", &[0x02, b'e', b'n']).build();
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"Sp", &none).build();
    assert!(assess(&msg, &NdefPolicy::new())
        .contains(FindingKind::SmartPosterUriCount { count: 0 }));
}

#[test]
fn nested_smart_poster_is_not_entered() {
    let uri = uri_payload(0x04, "example.test/");
    let inner = Msg::new().rec(TNF_WELL_KNOWN, b"U", &uri).build();
    let middle = Msg::new().rec(TNF_WELL_KNOWN, b"U", &uri).rec(TNF_WELL_KNOWN, b"Sp", &inner).build();
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"Sp", &middle).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::NestedSmartPoster));
}

#[test]
fn malformed_nested_message_is_a_finding() {
    // Nested payload: single record with MB but no ME.
    let nested = [0x91, 0x01, 0x00, b'U'];
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"Sp", &nested).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::NestedMessageMalformed {
        error: Error::MissingMessageEnd
    }));
}

#[test]
fn wifi_credential_token_is_flagged_without_parsing() {
    // Payload is opaque synthetic filler; it is never parsed.
    let payload = [0x10, 0x4A, 0x00, 0x01, 0x10];
    let msg = Msg::new().rec(TNF_MEDIA, b"application/vnd.wfa.wsc", &payload).build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::WatchlistedMimeType { index: 0 }));
    assert_eq!(f.len(), 1);

    // Case-insensitive, parameters ignored.
    let msg = Msg::new().rec(TNF_MEDIA, b"Application/VND.WFA.WSC; v=1", &payload).build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::WatchlistedMimeType { index: 0 }));

    // Caller can replace the watchlist.
    let list = ["text/vcard"];
    let mut policy = NdefPolicy::new();
    policy.mime_watchlist = &list;
    let msg = Msg::new().rec(TNF_MEDIA, b"text/vcard", b"BEGIN").build();
    assert!(assess(&msg, &policy).contains(FindingKind::WatchlistedMimeType { index: 0 }));
}

#[test]
fn malformed_media_type() {
    let msg = Msg::new().rec(TNF_MEDIA, b"noslash", b"").build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::MimeTypeMalformed));
    let msg = Msg::new().rec(TNF_MEDIA, b"", b"").build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::EmptyTypeField));
}

#[test]
fn external_types() {
    let msg = Msg::new().rec(TNF_EXTERNAL, b"example.test:widget", b"x").build();
    assert!(assess(&msg, &NdefPolicy::new()).contains(FindingKind::UnlistedExternalType));

    let allowed = ["EXAMPLE.TEST:widget"];
    let mut policy = NdefPolicy::new();
    policy.allowed_external_types = &allowed;
    assert!(assess(&msg, &policy).is_empty());

    policy.flag_unlisted_external = false;
    let msg = Msg::new().rec(TNF_EXTERNAL, b"nocolon", b"x").build();
    let f = assess(&msg, &policy);
    assert!(f.contains(FindingKind::ExternalTypeMalformed));
    assert!(!f.contains(FindingKind::UnlistedExternalType));
}

#[test]
fn absolute_uri_record() {
    let msg = Msg::new().rec(TNF_ABSOLUTE_URI, b"http://192.0.2.1/", b"").build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::UriNonHttpsScheme));
    assert!(f.contains(FindingKind::UriIpLiteralHost));
}

#[test]
fn unknown_and_unrecognized_types_are_informational() {
    let msg = Msg::new().rec(TNF_UNKNOWN, b"", b"\x01\x02").rec(TNF_WELL_KNOWN, b"Hs", b"\x12").build();
    let f = assess(&msg, &NdefPolicy::new());
    assert!(f.contains(FindingKind::UnknownTnfRecord));
    assert!(f.contains(FindingKind::UnrecognizedWellKnownType));
    assert_eq!(f.max_severity(), Some(Severity::Info));
}

#[test]
fn chunked_payload_reported_once() {
    // initial chunk MB|CF|SR|TNF2 = 0xB2 ("t/x", "ab"); middle CF|SR|TNF6 = 0x36;
    // terminating ME|SR|TNF6 = 0x56.
    let msg = [
        0xB2, 0x03, 0x02, b't', b'/', b'x', b'a', b'b', //
        0x36, 0x00, 0x01, b'c', //
        0x56, 0x00, 0x01, b'd',
    ];
    let f = assess(&msg, &NdefPolicy::new());
    assert_eq!(f.len(), 1);
    assert!(f.contains(FindingKind::ChunkedPayloadNotInterpreted));
}

#[test]
fn structural_error_returns_err_without_findings() {
    let mut f: Findings<4> = Findings::new();
    // ME|SR|TNF1 = 0x51: MB missing.
    let r = assess_message(&[0x51, 0x01, 0x00, b'U'], &Limits::new(), &NdefPolicy::new(), &mut f);
    assert_eq!(r, Err(Error::MissingMessageBegin));
    assert!(f.is_empty());
}

#[test]
fn small_sink_counts_drops() {
    // http + userinfo + IP literal → three findings into a sink of one.
    let p = uri_payload(0x03, "u@192.0.2.3/");
    let msg = Msg::new().rec(TNF_WELL_KNOWN, b"U", &p).build();
    let mut f: Findings<1> = Findings::new();
    assess_message(&msg, &Limits::new(), &NdefPolicy::new(), &mut f).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f.dropped(), 2);
}

#[test]
fn type2_tlv_area_to_findings() {
    let uri = uri_payload(0x03, "example.test/");
    let ndef = Msg::new().rec(TNF_WELL_KNOWN, b"U", &uri).build();
    // Data area: Lock Control TLV, NDEF TLV, Terminator.
    let mut area = vec![0x01, 0x03, 0xA0, 0x10, 0x44, 0x03, u8::try_from(ndef.len()).unwrap()];
    area.extend_from_slice(&ndef);
    area.push(0xFE);
    let tlv = find_ndef_message(&area).unwrap().expect("ndef tlv present");
    let f = assess(tlv.value(), &NdefPolicy::new());
    assert!(f.contains(FindingKind::UriNonHttpsScheme));
}
