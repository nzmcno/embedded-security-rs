//! Integration tests over the public API with hand-assembled, synthetic DNS
//! messages. Names use RFC 2606 reserved domains; addresses use RFC 5737
//! documentation ranges.

use embedded_sec_dns_observation::{
    analyze, Direction, Entry, Error, FindingKind, Limits, Message, Policy, RData, Rcode,
    RecordType, Report, Section, Severity,
};
use std::net::Ipv4Addr;

/// Header with the given flags and counts.
fn header(flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&0xBEEFu16.to_be_bytes()); // id
    m.extend_from_slice(&flags.to_be_bytes());
    for c in [qd, an, ns, ar] {
        m.extend_from_slice(&c.to_be_bytes());
    }
    m
}

/// Question `www.example.com A IN`, written at offset 12 (the first question).
fn push_question(m: &mut Vec<u8>) {
    m.extend_from_slice(b"\x03www\x07example\x03com\x00"); // 17 octets, offsets 12..29
    m.extend_from_slice(&[0, 1, 0, 1]); // QTYPE A, QCLASS IN
}

/// Answer record: compressed owner pointer `C0 0C` (offset 12), type A,
/// class IN, given TTL, rdlength 4, address 192.0.2.1.
fn push_a_answer(m: &mut Vec<u8>, ttl: u32) {
    m.extend_from_slice(&[0xC0, 0x0C]); // owner -> offset 12
    m.extend_from_slice(&[0, 1, 0, 1]); // TYPE A, CLASS IN
    m.extend_from_slice(&ttl.to_be_bytes());
    m.extend_from_slice(&[0, 4, 192, 0, 2, 1]); // RDLENGTH 4, 192.0.2.1
}

/// Standard response flags: QR=1, RD=1, RA=1, RCODE=0.
const RESPONSE: u16 = 0x8180;
/// Standard query flags: RD=1.
const QUERY: u16 = 0x0100;

fn good_response() -> Vec<u8> {
    let mut m = header(RESPONSE, 1, 1, 0, 0);
    push_question(&mut m);
    push_a_answer(&mut m, 3600);
    m
}

fn kinds<const N: usize>(r: &Report<N>) -> Vec<FindingKind> {
    r.findings().map(|f| f.kind).collect()
}

#[test]
fn well_formed_query_has_no_findings() {
    let mut m = header(QUERY, 1, 0, 0, 0);
    push_question(&mut m);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.is_empty(), "{:?}", kinds(&r));
    assert!(r.is_well_formed());
    assert_eq!(r.counts().questions, 1);
}

#[test]
fn well_formed_response_decodes_compressed_answer() {
    let m = good_response();
    let msg = Message::parse(&m, Limits::default()).unwrap();
    let entries: Vec<_> = msg.entries().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(entries.len(), 2);
    match entries[1] {
        Entry::Record {
            section: Section::Answer,
            index: 0,
            record,
        } => {
            assert_eq!(record.rtype, RecordType::A);
            assert_eq!(record.ttl, 3600);
            assert_eq!(record.name.to_string(), "www.example.com");
            assert_eq!(record.name.pointer_jumps(), 1);
            assert_eq!(record.data(), Ok(RData::A(Ipv4Addr::new(192, 0, 2, 1))));
        }
        ref other => panic!("unexpected {other:?}"),
    }
    let mut buf = [0u8; 64];
    if let Entry::Question { question, .. } = entries[0] {
        let n = question.name.write_text(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"www.example.com");
    } else {
        panic!("first entry must be the question");
    }
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.is_empty(), "{:?}", kinds(&r));
}

#[test]
fn compression_pointer_loop_is_reported() {
    // Answer owner name: pointer at offset 33 targeting offset 33 (itself).
    let mut m = header(RESPONSE, 1, 1, 0, 0);
    push_question(&mut m);
    assert_eq!(m.len(), 33);
    m.extend_from_slice(&[0xC0, 33]);
    m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::PointerLoop)));
    assert!(!r.is_well_formed());
    let f = r.findings().find(|f| matches!(f.kind, FindingKind::Malformed(_))).unwrap();
    assert_eq!(f.section, Some(Section::Answer));
    assert_eq!(f.index, Some(0));
    assert_eq!(f.severity, Severity::High);
}

#[test]
fn forward_pointer_is_reported() {
    // Answer owner name pointer targets offset 40, after the pointer (33).
    let mut m = header(RESPONSE, 1, 1, 0, 0);
    push_question(&mut m);
    m.extend_from_slice(&[0xC0, 40]);
    m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::ForwardPointer)));
}

#[test]
fn count_mismatch_is_reported() {
    // ANCOUNT = 2 but only one answer present.
    let mut m = header(RESPONSE, 1, 2, 0, 0);
    push_question(&mut m);
    push_a_answer(&mut m, 3600);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::CountExceedsData)));
    assert_eq!(r.counts().answers, 1);
}

#[test]
fn trailing_bytes_are_reported() {
    let mut m = good_response();
    m.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::TrailingBytes { count: 3 }));
    assert!(!r.is_well_formed());
}

#[test]
fn truncated_header_and_record() {
    let r = analyze::<4>(&[0x12, 0x34, 0x81], &Policy::default());
    assert_eq!(kinds(&r), vec![FindingKind::Malformed(Error::Truncated)]);
    assert!(r.header().is_none());

    let m = good_response();
    // Cut inside the answer's rdata.
    let r = analyze::<4>(&m[..m.len() - 2], &Policy::default());
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::Truncated)));
}

#[test]
fn label_too_long_is_reported() {
    // Question name with length octet 64 (0x40).
    let mut m = header(QUERY, 1, 0, 0, 0);
    m.push(64);
    m.extend(std::iter::repeat(b'a').take(64));
    m.push(0);
    m.extend_from_slice(&[0, 1, 0, 1]);
    let r = analyze::<4>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::LabelTooLong)));
}

#[test]
fn invalid_a_rdlength_is_reported_and_analysis_continues() {
    let mut m = header(RESPONSE, 1, 2, 0, 0);
    push_question(&mut m);
    // First answer: A with RDLENGTH 3.
    m.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 3, 192, 0, 2]);
    // Second answer: valid A with a low TTL of 5 seconds.
    push_a_answer(&mut m, 5);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k
        == FindingKind::InvalidRdata {
            rtype: RecordType::A,
            error: Error::InvalidRdLength
        }));
    assert!(r.any(|k| *k == FindingKind::LowTtl { ttl: 5 }));
    assert_eq!(r.counts().answers, 2);
}

#[test]
fn tc_bit_and_unexpected_direction() {
    let mut m = header(QUERY | 0x0200, 1, 0, 0, 0); // TC set on a query
    push_question(&mut m);
    let mut p = Policy::default();
    p.expect = Direction::Response;
    let r = analyze::<8>(&m, &p);
    assert!(r.any(|k| *k == FindingKind::TruncatedFlag));
    assert!(r.any(|k| *k == FindingKind::UnexpectedDirection { response: false }));
}

#[test]
fn nxdomain_is_info() {
    let mut m = header(RESPONSE | 0x0003, 1, 0, 0, 0);
    push_question(&mut m);
    let r = analyze::<8>(&m, &Policy::default());
    let f = r.findings().next().unwrap();
    assert_eq!(f.kind, FindingKind::ErrorRcode(Rcode::NxDomain));
    assert_eq!(f.severity, Severity::Info);
}

#[test]
fn ttl_threshold_boundaries() {
    let mut p = Policy::default();
    p.min_ttl_secs = 30;
    for (ttl, low) in [(29u32, true), (30, false), (31, false)] {
        let mut m = header(RESPONSE, 1, 1, 0, 0);
        push_question(&mut m);
        push_a_answer(&mut m, ttl);
        let r = analyze::<8>(&m, &p);
        assert_eq!(r.any(|k| matches!(k, FindingKind::LowTtl { .. })), low, "ttl {ttl}");
    }
    // Most significant bit set (RFC 2181 §8).
    let mut m = header(RESPONSE, 1, 1, 0, 0);
    push_question(&mut m);
    push_a_answer(&mut m, 0x8000_0000);
    let r = analyze::<8>(&m, &p);
    assert!(r.any(|k| *k == FindingKind::TtlHighBitSet { ttl: 0x8000_0000 }));
}

#[test]
fn answer_name_mismatch_and_cname_chain() {
    // Answer 0: www.example.com CNAME cdn.example.com
    //   owner C0 0C; type 5; class 1; ttl 3600; rdlength 6; rdata: 3 'cdn' C0 10
    //   (offset 16 is "example.com" inside the question name: 12 + 1 + 3).
    // Answer 1: cdn.example.com A 192.0.2.1 — owner is a pointer to the
    //   CNAME rdata at offset 45 (33 + 2 + 2 + 2 + 4 + 2).
    // Answer 2: other.example A 192.0.2.2 — unrelated owner.
    let mut m = header(RESPONSE, 1, 3, 0, 0);
    push_question(&mut m);
    m.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0x0E, 0x10, 0, 6]);
    assert_eq!(m.len(), 45);
    m.extend_from_slice(b"\x03cdn\xC0\x10");
    m.extend_from_slice(&[0xC0, 45, 0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2, 1]);
    m.extend_from_slice(b"\x05other\x07example\x00");
    m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0x0E, 0x10, 0, 4, 192, 0, 2, 2]);
    let r = analyze::<8>(&m, &Policy::default());
    let mismatches: Vec<_> = r
        .findings()
        .filter(|f| f.kind == FindingKind::AnswerNameMismatch)
        .collect();
    assert_eq!(mismatches.len(), 1, "{:?}", kinds(&r));
    assert_eq!(mismatches[0].index, Some(2));
    assert!(r.is_well_formed());

    let mut p = Policy::default();
    p.check_answer_names = false;
    let r = analyze::<8>(&m, &p);
    assert!(!r.any(|k| *k == FindingKind::AnswerNameMismatch));
}

#[test]
fn multiple_opt_records() {
    // Two OPT records in the additional section: root name, type 41,
    // class 1232 (payload size), ttl 0, rdlength 0.
    let mut m = header(QUERY, 1, 0, 0, 2);
    push_question(&mut m);
    for _ in 0..2 {
        m.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    }
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::MultipleOpt));
    assert!(!r.any(|k| *k == FindingKind::OptOutsideAdditional));
}

#[test]
fn opt_anomalies() {
    // OPT in the answer section, non-root owner, version 1, payload 256.
    let mut m = header(RESPONSE, 1, 1, 0, 0);
    push_question(&mut m);
    m.extend_from_slice(&[0xC0, 0x0C, 0, 41, 0x01, 0x00, 0, 1, 0, 0, 0, 0]);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::OptOutsideAdditional));
    assert!(r.any(|k| *k == FindingKind::OptNameNotRoot));
    assert!(r.any(|k| *k == FindingKind::UnsupportedEdnsVersion(1)));
    assert!(r.any(|k| *k == FindingKind::SmallEdnsPayload(256)));
}

#[test]
fn high_entropy_label_is_advisory() {
    // Question label of 32 octets: "abcdefghijklmnopqrstuvwxyz012345",
    // all distinct -> log2(32) = 5 bits = 500 centibits >= 380.
    let label = b"abcdefghijklmnopqrstuvwxyz012345";
    let mut m = header(QUERY, 1, 0, 0, 0);
    m.push(32);
    m.extend_from_slice(label);
    m.extend_from_slice(b"\x07example\x00");
    m.extend_from_slice(&[0, 16, 0, 1]); // TXT IN
    let r = analyze::<8>(&m, &Policy::default());
    let f = r
        .findings()
        .find(|f| matches!(f.kind, FindingKind::HighEntropyLabel { .. }))
        .unwrap();
    assert_eq!(
        f.kind,
        FindingKind::HighEntropyLabel {
            len: 32,
            centibits: 500
        }
    );
    assert_eq!(f.severity, Severity::Info);
    assert!(r.is_well_formed());
}

#[test]
fn long_label_and_name_thresholds() {
    let mut p = Policy::default();
    p.long_label_len = 10;
    p.long_name_wire_len = 17;
    p.entropy_min_label_len = 64; // disable
    let mut m = header(QUERY, 1, 0, 0, 0);
    push_question(&mut m); // max label 7, wire length 17
    let r = analyze::<8>(&m, &p);
    assert!(r.any(|k| *k == FindingKind::LongName { wire_len: 17 }));
    assert!(!r.any(|k| matches!(k, FindingKind::LongLabel { .. })));
}

#[test]
fn query_with_answers_and_unusual_qdcount() {
    let mut m = header(QUERY, 1, 1, 0, 0);
    push_question(&mut m);
    push_a_answer(&mut m, 3600);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::QueryCarriesRecords));

    let m = header(QUERY, 0, 0, 0, 0);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::UnusualQuestionCount(0)));
}

#[test]
fn record_limit_produces_finding() {
    let mut m = header(RESPONSE, 1, 3, 0, 0);
    push_question(&mut m);
    for _ in 0..3 {
        push_a_answer(&mut m, 3600);
    }
    let mut p = Policy::default();
    p.limits.max_records_per_section = 2;
    let r = analyze::<8>(&m, &p);
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::TooManyRecords)));
    assert_eq!(r.counts().answers, 2);
}
