//! Integration tests: policy findings and tally.

mod common;

use common::*;
use embedded_sec_snmp_metadata::{
    assess, evaluate, Error, ErrorStatus, Finding, Limits, Message, ParseOptions, PduType,
    Policy, Severity, Tally, Version,
};

const DEFAULTS: &[&[u8]] = &[b"public", b"private"];

fn options() -> ParseOptions<'static> {
    ParseOptions::new(Limits::DEFAULT).with_known_default_communities(DEFAULTS)
}

fn findings_of(bytes: &[u8]) -> Vec<Finding> {
    assess(bytes, &options(), &Policy::DEFAULT)
        .iter()
        .copied()
        .collect()
}

#[test]
fn v2c_default_community() {
    let findings = findings_of(&v2c_get(b"public"));
    assert_eq!(
        findings,
        vec![
            Finding::CommunityAuthentication(Version::V2c),
            Finding::KnownDefaultCommunity
        ]
    );
    assert_eq!(Finding::KnownDefaultCommunity.severity(), Severity::High);
}

#[test]
fn v2c_non_default_community() {
    let findings = findings_of(&v2c_get(b"s3cret-synthetic"));
    assert_eq!(findings, vec![Finding::CommunityAuthentication(Version::V2c)]);
}

#[test]
fn display_of_findings_never_contains_community() {
    let set = community_message(
        0,
        b"private",
        pdu(SET, 1, 0, 0, &[varbind(&[1, 3, 6, 1, 2, 1, 1, 5, 0], octets(b"x"))]),
    );
    for finding in assess(&set, &options(), &Policy::DEFAULT).iter() {
        let text = format!("{finding} {finding:?}");
        assert!(!text.contains("private"));
    }
}

#[test]
fn v1_set_request() {
    let set = community_message(
        0,
        b"rw-synthetic",
        pdu(SET, 1, 0, 0, &[varbind(&[1, 3, 6, 1, 2, 1, 1, 5, 0], octets(b"x"))]),
    );
    let findings = findings_of(&set);
    assert!(findings.contains(&Finding::SetRequest));
    assert!(findings.contains(&Finding::CommunityAuthentication(Version::V1)));
    assert!(!findings.contains(&Finding::KnownDefaultCommunity));
}

#[test]
fn bulk_above_and_at_limit() {
    let mut policy = Policy::DEFAULT;
    policy.max_bulk_repetitions = 100;
    let at_limit = community_message(1, b"x", pdu(GET_BULK, 1, 0, 100, &[]));
    let above = community_message(1, b"x", pdu(GET_BULK, 1, 0, 101, &[]));
    let at = assess(&at_limit, &options(), &policy);
    assert!(!at.contains_code("snmp.bulk_repetitions_above_limit"));
    let over = assess(&above, &options(), &policy);
    assert!(over.iter().any(|f| *f
        == Finding::BulkRepetitionsAboveLimit {
            max_repetitions: 101,
            limit: 100
        }));
}

#[test]
fn bulk_in_v1_is_not_defined() {
    let bytes = community_message(0, b"x", pdu(GET_BULK, 1, 0, 10, &[]));
    let findings = findings_of(&bytes);
    assert!(findings.contains(&Finding::PduNotValidForVersion {
        version: Version::V1,
        pdu: PduType::GetBulkRequest
    }));
}

#[test]
fn error_status_reported_and_suppressible() {
    let response = community_message(1, b"x", pdu(RESPONSE, 1, 2, 1, &[]));
    let findings = findings_of(&response);
    assert!(findings.contains(&Finding::ErrorStatus {
        status: ErrorStatus::NoSuchName,
        index: 1
    }));
    let mut quiet = Policy::DEFAULT;
    quiet.report_error_status = false;
    assert!(!assess(&response, &options(), &quiet).contains_code("snmp.error_status"));
}

#[test]
fn v3_security_levels() {
    let get = || pdu(GET, 5, 0, 0, &[]);
    let named = usm(&ENGINE_ID, b"operator", &[0xAA; 12], &[]);

    let no_auth = v3_message(&[0x04], 3, &named, scoped(&ENGINE_ID, &[], get()));
    assert_eq!(
        findings_of(&no_auth),
        vec![Finding::V3NoAuthNoPriv { discovery: false }]
    );

    let discovery = v3_message(&[0x04], 3, &usm(&[], &[], &[], &[]), scoped(&[], &[], get()));
    assert_eq!(
        findings_of(&discovery),
        vec![Finding::V3NoAuthNoPriv { discovery: true }]
    );

    let auth_no_priv = v3_message(&[0x05], 3, &named, scoped(&ENGINE_ID, &[], get()));
    assert_eq!(findings_of(&auth_no_priv), vec![Finding::V3AuthNoPriv]);

    let auth_priv = v3_message(&[0x07], 3, &named, octets(&[0x5A; 32]));
    assert!(findings_of(&auth_priv).is_empty());

    let priv_only = v3_message(&[0x02], 3, &named, octets(&[0x5A; 32]));
    assert_eq!(findings_of(&priv_only), vec![Finding::V3PrivWithoutAuth]);

    // privFlag set but plaintext ScopedPDU.
    let mismatch = v3_message(&[0x03], 3, &named, scoped(&ENGINE_ID, &[], get()));
    assert_eq!(
        findings_of(&mismatch),
        vec![Finding::V3PrivacyMismatch {
            privacy_flag: true,
            encrypted: false
        }]
    );
}

#[test]
fn malformed_becomes_finding() {
    let findings = findings_of(&[0x30, 0x80, 0x00, 0x00]);
    assert_eq!(findings, vec![Finding::Malformed(Error::IndefiniteLength)]);
    assert_eq!(findings_of(&[]), vec![Finding::Malformed(Error::Truncated)]);
}

#[test]
fn unknown_version_finding() {
    let bytes = seq(&[int(2), octets(b"x")]);
    assert_eq!(findings_of(&bytes), vec![Finding::UnknownVersion(2)]);
}

#[test]
fn evaluate_matches_assess() {
    let bytes = v2c_get(b"public");
    let message = Message::parse(&bytes, &options()).unwrap();
    assert_eq!(
        evaluate(&message, &Policy::DEFAULT),
        assess(&bytes, &options(), &Policy::DEFAULT)
    );
}

#[test]
fn tally_distribution() {
    let mut tally = Tally::new();
    let messages = [
        community_message(1, b"public", pdu(RESPONSE, 1, 2, 1, &[])),
        community_message(1, b"x", pdu(RESPONSE, 2, 2, 1, &[])),
        community_message(1, b"x", pdu(RESPONSE, 3, 16, 0, &[])),
        community_message(1, b"x", pdu(RESPONSE, 4, 99, 0, &[])),
        community_message(0, b"x", pdu(SET, 5, 0, 0, &[])),
        community_message(1, b"x", pdu(GET_BULK, 6, 0, 10, &[])),
        v3_message(&[0x04], 3, &usm(&[], &[], &[], &[]), scoped(&[], &[], pdu(GET, 7, 0, 0, &[]))),
    ];
    for bytes in &messages {
        tally.observe_result(&Message::parse(bytes, &options()));
    }
    tally.observe_result(&Message::parse(&[0x30], &options()));

    assert_eq!(tally.parsed, 7);
    assert_eq!(tally.malformed, 1);
    assert_eq!(tally.v1, 1);
    assert_eq!(tally.v2c, 5);
    assert_eq!(tally.v3, 1);
    assert_eq!(tally.known_default_community, 1);
    assert_eq!(tally.set_requests, 1);
    assert_eq!(tally.bulk_requests, 1);
    assert_eq!(tally.v3_no_auth_no_priv, 1);
    assert_eq!(tally.error_status_count(ErrorStatus::NoSuchName), 2);
    assert_eq!(tally.error_status_count(ErrorStatus::AuthorizationError), 1);
    // NoError: the SET and the v3 GET (bulk PDUs carry no error-status).
    assert_eq!(tally.error_status_count(ErrorStatus::NoError), 2);
    assert_eq!(tally.error_status_unknown, 1);
    assert_eq!(tally.non_zero_error_status_total(), 4);
    assert_eq!(tally.error_status_counts()[2], 2);
}
