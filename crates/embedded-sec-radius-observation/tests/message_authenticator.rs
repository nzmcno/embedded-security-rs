//! Presence, position, number and length of Message-Authenticator.

mod common;

use common::{
    codes, findings, has, tls, udp, Wire, ACCESS_ACCEPT, ACCESS_CHALLENGE, ACCESS_REJECT,
    ACCESS_REQUEST, ACCOUNTING_REQUEST, COA_REQUEST, DISCONNECT_REQUEST, PROTOCOL_ERROR,
    STATUS_SERVER,
};
use embedded_sec_radius_observation::{
    Context, Finding, Packet, Protection, Severity, Summary, Transport,
};

const RESPONSES: [u8; 4] = [ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE, PROTOCOL_ERROR];
const PLAIN: &str = "RADIUS-PLAIN-TRANSPORT";

#[test]
fn a_good_exchange_shows_only_the_transport() {
    let request = Wire::new(ACCESS_REQUEST)
        .ma()
        .attr(1, b"@example.org")
        .attr(79, &[2, 1, 0, 5, 1])
        .bytes();
    assert_eq!(codes(&request, &udp()), [PLAIN]);
    assert!(codes(&request, &tls()).is_empty());
    for code in RESPONSES {
        let response = Wire::new(code).ma().attr(18, b"hello").bytes();
        assert_eq!(codes(&response, &udp()), [PLAIN]);
        assert!(codes(&response, &tls()).is_empty());
    }
}

#[test]
fn missing_in_responses() {
    for code in RESPONSES {
        let response = Wire::new(code).attr(18, b"hello").bytes();
        assert_eq!(codes(&response, &udp()), [PLAIN, "RADIUS-RESPONSE-NO-MA"]);
    }
}

#[test]
fn position_in_responses() {
    for code in RESPONSES {
        let second = Wire::new(code).attr(18, b"hello").ma().bytes();
        assert_eq!(
            codes(&second, &udp()),
            [PLAIN, "RADIUS-RESPONSE-MA-NOT-FIRST"]
        );
        // The draft exempts TLS and DTLS.
        assert!(codes(&second, &tls()).is_empty());
    }
}

#[test]
fn position_in_requests_is_only_a_note() {
    let request = Wire::new(ACCESS_REQUEST)
        .attr(79, &[2, 1, 0, 5, 1])
        .ma()
        .bytes();
    let found = findings(&request, &udp());
    let note = found
        .iter()
        .find(|finding| finding.code() == "RADIUS-REQUEST-MA-NOT-FIRST")
        .unwrap();
    assert_eq!(note.severity(), Severity::Info);
}

#[test]
fn position_does_not_matter_for_other_packets() {
    let accounting = Wire::new(ACCOUNTING_REQUEST).attr(40, &[0; 4]).ma().bytes();
    assert_eq!(codes(&accounting, &udp()), [PLAIN]);
    let status = Wire::new(STATUS_SERVER).attr(6, &[0; 4]).ma().bytes();
    assert_eq!(codes(&status, &udp()), [PLAIN]);
}

#[test]
fn a_wrong_length_counts_as_missing() {
    for length in [0, 15, 17] {
        let response = Wire::new(ACCESS_ACCEPT).attr(80, &vec![0; length]).bytes();
        assert_eq!(
            codes(&response, &udp()),
            [PLAIN, "RADIUS-MA-LENGTH", "RADIUS-RESPONSE-NO-MA"]
        );
    }
}

#[test]
fn a_wrong_length_does_not_hide_a_right_one() {
    let response = Wire::new(ACCESS_ACCEPT).attr(80, &[0; 15]).ma().bytes();
    assert_eq!(
        codes(&response, &udp()),
        [
            PLAIN,
            "RADIUS-MA-REPEATED",
            "RADIUS-MA-LENGTH",
            "RADIUS-RESPONSE-MA-NOT-FIRST"
        ]
    );
    let packet = Packet::parse(&response).unwrap();
    let found = Summary::of(&packet).message_authenticator;
    assert_eq!((found.count, found.wrong_length), (2, 1));
    assert!(found.is_present());
    assert!(!found.is_first);
}

#[test]
fn two_are_reported() {
    let response = Wire::new(ACCESS_ACCEPT).ma().ma().bytes();
    assert_eq!(codes(&response, &udp()), [PLAIN, "RADIUS-MA-REPEATED"]);
}

#[test]
fn one_hidden_in_another_attribute_does_not_count() {
    // The attack hides the attribute of the server in a value.
    let mut value = vec![80, 18];
    value.extend_from_slice(&[0xA5; 16]);
    let response = Wire::new(ACCESS_ACCEPT).attr(33, &value).bytes();
    assert_eq!(
        codes(&response, &udp()),
        [PLAIN, "RADIUS-RESPONSE-NO-MA", "RADIUS-PROXY-STATE-NO-MA"]
    );
}

#[test]
fn proxy_state_needs_one() {
    let request = Wire::new(ACCESS_REQUEST)
        .attr(2, &[0; 16])
        .attr(33, b"\x01")
        .bytes();
    let found = findings(&request, &udp());
    let proxy = found
        .iter()
        .find(|finding| finding.code() == "RADIUS-PROXY-STATE-NO-MA")
        .unwrap();
    assert_eq!(proxy.severity(), Severity::High);
    assert_eq!(proxy.basis().draft, Some("section 4.4"));

    let protected = Wire::new(ACCESS_REQUEST)
        .ma()
        .attr(2, &[0; 16])
        .attr(33, b"\x01")
        .bytes();
    assert!(!has(&protected, &udp(), "RADIUS-PROXY-STATE-NO-MA"));
    assert!(!has(&request, &tls(), "RADIUS-PROXY-STATE-NO-MA"));

    // A proxy may add Proxy-State to accounting; nothing asks for the attribute.
    let accounting = Wire::new(ACCOUNTING_REQUEST).attr(33, b"\x01").bytes();
    assert_eq!(codes(&accounting, &udp()), [PLAIN]);
}

#[test]
fn eap_needs_one_on_every_transport() {
    let eap = [2, 1, 0, 5, 1];
    for code in [ACCESS_REQUEST, ACCESS_CHALLENGE, COA_REQUEST] {
        let payload = Wire::new(code).attr(79, &eap).bytes();
        assert!(has(&payload, &udp(), "RADIUS-EAP-NO-MA"));
        // One finding for the missing attribute, not two.
        assert!(!has(&payload, &udp(), "RADIUS-REQUEST-NO-MA"));
        assert!(!has(&payload, &udp(), "RADIUS-RESPONSE-NO-MA"));
        assert!(!has(&payload, &udp(), "RADIUS-COA-NO-MA"));

        let over_tls = findings(&payload, &tls());
        assert_eq!(over_tls.len(), 1);
        assert_eq!(over_tls[0].code(), "RADIUS-EAP-NO-MA");
        assert_eq!(over_tls[0].severity(), Severity::Low);
    }
}

/// RFC 3579 section 3.3 forbids both attributes in Accounting-Request, so asking
/// for the second one would be wrong.
#[test]
fn eap_in_accounting_is_misplaced_and_nothing_else() {
    let payload = Wire::new(ACCOUNTING_REQUEST)
        .attr(79, &[2, 1, 0, 5, 1])
        .bytes();
    assert_eq!(codes(&payload, &udp()), [PLAIN, "RADIUS-MISPLACED"]);
    assert_eq!(codes(&payload, &tls()), ["RADIUS-MISPLACED"]);
}

#[test]
fn status_server_needs_one_on_every_transport() {
    let status = Wire::new(STATUS_SERVER).bytes();
    assert_eq!(codes(&status, &udp()), [PLAIN, "RADIUS-STATUS-NO-MA"]);
    assert_eq!(codes(&status, &tls()), ["RADIUS-STATUS-NO-MA"]);
}

#[test]
fn dynamic_authorization() {
    for code in [COA_REQUEST, DISCONNECT_REQUEST] {
        let bare = Wire::new(code).bytes();
        assert_eq!(
            codes(&bare, &udp()),
            [PLAIN, "RADIUS-COA-NO-TIMESTAMP", "RADIUS-COA-NO-MA"]
        );
        assert!(codes(&bare, &tls()).is_empty());

        let complete = Wire::new(code).ma().attr(55, &[0x69; 4]).bytes();
        assert_eq!(codes(&complete, &udp()), [PLAIN]);

        let broken_time = Wire::new(code).ma().attr(55, &[0x69; 3]).bytes();
        assert_eq!(
            codes(&broken_time, &udp()),
            [PLAIN, "RADIUS-COA-NO-TIMESTAMP", "RADIUS-ATTRIBUTE-INVALID"]
        );
    }
}

#[test]
fn radius_1_1_forbids_it() {
    let context = Context::new().with_transport(Transport::RadiusV11);
    let with = Wire::new(ACCESS_ACCEPT).ma().bytes();
    assert_eq!(codes(&with, &context), ["RADIUS-MA-NOT-ALLOWED"]);
    // Neither EAP nor Status-Server needs it there.
    let eap = Wire::new(ACCESS_REQUEST).attr(79, &[2, 1, 0, 5, 1]).bytes();
    assert!(codes(&eap, &context).is_empty());
    let status = Wire::new(STATUS_SERVER).bytes();
    assert!(codes(&status, &context).is_empty());
}

#[test]
fn unknown_and_tcp_are_judged_like_udp() {
    let response = Wire::new(ACCESS_ACCEPT).bytes();
    for transport in [Transport::Unknown, Transport::Udp, Transport::Tcp] {
        let context = Context::new().with_transport(transport);
        let found = findings(&response, &context);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].code(), PLAIN);
        assert_eq!(found[0].severity(), Severity::Low);
        assert_eq!(found[1].code(), "RADIUS-RESPONSE-NO-MA");
        assert_eq!(found[1].severity(), Severity::High);
    }
    let dtls = Context::new().with_transport(Transport::Dtls);
    assert!(codes(&response, &dtls).is_empty());
}

#[test]
fn a_tunnel_lowers_the_severity_but_keeps_the_finding() {
    let context = udp().with_protection(Protection::Tunnel);
    let response = Wire::new(ACCESS_ACCEPT).bytes();
    let found: Vec<(&str, Severity)> = findings(&response, &context)
        .iter()
        .map(|finding: &Finding| (finding.code(), finding.severity()))
        .collect();
    assert_eq!(
        found,
        [
            (PLAIN, Severity::Info),
            ("RADIUS-RESPONSE-NO-MA", Severity::Low)
        ]
    );
}
