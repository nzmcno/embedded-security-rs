//! Sequences of packets.

mod common;

use common::*;
use embedded_sec_eap_policy::{
    Anomaly, Error, Exchange, IdentityClass, Method, Side, TlsVersion, MAX_SWITCHES,
};

#[test]
fn ordinary_peap_session() {
    let exchange = observe(&tls_session(
        PEAP,
        b"anonymous@example.org",
        &client_hello(0x0303, &[0x0304, 0x0303]),
        &server_hello(0x0304),
    ));
    for set in [exchange.offered(), exchange.selected(), exchange.succeeded()] {
        assert!(set.iter().eq([Method::PEAP]));
    }
    assert!(exchange.outer_identities().iter().eq([IdentityClass::Anonymous]));
    assert!(exchange
        .tls_versions(Side::Client)
        .iter()
        .eq([TlsVersion::Tls12, TlsVersion::Tls13]));
    assert!(exchange.tls_versions(Side::Server).iter().eq([TlsVersion::Tls13]));
    assert!(!exchange.tls_version_unknown(Side::Client));
    assert!(!exchange.tls_version_unknown(Side::Server));
    assert_eq!((exchange.successes(), exchange.repeats()), (1, 0));
    assert_eq!(exchange.anomalies().count(), 0);
    assert_eq!(
        codes(&exchange),
        ["EAP-SERVER-CHECK-UNSEEN", "EAP-INNER-METHOD-UNSEEN"]
    );
}

#[test]
fn downgrade_by_nak() {
    let exchange = observe(&[
        typed(REQUEST, 2, TLS, &[0x20]),
        typed(RESPONSE, 2, NAK, &[MD5]),
        typed(REQUEST, 3, MD5, &[1, 0xAA]),
        typed(RESPONSE, 3, MD5, &[1, 0xBB]),
        eap(SUCCESS, 3, b""),
    ]);
    assert!(exchange.refused().iter().eq([Method::EAP_TLS]));
    assert!(exchange.requested().iter().eq([Method::MD5_CHALLENGE]));
    let switch = exchange.switches().next().unwrap();
    assert_eq!(
        (switch.refused, switch.offered),
        (Method::EAP_TLS, Method::MD5_CHALLENGE)
    );
    assert_eq!(codes(&exchange), ["EAP-METHOD-BELOW-POLICY", "EAP-DOWNGRADE"]);
}

/// The other spelling of the same methods must not hide the downgrade.
#[test]
fn downgrade_with_expanded_types() {
    let exchange = observe(&[
        expanded(REQUEST, 2, 0, 13, &[0x20]),
        expanded(RESPONSE, 2, 0, 3, &expanded_type(0, 4)),
        expanded(REQUEST, 3, 0, 4, &[1, 0xAA]),
        expanded(RESPONSE, 3, 0, 4, &[1, 0xBB]),
        eap(SUCCESS, 3, b""),
    ]);
    assert_eq!(codes(&exchange), ["EAP-METHOD-BELOW-POLICY", "EAP-DOWNGRADE"]);
}

#[test]
fn retransmissions_change_nothing() {
    let session = tls_session(
        TTLS,
        b"@example.org",
        &client_hello(0x0303, &[0x0304]),
        &server_hello(0x0304),
    );
    let once = observe(&session);
    let doubled: Vec<Vec<u8>> = session
        .iter()
        .flat_map(|packet| [packet.clone(), packet.clone()])
        .collect();
    let twice = observe(&doubled);
    assert_eq!(twice.repeats(), 7);
    assert_eq!(twice.successes(), 1);
    assert_eq!(twice.anomalies().count(), 0);
    assert_eq!(codes(&twice), codes(&once));
}

#[test]
fn retransmitted_request_after_a_nak() {
    let exchange = observe(&[
        typed(REQUEST, 1, MD5, &[1, 0xAA]),
        typed(RESPONSE, 1, NAK, &[PEAP]),
        typed(REQUEST, 1, MD5, &[1, 0xAA]),
        typed(RESPONSE, 1, NAK, &[PEAP]),
        typed(REQUEST, 2, PEAP, &[0x20]),
    ]);
    assert_eq!(exchange.anomalies().count(), 0);
    assert_eq!(exchange.switches().count(), 1);
}

#[test]
fn success_without_a_method() {
    let identity = [
        typed(REQUEST, 1, IDENTITY, b""),
        typed(RESPONSE, 1, IDENTITY, b"@example.org"),
    ];
    let after_identity = [identity.as_slice(), &[eap(SUCCESS, 1, b"")]].concat();
    assert_eq!(
        codes(&observe(&after_identity)),
        ["EAP-NO-METHOD", "EAP-SUCCESS-WITHOUT-METHOD"]
    );

    let after_nak = [
        typed(REQUEST, 2, TLS, &[0x20]),
        typed(RESPONSE, 2, NAK, &[0]),
        eap(SUCCESS, 2, b""),
    ];
    assert_eq!(codes(&observe(&after_nak)), ["EAP-SUCCESS-WITHOUT-METHOD"]);

    let mut exchange = Exchange::new();
    exchange.observe_eapol(&eapol(1, b"")).unwrap();
    exchange.observe_eap(&eap(SUCCESS, 1, b"")).unwrap();
    assert!(exchange.success_without_method());
}

#[test]
fn success_with_missing_packets() {
    let alone = observe(&[eap(SUCCESS, 1, b""), eap(SUCCESS, 1, b"")]);
    assert!(alone.success_unexplained() && !alone.success_without_method());
    assert_eq!((alone.successes(), alone.repeats()), (1, 1));

    // Only the packets of the server were supplied.
    let one_sided = observe(&[
        typed(REQUEST, 1, IDENTITY, b""),
        typed(REQUEST, 2, TLS, &[0x20]),
        eap(SUCCESS, 3, b""),
    ]);
    assert_eq!(codes(&one_sided), ["EAP-OFFER-OPEN", "EAP-SUCCESS-UNEXPLAINED"]);
}

#[test]
fn gap_before_a_success() {
    let mut exchange = observe(&[
        typed(REQUEST, 254, IDENTITY, b""),
        typed(RESPONSE, 254, IDENTITY, b"@example.org"),
    ]);
    let (mut same, mut next) = (exchange, exchange);
    same.observe_eap(&eap(SUCCESS, 254, b"")).unwrap();
    assert!(same.success_without_method() && !same.success_unexplained());
    // One round may be missing, for example an MD5-Challenge.
    next.observe_eap(&eap(SUCCESS, 255, b"")).unwrap();
    assert!(!next.success_without_method() && next.success_unexplained());

    // A capture that cuts long packets: the EAP-TLS packet cannot be read.
    let cut = [1, 255, 0, 50, TLS, 0x20];
    assert_eq!(exchange.observe_eap(&cut), Err(Error::Truncated));
    exchange.observe_eap(&eap(SUCCESS, 255, b"")).unwrap();
    assert!(!exchange.success_without_method() && exchange.success_unexplained());
}

#[test]
fn success_before_the_server_hello() {
    let exchange = observe(&[
        typed(REQUEST, 1, PEAP, &[0x20]),
        typed(RESPONSE, 1, PEAP, &framed(0, &client_hello(0x0303, &[]))),
        eap(SUCCESS, 1, b""),
    ]);
    assert!(exchange.success_before_handshake());
    assert!(exchange.tls_version_unknown(Side::Server));
    assert!(!exchange.tls_version_unknown(Side::Client));
}

/// Without the server hello in the input, only its version is unknown.
#[test]
fn lost_server_hello_is_not_an_early_success() {
    let session = tls_session(
        PEAP,
        b"",
        &client_hello(0x0303, &[0x0304]),
        &server_hello(0x0304),
    );
    let expected = [
        "EAP-TLS-UNKNOWN",
        "EAP-SERVER-CHECK-UNSEEN",
        "EAP-INNER-METHOD-UNSEEN",
    ];
    // Request 3 with its Response is missing: Success 3 follows Request 2.
    let lost = [&session[..4], &session[6..]].concat();
    assert_eq!(codes(&observe(&lost)), expected);

    // Request 3 is missing, Request 4 is there.
    let later = [
        &session[..4],
        &[
            typed(REQUEST, 4, PEAP, &framed(0, &[23, 3, 3, 0, 1, 0x77])),
            typed(RESPONSE, 4, PEAP, &[0]),
            eap(SUCCESS, 4, b""),
        ],
    ]
    .concat();
    assert_eq!(codes(&observe(&later)), expected);

    // The input starts within the tunnel. Neither version is known.
    let middle = observe(&later[4..]);
    assert!(!middle.success_before_handshake());
    assert!(middle.tls_version_unknown(Side::Client));
    assert!(middle.tls_version_unknown(Side::Server));
    assert!(middle.succeeded().contains(Method::PEAP));
}

/// The Response shows that a method was used, although its Request is missing.
#[test]
fn success_after_a_response_without_its_request() {
    let exchange = observe(&[
        typed(REQUEST, 1, IDENTITY, b""),
        typed(RESPONSE, 1, IDENTITY, b""),
        typed(RESPONSE, 2, MD5, &[1, 0xBB]),
        eap(SUCCESS, 1, b""),
    ]);
    assert!(exchange.has_anomaly(Anomaly::ResponseMismatch));
    assert!(!exchange.success_without_method() && exchange.success_unexplained());
}

#[test]
fn late_copies_of_responses_change_nothing() {
    let session = tls_session(
        TLS,
        b"",
        &client_hello(0x0303, &[0x0304]),
        &server_hello(0x0304),
    );
    let mut with_copies = session.clone();
    // Behind the Success: Response 3 and a second Success.
    with_copies.extend([session[5].clone(), session[6].clone()]);
    // Behind Request 3: Response 2.
    with_copies.insert(5, session[3].clone());
    let exchange = observe(&with_copies);
    assert_eq!(exchange.anomalies().count(), 0);
    assert_eq!((exchange.repeats(), exchange.successes()), (3, 1));
    assert!(!exchange.tls_version_unknown(Side::Client));
    assert!(!exchange.tls_version_unknown(Side::Server));
    assert_eq!(codes(&exchange), codes(&observe(&session)));
}

#[test]
fn two_sessions_one_after_the_other() {
    let first = tls_session(
        TLS,
        b"",
        &client_hello(0x0303, &[0x0304]),
        &server_hello(0x0304),
    );
    let second = tls_session(
        TLS,
        b"",
        &client_hello(0x0303, &[0x0303]),
        &server_hello(0x0301),
    );
    let versions = [TlsVersion::Tls10, TlsVersion::Tls13];
    let exchange = observe(&[first.as_slice(), &second].concat());
    assert_eq!((exchange.successes(), exchange.repeats()), (2, 0));
    assert_eq!(exchange.anomalies().count(), 0);
    assert!(exchange.tls_versions(Side::Server).iter().eq(versions));

    // Only the start packet separates the two handshakes.
    let restarted = observe(&[&first[..6], &second[2..]].concat());
    assert!(restarted.tls_versions(Side::Server).iter().eq(versions));
    assert!(!restarted.tls_version_unknown(Side::Server));
}

/// The first session was cut off; the second begins with the same identifier.
#[test]
fn identity_request_with_the_last_identifier() {
    let exchange = observe(&[
        typed(REQUEST, 2, TLS, &[0x20]),
        typed(REQUEST, 2, IDENTITY, b""),
        typed(RESPONSE, 2, IDENTITY, b""),
    ]);
    assert_eq!(exchange.anomalies().count(), 0);
}

#[test]
fn later_fragments_are_not_read_as_hello() {
    let hello = server_hello(0x0304);
    let (first, _) = hello.split_at(43); // 5 + 4 + 2 + 32: cut before the session id
    let exchange = observe(&[
        typed(REQUEST, 1, TLS, &[0x20]),
        typed(RESPONSE, 1, TLS, &framed(0, &client_hello(0x0303, &[0x0304]))),
        typed(REQUEST, 2, TLS, &framed(0x40, first)),
        typed(RESPONSE, 2, TLS, &[0]),
        // The second fragment happens to look like a hello of TLS 1.2.
        typed(REQUEST, 3, TLS, &framed(0, &server_hello(0x0303))),
        typed(RESPONSE, 3, TLS, &[0]),
    ]);
    assert!(exchange.tls_versions(Side::Server).is_empty());
    assert!(exchange.tls_version_unknown(Side::Server));
    assert_eq!(codes(&exchange), ["EAP-TLS-UNKNOWN", "EAP-SERVER-CHECK-UNSEEN"]);
}

#[test]
fn hello_missing_in_an_aborted_session() {
    let mut exchange = observe(&[
        typed(REQUEST, 1, TLS, &[0x20]),
        typed(RESPONSE, 1, TLS, &framed(0, &client_hello(0x0303, &[]))),
    ]);
    assert!(exchange.tls_version_unknown(Side::Server));
    // The information survives the start of the next conversation.
    exchange.observe_eapol(&eapol(1, b"")).unwrap();
    assert!(exchange.tls_version_unknown(Side::Server));
}

#[test]
fn unrecognised_client_version_is_reported() {
    let exchange = observe(&tls_session(
        TLS,
        b"",
        &client_hello(0x0303, &[0x7F1C, 0x0304]),
        &server_hello(0x0304),
    ));
    assert_eq!(codes(&exchange), ["EAP-TLS-UNKNOWN", "EAP-SERVER-CHECK-UNSEEN"]);
}

/// LEAP lets the client send a Request after the first Success.
#[test]
fn leap_with_reversed_roles() {
    let exchange = observe(&[
        typed(REQUEST, 1, IDENTITY, b""),
        typed(RESPONSE, 1, IDENTITY, b""),
        typed(REQUEST, 2, LEAP, &[1, 0, 8, 0xAA]),
        typed(RESPONSE, 2, LEAP, &[1, 0, 24, 0xBB]),
        eap(SUCCESS, 2, b""),
        typed(REQUEST, 2, LEAP, &[1, 0, 8, 0xCC]),
        typed(RESPONSE, 2, LEAP, &[1, 0, 24, 0xDD]),
    ]);
    assert_eq!(exchange.anomalies().count(), 0);
    assert_eq!(codes(&exchange), ["EAP-METHOD-BELOW-POLICY"]);
}

fn anomalies(packets: &[Vec<u8>]) -> Vec<Anomaly> {
    observe(packets).anomalies().collect()
}

#[test]
fn protocol_anomalies() {
    let md5 = typed(REQUEST, 5, MD5, &[1, 0xAA]);
    let answer = typed(RESPONSE, 5, MD5, &[1, 0xBB]);

    assert_eq!(
        anomalies(&[md5.clone(), typed(REQUEST, 5, GTC, b"")]),
        [Anomaly::ReusedIdentifier]
    );
    assert_eq!(
        anomalies(&[md5.clone(), typed(RESPONSE, 6, MD5, &[1, 0xBB])]),
        [Anomaly::ResponseMismatch]
    );
    assert_eq!(
        anomalies(&[md5.clone(), typed(RESPONSE, 5, GTC, b"x")]),
        [Anomaly::ResponseMismatch]
    );
    assert_eq!(
        anomalies(&[
            md5.clone(),
            answer.clone(),
            typed(REQUEST, 6, MD5, &[1, 0xCC]),
            typed(RESPONSE, 6, NAK, &[GTC]),
        ]),
        [Anomaly::UnexpectedNak]
    );
    assert_eq!(
        anomalies(&[typed(REQUEST, 5, IDENTITY, b""), typed(RESPONSE, 5, NAK, &[GTC])]),
        [Anomaly::UnexpectedNak]
    );
    assert_eq!(anomalies(&[typed(REQUEST, 5, NAK, &[0])]), [Anomaly::NakInRequest]);
    assert_eq!(
        anomalies(&[md5, answer, typed(REQUEST, 6, GTC, b"")]),
        [Anomaly::MethodSequence]
    );
    assert_eq!(anomalies(&[eap(10, 1, b"x")]), [Anomaly::UnknownCode]);
}

#[test]
fn notification_between_two_packets_of_a_method() {
    let exchange = observe(&[
        typed(REQUEST, 1, MD5, &[1, 0xAA]),
        typed(RESPONSE, 1, MD5, &[1, 0xBB]),
        typed(REQUEST, 2, NOTIFICATION, b"password expires"),
        typed(RESPONSE, 2, NOTIFICATION, b""),
        eap(SUCCESS, 3, b""),
    ]);
    assert_eq!(exchange.anomalies().count(), 0);
    assert!(exchange.succeeded().contains(Method::MD5_CHALLENGE));
}

/// A method in a Response that fits nothing is still reported as used.
#[test]
fn mismatched_response_counts_as_selected() {
    let exchange = observe(&[
        typed(REQUEST, 1, TLS, &[0x20]),
        typed(RESPONSE, 9, PEAP, &framed(0, &client_hello(0x0301, &[]))),
    ]);
    assert!(exchange.selected().contains(Method::PEAP));
    assert!(exchange.tls_version_unknown(Side::Client));
    assert!(exchange.tls_version_unknown(Side::Server));
}

#[test]
fn eapol_frames() {
    let mut exchange = Exchange::new();
    exchange.observe_eapol(&eapol(3, &[0xAA; 95])).unwrap();
    exchange.observe_eapol(&eapol(9, b"")).unwrap();
    exchange.observe_eapol(&[4, 2, 0, 0]).unwrap();
    assert_eq!(exchange.key_frames(), 1);
    assert!(exchange
        .anomalies()
        .eq([Anomaly::UnknownEapolType, Anomaly::UnknownEapolVersion]));

    let request = typed(REQUEST, 1, MD5, &[1, 0xAA]);
    exchange.observe_eapol(&eapol(0, &request)).unwrap();
    assert!(exchange.offered().contains(Method::MD5_CHALLENGE));
}

#[test]
fn errors_are_counted() {
    let mut exchange = Exchange::new();
    assert_eq!(exchange.observe_eap(&[1]), Err(Error::Truncated));
    assert_eq!(exchange.observe_eapol(&[2, 0, 0, 1]), Err(Error::Truncated));
    // The type is readable, the content is not.
    exchange.observe_eap(&typed(REQUEST, 1, PEAP, b"")).unwrap();
    assert_eq!(exchange.malformed(), 3);
    assert_eq!(exchange.first_error(), Some(Error::Truncated));
    assert!(exchange.offered().contains(Method::PEAP));
}

#[test]
fn storage_limits_are_reported() {
    let mut exchange = Exchange::new();
    for kind in 0..5 {
        let identifier = u8::try_from(kind).unwrap();
        exchange
            .observe_eap(&expanded(REQUEST, identifier, 0x37_2A, kind, b""))
            .unwrap();
    }
    assert!(exchange.limit_reached());
    assert!(codes(&exchange).contains(&"EAP-LIMIT"));

    // Methods 100, 101, ... each refused: one more change than there is room.
    let mut exchange = Exchange::new();
    let count = u8::try_from(MAX_SWITCHES).unwrap() + 2;
    for step in 0..count {
        assert!(!exchange.limit_reached(), "{step}");
        exchange
            .observe_eap(&typed(REQUEST, step, 100 + step, b""))
            .unwrap();
        exchange
            .observe_eap(&typed(RESPONSE, step, NAK, &[101 + step]))
            .unwrap();
    }
    assert!(exchange.limit_reached());
    assert_eq!(exchange.switches().count(), MAX_SWITCHES);
}
