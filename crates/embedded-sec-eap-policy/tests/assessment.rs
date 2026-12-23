//! Findings against a policy.

mod common;

use common::*;
use embedded_sec_eap_policy::{
    EapPolicy, Exchange, Finding, Method, Rating, Severity, Stage, TlsVersion,
};

fn offered(method: u8) -> Exchange {
    observe(&[typed(REQUEST, 1, method, &[0])])
}

#[test]
fn empty_exchange_is_not_silent() {
    assert_eq!(codes(&Exchange::new()), ["EAP-NO-METHOD"]);
}

/// Every method that is weak or legacy by the table in the README.
#[test]
fn methods_below_the_default_policy() {
    for kind in [4, 5, 6, 17, 18, 26, 29, 43] {
        let method = Method::ietf(kind);
        let found = findings(&offered(kind), &EapPolicy::new());
        assert!(
            found.contains(&Finding::MethodBelowPolicy {
                method,
                stage: Stage::Offered
            }),
            "{method}"
        );
    }
    for kind in [13, 21, 23, 25, 50, 52, 55, 56] {
        let found = findings(&offered(kind), &EapPolicy::new());
        assert!(
            found.iter().all(|finding| matches!(
                finding,
                Finding::OfferOpen(_) | Finding::Malformed { .. }
            )),
            "{found:?}"
        );
    }
}

#[test]
fn methods_without_a_rating() {
    let sake = Method::ietf(48);
    let exchange = offered(48);
    let mut policy = EapPolicy::new();
    let unknown = Finding::MethodUnknown {
        method: sake,
        stage: Stage::Offered,
    };
    assert!(findings(&exchange, &policy).contains(&unknown));
    policy.min_rating = Rating::Weak;
    assert!(findings(&exchange, &policy).contains(&unknown));
    let allowed = [sake];
    policy.allowed = Some(&allowed);
    assert_eq!(findings(&exchange, &policy), [Finding::OfferOpen(sake)]);
}

#[test]
fn list_of_allowed_methods() {
    let allowed = [Method::EAP_TLS, Method::MD5_CHALLENGE];
    let mut policy = EapPolicy::new();
    policy.allowed = Some(&allowed);
    assert!(findings(&offered(PEAP), &policy).contains(&Finding::MethodNotAllowed {
        method: Method::PEAP,
        stage: Stage::Offered
    }));
    // The list does not turn a weak method into a good one.
    let weak = Finding::MethodBelowPolicy {
        method: Method::MD5_CHALLENGE,
        stage: Stage::Offered,
    };
    assert!(findings(&offered(MD5), &policy).contains(&weak));
    policy.min_rating = Rating::Weak;
    assert!(!findings(&offered(MD5), &policy).contains(&weak));
}

#[test]
fn stages_and_severities() {
    let exchange = observe(&[
        typed(REQUEST, 1, MD5, &[1, 0xAA]),
        typed(RESPONSE, 1, NAK, &[GTC, MSCHAPV2]),
        typed(REQUEST, 2, GTC, b""),
        typed(RESPONSE, 2, GTC, b"x"),
    ]);
    let found: Vec<_> = findings(&exchange, &EapPolicy::new())
        .iter()
        .map(|finding| match finding {
            Finding::MethodBelowPolicy { method, stage } => (*method, *stage, finding.severity()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        found,
        [
            (Method::GTC, Stage::Selected, Severity::High),
            (Method::MD5_CHALLENGE, Stage::Offered, Severity::Medium),
            (Method::EAP_MSCHAPV2, Stage::Requested, Severity::Medium),
        ]
    );
}

#[test]
fn tls_versions() {
    // The client lists TLS 1.0, the server takes it.
    let exchange = observe(&tls_session(
        TLS,
        b"",
        &client_hello(0x0303, &[0x0303, 0x0301]),
        &server_hello(0x0301),
    ));
    let chosen = Finding::TlsVersionSelected(TlsVersion::Tls10);
    let found = findings(&exchange, &EapPolicy::new());
    assert_eq!(
        found,
        [
            chosen,
            Finding::TlsVersionOffered(TlsVersion::Tls10),
            Finding::ClientCertificateReadable,
            Finding::ServerCheckNotVisible(Method::EAP_TLS),
        ]
    );
    assert_eq!(chosen.severity(), Severity::High);

    let mut policy = EapPolicy::new();
    policy.min_tls = TlsVersion::Tls13;
    assert!(findings(&exchange, &policy)
        .contains(&Finding::TlsVersionOffered(TlsVersion::Tls12)));
}

fn identity_findings(identity: &[u8], policy: &EapPolicy<'_>) -> Vec<Finding> {
    let exchange = observe(&tls_session(
        TEAP,
        identity,
        &client_hello(0x0303, &[0x0304]),
        &server_hello(0x0304),
    ));
    findings(&exchange, policy)
        .into_iter()
        .filter(|finding| finding.code().starts_with("EAP-IDENTITY"))
        .collect()
}

#[test]
fn identities() {
    let mut policy = EapPolicy::new();
    assert!(identity_findings(b"@example.org", &policy).is_empty());
    assert_eq!(
        identity_findings(b"alice@example.org", &policy),
        [Finding::IdentityExposed]
    );
    policy.allow_visible_identity = true;
    assert!(identity_findings(b"alice@example.org", &policy).is_empty());
    assert_eq!(
        identity_findings(b"0001011234567890@example.org", &policy),
        [Finding::PermanentIdentityExposed]
    );
    assert_eq!(identity_findings(b"\xFF", &policy), [Finding::IdentityUnknown]);
    assert_eq!(
        identity_findings(b"portal@tls.eap.arpa", &policy),
        [Finding::ProvisioningIdentity]
    );
}

#[test]
fn reauthentication_is_not_silent() {
    let exchange = observe(&[eap(5, 1, &[2, 0]), eap(6, 1, &[2, 0])]);
    assert_eq!(codes(&exchange), ["EAP-NO-METHOD", "EAP-REAUTHENTICATION"]);
}

#[test]
fn display_starts_with_the_code() {
    let finding = Finding::MethodBelowPolicy {
        method: Method::LEAP,
        stage: Stage::Selected,
    };
    assert_eq!(
        finding.to_string(),
        "EAP-METHOD-BELOW-POLICY: LEAP was used; rated weak: \
         no tunnel, password open to offline guessing (CVE-2003-1096)"
    );
}
