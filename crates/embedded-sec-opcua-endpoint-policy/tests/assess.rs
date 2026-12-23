//! Rules, each through the public API. All data is synthetic.

mod common;

use common::{
    AES256, BASIC128, BASIC256, BASIC256SHA256, ECC_NEW, ECC_OLD, HTTPS, HTTPS_URL, HTTP_URL, NONE,
    SOAP, TCP, TCP_URL, WSS, WSS_JSON, WSS_URL,
};
use embedded_sec_opcua_endpoint_policy::{
    assess, ApplicationType, Assessment, CertificatePresence, EndpointDescription, EndpointList,
    Finding, Findings, Policy, SecurityMode, Severity, TokenType, UserToken,
};

const ANONYMOUS: UserToken = UserToken::new(TokenType::Anonymous);
const PASSWORD: UserToken = UserToken::new(TokenType::UserName);
const CERTIFICATE: UserToken = UserToken::new(TokenType::Certificate);
const ISSUED: UserToken = UserToken::new(TokenType::IssuedToken);

/// A complete endpoint on TCP.
fn tcp<'a>(
    mode: SecurityMode,
    policy: &str,
    level: u8,
    tokens: &'a [UserToken],
) -> EndpointDescription<'a> {
    EndpointDescription::new(mode, policy)
        .with_endpoint_url(TCP_URL)
        .with_transport_profile_uri(TCP)
        .with_application_type(ApplicationType::Server)
        .with_server_certificate(CertificatePresence::Present)
        .with_security_level(level)
        .with_tokens(tokens)
}

fn strong(level: u8, tokens: &[UserToken]) -> EndpointDescription<'_> {
    tcp(SecurityMode::SignAndEncrypt, AES256, level, tokens)
}

fn run_with(endpoints: &[EndpointDescription<'_>], policy: &Policy) -> (Assessment, Vec<Finding>) {
    let mut findings = Findings::<128>::new();
    let result = assess(&EndpointList::new(endpoints), policy, &mut findings);
    assert_eq!(findings.dropped(), 0);
    let list: Vec<Finding> = findings.iter().copied().collect();
    assert_eq!(result.highest, list.iter().map(|f| f.severity).max());
    (result, list)
}

/// Code, severity, endpoint, token, other.
type Row = (
    &'static str,
    Severity,
    Option<usize>,
    Option<usize>,
    Option<usize>,
);

fn rows(endpoints: &[EndpointDescription<'_>]) -> Vec<Row> {
    run_with(endpoints, &Policy::new())
        .1
        .iter()
        .map(|f| (f.code(), f.severity, f.endpoint, f.token, f.other))
        .collect()
}

/// Severity of the first finding with `code`.
fn severity(endpoints: &[EndpointDescription<'_>], code: &str) -> Option<Severity> {
    rows(endpoints)
        .iter()
        .find(|row| row.0 == code)
        .map(|row| row.1)
}

#[test]
fn current_endpoint_gives_no_finding() {
    let tokens = [PASSWORD, CERTIFICATE];
    let (result, findings) = run_with(&[strong(1, &tokens)], &Policy::new());
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(result.endpoints, 1);
    assert_eq!(result.unprotected, 0);
    assert_eq!(result.unknown, 0);
    assert_eq!(result.clear_text_tokens, 0);
    assert_eq!(result.highest, None);
}

#[test]
fn empty_list_is_not_fine() {
    assert_eq!(
        rows(&[]),
        [("OPCUA-NO-ENDPOINTS", Severity::Medium, None, None, None)]
    );
}

#[test]
fn password_without_any_protection() {
    let tokens = [PASSWORD];
    let endpoints = [tcp(SecurityMode::None, NONE, 0, &tokens)];
    assert_eq!(
        rows(&endpoints),
        [
            (
                "OPCUA-NO-STRONG-ENDPOINT",
                Severity::Medium,
                None,
                None,
                None
            ),
            (
                "OPCUA-NO-PROTECTION",
                Severity::High,
                Some(0),
                None,
                None
            ),
            (
                "OPCUA-TOKEN-CLEAR-TEXT",
                Severity::High,
                Some(0),
                Some(0),
                None
            ),
        ]
    );
    let (result, _) = run_with(&endpoints, &Policy::new());
    assert_eq!(result.unprotected, 1);
    assert_eq!(result.clear_text_tokens, 1);
}

#[test]
fn password_with_its_own_policy_is_encrypted() {
    let tokens = [PASSWORD.with_security_policy_uri(BASIC256SHA256)];
    let endpoint = tcp(SecurityMode::None, NONE, 0, &tokens);
    assert_eq!(severity(&[endpoint], "OPCUA-TOKEN-CLEAR-TEXT"), None);
    assert_eq!(
        severity(&[endpoint], "OPCUA-NO-PROTECTION"),
        Some(Severity::High)
    );
    // The certificate is now needed, although the endpoint has policy None.
    assert_eq!(severity(&[endpoint], "OPCUA-CERTIFICATE-MISSING"), None);
    let bare = endpoint.with_server_certificate(CertificatePresence::Missing);
    assert_eq!(
        severity(&[bare], "OPCUA-CERTIFICATE-MISSING"),
        Some(Severity::Medium)
    );
}

#[test]
fn https_protects_with_mode_none() {
    let tokens = [PASSWORD];
    let endpoint = tcp(SecurityMode::None, NONE, 0, &tokens)
        .with_endpoint_url(HTTPS_URL)
        .with_transport_profile_uri(HTTPS);
    assert_eq!(
        rows(&[endpoint]),
        [
            ("OPCUA-TLS-ONLY", Severity::Low, Some(0), None, None),
            (
                "OPCUA-TOKEN-CHANNEL-ONLY",
                Severity::Low,
                Some(0),
                Some(0),
                None
            ),
        ]
    );
    // The same profile on plain HTTP.
    let plain = [endpoint.with_endpoint_url(HTTP_URL)];
    assert_eq!(
        severity(&plain, "OPCUA-NO-PROTECTION"),
        Some(Severity::High)
    );
    assert_eq!(
        severity(&plain, "OPCUA-TOKEN-CLEAR-TEXT"),
        Some(Severity::High)
    );
}

#[test]
fn https_with_a_policy_still_rests_on_tls() {
    let tokens = [PASSWORD.with_security_policy_uri(AES256)];
    let endpoint = strong(1, &tokens)
        .with_endpoint_url(HTTPS_URL)
        .with_transport_profile_uri(HTTPS);
    assert_eq!(
        rows(&[endpoint]),
        [("OPCUA-TLS-ONLY", Severity::Low, Some(0), None, None)]
    );
}

#[test]
fn web_sockets() {
    let tokens = [PASSWORD];
    let inside = strong(1, &tokens)
        .with_endpoint_url(WSS_URL)
        .with_transport_profile_uri(WSS);
    assert!(rows(&[inside]).is_empty());
    let signed = [tcp(SecurityMode::Sign, AES256, 1, &tokens)
        .with_endpoint_url(WSS_URL)
        .with_transport_profile_uri(WSS)];
    assert_eq!(severity(&signed, "OPCUA-TLS-ONLY"), Some(Severity::Info));
    assert_eq!(severity(&signed, "OPCUA-SIGN-ONLY"), None);
    let json = [inside.with_transport_profile_uri(WSS_JSON)];
    assert_eq!(severity(&json, "OPCUA-TLS-ONLY"), Some(Severity::Low));
}

#[test]
fn sign_only() {
    let tokens = [PASSWORD];
    let endpoints = [tcp(SecurityMode::Sign, AES256, 1, &tokens)];
    assert_eq!(
        rows(&endpoints),
        [
            ("OPCUA-SIGN-ONLY", Severity::Medium, Some(0), None, None),
            (
                "OPCUA-TOKEN-POLICY-NOT-STATED",
                Severity::Info,
                Some(0),
                Some(0),
                None
            ),
        ]
    );
    let accepts = Policy::new().with_sign_only_accepted(true);
    let (result, _) = run_with(&endpoints, &accepts);
    assert_eq!(result.highest, Some(Severity::Info));

    // Accepting signed messages does not accept a readable password.
    let open = [PASSWORD.with_security_policy_uri(NONE)];
    let (result, findings) = run_with(&[tcp(SecurityMode::Sign, AES256, 1, &open)], &accepts);
    assert_eq!(result.clear_text_tokens, 1);
    assert!(findings
        .iter()
        .any(|f| f.code() == "OPCUA-TOKEN-CLEAR-TEXT" && f.severity == Severity::High));
}

#[test]
fn deprecated_policies() {
    let tokens = [CERTIFICATE];
    for (policy, expected) in [
        (BASIC128, Some(Severity::High)),
        (BASIC256, Some(Severity::Medium)),
        (ECC_OLD, Some(Severity::Low)),
        (ECC_NEW, None),
        (BASIC256SHA256, None),
    ] {
        let endpoints = [tcp(SecurityMode::SignAndEncrypt, policy, 1, &tokens)];
        assert_eq!(
            severity(&endpoints, "OPCUA-POLICY-DEPRECATED"),
            expected,
            "{policy}"
        );
    }
    // A policy of the token itself counts too.
    let old = [PASSWORD.with_security_policy_uri(BASIC128)];
    assert_eq!(
        severity(
            &[tcp(SecurityMode::None, NONE, 0, &old)],
            "OPCUA-TOKEN-POLICY-DEPRECATED"
        ),
        Some(Severity::High)
    );
}

#[test]
fn unknown_policy_is_never_fine() {
    let tokens = [PASSWORD];
    let uri = "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPSS";
    let endpoints = [tcp(SecurityMode::SignAndEncrypt, uri, 1, &tokens)];
    let (result, _) = run_with(&endpoints, &Policy::new());
    assert_eq!(result.unknown, 1);
    for code in [
        "OPCUA-NO-STRONG-ENDPOINT",
        "OPCUA-PROTECTION-UNKNOWN",
        "OPCUA-POLICY-UNKNOWN",
        "OPCUA-TOKEN-PROTECTION-UNKNOWN",
    ] {
        assert_eq!(severity(&endpoints, code), Some(Severity::Medium), "{code}");
    }
}

#[test]
fn contradictions() {
    let tokens = [CERTIFICATE];
    let sign_nothing = [tcp(SecurityMode::Sign, NONE, 1, &tokens)];
    assert_eq!(
        severity(&sign_nothing, "OPCUA-MODE-POLICY-CONFLICT"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity(&sign_nothing, "OPCUA-NO-PROTECTION"),
        Some(Severity::High)
    );
    let unused_policy = [tcp(SecurityMode::None, AES256, 1, &tokens)];
    assert_eq!(
        severity(&unused_policy, "OPCUA-MODE-POLICY-CONFLICT"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity(&unused_policy, "OPCUA-NO-PROTECTION"),
        Some(Severity::High)
    );
    for mode in [SecurityMode::Invalid, SecurityMode::from_i32(4)] {
        let endpoints = [tcp(mode, AES256, 1, &tokens)];
        assert_eq!(
            severity(&endpoints, "OPCUA-MODE-INVALID"),
            Some(Severity::Medium)
        );
        assert_eq!(
            severity(&endpoints, "OPCUA-PROTECTION-UNKNOWN"),
            Some(Severity::Medium)
        );
    }
}

#[test]
fn transports_that_cannot_be_judged() {
    let tokens = [CERTIFICATE];
    let endpoint = strong(1, &tokens);
    let conflict = [endpoint.with_endpoint_url(HTTPS_URL)];
    assert_eq!(
        severity(&conflict, "OPCUA-TRANSPORT-CONFLICT"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity(&conflict, "OPCUA-PROTECTION-UNKNOWN"),
        Some(Severity::Medium)
    );
    let soap = [endpoint.with_transport_profile_uri(SOAP)];
    assert_eq!(
        severity(&soap, "OPCUA-TRANSPORT-DEPRECATED"),
        Some(Severity::Medium)
    );
    let unknown = [endpoint.with_transport_profile_uri("urn:example:transport")];
    assert_eq!(
        severity(&unknown, "OPCUA-TRANSPORT-UNKNOWN"),
        Some(Severity::Medium)
    );
    let no_profile = [endpoint.with_transport_profile_uri("")];
    assert_eq!(
        rows(&no_profile),
        [(
            "OPCUA-TRANSPORT-NOT-GIVEN",
            Severity::Info,
            Some(0),
            None,
            None
        )]
    );
}

#[test]
fn discovery_is_a_hint_and_keeps_a_finding() {
    let tokens = [PASSWORD];
    let endpoints = [tcp(SecurityMode::None, NONE, 0, &[]), strong(1, &tokens)];
    assert_eq!(
        rows(&endpoints),
        [
            ("OPCUA-DISCOVERY-LIKELY", Severity::Low, Some(0), None, None),
            ("OPCUA-NO-TOKENS", Severity::Low, Some(0), None, None),
        ]
    );
    // An ordinary server needs an endpoint for sessions, so this must be one.
    assert_eq!(
        severity(&endpoints[..1], "OPCUA-NO-STRONG-ENDPOINT"),
        Some(Severity::Medium)
    );

    let anonymous = [ANONYMOUS];
    let discovery_server = tcp(SecurityMode::None, NONE, 0, &anonymous)
        .with_application_type(ApplicationType::DiscoveryServer);
    assert_eq!(
        severity(&[discovery_server], "OPCUA-ANONYMOUS"),
        Some(Severity::Low)
    );
    assert_eq!(
        severity(&[discovery_server], "OPCUA-NO-STRONG-ENDPOINT"),
        Some(Severity::Low)
    );
}

#[test]
fn discovery_server_with_logins_is_not_only_for_discovery() {
    let tokens = [ANONYMOUS, PASSWORD.with_security_policy_uri(BASIC256SHA256)];
    let endpoints = [tcp(SecurityMode::None, NONE, 0, &tokens)
        .with_application_type(ApplicationType::DiscoveryServer)];
    assert_eq!(severity(&endpoints, "OPCUA-DISCOVERY-LIKELY"), None);
    for (code, expected) in [
        ("OPCUA-NO-PROTECTION", Severity::High),
        ("OPCUA-ANONYMOUS", Severity::High),
        ("OPCUA-NO-STRONG-ENDPOINT", Severity::Medium),
    ] {
        assert_eq!(severity(&endpoints, code), Some(expected), "{code}");
    }
}

#[test]
fn level_of_a_discovery_endpoint_is_compared() {
    let tokens = [CERTIFICATE];
    let endpoints = [tcp(SecurityMode::None, NONE, 5, &[]), strong(1, &tokens)];
    assert!(rows(&endpoints).contains(&(
        "OPCUA-LEVEL-ORDER",
        Severity::Medium,
        Some(0),
        None,
        Some(1)
    )));
    assert_eq!(severity(&endpoints, "OPCUA-WEAK-BESIDE-STRONG"), None);
}

#[test]
fn inherited_password_policy_on_an_unknown_transport() {
    let tokens = [PASSWORD];
    let endpoints = [strong(1, &tokens).with_transport_profile_uri("urn:example:transport")];
    assert_eq!(
        severity(&endpoints, "OPCUA-TOKEN-PROTECTION-UNKNOWN"),
        Some(Severity::Medium)
    );
}

#[test]
fn missing_input_is_reported() {
    let endpoint = EndpointDescription::new(SecurityMode::SignAndEncrypt, AES256);
    for (code, expected) in [
        ("OPCUA-NO-STRONG-ENDPOINT", Severity::Medium),
        ("OPCUA-PROTECTION-UNKNOWN", Severity::Medium),
        ("OPCUA-TRANSPORT-UNKNOWN", Severity::Medium),
        ("OPCUA-CERTIFICATE-NOT-SUPPLIED", Severity::Info),
        ("OPCUA-TOKENS-NOT-SUPPLIED", Severity::Low),
    ] {
        assert_eq!(severity(&[endpoint], code), Some(expected), "{code}");
    }
}

#[test]
fn anonymous_depends_on_the_endpoint() {
    let tokens = [ANONYMOUS];
    assert_eq!(
        severity(
            &[tcp(SecurityMode::None, NONE, 0, &tokens)],
            "OPCUA-ANONYMOUS"
        ),
        Some(Severity::High)
    );
    assert_eq!(
        severity(&[strong(1, &tokens)], "OPCUA-ANONYMOUS"),
        Some(Severity::Low)
    );
    let https = tcp(SecurityMode::None, NONE, 0, &tokens)
        .with_endpoint_url(HTTPS_URL)
        .with_transport_profile_uri(HTTPS);
    assert_eq!(
        severity(&[https], "OPCUA-ANONYMOUS"),
        Some(Severity::Medium)
    );

    let accepts = Policy::new().with_anonymous_accepted(true);
    // With a deprecated policy, the client application is not known either.
    let weak = [tcp(SecurityMode::SignAndEncrypt, BASIC128, 1, &tokens)];
    let (_, weak) = run_with(&weak, &accepts);
    assert!(weak
        .iter()
        .any(|f| f.code() == "OPCUA-ANONYMOUS" && f.severity == Severity::Medium));
    assert_eq!(
        run_with(&[strong(1, &tokens)], &accepts).0.highest,
        Some(Severity::Info)
    );
    let (_, open) = run_with(&[tcp(SecurityMode::None, NONE, 0, &tokens)], &accepts);
    assert!(open
        .iter()
        .any(|f| f.code() == "OPCUA-ANONYMOUS" && f.severity == Severity::High));
}

#[test]
fn certificate_without_proof() {
    let tokens = [CERTIFICATE.with_security_policy_uri(NONE)];
    assert_eq!(
        severity(
            &[tcp(SecurityMode::None, NONE, 0, &tokens)],
            "OPCUA-TOKEN-NO-PROOF"
        ),
        Some(Severity::High)
    );
    assert_eq!(
        severity(&[strong(1, &tokens)], "OPCUA-TOKEN-NO-PROOF"),
        Some(Severity::Medium)
    );
}

#[test]
fn other_token_rules() {
    let tokens = [
        PASSWORD.with_security_policy_uri(BASIC256SHA256),
        PASSWORD.with_security_policy_uri(ECC_NEW),
        UserToken::new(TokenType::from_i32(9)),
        ISSUED.with_security_policy_uri(NONE),
    ];
    assert_eq!(
        rows(&[strong(1, &tokens)]),
        [
            (
                "OPCUA-TOKEN-POLICY-DIFFERS",
                Severity::Info,
                Some(0),
                Some(0),
                None
            ),
            (
                "OPCUA-TOKEN-POLICY-DIFFERS",
                Severity::Low,
                Some(0),
                Some(1),
                None
            ),
            (
                "OPCUA-TOKEN-REPEATED",
                Severity::Low,
                Some(0),
                Some(1),
                None
            ),
            (
                "OPCUA-TOKEN-TYPE-UNKNOWN",
                Severity::Medium,
                Some(0),
                Some(2),
                None
            ),
            (
                "OPCUA-TOKEN-CHANNEL-ONLY",
                Severity::Low,
                Some(0),
                Some(3),
                None
            ),
        ]
    );
    assert_eq!(
        severity(
            &[tcp(SecurityMode::None, NONE, 0, &tokens[1..2])],
            "OPCUA-TOKEN-NOT-ALLOWED"
        ),
        Some(Severity::Medium)
    );
}

#[test]
fn weak_beside_strong_names_both() {
    let tokens = [CERTIFICATE];
    let endpoints = [
        tcp(SecurityMode::SignAndEncrypt, BASIC256, 1, &tokens),
        tcp(SecurityMode::Sign, AES256, 2, &tokens),
        strong(3, &tokens),
    ];
    let found: Vec<Row> = rows(&endpoints)
        .into_iter()
        .filter(|row| row.0 == "OPCUA-WEAK-BESIDE-STRONG")
        .collect();
    assert_eq!(
        found,
        [(
            "OPCUA-WEAK-BESIDE-STRONG",
            Severity::Medium,
            Some(0),
            None,
            Some(2)
        )]
    );
    // An HTTPS endpoint is an alternative too.
    let https = tcp(SecurityMode::None, NONE, 0, &tokens)
        .with_endpoint_url(HTTPS_URL)
        .with_transport_profile_uri(HTTPS);
    let endpoints = [tcp(SecurityMode::None, NONE, 0, &tokens), https];
    assert!(rows(&endpoints).contains(&(
        "OPCUA-WEAK-BESIDE-STRONG",
        Severity::Medium,
        Some(0),
        None,
        Some(1)
    )));
    assert_eq!(severity(&endpoints, "OPCUA-NO-STRONG-ENDPOINT"), None);
}

#[test]
fn level_order() {
    let tokens = [CERTIFICATE];
    let level = |open: u8, protected: u8| {
        severity(
            &[
                tcp(SecurityMode::None, NONE, open, &tokens),
                strong(protected, &tokens),
            ],
            "OPCUA-LEVEL-ORDER",
        )
    };
    assert_eq!(level(0, 1), None);
    assert_eq!(level(1, 1), Some(Severity::Low));
    assert_eq!(level(2, 1), Some(Severity::Medium));

    // Compared with the lowest better one, which is the one that loses.
    let endpoints = [
        strong(9, &tokens),
        tcp(SecurityMode::Sign, AES256, 5, &tokens),
        strong(4, &tokens),
    ];
    assert!(rows(&endpoints).contains(&(
        "OPCUA-LEVEL-ORDER",
        Severity::Medium,
        Some(1),
        None,
        Some(2)
    )));

    // Levels on different transports are not compared.
    let web_socket = strong(0, &tokens)
        .with_endpoint_url(WSS_URL)
        .with_transport_profile_uri(WSS);
    let endpoints = [
        tcp(SecurityMode::SignAndEncrypt, BASIC256, 9, &tokens),
        web_socket,
    ];
    assert_eq!(severity(&endpoints, "OPCUA-LEVEL-ORDER"), None);
}

#[test]
fn findings_are_appended_and_overflow_is_visible() {
    let tokens = [PASSWORD];
    let endpoints = [tcp(SecurityMode::None, NONE, 0, &tokens)];
    let list = EndpointList::new(&endpoints);
    let mut findings = Findings::<4>::new();
    assess(&list, &Policy::new(), &mut findings);
    assert_eq!((findings.len(), findings.dropped()), (3, 0));
    let second = assess(&list, &Policy::new(), &mut findings);
    assert_eq!((findings.len(), findings.dropped()), (4, 2));
    assert_eq!(second.highest, Some(Severity::High));
}
