//! Binary input. All data is synthetic.

mod common;

use common::{encode, Endpoint, Token, AES256, BASIC256SHA256, HTTPS, HTTPS_URL, NONE};
use embedded_sec_opcua_endpoint_policy::{
    assess, ApplicationType, CertificatePresence, DecodeErrorKind, DecodeLimits, EndpointList,
    Findings, Policy, SecurityMode, SecurityPolicy, TokenType, TransportProfile, UrlScheme,
};

fn sample() -> Vec<Endpoint> {
    vec![
        Endpoint::new(
            1,
            NONE,
            0,
            vec![Token::new(0), Token::new(1).policy(BASIC256SHA256)],
        ),
        Endpoint::new(3, AES256, 20, vec![Token::new(1), Token::new(2)]),
        Endpoint::new(1, NONE, 0, vec![Token::new(1)]).on(HTTPS_URL, HTTPS),
    ]
}

fn error_kind(input: &[u8], limits: &DecodeLimits) -> Option<DecodeErrorKind> {
    EndpointList::decode(input, limits)
        .err()
        .map(|error| error.kind)
}

#[test]
fn fields_arrive_where_they_belong() {
    let input = encode(&sample());
    let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
    assert_eq!(list.len(), 3);
    let endpoints: Vec<_> = list.iter().collect();

    let first = &endpoints[0];
    assert_eq!(first.mode(), SecurityMode::None);
    assert_eq!(first.security_policy(), SecurityPolicy::None);
    assert_eq!(first.url_scheme(), UrlScheme::OpcTcp);
    assert_eq!(first.transport_profile(), TransportProfile::UaTcp);
    assert_eq!(first.application_type(), ApplicationType::Server);
    assert_eq!(first.server_certificate(), CertificatePresence::Present);
    assert_eq!(first.security_level(), Some(0));
    let tokens: Vec<_> = first.tokens().unwrap().collect();
    assert_eq!(tokens.len(), 2);
    assert_eq!(tokens[0].token_type(), TokenType::Anonymous);
    assert_eq!(tokens[0].security_policy(), SecurityPolicy::NotGiven);
    assert_eq!(tokens[1].token_type(), TokenType::UserName);
    assert_eq!(tokens[1].security_policy(), SecurityPolicy::Basic256Sha256);

    let second = &endpoints[1];
    assert_eq!(second.mode(), SecurityMode::SignAndEncrypt);
    assert_eq!(second.security_policy(), SecurityPolicy::Aes256Sha256RsaPss);
    assert_eq!(second.security_level(), Some(20));

    let third = &endpoints[2];
    assert_eq!(third.url_scheme(), UrlScheme::Https);
    assert_eq!(third.transport_profile(), TransportProfile::Https);
}

#[test]
fn decoded_list_is_judged() {
    let input = encode(&sample());
    let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
    let mut findings = Findings::<32>::new();
    let result = assess(&list, &Policy::new(), &mut findings);
    assert_eq!(findings.dropped(), 0);
    assert_eq!(result.endpoints, 3);
    assert_eq!(result.unprotected, 1);
    assert_eq!(result.clear_text_tokens, 0);
    let weak = findings.find_code("OPCUA-WEAK-BESIDE-STRONG").unwrap();
    assert_eq!((weak.endpoint, weak.other), (Some(0), Some(1)));
}

#[test]
fn null_and_empty_are_the_same() {
    let mut null = Endpoint::new(1, NONE, 0, Vec::new());
    null.url = None;
    null.application_uri = None;
    null.application_name = vec![0];
    null.discovery_urls = None;
    null.certificate = None;
    null.policy = None;
    null.tokens = None;
    null.transport = None;
    let mut empty = null.clone();
    empty.url = Some(Vec::new());
    empty.application_uri = Some(Vec::new());
    empty.discovery_urls = Some(Vec::new());
    empty.certificate = Some(Vec::new());
    empty.policy = Some(Vec::new());
    empty.tokens = Some(Vec::new());
    empty.transport = Some(Vec::new());

    for endpoint in [null, empty] {
        let input = encode(&[endpoint]);
        let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
        let endpoint = list.iter().next().unwrap();
        assert_eq!(endpoint.url_scheme(), UrlScheme::NotGiven);
        assert_eq!(endpoint.security_policy(), SecurityPolicy::NotGiven);
        assert_eq!(endpoint.transport_profile(), TransportProfile::NotGiven);
        assert_eq!(endpoint.server_certificate(), CertificatePresence::Missing);
        assert_eq!(endpoint.tokens().unwrap().len(), 0);
    }
}

#[test]
fn every_truncation_is_an_error() {
    let input = encode(&sample());
    for end in 0..input.len() {
        assert!(
            EndpointList::decode(&input[..end], &DecodeLimits::new()).is_err(),
            "{end}"
        );
    }
}

#[test]
fn trailing_octet_is_an_error() {
    let mut input = encode(&sample());
    let length = input.len();
    input.push(0);
    let error = EndpointList::decode(&input, &DecodeLimits::new()).unwrap_err();
    assert_eq!(error.kind, DecodeErrorKind::TrailingData);
    assert_eq!(error.offset, length);
    assert_eq!(error.endpoint, None);
}

#[test]
fn huge_counts_fail_at_once() {
    let limits = DecodeLimits::new()
        .with_max_endpoints(usize::MAX)
        .with_max_tokens(usize::MAX)
        .with_max_elements(usize::MAX);
    let mut input = vec![0xFF, 0xFF, 0xFF, 0x7F];
    input.resize(200, 0);
    let error = EndpointList::decode(&input, &limits).unwrap_err();
    assert_eq!(error.kind, DecodeErrorKind::LengthExceedsInput);
    assert_eq!(error.offset, 0);
    // -2 as a count.
    assert_eq!(
        error_kind(&[0xFE, 0xFF, 0xFF, 0xFF], &limits),
        Some(DecodeErrorKind::NegativeLength)
    );
}

#[test]
fn limits() {
    let input = encode(&sample());
    // 3 endpoints, 3 discovery URLs, 5 token policies.
    let exact = DecodeLimits::new()
        .with_max_endpoints(3)
        .with_max_tokens(2)
        .with_max_elements(11);
    assert_eq!(error_kind(&input, &exact), None);
    assert_eq!(
        error_kind(&input, &exact.with_max_endpoints(2)),
        Some(DecodeErrorKind::TooManyEndpoints)
    );
    assert_eq!(
        error_kind(&input, &exact.with_max_tokens(1)),
        Some(DecodeErrorKind::TooManyTokens)
    );
    assert_eq!(
        error_kind(&input, &exact.with_max_elements(10)),
        Some(DecodeErrorKind::WorkBudgetExceeded)
    );
}

#[test]
fn undefined_bits_in_the_name_are_an_error() {
    let mut endpoint = Endpoint::new(3, AES256, 1, vec![Token::new(1)]);
    endpoint.application_name = vec![0x04];
    let input = encode(&[endpoint]);
    let error = EndpointList::decode(&input, &DecodeLimits::new()).unwrap_err();
    assert_eq!(error.kind, DecodeErrorKind::ReservedBits);
    assert_eq!(error.endpoint, Some(0));
}

#[test]
fn undefined_numbers_are_kept() {
    let mut endpoint = Endpoint::new(-5, AES256, 1, vec![Token::new(77)]);
    endpoint.application_type = 8;
    let input = encode(&[endpoint]);
    let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
    let endpoint = list.iter().next().unwrap();
    assert_eq!(endpoint.mode(), SecurityMode::Unknown(-5));
    assert_eq!(endpoint.application_type(), ApplicationType::Unknown(8));
    let token = endpoint.tokens().unwrap().next().unwrap();
    assert_eq!(token.token_type(), TokenType::Unknown(77));
}

#[test]
fn text_need_not_be_utf8() {
    let mut endpoint = Endpoint::new(3, AES256, 1, vec![Token::new(1)]);
    endpoint.application_uri = Some(vec![0xFF, 0xFE]);
    endpoint.policy = Some(vec![0xC3, 0x28]);
    let input = encode(&[endpoint]);
    let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
    assert_eq!(
        list.iter().next().unwrap().security_policy(),
        SecurityPolicy::Unknown
    );
}
