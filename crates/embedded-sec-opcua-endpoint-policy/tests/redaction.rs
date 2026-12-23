//! No text of the input may show up in any output.

mod common;

use common::{encode, Endpoint, Token, AES256, NONE};
use embedded_sec_opcua_endpoint_policy::{
    assess, DecodeLimits, EndpointDescription, EndpointList, Findings, Policy, SecurityMode,
    TokenType, UserToken,
};

/// Stands for every name, URL, URI, policy ID and certificate.
const MARK: &str = "SECRET-MARK";

/// `Debug` prints octets as numbers, so look for those too.
const MARK_AS_NUMBERS: &str = "83, 69, 67, 82, 69, 84";

fn check(output: &str) {
    assert!(!output.contains("SECRET"), "{output}");
    assert!(!output.contains(MARK_AS_NUMBERS), "{output}");
}

fn check_list(list: &EndpointList<'_>) {
    check(&format!("{list:?} {:?}", list.iter()));
    for endpoint in list {
        check(&format!("{endpoint:?} {:?}", endpoint.tokens()));
        for token in endpoint.tokens().into_iter().flatten() {
            check(&format!("{token:?}"));
        }
    }
    let mut findings = Findings::<64>::new();
    let result = assess(list, &Policy::new(), &mut findings);
    assert_eq!(findings.dropped(), 0);
    assert!(!findings.is_empty());
    check(&format!("{result:?} {findings:?}"));
    for finding in findings.iter() {
        check(&format!("{finding} {finding:?}"));
    }
}

fn marked() -> Vec<Endpoint> {
    let mark = || Some(MARK.as_bytes().to_vec());
    let mut token = Token::new(1);
    token.id = mark();
    token.policy = mark();
    let mut endpoint = Endpoint::new(3, AES256, 1, vec![token]);
    endpoint.url = Some(format!("opc.tcp://{MARK}:4840/{MARK}").into_bytes());
    endpoint.application_uri = mark();
    let mut name = vec![0x02];
    common::string(&mut name, Some(MARK.as_bytes()));
    endpoint.application_name = name;
    endpoint.discovery_urls = Some(vec![MARK.into()]);
    endpoint.certificate = mark();
    endpoint.policy = mark();
    endpoint.transport = mark();
    vec![endpoint, Endpoint::new(1, NONE, 0, vec![Token::new(1)])]
}

#[test]
fn encoded_input() {
    let input = encode(&marked());
    let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
    check_list(&list);
}

#[test]
fn typed_input() {
    let tokens = [UserToken::new(TokenType::UserName).with_security_policy_uri(MARK)];
    let endpoints = [EndpointDescription::new(SecurityMode::Sign, MARK)
        .with_endpoint_url(MARK)
        .with_transport_profile_uri(MARK)
        .with_tokens(&tokens)];
    check_list(&EndpointList::new(&endpoints));
}

#[test]
fn errors() {
    let input = encode(&marked());
    for end in 0..input.len() {
        let error = EndpointList::decode(&input[..end], &DecodeLimits::new()).unwrap_err();
        check(&format!("{error} {error:?}"));
    }
}
