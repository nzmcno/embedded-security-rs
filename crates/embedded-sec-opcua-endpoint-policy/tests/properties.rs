//! Properties over arbitrary input.

mod common;

use common::{encode, Endpoint, Token, AES256, BASIC128, BASIC256SHA256, HTTPS, HTTPS_URL, NONE};
use embedded_sec_opcua_endpoint_policy::{
    assess, DecodeLimits, EndpointList, Findings, MessageProtection, Policy,
};
use proptest::prelude::*;

fn policy_uri() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just(NONE),
        Just(BASIC128),
        Just(BASIC256SHA256),
        Just(AES256),
        Just(""),
        Just("urn:example:other"),
    ]
}

fn token() -> impl Strategy<Value = Token> {
    (-1i32..5, policy_uri()).prop_map(|(token_type, uri)| Token::new(token_type).policy(uri))
}

fn endpoint() -> impl Strategy<Value = Endpoint> {
    (
        -1i32..5,
        policy_uri(),
        any::<u8>(),
        prop::collection::vec(token(), 0..4),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(mode, uri, level, tokens, https, certificate)| {
            let mut endpoint = Endpoint::new(mode, uri, level, tokens);
            if https {
                endpoint = endpoint.on(HTTPS_URL, HTTPS);
            }
            if !certificate {
                endpoint.certificate = None;
            }
            endpoint
        })
}

proptest! {
    #[test]
    fn arbitrary_octets_never_panic(input in prop::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(list) = EndpointList::decode(&input, &DecodeLimits::new()) {
            let mut findings = Findings::<8>::new();
            assess(&list, &Policy::new(), &mut findings);
        }
    }

    #[test]
    fn a_damaged_octet_never_panics(
        endpoints in prop::collection::vec(endpoint(), 1..4),
        position in any::<prop::sample::Index>(),
        value in any::<u8>(),
    ) {
        let mut input = encode(&endpoints);
        let position = position.index(input.len());
        input[position] = value;
        if let Ok(list) = EndpointList::decode(&input, &DecodeLimits::new()) {
            let listed = list.iter().count();
            prop_assert_eq!(listed, list.len());
            for endpoint in &list {
                let tokens = endpoint.tokens().unwrap();
                let expected = tokens.len();
                prop_assert_eq!(tokens.count(), expected);
            }
        }
    }

    #[test]
    fn nothing_less_than_full_protection_is_silent(
        endpoints in prop::collection::vec(endpoint(), 1..5),
    ) {
        let input = encode(&endpoints);
        let list = EndpointList::decode(&input, &DecodeLimits::new()).unwrap();
        let mut findings = Findings::<128>::new();
        let result = assess(&list, &Policy::new(), &mut findings);
        prop_assert_eq!(findings.dropped(), 0);
        prop_assert_eq!(result.endpoints, endpoints.len());
        prop_assert_eq!(result.highest, findings.iter().map(|f| f.severity).max());
        for (index, endpoint) in list.iter().enumerate() {
            if endpoint.message_protection() != MessageProtection::SignedAndEncrypted {
                prop_assert!(findings.iter().any(|f| f.endpoint == Some(index)));
            }
        }
        for finding in findings.iter() {
            prop_assert!(finding.endpoint.map_or(true, |i| i < endpoints.len()));
            prop_assert!(finding.other.map_or(true, |i| i < endpoints.len()));
        }
    }
}
