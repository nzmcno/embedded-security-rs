#![no_main]

//! Input: an encoded endpoint list. A list that decodes is iterated and
//! assessed; counts have to agree.

use embedded_sec_opcua_endpoint_policy::{
    assess, DecodeLimits, EndpointList, Findings, MessageProtection, Policy,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = DecodeLimits::new();
    let list = match EndpointList::decode(data, &limits) {
        Ok(list) => list,
        Err(error) => {
            assert!(error.offset <= data.len());
            return;
        }
    };
    assert_eq!(list.iter().count(), list.len());
    let mut silent = 0_usize;
    for endpoint in &list {
        let tokens = endpoint.tokens().expect("a decoded endpoint has a token list");
        let expected = tokens.len();
        assert_eq!(tokens.count(), expected);
        if endpoint.message_protection() == MessageProtection::SignedAndEncrypted {
            silent += 1;
        }
    }
    let mut findings = Findings::<16>::new();
    let result = assess(&list, &Policy::new(), &mut findings);
    assert_eq!(result.endpoints, list.len());
    assert!(findings.len() + findings.dropped() >= list.len() - silent);
});
