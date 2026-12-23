//! Property tests.

mod common;

use common::*;
use embedded_sec_eap_policy::{
    parse_eap, parse_eapol, EapPolicy, Exchange, Finding, Method, Rating,
};
use proptest::prelude::*;

/// Types with a parser of their own, plus two others.
const KINDS: &[u8] = &[
    1, 2, 3, 4, 6, 13, 17, 18, 21, 23, 25, 43, 48, 50, 52, 55, 200, 254,
];

/// Packets with correct framing and arbitrary content.
fn packet() -> impl Strategy<Value = Vec<u8>> {
    (
        1_u8..=6,
        0_u8..4,
        prop::sample::select(KINDS),
        prop::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(|(code, identifier, kind, data)| typed(code, identifier, kind, &data))
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = parse_eap(&data);
        let _ = parse_eapol(&data);
        let mut exchange = Exchange::new();
        let _ = exchange.observe_eapol(&data);
        let _ = exchange.observe_eap(&data);
        let _ = codes(&exchange);
    }

    /// Whatever the order of packets: each method below the policy is reported,
    /// and a used TLS-based method never goes without its remark.
    #[test]
    fn nothing_stays_silent(packets in prop::collection::vec(packet(), 0..30)) {
        let exchange = observe_any(&packets);
        let found = findings(&exchange, &EapPolicy::new());

        let reported = |method: Method| {
            found.iter().any(|finding| matches!(
                finding,
                Finding::MethodBelowPolicy { method: named, .. }
                | Finding::MethodUnknown { method: named, .. } if *named == method
            ))
        };
        for set in [exchange.offered(), exchange.requested(), exchange.selected()] {
            for method in set.iter() {
                let good = method.rating().rating >= Rating::Conditional;
                prop_assert_eq!(reported(method), !good, "{}", method);
            }
        }
        for method in exchange.selected().iter().filter(|method| method.is_tls_based()) {
            prop_assert!(found.contains(&Finding::ServerCheckNotVisible(method)));
        }
    }

    /// A Request sent twice in a row changes nothing but the counter.
    #[test]
    fn repeated_requests_add_no_findings(
        packets in prop::collection::vec(packet(), 0..10),
        last in (0_u8..4, prop::sample::select(KINDS)),
    ) {
        let mut exchange = observe_any(&packets);
        let request = typed(REQUEST, last.0, last.1, &[0; 8]);
        exchange.observe_eap(&request).unwrap();
        let once = codes(&exchange);
        let repeats = exchange.repeats();
        exchange.observe_eap(&request).unwrap();
        prop_assert_eq!(codes(&exchange), once);
        prop_assert_eq!(exchange.repeats(), repeats + 1);
    }

    #[test]
    fn padding_is_ignored(
        packet in packet(),
        padding in prop::collection::vec(any::<u8>(), 0..20),
    ) {
        let padded = [packet.as_slice(), &padding].concat();
        prop_assert_eq!(parse_eap(&packet), parse_eap(&padded));
    }
}
