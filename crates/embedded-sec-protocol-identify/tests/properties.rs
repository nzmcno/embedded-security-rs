//! Property tests: never panic; ranking and evidence invariants; ports never
//! create matches.

use embedded_sec_protocol_identify::{
    check, identify, Config, Input, MatcherSet, Protocol, Transport, MAX_CANDIDATES,
};
use proptest::prelude::*;

fn transport_strategy() -> impl Strategy<Value = Option<Transport>> {
    prop_oneof![Just(None), Just(Some(Transport::Tcp)), Just(Some(Transport::Udp))]
}

proptest! {
    #[test]
    fn identify_invariants(
        payload in proptest::collection::vec(any::<u8>(), 0..400),
        transport in transport_strategy(),
        port in proptest::option::of(any::<u16>()),
        mask in any::<u16>(),
    ) {
        let mut input = Input::new(&payload);
        if let Some(t) = transport {
            input = input.with_transport(t);
        }
        if let Some(p) = port {
            input = input.with_port_hint(p);
        }
        let mut enabled = MatcherSet::NONE;
        for (bit, protocol) in Protocol::ALL.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                enabled = enabled.with(*protocol);
            }
        }
        let id = identify(&input, &Config::new(enabled));

        prop_assert!(id.len() <= MAX_CANDIDATES);
        prop_assert_eq!(id.port_hint(), port);
        prop_assert_eq!(id.is_unknown(), id.len() == 0);

        let mut previous = None;
        for candidate in id.candidates() {
            prop_assert!(enabled.contains(candidate.protocol));
            prop_assert!(candidate.evidence.start <= candidate.evidence.end);
            prop_assert!(candidate.evidence.end <= payload.len());
            prop_assert_eq!(candidate.port_hint_consistent.is_some(), port.is_some());
            if let Some(prev) = previous {
                prop_assert!(candidate.confidence <= prev);
            }
            previous = Some(candidate.confidence);
            // identify() and check() agree.
            prop_assert_eq!(check(candidate.protocol, &input), Some(*candidate));
        }
    }

    #[test]
    fn port_hint_never_creates_or_removes_matches(
        payload in proptest::collection::vec(any::<u8>(), 0..128),
        port in any::<u16>(),
    ) {
        let without = identify(&Input::new(&payload), &Config::DEFAULT);
        let with = identify(&Input::new(&payload).with_port_hint(port), &Config::DEFAULT);
        let mut a: Vec<Protocol> = without.candidates().map(|m| m.protocol).collect();
        let mut b: Vec<Protocol> = with.candidates().map(|m| m.protocol).collect();
        // Ranking may differ by port tie-breaks; when nothing was omitted the
        // sets are identical.
        if without.omitted() == 0 && with.omitted() == 0 {
            a.sort();
            b.sort();
            prop_assert_eq!(a, b);
        }
    }

    #[test]
    fn every_matcher_never_panics(payload in proptest::collection::vec(any::<u8>(), 0..300)) {
        for protocol in Protocol::ALL {
            let _ = check(protocol, &Input::new(&payload));
        }
    }
}
