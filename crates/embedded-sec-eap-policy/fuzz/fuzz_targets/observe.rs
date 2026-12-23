//! Fuzz the parsers and the observer: no panics, and every method that was seen
//! either fits the policy or is reported. The input is one packet, and also a
//! sequence of packets behind a one-byte length each.
#![no_main]

use embedded_sec_eap_policy::{assess, parse_eap, parse_eapol, EapPolicy, Exchange, Finding, Rating};
use libfuzzer_sys::fuzz_target;

fn check(exchange: &Exchange) {
    let mut reported = Vec::new();
    assess(exchange, &EapPolicy::new(), |finding| {
        assert!(finding.to_string().starts_with(finding.code()));
        if let Finding::MethodBelowPolicy { method, .. } | Finding::MethodUnknown { method, .. } =
            finding
        {
            reported.push(method);
        }
    });
    for set in [exchange.offered(), exchange.requested(), exchange.selected()] {
        for method in set.iter() {
            let good = method.rating().rating >= Rating::Conditional;
            assert_eq!(reported.contains(&method), !good);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut single = Exchange::new();
    assert_eq!(single.observe_eapol(data), parse_eapol(data));
    assert_eq!(single.observe_eap(data), parse_eap(data));
    check(&single);

    let mut sequence = Exchange::new();
    let mut rest = data;
    while let Some((length, tail)) = rest.split_first() {
        let (packet, tail) = tail.split_at(tail.len().min(usize::from(*length)));
        let _ = sequence.observe_eap(packet);
        rest = tail;
    }
    check(&sequence);
});
