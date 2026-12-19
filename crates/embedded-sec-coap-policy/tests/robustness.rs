//! "Never panics" property tests and option encoding round trips.

mod common;

use common::{message, opt, CON};
use embedded_sec_coap_policy::{
    assess_message, parse_message, parse_options, validate_message, CoapMonitor, CoapPolicy,
    Findings, MessageContext,
};
use proptest::prelude::*;

fn exercise(bytes: &[u8]) {
    let mut policy = CoapPolicy::new().with_required_oscore(true).with_expected_uri_host("h");
    policy.max_transfer_size = Some(1_000);
    if let Ok(msg) = parse_message(bytes) {
        // Invariant: options of a parsed message iterate without errors.
        assert!(msg.options().all(|o| o.is_ok()));
        let mut f: Findings<8> = Findings::new();
        validate_message(&msg, &mut f);
        assess_message(&msg, &MessageContext::new(true), &policy, &mut f);
        assert!(f.len() <= 8);
    }
    let _ = parse_options(bytes).count();
    let mut monitor = CoapMonitor::new();
    let mut f: Findings<4> = Findings::new();
    let _ = monitor.inspect(bytes, &MessageContext::default(), &policy, &mut f);
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        exercise(&bytes);
    }

    #[test]
    fn valid_header_with_random_tail_never_panics(
        first in 0x40u8..=0x7F,
        code in any::<u8>(),
        tail in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let mut bytes = vec![first, code, 0x00, 0x01];
        bytes.extend_from_slice(&tail);
        exercise(&bytes);
    }

    #[test]
    fn option_encoding_round_trip(
        numbers in proptest::collection::vec(0u16..=2_000, 0..12),
        len in 0usize..300,
    ) {
        let mut numbers = numbers;
        numbers.sort_unstable();
        let options: Vec<_> = numbers.iter().map(|&n| opt(n, &vec![0x61; len])).collect();
        let bytes = message(CON, 0x02, 1, &[], &options, b"p");
        let msg = parse_message(&bytes).unwrap();
        let decoded: Vec<(u16, usize)> =
            msg.options().map(|o| o.map(|o| (o.number, o.value.len())).unwrap()).collect();
        let expected: Vec<(u16, usize)> = numbers.iter().map(|&n| (n, len)).collect();
        prop_assert_eq!(decoded, expected);
        prop_assert_eq!(msg.payload, Some(&b"p"[..]));
    }
}

#[test]
fn every_prefix_of_a_valid_message_is_handled() {
    let bytes = message(
        CON,
        0x01,
        0x1234,
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[opt(3, b"h"), opt(6, &[]), opt(11, b"x"), opt(23, &[0x16]), opt(300, &[1; 20])],
        b"payload",
    );
    for cut in 0..=bytes.len() {
        exercise(&bytes[..cut]);
    }
}
