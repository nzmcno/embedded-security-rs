//! Property tests: never panic on arbitrary input; encode/decode round trips.

mod common;

use common::*;
use embedded_sec_snmp_metadata::ber::{decode_i64, decode_u64, read_tlv};
use embedded_sec_snmp_metadata::{assess, Limits, Message, Oid, ParseOptions, Policy, Tally};
use proptest::prelude::*;

const DEFAULTS: &[&[u8]] = &[b"public", b"private"];

fn options() -> ParseOptions<'static> {
    ParseOptions::new(Limits::DEFAULT).with_known_default_communities(DEFAULTS)
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let findings = assess(&bytes, &options(), &Policy::DEFAULT);
        prop_assert!(findings.len() <= embedded_sec_snmp_metadata::MAX_FINDINGS);
        let mut tally = Tally::new();
        let parsed = Message::parse(&bytes, &options());
        tally.observe_result(&parsed);
        if let Ok(message) = parsed {
            if let Some(pdu) = message.pdu() {
                let mut seen = 0usize;
                for binding in pdu.varbinds() {
                    let binding = binding.expect("validated at parse time");
                    let mut text = [0u8; 2048];
                    let _ = binding.name().write_dotted(&mut text);
                    seen += 1;
                }
                prop_assert_eq!(seen, pdu.varbinds().len());
            }
        }
    }

    #[test]
    fn mutated_valid_message_never_panics(
        index in 0usize..40,
        value in any::<u8>(),
    ) {
        let mut bytes = v2c_get(b"public");
        if let Some(slot) = bytes.get_mut(index) {
            *slot = value;
        }
        let _ = assess(&bytes, &options(), &Policy::DEFAULT);
    }

    #[test]
    fn read_tlv_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok((tlv, rest)) = read_tlv(&bytes) {
            prop_assert_eq!(tlv.header_len() + tlv.content().len() + rest.len(), bytes.len());
        }
    }

    #[test]
    fn integer_round_trip(value in any::<i64>()) {
        prop_assert_eq!(decode_i64(&encode_i64(value)), Ok(value));
    }

    #[test]
    fn unsigned_round_trip(value in any::<u64>()) {
        prop_assert_eq!(decode_u64(&encode_u64(value)), Ok(value));
    }

    #[test]
    fn oid_round_trip(
        first in 0u32..=2,
        second_small in 0u32..40,
        second_large in 0u32..100_000,
        rest in proptest::collection::vec(any::<u32>(), 0..20),
    ) {
        let second = if first < 2 { second_small } else { second_large };
        let mut arcs = vec![first, second];
        arcs.extend_from_slice(&rest);
        let content = encode_oid(&arcs);
        let oid = Oid::from_ber_content(&content, 128).unwrap();
        prop_assert!(oid.eq_arcs(&arcs));
        prop_assert_eq!(oid.arc_count(), arcs.len());

        let expected = arcs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let mut text = [0u8; 256];
        let n = oid.write_dotted(&mut text).unwrap();
        prop_assert_eq!(&text[..n], expected.as_bytes());
        prop_assert_eq!(oid.to_string(), expected);
    }
}
