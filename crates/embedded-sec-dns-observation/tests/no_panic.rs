//! Property tests: arbitrary input never panics and reader invariants hold.

use embedded_sec_dns_observation::{analyze, Entry, Limits, Message, Name, Policy, MAX_NAME_WIRE_LEN};
use proptest::prelude::*;

proptest! {
    #[test]
    fn analyze_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let r = analyze::<8>(&bytes, &Policy::default());
        prop_assert!(r.len() <= 8);
    }

    #[test]
    fn analyze_never_panics_with_dns_like_header(
        counts in proptest::array::uniform4(0u16..4),
        body in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let mut m = vec![0x12, 0x34, 0x81, 0x80];
        for c in counts {
            m.extend_from_slice(&c.to_be_bytes());
        }
        m.extend_from_slice(&body);
        let _ = analyze::<4>(&m, &Policy::default());
    }

    #[test]
    fn decoded_names_respect_bounds(
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
        offset in 0usize..300,
    ) {
        if let Ok((name, end)) = Name::parse_at(&bytes, offset, 16) {
            prop_assert!(name.wire_len() <= MAX_NAME_WIRE_LEN);
            prop_assert!(end <= bytes.len());
            prop_assert!(end > offset);
            prop_assert_eq!(name.labels().count(), name.label_count());
            let mut buf = [0u8; 1020];
            prop_assert!(name.write_text(&mut buf).is_ok());
        }
    }

    #[test]
    fn rdata_decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 12..600)) {
        if let Ok(msg) = Message::parse(&bytes, Limits::default()) {
            for entry in msg.entries().flatten() {
                if let Entry::Record { record, .. } = entry {
                    let _ = record.data();
                    let _ = record.edns();
                }
            }
        }
    }
}
