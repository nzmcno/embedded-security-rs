//! Property tests: arbitrary or mutated input never panics and invariants hold.

mod common;

use embedded_sec_partition_inspect::{
    inspect, parse_table, InspectPolicy, PartitionType, Subtype, MAX_ENTRIES,
};
use proptest::prelude::*;

fn exercise(bytes: &[u8]) {
    if let Ok(t) = parse_table(bytes) {
        assert!(t.len() <= MAX_ENTRIES);
        assert_eq!(t.entries().count(), t.len());
        let policy = InspectPolicy::new().with_flash_size(16 * common::MIB);
        let mut n = 0usize;
        let emitted = inspect(&t, &policy, t.unchecked_md5_status(), |_| n += 1);
        assert_eq!(emitted, n);
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..3200)) {
        exercise(&bytes);
    }

    #[test]
    fn arbitrary_entries_never_panic(
        raw in proptest::collection::vec(any::<[u8; 30]>(), 0..20),
    ) {
        // Valid magic, arbitrary remaining 30 bytes.
        let slots: Vec<[u8; 32]> = raw
            .iter()
            .map(|r| {
                let mut s = [0u8; 32];
                s[0] = 0xAA;
                s[1] = 0x50;
                s[2..].copy_from_slice(r);
                s
            })
            .collect();
        exercise(&common::table(&slots, true));
    }

    #[test]
    fn code_points_round_trip(t in any::<u8>(), s in any::<u8>()) {
        let ptype = PartitionType::from_raw(t);
        prop_assert_eq!(ptype.to_raw(), t);
        prop_assert_eq!(Subtype::from_raw(ptype, s).to_raw(), s);
    }
}
