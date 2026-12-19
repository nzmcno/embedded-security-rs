//! Property tests: arbitrary descriptors never panic and stay within bounds.

use embedded_sec_hid_descriptor_inspect::{inspect, items, Findings, Limits, Summary};
use proptest::prelude::*;

proptest! {
    #[test]
    fn tokenizer_progresses(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut last: Option<usize> = None;
        let mut count = 0usize;
        for item in items(&bytes) {
            count += 1;
            prop_assert!(count <= bytes.len());
            if let Ok(item) = item {
                if let Some(prev) = last {
                    prop_assert!(item.offset() > prev);
                }
                last = Some(item.offset());
            }
        }
    }

    #[test]
    fn inspect_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
        depth in 0u32..32,
        large in any::<u32>(),
    ) {
        let limits = Limits::new()
            .with_max_collection_depth(depth)
            .with_large_report_bits(large);
        let mut findings: Findings<8> = Findings::new();
        let summary: Summary<4, 2> = inspect(&bytes, &limits, &mut findings);
        prop_assert!(findings.len() <= 8);
        prop_assert!(summary.reports().len() <= 4);
        prop_assert!(summary.applications().len() <= 2);
        prop_assert!(summary.items() as usize <= bytes.len());
    }

    #[test]
    fn inspect_with_valid_prefix_never_panics(body in proptest::collection::vec(any::<u8>(), 0..256)) {
        // Start inside an application collection so main/global paths are hit.
        let mut bytes = vec![0x05, 0x01, 0x09, 0x06, 0xA1, 0x01];
        bytes.extend_from_slice(&body);
        let mut findings: Findings<32> = Findings::new();
        let summary: Summary<16, 8> = inspect(&bytes, &Limits::new(), &mut findings);
        prop_assert!(summary.max_depth() >= 1);
    }
}
