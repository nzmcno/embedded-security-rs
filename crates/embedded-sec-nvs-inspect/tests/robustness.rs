//! Property tests: arbitrary and mutated input never panics and respects bounds.

mod common;

use common::*;
use embedded_sec_nvs_inspect::{
    assess, assess_key_partition, parse_partition, summarize, AuditPolicy, EntryRecord,
    FindingList, ItemRef, ENTRY_COUNT, PAGE_SIZE,
};
use proptest::prelude::*;

fn exercise(bytes: &[u8], scratch_len: usize) {
    let _ = assess_key_partition(bytes);
    let Ok(p) = parse_partition(bytes) else {
        return;
    };
    let pages = p.page_count();
    for page in p.pages() {
        let _ = page.header();
        let n = page.entries().count();
        assert!(n <= ENTRY_COUNT);
        for r in page.entries() {
            if let EntryRecord::Item(item) = r {
                assert!(usize::from(item.location().entry) < ENTRY_COUNT);
                assert!(item.entries_used() >= 1);
            }
        }
    }
    let summary = summarize::<8>(&p, 64);
    assert!(summary.namespaces().count() <= 8);
    let mut scratch = vec![ItemRef::EMPTY; scratch_len];
    let mut list = FindingList::<16>::new();
    let mut delivered: u32 = 0;
    let report = assess(&p, &AuditPolicy::new(), &mut scratch, |f| {
        delivered += 1;
        list.push(f);
    });
    assert_eq!(report.findings, delivered);
    assert_eq!(list.len() + list.dropped(), delivered as usize);
    assert!(report.recorded_items as usize <= scratch_len);
    let max_entries = (pages.min(64) * ENTRY_COUNT) as u32;
    assert!(report.items + report.unverified_entries <= max_entries);
    assert_eq!(report.highest_severity.is_some(), delivered > 0);
    if list.dropped() == 0 {
        assert_eq!(list.highest_severity(), report.highest_severity);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..(2 * PAGE_SIZE + 2))) {
        exercise(&bytes, 32);
    }

    #[test]
    fn mutated_clean_partition_never_panics(
        flips in proptest::collection::vec((0usize..(2 * PAGE_SIZE), any::<u8>()), 0..64),
        scratch_len in 0usize..12,
    ) {
        let mut bytes = clean_partition();
        for (at, v) in flips {
            bytes[at] = v;
        }
        exercise(&bytes, scratch_len);
    }

    #[test]
    fn random_headers_with_valid_crc_never_panic(
        state in any::<u32>(),
        seq in any::<u32>(),
        version in any::<u8>(),
        body in proptest::collection::vec(any::<u8>(), PAGE_SIZE - 32),
    ) {
        let mut b = PageBuilder::new(state, seq, version);
        b.bytes[32..].copy_from_slice(&body);
        exercise(&concat(&[b.finish(), erased_page()]), 64);
    }
}
