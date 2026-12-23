//! Property tests: arbitrary and mutated input never panics and respects bounds.

mod common;

use common::*;
use embedded_sec_nvs_inspect::{
    assess, assess_key_partition, parse_partition, summarize, AuditPolicy, EntryRecord,
    Finding, FindingList, ItemRef, ENTRY_COUNT, PAGE_SIZE,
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
    assert!(report.items + report.unverified_entries + report.withheld_entries <= max_entries);
    assert_eq!(summary.withheld_entries(), report.withheld_entries); // both cap at 64 pages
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

    #[test]
    fn claimed_entries_are_never_decoded(ty in any::<u8>(), span in any::<u8>(), size in any::<u16>()) {
        // Entry 0: namespace. Entry 1: CRC-valid header with arbitrary type, span and size.
        // Entries 2..=60: payload that passes the item CRC. The rest is erased.
        let mut p = PageBuilder::active();
        p.namespace("app", 1);
        p.put_header(1, 1, ty, span, 0xFF, b"hdr", var_data(size));
        for entry in 2..=60 {
            p.put_raw(entry, &secret_entry());
        }
        let bytes = concat(&[p.finish(), erased_page()]);
        // Entries claimed by the header, computed independently of the crate.
        let mut claimed = usize::from(span).max(1);
        if matches!(ty, T_STR | T_BLOB_V1 | T_BLOB_DATA) {
            claimed = claimed.max(usize::from(size).div_ceil(32) + 1);
        }
        let first_free = (1 + claimed).min(61);
        // Exactly the payload entries past the claim are decoded.
        let expected: Vec<u8> = (0..=60u8)
            .filter(|&e| e < 2 || usize::from(e) >= first_free)
            .collect();
        prop_assert_eq!(item_entries(&bytes), expected);
        // An inconsistent header reports every withheld entry; a consistent one owns them.
        let partition = parse_partition(&bytes).unwrap();
        let page = partition.page(0).unwrap();
        let consistent = page.entries().any(|r| {
            matches!(r, EntryRecord::Item(i) if i.location().entry == 1 && i.is_consistent())
        });
        let (findings, report) = run(&bytes);
        let withheld = if consistent { 0 } else { first_free - 2 };
        prop_assert_eq!(report.withheld_entries as usize, withheld);
        let reported: usize = findings
            .iter()
            .map(|f| match f {
                Finding::EntriesWithheld { withheld, .. } => usize::from(*withheld),
                _ => 0,
            })
            .sum();
        prop_assert_eq!(reported, withheld);
    }
}
