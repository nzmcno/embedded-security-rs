#![no_main]

use embedded_sec_nvs_inspect::{
    assess, assess_key_partition, parse_partition, summarize, AuditPolicy, EntryRecord, ItemRef,
    ENTRY_COUNT,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = assess_key_partition(data);
    let Ok(partition) = parse_partition(data) else {
        return;
    };
    for page in partition.pages().take(8) {
        let mut n = 0usize;
        for record in page.entries() {
            n += 1;
            if let EntryRecord::Item(item) = record {
                assert!(usize::from(item.location().entry) < ENTRY_COUNT);
            }
        }
        assert!(n <= ENTRY_COUNT);
    }
    let _ = summarize::<8>(&partition, 8);
    let mut scratch = [ItemRef::EMPTY; 128];
    let mut count: u32 = 0;
    let policy = AuditPolicy::new().with_max_pages(8);
    let report = assess(&partition, &policy, &mut scratch, |_| count += 1);
    assert_eq!(report.findings, count);
    assert!(report.recorded_items as usize <= scratch.len());
});
