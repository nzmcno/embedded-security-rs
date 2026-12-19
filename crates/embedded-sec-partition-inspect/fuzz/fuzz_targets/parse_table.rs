#![no_main]

use embedded_sec_partition_inspect::{inspect, parse_table, InspectPolicy, MAX_ENTRIES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(table) = parse_table(data) else {
        return;
    };
    assert!(table.len() <= MAX_ENTRIES);
    assert_eq!(table.entries().count(), table.len());
    let md5 = table.verify_md5();
    let policy = InspectPolicy::new().with_flash_size(16 * 1024 * 1024);
    let _ = inspect(&table, &policy, md5, |_| {});
});
