#![no_main]

use embedded_sec_otadata_inspect::{
    assess, inspect, BootContext, BootTarget, OtaData, RollbackConfig, SelectEntry, ENTRY_SIZE,
};
use libfuzzer_sys::fuzz_target;

// Input: 3 context bytes, then entry 0, then entry 1 (missing bytes read as erased). This
// reaches the interesting code without the fuzzer having to produce 8 KiB inputs; the full
// partition parser gets the raw input as well.
fuzz_target!(|input: &[u8]| {
    let _ = inspect(input, &BootContext::new());

    let Some((&[count, factory, rollback], rest)) = input.split_first_chunk::<3>() else {
        return;
    };
    let mut raw = [0xFF; 2 * ENTRY_SIZE];
    for (to, from) in raw.iter_mut().zip(rest) {
        *to = *from;
    }
    let (first, second) = raw.split_at(ENTRY_SIZE);
    let (Ok(first), Ok(second)) = (SelectEntry::parse(first), SelectEntry::parse(second)) else {
        return;
    };

    let ctx = BootContext::new()
        .with_ota_app_count(count)
        .with_factory(factory & 1 == 1)
        .with_rollback(match rollback % 3 {
            0 => RollbackConfig::Unknown,
            1 => RollbackConfig::Disabled,
            _ => RollbackConfig::Enabled,
        });
    let data = OtaData::from_entries(first, second);
    let report = assess(&data, &ctx);
    assert_eq!(report.findings.dropped(), 0);
    if let BootTarget::Ota { entry, slot, .. } = report.prediction.target {
        assert!(data.entry(entry).is_valid());
        assert!(slot.is_some_and(|slot| slot < count));
    }
});
