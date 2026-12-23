#![no_main]

use embedded_sec_uboot_env_audit::{
    audit_image, audit_text, crc32, inspect_image, Context, Layout, Report, MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

fn check(report: &Report<'_>) {
    assert!(report.findings().len() <= MAX_FINDINGS);
    assert!(report.findings().dropped() == 0 || report.is_incomplete());
}

fuzz_target!(|data: &[u8]| {
    let context = Context::new();
    check(&audit_text(data, &context));

    // As it is: mostly rejected by the CRC.
    if let Ok(image) = inspect_image(data, None, &Layout::new()) {
        check(&audit_image(&image, &context));
    }

    // With a CRC that fits, so that the content is reached.
    let mut block = crc32(data).to_le_bytes().to_vec();
    block.extend_from_slice(data);
    let layout = Layout::new()
        .with_size(block.len())
        .with_redundant(false);
    if let Ok(image) = inspect_image(&block, None, &layout) {
        check(&audit_image(&image, &context));
    }
});
