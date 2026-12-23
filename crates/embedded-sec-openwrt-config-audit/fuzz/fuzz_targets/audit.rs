#![no_main]

use embedded_sec_openwrt_config_audit::{audit, ConfigFile, Policy};
use libfuzzer_sys::fuzz_target;

// The first byte selects the file, the rest is its text.
fuzz_target!(|data: &[u8]| {
    let Some((selector, text)) = data.split_first() else {
        return;
    };
    let file = match selector % 6 {
        0 => ConfigFile::Wireless,
        1 => ConfigFile::Firewall,
        2 => ConfigFile::Dropbear,
        3 => ConfigFile::Uhttpd,
        4 => ConfigFile::Dhcp,
        _ => ConfigFile::Rpcd,
    };
    let findings = audit::<8, 64>(file, Some(text), &Policy::new());
    let lines = text.split(|byte| *byte == b'\n').count();
    for finding in findings.iter() {
        assert!(finding.count > 0);
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!(line >= 1 && usize::try_from(line).is_ok_and(|line| line <= lines));
        }
    }
    // Every text without a statement has a finding.
    if text.iter().all(u8::is_ascii_whitespace) {
        assert!(!findings.is_empty());
    }
});
