#![no_main]

//! Audits the input as two files, split at the first NUL byte, for both kinds of bus.

use embedded_sec_dbus_policy_audit::{audit_files, Bus, ConfigFile, FindingKind, Findings};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut parts = input.splitn(2, |byte| *byte == 0);
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    let files = [
        ConfigFile::new("/etc/dbus-1/system.conf", first),
        ConfigFile::new("/etc/dbus-1/system.d/a.conf", second),
    ];
    for bus in [Bus::System, Bus::Session] {
        let all: Findings<256> = audit_files(&files, bus);
        if all.dropped() == 0 {
            if second.contains(&0) {
                assert!(all.contains(FindingKind::Encoding));
            }
            if first.is_empty() || second.is_empty() {
                assert!(all.contains(FindingKind::Syntax));
            }
        }
        for finding in all.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            for place in [finding.place, finding.related].into_iter().flatten() {
                let text = if place.file == 0 { first } else { second };
                let lines = text.split(|byte| *byte == b'\n').count();
                if let Some(line) = place.line {
                    assert!((1..=lines).contains(&(line as usize)));
                }
            }
        }
        let few: Findings<1> = audit_files(&files, bus);
        assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
        assert_eq!(few.highest_severity(), all.highest_severity());
    }
});
