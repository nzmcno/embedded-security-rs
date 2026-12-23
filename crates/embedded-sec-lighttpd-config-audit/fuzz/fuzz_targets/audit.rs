#![no_main]

//! Audits two texts under several policies and checks places, counts and severities.

use embedded_sec_lighttpd_config_audit::{audit, File, Policy, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], &[u8])| {
    let texts = [input.0, input.1];
    let files = [
        File::new("/a/main.conf", texts[0]),
        File::new("/a/b.conf", texts[1]),
    ];
    let open = Policy::new(&["192.0.2.1"], &["192.168.1.1"]);
    let policies = [
        open,
        open.with_version(Version::new(1, 4, 85)).with_firewall(),
        Policy::new(&[], &[]).with_all_files(),
    ];
    for policy in policies {
        let findings = audit::<256>(&files, &policy);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            assert!(finding.count > 0);
            for place in [finding.place, finding.related].into_iter().flatten() {
                let lines = texts[place.file]
                    .split(|byte| matches!(byte, b'\n' | b'\r'))
                    .count();
                assert!((1..=lines).contains(&(place.line as usize)));
            }
        }

        let few = audit::<1>(&files, &policy);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
