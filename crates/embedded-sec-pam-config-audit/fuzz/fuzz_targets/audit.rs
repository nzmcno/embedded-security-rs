#![no_main]

//! Audits three texts under several policies and checks places, counts and severities.

use embedded_sec_pam_config_audit::{audit, File, Policy, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], &[u8], &[u8])| {
    let texts = [input.0, input.1, input.2];
    let files = [
        File::new("/etc/pam.d/a", texts[0]),
        File::new("/etc/pam.d/b", texts[1]),
        File::new("/etc/pam.conf", texts[2]),
    ];
    let policies = [
        Policy::new(),
        Policy::new().with_all_files(),
        Policy::new().with_version(Version::new(1, 7, 4)),
    ];
    for policy in policies {
        // Once with the directory, once with `pam.conf` alone.
        for first in [0, 2] {
            let findings = audit::<256>(&files[first..], &policy);
            for finding in findings.iter() {
                assert!(finding.to_string().contains(finding.kind.code()));
                assert!(finding.count > 0);
                for place in [finding.place, finding.service].into_iter().flatten() {
                    let lines = texts[first + place.file]
                        .split(|byte| *byte == b'\n')
                        .count();
                    assert!((1..=lines).contains(&(place.line as usize)));
                }
            }
            let few = audit::<1>(&files[first..], &policy);
            assert_eq!(few.highest_severity(), findings.highest_severity());
        }
    }
});
