#![no_main]

//! Audits two texts under several policies and checks places, counts and severities.

use embedded_sec_dnsmasq_config_audit::{audit, FindingKind, Policy, Version};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&[u8], &[u8])| {
    let files = [input.0, input.1];
    let open = Policy::new(&["wan0", "ppp*", "192.0.2.1"], &["br-lan"]);
    let policies = [
        open,
        open.with_version(Version::new(2, 90)).with_firewall(),
        Policy::new(&[], &[]).with_all_files(),
    ];
    for policy in policies {
        let findings = audit::<256>(&files, &policy);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            assert!(finding.count > 0);
            for place in [finding.place, finding.related].into_iter().flatten() {
                let lines = files[place.file].split(|byte| *byte == b'\n').count();
                assert!((1..=lines).contains(&(place.line as usize)));
            }
        }
        if findings.dropped() == 0 && !findings.iter().any(|f| f.kind == FindingKind::Utf16) {
            let has_nul = files.iter().any(|text| text.contains(&0));
            assert_eq!(findings.contains(FindingKind::NulByte), Some(has_nul));
        }

        let few = audit::<1>(&files, &policy);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
