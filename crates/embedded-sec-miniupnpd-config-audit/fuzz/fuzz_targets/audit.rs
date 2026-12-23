#![no_main]

//! Audits a text with several setups and checks lines, counts and severities.

use embedded_sec_miniupnpd_config_audit::{
    audit, FindingKind, Firewall, Network, Setup, Version,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let home: Vec<Network> = [([192, 168, 1, 0], 24), ([10, 0, 0, 0], 8)]
        .into_iter()
        .filter_map(|(address, prefix)| Network::new(address, prefix))
        .collect();
    let setups = [
        Setup::unknown(),
        Setup::unknown()
            .with_version(Version::new(2, 3, 14))
            .with_firewall(Firewall::Netfilter)
            .with_home_networks(&home),
        Setup::unknown()
            .with_version(Version::new(1, 8, 0))
            .with_firewall(Firewall::Pf),
    ];
    let lines = text.split(|byte| *byte == b'\n').count();
    for setup in &setups {
        let findings = audit::<256>(text, setup);
        for finding in findings.iter() {
            assert!(finding.to_string().contains(finding.kind.code()));
            assert!(finding.count > 0);
            for line in [finding.line, finding.related].into_iter().flatten() {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        // A zero byte hides the rest of its line.
        if text.contains(&0) && findings.contains(FindingKind::Utf16) == Some(false) {
            assert_ne!(
                findings.contains(FindingKind::MisleadingCharacter),
                Some(false)
            );
        }

        let few = audit::<1>(text, setup);
        assert_eq!(
            few.len() + few.dropped(),
            findings.len() + findings.dropped()
        );
        assert_eq!(few.highest_severity(), findings.highest_severity());
    }
});
