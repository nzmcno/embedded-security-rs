//! Fuzz target: parsing, listing and assessment never panic, the list of
//! findings is never full, and a missing signature is always reported.
#![no_main]

use embedded_sec_suit_manifest_inspect::{
    assess, parse, AssessPolicy, Finding, Section, MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let envelope = match parse(data) {
        Ok(envelope) => envelope,
        Err(error) => {
            assert!(error.offset() <= data.len());
            return;
        }
    };
    let findings = assess(&envelope, &AssessPolicy::new());
    assert!(findings.len() < MAX_FINDINGS);

    let unsigned = envelope.authentication().map_or(true, |a| a.block_count() == 0);
    let reported = findings
        .iter()
        .any(|f| matches!(f, Finding::AuthMissing | Finding::AuthNoBlock));
    assert_eq!(unsigned, reported);

    for section in Section::ALL {
        for step in envelope.commands(section).into_iter().flatten() {
            assert!(step.offset() < data.len());
            if let Some(parameters) = step.parameters() {
                parameters.for_each(drop);
            }
        }
    }
    envelope.integrated().for_each(drop);
});
