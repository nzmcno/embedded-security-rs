//! Fuzz the rule text parser: no panics, error positions lie inside the input,
//! accepted rules survive a print/parse round trip, and analysis names only
//! existing rules.
#![no_main]

use embedded_sec_flow_acl::{Finding, RuleSet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let set = match RuleSet::<16>::parse(text) {
        Ok(set) => set,
        Err(error) => {
            let line = text.split('\n').nth(error.line - 1);
            assert!(line.is_some_and(|l| (1..=l.len()).contains(&error.column)));
            return;
        }
    };
    for rule in set.rules() {
        let again = RuleSet::<1>::parse(&rule.to_string());
        assert_eq!(again.as_ref().ok().and_then(|s| s.get(0)), Some(rule));
    }
    set.analyze(|finding| match finding {
        Finding::Shadowed { rule, by } => assert!(by < rule && rule < set.len()),
        Finding::Redundant { rule, by } => {
            assert!(by != rule && rule < set.len() && by < set.len());
        }
        _ => {}
    });
});
