#![no_main]

//! Audits a text as settings of both versions. The first line is password, identity and
//! address. Every other line is `name=value`, `component.variable=value`,
//! `component#instance.variable=value`, or `slot;profile;address` for a connection profile.

use embedded_sec_ocpp_config_audit::{
    audit_both, ConnectionProfile, Findings, Key, Place, Setup, Variable,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or_default();
    let setup = Setup::new()
        .with_identity(first)
        .with_authorization_key(first)
        .with_basic_auth_password(first)
        .with_central_system(first);

    let (mut keys, mut variables, mut profiles) = (Vec::new(), Vec::new(), Vec::new());
    for line in lines {
        let mut parts = line.splitn(3, ';');
        if let (Some(slot), Some(level), Some(address)) = (parts.next(), parts.next(), parts.next())
        {
            let number = |text: &str| text.parse::<i32>().unwrap_or(-1);
            profiles.push(ConnectionProfile::new(number(slot), address, number(level)));
            continue;
        }
        let (name, value) = match line.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (line, None),
        };
        match name.split_once('.') {
            Some((component, variable)) => {
                let (component, instance) = match component.split_once('#') {
                    Some((component, instance)) => (component, Some(instance)),
                    None => (component, None),
                };
                let mut entry = Variable::new(component, variable, value);
                if let Some(instance) = instance {
                    entry = entry.with_component_instance(instance);
                }
                variables.push(entry);
            }
            None => keys.push(Key::new(name, value, false)),
        }
    }

    let all: Findings<256> = audit_both(&keys, &variables, &profiles, &setup);
    // There is always something: at least the facts that nobody stated.
    assert!(!all.is_empty());
    for finding in all.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        for place in [Some(finding.place), finding.related].into_iter().flatten() {
            let exists = match place {
                Place::Key(index) => index < keys.len(),
                Place::Variable(index) => index < variables.len(),
                Place::Profile(index) => index < profiles.len(),
                _ => true,
            };
            assert!(exists);
        }
    }
    let few: Findings<1> = audit_both(&keys, &variables, &profiles, &setup);
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
});
