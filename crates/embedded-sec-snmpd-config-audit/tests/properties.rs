//! Properties that hold for every text.

mod common;

use common::found;
use embedded_sec_snmpd_config_audit::{audit, FindingKind, Findings, Input, Severity};
use proptest::prelude::*;

/// Words that lead deep into the crate. `%` is replaced by a name.
static WORDS: [&str; 47] = [
    "rocommunity", "rwcommunity6", "authcommunity", "com2sec", "group", "access", "setaccess",
    "authaccess", "rouser", "rwuser", "authgroup", "view", "createUser", "usmUser",
    "agentaddress", "master", "agentXSocket", "trapsink", "trapsess", "proxy", "[snmp]",
    "[snmpd]", "disableSNMPv3", "%", "%x", "default", "192.0.2.0/24", "!::1", "any", "v2c",
    "usm", "noauth", "priv", "exact", "read,write", "included", "excluded", ".1", ".1.3.6.1.2",
    "ff:a0", "-V", "-s", "\"", "#", "none", "comm1", "viewComm1",
];

prop_compose! {
    fn lines()(lines in prop::collection::vec(
        prop::collection::vec(prop::sample::select(&WORDS[..]), 1..9),
        0..12,
    )) -> String {
        lines.iter().map(|words| words.join(" ") + "\n").collect()
    }
}

fn input() -> impl Strategy<Value = Input> {
    prop_oneof![Just(Input::Config), Just(Input::Persistent)]
}

proptest! {
    #[test]
    fn any_bytes(text in prop::collection::vec(any::<u8>(), 0..400), input in input()) {
        check(&text, input);
    }

    #[test]
    fn likely_lines(text in lines(), input in input()) {
        check(text.as_bytes(), input);
    }

    #[test]
    fn names_do_not_matter(text in lines()) {
        let with = |name: &str| {
            let findings: Findings<512> = audit(text.replace('%', name).as_bytes(), Input::Config);
            found(&findings)
        };
        prop_assert_eq!(with("zulu1"), with("omega"));
    }

    #[test]
    fn open_write_access_is_always_reported(text in lines()) {
        let text = format!("rwcommunity zulu\n{text}");
        let findings: Findings<512> = audit(text.as_bytes(), Input::Config);
        prop_assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::CommunityWrite
                && finding.severity == Severity::High
                && finding.line == Some(1)
        }));
    }
}

fn check(text: &[u8], input: Input) {
    let all: Findings<512> = audit(text, input);
    let last = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=last).contains(&(line as usize)));
        }
        assert!(finding.count >= 1);
        assert_ne!(finding.line, finding.related.or(Some(0)));
        assert_eq!(all.contains(finding.kind), Some(true));
    }
    let two: Findings<2> = audit(text, input);
    let none: Findings<0> = audit(text, input);
    let count = all.len() + all.dropped();
    assert_eq!(two.len() + two.dropped(), count);
    assert_eq!((none.len(), none.dropped()), (0, count));
    assert_eq!(two.highest_severity(), all.highest_severity());
    assert_eq!(none.highest_severity(), all.highest_severity());
    assert!(two.iter().eq(all.iter().take(2)));
}
