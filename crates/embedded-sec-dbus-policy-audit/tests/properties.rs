//! Properties over arbitrary input.

mod common;

use common::{main_with, rules};
use embedded_sec_dbus_policy_audit::{
    audit_files, audit_text, Bus, ConfigFile, FindingKind, Findings, Severity,
};
use proptest::prelude::*;
use std::collections::BTreeSet;

/// Compares the results for several capacities.
fn check(texts: &[&[u8]], bus: Bus) {
    let files: Vec<ConfigFile<'_>> = texts
        .iter()
        .map(|text| ConfigFile::new("/etc/system.d/a.conf", text))
        .collect();
    let all: Findings<1024> = audit_files(&files, bus);
    for finding in all.iter() {
        for place in [finding.place, finding.related].into_iter().flatten() {
            let text = texts.get(place.file).expect("a file that was supplied");
            let lines = text.split(|byte| *byte == b'\n').count();
            if let Some(line) = place.line {
                assert!((1..=lines).contains(&(line as usize)));
            }
        }
        assert!(finding.count >= 1);
        assert!(finding.kind.code().starts_with("DBP-"));
        if let Some(item) = finding.kind.item() {
            assert!(finding.kind.to_string().starts_with(item.name()));
        }
    }
    let few: Findings<2> = audit_files(&files, bus);
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fn any_bus() -> impl Strategy<Value = Bus> {
    prop::sample::select(vec![Bus::System, Bus::Session])
}

/// Pieces that often make a valid text.
fn piece() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "own", "own_prefix", "user", "group", "context", "at_console", "send_interface",
        "send_member", "send_path", "send_destination", "send_destination_prefix", "send_type",
        "send_broadcast", "send_requested_reply", "receive_sender", "receive_type", "eavesdrop",
        "max_fds", "name", "other",
    ]);
    let value = prop::sample::select(vec![
        "*", "", "default", "mandatory", "true", "false", "root", "a", "com.example",
        "com.example.Updater", "/", "signal", "method_call", "&#42;", "&x;", "auth_timeout", "5",
    ]);
    let sign = prop::sample::select(vec![
        "<policy", "<allow", "<deny", "<limit", "<listen", "<include", "<other", ">", "/>",
        "</policy>", "</allow>", "</limit>", "</listen>", "</include>", "</busconfig>", "\n",
        "<!-- x -->", "<!--", "<![CDATA[x]]>", "tcp:host=x", "unix:path=/tmp/x", "<?x?>", "&", "x",
    ]);
    prop_oneof![
        4 => (name, value).prop_map(|(name, value)| format!(" {name}=\"{value}\"")),
        4 => sign.prop_map(String::from),
        1 => any::<String>(),
    ]
}

/// Whole rules with one to three attributes.
fn rule() -> impl Strategy<Value = String> {
    let attribute = prop::sample::select(vec![
        "own='*'", "own='com.example.A'", "own_prefix='com'", "send_destination='*'",
        "send_destination='com.example.A'", "send_interface='com.example.B'", "send_path='/'",
        "send_member='C'", "send_type='signal'", "receive_sender='com.example.A'",
        "eavesdrop='true'", "user='*'", "log='true'",
    ]);
    let element = prop::sample::select(vec!["allow", "deny"]);
    (element, prop::collection::btree_set(attribute, 1..4)).prop_map(|(element, attributes)| {
        // The same attribute twice would be an error in XML.
        let mut names = BTreeSet::new();
        let attributes: Vec<&str> = attributes
            .into_iter()
            .filter(|attribute| names.insert(attribute.split('=').next()))
            .collect();
        format!("<{element} {}/>\n", attributes.join(" "))
    })
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        first in prop::collection::vec(any::<u8>(), 0..600),
        second in prop::collection::vec(any::<u8>(), 0..100),
        bus in any_bus(),
    ) {
        check(&[&first, &second], bus);
    }

    #[test]
    fn arbitrary_pieces_never_panic(
        pieces in prop::collection::vec(piece(), 0..80),
        bus in any_bus(),
    ) {
        let text = format!("<busconfig>{}", pieces.concat());
        check(&[text.as_bytes(), text.as_bytes()], bus);
    }

    /// The end of a file never hides what stands before it.
    #[test]
    fn a_cut_file_has_a_finding(end in 1usize..60) {
        let text = rules("context='default'", "");
        let cut = text.trim_end().len().saturating_sub(end);
        let findings: Findings<16> = audit_text(&text.as_bytes()[..cut], Bus::System);
        prop_assert!(findings.contains(FindingKind::Syntax));
    }

    /// Whatever other rules there are, this one is seen.
    #[test]
    fn a_rule_for_everything_is_never_overlooked(
        before in prop::collection::vec(rule(), 0..40),
        after in prop::collection::vec(rule(), 0..40),
    ) {
        let policy = format!(
            "<policy context='default'>{}<allow own='*'/><allow send_destination='*'/>{}</policy>",
            before.concat(),
            after.concat()
        );
        let text = main_with(&policy);
        let findings: Findings<512> = audit_text(text.as_bytes(), Bus::System);
        prop_assert!(findings.contains(FindingKind::OwnAny));
        prop_assert!(findings.contains(FindingKind::SendAnywhere));
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }

    /// The names of services influence nothing but whether they are equal.
    #[test]
    fn output_does_not_depend_on_names(name in "[A-Z][a-z]{1,20}") {
        let with = |name: &str| {
            let text = rules(
                "context='default'",
                &format!(
                    "<deny own='com.example.{name}'/>\n<allow own='com.example.{name}'/>\n\
                     <allow send_destination='com.example.{name}'/>"
                ),
            );
            let findings: Findings<16> = audit_text(text.as_bytes(), Bus::System);
            findings
        };
        prop_assert_eq!(with(&name), with("Updater"));
    }
}
