//! Properties that hold for every input.

use embedded_sec_pam_config_audit::{audit, File, FindingKind, Policy, Severity, Version};
use proptest::prelude::*;

const PATHS: [&str; 3] = ["/etc/pam.d/a", "/etc/pam.d/b", "/etc/pam.conf"];

fn files(texts: &[Vec<u8>; 3]) -> [File<'_>; 3] {
    [0, 1, 2].map(|index| File::new(PATHS[index], &texts[index]))
}

fn assert_consistent(texts: &[Vec<u8>; 3], policy: &Policy) {
    let files = files(texts);
    let findings = audit::<512>(&files, policy);
    let mut highest: Option<Severity> = None;
    for finding in findings.iter() {
        assert!(finding.count > 0);
        assert!(finding.to_string().contains(finding.kind.code()));
        highest = highest.max(Some(finding.severity));
        for place in [finding.place, finding.service].into_iter().flatten() {
            let lines = texts[place.file].split(|byte| *byte == b'\n').count();
            assert!((1..=lines).contains(&(place.line as usize)));
        }
    }
    if findings.dropped() == 0 {
        assert_eq!(findings.highest_severity(), highest);
    }
    // A small capacity loses no severity.
    let few = audit::<1>(&files, policy);
    assert_eq!(few.highest_severity(), findings.highest_severity());
    assert!(few.len() <= 1);
}

fn word(words: &'static [&'static str]) -> impl Strategy<Value = &'static str> {
    proptest::sample::select(words)
}

const TYPES: &[&str] = &["auth", "auth", "account", "-auth", "session", "autth"];
const CONTROLS: &[&str] = &[
    "required",
    "requisite",
    "sufficient",
    "optional",
    "[success=1 default=ignore]",
    "[success=ok default=2]",
    "[default=reset]",
    "[default=done]",
    "[success=done ignore=reset default=die]",
    "[success=200 default=ok]",
    "wrong",
];
const MODULES: &[&str] = &[
    "pam_unix.so",
    "pam_permit.so",
    "pam_deny.so",
    "pam_env.so",
    "pam_rootok.so",
    "pam_vendor.so",
    "pam_faillock.so preauth",
    "pam_faillock.so authfail",
    "pam_wheel.so trust",
    "pam_sss.so ignore_unknown_user",
    "pam_unix",
];

/// Lines of all kinds, also with includes of the two texts by each other.
fn lines() -> impl Strategy<Value = Vec<u8>> {
    let line = prop_oneof![
        8 => (word(TYPES), word(CONTROLS), word(MODULES))
            .prop_map(|(kind, control, module)| format!("{kind} {control} {module}\n")),
        2 => (
            word(TYPES),
            word(&["include", "substack"]),
            word(&["a", "b", "c", "/etc/pam.d/b"])
        )
            .prop_map(|(kind, control, file)| format!("{kind} {control} {file}\n")),
        1 => word(&["@include b\n", "\\\n", "# a\n", "\n", "auth \\\n\n", "auth"])
            .prop_map(String::from),
    ];
    proptest::collection::vec(line, 0..20).prop_map(|lines| lines.concat().into_bytes())
}

fn policies() -> [Policy; 3] {
    [
        Policy::new(),
        Policy::new().with_all_files(),
        Policy::new()
            .with_version(Version::new(1, 7, 4))
            .with_all_files(),
    ]
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        first in proptest::collection::vec(any::<u8>(), 0..300),
        second in proptest::collection::vec(any::<u8>(), 0..100),
        third in proptest::collection::vec(any::<u8>(), 0..100),
    ) {
        let texts = [first, second, third];
        for policy in policies() {
            assert_consistent(&texts, &policy);
        }
    }

    #[test]
    fn arbitrary_lines(first in lines(), second in lines(), third in lines()) {
        let texts = [first, second, third];
        for policy in policies() {
            assert_consistent(&texts, &policy);
        }
    }

    /// Whatever stands after it: a first line that lets everybody in is found.
    #[test]
    fn open_from_the_first_line(rest in lines()) {
        let mut text = b"auth sufficient pam_permit.so\n".to_vec();
        // An open end refuses the whole service.
        text.extend(rest);
        text.extend(b"\n\n");
        let files = [File::new("/etc/pam.d/a", &text)];
        let findings = audit::<512>(&files, &Policy::new());
        prop_assert_eq!(findings.contains(FindingKind::StackOpen), Some(true));
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }

    /// Checks with the simple control words and a refusal at the end are never open.
    #[test]
    fn only_checks_and_refusals_are_not_open(
        controls in proptest::collection::vec(
            word(&["required", "requisite", "sufficient"]),
            1..10,
        ),
    ) {
        let mut text = String::new();
        for control in &controls {
            text += &format!("auth {control} pam_unix.so\n");
        }
        text += "auth required pam_deny.so\n";
        let files = [File::new("/etc/pam.d/a", text.as_bytes())];
        let findings = audit::<64>(&files, &Policy::new());
        for kind in [
            FindingKind::StackOpen,
            FindingKind::StackError,
            FindingKind::StackCondition,
        ] {
            prop_assert_eq!(findings.contains(kind), Some(false));
        }
        // Without `sufficient`, `pam_deny` refuses everybody.
        let is_closed = !controls.contains(&"sufficient");
        prop_assert_eq!(findings.contains(FindingKind::StackClosed), Some(is_closed));
    }
}
