//! Properties that hold for every text.

use embedded_sec_udev_rules_audit::{
    audit, audit_files, DeviceKind, FindingKind, Findings, RulesFile, Severity,
};
use proptest::prelude::*;

static CONDITIONS: [&str; 14] = [
    "KERNEL==\"sd*\"",
    "KERNEL!=\"tty[0-9]\"",
    "KERNEL==\"[!a-f]?*|x\"",
    "SUBSYSTEM==\"usb\"",
    "SUBSYSTEM!=\"block|input\"",
    "SUBSYSTEMS==\"usb\"",
    "ACTION==\"add\"",
    "ACTION==\"remove\"",
    "ACTION!=\"remove\"",
    "ATTRS{idVendor}==\"1209\"",
    "ENV{ID_FS_USAGE}==\"?*\"",
    "PROGRAM==\"/bin/own %k\"",
    "KERNEL=\"mem\"",
    "SYSFS{x}==\"y\"",
];

static EFFECTS: [&str; 16] = [
    "MODE=\"0666\"",
    "MODE=\"0600\"",
    "MODE:=\"0644\"",
    "GROUP=\"users\"",
    "OWNER=\"nobody\"",
    "SYMLINK+=\"own-$attr{serial}\"",
    "RUN+=\"/bin/sh -c 'mount /dev/%k; x $env{ID_FS_LABEL}'\"",
    "RUN+=\"/usr/bin/env A=b nice -n 3 /tmp/x\"",
    "RUN{builtin}+=\"kmod load\"",
    "ENV{A}=e\"\\x41\\q\"",
    "OPTIONS+=\"static_node=mem\"",
    "GOTO=\"a\"",
    "GOTO=\"b\"",
    "LABEL=\"a\"",
    "LABEL=\"b\"",
    "broken",
];

fn rule() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(prop::sample::select(&CONDITIONS[..]), 0..3),
        prop::collection::vec(prop::sample::select(&EFFECTS[..]), 0..3),
        prop::sample::select(vec!["\n", "\r\n", "\\\n", "\n# x\n", "\n\n"]),
    )
        .prop_map(|(conditions, effects, end)| {
            let parts: Vec<&str> = conditions.into_iter().chain(effects).collect();
            parts.join(", ") + end
        })
}

fn text() -> impl Strategy<Value = String> {
    prop::collection::vec(rule(), 0..16).prop_map(|rules| rules.concat())
}

/// Whether a rule opens memory to every user.
fn is_memory_open<const N: usize>(findings: &Findings<N>) -> bool {
    findings.contains(FindingKind::WritableByAll(DeviceKind::Memory)) == Some(true)
}

proptest! {
    #[test]
    fn any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        check(&bytes);
    }

    #[test]
    fn likely_rules(text in text()) {
        check(text.as_bytes());
    }

    #[test]
    fn an_open_mode_is_found_behind_any_text(text in text()) {
        // The empty line ends a rule that goes on. The labels end all jumps.
        let text = format!(
            "{text}\n\nLABEL=\"a\"\nLABEL=\"b\"\nKERNEL==\"mem\", MODE=\"0666\"\n"
        );
        let findings: Findings<512> = audit(text.as_bytes());
        prop_assert_eq!(findings.dropped(), 0);
        prop_assert!(is_memory_open(&findings));
        prop_assert_eq!(findings.highest_severity(), Some(Severity::High));
    }

    #[test]
    fn spelling_does_not_matter(
        blanks in prop::sample::select(vec!["", " ", "\t", "  \t"]),
        commas in prop::sample::select(vec![",", " ", ", ", " , ,"]),
        pattern in prop::sample::select(vec![
            "mem", "m*", "?em", "[m]em", "[a-z]em", "x|mem", "[!x]em", "*em",
        ]),
    ) {
        let text = format!(
            "{blanks}MODE{blanks}={blanks}\"0666\"{commas}KERNEL{blanks}=={blanks}\"{pattern}\""
        );
        let findings: Findings<16> = audit(text.as_bytes());
        prop_assert!(is_memory_open(&findings));
    }

    #[test]
    fn files_in_any_order(first in text(), second in text()) {
        let one = RulesFile::new("/etc/udev/rules.d/10-a.rules", first.as_bytes());
        let two = RulesFile::new("/usr/lib/udev/rules.d/20-b.rules", second.as_bytes());
        let forward: Findings<512> = audit_files(&[one, two]);
        let backward: Findings<512> = audit_files(&[two, one]);
        prop_assert_eq!(forward.len(), backward.len());
        for (a, b) in forward.iter().zip(backward.iter()) {
            prop_assert_eq!(a.kind, b.kind);
            prop_assert_eq!(a.place.line, b.place.line);
            prop_assert_ne!(a.place.file, b.place.file);
        }
    }
}

fn check(text: &[u8]) {
    let all: Findings<1024> = audit(text);
    let last = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        assert_eq!(finding.place.file, None);
        for place in [Some(finding.place), finding.related].into_iter().flatten() {
            if let Some(line) = place.line {
                assert!((1..=last).contains(&(line as usize)));
            }
        }
        if let Some(related) = finding.related {
            // Equal if only a NUL byte or carriage return divides them.
            assert!(related.line <= finding.place.line);
        }
        assert_eq!(all.contains(finding.kind), Some(true));
    }
    let two: Findings<2> = audit(text);
    let count = all.len() + all.dropped();
    assert_eq!(two.len() + two.dropped(), count);
    assert_eq!(two.highest_severity(), all.highest_severity());
    assert!(two.iter().eq(all.iter().take(2)));
}
