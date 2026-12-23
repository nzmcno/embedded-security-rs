//! No text of the files in any output, and no panic on any input.

mod common;

use common::{command, command_from, visited};
use embedded_sec_systemd_unit_audit::{
    audit_unit, Activation, ImagePurpose, Severity, Unit, UnitKind, MAX_LINES,
};
use proptest::prelude::*;

/// Occurs in no message of the crate.
const SECRET: &str = "zqz";

const SERVICE: &str = "[Unit]\n\
    ConditionPathExists=/dev/x\n\
    [Service]\n\
    User=daemon\n\
    Environment=\"A_PASSWORD=x1\" PATH=/tmp\n\
    ExecStartPre=-/bin/sh -c 'env A=b getty -l /bin/sh tty1'\n\
    ExecStart=@/bin/busybox telnetd \\\n\
    # comment\n\
    -l /bin/login\n\
    SystemCallFilter=~@mount\n";

const SOCKET: &str = "[Socket]\n\
    ListenStream=192.0.2.1:23\n\
    ListenStream=/run/x\n\
    SocketMode=0600\n\
    BindIPv6Only=both\n\
    Accept=yes\n";

/// The secret behind every position of a text, one text for each.
fn with_secret(text: &str) -> impl Iterator<Item = String> + '_ {
    (0..=text.len()).map(move |at| {
        let (before, after) = text.split_at(at);
        format!("{before}{SECRET}{after}")
    })
}

#[test]
fn no_text_of_the_files_is_printed() {
    for (kind, text) in [(UnitKind::Service, SERVICE), (UnitKind::Socket, SOCKET)] {
        for changed in with_secret(text) {
            let files = [text.as_bytes(), changed.as_bytes()];
            let unit = Unit::new(kind, &files, Activation::Started);
            assert!(!format!("{unit:?}").contains(SECRET));
            let report = audit_unit::<64>(&unit, ImagePurpose::Release);
            assert!(!format!("{report:?}").contains(SECRET));
            for finding in report.iter() {
                assert!(!format!("{finding} {finding:?}").contains(SECRET));
            }
        }
    }
}

#[test]
fn arguments_do_not_change_the_findings() {
    assert_eq!(
        command("/opt/x --password zqz"),
        command("/opt/x --password other")
    );
}

fn check_invariants(kind: UnitKind, files: &[&[u8]]) -> Result<(), TestCaseError> {
    let unit = Unit::new(kind, files, Activation::Started);
    let (all, protections) = visited(&unit, ImagePurpose::Release);
    for finding in &all {
        if let Some(line) = finding.line {
            let bytes = finding.file.and_then(|file| files.get(file));
            let line_count = bytes.map_or(0, |bytes| bytes.split(|&b| b == b'\n').count());
            prop_assert!(line >= 1 && line as usize <= line_count.min(MAX_LINES));
        }
        prop_assert!(finding.to_string().contains("SUA-"));
    }

    let report = audit_unit::<4>(&unit, ImagePurpose::Release);
    prop_assert_eq!(report.len() + report.dropped(), all.len());
    prop_assert!(report.iter().eq(all.iter().take(4)));
    prop_assert_eq!(
        report.highest_severity(),
        all.iter().map(|finding| finding.severity).max()
    );
    prop_assert_eq!(report.protections(), &protections);

    // The purpose changes severities, but not what is found.
    let (development, _) = visited(&unit, ImagePurpose::Development);
    prop_assert_eq!(development.len(), all.len());
    for (one, other) in development.iter().zip(&all) {
        prop_assert_eq!((one.kind, one.line), (other.kind, other.line));
        prop_assert!(one.severity <= other.severity);
    }

    // The same holds for units that nothing starts.
    let unit = Unit::new(kind, files, Activation::NotStarted);
    let (not_started, _) = visited(&unit, ImagePurpose::Release);
    prop_assert_eq!(not_started.len(), all.len());
    for (one, other) in not_started.iter().zip(&all) {
        prop_assert_eq!((one.kind, one.line), (other.kind, other.line));
        prop_assert!(one.severity == other.severity || one.severity == Severity::Low);
    }
    Ok(())
}

/// Text made of words and characters that have a meaning.
fn unit_text() -> impl Strategy<Value = String> {
    let parts = vec![
        "[Service]\n", "[Socket]\n", "[Unit]\n", "\n", "\n", "\n", " ", " ", "\\\n", "\\", "'",
        "\"", ";", " ; ", "|", "@", "-", "+", "!", "#", "%", "%%", "$", "~", ":", "=", "\0", "\r",
        "ExecStart=", "ExecStop=", "ExecStart=\n", "StandardInput=", "tty", "socket",
        "Environment=", "User=", "root", "PrivateTmp=", "yes", "no", "SystemCallFilter=",
        "CapabilityBoundingSet=", "DynamicUser=yes\n", "ListenStream=", "ListenStream=\n",
        "SocketMode=", "0600", "23", "[::]:", "127.0.0.1:", "/tmp/x", "/bin/sh", " -c ", "busybox ",
        "env ", "agetty ", "telnetd", "PASSWORD=", "://", "x",
    ];
    prop::collection::vec(prop::sample::select(parts), 0..80).prop_map(|parts| parts.concat())
}

fn unit_kind() -> impl Strategy<Value = UnitKind> {
    prop::sample::select(vec![UnitKind::Service, UnitKind::Socket])
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        kind in unit_kind(),
        main in prop::collection::vec(any::<u8>(), 0..400),
        drop_in in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        check_invariants(kind, &[&main, &drop_in])?;
    }

    #[test]
    fn arbitrary_text(kind in unit_kind(), main in unit_text(), drop_in in unit_text()) {
        check_invariants(kind, &[main.as_bytes(), drop_in.as_bytes()])?;
    }

    /// A shell is found behind any chain of programs that start another one.
    #[test]
    fn wrapped_shell_is_found(
        wrappers in prop::collection::vec(
            prop::sample::select(vec![
                "exec ", "env A=b ", "/usr/bin/env -i ", "nice -n 5 ", "setsid ", "busybox ",
                "nohup ", "timeout 5 ", "'env' \\\n", "chroot /mnt ", "runuser -u a -- ",
                "sudo -u a ", "su-exec a ", "setpriv --nnp ", "unshare -n ", "nsenter -t 1 -m ",
                "flock /run/x ", "prlimit -n5 ", "ip netns exec a ",
            ]),
            0..6,
        ),
    ) {
        let found = command_from("tty", &format!("{}/bin/sh -i", wrappers.concat()));
        prop_assert_eq!(found, ["high CONSOLE-SHELL"]);
    }
}
