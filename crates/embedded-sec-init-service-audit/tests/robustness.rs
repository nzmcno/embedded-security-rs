//! No text of the files in any output, and no panic on any input.

mod common;

use common::{command, visited};
use embedded_sec_init_service_audit::{
    audit_init_files, FileInput, ImagePurpose, InitFile, InitFiles, MAX_LINES,
};
use proptest::prelude::*;

/// Occurs in no message of the crate.
const SECRET: &str = "zqz";

const INITTAB: &str = "# comment\n\
    ::sysinit:/etc/init.d/rcS\n\
    tty1::askfirst:-/bin/sh -c 'env A=b getty -l /bin/sh tty1'\n\
    ::once:start-stop-daemon -S -x /usr/sbin/telnetd -- -l /bin/login\n";

const INETD: &str = "telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n\
    192.0.2.1:ftp stream tcp nowait root /usr/sbin/tcpd ftpd\n\
    \t-w /srv\n\
    echo dgram udp wait root internal\n";

/// The secret behind every position of a text, one text for each.
fn with_secret(text: &str) -> impl Iterator<Item = String> + '_ {
    (0..=text.len()).map(move |at| {
        let (before, after) = text.split_at(at);
        format!("{before}{SECRET}{after}")
    })
}

#[test]
fn no_text_of_the_files_is_printed() {
    let check = |inittab: &str, inetd: &str| {
        let files = InitFiles::new(
            FileInput::Supplied(inittab.as_bytes()),
            FileInput::Supplied(inetd.as_bytes()),
        );
        assert!(!format!("{files:?}").contains(SECRET));
        let report = audit_init_files::<64>(&files, ImagePurpose::Release);
        assert!(!format!("{report:?}").contains(SECRET));
        for finding in report.iter() {
            assert!(!format!("{finding} {finding:?}").contains(SECRET));
        }
    };
    for inittab in with_secret(INITTAB) {
        check(&inittab, INETD);
    }
    for inetd in with_secret(INETD) {
        check(INITTAB, &inetd);
    }
}

#[test]
fn arguments_do_not_change_the_findings() {
    assert_eq!(
        command("/opt/x --password zqz"),
        command("/opt/x --password other")
    );
}

fn check_invariants(inittab: &[u8], inetd: &[u8]) -> Result<(), TestCaseError> {
    let files = InitFiles::new(FileInput::Supplied(inittab), FileInput::Supplied(inetd));
    let all = visited(&files, ImagePurpose::Release);
    for finding in &all {
        let bytes = match finding.file {
            InitFile::Inittab => inittab,
            InitFile::InetdConf => inetd,
        };
        if let Some(line) = finding.line {
            let line_count = bytes.split(|&byte| byte == b'\n').count();
            prop_assert!(line >= 1 && line as usize <= line_count.min(MAX_LINES));
        }
        prop_assert!(finding.to_string().contains("ISA-"));
    }

    let report = audit_init_files::<4>(&files, ImagePurpose::Release);
    prop_assert_eq!(report.len() + report.dropped(), all.len());
    prop_assert!(report.iter().eq(all.iter().take(4)));
    prop_assert_eq!(
        report.highest_severity(),
        all.iter().map(|finding| finding.severity).max()
    );

    // The purpose changes severities, but not what is found.
    let development = visited(&files, ImagePurpose::Development);
    prop_assert_eq!(development.len(), all.len());
    for (one, other) in development.iter().zip(&all) {
        prop_assert_eq!((one.kind, one.line), (other.kind, other.line));
        prop_assert!(one.severity <= other.severity);
    }
    Ok(())
}

/// Text made of words and characters that have a meaning.
fn init_text() -> impl Strategy<Value = String> {
    let parts = vec![
        "::once:", "::askfirst:", "\n", "\n ", " ", " ", " ", "'", "\"", "\\", ";", "&", "|", "(",
        "`", "$", "#", "<", ">", "-", "--", "/", ":", "=", "\0", "\r", "sh", "-c", "/bin/sh",
        "busybox", "env", "getty", "-l", "telnetd", "telnet", "stream", "tcp", "nowait", "root",
        "internal", "eval", "start-stop-daemon", "-x", "-a", "tcpsvd", "/tmp/x", "on", "x",
    ];
    prop::collection::vec(prop::sample::select(parts), 0..80).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn arbitrary_bytes(
        inittab in prop::collection::vec(any::<u8>(), 0..400),
        inetd in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        check_invariants(&inittab, &inetd)?;
    }

    #[test]
    fn arbitrary_text(inittab in init_text(), inetd in init_text()) {
        check_invariants(inittab.as_bytes(), inetd.as_bytes())?;
    }

    /// A shell is found behind any chain of programs that start another one.
    #[test]
    fn wrapped_shell_is_found(
        wrappers in prop::collection::vec(
            prop::sample::select(vec![
                "exec ", "env A=b ", "/usr/bin/env -i ", "nice -n 5 ", "setsid ", "busybox ",
                "nohup ", "timeout 5 ", "A=b ", "chroot /mnt ", "runuser -u a -- ", "sudo -u a ",
                "su-exec a ", "setpriv --nnp ", "unshare -n ", "nsenter -t 1 -m ",
                "flock /run/x ", "prlimit -n5 ", "ip netns exec a ",
            ]),
            0..6,
        ),
    ) {
        let found = command(&format!("{}/bin/sh -i", wrappers.concat()));
        prop_assert_eq!(found, ["high CONSOLE-SHELL 1"]);
    }
}
