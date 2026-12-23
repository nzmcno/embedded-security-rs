//! Lines and fields of both files.

mod common;

use common::{inetd, inetd_for, inittab, inittab_for, visited};
use embedded_sec_init_service_audit::{
    audit_init_files, FileInput, ImagePurpose, InitFile, InitFiles, Severity, MAX_FILE_LEN,
    MAX_LINES, MAX_LINE_LEN,
};

const USUAL: &str = "# comment\n\
    ::sysinit:/etc/init.d/rcS\n\
    \n\
    ttyS0::respawn:/sbin/getty -L ttyS0 115200 vt100\n\
    ::shutdown:/bin/umount -a -r\n\
    ::ctrlaltdel:/sbin/reboot\n";

const NOTHING: [&str; 0] = [];

#[test]
fn usual_inittab_has_only_notes() {
    assert_eq!(inittab(USUAL), ["info SCRIPT 2", "info CONSOLE-LOGIN 4"]);
}

#[test]
fn missing_files() {
    use ImagePurpose::{Development, Release};
    assert_eq!(inittab_for(Release, FileInput::Absent), ["high DEFAULTS -"]);
    assert_eq!(inittab_for(Development, FileInput::Absent), ["info DEFAULTS -"]);
    assert_eq!(
        inittab_for(Development, FileInput::NotSupplied),
        ["high NOT-SUPPLIED -"]
    );
    assert_eq!(inetd_for(FileInput::Absent), ["info ABSENT -"]);
    assert_eq!(inetd_for(FileInput::NotSupplied), ["medium NOT-SUPPLIED -"]);
    assert_eq!(inittab(""), ["medium NO-ENTRIES -"]);
    assert_eq!(inittab("\n # x\n"), ["medium NO-ENTRIES -"]);
    assert_eq!(inetd(""), NOTHING);
}

#[test]
fn purpose_changes_only_the_console() {
    let text = "tty1::askfirst:-/bin/sh\n::respawn:/usr/sbin/telnetd -F\n";
    assert_eq!(inittab(text), ["high CONSOLE-SHELL 1", "high CLEAR-TEXT 2"]);
    assert_eq!(
        inittab_for(
            ImagePurpose::Development,
            FileInput::Supplied(text.as_bytes())
        ),
        ["info CONSOLE-SHELL 1", "high CLEAR-TEXT 2"]
    );
}

#[test]
fn inittab_fields() {
    assert_eq!(inittab("::respawn\n"), ["medium FIELDS 1"]);
    assert_eq!(
        inittab(":::/opt/x\n"),
        ["medium ACTION-MISSING 1", "info PROGRAM 1"]
    );
    for action in ["Respawn", " respawn", "respwan"] {
        assert_eq!(
            inittab(&format!("::{action}:/bin/sh\n")),
            ["medium ACTION-UNKNOWN 1", "high CONSOLE-SHELL 1"]
        );
    }
    for process in ["", " ", "-"] {
        assert_eq!(
            inittab(&format!("::once:{process}\n")),
            ["medium PROCESS-MISSING 1"]
        );
    }
    assert_eq!(
        inittab("a:3:once:/opt/x\nb:3:once:/opt/x\n"),
        ["low RUNLEVELS 1", "info PROGRAM 1", "info PROGRAM 2"]
    );
    // Every entry counts, also for a terminal that occurred before.
    assert_eq!(
        inittab("tty1::once:/bin/sh\ntty1::once:/bin/login\n"),
        ["high CONSOLE-SHELL 1", "info CONSOLE-LOGIN 2"]
    );
}

#[test]
fn other_forms_of_inittab() {
    assert_eq!(
        inittab(
            "si::sysinit:/etc/init.d/rcS\n\
             id:3:initdefault:\n\
             1:2345:Respawn:/sbin/getty tty1\n\
             2:3:off:/bin/sh\n\
             3:3:bootwait:/bin/sh\n"
        ),
        [
            "info SCRIPT 1",
            "medium SYSV 2",
            "info CONSOLE-LOGIN 3",
            "high CONSOLE-SHELL 5"
        ]
    );
    assert_eq!(
        inittab("::askconsole:/usr/libexec/login.sh\n::respawnlate:/bin/sh\n"),
        ["medium PROCD 1", "info SCRIPT 1", "high CONSOLE-SHELL 2"]
    );
}

#[test]
fn unusual_lines_of_inittab() {
    assert_eq!(
        inittab("::once:/opt/x\\\n"),
        ["medium CONTINUED 1", "info PROGRAM 1"]
    );
    assert_eq!(
        inittab("::once:/opt/x\r\n::once:/bin/sh\r\n"),
        ["medium CR 1", "info PROGRAM 1", "high CONSOLE-SHELL 2"]
    );
    assert_eq!(
        inittab("::once:/bin/sh\0x\n"),
        ["high NUL 1", "high CONSOLE-SHELL 1"]
    );
    assert_eq!(inittab("  ::once:/bin/sh"), ["high CONSOLE-SHELL 1"]);
}

#[test]
fn limits() {
    let line = |len: usize| format!("::once:/{}", "a".repeat(len - "::once:/".len()));
    assert_eq!(inittab(&line(MAX_LINE_LEN)), ["info PROGRAM 1"]);
    assert_eq!(inittab(&line(MAX_LINE_LEN + 1)), ["high LONG-LINE 1"]);
    assert_eq!(inittab(&"#\n".repeat(MAX_LINES)), ["medium NO-ENTRIES -"]);
    assert_eq!(inittab(&"#\n".repeat(MAX_LINES + 1)), ["high TOO-LARGE -"]);
    assert_eq!(inittab(&"#".repeat(MAX_FILE_LEN)), ["medium NO-ENTRIES -"]);
    assert_eq!(inittab(&"#".repeat(MAX_FILE_LEN + 1)), ["high TOO-LARGE -"]);

    let half = "a".repeat(MAX_LINE_LEN / 2);
    assert_eq!(
        inetd(&format!("telnet {half}\n {half}\n")),
        ["medium CONTINUED 2", "high LONG-LINE 1"]
    );
}

#[test]
fn clear_text_services_by_name() {
    for (name, severity) in [
        ("telnet", "high"),
        ("ftp", "medium"),
        ("finger", "low"),
        ("shell", "high"),
        ("login", "high"),
        ("exec", "high"),
        ("23", "high"),
        ("0023", "high"),
        ("TELNET", "high"),
        ("192.0.2.1:telnet", "high"),
        ("[::1]:telnet", "high"),
        ("192.0.2.1: telnet", "high"),
        ("tcpmux/telnet", "high"),
        ("tcpmux/+23", "high"),
        ("\"telnet\"", "high"),
    ] {
        assert_eq!(
            inetd(&format!("{name} stream tcp nowait nobody /opt/x x\n")),
            [format!("{severity} CLEAR-TEXT 1"), "info PROGRAM 1".to_owned()],
            "{name}"
        );
    }
    assert_eq!(
        inetd("tftp dgram udp wait nobody /opt/x x\n"),
        ["medium CLEAR-TEXT 1", "info PROGRAM 1"]
    );
    // Port 514 over UDP is not rsh.
    assert_eq!(
        inetd("514 dgram udp wait nobody /opt/x x\n"),
        ["info PROGRAM 1"]
    );
}

#[test]
fn a_service_is_reported_once() {
    assert_eq!(
        inetd("telnet stream tcp6 nowait root /usr/sbin/telnetd telnetd\n"),
        ["high CLEAR-TEXT 1", "medium ROOT 1"]
    );
    assert_eq!(
        inetd("ftp stream tcp nowait nobody /usr/sbin/telnetd telnetd -l /bin/sh\n"),
        ["medium CLEAR-TEXT 1", "high CLEAR-TEXT 1", "high NET-SHELL 1"]
    );
    // The next entry starts anew.
    assert_eq!(
        inetd(
            "telnet stream tcp nowait nobody /opt/x x\n\
             99 stream tcp nowait nobody /usr/sbin/telnetd telnetd\n"
        ),
        ["high CLEAR-TEXT 1", "info PROGRAM 1", "high CLEAR-TEXT 2"]
    );
}

#[test]
fn internal_services() {
    assert_eq!(
        inetd("echo dgram udp wait root internal\n"),
        ["medium SMALL-SERVICE 1"]
    );
    assert_eq!(
        inetd("chargen stream tcp46 nowait root internal\n"),
        ["low SMALL-SERVICE 1"]
    );
    assert_eq!(
        inetd("tcpmux stream tcp nowait root internal\n"),
        ["low INTERNAL 1"]
    );
    // The BSD programs compare the letter case and would start a program.
    assert_eq!(
        inetd("99 stream tcp nowait nobody Internal x\n"),
        ["info PROGRAM 1"]
    );
}

#[test]
fn inetd_fields() {
    for user in ["root", "root.wheel", "root:root", "0"] {
        assert_eq!(
            inetd(&format!("99 stream tcp nowait {user} /opt/x x\n")),
            ["medium ROOT 1", "info PROGRAM 1"]
        );
    }
    for fields in ["stream tcp5 nowait", "strem tcp nowait", "stream tcp now"] {
        assert_eq!(
            inetd(&format!("99 {fields} nobody /opt/x x\n")),
            ["medium FIELD-VALUE 1", "info PROGRAM 1"]
        );
    }
    for fields in ["stream,9 tcp,sndbuf=9k nowait:9", "stream rpc/tcp nowait/9/9"] {
        assert_eq!(
            inetd(&format!("99 {fields} nobody /opt/x x\n")),
            ["info PROGRAM 1"]
        );
    }
    for text in ["telnet stream tcp\n", "telnet\n"] {
        assert_eq!(inetd(text), ["medium FIELDS 1", "high CLEAR-TEXT 1"]);
    }
}

#[test]
fn other_lines_of_inetd() {
    assert_eq!(inetd("192.0.2.1:\n"), ["info ADDRESS-LINE 1"]);
    assert_eq!(inetd(".include /opt/x\n"), ["medium DIRECTIVE 1"]);
    assert_eq!(
        inetd("telnet on protocol = tcp;\n"),
        ["high KEY-VALUE 1", "high CLEAR-TEXT 1"]
    );
    assert_eq!(inetd("telnet off\n"), ["high KEY-VALUE 1"]);
    assert_eq!(inetd("telnet off#x\n"), ["high KEY-VALUE 1"]);
    assert_eq!(inetd("x on#x\n"), ["high KEY-VALUE 1"]);
    assert_eq!(
        inetd("#telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n"),
        NOTHING
    );
    assert_eq!(
        inetd(" # x\n"),
        ["medium FIELDS 1", "medium FIELD-VALUE 1"],
        "behind a blank it is no comment"
    );
}

#[test]
fn indented_lines_of_inetd() {
    assert_eq!(
        inetd("telnet stream tcp nowait nobody\n\t/bin/sh sh\n"),
        ["medium CONTINUED 2", "high CLEAR-TEXT 1", "high NET-SHELL 1"]
    );
    assert_eq!(
        inetd(
            "99 stream tcp nowait nobody /opt/x x\n \
             telnet stream tcp nowait nobody /opt/x x\n"
        ),
        [
            "medium CONTINUED 2",
            "high CLEAR-TEXT 2",
            "info PROGRAM 2",
            "info PROGRAM 1"
        ]
    );
    assert_eq!(
        inetd("#x\n telnet stream tcp nowait nobody /opt/x x\n"),
        ["high CLEAR-TEXT 2", "info PROGRAM 2"]
    );
}

#[test]
fn report_counts_what_it_drops() {
    let files = InitFiles::new(
        FileInput::Supplied(USUAL.as_bytes()),
        FileInput::Supplied(b"telnet stream tcp nowait root /usr/sbin/telnetd telnetd\n"),
    );
    let all = visited(&files, ImagePurpose::Release);
    assert_eq!(all.len(), 4);
    assert_eq!(all.last().map(|last| last.file), Some(InitFile::InetdConf));

    let report = audit_init_files::<1>(&files, ImagePurpose::Release);
    assert_eq!((report.len(), report.dropped()), (1, 3));
    assert_eq!(report.highest_severity(), Some(Severity::High));
}
