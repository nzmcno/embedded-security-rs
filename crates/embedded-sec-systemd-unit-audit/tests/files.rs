//! Lines, sections, lists, drop-in files and limits.

mod common;

use common::{service, socket, visited, whole};
use embedded_sec_systemd_unit_audit::{
    Activation, FindingKind, ImagePurpose, Severity, Unit, UnitKind, MAX_FILES, MAX_FILE_LEN,
    MAX_LINES, MAX_LINE_LEN,
};

const TELNET: &str = "[Service]\nExecStart=/usr/sbin/telnetd\n";

#[test]
fn drop_in_adds_or_replaces_commands() {
    assert_eq!(service(&[TELNET]), ["high CLEAR-TEXT 0:2"]);
    assert_eq!(
        service(&[TELNET, "[Service]\nExecStart=/bin/true\n"]),
        ["high CLEAR-TEXT 0:2"]
    );
    assert_eq!(
        service(&[TELNET, "[Service]\nExecStart=\nExecStart=/bin/true\n"]),
        ["info RESET 1:2"]
    );
    // An empty value for another command changes nothing.
    assert_eq!(
        service(&[TELNET, "[Service]\nExecStartPre=\n"]),
        ["high CLEAR-TEXT 0:2"]
    );
}

#[test]
fn sections() {
    assert_eq!(
        service(&["ExecStart=/usr/sbin/telnetd\nA=b\n[Service]\n"]),
        ["medium NO-SECTION 0:1"]
    );
    assert_eq!(
        service(&["[service]\nExecStart=/usr/sbin/telnetd\n"]),
        ["medium SECTION 0:1"]
    );
    assert_eq!(
        socket(&["[Service]\nExecStartPre=/usr/sbin/telnetd\n"]),
        ["medium SECTION 0:1"]
    );
    assert_eq!(
        service(&["[X-Vendor]\nExecStart=/usr/sbin/telnetd\n[Install]\nWantedBy=a.target\n"]),
        [""; 0]
    );
    // A drop-in does not go on in the section of the file before.
    assert_eq!(
        service(&[TELNET, "ExecStart=\n"]),
        ["medium NO-SECTION 1:1", "high CLEAR-TEXT 0:2"]
    );
}

#[test]
fn settings_that_are_not_applied() {
    for text in [
        "[Service]\nnonewprivileges=yes\n",
        "[Service]\nexecstart=/bin/true\n",
        "[Unit]\nPrivateTmp=yes\n",
        "[Install]\nUser=daemon\n",
        "[Service]\nAccept=yes\n",
    ] {
        assert_eq!(service(&[text]), ["medium KEY 0:2"], "{text}");
    }
    // Unknown names are the task of `systemd-analyze verify`.
    assert_eq!(service(&["[Service]\nNoNewPriviliges=yes\n"]), [""; 0]);
}

#[test]
fn unusual_lines() {
    assert_eq!(
        service(&["[Service\n[]\n[Service]\nExecStart\n=x\n"]),
        [
            "medium LINE 0:1",
            "medium LINE 0:2",
            "medium LINE 0:4",
            "medium LINE 0:5"
        ]
    );
    assert_eq!(
        service(&["[Service]\r\nExecStart=/usr/sbin/telnetd\r\n"]),
        ["medium CR 0:1", "high CLEAR-TEXT 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nExecStart=/usr/sbin/telnetd\0x\n"]),
        ["high NUL 0:2", "medium LINE 0:2", "high CLEAR-TEXT 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nExecStart=/usr/sbin/telnetd \\ \n"]),
        ["medium LINE-UNCLEAR 0:2", "medium UNCLEAR 0:2", "high CLEAR-TEXT 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nEnvironment=\"A=b\n"]),
        ["medium VALUE 0:2"]
    );
}

#[test]
fn text_behind_unusual_line_ends_is_not_hidden() {
    for end in ["\r", "\0"] {
        assert_eq!(
            service(&[&format!("[Service]\n# a{end}ExecStart=/usr/sbin/telnetd\n")]),
            ["medium LINE-UNCLEAR 0:2", "high CLEAR-TEXT 0:2"]
        );
    }
    assert_eq!(
        service(&["[Service]\n\u{feff}ExecStart=/usr/sbin/telnetd\n"]),
        ["medium LINE-UNCLEAR 0:2", "high CLEAR-TEXT 0:2"]
    );
}

/// What systemd may not apply must not hide what an earlier line does.
#[test]
fn doubtful_lines_remove_nothing() {
    for (start, finding) in [
        ("[Service]\n[X\n", "medium LINE 1:2"),
        ("[Service]\n[Service] # a\n", "medium LINE 1:2"),
        ("[Service]\n#\r\r#\nA=\rB=\n", "medium LINE-UNCLEAR 1:3"),
    ] {
        let drop_in = format!("{start}ExecStart=\n");
        assert_eq!(
            service(&[TELNET, &drop_in]),
            [finding, "high CLEAR-TEXT 0:2"],
            "{start:?}"
        );
    }
    let console = "[Service]\nStandardInput=tty\nExecStart=/bin/sh\n";
    assert_eq!(
        service(&[console, "[Service]\n[X\nStandardInput=null\n"]),
        ["medium LINE 1:2", "high CONSOLE-SHELL 0:3"]
    );
    // A later file is not concerned.
    assert_eq!(
        service(&[TELNET, "[Service]\n[X\n", "[Service]\nExecStart=\n"]),
        ["medium LINE 1:2", "info RESET 2:2"]
    );
}

#[test]
fn text_that_is_not_utf_8() {
    let files: [&[u8]; 1] = [b"[Service]\nExecStart=/usr/sbin/telnetd \xFF\n"];
    let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
    let (all, _) = visited(&unit, ImagePurpose::Release);
    let kinds: Vec<_> = all.iter().map(|finding| finding.kind).collect();
    assert!(kinds.contains(&FindingKind::InvalidText));
    assert!(kinds
        .iter()
        .any(|kind| matches!(kind, FindingKind::ClearText(_))));
}

#[test]
fn section_that_is_not_utf_8_changes_nothing() {
    let files: [&[u8]; 1] = [b"[Service]\n[X-\xFF]\nExecStart=/usr/sbin/telnetd\n"];
    let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
    let (all, _) = visited(&unit, ImagePurpose::Release);
    assert!(all
        .iter()
        .any(|finding| matches!(finding.kind, FindingKind::ClearText(_))));
}

#[test]
fn line_numbers_behind_continued_lines() {
    let text = "[Service]\n# a\nExecStart=/bin/true \\\n  # b\n  c\n\nExecStop=/usr/sbin/telnetd\n";
    assert_eq!(
        service(&[text]),
        ["medium LINE-UNCLEAR 0:3", "high CLEAR-TEXT 0:7"]
    );
}

#[test]
fn whole_unit() {
    let kind = UnitKind::Service;
    assert_eq!(whole(kind, &[]), ["high NOT-SUPPLIED"]);
    assert_eq!(whole(kind, &["", TELNET]), ["info MASKED"]);
    assert_eq!(
        whole(kind, &["[Unit]\nConditionPathExists=/dev/x\n", TELNET]),
        ["info CONDITION", "info ROOT", "info NO-PROTECTION"]
    );
    assert_eq!(
        whole(kind, &["[Unit]\nConditionPathExists=\n", TELNET]),
        ["info ROOT", "info NO-PROTECTION"]
    );
}

#[test]
fn limits() {
    // One byte or line more than allowed is reported, and nothing else is read.
    let kind = UnitKind::Service;
    let fits = format!("{TELNET}#{}", "a".repeat(MAX_FILE_LEN - TELNET.len() - 1));
    assert_eq!(fits.len(), MAX_FILE_LEN);
    assert_eq!(service(&[&fits]), ["high CLEAR-TEXT 0:2"]);
    assert_eq!(whole(kind, &[&(fits + "a")]), ["high TOO-LARGE"]);

    let fits = format!("{TELNET}{}", "\n".repeat(MAX_LINES - 2));
    assert_eq!(service(&[&fits]), ["high CLEAR-TEXT 0:2"]);
    assert_eq!(whole(kind, &[&(fits + "\n")]), ["high TOO-LARGE"]);

    let start = "ExecStop=/usr/sbin/telnetd ";
    let fits = format!("{start}{}", "a".repeat(MAX_LINE_LEN - start.len()));
    assert_eq!(
        service(&[&format!("[Service]\n{fits}\n")]),
        ["high CLEAR-TEXT 0:2"]
    );
    assert_eq!(
        service(&[&format!("[Service]\n{fits}a\n")]),
        ["high LONG-LINE 0:2"]
    );

    let mut files = vec!["\n"; MAX_FILES - 1];
    files.push(TELNET);
    assert_eq!(service(&files), ["high CLEAR-TEXT 31:2"]);
    files.push("\n");
    assert_eq!(whole(kind, &files), ["high TOO-MANY-FILES"]);
}

#[test]
fn unread_text_is_not_hidden_by_activation() {
    let line = format!("[Service]\nX={}\n", "a".repeat(MAX_LINE_LEN));
    let files: [&[u8]; 1] = [line.as_bytes()];
    let unit = Unit::new(UnitKind::Service, &files, Activation::NotStarted);
    let (all, _) = visited(&unit, ImagePurpose::Release);
    assert!(all
        .iter()
        .any(|finding| finding.kind == FindingKind::LongLine
            && finding.severity == Severity::High));
}
