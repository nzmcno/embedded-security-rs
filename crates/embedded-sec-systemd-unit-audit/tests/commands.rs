//! Commands of services: prefixes, quotes, input, and what they start.

mod common;

use common::{command, command_from, findings, service, visited, whole};
use embedded_sec_systemd_unit_audit::{
    Activation, FindingKind, ImagePurpose, Severity, Unit, UnitKind,
};

#[test]
fn input_of_a_shell() {
    for input in ["tty", "tty-force", "tty-fail", "tty-graceful", "file:/dev/ttyS0"] {
        assert_eq!(command_from(input, "/bin/sh"), ["high CONSOLE-SHELL"]);
    }
    for input in ["socket", "fd", "fd:web"] {
        assert_eq!(command_from(input, "/bin/sh"), ["high NET-SHELL"]);
    }
    for input in ["", "null", "file:/dev/null"] {
        assert_eq!(command_from(input, "/bin/sh"), ["info NO-INPUT"]);
    }
    for input in ["data", "broker", "file:/dev/%i"] {
        assert_eq!(command_from(input, "/bin/sh"), ["medium UNCLEAR"]);
    }
    assert_eq!(command_from("file:/etc/x", "/bin/sh"), ["info SCRIPT"]);
    assert_eq!(
        command_from("file:/tmp/x", "/bin/sh"),
        ["high WRITABLE", "info SCRIPT"]
    );
    assert_eq!(
        command_from("TTY", "/bin/sh"),
        ["medium VALUE", "medium UNCLEAR"]
    );
    assert_eq!(command("/bin/sh"), ["info NO-INPUT"]);
}

#[test]
fn last_input_counts() {
    let text = "[Service]\nStandardInput=tty\nExecStart=/bin/sh\n";
    assert_eq!(service(&[text]), ["high CONSOLE-SHELL 0:3"]);
    assert_eq!(
        service(&[text, "[Service]\nStandardInput=null\n"]),
        ["info NO-INPUT 0:3"]
    );
    // An empty value is the default, which is the data if there is some.
    assert_eq!(
        service(&[text, "[Service]\nStandardInput=\nStandardInputText=x\n"]),
        ["medium UNCLEAR 0:3"]
    );
}

#[test]
fn prefixes() {
    let shell = |value: &str| command_from("tty", value);
    assert_eq!(shell("-/bin/sh"), ["info ERRORS", "high CONSOLE-SHELL"]);
    assert_eq!(shell("@/bin/sh -sh"), ["high CONSOLE-SHELL"]);
    assert_eq!(shell(":/bin/sh"), ["high CONSOLE-SHELL"]);
    assert_eq!(shell("|"), ["high CONSOLE-SHELL"]);
    assert_eq!(shell("@|"), ["high CONSOLE-SHELL"]);
    assert_eq!(
        shell(":-+@/bin/sh x"),
        ["info ERRORS", "low PREFIX", "high CONSOLE-SHELL"]
    );
    assert_eq!(command("|/bin/true a"), [""; 0]);
    assert_eq!(command("|/bin/true 'a;b'"), ["medium UNCLEAR"]);
    assert_eq!(command("+!/bin/true"), ["low PREFIX", "medium UNCLEAR"]);
    assert_eq!(command("-"), ["info ERRORS", "medium UNCLEAR"]);
    assert_eq!(command("@/bin/true"), ["medium UNCLEAR"]);
}

#[test]
fn prefixes_that_lift_restrictions() {
    for (value, user_only) in [("+/bin/true", false), ("!/bin/true", true), ("!!/bin/true", true)] {
        let text = format!("[Service]\nExecStart={value}\n");
        let found = findings(UnitKind::Service, &[&text]);
        assert!(found.iter().any(|finding| {
            finding.kind == FindingKind::PrefixLiftsLimits { user_only }
                && finding.severity == Severity::Low
        }));
    }
}

#[test]
fn name_of_the_program() {
    assert_eq!(
        command("@/bin/busybox telnetd -l /bin/sh"),
        ["high CLEAR-TEXT", "high NET-SHELL"]
    );
    assert_eq!(command("@/usr/sbin/tcpd in.ftpd"), ["medium CLEAR-TEXT"]);
    // The file could be a link to BusyBox.
    assert_eq!(
        command("@/usr/sbin/x telnetd"),
        ["medium UNCLEAR", "info PROGRAM"]
    );
    assert_eq!(command("@/usr/sbin/telnetd x"), ["high CLEAR-TEXT"]);
}

#[test]
fn quotes_escapes_and_continued_lines() {
    for value in [
        "'/bin/sh'",
        "\"/bin/sh\"",
        r"/bin/s\x68",
        r"\057bin/sh",
        "/usr/bin/env \\\n  /bin/sh",
        "/usr/bin/env \\\n# comment \\\n; other\n/bin/sh",
        "/usr/bin/env -i 'A=b c' /bin/sh",
    ] {
        assert_eq!(command_from("tty", value), ["high CONSOLE-SHELL"], "{value}");
    }
    assert_eq!(
        command_from("tty", "'/bin/'sh"),
        ["medium UNCLEAR", "high CONSOLE-SHELL"]
    );
    assert_eq!(command("/usr/bin/x 'a b"), ["medium UNCLEAR", "info PROGRAM"]);
}

#[test]
fn text_of_a_shell() {
    let shell = |text: &str| command(&format!("/bin/sh -c '{text}'"));
    assert_eq!(shell("exec sh </dev/ttyS0"), ["high CONSOLE-SHELL"]);
    assert_eq!(shell("setsid cttyhack sh"), ["high CONSOLE-SHELL"]);
    assert_eq!(shell("sh"), ["info NO-INPUT"]);
    assert_eq!(shell("x | sh"), ["info PROGRAM", "medium UNCLEAR"]);
    assert_eq!(
        shell("telnetd -l /bin/sh"),
        ["high CLEAR-TEXT", "high NET-SHELL"]
    );
    assert_eq!(shell("nc -l | sh"), ["medium NET-TOOL", "high NET-SHELL"]);
    assert_eq!(shell(". /etc/profile; x"), ["info SCRIPT", "info PROGRAM"]);
    assert_eq!(shell("${X}"), ["medium UNCLEAR"]);
    assert_eq!(command("/bin/sh -c"), ["medium UNCLEAR"]);
}

#[test]
fn nesting_limit() {
    let three = r#"/bin/sh -c 'su -c "su -c sh"'"#;
    assert_eq!(command_from("tty", three), ["high CONSOLE-SHELL"]);
    let four = r#"/bin/sh -c 'su -c "su -c \\"su -c sh\\""'"#;
    assert_eq!(command_from("tty", four), ["medium UNCLEAR"]);
}

#[test]
fn variables_and_specifiers() {
    for value in ["$X a", "${X}", "/opt/%i", "/bin/sh $X", "/bin/sh /opt/%i"] {
        assert_eq!(command(value), ["medium UNCLEAR"], "{value}");
    }
    for value in ["/tmp/%i", "%T/x", "%V/x", "/bin/sh /tmp/%i", "%t/user/1000/x"] {
        assert_eq!(command(value), ["high WRITABLE", "medium UNCLEAR"], "{value}");
    }
    assert_eq!(command_from("tty", "%s"), ["high CONSOLE-SHELL"]);
    assert_eq!(command("/usr/bin/x $X %i"), ["info PROGRAM"]);
    assert_eq!(
        command("agetty $OPTIONS ttyS0"),
        ["medium UNCLEAR", "info CONSOLE-LOGIN"]
    );
}

#[test]
fn lines_like_those_of_usual_units() {
    assert_eq!(
        command("-/sbin/agetty --noreset --noclear --issue-file=/etc/x - ${TERM}"),
        ["info ERRORS", "info CONSOLE-LOGIN"]
    );
    assert_eq!(
        command("-/usr/lib/systemd/systemd-sulogin-shell emergency"),
        ["info ERRORS", "info CONSOLE-LOGIN"]
    );
}

#[test]
fn login_on_a_socket() {
    assert_eq!(command_from("socket", "login"), ["high CLEAR-TEXT"]);
    assert_eq!(command_from("socket", "login -f root"), ["high NET-SHELL"]);
}

#[test]
fn settings_that_log_in_without_a_password() {
    let sulogin = "[Service]\nExecStart=/usr/lib/systemd/systemd-sulogin-shell x\n";
    assert_eq!(
        service(&[
            sulogin,
            "[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\n"
        ]),
        ["high SULOGIN-FORCE 0:2", "info CONSOLE-LOGIN 0:2"]
    );
    assert_eq!(
        service(&[
            sulogin,
            "[Service]\nEnvironment=SYSTEMD_SULOGIN_FORCE=1\nEnvironment=\n"
        ]),
        ["info RESET 1:3", "info CONSOLE-LOGIN 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nSetCredential=agetty.autologin:root\n"]),
        ["high AUTOLOGIN 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nLoadCredential=login.noauth:/etc/x\n"]),
        ["medium UNCLEAR 0:2"]
    );
}

#[test]
fn places_in_which_others_can_write() {
    for value in ["/run/user/1000/x", "/var/run/user/1000/x"] {
        assert_eq!(command(value), ["high WRITABLE", "info PROGRAM"], "{value}");
    }
    assert_eq!(
        command("/bin/sh /dev/shm/x"),
        ["high WRITABLE", "info SCRIPT"]
    );
    assert_eq!(
        service(&["[Service]\nWorkingDirectory=/tmp\nExecStart=/bin/sh run\n"]),
        ["high WRITABLE 0:3", "info SCRIPT 0:3"]
    );
    for line in [
        "Environment=A=b LD_PRELOAD=/tmp/x.so",
        "Environment=\"PATH=/usr/bin:/tmp\"",
        "ExecSearchPath=/usr/bin:/tmp",
    ] {
        let text = format!("[Service]\n{line}\n");
        assert_eq!(service(&[&text]), ["high WRITABLE 0:2"], "{line}");
    }
    assert_eq!(
        service(&["[Service]\nEnvironmentFile=-/tmp/x\nEnvironmentFile=/etc/x\n"]),
        [
            "high WRITABLE 0:2",
            "info ENV-FILE 0:2",
            "info ENV-FILE 0:3"
        ]
    );
}

#[test]
fn other_root_directory() {
    let text = "[Service]\nRootDirectory=/srv/x\nExecStart=/usr/sbin/inetd\nExecStop=/bin/true\n";
    assert_eq!(
        service(&[text]),
        [
            "info OTHER-ROOT 0:2",
            "info INETD 0:3",
            "medium INETD-CONFIG 0:3",
            "info PROGRAM 0:4"
        ]
    );
    assert_eq!(command("/usr/sbin/inetd"), ["info INETD"]);
    assert_eq!(
        command("/usr/sbin/inetd /etc/x.conf"),
        ["info INETD", "medium INETD-CONFIG"]
    );
}

#[test]
fn several_commands() {
    let two = "[Service]\nExecStart=/bin/true\nExecStart=/bin/true\n";
    let root = ["info ROOT", "info NO-PROTECTION"];
    assert_eq!(
        whole(UnitKind::Service, &[two]),
        ["medium SEVERAL", root[0], root[1]]
    );
    assert_eq!(whole(UnitKind::Service, &[two, "[Service]\nType=oneshot"]), root);
    let one_line = "[Service]\nStandardInput=tty\nExecStart=/bin/true ; /bin/sh\n";
    assert_eq!(service(&[one_line]), ["high CONSOLE-SHELL 0:3"]);
    assert_eq!(
        whole(UnitKind::Service, &[one_line]),
        ["medium SEVERAL", root[0], root[1]]
    );
    assert_eq!(
        whole(UnitKind::Service, &["[Service]\nExecStartPre=/bin/true\n"]),
        ["medium NO-COMMAND", root[0], root[1]]
    );
    assert_eq!(
        whole(UnitKind::Service, &["[Service]\nExecStop=/bin/true\n"]),
        root
    );
}

#[test]
fn every_kind_of_command_is_checked() {
    for key in [
        "ExecCondition",
        "ExecStartPre",
        "ExecStart",
        "ExecStartPost",
        "ExecReload",
        "ExecReloadPost",
        "ExecStop",
        "ExecStopPost",
    ] {
        let text = format!("[Service]\n{key}=/usr/sbin/telnetd\n");
        assert_eq!(service(&[&text]), ["high CLEAR-TEXT 0:2"], "{key}");
    }
}

#[test]
fn purpose_and_activation() {
    let files: [&[u8]; 1] =
        [b"[Service]\nStandardInput=tty\nExecStart=/bin/sh\nExecStop=/bin/x --password x1\n"];
    let severities = |activation, purpose| {
        let unit = Unit::new(UnitKind::Service, &files, activation);
        let (all, _) = visited(&unit, purpose);
        let of = |kind: FindingKind| {
            all.iter()
                .find(|finding| finding.kind == kind)
                .map(|finding| finding.severity)
        };
        (
            of(FindingKind::ConsoleShell),
            of(FindingKind::SecretLike),
            of(FindingKind::ActivationUnknown),
        )
    };
    let (high, medium) = (Some(Severity::High), Some(Severity::Medium));
    let (low, info) = (Some(Severity::Low), Some(Severity::Info));
    let release = ImagePurpose::Release;
    let development = ImagePurpose::Development;
    assert_eq!(severities(Activation::Started, release), (high, medium, None));
    assert_eq!(severities(Activation::Unknown, release), (high, medium, info));
    assert_eq!(severities(Activation::NotStarted, release), (low, medium, None));
    assert_eq!(severities(Activation::Started, development), (info, medium, None));
}

#[test]
fn login_program_during_development() {
    let files: [&[u8]; 1] = [b"[Service]\nExecStart=getty -n -l /usr/bin/x 0 ttyS0\n"];
    let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
    let (all, _) = visited(&unit, ImagePurpose::Development);
    assert!(all.iter().any(|finding| {
        finding.kind == FindingKind::LoginProgramUnknown && finding.severity == Severity::Info
    }));
}

#[test]
fn secrets() {
    assert_eq!(
        service(&["[Service]\nEnvironment=\"DB_PASSWORD=x1\" A=b\n"]),
        ["medium SECRET 0:2"]
    );
    assert_eq!(
        command("/usr/bin/x --token=x1"),
        ["medium SECRET", "info PROGRAM"]
    );
    assert_eq!(
        service(&["[Service]\nSetCredential=db.password:x1\n"]),
        ["medium SECRET 0:2"]
    );
    assert_eq!(
        service(&["[Service]\nEnvironment=DB_PASSWORD_FILE=/etc/x\n"]),
        [""; 0]
    );
    // The text stays in the image, although a later line removes it.
    assert_eq!(
        service(&["[Service]\nEnvironment=DB_PASSWORD=x1\nEnvironment=\n"]),
        ["medium SECRET 0:2", "info RESET 0:3"]
    );
}
