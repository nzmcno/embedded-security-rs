//! Programs that start another one with other rights, limits or namespaces.
//!
//! `embedded-sec-init-service-audit` has the same cases in a file of this name.

mod common;

use common::{command, command_from, protections, visited, whole};
use embedded_sec_systemd_unit_audit::{
    Activation, FindingKind, ImagePurpose, Protection, ProtectionState, Severity, Unit, UnitKind,
};

/// The commands at a terminal, which is where init starts everything.
fn assert_all(commands: &[&str], expected: &[&str]) {
    for text in commands {
        assert_eq!(command_from("tty", text), expected, "{text}");
    }
}

/// Everything up to the program that is started.
const WRAPPERS: [&str; 35] = [
    "runuser -u app --",
    "runuser --user app -g app",
    "sudo",
    "sudo -nu app",
    "sudo --user app --preserve-env=A B=c",
    "sudo -r x_r --type x_t",
    "sudo -s",
    "doas -nu app",
    "setpriv --reuid 1000 --clear-groups --nnp",
    "setpriv --inh-caps=-all --bounding-set -all",
    "su-exec app:app",
    "gosu 1000",
    "s6-setuidgid app",
    "s6-applyuidgid -z -u 1000 -g 1000",
    "s6-envuidgid -nD 1:1:1 app",
    "unshare --mount --net=/run/x -f",
    "unshare -muinpf --propagation private",
    "unshare -R /mnt",
    "nsenter -t 1 -n",
    "nsenter --target 1 --all",
    "prlimit --nofile=1024 -c0 --core",
    "flock /run/x",
    "flock -xw 5 /run/x",
    "flock --fd 9",
    "choom -n 100 --",
    "uclampset -m 5 -M 9",
    "switch_root -c /dev/console /mnt",
    "switch_root -h /mnt",
    "ip netns exec blue",
    "ip -4 vrf exec blue",
    "timeout --signal KILL 5",
    "chrt -U 5 -f 9",
    "chpst -u app -C /srv -t 5",
    "nice --adjustment 5",
    "env --chdir / -a x",
];

#[test]
fn the_program_behind_is_checked() {
    let programs: [(&str, &[&str]); 4] = [
        ("/opt/x", &["info PROGRAM"]),
        ("/bin/sh", &["high CONSOLE-SHELL"]),
        ("/usr/sbin/telnetd", &["high CLEAR-TEXT"]),
        ("/tmp/x", &["high WRITABLE", "info PROGRAM"]),
    ];
    for wrapper in WRAPPERS {
        for (program, expected) in programs {
            let text = format!("{wrapper} {program}");
            assert_eq!(command_from("tty", &text), expected, "{text}");
        }
    }
}

#[test]
fn commands_as_text() {
    assert_all(
        &[
            "runuser -c sh app",
            "runuser -l app -c 'exec sh'",
            "runuser app --session-command=sh",
            "su -T -c sh app",
            "su app --session-command sh",
            "su -s /bin/ash -c sh app",
            "flock /run/x -c sh",
            "flock -n /run/x --command 'nice sh'",
            "flock --fd 9 -c sh",
            "capsh --user=app -- -c sh",
            "capsh --print == --drop=all -- -c sh",
        ],
        &["high CONSOLE-SHELL"],
    );
    assert_all(
        &["runuser -c 'telnetd &' app", "flock /run/x -c telnetd", "capsh -- -c telnetd"],
        &["high CLEAR-TEXT"],
    );
}

#[test]
fn text_inside_text_has_a_limit() {
    assert_all(
        &[r#"/bin/sh -c 'runuser -c "flock /run/x -c sh"'"#],
        &["high CONSOLE-SHELL"],
    );
    assert_all(
        &[r#"/bin/sh -c 'runuser -c "flock /run/x -c \\"su -c sh\\""'"#],
        &["medium UNCLEAR"],
    );
}

#[test]
fn a_shell_by_default() {
    assert_all(
        &[
            "runuser",
            "runuser -",
            "runuser - app",
            "su -l app",
            "su -- - app",
            "su -s /bin/ash app",
            "sudo -s",
            "sudo -iu app",
            "doas -s",
            "unshare",
            "unshare -n",
            "nsenter -t 1 -m",
            "capsh --",
            "capsh --drop=cap_net_raw --uid=1000 --",
            "setarch i386 -R",
        ],
        &["high CONSOLE-SHELL"],
    );
    assert_all(&["su -s /tmp/sh app"], &["high WRITABLE", "high CONSOLE-SHELL"]);
}

#[test]
fn a_script_for_the_shell() {
    assert_all(
        &["runuser app /opt/x", "su - app /opt/x --other", "su app -- /opt/x", "capsh -- /opt/x"],
        &["info SCRIPT"],
    );
    assert_all(&["runuser app /tmp/x"], &["high WRITABLE", "info SCRIPT"]);
}

#[test]
fn a_program_behind_the_user() {
    // In toybox the words behind the user are a program and its arguments.
    assert_all(&["su app /bin/sh", "su - app -- sh -i"], &["high CONSOLE-SHELL"]);
    assert_all(&["su app /usr/sbin/telnetd -F"], &["high CLEAR-TEXT"]);
    assert_all(&["su app nohup sh", "su app busybox telnetd"], &["medium UNCLEAR"]);
    // Here they are options of a shell.
    assert_all(&["su app -- -c telnetd"], &["high CLEAR-TEXT"]);
}

#[test]
fn unknown_options_and_missing_programs_are_unclear() {
    assert_all(
        &[
            "runuser --other -u app sh",
            "runuser -u app",
            "runuser -u app -c sh",
            "su -z",
            "su -c",
            "su -u app sh",
            "sudo -z sh",
            "sudo -u app",
            "sudo -e /opt/x",
            "doas -z sh",
            "doas -u app",
            "setpriv --other sh",
            "setpriv --nnp",
            "su-exec app",
            "gosu -z app sh",
            "s6-setuidgid app",
            "s6-applyuidgid -x sh",
            "s6-envuidgid -z app sh",
            "unshare -z sh",
            // `S` can be a file here, or an option with a value.
            "unshare -mS 0 sh",
            "nsenter --other 1 sh",
            "prlimit -z sh",
            "prlimit --nofile=5",
            "flock -z /run/x sh",
            "flock /run/x",
            "capsh --other --",
            "capsh sh",
            "choom -z sh",
            "uclampset -z sh",
            "switch_root -z /mnt sh",
            "switch_root /mnt",
            "nice -z sh",
            "env -S 'sh -i'",
            "openvt -u",
            "tcpsvd -z 0 99 sh",
            "ip netns exec blue",
            "ip -batch /opt/x",
            "ip --other netns exec blue sh",
        ],
        &["medium UNCLEAR"],
    );
}

#[test]
fn another_program_as_the_shell_is_unclear() {
    assert_all(
        &["su -s /opt/x app", "runuser -s $X app", "capsh --shell=/opt/x --"],
        &["medium UNCLEAR"],
    );
    assert_all(&["su -s /opt/x -c telnetd app"], &["medium UNCLEAR", "high CLEAR-TEXT"]);
}

#[test]
fn programs_whose_arguments_are_not_read_are_unclear() {
    assert_all(
        &["firejail /opt/x", "systemd-run /opt/x", "run0", "sg app", "newgrp app"],
        &["medium UNCLEAR"],
    );
}

#[test]
fn nothing_is_started() {
    assert_all(
        &[
            "setpriv --dump",
            "sudo -v",
            "sudo --list sh",
            "doas -L",
            "ionice -c 3 -p 9",
            "taskset -p 1 9",
            "chrt -m",
            "prlimit --pid 9 --nofile=5",
            "choom -p 9 -n 5",
            "uclampset -s -m 5",
            "flock -u 9",
            "capsh --print",
            "unshare --help",
            "nsenter -V",
            "ip netns add exec",
        ],
        &[],
    );
}

#[test]
fn files_that_are_not_those_of_the_image() {
    for wrapper in [
        "nsenter -t 1 -m",
        "nsenter -at 1",
        "unshare -R /mnt",
        "unshare --root=/mnt",
        "sudo -R /mnt",
        "chpst -/ /mnt",
        "switch_root /mnt",
        "ip netns exec blue",
    ] {
        let found = command(&format!("{wrapper} /sbin/init"));
        assert_eq!(found, ["info PROGRAM"], "{wrapper}");
        let found = command(&format!("{wrapper} inetd"));
        assert_eq!(found, ["info INETD", "medium INETD-CONFIG"], "{wrapper}");
    }
    assert_all(
        &["capsh --chroot=/mnt -- -c inetd"],
        &["info INETD", "medium INETD-CONFIG"],
    );
    // It ends with the command.
    assert_all(&["nsenter -t 1 -m true ; inetd"], &["info PROGRAM", "info INETD"]);
    // Another user or a new mount namespace does not change the files.
    assert_all(&["unshare -m inetd", "runuser -u app inetd"], &["info INETD"]);
    assert_all(&["ip vrf exec blue /sbin/init"], &[]);
}

#[test]
fn input_of_the_shell_behind() {
    for text in ["runuser -u app -- /bin/sh", "sudo -s", "unshare -n", "capsh --user=app --"] {
        assert_eq!(command_from("socket", text), ["high NET-SHELL"], "{text}");
        assert_eq!(command(text), ["info NO-INPUT"], "{text}");
    }
}

#[test]
fn other_rights_do_not_change_a_severity() {
    for prefix in ["", "sudo ", "setpriv --nnp ", "runuser -u app -- "] {
        let text = format!("[Service]\nStandardInput=tty\nExecStart={prefix}/bin/sh\n");
        let files = [text.as_bytes()];
        let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
        for (purpose, severity) in [
            (ImagePurpose::Release, Severity::High),
            (ImagePurpose::Development, Severity::Info),
        ] {
            let (found, _) = visited(&unit, purpose);
            let shell = found
                .iter()
                .find(|finding| finding.kind == FindingKind::ConsoleShell)
                .map(|finding| finding.severity);
            assert_eq!(shell, Some(severity), "{prefix}");
        }
    }
}

#[test]
fn the_user_of_the_unit_is_the_one_at_the_start() {
    // Whatever the command does with the user later.
    let drops = "[Service]\nExecStart=/sbin/su-exec app /opt/x\n";
    assert_eq!(
        whole(UnitKind::Service, &[drops]),
        ["info ROOT", "info NO-PROTECTION"]
    );
    let raises = "[Service]\nUser=app\nExecStart=/usr/bin/sudo /opt/x\n";
    assert_eq!(whole(UnitKind::Service, &[raises]), ["info NO-PROTECTION"]);
    assert_eq!(
        protections(&[raises]).state(Protection::User),
        ProtectionState::On
    );
}

#[test]
fn variables() {
    assert_all(
        &[
            "runuser -u app $X",
            "su-exec app $X",
            "ip netns exec blue $X",
            "sudo $X sh",
            "ip $X",
            "ip $X netns exec blue sh",
            "ip netns $X blue sh",
            "ip netns %i blue sh",
        ],
        &["medium UNCLEAR"],
    );
    assert_all(&["ip netns exec blue /opt/x $X"], &["info PROGRAM"]);
    // `$X` can be `app -c telnetd`.
    assert_eq!(command("su $X"), ["medium UNCLEAR", "info NO-INPUT"]);
    assert_eq!(command("su - app"), ["info NO-INPUT"]);
}
