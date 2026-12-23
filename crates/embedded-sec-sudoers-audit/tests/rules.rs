//! Rules of sudoers files.

mod common;

use common::{check, check_with, version, POLICY};
use embedded_sec_sudoers_audit::{Policy, Program};

/// Checks one command, or a list of them, behind `bob ALL=`.
#[track_caller]
fn command(text: &str, expected: &[&str]) {
    check(&format!("bob ALL={text}"), expected);
}

#[test]
fn everything() {
    for (rule, finding) in [
        ("bob ALL=(ALL) ALL", "medium SDO-ALL-PASSWORD 0:2"),
        ("%wheel ALL=(ALL:ALL) ALL", "medium SDO-ALL-PASSWORD 0:2"),
        ("bob ALL=NOPASSWD: ALL", "high SDO-ALL-NOPASSWD 0:2"),
        ("#1000 ALL=NOPASSWD:ALL", "high SDO-ALL-NOPASSWD 0:2"),
        ("ALL ALL=(ALL) ALL", "high SDO-ALL-EVERYONE 0:2"),
        ("ALL, !bob ALL=ALL", "high SDO-ALL-EVERYONE 0:2"),
        ("%users ALL=ALL", "high SDO-ALL-EVERYONE 0:2"),
        ("bob ALL=!!ALL", "medium SDO-ALL-PASSWORD 0:2"),
        // Not as root: one step lower.
        ("bob ALL=(www) ALL", "low SDO-ALL-PASSWORD 0:2"),
        ("bob ALL=(www) NOPASSWD: ALL", "medium SDO-ALL-NOPASSWD 0:2"),
        ("bob ALL=(:disk) NOPASSWD: ALL", "medium SDO-ALL-NOPASSWD 0:2"),
        ("bob ALL=(www, root) ALL", "medium SDO-ALL-PASSWORD 0:2"),
        // Other ways to name root.
        ("bob ALL=(#00) ALL", "medium SDO-ALL-PASSWORD 0:2"),
        ("bob ALL=(%root) ALL", "medium SDO-ALL-PASSWORD 0:2"),
        ("bob ALL=(%#0) ALL", "medium SDO-ALL-PASSWORD 0:2"),
        ("bob ALL=(ALL, !%#0) ALL", "low SDO-ALL-PASSWORD 0:2"),
    ] {
        check(rule, &[finding]);
    }
    check("root ALL=(ALL:ALL) NOPASSWD: ALL", &[]);
    check("bob ALL=() NOPASSWD: ALL", &[]);
}

#[test]
fn administrators_and_shared_groups() {
    let policy = POLICY
        .with_administrators(&["%wheel", "ann"])
        .with_shared_groups(&["staff"]);
    check_with(&policy, "%wheel, ann ALL=(ALL) ALL", &["info SDO-ALL-PASSWORD 0:2"]);
    check_with(&policy, "ann ALL=/usr/bin/vi", &["info SDO-COMMAND-FULL 0:2 vi"]);
    check_with(&policy, "ann ALL=NOPASSWD: ALL", &["high SDO-ALL-NOPASSWD 0:2"]);
    check_with(&policy, "ann, bob ALL=ALL", &["medium SDO-ALL-PASSWORD 0:2"]);
    check_with(&policy, "%staff ALL=ALL", &["high SDO-ALL-EVERYONE 0:2"]);
}

#[test]
fn commands() {
    for (text, finding) in [
        ("/usr/bin/vi /etc/motd", "medium SDO-COMMAND-FULL 0:2 vi"),
        ("NOPASSWD: /usr/bin/vi", "high SDO-COMMAND-FULL-NOPASSWD 0:2 vi"),
        ("/usr/bin/", "medium SDO-COMMAND-DIRECTORY 0:2"),
        ("/usr/bin/*", "medium SDO-COMMAND-DIRECTORY 0:2"),
        ("/usr/bin/v*", "medium SDO-COMMAND-FULL 0:2 vi"),
        ("/home/bob/run", "medium SDO-COMMAND-WRITABLE 0:2"),
        ("NOPASSWD: /tmp/run", "high SDO-COMMAND-WRITABLE 0:2"),
        ("/bin/cat", "low SDO-COMMAND-READS 0:2 cat"),
        ("/bin/grep -r x /etc", "low SDO-COMMAND-READS 0:2 grep"),
        ("/bin/cp /a /b", "low SDO-COMMAND-REVIEW 0:2 cp"),
        ("/bin/cp *", "medium SDO-COMMAND-FULL 0:2 cp"),
        ("/usr/bin/env A=1 bash", "medium SDO-COMMAND-FULL 0:2 bash"),
        ("/opt/tool", "low SDO-COMMAND-UNKNOWN 0:2"),
        ("^/usr/bin/a$", "low SDO-COMMAND-NOT-JUDGED 0:2"),
        ("/usr/../bin/x", "low SDO-COMMAND-NOT-JUDGED 0:2"),
        ("sudoedit", "medium SDO-EDIT-FULL 0:2"),
        ("sudoedit /etc/passwd", "medium SDO-EDIT-FULL 0:2"),
        ("sudoedit /etc/motd", "low SDO-COMMAND-REVIEW 0:2 sudoedit"),
        ("sha256:abcd /home/bob/run", "low SDO-COMMAND-REVIEW 0:2 checksum"),
        ("ls", "high SDO-COMMAND-PATH 0:2"),
    ] {
        command(text, &[finding]);
    }
    for (text, finding) in [
        ("/usr/bin/systemctl status web", "high SDO-COMMAND-FULL-NOPASSWD 0:2 systemctl"),
        ("/usr/bin/tee /etc/sudoers", "high SDO-COMMAND-FULL-NOPASSWD 0:2 tee"),
        ("/usr/bin/dpkg -i /tmp/a.deb", "high SDO-COMMAND-WRITABLE 0:2"),
        ("/usr/bin/vim.basic", "high SDO-COMMAND-FULL-NOPASSWD 0:2 vim"),
        ("/usr/bin/python3*", "high SDO-COMMAND-FULL-NOPASSWD 0:2 python"),
        ("/opt/bin/sync", "low SDO-COMMAND-UNKNOWN 0:2"),
    ] {
        command(&format!("NOPASSWD: {text}"), &[finding]);
    }
    command("/sbin/reboot", &[]);
    command("/bin/cat /etc/motd", &[]);
    command("list", &[]);
}

#[test]
fn wildcards_in_arguments() {
    let expected = ["low SDO-ARGUMENT-WILDCARD 0:2", "low SDO-COMMAND-UNKNOWN 0:2"];
    command("/opt/tool *", &expected);
    command("/opt/tool a?b", &expected);
    command("/opt/tool a\\*", &["low SDO-COMMAND-UNKNOWN 0:2"]);
}

#[test]
fn tags_stay_in_force() {
    let carried = [
        "info SDO-NOPASSWD-CARRIED 0:2",
        "high SDO-COMMAND-FULL-NOPASSWD 0:2 vi",
    ];
    command("NOPASSWD: /sbin/reboot, /usr/bin/vi", &carried);
    let asked = ["medium SDO-COMMAND-FULL 0:2 vi"];
    command("NOPASSWD: /sbin/reboot, PASSWD: /usr/bin/vi", &asked);
    // They end at the next host.
    command("NOPASSWD: /sbin/reboot : ALL = /usr/bin/vi", &asked);
    // So does the run-as user, and both are reported once.
    command(
        "(www) NOPASSWD: /sbin/reboot, \\\n /sbin/halt, /usr/bin/vi",
        &[
            "info SDO-NOPASSWD-CARRIED 0:3",
            "medium SDO-COMMAND-FULL-NOPASSWD 0:3 vi",
        ],
    );
}

#[test]
fn environment_and_directories() {
    command("SETENV: /sbin/reboot", &["medium SDO-RULE-ENVIRONMENT 0:2"]);
    command(
        "NOPASSWD:SETENV: /sbin/reboot, /sbin/halt",
        &[
            "high SDO-RULE-ENVIRONMENT 0:2",
            "info SDO-NOPASSWD-CARRIED 0:2",
        ],
    );
    command("SETENV: /usr/bin/vi", &["medium SDO-COMMAND-FULL 0:2 vi"]);
    let kept = [
        "medium SDO-ENV-KEEP 0:2 LD_PRELOAD",
        "medium SDO-RULE-ENVIRONMENT 0:3",
    ];
    check("Defaults env_keep+=LD_PRELOAD\nbob ALL=/sbin/reboot", &kept);
    check("Defaults env_keep+=LD_PRELOAD\nbob ALL=NOSETENV: /sbin/reboot", &kept);
    let all = "medium SDO-ENV-SETENV 0:2 setenv";
    check(
        "Defaults setenv\nbob ALL=/sbin/reboot",
        &[all, "medium SDO-RULE-ENVIRONMENT 0:3"],
    );
    check("Defaults setenv\nbob ALL=NOSETENV: /sbin/reboot", &[all]);

    command("CHROOT=* /sbin/reboot", &["medium SDO-RULE-CHROOT 0:2"]);
    command("CHROOT=/srv/x /sbin/reboot", &["low SDO-RULE-CHROOT 0:2"]);
    command("CWD=* /sbin/reboot", &["low SDO-RULE-CWD 0:2"]);
    command("CWD=/srv /sbin/reboot", &[]);
    // A user who takes part in it can reach the flaw of these versions.
    let pty = "low SDO-PTY-OFF -";
    for (level, severity) in [(1, "medium"), (2, "low")] {
        check_with(
            &version(9, 13, level),
            "bob ALL=CHROOT=/srv/x /sbin/reboot",
            &[pty, &format!("{severity} SDO-RULE-CHROOT 0:2")],
        );
    }
    command(
        "FOLLOW: sudoedit /etc/motd",
        &[
            "medium SDO-DEFAULT-WEAK 0:2 FOLLOW",
            "low SDO-COMMAND-REVIEW 0:2 sudoedit",
        ],
    );
}

/// A finding comes again if a later command of the list makes it more serious.
#[test]
fn a_later_command_can_be_worse() {
    let carried = "info SDO-NOPASSWD-CARRIED 0:2";
    command(
        "SETENV: /sbin/reboot, NOPASSWD: /sbin/halt, /sbin/poweroff",
        &[
            "medium SDO-RULE-ENVIRONMENT 0:2",
            "high SDO-RULE-ENVIRONMENT 0:2",
            carried,
        ],
    );
    command(
        "CHROOT=* /sbin/reboot, NOPASSWD: /sbin/halt, /sbin/poweroff",
        &[
            "medium SDO-RULE-CHROOT 0:2",
            "high SDO-RULE-CHROOT 0:2",
            carried,
        ],
    );
    let (vulnerable, pty) = ("high SDO-VERSION-VULNERABLE -", "low SDO-PTY-OFF -");
    check_with(
        &version(8, 27, 0),
        "bob ALL=(ALL, !root) /sbin/reboot, NOPASSWD: /sbin/halt",
        &[
            vulnerable,
            pty,
            "medium SDO-RUNAS-NOT-ROOT 0:2",
            "high SDO-RUNAS-NOT-ROOT 0:2",
        ],
    );
}

#[test]
fn refusals() {
    let all = "medium SDO-ALL-PASSWORD 0:2";
    let refusal = "medium SDO-REFUSAL 0:2";
    let cancelled = "medium SDO-REFUSAL-CANCELLED 0:2";
    command("ALL, !/bin/su", &[all, refusal]);
    command("!/bin/su, ALL", &[cancelled, all, refusal]);
    command("ALL, !SH", &[all, refusal, "medium SDO-ALIAS-UNDEFINED 0:2"]);
    // Another person, with other arguments.
    command(
        "ALL, !/bin/su\nann ALL=/bin/su bob",
        &[all, refusal, "low SDO-COMMAND-REVIEW 0:3 su"],
    );
    command(
        "ALL, !/bin/su\nann ALL=/bin/su",
        &[all, refusal, "medium SDO-COMMAND-FULL 0:3 su"],
    );
    // bob can be in this group.
    command(
        "ALL, !/bin/su\n%staff ALL=/bin/su",
        &[all, refusal, cancelled, "medium SDO-COMMAND-FULL 0:3 su"],
    );
    check(
        "Cmnd_Alias SH=/bin/sh, /bin/ash\nbob ALL=ALL, !SH",
        &["medium SDO-ALL-PASSWORD 0:3", "medium SDO-REFUSAL 0:3"],
    );
    check("root ALL=ALL, !/bin/su", &[]);
    // These rules give nobody a right back.
    check(
        "ALL ALL=ALL, !/bin/su\nroot ALL=ALL\nALL ALL=() ALL",
        &["high SDO-ALL-EVERYONE 0:2", refusal],
    );
}

#[test]
fn hosts() {
    check("bob web=/sbin/reboot", &["low SDO-HOST-LIMIT 0:2"]);
    check("bob ALL, !web=/sbin/reboot", &["low SDO-HOST-LIMIT 0:2"]);
    check("Host_Alias ANY=ALL\nbob ANY=/sbin/reboot", &[]);
    check_with(
        &version(9, 13, 3),
        "bob web=/sbin/reboot",
        &["low SDO-PTY-OFF -", "medium SDO-HOST-LIMIT 0:2"],
    );
}

#[test]
fn all_but_root() {
    let rule = "bob ALL=(ALL, !root) NOPASSWD: /usr/bin/vi";
    let other = "medium SDO-COMMAND-FULL-NOPASSWD 0:2 vi";
    check(rule, &[other]);
    let version_and_pty = ["high SDO-VERSION-VULNERABLE -", "low SDO-PTY-OFF -"];
    let [vulnerable, pty] = version_and_pty;
    check_with(&version(8, 28, 0), rule, &[vulnerable, pty, other]);
    check_with(
        &version(8, 27, 0),
        rule,
        &[vulnerable, pty, "high SDO-RUNAS-NOT-ROOT 0:2", other],
    );
}

#[test]
fn rules_for_everybody() {
    check("ALL ALL=/sbin/reboot", &["low SDO-EVERYONE 0:2"]);
    check(
        "ALL ALL=/usr/bin/vi",
        &["high SDO-COMMAND-FULL 0:2 vi", "low SDO-EVERYONE 0:2"],
    );
    check("ALL ALL=() /usr/bin/vi", &[]);
}

#[test]
fn versions() {
    let unknown = Policy::new(Program::Unknown);
    check_with(
        &unknown,
        "bob ALL=/sbin/reboot",
        &["low SDO-VERSION-UNKNOWN -", "low SDO-PTY-OFF -"],
    );
    let edit = "bob ALL=sudoedit /etc/motd";
    check_with(
        &version(9, 12, 1),
        edit,
        &["low SDO-PTY-OFF -", "medium SDO-EDIT-VERSION 0:2"],
    );
    check_with(
        &version(9, 12, 2),
        edit,
        &["low SDO-PTY-OFF -", "low SDO-COMMAND-REVIEW 0:2 sudoedit"],
    );
    let quiet = "root ALL=ALL";
    let (vulnerable, pty) = ("high SDO-VERSION-VULNERABLE -", "low SDO-PTY-OFF -");
    check_with(&version(9, 5, 1), quiet, &[vulnerable, pty]);
    check_with(&version(9, 5, 2), quiet, &[pty]);
    check_with(&version(9, 14, 0), quiet, &[vulnerable]);
    check_with(&version(9, 17, 0), quiet, &[vulnerable]);
    check_with(&version(9, 17, 1), quiet, &[]);
}

#[test]
fn what_the_program_does_not_support() {
    let rs = Policy::new(Program::SudoRs);
    let unsupported = "medium SDO-NOT-SUPPORTED 0:2";
    for rule in [
        "+net ALL=/sbin/reboot",
        "bob ALL=INTERCEPT: /sbin/reboot",
        "bob ALL=TIMEOUT=5 /sbin/reboot",
        "bob ALL=sha256:abcd /sbin/reboot",
        "bob ALL=/sbin/reboot a*b",
    ] {
        check_with(&rs, rule, &[unsupported]);
    }
    check_with(&rs, "bob ALL=/sbin/reboot *", &[]);
    check_with(
        &rs,
        "bob 192.0.2.1=/sbin/reboot",
        &["low SDO-HOST-LIMIT 0:2", unsupported],
    );
    // `list` is a command since 1.9.13.
    let pty = "low SDO-PTY-OFF -";
    check_with(&version(9, 12, 2), "bob ALL=list", &[pty, unsupported]);
    check_with(&version(9, 13, 0), "bob ALL=list", &[pty]);
}

#[test]
fn secrets() {
    let expected = ["medium SDO-SECRET 0:2", "low SDO-COMMAND-UNKNOWN 0:2"];
    command("/opt/tool --password=abc", &expected);
    command("/opt/tool -u bob --token abc", &expected);
    command("/opt/tool https\\://bob\\:abc@example.org/", &expected);
}
