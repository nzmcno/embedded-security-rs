//! `Defaults` lines.

mod common;

use common::{check, check_with, list, version, POLICY};
use embedded_sec_sudoers_audit::{Policy, Program};

/// Checks items of one global line.
#[track_caller]
fn defaults(items: &str, expected: &[&str]) {
    check(&format!("Defaults {items}"), expected);
}

#[test]
fn passwords() {
    for (items, finding) in [
        ("!authenticate", "high SDO-AUTH-OFF 0:2 authenticate"),
        ("exempt_group=admin", "high SDO-EXEMPT-GROUP 0:2 exempt_group"),
        ("rootpw", "low SDO-PASSWORD-ROOT 0:2 rootpw"),
        ("runaspw", "low SDO-PASSWORD-ROOT 0:2 runaspw"),
        ("targetpw", "low SDO-PASSWORD-ROOT 0:2 targetpw"),
        ("passwd_tries=11", "low SDO-PASSWORD-TRIES 0:2 passwd_tries"),
        ("pwfeedback", "low SDO-PASSWORD-FEEDBACK 0:2 pwfeedback"),
        ("listpw=never", "low SDO-LIST-NOPASSWD 0:2 listpw"),
        ("!verifypw", "low SDO-LIST-NOPASSWD 0:2 verifypw"),
        ("timestamp_timeout=-1", "medium SDO-TIMESTAMP-LONG 0:2 timestamp_timeout"),
        ("timestamp_timeout=1440", "medium SDO-TIMESTAMP-LONG 0:2 timestamp_timeout"),
        ("timestamp_timeout=60.5", "low SDO-TIMESTAMP-LONG 0:2 timestamp_timeout"),
        ("timestamp_type=global", "medium SDO-TIMESTAMP-SHARED 0:2 timestamp_type"),
        ("!tty_tickets", "medium SDO-TIMESTAMP-SHARED 0:2 tty_tickets"),
    ] {
        defaults(items, &[finding]);
    }
    for items in [
        "authenticate",
        "!rootpw",
        "passwd_tries=10",
        "!pwfeedback",
        "listpw=any",
        "timestamp_timeout=60",
        "!timestamp_timeout",
        "timestamp_type=tty",
    ] {
        defaults(items, &[]);
    }
}

#[test]
fn environment() {
    let kept = "SDO-ENV-OFF 0:2 env_reset";
    defaults("!env_reset", &[&format!("medium {kept}")]);
    defaults(
        "!env_reset, !env_delete",
        &[
            &format!("high {kept}"),
            "low SDO-DEFAULT-WEAK 0:2 env_delete",
        ],
    );
    defaults("env_keep+=LD_PRELOAD", &["medium SDO-ENV-KEEP 0:2 LD_PRELOAD"]);
    defaults("env_check=PYTHONPATH", &["medium SDO-ENV-KEEP 0:2 PYTHONPATH"]);
    defaults(
        "env_keep+=\"HOME LANG FOO\"",
        &["low SDO-ENV-KEEP 0:2 HOME", "info SDO-ENV-UNKNOWN 0:2"],
    );
    defaults(
        "env_keep+=\"API_TOKEN=abc\"",
        &["medium SDO-SECRET 0:2", "info SDO-ENV-UNKNOWN 0:2"],
    );
    defaults("env_keep-=LD_PRELOAD", &[]);
    defaults("setenv", &["medium SDO-ENV-SETENV 0:2 setenv"]);
}

#[test]
fn paths_and_logs() {
    for (items, finding) in [
        ("!secure_path", "medium SDO-PATH-MISSING 0:2 secure_path"),
        ("secure_path=/usr/bin:/tmp/x", "high SDO-PATH-OPEN 0:2 secure_path"),
        ("secure_path=/usr/bin:", "high SDO-PATH-OPEN 0:2 secure_path"),
        ("secure_path=\"bin:/usr/bin\"", "high SDO-PATH-OPEN 0:2 secure_path"),
        ("editor=/home/a/vi", "high SDO-FILE-WRITABLE 0:2 editor"),
        ("logfile=/tmp/log", "medium SDO-FILE-WRITABLE 0:2 logfile"),
        ("!use_pty", "low SDO-PTY-OFF 0:2 use_pty"),
        ("!syslog", "low SDO-LOG-OFF 0:2 syslog"),
        ("syslog_goodpri=none", "low SDO-LOG-OFF 0:2 syslog_goodpri"),
        ("runchroot=*", "high SDO-RULE-CHROOT 0:2 runchroot"),
        ("runchroot=/srv", "low SDO-RULE-CHROOT 0:2 runchroot"),
        ("runcwd=*", "low SDO-RULE-CWD 0:2 runcwd"),
    ] {
        defaults(items, &[finding]);
    }
    defaults("!syslog, logfile=/var/log/sudo", &[]);
    defaults("editor=/usr/bin/nano:/usr/bin/vi", &[]);
    let files = [("/etc/sudoers", "bob ALL=/sbin/reboot\n")];
    assert_eq!(list(&files, &POLICY), ["medium SDO-PATH-MISSING -"]);
}

#[test]
fn other_options() {
    for (items, finding) in [
        ("visiblepw", "low SDO-DEFAULT-WEAK 0:2 visiblepw"),
        ("!ignore_dot", "low SDO-DEFAULT-WEAK 0:2 ignore_dot"),
        ("sudoedit_follow", "medium SDO-DEFAULT-WEAK 0:2 sudoedit_follow"),
        ("!sudoedit_checkdir", "medium SDO-DEFAULT-WEAK 0:2 sudoedit_checkdir"),
        ("pam_service=x", "low SDO-DEFAULT-REVIEW 0:2 pam_service"),
        ("use_ptty", "medium SDO-DEFAULT-UNKNOWN 0:2"),
        ("use_pty=yes", "medium SDO-DEFAULT-VALUE 0:2"),
        ("timestamp_timeout=5m", "medium SDO-DEFAULT-VALUE 0:2"),
        ("timestamp_timeout", "medium SDO-DEFAULT-VALUE 0:2"),
        ("insults,", "high SDO-SYNTAX 0:2"),
        ("!insults=x", "high SDO-SYNTAX 0:2"),
    ] {
        defaults(items, &[finding]);
    }
    defaults("ignore_dot, insults, !visiblepw", &[]);
}

#[test]
fn the_last_global_setting_counts() {
    defaults("!authenticate\nDefaults authenticate", &[]);
    defaults(
        "authenticate, !authenticate",
        &["high SDO-AUTH-OFF 0:2 authenticate"],
    );
    // sudo ignores the second line.
    defaults(
        "timestamp_timeout=-1\nDefaults timestamp_timeout=no",
        &[
            "medium SDO-TIMESTAMP-LONG 0:2 timestamp_timeout",
            "medium SDO-DEFAULT-VALUE 0:3",
        ],
    );
    // sudo drops the whole second line, also its first setting.
    defaults(
        "!authenticate\nDefaults authenticate, insults=\nbob ALL=/usr/bin/vi",
        &[
            "high SDO-AUTH-OFF 0:2 authenticate",
            "high SDO-COMMAND-FULL-NOPASSWD 0:4 vi",
            "high SDO-SYNTAX 0:3",
        ],
    );
    defaults("env_keep+=LD_PRELOAD\nDefaults env_keep=LANG", &[]);
    defaults(
        "env_keep+=LD_PRELOAD\nDefaults env_keep+=LANG",
        &["medium SDO-ENV-KEEP 0:2 LD_PRELOAD"],
    );
}

#[test]
fn settings_for_some() {
    let high = ["high SDO-AUTH-OFF 0:2 authenticate"];
    check("Defaults:bob !authenticate", &high);
    check("Defaults@web !authenticate", &high);
    check("Defaults>www !authenticate", &high);
    check("Defaults!/usr/bin/vi !authenticate", &high);
    check("Defaults!/bin/ls, /usr/bin/vi !authenticate", &high);
    check(
        "Defaults!/sbin/reboot !authenticate",
        &["low SDO-AUTH-OFF 0:2 authenticate"],
    );
    check("Defaults:root !authenticate, !use_pty", &[]);
    check(
        "Cmnd_Alias ED=/sbin/reboot, /usr/bin/vi\nDefaults!ED !authenticate",
        &["high SDO-AUTH-OFF 0:3 authenticate"],
    );
    // A later global setting does not change one for a user.
    check("Defaults:bob !authenticate\nDefaults authenticate", &high);
    check("Defaults!/usr/bin/less env_keep+=EDITOR", &[]);
}

#[test]
fn effect_on_rules() {
    let off = "high SDO-AUTH-OFF 0:2 authenticate";
    check(
        "Defaults !authenticate\nbob ALL=/usr/bin/vi",
        &[off, "high SDO-COMMAND-FULL-NOPASSWD 0:3 vi"],
    );
    check(
        "Defaults !authenticate\nbob ALL=PASSWD: /usr/bin/vi",
        &[off, "medium SDO-COMMAND-FULL 0:3 vi"],
    );
    // The setting behind the rule counts, too.
    check(
        "bob ALL=ALL\nDefaults targetpw",
        &[
            "low SDO-ALL-PASSWORD 0:2",
            "low SDO-PASSWORD-ROOT 0:3 targetpw",
        ],
    );
    check(
        "Defaults runas_default=www\nbob ALL=ALL",
        &["low SDO-ALL-PASSWORD 0:3"],
    );
}

#[test]
fn programs() {
    let (vulnerable, pty) = ("high SDO-VERSION-VULNERABLE -", "low SDO-PTY-OFF -");
    check_with(
        &version(8, 30, 0),
        "Defaults pwfeedback",
        &[vulnerable, pty, "high SDO-PASSWORD-FEEDBACK 0:2 pwfeedback"],
    );
    check_with(
        &version(8, 31, 0),
        "Defaults pwfeedback",
        &[vulnerable, pty, "low SDO-PASSWORD-FEEDBACK 0:2 pwfeedback"],
    );
    check_with(&version(9, 13, 0), "Defaults use_pty", &[]);

    let rs = Policy::new(Program::SudoRs);
    check_with(&rs, "Defaults pwfeedback, !env_reset", &[]);
    check_with(&rs, "Defaults logfile=/tmp/a", &["medium SDO-DEFAULT-UNKNOWN 0:2"]);
    check_with(
        &rs,
        "Defaults timestamp_type=global, timestamp_timeout=-1",
        &["medium SDO-DEFAULT-VALUE 0:2"],
    );
}
