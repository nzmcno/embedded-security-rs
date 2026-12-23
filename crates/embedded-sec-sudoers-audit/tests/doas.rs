//! Rules of `doas.conf`.

mod common;

use common::{check_doas, check_doas_with, POLICY};
use embedded_sec_sudoers_audit::{audit_doas, FindingKind};

#[test]
fn everything() {
    for (rule, finding) in [
        ("permit bob", "medium SDO-ALL-PASSWORD 0:1"),
        ("permit nopass bob", "high SDO-ALL-NOPASSWD 0:1"),
        ("permit persist 1000 as root", "medium SDO-ALL-PASSWORD 0:1"),
        ("permit bob as www", "low SDO-ALL-PASSWORD 0:1"),
        ("permit :users", "high SDO-ALL-EVERYONE 0:1"),
    ] {
        check_doas(rule, &[finding]);
    }
    check_doas("permit nopass root\npermit nopass 0", &[]);
    let policy = POLICY.with_administrators(&["%wheel"]);
    check_doas_with(&policy, "permit persist :wheel", &["info SDO-ALL-PASSWORD 0:1"]);
    check_doas_with(&policy, "permit nopass :wheel", &["high SDO-ALL-NOPASSWD 0:1"]);
    check_doas_with(&policy, "permit wheel", &["medium SDO-ALL-PASSWORD 0:1"]);
}

#[test]
fn commands() {
    for (rule, finding) in [
        ("cmd /usr/bin/vi args /etc/motd", "medium SDO-COMMAND-FULL 0:1 vi"),
        ("cmd /home/bob/run", "medium SDO-COMMAND-WRITABLE 0:1"),
        ("cmd /bin/cp args /a /b", "low SDO-COMMAND-REVIEW 0:1 cp"),
        ("cmd /bin/cat", "low SDO-COMMAND-READS 0:1 cat"),
        ("cmd /opt/tool", "low SDO-COMMAND-UNKNOWN 0:1"),
        ("cmd reboot", "low SDO-DOAS-PATH 0:1"),
    ] {
        check_doas(&format!("permit bob {rule}"), &[finding]);
    }
    // `args` alone means: without arguments.
    check_doas("permit bob cmd /bin/cp args", &[]);
    check_doas("permit :users cmd /sbin/reboot", &["low SDO-EVERYONE 0:1"]);
    check_doas(
        "permit bob cmd /usr/bin/*",
        &["medium SDO-DOAS-WILDCARD 0:1", "low SDO-COMMAND-UNKNOWN 0:1"],
    );
    check_doas(
        "permit \\\n bob cmd /usr/bin/vi\npermit bob # all\n",
        &["medium SDO-COMMAND-FULL 0:1 vi", "medium SDO-ALL-PASSWORD 0:3"],
    );
}

#[test]
fn refusals() {
    let refusal = "medium SDO-REFUSAL 0:1";
    let cancelled = "medium SDO-REFUSAL-CANCELLED 0:1";
    let all = "medium SDO-ALL-PASSWORD 0:2";
    check_doas("deny bob cmd /bin/su\npermit bob", &[refusal, cancelled, all]);
    check_doas("deny bob\npermit :staff", &[cancelled, all]);
    check_doas("deny bob cmd /bin/su\npermit ann", &[refusal, all]);
    check_doas(
        "permit bob\ndeny bob cmd su",
        &[
            "medium SDO-ALL-PASSWORD 0:1",
            "low SDO-DOAS-PATH 0:2",
            "medium SDO-REFUSAL 0:2",
        ],
    );
    let many = "deny bob\n".repeat(33);
    check_doas(&many, &["high SDO-LIMIT 0:33"]);
}

#[test]
fn environment_and_log() {
    check_doas(
        "permit keepenv bob",
        &["medium SDO-ALL-PASSWORD 0:1", "low SDO-DOAS-ENV 0:1 keepenv"],
    );
    for (options, finding) in [
        ("nopass keepenv", "high SDO-RULE-ENVIRONMENT 0:1 keepenv"),
        ("setenv { LD_PRELOAD }", "medium SDO-RULE-ENVIRONMENT 0:1 LD_PRELOAD"),
        ("setenv { ENV=$A }", "medium SDO-RULE-ENVIRONMENT 0:1 ENV"),
        ("setenv { PATH=$PATH }", "low SDO-DOAS-ENV 0:1 PATH"),
        ("setenv { FOO }", "info SDO-ENV-UNKNOWN 0:1"),
        ("setenv { API_TOKEN=abc }", "medium SDO-SECRET 0:1"),
        ("nolog", "low SDO-DOAS-NOLOG 0:1"),
    ] {
        check_doas(&format!("permit {options} bob cmd /sbin/reboot"), &[finding]);
    }
    check_doas(
        "permit setenv { -ENV LD_PRELOAD=/a LANG } bob cmd /sbin/reboot",
        &[],
    );
}

#[test]
fn texts() {
    let syntax = "high SDO-SYNTAX 0:1";
    check_doas("", &["low SDO-FILE-EMPTY -"]);
    check_doas("# nothing\n", &["low SDO-FILE-EMPTY -"]);
    check_doas("p\0e\0", &["high SDO-UTF16 0:1"]);
    check_doas("permit nopass persist bob", &[syntax]);
    check_doas("permit bob\0", &["medium SDO-NUL-BYTE 0:1", syntax]);
    check_doas("allow bob\npermit bob", &["medium SDO-ALL-PASSWORD 0:2", syntax]);
    // Only quotes and joined lines make a name of a keyword.
    check_doas("permit no\\pass bob", &["high SDO-ALL-NOPASSWD 0:1"]);
}

/// doas refuses everything if the last rule has no line feed behind it.
#[test]
fn the_last_line_feed() {
    let kinds = |text: &[u8]| -> Vec<FindingKind> {
        audit_doas::<4>(text, &POLICY)
            .iter()
            .map(|finding| finding.kind)
            .collect()
    };
    assert_eq!(kinds(b"permit bob\n"), [FindingKind::AllPassword]);
    assert_eq!(kinds(b"permit bob\n# end"), [FindingKind::AllPassword]);
    let both = [FindingKind::AllPassword, FindingKind::Syntax];
    assert_eq!(kinds(b"permit bob"), both);
    assert_eq!(kinds(b"permit bob # end"), both);
}
