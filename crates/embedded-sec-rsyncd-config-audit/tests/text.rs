//! Lines, names, values and limits.

mod common;

use common::{check, list, list_with, quiet, some, HEAD, PATH};
use embedded_sec_rsyncd_config_audit::{Version, MAX_MODULES, MAX_TEXT_LEN};

/// Text up to line 8. More text begins at line 9.
fn module() -> String {
    format!("{HEAD}{PATH}")
}

#[test]
fn lines() {
    check(
        &module(),
        &[
            ("# read only = no\n\n  \t\n", &["low OPEN-READ 7"]),
            (
                "&include /etc/x.conf\n",
                &["high INCLUDE-NOT-SEEN 9", "low OPEN-READ 7"],
            ),
            (
                "&merge /etc/rsyncd.d\n",
                &["high INCLUDE-NOT-SEEN 9", "low OPEN-READ 7"],
            ),
            ("&other x\n", &["medium LINE-UNCLEAR 9", "low OPEN-READ 7"]),
            (
                "; hosts allow = 192.0.2.1\n",
                &["medium LINE-UNCLEAR 9", "low OPEN-READ 7"],
            ),
            ("text\n", &["medium LINE-UNCLEAR 9", "low OPEN-READ 7"]),
            (
                "# text \\\nread only = no\n",
                &["medium LINE-UNCLEAR 9", "low OPEN-READ 7"],
            ),
            (
                "comment = a\u{202e}b\n",
                &["medium LINE-UNCLEAR 9", "low OPEN-READ 7"],
            ),
            (
                "hosts allow = 192.0.2.1 \\\n 192.0.2.2\nuid = 0\n",
                &["low OPEN-READ 7", "medium RUNS-AS-ROOT 11"],
            ),
            ("read only = yes\r\n", &["low OPEN-READ 7"]),
        ],
    );
}

#[test]
fn headers() {
    for header in ["[]", "[Global]", "[a/b]", "[n", "[n] x"] {
        let config = format!("{}{header}\npath = /srv/n\n", module());
        assert_eq!(
            list(&config, &quiet()),
            ["low OPEN-READ 7", "medium LINE-UNCLEAR 9", "low OPEN-READ 9"],
            "{header}"
        );
    }
    check(
        &module(),
        &[
            ("[ n ]\npath = /srv/n\n", &["low OPEN-READ 7", "low OPEN-READ 9"]),
            (
                "[M]\npath = /srv/n\n",
                &["low OPEN-READ 7", "medium MODULE-REPEATED 9", "low OPEN-READ 9"],
            ),
        ],
    );
}

#[test]
fn byte_order_mark() {
    let config = "\u{feff}[m]\npath = /srv/m\n";
    assert_eq!(
        some(config, &quiet(), &["LINE-UNCLEAR", "OPEN-READ", "NO-MODULE"]),
        ["medium LINE-UNCLEAR 1", "medium OPEN-READ 1"]
    );
}

#[test]
fn settings() {
    check(
        &module(),
        &[
            (
                "auth user = ann\n",
                &["medium SETTING-UNKNOWN 9", "low OPEN-READ 7"],
            ),
            ("port = 874\n", &["medium SETTING-MISPLACED 9", "low OPEN-READ 7"]),
            (
                "proxy protocol = yes\n",
                &["medium SETTING-MISPLACED 9", "low OPEN-READ 7"],
            ),
            (
                "read only = yes\nRead  Only = no\n",
                &[
                    "medium SETTING-REPEATED 10",
                    "medium OPEN-WRITE 10",
                    "low OPEN-READ 7",
                ],
            ),
            (
                "uid = %SOMEBODY%\n",
                &["medium VALUE-VARIABLE 9", "low OPEN-READ 7"],
            ),
            ("comment = 100% = all\n", &["low OPEN-READ 7"]),
        ],
    );
}

#[test]
fn defaults_behind_a_module() {
    // The list of hosts looks like a protection of the first module.
    let config = "[m]\npath = /srv/m\n[global]\nhosts allow = 192.0.2.1\n[n]\npath = /srv/n\n";
    assert_eq!(
        some(config, &quiet(), &["DEFAULT-LATE", "NO-HOST-LIMIT", "OPEN-READ"]),
        [
            "medium OPEN-READ 1",
            "medium NO-HOST-LIMIT 1",
            "medium DEFAULT-LATE 4",
            "low OPEN-READ 5"
        ]
    );
}

#[test]
fn settings_of_newer_versions() {
    let found = |version, config: &str| {
        some(config, &quiet().with_version(version), &["TOO-NEW"])
    };
    let new = ["medium SETTING-TOO-NEW 2"];
    assert_eq!(found(Version::new(3, 1, 3), "[m]\nearly exec = /x\n"), new);
    assert!(found(Version::new(3, 2, 0), "[m]\nearly exec = /x\n").is_empty());
    assert_eq!(found(Version::new(3, 0, 9), "[m]\nauth users = ann:ro\n"), new);
    assert!(found(Version::new(3, 1, 0), "[m]\nauth users = ann:ro\n").is_empty());
    assert_eq!(found(Version::new(3, 4, 4), "[m]\ninsecure links = no\n"), new);
    assert!(found(Version::new(3, 2, 8), "[m]\ninsecure links = no\n").is_empty());
    assert_eq!(found(Version::new(3, 1, 2), "\n[global]\n"), new);
}

#[test]
fn texts_that_are_not_judged() {
    assert_eq!(list("", &quiet()), ["info NO-MODULE -"]);
    assert_eq!(list("[m]\n\0", &quiet()), ["high ENCODING -"]);
    assert_eq!(
        list_with(b"\xff\xfe[\0m\0]\0", &[], &quiet()),
        ["high ENCODING -"]
    );
    let long = format!("{}\n[m]\n", "#".repeat(MAX_TEXT_LEN));
    assert_eq!(
        list(&long, &quiet()),
        ["high TOO-LARGE -", "info NO-MODULE -"]
    );
}

#[test]
fn too_many_modules() {
    // One line for each module.
    let modules = |count: usize| -> String { (0..count).map(|n| format!("[m{n}]\n")).collect() };
    let words = ["TOO-MANY-MODULES", "NO-PATH"];
    let found = some(&modules(MAX_MODULES), &quiet(), &words);
    assert_eq!(found.len(), MAX_MODULES);
    let found = some(&modules(MAX_MODULES + 2), &quiet(), &words);
    assert_eq!(found.len(), MAX_MODULES + 1);
    assert_eq!(found.last().map(String::as_str), Some("high TOO-MANY-MODULES 65"));
}

#[test]
fn too_long_lists() {
    let config = |count: usize| {
        let hosts = "192.0.2.1 ".repeat(count);
        format!("{}hosts deny = {hosts}*\n", module())
    };
    assert_eq!(list(&config(127), &quiet()), ["low OPEN-READ 7"]);
    assert_eq!(
        list(&config(128), &quiet()),
        [
            "high LIST-TOO-LONG 9",
            "medium OPEN-READ 7",
            "medium HOSTS-GAP 9"
        ]
    );
}
