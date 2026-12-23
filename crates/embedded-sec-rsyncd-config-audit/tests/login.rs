//! `auth users` and the secrets files.

mod common;

use common::{check, list_with, quiet, some, HEAD, PATH};
use embedded_sec_rsyncd_config_audit::{Policy, SecretsText, Version};

/// A password that no simple rule complains about.
const GOOD: &str = "k7Fq2mXw9Lrz";

/// Text up to line 8. More text begins at line 9.
fn module() -> String {
    format!("{HEAD}{PATH}")
}

#[test]
fn rules() {
    check(
        &module(),
        &[
            ("auth users = ann\n", &["low LOGIN-WITHOUT-SECRETS 7"]),
            (
                "auth users = ann\nsecrets file = /etc/s\n",
                &["info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = *\nsecrets file = /etc/s\n",
                &["low USERS-WILDCARD 9", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = ann:rw\nsecrets file = /etc/s\n",
                &["low USERS-CAN-WRITE 9", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = * eve:deny\nsecrets file = /etc/s\n",
                &[
                    "low USERS-WILDCARD 9",
                    "medium USER-RULE-UNREACHED 9",
                    "info SECRETS-NOT-SEEN 10",
                ],
            ),
            (
                "auth users = ann:r0\nsecrets file = /etc/s\n",
                &[
                    "medium VALUE-UNCLEAR 9",
                    "low USERS-CAN-WRITE 9",
                    "info SECRETS-NOT-SEEN 10",
                ],
            ),
            ("auth users =\n", &["medium VALUE-UNCLEAR 9", "low OPEN-READ 9"]),
            ("auth users = ,\n", &["medium VALUE-UNCLEAR 9", "low OPEN-READ 9"]),
        ],
    );
}

#[test]
fn old_versions_split_names_at_blanks() {
    let found = |policy: Policy<'_>, users: &str| {
        let config = format!("{}auth users = {users}\n", module());
        some(&config, &policy, &["SPLIT", "MODULE-OFF"])
    };
    let version = |minor, patch| Policy::new().with_version(Version::new(3, minor, patch));
    let split = ["medium USER-RULE-SPLIT 9"];
    assert_eq!(found(version(4, 4), ", ann lee:deny"), split);
    assert_eq!(found(Policy::new(), ", ann lee:deny"), split);
    assert_eq!(found(version(2, 8), ", ann lee:deny"), ["info MODULE-OFF 9"]);
    assert_eq!(found(version(5, 2), ", ann lee:deny"), ["info MODULE-OFF 9"]);
    assert!(found(version(4, 4), ", ann:ro, lee").is_empty());
}

#[test]
fn place_of_the_file() {
    check(
        &module(),
        &[
            (
                "auth users = ann\nsecrets file = /etc/s\nstrict modes = no\n",
                &["medium SECRETS-NOT-CHECKED 11", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = ann\nsecrets file = /tmp/s\n",
                &["medium SECRETS-IN-OPEN-PLACE 10", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = ann\nsecrets file = /srv/m/s\n",
                &["medium SECRETS-IN-MODULE 10", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = ann\nsecrets file = /srv/m/s\nread only = no\n",
                &["high SECRETS-IN-MODULE 10", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "auth users = ann\nsecrets file = /srv/m/s\nstrict modes = no\n",
                &[
                    "medium SECRETS-NOT-CHECKED 11",
                    "high SECRETS-IN-MODULE 10",
                    "info SECRETS-NOT-SEEN 10",
                ],
            ),
        ],
    );
}

#[test]
fn secrets_below_another_module() {
    let config = format!(
        "{}auth users = ann\nsecrets file = /srv/n/s\n[n]\npath = /srv/n\nuid = root\n",
        module()
    );
    assert_eq!(
        some(&config, &quiet(), &["SECRETS-IN-MODULE"]),
        ["high SECRETS-IN-MODULE 10"]
    );
}

/// Findings for a module with one user and a text of its secrets file.
fn with_text(users: &str, path: &str, text: &str) -> Vec<String> {
    let config = format!("{}auth users = {users}\nsecrets file = /etc/s\n", module());
    let secrets = [SecretsText::new(path, text.as_bytes())];
    list_with(config.as_bytes(), &secrets, &quiet())
}

#[test]
fn texts_of_the_file() {
    let good = format!("# users\nann:{GOOD}\n");
    assert!(with_text("ann", "/etc/s", &good).is_empty());
    assert_eq!(
        with_text("ann", "/etc/t", &good),
        ["info SECRETS-NOT-SEEN 10", "low SECRETS-UNNAMED s1:-"]
    );
    assert_eq!(
        with_text("ann", "/etc/s", &format!("bob:{GOOD}\n")),
        ["low USER-WITHOUT-SECRET 9", "low SECRET-UNUSED s1:1"]
    );
    assert_eq!(
        with_text("ann", "/etc/s", "# x\nann:secret\nann:short1\n:x\n"),
        [
            "high SECRET-EXAMPLE s1:2",
            "medium SECRET-WEAK s1:3",
            "low SECRETS-LINE-UNCLEAR s1:4"
        ]
    );
    assert_eq!(
        with_text("ann", "/etc/s", &format!("ann:{GOOD}\r\n")),
        ["low SECRETS-LINE-UNCLEAR s1:1"]
    );
    assert_eq!(with_text("ann", "/etc/s", "ann\0"), ["high ENCODING s1:-"]);
}

#[test]
fn groups_and_patterns() {
    let text = format!("@staff:{GOOD}\n@old:{GOOD}\nbob:{GOOD}\n");
    assert_eq!(
        with_text("@staff:ro", "/etc/s", &text),
        ["low SECRET-UNUSED s1:2"]
    );
    let text = format!("ann:{GOOD}\nbob:{GOOD}\neve:{GOOD}\n");
    assert_eq!(
        with_text("a* eve:deny b?b", "/etc/s", &text),
        ["low SECRET-UNUSED s1:3"]
    );
}

#[test]
fn one_file_for_two_modules() {
    let config = format!(
        "secrets file = /etc/s\n{}auth users = ann\n[n]\npath = /srv/n\nauth users = bob\n",
        module()
    );
    let text = format!("ann:{GOOD}\nbob:{GOOD}\n");
    let secrets = [SecretsText::new("/etc/s", text.as_bytes())];
    assert!(list_with(config.as_bytes(), &secrets, &quiet()).is_empty());
}

#[test]
fn a_long_secrets_text_is_cut() {
    let text = format!("ann:{GOOD}\n{}", "#\n".repeat(33_000));
    assert_eq!(with_text("ann", "/etc/s", &text), ["high TOO-LARGE s1:-"]);
}

#[test]
fn digests() {
    let found = |policy: Policy<'_>, digest: &str| {
        let config = format!(
            "{}auth users = ann\nsecrets file = /etc/s\n{digest}",
            module()
        );
        some(&config, &policy, &["LOGIN-DIGEST"])
    };
    let version = |minor, patch| Policy::new().with_version(Version::new(3, minor, patch));
    assert_eq!(found(version(2, 6), ""), ["medium LOGIN-DIGEST 7"]);
    assert_eq!(found(Policy::new(), ""), ["low LOGIN-DIGEST 7"]);
    assert_eq!(found(version(2, 8), ""), ["info LOGIN-DIGEST 7"]);
    assert_eq!(found(version(5, 2), "auth digest = sha1\n"), ["low LOGIN-DIGEST 11"]);
    assert_eq!(found(version(5, 2), "auth digest = md5\n"), ["medium LOGIN-DIGEST 11"]);
    assert!(found(version(5, 2), "auth digest = sha256\n").is_empty());
    assert_eq!(
        found(Policy::new(), "auth digest = sha256\n"),
        ["low LOGIN-DIGEST 11"]
    );
    // This version does not have the setting.
    assert_eq!(
        found(version(2, 8), "auth digest = sha256\n"),
        ["info LOGIN-DIGEST 7"]
    );
    assert!(found(quiet(), "").is_empty());
}
