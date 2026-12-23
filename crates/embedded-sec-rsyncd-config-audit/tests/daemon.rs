//! Version, proxy, things that are reported once, and whole files.

mod common;

use common::{list, list_with, quiet, some, CURRENT, EVERYTHING, EVERY_SECRET, PUBLIC};
use embedded_sec_rsyncd_config_audit::{audit, FindingKind, Policy, Reach, Severity, Version};

/// A usual public mirror.
const MIRROR: &str = "uid = nobody\n\
                      use chroot = yes\n\
                      max connections = 20\n\
                      [mirror]\n\
                      path = /srv/mirror\n";

#[test]
fn a_public_mirror_is_fine() {
    let policy = Policy::new()
        .with_version(CURRENT)
        .with_public_modules(&["mirror"]);
    assert_eq!(list(MIRROR, &policy), ["info OPEN-READ 4"]);
    let findings = audit::<8>(MIRROR.as_bytes(), &[], &policy);
    assert_eq!(findings.highest_severity(), Some(Severity::Info));

    let writable = format!("{MIRROR}read only = no\nrefuse options = delete\n");
    assert_eq!(
        list(&writable, &policy),
        [
            "high OPEN-WRITE 6",
            "medium OPEN-READ 4",
            "medium NO-HOST-LIMIT 4",
            "medium NOT-ENCRYPTED 4",
            "info NOT-LOGGED 4",
            "info LISTED 4"
        ]
    );
    let private = MIRROR.replace("/srv/mirror", "/etc");
    assert_eq!(
        list(&private, &policy),
        ["medium OPEN-READ 4", "high PATH-SENSITIVE 5"]
    );
    let deny = format!("{MIRROR}hosts deny = 192.0.2.1\nexclude = .tmp\n");
    assert_eq!(
        list(&deny, &policy),
        [
            "info OPEN-READ 4",
            "info HOSTS-DENY-ONLY 6",
            "info FILTER-NOT-PROTECTION 7"
        ]
    );
}

#[test]
fn a_mirror_without_a_policy_is_not_high() {
    assert_eq!(
        list(MIRROR, &Policy::new().with_version(CURRENT)),
        [
            "medium OPEN-READ 4",
            "medium NO-HOST-LIMIT 4",
            "medium NOT-ENCRYPTED 4",
            "info LISTED 4"
        ]
    );
}

#[test]
fn a_simple_backup_box() {
    let config = "[backup]\npath = /mnt/disk\nread only = no\nuid = root\n";
    assert_eq!(
        list(config, &Policy::new()),
        [
            "high OPEN-WRITE 3",
            "medium OPEN-READ 1",
            "medium NO-HOST-LIMIT 1",
            "high RUNS-AS-ROOT 4",
            "info CHROOT-MAY-FAIL 1",
            "low DELETE-ALLOWED 1",
            "low VERSION-UNKNOWN -",
            "medium NOT-ENCRYPTED 1",
            "low NO-CONNECTION-LIMIT 1",
            "info NOT-LOGGED 1",
            "info LISTED 1"
        ]
    );
}

#[test]
fn the_example_of_the_readme() {
    let policy = Policy::new()
        .with_version(Version::new(3, 4, 1))
        .with_public_modules(&["pictures"])
        .with_reach(Reach::LocalNetwork);
    let config = include_str!("../examples/rsyncd.conf");
    assert_eq!(
        list(config, &policy),
        [
            "medium HOSTS-GAP 13",
            "info SECRETS-NOT-SEEN 11",
            "low DELETE-ALLOWED 7",
            "info OPEN-READ 15",
            "high VERSION-VULNERABLE -",
            "low NOT-ENCRYPTED 7",
            "info LOGIN-DIGEST 7",
            "info NOT-LOGGED 7",
            "info LISTED 7"
        ]
    );
}

#[test]
fn names_of_the_policy() {
    let policy = quiet().with_public_modules(&["mirror", "Mirror", "old"]);
    let findings = audit::<8>(MIRROR.as_bytes(), &[], &policy);
    let counts: Vec<_> = findings
        .iter()
        .map(|finding| (finding.kind, finding.count))
        .collect();
    assert_eq!(
        counts,
        [
            (FindingKind::OpenRead, 1),
            (FindingKind::PublicNameUnused, 2)
        ]
    );
}

#[test]
fn versions() {
    let found = |version| some("", &quiet().with_version(version), &["VERSION"]);
    assert_eq!(found(Version::new(3, 2, 7)), ["high VERSION-VULNERABLE -"]);
    assert_eq!(found(Version::new(3, 4, 4)), ["high VERSION-VULNERABLE -"]);
    assert_eq!(found(Version::new(3, 5, 1)), ["medium VERSION-VULNERABLE -"]);
    assert!(found(Version::new(3, 2, 8)).is_empty());
    assert!(found(CURRENT).is_empty());
    assert_eq!(some("", &Policy::new(), &["VERSION"]), ["low VERSION-UNKNOWN -"]);
}

#[test]
fn proxy_protocol() {
    const PROXY: &str = "proxy protocol = yes\n";
    let hosts = |list: &str| format!("{PROXY}proxy protocol hosts = {list}\n");
    let found = |config: &str, policy: Policy<'_>| some(config, &policy, &["PROXY", "TOO-NEW"]);
    let old = quiet().with_version(Version::new(3, 4, 4));

    assert_eq!(found(PROXY, quiet()), ["low PROXY-WITHOUT-HOSTS 1"]);
    assert!(found(&hosts("127.0.0.1"), quiet()).is_empty());
    assert_eq!(found(&hosts("*"), quiet()), ["high PROXY-PROTOCOL 1"]);
    assert_eq!(found(PROXY, Policy::new()), ["high PROXY-PROTOCOL 1"]);
    assert_eq!(
        found(&hosts("127.0.0.1"), Policy::new()),
        ["medium PROXY-PROTOCOL 1"]
    );
    assert_eq!(
        found(&hosts("127.0.0.1"), old),
        ["medium SETTING-TOO-NEW 2", "high PROXY-PROTOCOL 1"]
    );
    assert!(found("proxy protocol = no\n", Policy::new()).is_empty());
}

#[test]
fn encryption() {
    let found = |config: &str, reach| {
        let policy = Policy::new().with_reach(reach);
        some(config, &policy, &["NOT-ENCRYPTED"])
    };
    assert_eq!(found(MIRROR, Reach::Unknown), ["medium NOT-ENCRYPTED 4"]);
    assert_eq!(found(MIRROR, Reach::OtherNetworks), ["medium NOT-ENCRYPTED 4"]);
    assert_eq!(found(MIRROR, Reach::LocalNetwork), ["low NOT-ENCRYPTED 4"]);
    assert!(found(MIRROR, Reach::Tunnel).is_empty());
}

#[test]
fn a_daemon_for_this_machine_only() {
    let config = format!("address = 127.0.0.1\n{MIRROR}list = no\n");
    let policy = Policy::new().with_version(CURRENT);
    assert_eq!(list(&config, &policy), ["low OPEN-READ 5"]);
    // A tunnel that ends on this machine lets others in.
    assert_eq!(list(&config, &quiet()), ["medium OPEN-READ 5"]);
    let config = format!("{MIRROR}list = no\nhosts allow = ::1\n");
    assert_eq!(list(&config, &policy), ["low OPEN-READ 4"]);
}

#[test]
fn a_proxy_on_this_machine_lets_others_in() {
    let config = format!("address = 127.0.0.1\nproxy protocol = yes\n{MIRROR}list = no\n");
    assert_eq!(
        list(&config, &Policy::new().with_version(CURRENT)),
        [
            "medium OPEN-READ 6",
            "medium NO-HOST-LIMIT 6",
            "low PROXY-WITHOUT-HOSTS 2",
            "medium NOT-ENCRYPTED 6"
        ]
    );
}

#[test]
fn things_that_are_reported_once() {
    let config = "[a]\npath = /srv/a\n[b]\npath = /srv/b\n[c]\npath = /srv/c\nlist = no\n";
    let findings = audit::<64>(config.as_bytes(), &[], &Policy::new());
    let count = |kind| {
        let found = findings.iter().find(|finding| finding.kind == kind);
        found.map(|finding| (finding.module, finding.line, finding.count))
    };
    assert_eq!(count(FindingKind::Listed), Some((Some(1), Some(1), 2)));
    assert_eq!(count(FindingKind::NotEncrypted), Some((Some(1), Some(1), 3)));
    assert_eq!(count(FindingKind::NoConnectionLimit), Some((Some(1), Some(1), 3)));
}

#[test]
fn every_kind_can_be_found() {
    let policy = Policy::new().with_public_modules(PUBLIC);
    let old = policy.with_version(Version::new(3, 4, 4));
    let new = policy.with_version(CURRENT);
    let mut found = Vec::new();
    for policy in [policy, old, new] {
        found.extend(list_with(EVERYTHING.as_bytes(), &EVERY_SECRET, &policy));
    }
    let long = format!("filter = {}\n#{}\n", "a ".repeat(129), "#".repeat(70_000));
    found.extend(list(&long, &policy));
    found.extend(list("\0", &policy));
    let many: String = (0..65).map(|number| format!("[m{number}]\n")).collect();
    found.extend(list(&many, &policy));
    for kind in FindingKind::ALL {
        let code = kind.code().trim_start_matches("RSY-");
        let is_found = found.iter().any(|line| line.split(' ').nth(1) == Some(code));
        assert!(is_found, "{code}");
    }
}
