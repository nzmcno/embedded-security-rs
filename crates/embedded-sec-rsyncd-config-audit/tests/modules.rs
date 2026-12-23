//! Who reads and writes, paths, hosts, users of the system, chroot, links,
//! options and commands.

mod common;

use common::{check, quiet, some, HEAD, PATH};
use embedded_sec_rsyncd_config_audit::{Policy, Version};

/// Text up to line 8. More text begins at line 9.
fn module() -> String {
    format!("{HEAD}{PATH}")
}

#[test]
fn reading_and_writing() {
    check(
        &module(),
        &[
            ("", &["low OPEN-READ 7"]),
            ("read only = no\n", &["medium OPEN-WRITE 9", "low OPEN-READ 7"]),
            (
                "read only = no\nhosts allow = *\n",
                &[
                    "high OPEN-WRITE 9",
                    "medium OPEN-READ 7",
                    "medium HOSTS-WIDE 10",
                ],
            ),
            ("write only = yes\nread only = no\n", &["medium OPEN-WRITE 10"]),
            (
                "read only = maybe\n",
                &[
                    "medium VALUE-UNCLEAR 9",
                    "medium OPEN-WRITE 9",
                    "low OPEN-READ 7",
                ],
            ),
            (
                "read only = no\ntransfer logging = no\n",
                &["medium OPEN-WRITE 9", "low OPEN-READ 7", "info NOT-LOGGED 10"],
            ),
        ],
    );
}

#[test]
fn closed_modules() {
    check(
        &module(),
        &[
            ("max connections = -1\nread only = no\n", &["info MODULE-OFF 9"]),
            ("auth users = ann:deny\n", &["info MODULE-OFF 9"]),
            ("write only = yes\n", &["info MODULE-OFF 9"]),
            (
                "hosts allow =\nhosts deny = *\n",
                &["medium VALUE-UNCLEAR 9", "info MODULE-OFF 10"],
            ),
        ],
    );
}

#[test]
fn paths() {
    check(
        HEAD,
        &[
            ("", &["low NO-PATH 7", "low OPEN-READ 7"]),
            (
                "path = /etc/x\n",
                &["low OPEN-READ 7", "medium PATH-SENSITIVE 8"],
            ),
            ("path = /\n", &["low OPEN-READ 7", "medium PATH-SENSITIVE 8"]),
            (
                "path = /etc\nhosts allow = *\n",
                &[
                    "medium OPEN-READ 7",
                    "high PATH-SENSITIVE 8",
                    "medium HOSTS-WIDE 9",
                ],
            ),
            (
                "path = /etc\nread only = no\n",
                &[
                    "medium OPEN-WRITE 9",
                    "low OPEN-READ 7",
                    "high PATH-SENSITIVE 8",
                ],
            ),
            ("path = /usr/bin\n", &["low OPEN-READ 7"]),
            (
                "path = /usr/bin\nread only = 0\n",
                &[
                    "medium OPEN-WRITE 9",
                    "low OPEN-READ 7",
                    "high PATH-SENSITIVE 8",
                ],
            ),
            (
                "path = /\nauth users = ann\nsecrets file = /srv/s\n",
                &[
                    "medium PATH-SENSITIVE 8",
                    "medium SECRETS-IN-MODULE 10",
                    "info SECRETS-NOT-SEEN 10",
                ],
            ),
            (
                "path = /home/ann\nauth users = ann\nsecrets file = /srv/s\n",
                &["low PATH-SENSITIVE 8", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "path = /home/ann\nauth users = ann\nsecrets file = /srv/s\nread only = no\n",
                &["medium PATH-SENSITIVE 8", "info SECRETS-NOT-SEEN 10"],
            ),
            (
                "path = /home/%RSYNC_USER_NAME%\n",
                &[
                    "low VALUE-VARIABLE 8",
                    "low OPEN-READ 7",
                    "medium PATH-SENSITIVE 8",
                ],
            ),
            ("path = srv\n", &["medium VALUE-UNCLEAR 8", "low OPEN-READ 7"]),
        ],
    );
}

#[test]
fn a_missing_path_was_dangerous_once() {
    let old = quiet().with_version(Version::new(3, 0, 7));
    assert_eq!(some("[m]\n", &old, &["NO-PATH"]), ["medium NO-PATH 1"]);
    assert_eq!(some("[m]\n", &Policy::new(), &["NO-PATH"]), ["medium NO-PATH 1"]);
}

#[test]
fn hosts() {
    check(
        &module(),
        &[
            ("hosts deny = *\n", &["low OPEN-READ 7"]),
            ("hosts deny = *, old.example\n", &["low OPEN-READ 7"]),
            // All clients of the tunnel have this address.
            ("hosts allow = 127.0.0.1\n", &["medium OPEN-READ 7"]),
            (
                "hosts allow = 0/0\n",
                &[
                    "medium VALUE-UNCLEAR 9",
                    "medium OPEN-READ 7",
                    "medium HOSTS-WIDE 9",
                ],
            ),
            (
                "hosts allow = nas*\n",
                &[
                    "medium OPEN-READ 7",
                    "medium HOSTS-WIDE 9",
                    "low HOSTS-BY-NAME 9",
                ],
            ),
            (
                "hosts deny = *.*\n",
                &[
                    "medium OPEN-READ 7",
                    "medium HOSTS-GAP 9",
                    "medium HOSTS-BY-NAME 9",
                ],
            ),
            (
                "hosts deny = 192.0.2.128/25\n",
                &["medium OPEN-READ 7", "medium HOSTS-GAP 9"],
            ),
            (
                "hosts deny = 0.0.0.0/0\n",
                &["medium OPEN-READ 7", "medium HOSTS-GAP 9"],
            ),
            (
                "hosts allow = nas.example\n",
                &["low OPEN-READ 7", "low HOSTS-BY-NAME 9"],
            ),
            (
                "hosts deny = *.example\n",
                &[
                    "medium OPEN-READ 7",
                    "medium HOSTS-GAP 9",
                    "medium HOSTS-BY-NAME 9",
                ],
            ),
            (
                "hosts allow = 192.168.1.\n",
                &["medium VALUE-UNCLEAR 9", "low OPEN-READ 7"],
            ),
            (
                "hosts allow = %CLIENTS%\n",
                &[
                    "medium VALUE-VARIABLE 9",
                    "medium OPEN-READ 7",
                    "medium HOSTS-WIDE 9",
                ],
            ),
            (
                "hosts allow =\n",
                &[
                    "medium VALUE-UNCLEAR 9",
                    "medium OPEN-READ 7",
                    "medium NO-HOST-LIMIT 9",
                ],
            ),
            (
                "hosts allow =\nhosts deny = 192.0.2.1\n",
                &[
                    "medium VALUE-UNCLEAR 9",
                    "medium OPEN-READ 7",
                    "medium HOSTS-DENY-ONLY 10",
                ],
            ),
        ],
    );
}

#[test]
fn users_of_the_system() {
    check(
        &module(),
        &[
            ("uid = 0\n", &["low OPEN-READ 7", "medium RUNS-AS-ROOT 9"]),
            (
                "uid = root\nread only = no\n",
                &[
                    "medium OPEN-WRITE 10",
                    "low OPEN-READ 7",
                    "high RUNS-AS-ROOT 9",
                ],
            ),
            (
                "uid = root\ngid = root\n",
                &["low OPEN-READ 7", "medium RUNS-AS-ROOT 9"],
            ),
            (
                "gid = users, root\n",
                &["low OPEN-READ 7", "low GROUP-ROOT 9"],
            ),
            (
                "gid = 0\nread only = no\n",
                &[
                    "medium OPEN-WRITE 10",
                    "low OPEN-READ 7",
                    "medium GROUP-ROOT 9",
                ],
            ),
            ("uid = nobody\ngid = nogroup\n", &["low OPEN-READ 7"]),
        ],
    );
}

#[test]
fn chroot_and_links() {
    check(
        &module(),
        &[
            ("munge symlinks = no\n", &["low OPEN-READ 7"]),
            ("use chroot = no\n", &["low OPEN-READ 7", "low CHROOT-OFF 9"]),
            (
                "use chroot =\n",
                &["medium VALUE-UNCLEAR 9", "low OPEN-READ 7", "low CHROOT-OFF 9"],
            ),
            (
                "use chroot = no\nmunge symlinks = no\n",
                &["low OPEN-READ 7", "low CHROOT-OFF 9", "low LINKS-NOT-MUNGED 10"],
            ),
            (
                "use chroot = no\nmunge symlinks = no\nread only = no\n",
                &[
                    "medium OPEN-WRITE 11",
                    "low OPEN-READ 7",
                    "medium CHROOT-OFF 9",
                    "medium LINKS-NOT-MUNGED 10",
                ],
            ),
            (
                "insecure links = yes\n",
                &["low OPEN-READ 7", "medium INSECURE-LINKS 9"],
            ),
            (
                "insecure links = yes\nread only = no\n",
                &[
                    "medium OPEN-WRITE 10",
                    "low OPEN-READ 7",
                    "high INSECURE-LINKS 9",
                ],
            ),
        ],
    );
    check(
        HEAD,
        &[(
            "path = /srv/./m\nmunge symlinks = 0\n",
            &["low OPEN-READ 7", "low LINKS-NOT-MUNGED 9"],
        )],
    );
}

#[test]
fn chroot_depends_on_the_version() {
    const UNSET: &str = "[m]\npath = /srv/m\nmunge symlinks = no\nread only = no\n";
    let off = format!("{UNSET}use chroot = no\n");
    let found = |config: &str, policy: Policy<'_>| some(config, &policy, &["CHROOT", "LINKS"]);
    let version = |minor, patch| Policy::new().with_version(Version::new(3, minor, patch));

    let may_fail = ["info CHROOT-MAY-FAIL 1", "medium LINKS-NOT-MUNGED 3"];
    assert_eq!(found(UNSET, version(5, 2)), may_fail);
    assert_eq!(found(UNSET, version(2, 7)), may_fail);
    assert_eq!(found(UNSET, Policy::new()), may_fail);
    assert!(found(UNSET, version(2, 6)).is_empty());

    let old = ["medium CHROOT-OFF 5", "high LINKS-NOT-MUNGED 3"];
    assert_eq!(found(&off, version(2, 6)), old);
    assert_eq!(found(&off, version(4, 4)), old);
    assert_eq!(found(&off, Policy::new()), old);
    let hardened = ["medium CHROOT-OFF 5", "medium LINKS-NOT-MUNGED 3"];
    assert_eq!(found(&off, version(2, 8)), hardened);
}

#[test]
fn options_and_filters() {
    check(
        &module(),
        &[
            (
                "read only = no\nrefuse options =\n",
                &["medium OPEN-WRITE 9", "low OPEN-READ 7", "low DELETE-ALLOWED 10"],
            ),
            (
                "refuse options = delete !write-devices\n",
                &["low OPEN-READ 7", "medium DEVICES-ALLOWED 9"],
            ),
            (
                "read only = no\nrefuse options = delete !write-devices\n",
                &["medium OPEN-WRITE 9", "low OPEN-READ 7", "high DEVICES-ALLOWED 10"],
            ),
            (
                "uid = root\nrefuse options = !copy-devices\n",
                &[
                    "low OPEN-READ 7",
                    "medium RUNS-AS-ROOT 9",
                    "high DEVICES-ALLOWED 10",
                ],
            ),
            (
                "exclude = /keys\n",
                &["low OPEN-READ 7", "low FILTER-NOT-PROTECTION 9"],
            ),
            ("filter =\n", &["low OPEN-READ 7"]),
            ("incoming chmod = a+w\n", &["low OPEN-READ 7"]),
            (
                "read only = no\nincoming chmod = a+w\n",
                &["medium OPEN-WRITE 9", "low OPEN-READ 7", "medium INCOMING-MODE 10"],
            ),
        ],
    );
}

#[test]
fn commands() {
    check(
        &module(),
        &[
            ("pre-xfer exec =\n", &["low OPEN-READ 7"]),
            (
                "pre-xfer exec = /usr/bin/x\n",
                &["low OPEN-READ 7", "info COMMAND-RUNS 9"],
            ),
            (
                "post-xfer exec = /tmp/x\n",
                &[
                    "low OPEN-READ 7",
                    "info COMMAND-RUNS 9",
                    "high COMMAND-REPLACEABLE 9",
                ],
            ),
            (
                "pre-xfer exec = /bin/sh /srv/m/x\nread only = no\n",
                &[
                    "medium OPEN-WRITE 10",
                    "low OPEN-READ 7",
                    "info COMMAND-RUNS 9",
                    "medium COMMAND-REPLACEABLE 9",
                    "medium COMMAND-OPEN 9",
                ],
            ),
            (
                "early exec = /usr/bin/x\n",
                &[
                    "low OPEN-READ 7",
                    "info COMMAND-RUNS 9",
                    "medium COMMAND-OPEN 9",
                ],
            ),
            (
                "name converter = /usr/bin/x %RSYNC_HOST_NAME%\n",
                &[
                    "low OPEN-READ 7",
                    "info COMMAND-RUNS 9",
                    "medium COMMAND-VARIABLE 9",
                ],
            ),
        ],
    );
    let config = "[m]\npost-xfer exec = /usr/bin/x %RSYNC_REQUEST%\n";
    assert_eq!(
        some(config, &Policy::new(), &["COMMAND-VARIABLE"]),
        ["high COMMAND-VARIABLE 2"]
    );
}

#[test]
fn variables_that_clients_do_not_influence() {
    let found = |proxy: &str, path: &str, variables: &str| {
        let config = format!("{proxy}\n[m]\npath = {path}\npost-xfer exec = /x {variables}\n");
        some(&config, &quiet(), &["COMMAND-VARIABLE"])
    };
    let own = "%RSYNC_PID% %RSYNC_MODULE_NAME% %RSYNC_MODULE_PATH% %RSYNC_HOST_ADDR%";
    let line = ["medium COMMAND-VARIABLE 4"];
    assert!(found("", "/srv/m", own).is_empty());
    assert_eq!(found("", "/srv/m", &format!("{own} %RSYNC_ARG1%")), line);
    assert_eq!(found("", "/srv/%RSYNC_USER_NAME%", own), line);
    assert_eq!(found("proxy protocol = yes", "/srv/m", own), line);
}
