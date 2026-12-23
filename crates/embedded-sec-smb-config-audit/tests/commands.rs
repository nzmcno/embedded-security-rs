//! Programs that the server starts.

mod common;

use common::{check_global, check_share, samba, POLICY};

#[test]
fn global_commands() {
    check_global(
        &POLICY,
        &[
            ("panic action =", &[]),
            (
                "panic action = /bin/sleep 90000",
                &["medium SMB-COMMAND-ROOT 7"],
            ),
            (
                "message command = /usr/bin/note %s",
                &["info SMB-COMMAND 7", "medium SMB-COMMAND-INPUT 7"],
            ),
            (
                "username map script = /etc/samba/map.sh",
                &["medium SMB-COMMAND-ROOT 7", "medium SMB-COMMAND-INPUT 7"],
            ),
            (
                "add user script = /usr/sbin/useradd %u",
                &["medium SMB-COMMAND-ROOT 7", "medium SMB-COMMAND-INPUT 7"],
            ),
            (
                "shutdown script = sh -c '/tmp/stop'",
                &["medium SMB-COMMAND-ROOT 7", "high SMB-COMMAND-REPLACEABLE 7"],
            ),
            // The program needs a second setting.
            (
                "passwd program = /usr/bin/passwd %u",
                &["info SMB-COMMAND 7"],
            ),
            (
                "passwd program = /usr/bin/passwd %u\nunix password sync = yes",
                &["medium SMB-COMMAND-ROOT 7"],
            ),
        ],
    );
}

#[test]
fn commands_of_shares() {
    check_share(
        &POLICY,
        &[
            (
                "preexec = echo %m",
                &["info SMB-COMMAND 10", "medium SMB-COMMAND-INPUT 10"],
            ),
            (
                "root preexec = echo %m",
                &["medium SMB-COMMAND-ROOT 10", "high SMB-COMMAND-INPUT 10"],
            ),
            (
                "root preexec = %P/start",
                &["medium SMB-COMMAND-ROOT 10", "high SMB-COMMAND-REPLACEABLE 10"],
            ),
            ("print command = lpr %s", &["info SMB-COMMAND 10"]),
        ],
    );
}

#[test]
fn commands_of_the_advisories() {
    let check_password = "check password script = /usr/bin/check %u";
    let print = "print command = lpr -J%J %s";
    for (policy, input) in [
        (POLICY, "high SMB-COMMAND-INPUT 7"),
        (samba(4, 24, 2), "high SMB-COMMAND-INPUT 7"),
        (samba(4, 24, 3), "medium SMB-COMMAND-INPUT 7"),
    ] {
        check_global(
            &policy,
            &[
                (check_password, &["medium SMB-COMMAND-ROOT 7", input]),
                (print, &["info SMB-COMMAND 7", input]),
            ],
        );
    }
    check_global(
        &POLICY,
        &[(
            "printing = cups\nprint command = lpr -J%J %s",
            &["info SMB-COMMAND 8", "medium SMB-COMMAND-INPUT 8"],
        )],
    );
}
