//! The typical texts of the README, and the texts of the example.

mod common;

use common::{found, in_exports, VERSION};
use embedded_sec_nfs_exports_audit::{audit_files, Findings, Setup, SourceFile};

fn check(text: &str, expected: &str) {
    let setup = Setup::new().with_version(VERSION);
    assert_eq!(in_exports(&[text.as_bytes()], &setup), expected, "{text}");
}

#[test]
fn network_storage() {
    check(
        "/srv/data 192.168.1.0/24(rw,sync,root_squash)\n",
        "medium SEC-SYS 0:1, low SUBTREE 0:1",
    );
}

#[test]
fn media_for_reading() {
    check(
        "/srv/media 192.168.1.0/24(ro,all_squash)\n",
        "low SEC-SYS 0:1, low SUBTREE 0:1",
    );
}

#[test]
fn root_directory_of_a_board() {
    check(
        "/srv/board 192.168.1.50(rw,sync,no_root_squash)\n",
        "medium ROOT 0:1, medium SEC-SYS 0:1, low SUBTREE 0:1",
    );
}

#[test]
fn kerberos() {
    check(
        "/srv/data 192.168.1.0/24(rw,sync,sec=krb5p)\n",
        "low SUBTREE 0:1",
    );
}

#[test]
fn careless() {
    check(
        "/ *(rw,no_root_squash,insecure)\n",
        "high EVERYONE-WRITE 0:1, high ROOT 0:1, medium SEC-SYS 0:1, low INSECURE 0:1, \
         high PATH-SYSTEM 0:1",
    );
}

/// The texts of `examples/audit_texts.rs`.
#[test]
fn example() {
    let files = [
        SourceFile::exports(
            "/etc/exports",
            b"/srv/records 192.168.1.20(rw,sync)\n/srv/records/public 192.168.1.0/24 (ro)\n",
        ),
        SourceFile::nfs_conf("/etc/nfs.conf", b"[nfsd]\nvers3=n\nudp=n\n"),
    ];
    let setup = Setup::new()
        .with_version(VERSION)
        .with_file_system_roots(&["/srv/records"]);
    let findings: Findings<32> = audit_files(&files, &setup);
    assert_eq!(
        found(&findings),
        "info EVERY-ADDRESS -, medium SEC-SYS 0:1, low SEC-SYS 0:2, \
         medium BLANK-BEFORE-BRACKET 0:2, medium EVERYONE-READ 0:2, low SEC-SYS 0:2, \
         low SUBTREE 0:2, medium SHARE-NESTED 0:2 < 0:1"
    );
}
