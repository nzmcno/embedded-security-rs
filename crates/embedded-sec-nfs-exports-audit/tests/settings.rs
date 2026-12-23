//! `nfs.conf`, and what it means for the shares.

mod common;

use common::{found, in_conf, known, with_settings, QUIET_CONF, QUIET_EXPORTS};
use embedded_sec_nfs_exports_audit::{audit_files, Findings, Setup, SourceFile, Version};

fn check(cases: &[(&str, &str)]) {
    for (lines, expected) in cases {
        assert_eq!(with_settings(lines), *expected, "{lines}");
    }
}

fn unknown() -> Setup<'static> {
    Setup::new().with_file_system_roots(&["/srv"])
}

#[test]
fn defaults() {
    assert_eq!(with_settings(""), "");
    assert_eq!(in_conf("", &known()), "low VERSION-3 -, info EVERY-ADDRESS -");
    assert_eq!(in_conf(QUIET_CONF, &unknown()), "info UDP -");
    assert_eq!(
        in_conf(QUIET_CONF, &unknown().with_version(Version::new(2, 2, 0))),
        "low UDP -"
    );
}

#[test]
fn versions_and_protocols() {
    check(&[
        ("vers2=y", "info VERSION-2 1:4"),
        ("vers4=n", "low NO-VERSION-4 1:4"),
        ("vers4=n\nvers4.2=y", ""),
        ("udp=y", "low UDP 1:4"),
        ("UDP = No", ""),
        ("rdma=y", "info RDMA 1:4"),
        ("rdma=nfsrdma", "info RDMA 1:4"),
        ("rdma=n", ""),
        ("[gssd]\navoid-dns=0", "low GSSD-DNS 1:5"),
        ("[gssd]\navoid-dns=1", ""),
    ]);
    assert_eq!(
        in_conf(
            &format!("{QUIET_CONF}vers2=y"),
            &known().with_version(Version::new(2, 6, 0))
        ),
        "medium VERSION-2 1:4"
    );
}

/// With some versions, `vers4=n` also turned off 4.2 although it was switched on.
#[test]
fn version_4_off_and_a_minor_one_on() {
    let text = format!("{QUIET_CONF}vers4=n\nvers4.2=y");
    for (version, expected) in [
        (Version::new(2, 7, 1), ""),
        (Version::new(2, 8, 1), "low NO-VERSION-4 1:4"),
        (Version::new(2, 8, 2), "low NO-VERSION-4 1:4"),
        (Version::new(2, 8, 3), ""),
    ] {
        assert_eq!(in_conf(&text, &known().with_version(version)), expected);
    }
    assert_eq!(
        in_conf(&text, &unknown()),
        "low NO-VERSION-4 1:4, info UDP -"
    );
}

#[test]
fn addresses() {
    for (hosts, expected) in [
        ("10.0.0.1", ""),
        ("10.0.0.1,fd00::1", ""),
        ("10.0.0.1, 0.0.0.0", "info EVERY-ADDRESS 1:3"),
        ("::", "info EVERY-ADDRESS 1:3"),
        ("::0", "info EVERY-ADDRESS 1:3"),
        ("[::]", "info EVERY-ADDRESS 1:3"),
        ("*", "info EVERY-ADDRESS 1:3"),
        ("10.0.0.1,", "info EVERY-ADDRESS 1:3"),
        ("$ADDRESS", "medium CONF-VARIABLE 1:3, info EVERY-ADDRESS 1:3"),
    ] {
        let text = format!("[nfsd]\nvers3=n\nhost={hosts}\n");
        assert_eq!(in_conf(&text, &known()), expected, "{hosts}");
    }
}

#[test]
fn values() {
    check(&[
        ("vers3=n", ""),
        (
            "vers3=y",
            "medium CONF-REPEATED(vers3) 1:4 < 1:2, low VERSION-3 1:4",
        ),
        ("udp=maybe", "medium CONF-VALUE(udp) 1:4, low UDP 1:4"),
        ("udp=$X", "medium CONF-VARIABLE 1:4, low UDP 1:4"),
        ("udp='n", "medium CONF-LINE 1:4, low UDP 1:4"),
        ("udp='n' x", "medium CONF-LINE 1:4, low UDP 1:4"),
        ("udp=n # x", "low CONF-COMMENT 1:4"),
        ("udp=\"n\" ; x", "low CONF-COMMENT 1:4"),
        ("udp=", "low CONF-EMPTY 1:4"),
        ("udp= # x", "low CONF-COMMENT 1:4, low CONF-EMPTY 1:4"),
        ("threads=8\\", "medium CONF-LINE 1:4"),
    ]);
}

#[test]
fn lines() {
    check(&[
        ("# x\n; x\n\n debug = all", ""),
        ("[environment]\nANY=1", ""),
        ("[nfsdcld]\nstoragedir = /var/lib/nfs/nfsdcld\ndebug = 1", ""),
        ("threads", "medium CONF-LINE 1:4"),
        ("treads=8", "medium CONF-NAME 1:4"),
        ("[nfsdd]\nudp=y", "low CONF-SECTION 1:4"),
        ("[ gssd ]\navoid-dns=n", "medium CONF-SECTION 1:4, low GSSD-DNS 1:5"),
        ("[gssd] x", "medium CONF-SECTION 1:4"),
        ("[gssd\navoid-dns=n", "medium CONF-LINE 1:4"),
        ("include = /etc/more", "medium INCLUDE 1:4"),
        ("include = -/etc/more", "medium INCLUDE 1:4"),
    ]);
    assert_eq!(
        in_conf(&format!("udp=y\n{QUIET_CONF}"), &known()),
        "medium CONF-OUTSIDE 1:1"
    );
}

#[test]
fn directory_before_all_paths() {
    check(&[
        (
            "[exports]\nrootdir=/data",
            "info ROOTDIR 1:5, low SUBTREE 0:1",
        ),
        // `/etc` in front of `/srv`.
        (
            "[exports]\nrootdir=/etc/",
            "info ROOTDIR 1:5, medium PATH-SYSTEM 0:1, low SUBTREE 0:1",
        ),
        ("[exports]\nrootdir=/", "info ROOTDIR 1:5"),
        ("[exports]\nrootdir=data", "medium CONF-VALUE(rootdir) 1:5"),
        ("[exports]\nrootdir=/a/../b", "info ROOTDIR 1:5, high PATH-DOTS 0:1, low SUBTREE 0:1"),
    ]);
    // A longer one is not used.
    let with_length =
        |length: usize| with_settings(&format!("[exports]\nrootdir=/{}", "a".repeat(length - 1)));
    assert_eq!(with_length(256), "info ROOTDIR 1:5, low SUBTREE 0:1");
    assert_eq!(with_length(257), "medium CONF-VALUE(rootdir) 1:5");
}

/// `rootdir` has an effect since 2.4.1. Without a version, the worse directory counts.
#[test]
fn directory_before_all_paths_by_version() {
    let audit = |path: &str, setup: &Setup<'_>| {
        let exports = format!("{path} 10.0.0.5(ro,sync,sec=krb5p)\n");
        let conf = format!("{QUIET_CONF}[exports]\nrootdir=/data\n");
        let files = [
            SourceFile::exports("/etc/exports", exports.as_bytes()),
            SourceFile::nfs_conf("/etc/nfs.conf", conf.as_bytes()),
        ];
        let findings: Findings<16> = audit_files(&files, setup);
        found(&findings)
    };
    let old = known().with_version(Version::new(2, 4, 0));
    let first = known().with_version(Version::new(2, 4, 1));
    assert_eq!(audit("/srv", &old), "medium ROOTDIR 1:5");
    assert_eq!(
        audit("/etc", &old),
        "medium ROOTDIR 1:5, medium PATH-SYSTEM 0:1, low SUBTREE 0:1"
    );
    assert_eq!(audit("/etc", &first), "info ROOTDIR 1:5, low SUBTREE 0:1");
    assert_eq!(
        audit("/etc", &unknown()),
        "info UDP -, info ROOTDIR 1:5, medium PATH-SYSTEM 0:1, low SUBTREE 0:1"
    );
}

#[test]
fn several_files() {
    let audit = |second_name: &str, setup: &Setup<'_>| {
        let files = [
            SourceFile::exports("/etc/exports", QUIET_EXPORTS.as_bytes()),
            SourceFile::nfs_conf("/etc/nfs.conf", b"[nfsd]\nvers3=y\nhost=10.0.0.1\n"),
            SourceFile::nfs_conf(second_name, b"[nfsd]\nvers3=n\n"),
        ];
        let findings: Findings<16> = audit_files(&files, setup);
        found(&findings)
    };
    let later = "/etc/nfs.conf.d/local.conf";
    assert_eq!(audit(later, &known()), "");
    assert_eq!(
        audit("/etc/nfs.conf.d/local", &known()),
        "low NAME-NOT-READ 2:0, low VERSION-3 1:2"
    );
    assert_eq!(
        audit(later, &known().with_version(Version::new(2, 5, 2))),
        "medium DROP-IN 2:0, low VERSION-3 1:2"
    );
    assert_eq!(audit(later, &unknown()), "low DROP-IN 2:0, info UDP -");

    let in_usr = "/usr/etc/nfs.conf.d/local.conf";
    assert_eq!(audit(in_usr, &known()), "");
    assert_eq!(
        audit(in_usr, &known().with_version(Version::new(2, 7, 0))),
        "medium DROP-IN 2:0, low VERSION-3 1:2"
    );
}

/// No version before 2.1.1 reads `/etc/nfs.conf`.
#[test]
fn a_version_without_settings() {
    assert_eq!(
        in_conf("[nfsd]\nvers3=n\n", &known().with_version(Version::new(2, 1, 0))),
        "medium DROP-IN 1:0, info NO-CONF -"
    );
}

#[test]
fn signed_handles() {
    let audit = |lines: &str, version: Option<Version>| {
        let conf = format!("{QUIET_CONF}udp=n\n{lines}");
        let files = [
            SourceFile::exports("", b"/srv/data 10.0.0.5(ro,sync,sec=krb5p,sign_fh)"),
            SourceFile::nfs_conf("", conf.as_bytes()),
        ];
        let setup = version.map_or(Setup::new(), |version| Setup::new().with_version(version));
        let findings: Findings<16> = audit_files(&files, &setup);
        found(&findings)
    };
    let new = Some(Version::new(2, 9, 1));
    assert_eq!(audit("", new), "medium SIGN-NO-KEY 0:1, low SUBTREE 0:1");
    assert_eq!(audit("fh-key-file=/etc/key", new), "info SUBTREE 0:1");
    assert_eq!(
        audit("fh-key-file=$KEY", new),
        "medium CONF-VARIABLE 1:5, medium SIGN-NO-KEY 0:1, low SUBTREE 0:1"
    );
    assert_eq!(
        audit("fh-key-file=/etc/key", None),
        "info OPTION-VERSION(sign_fh) 0:1, low SUBTREE 0:1"
    );
}
