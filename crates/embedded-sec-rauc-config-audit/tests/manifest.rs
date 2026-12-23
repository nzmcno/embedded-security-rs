//! Bundle manifests.

mod common;

use common::{found, version};
use embedded_sec_rauc_config_audit::{audit_manifest, Findings, RaucVersion};

/// Nothing to report. The empty lines 4, 7 and 10 are places for tests.
const QUIET: &str = "[update]
compatible=example-board
version=2.1.0

[bundle]
format=verity

[image.rootfs]
filename=rootfs.ext4
";

fn found_for(edits: &[(usize, &str)], version: Option<RaucVersion>) -> String {
    let mut lines: Vec<&str> = QUIET.split('\n').collect();
    for (number, line) in edits {
        lines[*number - 1] = *line;
    }
    let findings: Findings<16> = audit_manifest(lines.join("\n").as_bytes(), version);
    found(&findings)
}

fn found_at(edits: &[(usize, &str)]) -> String {
    found_for(edits, Some(RaucVersion::NEWEST_COMPARED))
}

#[test]
fn quiet() {
    assert_eq!(found_at(&[]), "");
    assert_eq!(found_for(&[], None), "");
}

#[test]
fn formats() {
    assert_eq!(found_at(&[(6, "format=plain")]), "medium PLAIN-BUNDLE 6");
    assert_eq!(found_at(&[(6, "")]), "medium PLAIN-BUNDLE 0");
    assert_eq!(found_for(&[(6, "")], None), "high PLAIN-BUNDLE 0");
    assert_eq!(found_at(&[(6, "format=Verity")]), "high VALUE-INVALID 6");
    assert_eq!(
        found_at(&[(6, "format=plain\nverity-size=4096")]),
        "medium PLAIN-BUNDLE 6, high KEY-NOT-ALLOWED 7"
    );
    assert_eq!(
        found_at(&[(7, "crypt-key=00")]),
        "medium CRYPT-KEY-IN-TEXT 7, high KEY-NOT-ALLOWED 7"
    );
    assert_eq!(
        found_at(&[(6, "format=crypt"), (7, "crypt-key=00")]),
        "medium CRYPT-KEY-IN-TEXT 7"
    );
    assert_eq!(
        found_for(&[(6, "format=crypt")], version(6, 0)),
        "high VALUE-INVALID 6"
    );
}

#[test]
fn update() {
    assert_eq!(found_at(&[(2, "")]), "high KEY-MISSING 0");
    assert_eq!(found_at(&[(3, "")]), "low BUNDLE-VERSION-MISSING 0");
    assert_eq!(
        found_at(&[(3, "version=2025.12-1.b.c.d")]),
        ""
    );
    assert_eq!(
        found_at(&[(3, "version=v2")]),
        "low BUNDLE-VERSION-INVALID 3"
    );
    assert_eq!(found_at(&[(4, "version=2.1.0")]), "high KEY-REPEATED 4");
    assert_eq!(found_at(&[(4, "min-rauc-version=1.14")]), "");
    for line in ["min-rauc-version=1.13", "min-rauc-version=new"] {
        assert_eq!(found_at(&[(4, line)]), "high VALUE-INVALID 4", "{line}");
    }
    assert_eq!(
        found_for(&[(4, "min-rauc-version=1.14")], version(13, 0)),
        "high KEY-TOO-NEW 4"
    );
}

#[test]
fn programs() {
    assert_eq!(
        found_at(&[(10, "[handler]\nfilename=install.sh")]),
        "low BUNDLE-HANDLER 11"
    );
    assert_eq!(found_at(&[(10, "[handler]\nargs=-v")]), "high KEY-MISSING 11");

    let hooks = "[hooks]\nfilename=hook.sh";
    assert_eq!(found_at(&[(10, hooks)]), "");
    assert_eq!(
        found_at(&[(10, format!("{hooks}\nhooks=install-check").as_str())]),
        "low INSTALL-CHECK-HOOK 12"
    );
    assert_eq!(
        found_at(&[(10, "[hooks]\nhooks=install-check")]),
        "low INSTALL-CHECK-HOOK 11, high KEY-MISSING 11"
    );
    assert_eq!(
        found_at(&[(10, "[hooks]\nhooks=check")]),
        "high VALUE-INVALID 11"
    );
    assert_eq!(
        found_at(&[(10, "hooks=pre-install;post-install")]),
        "info SLOT-HOOKS 10, high KEY-MISSING 10"
    );
    assert_eq!(
        found_at(&[(10, format!("hooks=pre;install\n{hooks}").as_str())]),
        "info SLOT-HOOKS 10, high VALUE-INVALID 10"
    );
}

#[test]
fn images() {
    assert_eq!(found_at(&[(9, "")]), "high KEY-MISSING 8");
    assert_eq!(found_at(&[(9, "type=emptyfs")]), "");
    assert_eq!(
        found_at(&[(10, "type=emptyfs")]),
        "high KEY-NOT-ALLOWED 9"
    );
    assert_eq!(found_at(&[(9, "filename=a/b")]), "high VALUE-INVALID 9");
    // An installation by a hook needs no file.
    assert_eq!(
        found_at(&[(9, "hooks=install\n[hooks]\nfilename=hook.sh")]),
        "info SLOT-HOOKS 9"
    );

    let artifact = (8, "[image.add-ons/app.v2]");
    assert_eq!(found_at(&[artifact]), "");
    assert_eq!(
        found_at(&[artifact, (10, "type=files")]),
        "high KEY-NOT-ALLOWED 10"
    );
    assert_eq!(
        found_at(&[artifact, (6, "format=plain")]),
        "medium PLAIN-BUNDLE 6, high IMAGE-NEEDS-VERITY 8"
    );
    assert_eq!(
        found_at(&[(6, "format=plain"), (10, "convert=tar-extract")]),
        "medium PLAIN-BUNDLE 6, high IMAGE-NEEDS-VERITY 8"
    );
}

#[test]
fn groups() {
    assert_eq!(
        found_at(&[(10, "[meta.build]\nany=thing\n[rollout]\nany=thing")]),
        ""
    );
    assert_eq!(found_at(&[(10, "[meta.a.b]")]), "high GROUP-NAME 10");
    assert_eq!(found_at(&[(10, "[system]")]), "high GROUP-UNKNOWN 10");
    assert_eq!(
        found_for(&[(10, "[meta.build]")], version(7, 0)),
        "high GROUP-TOO-NEW 10"
    );
}
