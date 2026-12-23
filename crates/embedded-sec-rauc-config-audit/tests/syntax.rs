//! Lines, groups, keys, values and versions.

mod common;

use common::{at, found, found_after, found_at, found_for, version, QUIET};
use embedded_sec_rauc_config_audit::{audit_config, FindingKind, Findings, Key, RaucVersion};

#[test]
fn quiet() {
    let expected = "info REVOCATION-LIST-NEEDED 10, info STREAMING 0";
    assert_eq!(found_for(QUIET, version(15, 2)), expected);
    assert_eq!(found_for(QUIET, None), expected);
    assert_eq!(found_for(&QUIET.replace('\n', "\r\n"), None), expected);
}

#[test]
fn empty_text() {
    assert_eq!(
        found_for("", version(15, 2)),
        "high KEY-MISSING 0, high KEYRING-MISSING 0, low SIGNERS-NOT-LIMITED 0, \
         medium NO-REVOCATION-CHECK 0, medium OLDER-BUNDLES 0, medium PLAIN-ALLOWED 0, \
         info STREAMING 0, high KEY-MISSING 0, low STATUS-PER-SLOT 0, low NO-SLOTS 0"
    );
}

#[test]
fn encodings() {
    for text in [&b"\xFF\xFE[\0a\0]\0"[..], b"\xFE\xFF\0["] {
        let findings: Findings<4> = audit_config(text, None);
        assert_eq!(found(&findings), "high UTF16 0");
    }
    assert_eq!(
        found_for(&format!("\u{FEFF}{QUIET}"), None),
        "high BYTE-ORDER-MARK 1, info REVOCATION-LIST-NEEDED 10, info STREAMING 0"
    );
}

#[test]
fn lines() {
    for line in ["; comment", "grubenv", "=x", "[system", "[system] # comment", "\u{FEFF}"] {
        assert_eq!(found_at(&[(7, line)]), "high SYNTAX 7", "{line:?}");
    }
    assert!(found_for(&format!("path=x\n{QUIET}"), None).starts_with("high SYNTAX 1, "));
    assert_eq!(found_at(&[(7, "# comment")]), "");
    assert_eq!(found_at(&[(7, "# \u{202E}")]), "medium MISLEADING-CHAR 7");
    // The last line keeps a carriage return if there is no line feed.
    assert_eq!(found_after("# end\r"), "medium MISLEADING-CHAR 22");
}

#[test]
fn groups() {
    assert_eq!(found_after("[polling]\nsource=x"), "high GROUP-UNKNOWN 22");
    let unknown = at(&[(22, "[polling]\nsource=x")]);
    assert!(found_for(&unknown, None).starts_with("medium GROUP-UNKNOWN 22, "));
    assert_eq!(found_after("[slot.rootfs]\ndevice=x"), "high GROUP-NAME 22");
    assert_eq!(
        found_after("[system]\nmountprefix=/run/rauc/mnt"),
        "low GROUP-REPEATED 22"
    );
    assert_eq!(
        found_after("[slot.rootfs.1]\nreadonly=false"),
        "low GROUP-REPEATED 22"
    );
    // The later group counts.
    assert_eq!(
        found_after("[system]\nbundle-formats=plain"),
        "low GROUP-REPEATED 22, high KEY-REPEATED 23, medium PLAIN-ALLOWED 23"
    );
}

#[test]
fn too_many_groups() {
    let mut text = String::from(QUIET);
    // Two slots are there already, and 24 groups are kept.
    for number in 2..26 {
        text += &format!("[slot.rootfs.{number}]\ndevice=/dev/sda{number}\n");
    }
    let findings: Findings<16> = audit_config(text.as_bytes(), None);
    // Slot 24 starts in line 22 + 2 * 22.
    assert_eq!(
        found(&findings),
        "high TOO-MANY-GROUPS 66, info REVOCATION-LIST-NEEDED 10, info STREAMING 0"
    );
}

#[test]
fn keys() {
    assert_eq!(found_at(&[(7, "check-crl=true")]), "high KEY-UNKNOWN 7");
    assert_eq!(found_at(&[(7, "Mountprefix=/x")]), "high KEY-UNKNOWN 7");
    let unknown = at(&[(7, "new-key=1")]);
    assert!(found_for(&unknown, None).starts_with("medium KEY-UNKNOWN 7, "));
    assert!(found_for(&unknown, version(16, 0)).contains("medium KEY-UNKNOWN 7, "));
    assert_eq!(
        found_at(&[(7, "mountprefix[de]=/x")]),
        "medium KEY-LOCALIZED 7"
    );
    // Without a group, RAUC refuses it like any other key.
    assert!(found_for(&format!("path[de]=x\n{QUIET}"), None).starts_with("high SYNTAX 1, "));
}

#[test]
fn repeated_keys() {
    // RAUC refuses the file for an equal value as well.
    let equal = "min-bundle-version=2.0";
    assert_eq!(found_at(&[(7, equal)]), "high KEY-REPEATED 7");
    assert!(found_for(&at(&[(7, equal)]), None).starts_with("high KEY-REPEATED 7, "));

    // Before 1.5 it took the last value in a slot.
    for (line, old, new) in [
        ("bootname=A", "", "high KEY-REPEATED 17"),
        ("bootname=C", "medium KEY-REPEATED 17", "high KEY-REPEATED 17"),
    ] {
        let text = at(&[(17, line)]);
        let repeated = |minor| {
            let all = found_for(&text, version(minor, 0));
            let found = all.split(", ").find(|text| text.contains("KEY-REPEATED"));
            found.unwrap_or_default().to_string()
        };
        assert_eq!(repeated(4), old, "{line}");
        assert_eq!(repeated(5), new, "{line}");
    }

    let text = at(&[(7, "min-bundle-version=0")]);
    let findings: Findings<8> = audit_config(text.as_bytes(), version(15, 2));
    let repeated = findings.iter().next().unwrap();
    assert_eq!(repeated.kind, FindingKind::KeyRepeated(Key::MinBundleVersion));
    assert_eq!((repeated.line, repeated.related), (Some(7), Some(6)));
    // The last value is judged.
    assert!(findings.contains(FindingKind::OlderBundles));
}

#[test]
fn empty_values() {
    assert_eq!(
        found_at(&[(9, "path=")]),
        "low KEY-EMPTY 9, high KEYRING-MISSING 0"
    );
    assert_eq!(found_at(&[(6, "min-bundle-version=")]), "high VALUE-INVALID 6");
    assert_eq!(
        found_at(&[(2, "compatible=")]),
        "high VALUE-INVALID 2"
    );
    assert_eq!(
        found_at(&[(3, "bootloader=")]),
        "low KEY-EMPTY 3, high KEY-MISSING 0"
    );
}

/// One finding each, and no guess about what was meant.
#[test]
fn invalid_values() {
    for (line, text) in [
        (3, "bootloader=u-boot"),
        (4, "bundle-formats=verity;crypt"),
        (4, "bundle-formats=plain -verity"),
        (6, "min-bundle-version=v2"),
        (6, "min-bundle-version=0-rc1"),
        (7, "activate-installed=yes"),
        (7, "boot-attempts=-1"),
        (7, "boot-attempts=3x"),
        (7, "max-bundle-download-size=0"),
        (7, "max-bundle-download-size=8M"),
        (7, r"mountprefix=/a\x"),
        (10, "check-crl=True"),
        (15, "type=jffs2"),
        (16, "bootname=A B"),
    ] {
        let expected = format!("high VALUE-INVALID {line}");
        assert_eq!(found_at(&[(line, text)]), expected, "{text}");
    }
}

#[test]
fn escapes_are_read() {
    assert_eq!(found_at(&[(4, r"bundle-formats=verity\scrypt")]), "");
    assert_eq!(found_at(&[(16, r"bootname=A\tB")]), "high VALUE-INVALID 16");
}

#[test]
fn versions() {
    assert_eq!(
        found_for(QUIET, version(11, 0)),
        "high KEY-TOO-NEW 6, info REVOCATION-LIST-NEEDED 10, info STREAMING 0"
    );
    assert_eq!(
        found_for(QUIET, version(6, 0)),
        "high KEY-TOO-NEW 5, high KEY-TOO-NEW 6, info REVOCATION-LIST-NEEDED 10"
    );
    let text = at(&[(22, "[streaming]\ntls-ca=/etc/ca.pem")]);
    assert_eq!(
        found_for(&text, version(6, 0)),
        "high KEY-TOO-NEW 5, high KEY-TOO-NEW 6, high GROUP-TOO-NEW 22, \
         info REVOCATION-LIST-NEEDED 10"
    );
    // Before 1.5 RAUC did not notice unknown keys of a slot.
    let text = at(&[(17, "typ=ext4")]);
    assert!(found_for(&text, version(4, 0)).contains("medium KEY-UNKNOWN 17"));
    assert!(found_for(&text, version(5, 0)).contains("high KEY-UNKNOWN 17"));

    assert!(found_for(QUIET, version(16, 0)).starts_with("low VERSION-UNCHECKED 0, "));
    let old = Some(RaucVersion::new(0, 4, 0));
    assert!(found_for(QUIET, old).starts_with("low VERSION-UNCHECKED 0, "));
    assert!(!found_for(QUIET, version(0, 0)).contains("VERSION-UNCHECKED"));
}
