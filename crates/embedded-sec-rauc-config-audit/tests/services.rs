//! Handlers, paths, streaming, artifacts and logs.

mod common;

use common::{at, found_after, found_at, found_for, version};

#[test]
fn handlers() {
    let lines = "[handlers]\npre-install=/usr/lib/rauc/pre\npost-install=/tmp/post\n\
                 system-info=/data/info";
    assert_eq!(
        found_after(lines),
        "info HANDLER 25, info HANDLER 23, info HANDLER 24, \
         low PATH-UNUSUAL 25, high PATH-TEMPORARY 24"
    );
    // Relative paths start beside system.conf.
    assert_eq!(found_after("[handlers]\npre-install=pre.sh"), "info HANDLER 23");
}

#[test]
fn paths() {
    for (line, text, expected) in [
        (9, "path=/var/tmp/ca.pem", "high PATH-TEMPORARY 9"),
        (9, "path=//dev/./shm/ca.pem", "high PATH-TEMPORARY 9"),
        (9, "path=/data/ca.pem", "low PATH-UNUSUAL 9"),
        (9, "path=/etc/../tmp/ca.pem", "low PATH-UNCLEAR 9"),
        (9, "path=/etc/rauc/ca.pem", ""),
        (5, "data-directory=/tmp/rauc", "medium PATH-TEMPORARY 5"),
        (5, "statusfile=/run/lock/status", "medium PATH-TEMPORARY 5"),
    ] {
        assert_eq!(found_at(&[(line, text)]), expected, "{text}");
    }
}

#[test]
fn streaming() {
    for (lines, expected) in [
        ("sandbox-user=rauc", ""),
        ("sandbox-user=root", "medium SANDBOX-ROOT 23"),
        ("tls-cert=/etc/c.pem", "low CLIENT-CERTIFICATE 23"),
        ("tls-key=/etc/k.pem", "low CLIENT-CERTIFICATE 23"),
        ("tls-cert=/etc/c.pem\ntls-key=/etc/k.pem", ""),
        ("tls-ca=/tmp/ca.pem", "medium PATH-TEMPORARY 23"),
        ("send-headers=boot-id;uptime;system-version", ""),
        ("send-headers=uptime;serial", "low HEADERS-IDENTIFY 23"),
        ("send-headers=hostname", "high VALUE-INVALID 23"),
    ] {
        assert_eq!(found_after(&format!("[streaming]\n{lines}")), expected, "{lines}");
    }
    let text = at(&[(22, "[streaming]\nsend-headers=system-version")]);
    assert!(found_for(&text, version(14, 0)).contains("high VALUE-INVALID 23"));
}

#[test]
fn automatic_installation() {
    assert_eq!(
        found_after("[autoinstall]\npath=/media/usb/update.raucb"),
        "low AUTOINSTALL 23"
    );
}

#[test]
fn artifacts() {
    let group = "[artifacts.add-ons]\npath=/srv/add-ons\ntype=";
    assert_eq!(
        found_after(&format!("{group}trees")),
        "info ARTIFACTS-SHARED 22"
    );
    assert_eq!(
        found_after(&format!("{group}tree")),
        "high VALUE-INVALID 24, info ARTIFACTS-SHARED 22"
    );
    let composefs = format!("{group}composefs");
    let text = at(&[(22, composefs.as_str())]);
    assert!(found_for(&text, version(13, 0)).contains("high VALUE-INVALID 24"));
    assert!(!found_for(&text, version(14, 0)).contains("VALUE-INVALID"));
    assert_eq!(
        found_after(&format!("{group}files\nparent-class=rootfs")),
        "high KEY-NOT-ALLOWED 25, info ARTIFACTS-SHARED 22"
    );
    assert_eq!(
        found_after("[artifacts.a]"),
        "high KEY-MISSING 22, high KEY-MISSING 22, info ARTIFACTS-SHARED 22"
    );
    assert_eq!(
        found_after("[artifacts.rootfs]\npath=/srv/a\ntype=files"),
        "high ARTIFACTS-NAME 22, info ARTIFACTS-SHARED 22"
    );
}

#[test]
fn logs() {
    for (lines, expected) in [
        ("filename=a.log\nmax-files=10\nformat=json", ""),
        ("format=json", "high KEY-MISSING 22"),
        ("filename=a.log\nformat=xml", "high VALUE-INVALID 24"),
        ("filename=a.log\nmax-files=0", "high VALUE-INVALID 24"),
        ("filename=a.log\nmax-files=1001", "high VALUE-INVALID 24"),
    ] {
        assert_eq!(found_after(&format!("[log.updates]\n{lines}")), expected, "{lines}");
    }
    // A relative name needs `data-directory`.
    assert_eq!(
        found_at(&[(5, ""), (22, "[log.updates]\nfilename=a.log")]),
        "low STATUS-PER-SLOT 0, high VALUE-INVALID 23"
    );
}
