//! Rules for single file system types on the device.

mod common;

use common::{after, unknown};
use embedded_sec_fstab_audit::Reader;

/// Checks `start` followed by each option list.
fn check(start: &str, cases: &[(&str, &str)]) {
    for (options, expected) in cases {
        let line = format!("{start}{options}");
        assert_eq!(unknown(&line), *expected, "{line}");
    }
}

#[test]
fn limits_of_tmpfs() {
    check(
        "tmpfs /srv tmpfs nosuid,nodev,noexec,mode=755",
        &[
            ("", "low SIZE-BY-DEFAULT 3"),
            (",size=16m", ""),
            (",size=0", "medium SIZE-UNLIMITED 3"),
            (",nr_blocks=0", "medium SIZE-UNLIMITED 3"),
            (",size=0,size=16m", ""),
            (",size=80%", "low SIZE-LARGE 3"),
            (",size=large", "medium VALUE-UNCLEAR 3"),
            (",size=16m,nr_inodes=0", "low INODES-UNLIMITED 3"),
            (",size=16m,mpol=bind:0-3,5", ""),
        ],
    );
    check(
        "none /srv ramfs nosuid,nodev,noexec",
        &[
            ("", "medium SIZE-UNLIMITED 3"),
            (",mode=777", "medium SIZE-UNLIMITED 3, medium MODE-OPEN 3"),
        ],
    );
}

#[test]
fn rights_of_devtmpfs() {
    check(
        "dev /dev devtmpfs nosuid",
        &[("", ""), (",mode=755", ""), (",mode=777", "medium MODE-OPEN 3")],
    );
}

#[test]
fn rights_of_tmpfs() {
    check(
        "tmpfs /srv tmpfs nosuid,nodev,noexec,size=16m",
        &[
            ("", "low MODE-SHARED 3"),
            (",mode=1777", "low MODE-SHARED 3"),
            (",mode=777", "medium MODE-OPEN 3"),
            (",mode=0750", ""),
            (",mode=rwx", "medium VALUE-UNCLEAR 3"),
        ],
    );
    check(
        "tmpfs /run tmpfs nosuid,nodev,noexec,size=16m",
        &[("", "medium MODE-SHARED 3"), (",mode=755", "")],
    );
}

#[test]
fn terminals() {
    check(
        "devpts /dev/pts devpts ",
        &[
            ("defaults", ""),
            ("mode=600", ""),
            ("gid=5,mode=620,ptmxmode=666", ""),
            ("mode=620", "low TERMINALS-OPEN 3"),
            ("gid=5,mode=640", "medium TERMINALS-OPEN 3"),
            ("mode=666", "medium TERMINALS-OPEN 3"),
        ],
    );
}

#[test]
fn processes() {
    check(
        "proc /proc proc ",
        &[
            ("defaults", "info PROCESSES-VISIBLE 3"),
            ("hidepid=0", "info PROCESSES-VISIBLE 3"),
            ("hidepid=2", ""),
            ("hidepid=invisible,gid=10", "info PROCESSES-VISIBLE-TO-GROUP 3"),
            ("hidepid=9", "medium VALUE-UNCLEAR 3"),
        ],
    );
}

#[test]
fn interfaces_for_developers() {
    check(
        "none /sys/kernel/debug debugfs ",
        &[
            ("defaults", "medium DEBUG-MOUNTED 3"),
            ("mode=0700,uid=0", "medium DEBUG-MOUNTED 3"),
            ("mode=755", "medium DEBUG-MOUNTED 3, high DEBUG-OPEN 3"),
            ("uid=1000", "medium DEBUG-MOUNTED 3, medium DEBUG-OPEN 3"),
        ],
    );
    check(
        "none /sys/kernel/tracing tracefs ",
        &[
            ("defaults", "low DEBUG-MOUNTED 3"),
            ("mode=750,gid=10", "low DEBUG-MOUNTED 3, medium DEBUG-OPEN 3"),
        ],
    );
    assert_eq!(
        unknown("none /sys/kernel/config configfs defaults"),
        "low DEBUG-MOUNTED 3"
    );
}

#[test]
fn usb_and_other_interfaces() {
    check(
        "none /proc/bus/usb usbfs ",
        &[
            ("defaults", "low USB-INTERFACE 3"),
            ("devmode=0666", "low USB-INTERFACE 3, medium USB-OPEN 3"),
        ],
    );
    check(
        "usb /dev/usb-example functionfs ",
        &[
            ("fmode=660", "info KERNEL-NOT-JUDGED 3"),
            ("fmode=666", "info KERNEL-NOT-JUDGED 3, medium USB-OPEN 3"),
        ],
    );
    assert_eq!(
        unknown("sysfs /sys sysfs defaults"),
        "info KERNEL-NOT-JUDGED 3"
    );
}

#[test]
fn masks() {
    check(
        "/dev/a /media/a vfat noexec",
        &[
            ("", "low MASK-MISSING 3"),
            (",fmask=133", "low MASK-MISSING 3"),
            (",umask=022", ""),
            (",fmask=133,dmask=022", ""),
            (",umask=0", "medium MASK-OPEN 3"),
            (",fmask=133,dmask=0", "medium MASK-OPEN 3"),
            (",umask=example", "medium VALUE-UNCLEAR 3"),
            (",umask=0,ro", ""),
        ],
    );
    check(
        "/dev/a /boot vfat noexec,umask=077",
        &[
            (",uid=0,gid=root", "low SYSTEM-WRITABLE 3"),
            (",uid=1000", "medium OWNER-NOT-ROOT 3, low SYSTEM-WRITABLE 3"),
            (",uid=1000,ro", ""),
        ],
    );
}

#[test]
fn errors_and_access_lists() {
    check(
        "/dev/a /data ext4 nosuid,nodev,noexec",
        &[
            (",errors=remount-ro,acl", ""),
            (",errors=continue", "low ERRORS-CONTINUE 3"),
            (",noacl", "low ACL-OFF 3"),
        ],
    );
}

#[test]
fn types() {
    let end = "nosuid,nodev,noexec";
    for (kind, expected) in [
        ("auto", "low TYPE-OPEN 3"),
        ("vfat,ext4", "low TYPE-OPEN 3"),
        ("example", "medium TYPE-UNKNOWN 3"),
        ("btrfs", ""),
    ] {
        assert_eq!(unknown(&format!("/dev/a /data {kind} {end}")), expected);
    }
}

#[test]
fn swap() {
    for (line, expected) in [
        ("/dev/a none swap sw 0 0", "info SWAP-PLAIN 3"),
        ("/dev/zram0 none swap defaults", ""),
        ("/dev/mapper/example none swap sw", "info DEVICE-MAPPER 3"),
    ] {
        assert_eq!(unknown(line), expected);
    }
}

#[test]
fn integrity() {
    let line = "/dev/a /usr ext4 ro,nodev,verity.hashdevice=/dev/b";
    let complete = format!("{line},verity.roothash=00");
    for reader in [Reader::UtilLinux, Reader::Systemd] {
        assert_eq!(after(reader, line), "medium VERITY-UNCERTAIN 3");
        assert_eq!(after(reader, &complete), "info INTEGRITY-STATED 3");
        assert_eq!(
            after(reader, &format!("{complete},verity.oncorruption=restart")),
            "info INTEGRITY-STATED 3"
        );
        assert_eq!(
            after(reader, &format!("{complete},verity.oncorruption=ignore")),
            "high VERITY-IGNORED 3"
        );
        // Data without programs.
        assert_eq!(
            after(
                reader,
                "/dev/a /data ext4 ro,nosuid,nodev,noexec,verity.hashdevice=/dev/b,\
                 verity.roothash=00,verity.oncorruption=ignore"
            ),
            "medium VERITY-IGNORED 3"
        );
    }
    for reader in [
        Reader::Unknown,
        Reader::UtilLinuxBefore2_27,
        Reader::BusyBox,
    ] {
        assert_eq!(after(reader, &complete), "medium VERITY-UNCERTAIN 3");
    }
    assert_eq!(
        unknown("ubi0:a /data ubifs nosuid,nodev,noexec,auth_key=a,auth_hash_name=sha256"),
        "info INTEGRITY-STATED 3"
    );
    assert_eq!(
        unknown("/dev/mapper/a /data ext4 nosuid,nodev,noexec"),
        "info DEVICE-MAPPER 3"
    );
}
