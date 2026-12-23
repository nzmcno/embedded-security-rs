//! Whole tables as they are common, written for these tests.

mod common;

use common::table;
use embedded_sec_fstab_audit::Reader;

/// As in many small images: kernel interfaces, and tmpfs without options.
const PLAIN: &str = "# <file system> <mount pt> <type> <options> <dump> <pass>
/dev/root / ext2 rw,noauto 0 1
proc /proc proc defaults 0 0
devpts /dev/pts devpts defaults,gid=5,mode=620,ptmxmode=0666 0 0
tmpfs /dev/shm tmpfs mode=1777 0 0
tmpfs /tmp tmpfs mode=1777 0 0
tmpfs /run tmpfs mode=0755,nosuid,nodev 0 0
sysfs /sys sysfs defaults 0 0
";

#[test]
fn a_plain_image() {
    assert_eq!(
        table(Reader::BusyBox, PLAIN),
        [
            "medium SYSTEM-WRITABLE 2",
            "info MAY-BE-ABSENT 2",
            "info PROCESSES-VISIBLE 3",
            "low SIZE-BY-DEFAULT 5",
            "medium SUID-ALLOWED 5",
            "low DEV-ALLOWED 5",
            "low EXEC-ALLOWED 5",
            "low SIZE-BY-DEFAULT 6",
            "medium SUID-ALLOWED 6",
            "low DEV-ALLOWED 6",
            "low EXEC-ALLOWED 6",
            "low SIZE-BY-DEFAULT 7",
            "low EXEC-ALLOWED 7",
            "info KERNEL-NOT-JUDGED 8",
        ]
        .join(", ")
    );
}

/// Read-only system, data on its own partition, a card.
const CAREFUL: &str = "/dev/mmcblk0p2 / squashfs ro 0 0
/dev/mmcblk0p1 /boot vfat ro,noexec,umask=077 0 0
/dev/mmcblk0p3 /data ext4 nosuid,nodev,noexec,errors=remount-ro 0 2
proc /proc proc hidepid=2 0 0
tmpfs /tmp tmpfs nosuid,nodev,noexec,size=16m 0 0
tmpfs /run tmpfs nosuid,nodev,noexec,size=8m,mode=755 0 0
/dev/mmcblk1p1 /media/card vfat noauto,noexec,umask=077 0 0
/data/log /var/log none bind 0 0
";

#[test]
fn a_careful_image() {
    for reader in [Reader::Unknown, Reader::BusyBox, Reader::UtilLinux] {
        assert_eq!(table(reader, CAREFUL), "");
    }
}

/// A gateway with a share for its records.
const GATEWAY: &str = "/dev/mmcblk0p2 / ext4 defaults,noatime 0 1
tmpfs /tmp tmpfs defaults,nosuid,nodev,noexec,size=10% 0 0
//192.0.2.20/records /mnt/records cifs username=gateway,password=example,vers=1.0,_netdev 0 0
#192.0.2.21:/old /mnt/old nfs defaults 0 0
debugfs /sys/kernel/debug debugfs defaults 0 0
";

#[test]
fn a_gateway() {
    assert_eq!(
        table(Reader::Systemd, GATEWAY),
        [
            "medium SYSTEM-WRITABLE 1",
            "high CREDENTIAL-IN-OPTIONS 3",
            "medium SMB-VERSION-OLD 3",
            "low SMB-NOT-ENCRYPTED 3",
            "low SMB-NOT-SIGNED 3",
            "medium SUID-ALLOWED 3",
            "medium DEV-ALLOWED 3",
            "low EXEC-ALLOWED 3",
            "medium DEBUG-MOUNTED 5",
        ]
        .join(", ")
    );
}
