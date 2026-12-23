//! Protections, mount points, readers, and lines that belong together.

mod common;

use common::{after, audit_text, found, table, unknown, QUIET};
use embedded_sec_fstab_audit::{Context, FindingKind, Place, Reader};

const READERS: [Reader; 5] = [
    Reader::Unknown,
    Reader::UtilLinux,
    Reader::UtilLinuxBefore2_27,
    Reader::BusyBox,
    Reader::Systemd,
];

const TMP: &str = "tmpfs /tmp tmpfs nosuid,nodev,noexec,size=16m 0 0\n";

#[test]
fn protections_by_mount_point() {
    for (line, expected) in [
        ("/dev/a /usr ext4 ro", "low DEV-ALLOWED 3"),
        ("/dev/a /etc ext4 ro", "low SUID-ALLOWED 3, low DEV-ALLOWED 3"),
        (
            "/dev/a /boot ext4 ro",
            "low SUID-ALLOWED 3, low DEV-ALLOWED 3, low EXEC-ALLOWED 3",
        ),
        (
            "tmpfs /run tmpfs size=1m,mode=755",
            "low SUID-ALLOWED 3, low DEV-ALLOWED 3, low EXEC-ALLOWED 3",
        ),
        (
            "tmpfs /dev/shm tmpfs size=1m",
            "medium SUID-ALLOWED 3, low DEV-ALLOWED 3, low EXEC-ALLOWED 3",
        ),
        ("dev /dev devtmpfs defaults", "low SUID-ALLOWED 3"),
        (
            "/dev/a /home ext4 defaults",
            "medium SUID-ALLOWED 3, low DEV-ALLOWED 3, low EXEC-ALLOWED 3",
        ),
        (
            "/dev/a /media/a ext4 defaults",
            "medium SUID-ALLOWED 3, medium DEV-ALLOWED 3, low EXEC-ALLOWED 3",
        ),
        (
            "/dev/a /work ext4 defaults",
            "low SUID-ALLOWED 3, low DEV-ALLOWED 3, info EXEC-ALLOWED 3",
        ),
        // FAT stores neither setuid bits nor device nodes.
        ("/dev/a /media/a vfat umask=077", "low EXEC-ALLOWED 3"),
    ] {
        assert_eq!(unknown(line), expected, "{line}");
    }
}

/// The place in the finding about setuid programs.
fn place(line: &str, context: &Context<'_>) -> Option<Place> {
    let text = format!("{QUIET}{line}\n");
    let findings = audit_text(text.as_bytes(), context);
    let place = findings.iter().find_map(|finding| match finding.kind {
        FindingKind::SuidAllowed(place) => Some(place),
        _ => None,
    });
    place
}

#[test]
fn the_finding_says_how_the_place_is_known() {
    let context = Context::default();
    for (line, expected) in [
        ("/dev/a /data ext4 rw", Place::Data),
        ("/dev/a /mnt ext4 rw", Place::RemovableByPath),
        ("/dev/a /data udf rw", Place::RemovableByType),
        ("/dev/sr0 /data auto ro", Place::RemovableByType),
        ("192.0.2.1:/a /data nfs rw", Place::Network),
        ("/dev/a /data ext4 _netdev", Place::Network),
        ("/dev/a /work ext4 rw", Place::Other),
    ] {
        assert_eq!(place(line, &context), Some(expected), "{line}");
    }
}

#[test]
fn removable_as_the_caller_says() {
    let hints: [&[u8]; 1] = [b"/dev/a b"];
    let context = Context::new(Reader::UtilLinux).with_removable(&hints);
    let line = "/dev/a\\040b /data ext4 rw";
    assert_eq!(place(line, &context), Some(Place::RemovableStated));

    let text = format!("{QUIET}{line}\n");
    assert_eq!(
        found(&audit_text(text.as_bytes(), &context)),
        "medium SUID-ALLOWED 3, medium DEV-ALLOWED 3, low EXEC-ALLOWED 3"
    );
    let hints: [&[u8]; 3] = [b"/dev/mmcblk0p2", b"/dev/other", b""];
    let context = Context::new(Reader::UtilLinux).with_removable(&hints);
    assert_eq!(
        found(&audit_text(QUIET.as_bytes(), &context)),
        "info HINT-UNUSED 0*2"
    );
}

#[test]
fn the_last_option_counts() {
    assert_eq!(unknown("/dev/a /data ext4 suid,nosuid,nodev,noexec"), "");
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec,suid"),
        "medium OPTION-CANCELLED 3, medium SUID-ALLOWED 3"
    );
    assert_eq!(unknown("/dev/a /data ext4 defaults,nosuid,nodev,noexec"), "");
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec,defaults"),
        "low DEFAULTS-LATE 3"
    );
}

#[test]
fn mounts_by_users() {
    let line = "/dev/a /media/a ext4 noauto,user";
    for reader in [
        Reader::UtilLinux,
        Reader::UtilLinuxBefore2_27,
        Reader::Systemd,
    ] {
        assert_eq!(after(reader, line), "low USER-MOUNT 3");
    }
    for reader in [Reader::Unknown, Reader::BusyBox] {
        assert_eq!(
            after(reader, line),
            "low USER-MOUNT 3, low IMPLIED-UNCERTAIN 3, medium SUID-ALLOWED 3, \
             medium DEV-ALLOWED 3, low EXEC-ALLOWED 3"
        );
    }
    assert_eq!(
        after(Reader::UtilLinux, "/dev/a /media/a ext4 user,suid"),
        "medium OPTION-CANCELLED 3, low USER-MOUNT 3, high USER-MOUNT-SUID 3, \
         medium SUID-ALLOWED 3"
    );
    assert_eq!(
        after(Reader::UtilLinux, "/dev/a /media/a ext4 owner"),
        "low USER-MOUNT 3, low EXEC-ALLOWED 3"
    );
    // FAT cannot hold what `suid` would allow.
    assert_eq!(
        after(
            Reader::UtilLinux,
            "/dev/a /media/a vfat umask=077,users,suid,dev"
        ),
        "medium OPTION-CANCELLED 3*2, low USER-MOUNT 3"
    );
    // With a value, `user` is a name for a mount helper.
    assert_eq!(
        unknown("/dev/a /data ext4 user=example,nosuid,nodev,noexec"),
        ""
    );
}

#[test]
fn writable_system_partitions() {
    for (line, expected) in [
        ("/dev/a / ext4 rw", "medium SYSTEM-WRITABLE 1"),
        ("/dev/a / ext4 defaults", "medium SYSTEM-WRITABLE 1"),
        ("/dev/a / ext4 ro", ""),
        ("/dev/a / squashfs defaults", ""),
        ("tmpfs / tmpfs size=1m,mode=755", "low SYSTEM-WRITABLE 1"),
    ] {
        assert_eq!(table(Reader::Unknown, &format!("{line}\n{TMP}")), expected, "{line}");
    }
    assert_eq!(unknown("/dev/a /usr ext4 nodev"), "medium SYSTEM-WRITABLE 3");
    assert_eq!(unknown("/dev/a /etc ext4 nosuid,nodev"), "low SYSTEM-WRITABLE 3");
    assert_eq!(
        unknown("/dev/a /boot ext4 nosuid,nodev,noexec"),
        "low SYSTEM-WRITABLE 3"
    );
}

#[test]
fn overlays() {
    assert_eq!(unknown("o /usr overlay lowerdir=/a:/b,nodev"), "");
    let overlay = "o /usr overlay lowerdir=/usr,upperdir=/run/u,workdir=/run/w,nodev";
    assert_eq!(unknown(overlay), "medium OVERLAY-WRITABLE 3");
    // Changes in memory are gone after a restart.
    let run = "tmpfs /run tmpfs size=1m,mode=755,nosuid,nodev,noexec";
    assert_eq!(unknown(&format!("{run}\n{overlay}")), "low OVERLAY-WRITABLE 4");
    // Here the upper layer is not on the tmpfs, which comes later.
    let late = format!("{overlay}\n{run}");
    assert_eq!(unknown(&late), "medium OVERLAY-WRITABLE 3");
    assert_eq!(after(Reader::Systemd, &late), "low OVERLAY-WRITABLE 3");
    assert_eq!(
        unknown("o /etc overlay lowerdir=/etc,upperdir=/data/u,workdir=/data/w,nosuid,nodev"),
        "low OVERLAY-WRITABLE 3"
    );
    assert_eq!(
        unknown("o /data overlay lowerdir=/a,metacopy=on,nosuid,nodev,noexec"),
        "medium OPTION-NOT-JUDGED 3"
    );
}

#[test]
fn options_next_to_bind() {
    let line = "/data/a /srv/a none bind,nosuid,nodev,noexec";
    for reader in [Reader::UtilLinux, Reader::Systemd] {
        assert_eq!(after(reader, line), "");
    }
    for reader in [
        Reader::Unknown,
        Reader::UtilLinuxBefore2_27,
        Reader::BusyBox,
    ] {
        assert_eq!(after(reader, line), "medium BIND-OPTIONS-IGNORED 3");
        let remount = format!("{line},remount");
        assert_eq!(after(reader, &remount), "info REMOUNT 3");
    }
}

#[test]
fn a_bind_mount_keeps_the_options_of_the_original() {
    let data = "/dev/a /data ext4 nosuid,nodev,noexec";
    for reader in READERS {
        let lines = format!("{data}\n/data/a /srv/a none bind");
        assert_eq!(after(reader, &lines), "", "{reader:?}");
        assert_eq!(
            after(reader, "/data/a /srv/a none bind"),
            "medium SUID-ALLOWED 3, low DEV-ALLOWED 3, low EXEC-ALLOWED 3"
        );
    }
    // The second step of util-linux sets only the options of the line.
    let lines = format!("{data}\n/data/a /srv/a none bind,ro");
    assert_eq!(
        after(Reader::UtilLinux, &lines),
        "medium SUID-ALLOWED 4, low DEV-ALLOWED 4, low EXEC-ALLOWED 4"
    );
    assert_eq!(
        after(Reader::BusyBox, &lines),
        "medium BIND-OPTIONS-IGNORED 4"
    );
}

/// The three findings for a data directory without protections.
fn open_data(line: u32) -> String {
    format!("medium SUID-ALLOWED {line}, low DEV-ALLOWED {line}, low EXEC-ALLOWED {line}")
}

#[test]
fn a_remount_clears_what_it_does_not_repeat() {
    let data = "/dev/a /data ext4 nosuid,nodev,noexec";
    for reader in READERS {
        for line in [
            "/data /data none remount,bind",
            "/data /data none remount,bind,rw",
            "/dev/a /data ext4 remount,rw",
        ] {
            assert_eq!(
                after(reader, &format!("{data}\n{line}")),
                format!("{}, info REMOUNT 4", open_data(4)),
                "{reader:?} {line}"
            );
        }
        // A bind mount shows the options as they are after the remount.
        let lines = format!(
            "{data}\nnone /data none remount,suid,nodev,noexec\n/data/a /srv/a none bind"
        );
        assert_eq!(
            after(reader, &lines),
            "medium SUID-ALLOWED 4, info REMOUNT 4, medium SUID-ALLOWED 5",
            "{reader:?}"
        );
    }
}

#[test]
fn a_bind_mount_shows_what_is_mounted_by_then() {
    let data = "/dev/a /data ext4 nosuid,nodev,noexec";
    let bind = "/data/a /srv/a none bind";
    let late = format!("{bind}\n{data}");
    for reader in [
        Reader::Unknown,
        Reader::UtilLinux,
        Reader::UtilLinuxBefore2_27,
        Reader::BusyBox,
    ] {
        assert_eq!(after(reader, &late), open_data(3), "{reader:?}");
    }
    assert_eq!(after(Reader::Systemd, &late), "");
    // What `noauto` leaves out does not protect.
    assert_eq!(unknown(&format!("{data},noauto\n{bind}")), open_data(4));
    // The later parent lies on top of the protected child.
    let hidden = format!("/dev/b /data/a ext4 nosuid,nodev,noexec\n/dev/a /data ext4 rw\n{bind}");
    assert_eq!(
        unknown(&hidden),
        format!("medium HIDDEN-BY-LATER 3>4, {}, {}", open_data(4), open_data(5))
    );
    // The options of a bind mount of a bind mount are not followed.
    assert_eq!(
        unknown(&format!("{data}\n{bind}\n/srv/a /srv/b none bind")),
        open_data(5)
    );
}

#[test]
fn a_bind_mount_of_content_from_outside() {
    let hints: [&[u8]; 1] = [b"/dev/b"];
    let context = Context::new(Reader::UtilLinux).with_removable(&hints);
    for (original, place) in [
        ("/dev/a /srv/a ext4 nosuid,nodev,noexec", Place::System),
        ("/dev/b /srv/a ext4 nosuid,nodev,noexec", Place::RemovableStated),
        ("/dev/sr0 /srv/a udf nosuid,nodev,noexec", Place::RemovableByType),
        (
            "192.0.2.1:/a /srv/a nfs4 sec=krb5p,nosuid,nodev,noexec",
            Place::Network,
        ),
    ] {
        // `ro` replaces the options of the original, so `nodev` is missing.
        let text = format!("{QUIET}{original}\n/srv/a/b /opt/a none bind,ro\n");
        let findings = audit_text(text.as_bytes(), &context);
        let kind = FindingKind::DevAllowed(place);
        assert_eq!(findings.contains(kind), Some(true), "{original}");
    }
    assert_eq!(
        after(
            Reader::UtilLinux,
            "/dev/a /media/a ext4 nosuid,nodev,noexec\n/media/a/b /opt/a none bind,ro"
        ),
        "medium DEV-ALLOWED 4"
    );
}

#[test]
fn switches_with_a_value_depend_on_the_reader() {
    let line = "/dev/a /data ext4 nosuid=recursive,nodev=recursive,noexec=recursive";
    for reader in [Reader::UtilLinux, Reader::Systemd] {
        assert_eq!(after(reader, line), "");
        assert_eq!(after(reader, "/dev/a /usr ext4 ro=vfs,nodev"), "");
        // Only `ro` and `rw` have a layer.
        assert_eq!(
            after(reader, "/dev/a /data ext4 nosuid=vfs,nodev,noexec"),
            "medium VALUE-UNCLEAR 3, medium SUID-ALLOWED 3"
        );
    }
    for reader in [
        Reader::Unknown,
        Reader::UtilLinuxBefore2_27,
        Reader::BusyBox,
    ] {
        assert_eq!(
            after(reader, line),
            format!("medium VALUE-UNCLEAR 3*3, {}", open_data(3))
        );
    }
}

#[test]
fn rbind_reaches_only_the_top() {
    assert_eq!(
        after(
            Reader::UtilLinux,
            "/data/a /srv/a none rbind,nosuid,nodev,noexec"
        ),
        "low RBIND-INCOMPLETE 3"
    );
    assert_eq!(
        after(
            Reader::UtilLinux,
            "/data/a /srv/a none rbind,nosuid=recursive,nodev=recursive,noexec=recursive"
        ),
        ""
    );
}

#[test]
fn the_same_mount_point_twice() {
    let first = "/dev/a /data ext4 nosuid,nodev,noexec";
    let repeated = format!("{first}\n/dev/b //data/ ext4 nosuid,nodev,noexec");
    assert_eq!(unknown(&repeated), "low MOUNT-POINT-REPEATED 4>3");
    let remount = format!("{first}\n/dev/a /data ext4 remount,nosuid,nodev,noexec");
    assert_eq!(unknown(&remount), "info REMOUNT 4");
}

#[test]
fn a_later_parent_hides_a_mount() {
    let child = "/dev/a /data/a ext4 nosuid,nodev,noexec";
    let parent = "/dev/b /data ext4 nosuid,nodev,noexec";
    let wrong = format!("{child}\n{parent}");
    assert_eq!(unknown(&wrong), "medium HIDDEN-BY-LATER 3>4");
    assert_eq!(after(Reader::Systemd, &wrong), "");
    assert_eq!(unknown(&format!("{parent}\n{child}")), "");
    assert_eq!(unknown(&format!("{wrong},noauto")), "");
    // The root file system is mounted already.
    assert_eq!(
        table(Reader::Unknown, &format!("{TMP}/dev/a / ext4 ro\n")),
        ""
    );
}

#[test]
fn options_of_a_parent_do_not_apply_below() {
    assert_eq!(
        unknown(
            "/dev/a /data ext4 nosuid,nodev,noexec\n\
             /dev/b /data/b ext4 defaults"
        ),
        "medium SUID-ALLOWED 4, low DEV-ALLOWED 4, low EXEC-ALLOWED 4"
    );
}

#[test]
fn mounts_that_can_be_absent() {
    let boot = "/dev/a /boot ext4 ro,nosuid,nodev,noexec";
    for option in ["nofail", "noauto"] {
        assert_eq!(
            unknown(&format!("{boot},{option}")),
            "info MAY-BE-ABSENT 3"
        );
    }
    assert_eq!(unknown(&format!("{boot},noauto,auto")), "");
    assert_eq!(
        unknown("/dev/a /data ext4 nosuid,nodev,noexec,nofail"),
        ""
    );
}

#[test]
fn lines_that_are_not_there() {
    assert_eq!(
        table(Reader::Unknown, "/dev/a / ext4 ro\n"),
        "info TMP-NOT-IN-TEXT 0"
    );
    assert_eq!(table(Reader::Unknown, TMP), "info ROOT-NOT-IN-TEXT 0");
}
