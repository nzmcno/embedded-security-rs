//! Properties that hold for every text.

mod common;

use common::found;
use embedded_sec_fstab_audit::{audit, Context, FindingKind, Findings, Place, Reader, Severity};
use proptest::prelude::*;

/// Fields that lead deep into the crate. `%` is replaced by a name.
static SOURCES: [&str; 12] = [
    "/dev/%", "/dev/sr0", "/dev/mapper/%", "UUID=%", "tmpfs", "/data/%", "/%", "192.0.2.1:/%",
    "//%:%@192.0.2.1/a", "%@files.example:/a", "#", "\\040%",
];

static TARGETS: [&str; 14] = [
    "/", "/usr", "/etc", "/boot", "/tmp", "/tmp/%", "/run", "/data", "/data/%", "/media/%",
    "/%", "/%/../a", "none", "/dev/pts",
];

static TYPES: [&str; 20] = [
    "ext4", "vfat", "auto", "none", "tmpfs", "ramfs", "proc", "devpts", "debugfs", "overlay",
    "swap", "nfs", "nfs4", "cifs", "fuse.sshfs", "9p", "ceph", "ubifs", "%", "squashfs",
];

static OPTIONS: [&str; 40] = [
    "defaults", "ro", "rw", "suid", "nosuid", "nodev", "dev", "noexec", "exec", "user", "owner",
    "nouser", "noauto", "nofail", "bind", "rbind", "remount", "_netdev", "size=0", "size=64m",
    "mode=777", "umask=0", "fmask=022", "uid=1000", "hidepid=2", "sec=krb5p", "vers=3",
    "vers=1.0", "password=%", "credentials=/%", "upperdir=/data/%", "lowerdir=/%",
    "verity.roothash=%", "verity.hashdevice=/dev/%", "context=\"%,b\"", "%", "%=%", "\"",
    "\\054suid", "StrictHostKeyChecking=no",
];

prop_compose! {
    fn line()(
        source in prop::sample::select(&SOURCES[..]),
        target in prop::sample::select(&TARGETS[..]),
        kind in prop::sample::select(&TYPES[..]),
        options in prop::collection::vec(prop::sample::select(&OPTIONS[..]), 0..7),
        end in prop::sample::select(vec!["", " 0 0", " x", "\r"]),
    ) -> String {
        format!("{source} {target} {kind} {}{end}\n", options.join(","))
    }
}

fn lines() -> impl Strategy<Value = String> {
    prop::collection::vec(line(), 0..10).prop_map(|lines| lines.concat())
}

fn reader() -> impl Strategy<Value = Reader> {
    prop::sample::select(vec![
        Reader::Unknown,
        Reader::UtilLinux,
        Reader::UtilLinuxBefore2_27,
        Reader::BusyBox,
        Reader::Systemd,
    ])
}

proptest! {
    #[test]
    fn any_bytes(text in prop::collection::vec(any::<u8>(), 0..400), reader in reader()) {
        check(&text, reader);
    }

    #[test]
    fn likely_lines(text in lines(), reader in reader()) {
        check(text.as_bytes(), reader);
    }

    #[test]
    fn names_do_not_matter(text in lines(), reader in reader()) {
        let with = |name: &str| {
            let text = text.replace('%', name);
            let findings: Findings<512> = audit(text.as_bytes(), &Context::new(reader));
            found(&findings)
        };
        prop_assert_eq!(with("zulu1"), with("omega"));
    }

    #[test]
    fn setuid_on_removable_media_is_always_reported(text in lines(), reader in reader()) {
        let text = format!("/dev/a /media/a ext4 nosuid,suid\n{text}");
        let findings: Findings<512> = audit(text.as_bytes(), &Context::new(reader));
        prop_assert!(findings.iter().any(|finding| {
            finding.kind == FindingKind::SuidAllowed(Place::RemovableByPath)
                && finding.severity == Severity::Medium
                && finding.line == Some(1)
        }));
    }
}

fn check(text: &[u8], reader: Reader) {
    let context = Context::new(reader);
    let all: Findings<512> = audit(text, &context);
    let last = text.split(|byte| *byte == b'\n').count();
    for finding in all.iter() {
        for line in [finding.line, finding.related].into_iter().flatten() {
            assert!((1..=last).contains(&(line as usize)));
        }
        assert!(finding.count >= 1);
        assert_ne!(finding.line, finding.related.or(Some(0)));
        assert_eq!(all.contains(finding.kind), Some(true));
    }
    let two: Findings<2> = audit(text, &context);
    let none: Findings<0> = audit(text, &context);
    let count = all.len() + all.dropped();
    assert_eq!(two.len() + two.dropped(), count);
    assert_eq!((none.len(), none.dropped()), (0, count));
    assert_eq!(two.highest_severity(), all.highest_severity());
    assert_eq!(none.highest_severity(), all.highest_severity());
    assert!(two.iter().eq(all.iter().take(2)));
}
