//! Where a file system is mounted, and which protections belong there.

use core::fmt;

use crate::finding::Severity;
use crate::text::Text;

/// What a mount is for, and how this is known.
///
/// Mount point, type and source are only hints. The names say which of them was
/// used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Place {
    /// The mount point is `/`.
    Root,
    /// The mount point is, or is below, a directory with programs, such as `/usr`.
    System,
    /// The mount point is, or is below, `/etc`.
    Configuration,
    /// The mount point is, or is below, `/boot` or `/efi`.
    Boot,
    /// The mount point is, or is below, a directory in which every user can write,
    /// such as `/tmp`.
    SharedTemporary,
    /// The mount point is, or is below, `/run`.
    Runtime,
    /// The mount point is, or is below, `/dev`.
    Devices,
    /// The mount point is, or is below, a directory for data, such as `/home` or
    /// `/var`.
    Data,
    /// The mount point is, or is below, a directory that is usually for removable
    /// media, such as `/media` or `/mnt`. Not certain. For a bind mount, this and the
    /// next three can also come from the mount that it shows.
    RemovableByPath,
    /// The type or the source is that of an optical disc or a floppy disk.
    RemovableByType,
    /// The caller says that the source is removable.
    RemovableStated,
    /// The content comes from another machine, or over the network.
    Network,
    /// Another mount point. What it is for is not known.
    Other,
}

impl Place {
    /// Whether the content can come from outside of the device.
    pub(crate) const fn is_foreign(self) -> bool {
        matches!(
            self,
            Self::RemovableByPath | Self::RemovableByType | Self::RemovableStated | Self::Network
        )
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Root => "root file system",
            Self::System => "directory with programs",
            Self::Configuration => "configuration",
            Self::Boot => "boot files",
            Self::SharedTemporary => "directory where every user can write",
            Self::Runtime => "run-time files",
            Self::Devices => "devices",
            Self::Data => "data directory",
            Self::RemovableByPath => "mount point that is usually for removable media",
            Self::RemovableByType => "disc or floppy disk",
            Self::RemovableStated => "removable, as stated",
            Self::Network => "content from another machine",
            Self::Other => "purpose not known",
        })
    }
}

/// Mount points in the order in which they are compared. All but `/` include what
/// is below them.
static PLACES: [(&str, Place); 35] = [
    ("/", Place::Root),
    ("/boot", Place::Boot),
    ("/efi", Place::Boot),
    ("/etc", Place::Configuration),
    ("/usr", Place::System),
    ("/bin", Place::System),
    ("/sbin", Place::System),
    ("/lib", Place::System),
    ("/lib32", Place::System),
    ("/lib64", Place::System),
    ("/opt", Place::System),
    ("/rom", Place::System),
    ("/system", Place::System),
    ("/vendor", Place::System),
    ("/tmp", Place::SharedTemporary),
    ("/var/tmp", Place::SharedTemporary),
    ("/dev/shm", Place::SharedTemporary),
    ("/run/lock", Place::SharedTemporary),
    ("/var/lock", Place::SharedTemporary),
    ("/run/media", Place::RemovableByPath),
    ("/media", Place::RemovableByPath),
    ("/mnt", Place::RemovableByPath),
    ("/cdrom", Place::RemovableByPath),
    ("/floppy", Place::RemovableByPath),
    ("/run", Place::Runtime),
    ("/var/run", Place::Runtime),
    ("/dev", Place::Devices),
    ("/var", Place::Data),
    ("/home", Place::Data),
    ("/root", Place::Data),
    ("/srv", Place::Data),
    ("/data", Place::Data),
    ("/userdata", Place::Data),
    ("/overlay", Place::Data),
    ("/persist", Place::Data),
];

/// How a path relates to another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    Same,
    Below,
}

/// Whether `path` is `base` or lies below it.
pub(crate) fn relation(path: Text<'_>, base: Text<'_>) -> Option<Relation> {
    let mut names = path.components();
    for expected in base.components() {
        if !names.next()?.same_as(expected) {
            return None;
        }
    }
    Some(if names.next().is_none() {
        Relation::Same
    } else {
        Relation::Below
    })
}

/// Judges by the mount point alone.
pub(crate) fn by_path(target: Text<'_>) -> Place {
    PLACES
        .iter()
        .find(|(path, place)| match relation(target, Text::new(path.as_bytes())) {
            Some(Relation::Same) => true,
            Some(Relation::Below) => *place != Place::Root,
            None => false,
        })
        .map_or(Place::Other, |(_, place)| *place)
}

/// How serious it is if `nosuid`, `nodev` or `noexec` is missing. `None` if the
/// protection does not belong there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Demands {
    pub suid: Option<Severity>,
    pub dev: Option<Severity>,
    pub exec: Option<Severity>,
}

/// `purpose` is known by the mount point, `place` may be known better.
pub(crate) const fn demands(purpose: Place, place: Place) -> Demands {
    use Severity::{Info, Low, Medium};

    let is_foreign = place.is_foreign();
    let (suid, dev, exec) = match purpose {
        // Programs with setuid and device nodes are normal here.
        Place::Root => (None, None, None),
        Place::Devices => (Some(Low), None, None),
        Place::System if is_foreign => (None, Some(Medium), None),
        Place::System => (None, Some(Low), None),
        Place::Configuration if is_foreign => (Some(Medium), Some(Medium), None),
        Place::Configuration => (Some(Low), Some(Low), None),
        _ if is_foreign => (Some(Medium), Some(Medium), Some(Low)),
        Place::SharedTemporary | Place::Data => (Some(Medium), Some(Low), Some(Low)),
        Place::Boot | Place::Runtime => (Some(Low), Some(Low), Some(Low)),
        _ => (Some(Low), Some(Low), Some(Info)),
    };
    Demands { suid, dev, exec }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(path: &str) -> Place {
        by_path(Text::new(path.as_bytes()))
    }

    #[test]
    fn mount_points() {
        for (path, expected) in [
            ("/", Place::Root),
            ("//", Place::Root),
            ("/usr/local", Place::System),
            ("/boot/efi", Place::Boot),
            ("/etc", Place::Configuration),
            ("/tmp", Place::SharedTemporary),
            ("/tmp/", Place::SharedTemporary),
            ("//var/./tmp", Place::SharedTemporary),
            ("/\\164mp", Place::SharedTemporary),
            ("/dev/shm", Place::SharedTemporary),
            ("/dev/pts", Place::Devices),
            ("/run", Place::Runtime),
            ("/run/lock", Place::SharedTemporary),
            ("/run/media/stick", Place::RemovableByPath),
            ("/mnt/a", Place::RemovableByPath),
            ("/var/log", Place::Data),
            ("/tmpfiles", Place::Other),
            ("/a/tmp", Place::Other),
            ("/TMP", Place::Other),
        ] {
            assert_eq!(place(path), expected, "{path}");
        }
    }

    #[test]
    fn a_path_is_not_hidden_by_an_earlier_one() {
        for (path, expected) in &PLACES {
            assert_eq!(place(path), *expected, "{path}");
        }
    }

    #[test]
    fn relations() {
        let relation = |path: &str, base: &str| {
            relation(Text::new(path.as_bytes()), Text::new(base.as_bytes()))
        };
        assert_eq!(relation("/a/b", "/a"), Some(Relation::Below));
        assert_eq!(relation("/a/b", "/a/b/"), Some(Relation::Same));
        assert_eq!(relation("/ab", "/a"), None);
        assert_eq!(relation("/a", "/a/b"), None);
        assert_eq!(relation("/a", "/"), Some(Relation::Below));
    }

    #[test]
    fn foreign_content_counts_more() {
        let known = demands(Place::Data, Place::Data);
        let foreign = demands(Place::Data, Place::Network);
        assert_eq!(known.dev, Some(Severity::Low));
        assert_eq!(foreign.dev, Some(Severity::Medium));
        assert_eq!(demands(Place::Root, Place::Network).suid, None);
        assert_eq!(demands(Place::Devices, Place::Devices).dev, None);
    }
}
