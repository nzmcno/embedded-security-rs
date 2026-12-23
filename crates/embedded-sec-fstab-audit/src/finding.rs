//! Results of an audit.

use core::fmt;

use crate::place::Place;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Unusual or a little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or not judged.
    Medium,
    /// A secret in the text, a way to more rights, or a part of the input was not
    /// evaluated.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found. No variant carries text from the input.
///
/// "Not in this text" is not "not mounted": an initramfs, a unit or a script can
/// mount as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text is UTF-16. Nothing was evaluated.
    Utf16,
    /// The text starts with a UTF-8 byte order mark. It becomes a part of the first
    /// field.
    ByteOrderMark,
    /// The line has a NUL byte. The rest of the line was not evaluated.
    NulByte,
    /// The line has a control character, an unusual blank, or an invisible or text
    /// direction character, and may look different from what is read.
    MisleadingCharacter,
    /// The line ends with a carriage return, which can become a part of the last
    /// field. Judged without it.
    CarriageReturn,
    /// The line has more than 1024 bytes. Readers with a fixed buffer may cut it.
    /// Judged in full.
    LongLine,
    /// The line has fewer than three fields, or its mount point does not start with
    /// `/`. Not judged.
    LineMalformed,
    /// The fifth or sixth field is not a number, or there are more fields. Often a
    /// blank in the options. What follows the blank was not judged.
    ExtraText,
    /// The line has no options. Judged like `defaults`.
    OptionsMissing,
    /// The line has an escape other than those for blank, tab, line feed and
    /// backslash. Judged with the escape resolved, which not every reader does.
    UnusualEscape,
    /// Quotation marks or backslashes next to commas. The reader may split the
    /// options at other places.
    OptionsUnclear,
    /// The mount point has a component `..`. What it is for was not judged.
    PathUnclear,
    /// Too many lines or hints for the bounded comparisons between them. Some were
    /// not made.
    WorkLimit,
    /// A source that the caller stated as removable is not in the text.
    HintUnused,

    /// The options contain a password or key. Often every user can read the file.
    CredentialInOptions,
    /// The source contains a password.
    CredentialInSource,
    /// A comment, or a line that was not judged, contains a password.
    CredentialInComment,
    /// The options name a file with a password or key. Its rights are not visible
    /// here.
    CredentialFile,
    /// A password that is empty.
    PasswordEmpty,

    /// Neither `nosuid` nor something with this effect. Programs with setuid,
    /// setgid or file capabilities keep their effect.
    SuidAllowed(Place),
    /// Neither `nodev` nor something with this effect. Device nodes on the file
    /// system work.
    DevAllowed(Place),
    /// Neither `noexec` nor something with this effect. Note that `noexec` does not
    /// stop an interpreter from reading a script.
    ExecAllowed(Place),
    /// A later option switches a protection off again.
    OptionCancelled,
    /// `defaults` follows a protection. The crate assumes that the protection
    /// stays.
    DefaultsLate,
    /// Ordinary users may mount this.
    UserMount,
    /// Ordinary users may mount this, and setuid programs or device nodes on it are
    /// explicitly allowed.
    UserMountSuid,
    /// `user`, `users`, `owner` or `group` brings protections with util-linux. For
    /// this reader that is not known, so they do not count.
    ImpliedUncertain,
    /// Options that the crate does not know for this type.
    OptionUnknown,
    /// Options that can matter for security and that are not judged.
    OptionNotJudged,
    /// Values that are missing or not understood.
    ValueUnclear,

    /// The type, or the program behind FUSE, is not known. Only general rules were
    /// applied.
    TypeUnknown,
    /// The type is `auto` or a list. Special rules of the type were not applied.
    TypeOpen,
    /// An interface of the kernel that is not judged.
    KernelNotJudged,
    /// A network file system whose protection is not judged.
    NetworkNotJudged,
    /// The host of a virtual machine provides the files.
    HostShare,

    /// A partition with programs, configuration or boot files can be written. `ro`
    /// protects against accidents and some attacks; root can mount it again with
    /// `rw`.
    SystemWritable,
    /// An overlay makes such a directory writable, and changes stay.
    OverlayWritable,
    /// The line shows another mount, and this reader may ignore protections in the
    /// same line.
    BindOptionsIgnored,
    /// `rbind` does not pass its options on to mounts below the source.
    RbindIncomplete,
    /// The line changes a mount instead of making one.
    Remount,
    /// An earlier line has the same mount point. The later mount lies on top.
    MountPointRepeated,
    /// A later line mounts over a directory above. This mount can no longer be
    /// reached by its path.
    HiddenByLater,
    /// `noauto` or `nofail`: the system can run without this mount, and then
    /// without its options.
    MayBeAbsent,
    /// No line for `/` in this text. That does not mean that nothing is mounted.
    RootNotInText,
    /// No line for `/tmp` in this text. It can be mounted elsewhere, or be a
    /// directory of another file system.
    TmpNotInText,

    /// tmpfs without a size. It can take half of the memory.
    SizeByDefault,
    /// tmpfs without a limit, or ramfs, which has none.
    SizeUnlimited,
    /// tmpfs may take more than half of the memory.
    SizeLarge,
    /// tmpfs without a limit for the number of files.
    InodesUnlimited,
    /// Every user can write, and also delete the files of others.
    ModeOpen,
    /// Every user can create files here, by `mode` or because tmpfs starts with mode
    /// 1777.
    ModeShared,

    /// Other users can read or write terminals.
    TerminalsOpen,
    /// Every user sees the processes of others.
    ProcessesVisible,
    /// A group is exempt from `hidepid`.
    ProcessesVisibleToGroup,
    /// An interface for developers is mounted.
    DebugMounted,
    /// An interface for developers is open to others than root.
    DebugOpen,
    /// USB devices are accessible through the old interface.
    UsbInterface,
    /// Every user can write to USB devices or to the endpoints of a USB function.
    UsbOpen,

    /// The type has no rights of its own, and no option sets all of them. They come
    /// from the process that mounts.
    MaskMissing,
    /// Files or directories can be written by every user.
    MaskOpen,
    /// Files for the system belong to another user or group than root.
    OwnerNotRoot,
    /// After an error the file system goes on as if nothing had happened.
    ErrorsContinue,
    /// Access control lists are switched off, so rules in them have no effect.
    AclOff,

    /// The options ask for a check of the content, for example with dm-verity.
    IntegrityStated,
    /// Options for dm-verity are incomplete, or this reader may not know them.
    VerityUncertain,
    /// dm-verity logs changed blocks and uses them.
    VerityIgnored,
    /// The source is a device mapper device. Whether it encrypts or verifies is not
    /// visible here.
    DeviceMapper,
    /// The source does not show whether swap is encrypted. Memory with keys can get
    /// there.
    SwapPlain,

    /// NFS without Kerberos and TLS. The server believes the user numbers it is
    /// told, and the content is readable and changeable on the way.
    NfsUnprotected,
    /// NFS with TLS but without Kerberos, or with Kerberos but without encryption.
    NfsPartlyProtected,
    /// NFS version 2 or 3, or a version that the server chooses.
    NfsVersion,
    /// NFS over UDP, with `soft`, or without locks. Data can be damaged.
    NfsUnreliable,
    /// NFS from a port that every program can use.
    NfsUnprivilegedPort,
    /// SMB without a login.
    SmbGuest,
    /// SMB 1.
    SmbVersionOld,
    /// SMB without a version. Kernels before 4.13 use version 1.
    SmbVersionOpen,
    /// SMB with a weak login, or none.
    SmbLoginWeak,
    /// SMB without encryption.
    SmbNotEncrypted,
    /// SMB that does not ask for signatures.
    SmbNotSigned,
    /// Rights of files on the SMB share are not checked on this device.
    SmbNoPermissions,
    /// sshfs connects without a check of the server's key.
    HostKeyNotChecked,
    /// sshfs accepts the server's key at the first connection.
    HostKeyFirstUse,
    /// sshfs goes around ssh, or uses version 1 of it.
    SshBypassed,
    /// Users other than the one who mounts get access through FUSE.
    AllowOther,
    /// 9P over TCP or RDMA, without protection.
    NinePUnprotected,
    /// 9P with one identity for all users.
    NinePSharedAccess,
}

impl FindingKind {
    /// Stable code, for example `FSTAB-SUID-ALLOWED`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.texts().0
    }

    const fn texts(self) -> (&'static str, &'static str) {
        match self {
            Self::Utf16 => ("FSTAB-UTF16", "UTF-16 text; nothing was evaluated"),
            Self::ByteOrderMark => (
                "FSTAB-BYTE-ORDER-MARK",
                "byte order mark; it becomes a part of the first field",
            ),
            Self::NulByte => (
                "FSTAB-NUL",
                "NUL byte; the rest of the line was not evaluated",
            ),
            Self::MisleadingCharacter => (
                "FSTAB-MISLEADING-CHAR",
                "control, invisible or text direction character",
            ),
            Self::CarriageReturn => (
                "FSTAB-CARRIAGE-RETURN",
                "carriage return at the end; it can become a part of the last field",
            ),
            Self::LongLine => (
                "FSTAB-LONG-LINE",
                "very long line; a reader may cut it",
            ),
            Self::LineMalformed => (
                "FSTAB-LINE-MALFORMED",
                "fewer than three fields, or no absolute mount point; not judged",
            ),
            Self::ExtraText => (
                "FSTAB-EXTRA-TEXT",
                "text after the options that is not judged; is there a blank in the options?",
            ),
            Self::OptionsMissing => (
                "FSTAB-OPTIONS-MISSING",
                "no options; judged like defaults",
            ),
            Self::UnusualEscape => (
                "FSTAB-UNUSUAL-ESCAPE",
                "unusual escape; readers may resolve it differently",
            ),
            Self::OptionsUnclear => (
                "FSTAB-OPTIONS-UNCLEAR",
                "quotation marks or backslashes; the reader may split the options differently",
            ),
            Self::PathUnclear => (
                "FSTAB-PATH-UNCLEAR",
                "mount point with two dots; its purpose was not judged",
            ),
            Self::WorkLimit => (
                "FSTAB-WORK-LIMIT",
                "too many lines or hints; not all were compared with each other",
            ),
            Self::HintUnused => (
                "FSTAB-HINT-UNUSED",
                "a source stated as removable is not in this text",
            ),
            Self::CredentialInOptions => (
                "FSTAB-CREDENTIAL-IN-OPTIONS",
                "password or key in the options",
            ),
            Self::CredentialInSource => ("FSTAB-CREDENTIAL-IN-SOURCE", "password in the source"),
            Self::CredentialInComment => (
                "FSTAB-CREDENTIAL-IN-COMMENT",
                "password in a comment or in a line that is not judged",
            ),
            Self::CredentialFile => (
                "FSTAB-CREDENTIAL-FILE",
                "names a file with a password or key; check who can read it",
            ),
            Self::PasswordEmpty => ("FSTAB-PASSWORD-EMPTY", "empty password"),
            Self::SuidAllowed(_) => (
                "FSTAB-SUID-ALLOWED",
                "setuid programs and file capabilities keep their effect",
            ),
            Self::DevAllowed(_) => ("FSTAB-DEV-ALLOWED", "device nodes work"),
            Self::ExecAllowed(_) => ("FSTAB-EXEC-ALLOWED", "programs can be started"),
            Self::OptionCancelled => (
                "FSTAB-OPTION-CANCELLED",
                "a later option switches a protection off",
            ),
            Self::DefaultsLate => (
                "FSTAB-DEFAULTS-LATE",
                "defaults after a protection; put it first",
            ),
            Self::UserMount => ("FSTAB-USER-MOUNT", "ordinary users may mount this"),
            Self::UserMountSuid => (
                "FSTAB-USER-MOUNT-SUID",
                "ordinary users may mount this with setuid programs or device nodes",
            ),
            Self::ImpliedUncertain => (
                "FSTAB-IMPLIED-UNCERTAIN",
                "whether this reader adds nosuid, nodev and noexec to user is not known",
            ),
            Self::OptionUnknown => ("FSTAB-OPTION-UNKNOWN", "option not known for this type"),
            Self::OptionNotJudged => (
                "FSTAB-OPTION-NOT-JUDGED",
                "option that can matter for security and is not judged",
            ),
            Self::ValueUnclear => (
                "FSTAB-VALUE-UNCLEAR",
                "value missing or not understood; not judged",
            ),
            Self::TypeUnknown => (
                "FSTAB-TYPE-UNKNOWN",
                "unknown type; only general rules were applied",
            ),
            Self::TypeOpen => (
                "FSTAB-TYPE-OPEN",
                "the medium decides the type; rules for single types were not applied",
            ),
            Self::KernelNotJudged => (
                "FSTAB-KERNEL-NOT-JUDGED",
                "interface of the kernel; not judged",
            ),
            Self::NetworkNotJudged => (
                "FSTAB-NETWORK-NOT-JUDGED",
                "network file system whose protection is not judged",
            ),
            Self::HostShare => (
                "FSTAB-HOST-SHARE",
                "the host of the virtual machine provides the files",
            ),
            Self::SystemWritable => (
                "FSTAB-SYSTEM-WRITABLE",
                "programs, configuration or boot files are mounted writable",
            ),
            Self::OverlayWritable => (
                "FSTAB-OVERLAY-WRITABLE",
                "an overlay makes system files changeable",
            ),
            Self::BindOptionsIgnored => (
                "FSTAB-BIND-OPTIONS-IGNORED",
                "this reader may ignore protections next to bind",
            ),
            Self::RbindIncomplete => (
                "FSTAB-RBIND-INCOMPLETE",
                "the options do not apply to mounts below the source",
            ),
            Self::Remount => ("FSTAB-REMOUNT", "changes a mount that exists already"),
            Self::MountPointRepeated => (
                "FSTAB-MOUNT-POINT-REPEATED",
                "same mount point as an earlier line",
            ),
            Self::HiddenByLater => (
                "FSTAB-HIDDEN-BY-LATER",
                "a later line mounts over a directory above",
            ),
            Self::MayBeAbsent => (
                "FSTAB-MAY-BE-ABSENT",
                "the system can run without this mount",
            ),
            Self::RootNotInText => (
                "FSTAB-ROOT-NOT-IN-TEXT",
                "no line for the root file system; it is mounted from elsewhere",
            ),
            Self::TmpNotInText => (
                "FSTAB-TMP-NOT-IN-TEXT",
                "no line for /tmp in this text; look for other places that mount it",
            ),
            Self::SizeByDefault => (
                "FSTAB-SIZE-BY-DEFAULT",
                "no size; can take half of the memory",
            ),
            Self::SizeUnlimited => ("FSTAB-SIZE-UNLIMITED", "can take the whole memory"),
            Self::SizeLarge => ("FSTAB-SIZE-LARGE", "can take more than half of the memory"),
            Self::InodesUnlimited => (
                "FSTAB-INODES-UNLIMITED",
                "no limit for the number of files in memory",
            ),
            Self::ModeOpen => (
                "FSTAB-MODE-OPEN",
                "every user can write and delete the files of others",
            ),
            Self::ModeShared => ("FSTAB-MODE-SHARED", "every user can create files here"),
            Self::TerminalsOpen => (
                "FSTAB-TERMINALS-OPEN",
                "users can read or write the terminals of others",
            ),
            Self::ProcessesVisible => (
                "FSTAB-PROCESSES-VISIBLE",
                "every user sees the processes of others",
            ),
            Self::ProcessesVisibleToGroup => (
                "FSTAB-PROCESSES-VISIBLE-TO-GROUP",
                "a group is exempt from hidepid",
            ),
            Self::DebugMounted => (
                "FSTAB-DEBUG-MOUNTED",
                "interface for developers is mounted",
            ),
            Self::DebugOpen => (
                "FSTAB-DEBUG-OPEN",
                "interface for developers is open to others than root",
            ),
            Self::UsbInterface => (
                "FSTAB-USB-INTERFACE",
                "old interface to USB devices is mounted",
            ),
            Self::UsbOpen => ("FSTAB-USB-OPEN", "every user can write to USB"),
            Self::MaskMissing => (
                "FSTAB-MASK-MISSING",
                "no mask for files or directories; the mounting process decides",
            ),
            Self::MaskOpen => ("FSTAB-MASK-OPEN", "every user can write files or directories"),
            Self::OwnerNotRoot => (
                "FSTAB-OWNER-NOT-ROOT",
                "system files belong to another user or group than root",
            ),
            Self::ErrorsContinue => (
                "FSTAB-ERRORS-CONTINUE",
                "goes on after errors in the file system",
            ),
            Self::AclOff => ("FSTAB-ACL-OFF", "access control lists have no effect"),
            Self::IntegrityStated => (
                "FSTAB-INTEGRITY-STATED",
                "options ask for a check of the content; the key or hash was not checked",
            ),
            Self::VerityUncertain => (
                "FSTAB-VERITY-UNCERTAIN",
                "dm-verity incomplete, or not known to this reader",
            ),
            Self::VerityIgnored => (
                "FSTAB-VERITY-IGNORED",
                "dm-verity uses changed blocks and only logs them",
            ),
            Self::DeviceMapper => (
                "FSTAB-DEVICE-MAPPER",
                "whether the device encrypts or verifies is not visible here",
            ),
            Self::SwapPlain => (
                "FSTAB-SWAP-PLAIN",
                "the source does not show that swap is encrypted",
            ),
            Self::NfsUnprotected => (
                "FSTAB-NFS-UNPROTECTED",
                "NFS without a proof of identity and without encryption",
            ),
            Self::NfsPartlyProtected => (
                "FSTAB-NFS-PARTLY-PROTECTED",
                "NFS without a proof of identity, or without encryption",
            ),
            Self::NfsVersion => (
                "FSTAB-NFS-VERSION",
                "NFS version below 4, or left to the server",
            ),
            Self::NfsUnreliable => ("FSTAB-NFS-UNRELIABLE", "NFS options that can damage data"),
            Self::NfsUnprivilegedPort => (
                "FSTAB-NFS-UNPRIVILEGED-PORT",
                "NFS from a port that every program can use",
            ),
            Self::SmbGuest => ("FSTAB-SMB-GUEST", "SMB without a login"),
            Self::SmbVersionOld => ("FSTAB-SMB-VERSION-OLD", "SMB version 1"),
            Self::SmbVersionOpen => (
                "FSTAB-SMB-VERSION-OPEN",
                "SMB without a version; old kernels use version 1",
            ),
            Self::SmbLoginWeak => ("FSTAB-SMB-LOGIN-WEAK", "SMB with a weak login or none"),
            Self::SmbNotEncrypted => ("FSTAB-SMB-NOT-ENCRYPTED", "SMB without encryption"),
            Self::SmbNotSigned => (
                "FSTAB-SMB-NOT-SIGNED",
                "SMB that does not ask for signatures",
            ),
            Self::SmbNoPermissions => (
                "FSTAB-SMB-NO-PERMISSIONS",
                "local users are not checked before they use the share",
            ),
            Self::HostKeyNotChecked => (
                "FSTAB-HOST-KEY-NOT-CHECKED",
                "the key of the SSH server is not checked",
            ),
            Self::HostKeyFirstUse => (
                "FSTAB-HOST-KEY-FIRST-USE",
                "the key of an unknown SSH server is accepted",
            ),
            Self::SshBypassed => (
                "FSTAB-SSH-BYPASSED",
                "the connection does not use a current version of SSH",
            ),
            Self::AllowOther => ("FSTAB-ALLOW-OTHER", "other users get access through FUSE"),
            Self::NinePUnprotected => (
                "FSTAB-9P-UNPROTECTED",
                "9P over the network, without protection",
            ),
            Self::NinePSharedAccess => (
                "FSTAB-9P-SHARED-ACCESS",
                "all users have the same identity at the 9P server",
            ),
        }
    }

    const fn place(self) -> Option<Place> {
        match self {
            Self::SuidAllowed(place) | Self::DevAllowed(place) | Self::ExecAllowed(place) => {
                Some(place)
            }
            _ => None,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.texts().1)?;
        match self.place() {
            Some(place) => write!(f, " ({place})"),
            None => Ok(()),
        }
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The line, counted from 1. `None` if it concerns the whole text.
    pub line: Option<u32>,
    /// Another line that belongs to it, for example the one with the same mount
    /// point.
    pub related: Option<u32>,
    /// Number of places, at least 1. They are in the same line, except for
    /// [`FindingKind::CarriageReturn`] and [`FindingKind::HintUnused`]. There it is
    /// the number of lines, of which `line` is the first, and of hints.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: Option<u32>) -> Self {
        Self {
            severity,
            kind,
            line,
            related: None,
            count: 1,
        }
    }
}

impl fmt::Display for Finding {
    /// For example `[low] FSTAB-MOUNT-POINT-REPEATED: line 7: same mount point as
    /// an earlier line (see line 3)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about single
/// lines come first, in reading order, then those about the whole text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind. `None` if none is stored but some
    /// were dropped.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> Option<bool> {
        if self.iter().any(|finding| finding.kind == kind) {
            Some(true)
        } else if self.dropped > 0 {
            None
        } else {
            Some(false)
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was found, not even something that was dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        let mut finding = Finding::new(
            Severity::Medium,
            FindingKind::DevAllowed(Place::RemovableByPath),
            Some(7),
        );
        assert_eq!(
            finding.to_string(),
            "[medium] FSTAB-DEV-ALLOWED: line 7: device nodes work \
             (mount point that is usually for removable media)"
        );
        finding.kind = FindingKind::MountPointRepeated;
        finding.related = Some(3);
        finding.count = 2;
        assert_eq!(
            finding.to_string(),
            "[medium] FSTAB-MOUNT-POINT-REPEATED: line 7: same mount point as an earlier \
             line (see line 3) (2 places)"
        );
        let whole = Finding::new(Severity::High, FindingKind::Utf16, None);
        assert_eq!(
            whole.to_string(),
            "[high] FSTAB-UTF16: UTF-16 text; nothing was evaluated"
        );
    }

    #[test]
    fn a_full_list_counts_on() {
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        assert_eq!(findings.contains(FindingKind::Remount), Some(false));
        findings.push(Finding::new(Severity::Info, FindingKind::Remount, Some(1)));
        findings.push(Finding::new(Severity::High, FindingKind::NulByte, Some(2)));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::Remount), Some(true));
        assert_eq!(findings.contains(FindingKind::NulByte), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.push(Finding::new(Severity::Low, FindingKind::Remount, None));
        assert!(!none.is_empty());
        assert_eq!(none.len(), 0);
    }
}
