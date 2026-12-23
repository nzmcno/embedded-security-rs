//! Findings. They contain no text from the input.

use crate::key::Key;
use core::fmt;

/// How serious a finding is. The levels are this crate's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Unusual or a little weaker. Check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or unknown.
    Medium,
    /// Whoever controls the network or the server may get control of the device,
    /// the program does not work, or a part was not evaluated.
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

/// One of the two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum File {
    /// The file in `/etc/mender`.
    Main,
    /// The file in `/var/lib/mender`. It counts for settings that are missing in
    /// the main file.
    Fallback,
}

impl fmt::Display for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Main => "main file",
            Self::Fallback => "fallback file",
        })
    }
}

/// What was found. The README explains each code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Not text, or JSON that is not an object. Nothing was evaluated.
    Format,
    /// The text begins with a byte order mark.
    ByteOrderMark,
    /// The text is not valid JSON.
    Syntax,
    /// Sections or lists are nested too deep for this crate.
    TooDeep,
    /// The text is too long for this crate.
    TooLong,
    /// No name in the text belongs to this file.
    OtherFile,
    /// The caller does not know one of the files.
    FileNotSupplied,
    /// The rules were not compared with the stated version.
    VersionUnchecked,
    /// Names that this crate does not know.
    KeyUnknown,
    /// Known names in a place where they have no effect.
    KeyMisplaced,
    /// Names with letters that only some versions take for the usual ones.
    KeyLookalike,
    /// A setting is given twice in one file.
    KeyRepeated(Key),
    /// The value has the wrong type or is out of range for it.
    ValueType(Key),
    /// The program does not accept this value.
    ValueUnknown(Key),
    /// The stated version does not read the setting.
    SettingIgnored(Key),
    /// Only some versions read the setting, and no version is stated.
    SettingVersion(Key),
    /// The program overrides the setting.
    SettingNoEffect(Key),
    /// The main file replaces settings of the fallback file.
    FallbackReplaced,
    /// Characters that hide text or change its direction.
    MisleadingChar,
    /// A private key.
    PrivateKeyInText,
    /// The PIN of a key store.
    PinInText,
    /// A URL with a user name and a password.
    PasswordInUrl,
    /// A value from a documentation or a demonstration.
    ExampleValue(Key),
    /// Every user can usually write to the directory.
    PathTemporary(Key),
    /// The path is relative or contains `..`.
    PathUnclear(Key),
    /// A key or certificate where other data is usually kept.
    PathShared(Key),

    /// The connection to a server has no TLS.
    PlainHttp,
    /// Certificates of servers are not checked.
    CertNotChecked,
    /// The program cannot use the address.
    AddressUnusable,
    /// The server is the device itself.
    AddressOnDevice,
    /// There is no server, or an entry of the list has none.
    ServerMissing,
    /// `ServerURL` and `Servers` are both given.
    ServersConflict,
    /// `ServerCertificate` adds a certificate to the known ones.
    ServerCertAdded,
    /// Only one of certificate and key of the device is given.
    ClientCertIncomplete,
    /// Artifacts do not need a signature.
    Unsigned,
    /// The path of a key for signatures is empty.
    VerifyKeyEmpty,
    /// Keys for signatures are given in two ways.
    VerifyKeysConflict,
    /// The version has a known error in the check of signatures.
    SignatureBypass,
    /// The text contains the token of the tenant.
    TenantToken,
    /// The token of the tenant does not have the form of one.
    TokenUnclear,
    /// The interval is very short, or there is no pause at all. Without a line, it
    /// is missing in a version that has no good default for it.
    PollTooOften(Key),
    /// The interval is very long.
    PollRare(Key),
    /// Scripts or modules are stopped at once.
    TimeoutZero(Key),
    /// The log has details.
    LogVerbose,
    /// Both root partitions are the same.
    SamePartitions,

    /// The remote terminal gives a shell as root.
    TerminalRoot,
    /// The remote terminal is on.
    TerminalOn,
    /// The user of the terminal is missing.
    UserMissing,
    /// Terminal sessions never end by themselves.
    SessionNoLimit,
    /// Terminal sessions last very long.
    SessionLong(Key),
    /// Of the two limits for a session, only the one for inactivity counts.
    SessionIdleOnly,
    /// File transfer reaches every file.
    FilesNoLimits,
    /// The limits for file transfer do not limit the directory.
    FilesRootOpen,
    /// File transfer reaches a directory of the system.
    FilesSystemPlace,
    /// The version checks the directory of file transfer less strictly.
    ChrootCheckOld,
    /// File transfer can replace files.
    FilesOverwrite,
    /// File transfer follows symbolic links.
    FilesLinks,
    /// File transfer can write programs that run with the rights of their owner.
    FilesSuid,
    /// The size of transferred files has no limit.
    FilesNoSizeLimit,
    /// Port forwarding is on.
    PortForwardOn,
}

impl FindingKind {
    /// Stable code, for example `MENDER-PLAIN-HTTP`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.parts().0
    }

    /// The setting that the finding is about, if there is a single one that the
    /// kind does not name already.
    #[must_use]
    pub const fn key(self) -> Option<Key> {
        self.parts().1
    }

    /// Code, setting, message.
    const fn parts(self) -> (&'static str, Option<Key>, &'static str) {
        match self {
            Self::Format => (
                "MENDER-FORMAT",
                None,
                "not a JSON object in UTF-8, nothing was evaluated",
            ),
            Self::ByteOrderMark => (
                "MENDER-BYTE-ORDER-MARK",
                None,
                "byte order mark, which some versions refuse",
            ),
            Self::Syntax => (
                "MENDER-SYNTAX",
                None,
                "not valid JSON from here on, the program does not start or does not use the file",
            ),
            Self::TooDeep => (
                "MENDER-TOO-DEEP",
                None,
                "too many levels, the rest was not evaluated",
            ),
            Self::TooLong => ("MENDER-TOO-LONG", None, "too long, nothing was evaluated"),
            Self::OtherFile => (
                "MENDER-OTHER-FILE",
                None,
                "no known name, this seems to be another file",
            ),
            Self::FileNotSupplied => (
                "MENDER-FILE-NOT-SUPPLIED",
                None,
                "not supplied, so settings that are missing in the other file were not judged",
            ),
            Self::VersionUnchecked => (
                "MENDER-VERSION-UNCHECKED",
                None,
                "rules not compared with this version, or it is the version of the package",
            ),
            Self::KeyUnknown => (
                "MENDER-KEY-UNKNOWN",
                None,
                "unknown name, the program ignores it without a message",
            ),
            Self::KeyMisplaced => (
                "MENDER-KEY-MISPLACED",
                None,
                "known name in the wrong place, the program ignores it without a message",
            ),
            Self::KeyLookalike => (
                "MENDER-KEY-LOOKALIKE",
                None,
                "name with a letter that only some versions take for s or k",
            ),
            Self::KeyRepeated(key) => (
                "MENDER-KEY-REPEATED",
                Some(key),
                "given twice, the last value counts",
            ),
            Self::ValueType(key) => (
                "MENDER-VALUE-TYPE",
                Some(key),
                "wrong type or out of range, the program refuses the file or ignores the setting",
            ),
            Self::ValueUnknown(key) => (
                "MENDER-VALUE-UNKNOWN",
                Some(key),
                "the program does not accept this value",
            ),
            Self::SettingIgnored(key) => (
                "MENDER-SETTING-IGNORED",
                Some(key),
                "the stated version does not read this",
            ),
            Self::SettingVersion(key) => (
                "MENDER-SETTING-VERSION",
                Some(key),
                "only some versions read this, state the version",
            ),
            Self::SettingNoEffect(key) => (
                "MENDER-SETTING-NO-EFFECT",
                Some(key),
                "no effect, the program always uses true",
            ),
            Self::FallbackReplaced => (
                "MENDER-FALLBACK-REPLACED",
                None,
                "the main file replaces this",
            ),
            Self::MisleadingChar => (
                "MENDER-MISLEADING-CHAR",
                None,
                "character that hides text or changes its direction",
            ),
            Self::PrivateKeyInText => (
                "MENDER-PRIVATE-KEY-IN-TEXT",
                None,
                "private key, replace it and keep keys in files of their own",
            ),
            Self::PinInText => ("MENDER-PIN-IN-TEXT", None, "PIN of a key store"),
            Self::PasswordInUrl => (
                "MENDER-PASSWORD-IN-URL",
                None,
                "URL with a user name and a password",
            ),
            Self::ExampleValue(key) => (
                "MENDER-EXAMPLE-VALUE",
                Some(key),
                "value from a documentation or a demonstration",
            ),
            Self::PathTemporary(key) => (
                "MENDER-PATH-TEMPORARY",
                Some(key),
                "in a directory where every user can write",
            ),
            Self::PathUnclear(key) => (
                "MENDER-PATH-UNCLEAR",
                Some(key),
                "not an absolute path, or one with two dots",
            ),
            Self::PathShared(key) => (
                "MENDER-PATH-SHARED",
                Some(key),
                "in a directory for other data, check who can read and write there",
            ),
            Self::PlainHttp => (
                "MENDER-PLAIN-HTTP",
                None,
                "server without TLS, others can read tokens and change answers",
            ),
            Self::CertNotChecked => (
                "MENDER-CERT-NOT-CHECKED",
                None,
                "SkipVerify is on, anybody on the way can act as the server",
            ),
            Self::AddressUnusable => (
                "MENDER-ADDRESS-UNUSABLE",
                None,
                "server address that the program cannot use, no updates from there",
            ),
            Self::AddressOnDevice => (
                "MENDER-ADDRESS-ON-DEVICE",
                None,
                "server on the device itself, check where it leads",
            ),
            Self::ServerMissing => ("MENDER-SERVER-MISSING", None, "no server address"),
            Self::ServersConflict => (
                "MENDER-SERVERS-CONFLICT",
                None,
                "ServerURL and Servers are both given, the program refuses them or skips settings",
            ),
            Self::ServerCertAdded => (
                "MENDER-SERVER-CERT-ADDED",
                None,
                "trusted in addition to the certificates of the system, not instead of them",
            ),
            Self::ClientCertIncomplete => (
                "MENDER-CLIENT-CERT-INCOMPLETE",
                None,
                "HttpsClient has only one of Certificate and Key",
            ),
            Self::Unsigned => (
                "MENDER-UNSIGNED",
                None,
                "no key for signatures, unsigned artifacts are installed",
            ),
            Self::VerifyKeyEmpty => (
                "MENDER-VERIFY-KEY-EMPTY",
                None,
                "empty path of a key, no signature is needed or no artifact is accepted",
            ),
            Self::VerifyKeysConflict => (
                "MENDER-VERIFY-KEYS-CONFLICT",
                None,
                "keys for signatures given twice, the program refuses them or skips settings",
            ),
            Self::SignatureBypass => (
                "MENDER-SIGNATURE-BYPASS",
                None,
                "CVE-2025-67903 in the check of signatures, update to 5.0.4 or newer",
            ),
            Self::TenantToken => (
                "MENDER-TENANT-TOKEN",
                None,
                "token of the tenant, keep this text secret",
            ),
            Self::TokenUnclear => (
                "MENDER-TOKEN-UNCLEAR",
                None,
                "not the form of a tenant token, perhaps a placeholder",
            ),
            Self::PollTooOften(key) => (
                "MENDER-POLL-TOO-OFTEN",
                Some(key),
                "less than a minute or no pause, set a longer time",
            ),
            Self::PollRare(key) => (
                "MENDER-POLL-RARE",
                Some(key),
                "more than a day, urgent updates arrive late",
            ),
            Self::TimeoutZero(key) => (
                "MENDER-TIMEOUT-ZERO",
                Some(key),
                "stopped at once by some versions, updates fail",
            ),
            Self::LogVerbose => (
                "MENDER-LOG-VERBOSE",
                None,
                "DaemonLogLevel writes details into the log",
            ),
            Self::SamePartitions => (
                "MENDER-SAME-PARTITIONS",
                None,
                "RootfsPartA and RootfsPartB are the same, no way back after an update",
            ),
            Self::TerminalRoot => (
                "MENDER-TERMINAL-ROOT",
                None,
                "whoever controls the server gets a shell as root",
            ),
            Self::TerminalOn => ("MENDER-TERMINAL-ON", None, "the remote terminal is on"),
            Self::UserMissing => (
                "MENDER-USER-MISSING",
                None,
                "no User for the terminal, the program does not start",
            ),
            Self::SessionNoLimit => (
                "MENDER-SESSION-NO-LIMIT",
                None,
                "terminal sessions never end by themselves, set StopExpired and ExpireAfterIdle",
            ),
            Self::SessionLong(key) => (
                "MENDER-SESSION-LONG",
                Some(key),
                "terminal sessions stay open very long",
            ),
            Self::SessionIdleOnly => (
                "MENDER-SESSION-IDLE-ONLY",
                None,
                "with both limits for sessions, only ExpireAfterIdle counts",
            ),
            Self::FilesNoLimits => (
                "MENDER-FILES-NO-LIMITS",
                None,
                "without Limits.Enabled the server can read and write every file",
            ),
            Self::FilesRootOpen => (
                "MENDER-FILES-ROOT-OPEN",
                None,
                "file transfer has no Chroot and reaches every directory",
            ),
            Self::FilesSystemPlace => (
                "MENDER-FILES-SYSTEM-PLACE",
                None,
                "Chroot is a directory of the system",
            ),
            Self::ChrootCheckOld => (
                "MENDER-CHROOT-CHECK-OLD",
                None,
                "mender-connect before 3.1.1 checks Chroot less strictly, update it",
            ),
            Self::FilesOverwrite => (
                "MENDER-FILES-OVERWRITE",
                None,
                "file transfer can replace files",
            ),
            Self::FilesLinks => (
                "MENDER-FILES-LINKS",
                None,
                "file transfer follows symbolic links",
            ),
            Self::FilesSuid => (
                "MENDER-FILES-SUID",
                None,
                "file transfer can write programs that run with the rights of their owner",
            ),
            Self::FilesNoSizeLimit => (
                "MENDER-FILES-NO-SIZE-LIMIT",
                None,
                "without MaxFileSize a transfer can fill the storage",
            ),
            Self::PortForwardOn => (
                "MENDER-PORT-FORWARD-ON",
                None,
                "the server can reach the device and its network through port forwarding",
            ),
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (_, key, message) = self.parts();
        if let Some(key) = key {
            write!(f, "{key}: ")?;
        }
        f.write_str(message)
    }
}

/// File and line of something in the input. Line 0 stands for "none".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) file: Option<File>,
    pub(crate) line: u32,
}

impl Place {
    /// For what rests on something that is missing in both files.
    pub(crate) const NOWHERE: Self = Self {
        file: None,
        line: 0,
    };

    pub(crate) const fn new(file: File, line: u32) -> Self {
        Self {
            file: Some(file),
            line,
        }
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The file. `None` if the finding rests on something that is missing in
    /// both files.
    pub file: Option<File>,
    /// Line of the file, counted from 1. The first one if there are several.
    pub line: Option<u32>,
    /// Another line of the same file, for example that of the first value.
    pub related: Option<u32>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, place: Place) -> Self {
        Self {
            severity,
            kind,
            file: place.file,
            line: non_zero(place.line),
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn related_to(mut self, line: u32) -> Self {
        self.related = non_zero(line);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

const fn non_zero(line: u32) -> Option<u32> {
    if line == 0 {
        None
    } else {
        Some(line)
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] MENDER-KEY-REPEATED: main file, line 7: SkipVerify:
    /// given twice, the last value counts (see line 3)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        match (self.file, self.line) {
            (Some(file), Some(line)) => write!(f, "{file}, line {line}: ")?,
            (Some(file), None) => write!(f, "{file}: ")?,
            (None, _) => {}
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

/// Several places with the same finding.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tally {
    first: Place,
    count: u32,
}

impl Tally {
    pub(crate) const EMPTY: Self = Self {
        first: Place::NOWHERE,
        count: 0,
    };

    pub(crate) fn add(&mut self, place: Place) {
        if self.count == 0 {
            self.first = place;
        }
        self.count = self.count.saturating_add(1);
    }

    /// Reports the first place and the number of places, if there are any.
    pub(crate) fn report(
        self,
        severity: Severity,
        kind: FindingKind,
        report: &mut dyn FnMut(Finding),
    ) {
        if self.count > 0 {
            report(Finding::new(severity, kind, self.first).counted(self.count));
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). What concerns the text
/// of the main file comes first, then the text of the fallback file, then what
/// both files mean together.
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
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored. Look at
    /// [`dropped`](Self::dropped) as well.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was found, stored or dropped.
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
        let repeated = FindingKind::KeyRepeated(Key::HttpsClientKey);
        assert_eq!(repeated.key(), Some(Key::HttpsClientKey));
        assert_eq!(
            Finding::new(Severity::Medium, repeated, Place::new(File::Main, 7))
                .related_to(3)
                .to_string(),
            "[medium] MENDER-KEY-REPEATED: main file, line 7: HttpsClient.Key: \
             given twice, the last value counts (see line 3)"
        );
        let missing = FindingKind::FileNotSupplied;
        assert_eq!(
            Finding::new(Severity::Medium, missing, Place::new(File::Fallback, 0)).to_string(),
            "[medium] MENDER-FILE-NOT-SUPPLIED: fallback file: \
             not supplied, so settings that are missing in the other file were not judged"
        );
        assert_eq!(
            Finding::new(Severity::Info, FindingKind::TerminalOn, Place::NOWHERE).to_string(),
            "[info] MENDER-TERMINAL-ON: the remote terminal is on"
        );
    }

    #[test]
    fn a_tally_reports_the_first_place() {
        let mut findings = Findings::<4>::new();
        let mut tally = Tally::EMPTY;
        tally.report(Severity::High, FindingKind::PlainHttp, &mut |finding| {
            findings.push(finding);
        });
        assert!(findings.is_empty());
        tally.add(Place::new(File::Main, 4));
        tally.add(Place::new(File::Main, 6));
        tally.report(Severity::High, FindingKind::PlainHttp, &mut |finding| {
            findings.push(finding);
        });
        let texts: std::vec::Vec<_> = findings.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            ["[high] MENDER-PLAIN-HTTP: main file, line 4: \
              server without TLS, others can read tokens and change answers (2 places)"]
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let finding = |severity, kind| Finding::new(severity, kind, Place::NOWHERE);
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(finding(Severity::High, FindingKind::Format));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(finding(Severity::Info, FindingKind::TerminalOn));
        one.push(finding(Severity::Low, FindingKind::LogVerbose));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::TerminalOn));
        assert!(!one.contains(FindingKind::LogVerbose));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
