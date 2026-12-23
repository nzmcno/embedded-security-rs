//! Results of an audit.

use core::fmt;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, or not effective as written.
    Medium,
    /// Others can put a package on the device without a signature, or a text was not
    /// judged.
    High,
}

impl Severity {
    /// One step less, but not less than [`Severity::Info`].
    pub(crate) const fn less(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The list of files is empty.
    NoFiles,
    /// More files than are evaluated. None was.
    TooManyFiles,
    /// The text is larger than is evaluated. Nothing in it was judged.
    FileTooLarge,
    /// The text is UTF-16. Nothing in it was judged.
    Utf16,
    /// The text begins like a file of another format. Nothing in it was judged.
    WrongFormat,
    /// The text has a NUL byte. What follows it was judged as a new line.
    NulByte,
    /// The text has carriage returns.
    CarriageReturn,
    /// The line has control characters, unusual blanks, invisible or text direction
    /// characters, or is no valid UTF-8, and may look different from what is read.
    MisleadingCharacter,
    /// The package manager does not read a file of this name. It was not judged.
    FileNotRead,
    /// A file with the same name in a directory of higher rank replaces this one, which
    /// was not judged.
    FileReplaced,
    /// Another file has the same name, and it is not known which one counts. Both were
    /// judged.
    FileRepeated,
    /// The caller did not state that all files were given. Others can change the result.
    NotAllFiles,
    /// No source is in use.
    NoSource,
    /// The nesting or the name of an option is deeper than is evaluated. The option, or
    /// the rest of the file, was not judged.
    LimitReached,
    /// More sources than are compared with each other. They were judged one by one.
    TooManySources,

    /// The line cannot be read as the manual describes it. The program may refuse the
    /// file.
    LineBroken,
    /// The value cannot be judged. It does not count as protection.
    ValueUnclear,
    /// An option that is not in the manual. apt ignores such options without a message.
    OptionUnknown,
    /// An option that resembles one for protection but is not written like it, such as
    /// `signedby`. It may have no effect.
    OptionMisspelt,
    /// A switch of opkg with a value such as `0`. opkg can count it as switched on.
    SwitchWithValue,
    /// `#include` reads another file, which is not known here.
    IncludeNotFollowed,
    /// The setting is weak, but a later one replaces or clears it.
    SettingReplaced,

    /// Neither the lists nor the packages are checked by a signature.
    NoSignatureCheck,
    /// No signature check was seen in the given files. It is off by default.
    SignatureCheckNotSeen,
    /// Packages are checked by a signature, but the list of packages is not.
    ListNotChecked,
    /// This source counts as trusted without a check.
    SourceTrusted,
    /// Packages without a valid signature are installed without a question.
    UnauthenticatedAllowed,
    /// Lists without a valid signature are accepted.
    InsecureAllowed,
    /// Lists with a weak signature are accepted.
    WeakAllowed,
    /// A source that was signed may continue without a signature.
    DowngradeAllowed,
    /// MD5 or SHA-1 counts as a protection.
    WeakHash,
    /// Packages that differ from their checksum are installed.
    ChecksumIgnored,
    /// The program that checks signatures, or its options, were changed.
    VerifierChanged,
    /// The type of signature no longer exists.
    SignatureType,
    /// Any key in the keyring counts, whatever trust it has there.
    AnyTrustLevel,
    /// Every disc counts as trusted.
    DiscTrusted,
    /// dpkg installs packages although their own signature is wrong.
    PackageSignatureIgnored,
    /// The source names no key, so every key of the shared keyring may sign it. Reported
    /// once for each file.
    SharedKeyring,
    /// The key is named by its fingerprint. The newest manual no longer describes this.
    KeyByFingerprint,
    /// The same source is listed twice, once with and once without a check.
    ContradictingSources,
    /// Old lists are accepted, so updates can be withheld.
    ExpiryNotChecked,

    /// Fetched without encryption. Reported once for each file.
    PlainTransport,
    /// The certificate of the server is not checked.
    CertificateNotChecked,
    /// A password, or a name that may be a token, or a private key is in the text.
    Credentials,
    /// The addresses come from a list, which is not known here.
    MirrorList,

    /// The source is a local directory or a removable medium.
    LocalSource,
    /// The source is switched off. It was not judged.
    SourceDisabled,
    /// The source is used only for packages that ask for it.
    TaggedSource,
    /// A branch in development is used together with a stable one.
    MixedBranches,
    /// The source may change its name or release without a question.
    ReleaseChangeAllowed,
    /// Automatic updates accept packages of every source.
    AnyOrigin,

    /// A program, key or directory is in a place where usually every user can write.
    WritablePlace,
    /// A program, key or directory is in a home directory or on a removable medium.
    UserPlace,
    /// apt starts a program or a shell command. It was not judged.
    Hook,
    /// An option that forces an action against a check that is not about signatures.
    ForceOption,
    /// Downloads run as root instead of an account with fewer rights.
    DownloadAsRoot,
    /// Keys, sources or settings are read from another place than usual.
    PlacesChanged,
}

impl FindingKind {
    /// A stable code, such as `PKG-SOURCE-TRUSTED`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoFiles => "PKG-NO-FILES",
            Self::TooManyFiles => "PKG-TOO-MANY-FILES",
            Self::FileTooLarge => "PKG-FILE-TOO-LARGE",
            Self::Utf16 => "PKG-UTF16",
            Self::WrongFormat => "PKG-WRONG-FORMAT",
            Self::NulByte => "PKG-NUL",
            Self::CarriageReturn => "PKG-CR",
            Self::MisleadingCharacter => "PKG-MISLEADING-CHAR",
            Self::FileNotRead => "PKG-FILE-NOT-READ",
            Self::FileReplaced => "PKG-FILE-REPLACED",
            Self::FileRepeated => "PKG-FILE-REPEATED",
            Self::NotAllFiles => "PKG-NOT-ALL-FILES",
            Self::NoSource => "PKG-NO-SOURCE",
            Self::LimitReached => "PKG-LIMIT",
            Self::TooManySources => "PKG-TOO-MANY-SOURCES",
            Self::LineBroken => "PKG-LINE-BROKEN",
            Self::ValueUnclear => "PKG-VALUE-UNCLEAR",
            Self::OptionUnknown => "PKG-OPTION-UNKNOWN",
            Self::OptionMisspelt => "PKG-OPTION-MISSPELT",
            Self::SwitchWithValue => "PKG-SWITCH-VALUE",
            Self::IncludeNotFollowed => "PKG-INCLUDE",
            Self::SettingReplaced => "PKG-SETTING-REPLACED",
            Self::NoSignatureCheck => "PKG-NO-SIGNATURE-CHECK",
            Self::SignatureCheckNotSeen => "PKG-SIGNATURE-NOT-SEEN",
            Self::ListNotChecked => "PKG-LIST-NOT-CHECKED",
            Self::SourceTrusted => "PKG-SOURCE-TRUSTED",
            Self::UnauthenticatedAllowed => "PKG-UNAUTHENTICATED",
            Self::InsecureAllowed => "PKG-INSECURE-ALLOWED",
            Self::WeakAllowed => "PKG-WEAK-ALLOWED",
            Self::DowngradeAllowed => "PKG-DOWNGRADE-ALLOWED",
            Self::WeakHash => "PKG-WEAK-HASH",
            Self::ChecksumIgnored => "PKG-CHECKSUM-IGNORED",
            Self::VerifierChanged => "PKG-VERIFIER-CHANGED",
            Self::SignatureType => "PKG-SIGNATURE-TYPE",
            Self::AnyTrustLevel => "PKG-ANY-TRUST-LEVEL",
            Self::DiscTrusted => "PKG-DISC-TRUSTED",
            Self::PackageSignatureIgnored => "PKG-PACKAGE-SIGNATURE",
            Self::SharedKeyring => "PKG-SHARED-KEYRING",
            Self::KeyByFingerprint => "PKG-FINGERPRINT",
            Self::ContradictingSources => "PKG-CONTRADICTION",
            Self::ExpiryNotChecked => "PKG-EXPIRY",
            Self::PlainTransport => "PKG-PLAIN-TRANSPORT",
            Self::CertificateNotChecked => "PKG-CERTIFICATE",
            Self::Credentials => "PKG-CREDENTIALS",
            Self::MirrorList => "PKG-MIRROR-LIST",
            Self::LocalSource => "PKG-LOCAL-SOURCE",
            Self::SourceDisabled => "PKG-SOURCE-DISABLED",
            Self::TaggedSource => "PKG-TAGGED-SOURCE",
            Self::MixedBranches => "PKG-MIXED-BRANCHES",
            Self::ReleaseChangeAllowed => "PKG-RELEASE-CHANGE",
            Self::AnyOrigin => "PKG-ANY-ORIGIN",
            Self::WritablePlace => "PKG-WRITABLE-PLACE",
            Self::UserPlace => "PKG-USER-PLACE",
            Self::Hook => "PKG-HOOK",
            Self::ForceOption => "PKG-FORCE",
            Self::DownloadAsRoot => "PKG-DOWNLOAD-AS-ROOT",
            Self::PlacesChanged => "PKG-PLACES-CHANGED",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::NoFiles => "no files were given",
            Self::TooManyFiles => "too many files; none was judged",
            Self::FileTooLarge => "text too large; not judged",
            Self::Utf16 => "UTF-16; nothing was judged",
            Self::WrongFormat => "begins like a file of another format; not judged",
            Self::NulByte => "NUL byte; what follows was judged as a new line",
            Self::CarriageReturn => "carriage return",
            Self::MisleadingCharacter => "characters that can hide what is read",
            Self::FileNotRead => "a file of this name is not read; not judged",
            Self::FileReplaced => "a file with the same name replaces this one; not judged",
            Self::FileRepeated => "another file has the same name; only one may count",
            Self::NotAllFiles => "not all files were given; others can change the result",
            Self::NoSource => "no source is in use",
            Self::LimitReached => "nested too deeply; not judged",
            Self::TooManySources => "too many sources to compare them with each other",
            Self::LineBroken => "cannot be read as the manual describes",
            Self::ValueUnclear => "value that cannot be judged; not counted as protection",
            Self::OptionUnknown => "unknown option; probably no effect",
            Self::OptionMisspelt => "resembles an option for protection but is written differently",
            Self::SwitchWithValue => "opkg can count this switch as on, whatever its value is",
            Self::IncludeNotFollowed => "reads another file; not judged",
            Self::SettingReplaced => "weak setting that a later one replaces",
            Self::NoSignatureCheck => "no signature is checked",
            Self::SignatureCheckNotSeen => {
                "no signature check in the given files; it is off by default"
            }
            Self::ListNotChecked => "the signature of the package list is not checked",
            Self::SourceTrusted => "source is trusted without a check",
            Self::UnauthenticatedAllowed => {
                "packages without a valid signature are installed without a question"
            }
            Self::InsecureAllowed => "lists without a valid signature are accepted",
            Self::WeakAllowed => "lists with a weak signature are accepted",
            Self::DowngradeAllowed => "a signed source may continue without a signature",
            Self::WeakHash => "MD5 or SHA-1 counts as protection",
            Self::ChecksumIgnored => "packages with a wrong checksum are installed",
            Self::VerifierChanged => "the check of signatures runs in another way than usual",
            Self::SignatureType => "type of signature that no longer exists",
            Self::AnyTrustLevel => "every key in the keyring counts",
            Self::DiscTrusted => "every disc is trusted",
            Self::PackageSignatureIgnored => "dpkg accepts wrong signatures of packages",
            Self::SharedKeyring => "no key is named; every key of the shared keyring counts",
            Self::KeyByFingerprint => "key named by fingerprint; not in the newest manual",
            Self::ContradictingSources => "same source once with and once without a check",
            Self::ExpiryNotChecked => "old lists are accepted, so updates can be withheld",
            Self::PlainTransport => "fetched without encryption",
            Self::CertificateNotChecked => "the certificate of the server is not checked",
            Self::Credentials => "password, token or private key in a file that others can read",
            Self::MirrorList => "addresses come from a list; not judged",
            Self::LocalSource => "source on the device or on a medium",
            Self::SourceDisabled => "switched off; not judged",
            Self::TaggedSource => "used only for packages that ask for it",
            Self::MixedBranches => "branch in development together with a stable one",
            Self::ReleaseChangeAllowed => "source may change its release without a question",
            Self::AnyOrigin => "automatic updates accept every source",
            Self::WritablePlace => "in a place where usually every user can write",
            Self::UserPlace => "in a home directory or on a removable medium",
            Self::Hook => "starts a program or command; not judged",
            Self::ForceOption => "forces an action against a check",
            Self::DownloadAsRoot => "downloads run as root",
            Self::PlacesChanged => "keys, sources or settings come from another place",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// A place in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Place {
    /// The position of the file in the slice, counted from 0. `None` if it is about all
    /// files.
    pub file: Option<usize>,
    /// The line, counted from 1. `None` if it is about the whole file.
    pub line: Option<u32>,
}

impl Place {
    /// About all files.
    pub(crate) const EVERYWHERE: Self = Self {
        file: None,
        line: None,
    };
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.file, self.line) {
            (Some(file), Some(line)) => write!(f, "file {file}, line {line}"),
            (Some(file), None) => write!(f, "file {file}"),
            (None, Some(line)) => write!(f, "line {line}"),
            (None, None) => f.write_str("all files"),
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
    /// Where.
    pub place: Place,
    /// Another place that belongs to it: the setting that replaces this one or was
    /// replaced by it, the other entry of the same source, or the other file with the
    /// same name.
    pub related: Option<Place>,
}

impl fmt::Display for Finding {
    /// For example `[high] PKG-SOURCE-TRUSTED: file 0, line 3: source is trusted without a
    /// check`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: {}: {}",
            self.severity,
            self.kind.code(),
            self.place,
            self.kind
        )?;
        match self.related {
            Some(related) => write!(f, " (see {related})"),
            None => Ok(()),
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about the form of
/// the files come first, then those of opkg, apt and apk. For each of them, settings that
/// concern all sources come after the sources.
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

/// How many kinds can be reported once for each file.
const ONCE: usize = 2;

/// Hands findings on with their place.
pub(crate) struct Report<'s> {
    sink: &'s mut dyn FnMut(Finding),
    file: Option<usize>,
    last: Option<Finding>,
    once: [Option<FindingKind>; ONCE],
}

impl<'s> Report<'s> {
    pub(crate) fn new(sink: &'s mut dyn FnMut(Finding)) -> Self {
        Self {
            sink,
            file: None,
            last: None,
            once: [None; ONCE],
        }
    }

    /// From here on, findings are about this file.
    pub(crate) fn open(&mut self, file: usize) {
        self.file = Some(file);
        self.once = [None; ONCE];
    }

    pub(crate) fn place(&self, line: u32) -> Place {
        Place {
            file: self.file,
            line: Some(line),
        }
    }

    /// About a line of the open file.
    pub(crate) fn add(&mut self, line: u32, severity: Severity, kind: FindingKind) {
        self.add_at(self.place(line), severity, kind, None);
    }

    /// About the open file.
    pub(crate) fn add_to_file(
        &mut self,
        severity: Severity,
        kind: FindingKind,
        related: Option<Place>,
    ) {
        let place = Place {
            file: self.file,
            line: None,
        };
        self.add_at(place, severity, kind, related);
    }

    /// Only the first finding of this kind in the open file is reported.
    pub(crate) fn add_once(&mut self, line: u32, severity: Severity, kind: FindingKind) {
        if self.once.contains(&Some(kind)) {
            return;
        }
        if let Some(slot) = self.once.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(kind);
        }
        self.add(line, severity, kind);
    }

    /// Anywhere. The same finding is not reported twice in a row.
    pub(crate) fn add_at(
        &mut self,
        place: Place,
        severity: Severity,
        kind: FindingKind,
        related: Option<Place>,
    ) {
        let finding = Finding {
            severity,
            kind,
            place,
            related,
        };
        if self.last != Some(finding) {
            self.last = Some(finding);
            (self.sink)(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    fn finding(severity: Severity, kind: FindingKind, line: u32) -> Finding {
        Finding {
            severity,
            kind,
            place: Place {
                file: Some(0),
                line: Some(line),
            },
            related: None,
        }
    }

    #[test]
    fn messages() {
        let mut twice = finding(Severity::Medium, FindingKind::ContradictingSources, 3);
        twice.related = Some(Place {
            file: Some(2),
            line: None,
        });
        let mut all = finding(Severity::Info, FindingKind::NotAllFiles, 1);
        all.place = Place::EVERYWHERE;
        for (finding, expected) in [
            (
                finding(Severity::High, FindingKind::SourceTrusted, 7),
                "[high] PKG-SOURCE-TRUSTED: file 0, line 7: source is trusted without a check",
            ),
            (
                twice,
                "[medium] PKG-CONTRADICTION: file 0, line 3: same source once with and once \
                 without a check (see file 2)",
            ),
            (
                all,
                "[info] PKG-NOT-ALL-FILES: all files: not all files were given; others can \
                 change the result",
            ),
        ] {
            assert_eq!(finding.to_string(), expected);
        }
    }

    #[test]
    fn a_full_list_counts_on() {
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        assert_eq!(findings.contains(FindingKind::Hook), Some(false));
        findings.push(finding(Severity::Info, FindingKind::Hook, 1));
        findings.push(finding(Severity::High, FindingKind::NulByte, 2));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::Hook), Some(true));
        assert_eq!(findings.contains(FindingKind::NulByte), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.push(finding(Severity::Low, FindingKind::Hook, 1));
        assert!(!none.is_empty());
        assert_eq!(none.len(), 0);
    }

    #[test]
    fn repeated_findings() {
        let mut found = Vec::new();
        let mut sink = |finding: Finding| found.push(finding);
        let mut report = Report::new(&mut sink);
        report.open(0);
        report.add(1, Severity::Low, FindingKind::Hook);
        report.add(1, Severity::Low, FindingKind::Hook);
        report.add_once(2, Severity::Low, FindingKind::PlainTransport);
        report.add_once(3, Severity::Info, FindingKind::SharedKeyring);
        report.add_once(4, Severity::Low, FindingKind::PlainTransport);
        report.open(1);
        report.add_once(5, Severity::Low, FindingKind::PlainTransport);
        let places: Vec<_> = found
            .iter()
            .map(|finding| (finding.place.file, finding.place.line))
            .collect();
        assert_eq!(
            places,
            [
                (Some(0), Some(1)),
                (Some(0), Some(2)),
                (Some(0), Some(3)),
                (Some(1), Some(5)),
            ]
        );
    }

    #[test]
    fn steps() {
        assert_eq!(Severity::High.less(), Severity::Medium);
        assert_eq!(Severity::Medium.less(), Severity::Low);
        assert_eq!(Severity::Low.less(), Severity::Info);
        assert_eq!(Severity::Info.less(), Severity::Info);
    }
}
