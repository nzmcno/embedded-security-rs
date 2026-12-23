//! Findings and the report that collects them.

use core::fmt;

use crate::{AccountFile, HashScheme};

/// How serious a finding is, from least to most.
///
/// The severities are this crate's judgement. The README names the source where
/// one exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Unusual; check that it is intended.
    Low,
    /// Weakens the device, or programs read the entry in different ways.
    Medium,
    /// Gives access, exposes a hash or possibly a password, or an important part
    /// was not evaluated.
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

/// What was found.
///
/// No variant carries text from the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The caller did not supply the file, so checks that need it were left out.
    NotSupplied,
    /// The image does not have the file.
    Absent,
    /// The file exceeds [`MAX_FILE_LEN`](crate::MAX_FILE_LEN) or
    /// [`MAX_LINES`](crate::MAX_LINES) and was not evaluated.
    TooLarge,
    /// The file has no entry.
    NoRecords,
    /// The last line has no newline. musl then drops the last character of a
    /// shell or group member and does not find a shadow entry. If the last
    /// character is a colon (empty shell, group without members), it skips the
    /// entry.
    NoFinalNewline,
    /// Lines end with a carriage return, which becomes part of the last field.
    /// Reported for the first such line of a file.
    CarriageReturn,
    /// Comment line, which the format does not have. It is not evaluated and may
    /// still contain an old hash. Reported for the first one of a file.
    Comment,
    /// Blank line. Reported for the first one of a file.
    BlankLine,
    /// A line that starts with `#` but has the form of an entry. musl reads it
    /// as an account whose name starts with `#`. It is evaluated as one.
    CommentedRecord,
    /// A line that starts with `+` or `-`. The glibc service `compat` imports or
    /// excludes NIS accounts with it; other readers see an account of that name.
    NisEntry,
    /// The line contains a NUL byte. It was evaluated up to there. If a line
    /// starts with it, musl reads on behind it in passwd and group, and stops
    /// reading in shadow.
    NulByte,
    /// The number of fields is not 7 (passwd), 9 (shadow) or 4 (group). Some
    /// readers skip the line, others do not.
    FieldCount,
    /// The line is too long for some readers.
    LongLine,
    /// The line starts with a colon, so the name is empty. In passwd and group,
    /// musl takes the colon for the first character of the name, and every field
    /// moves by one. The ID and password evaluated here are then not those of musl.
    NameEmpty,
    /// The name has characters other than ASCII letters, digits, `_`, `.`, `-`
    /// and a final `$`. It may look like another name.
    NameUnusual,
    /// The name occurs in an earlier line. A search by name returns the first
    /// valid entry.
    DuplicateName {
        /// Line of the first entry.
        first_line: u32,
    },
    /// An entry with another name has the same UID or GID.
    DuplicateId {
        /// Line of the first entry.
        first_line: u32,
    },
    /// A UID or GID is empty, too large, or not only digits. Readers get
    /// different values, possibly 0.
    IdNotPlain,
    /// A UID or GID of 65535, 4294967294 or 4294967295, which stand for "none".
    ReservedId,
    /// An account with UID 0 that is not called `root`.
    Uid0NotRoot,
    /// The account `root` does not have UID 0.
    RootNotUid0,
    /// No password is needed. Some programs refuse such a login, others do not.
    EmptyPassword,
    /// A password hash, or the rest of one, in a file that every user can read.
    HashWorldReadable,
    /// The account has a password that can be used. In a released image it is
    /// the same on every device.
    PasswordSet,
    /// The hash scheme is obsolete or not recommended.
    WeakScheme(HashScheme),
    /// The cost parameter is too low.
    LowCost(HashScheme),
    /// The salt is empty or has fewer than 32 bits.
    ShortSalt(HashScheme),
    /// The cost was not evaluated, because this crate does not decode the
    /// parameters of scrypt and yescrypt. OWASP names a minimum for scrypt; none
    /// is known for yescrypt.
    CostNotEvaluated(HashScheme),
    /// musl 1.2.6 cannot verify the hash, so with musl nobody can log in with
    /// this password.
    NotSupportedByMusl(HashScheme),
    /// Neither musl 1.2.6 nor libxcrypt 4.5.2 can verify the hash.
    NotSupportedByCrypt(HashScheme),
    /// The password is locked, but text is left behind the mark, usually the old
    /// hash. Unlocking the account makes it valid again.
    LockedRemainder,
    /// The password field is not in a known format. It may be a damaged hash or
    /// a password in clear text, which every user can read in passwd and group.
    PasswordUnrecognised,
    /// The password field in passwd is not `x`, and shadow has an entry as well.
    /// Programs differ in which one they use.
    PasswordInBothFiles,
    /// passwd refers to shadow, which has no entry of that name.
    ShadowEntryMissing,
    /// The shadow entry has no account in passwd.
    PasswdEntryMissing,
    /// A date or number in shadow is not only digits. musl then ignores the
    /// entry.
    ShadowNumberInvalid,
    /// The password has to be changed at the next login. Not every program does
    /// this; Dropbear does not.
    ForcedChange,
    /// A service account (UID 1 to 999, or 65534) has a login shell.
    ServiceAccountShell,
    /// A privileged group has members other than `root`.
    PrivilegedGroupMember,
    /// The primary group of an account other than UID 0 is privileged.
    PrivilegedPrimaryGroup,
    /// A privileged group has an empty password. According to `group(5)` no
    /// password is needed then; `newgrp(1)` of shadow-utils refuses.
    GroupPasswordEmpty,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotSupplied => "AFA-NOT-SUPPLIED",
            Self::Absent => "AFA-ABSENT",
            Self::TooLarge => "AFA-TOO-LARGE",
            Self::NoRecords => "AFA-NO-RECORDS",
            Self::NoFinalNewline => "AFA-NO-NEWLINE",
            Self::CarriageReturn => "AFA-CR",
            Self::Comment => "AFA-COMMENT",
            Self::BlankLine => "AFA-BLANK",
            Self::CommentedRecord => "AFA-COMMENTED-RECORD",
            Self::NisEntry => "AFA-NIS",
            Self::NulByte => "AFA-NUL",
            Self::FieldCount => "AFA-FIELDS",
            Self::LongLine => "AFA-LONG-LINE",
            Self::NameEmpty => "AFA-NAME-EMPTY",
            Self::NameUnusual => "AFA-NAME-UNUSUAL",
            Self::DuplicateName { .. } => "AFA-DUP-NAME",
            Self::DuplicateId { .. } => "AFA-DUP-ID",
            Self::IdNotPlain => "AFA-ID-NOT-PLAIN",
            Self::ReservedId => "AFA-ID-RESERVED",
            Self::Uid0NotRoot => "AFA-UID0",
            Self::RootNotUid0 => "AFA-ROOT-UID",
            Self::EmptyPassword => "AFA-PW-EMPTY",
            Self::HashWorldReadable => "AFA-PW-READABLE",
            Self::PasswordSet => "AFA-PW-SET",
            Self::WeakScheme(_) => "AFA-HASH-WEAK",
            Self::LowCost(_) => "AFA-HASH-COST",
            Self::ShortSalt(_) => "AFA-HASH-SALT",
            Self::CostNotEvaluated(_) => "AFA-HASH-COST-UNKNOWN",
            Self::NotSupportedByMusl(_) => "AFA-HASH-NOT-MUSL",
            Self::NotSupportedByCrypt(_) => "AFA-HASH-NOT-CRYPT",
            Self::LockedRemainder => "AFA-PW-LOCKED-REST",
            Self::PasswordUnrecognised => "AFA-PW-UNRECOGNISED",
            Self::PasswordInBothFiles => "AFA-PW-BOTH-FILES",
            Self::ShadowEntryMissing => "AFA-NO-SHADOW-ENTRY",
            Self::PasswdEntryMissing => "AFA-NO-PASSWD-ENTRY",
            Self::ShadowNumberInvalid => "AFA-SHADOW-NUMBER",
            Self::ForcedChange => "AFA-FORCED-CHANGE",
            Self::ServiceAccountShell => "AFA-SERVICE-SHELL",
            Self::PrivilegedGroupMember => "AFA-GROUP-MEMBER",
            Self::PrivilegedPrimaryGroup => "AFA-GROUP-PRIMARY",
            Self::GroupPasswordEmpty => "AFA-GROUP-PW-EMPTY",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotSupplied => "file was not supplied; related checks were left out",
            Self::Absent => "file does not exist in the image",
            Self::TooLarge => "file is too large and was not evaluated",
            Self::NoRecords => "file has no entry",
            Self::NoFinalNewline => "last line has no newline; musl misreads it",
            Self::CarriageReturn => "line ends with a carriage return",
            Self::Comment => "comment line; not evaluated",
            Self::BlankLine => "blank line",
            Self::CommentedRecord => "commented entry, which musl reads as an account",
            Self::NisEntry => "NIS entry, which other readers take for an account",
            Self::NulByte => "line contains a NUL byte; evaluated up to it",
            Self::FieldCount => "wrong number of fields",
            Self::LongLine => "line is too long for some readers",
            Self::NameEmpty => "name is empty",
            Self::NameUnusual => "name has unusual characters",
            Self::DuplicateName { first_line } => {
                return write!(f, "name already occurs in line {first_line}")
            }
            Self::DuplicateId { first_line } => {
                return write!(f, "ID already belongs to line {first_line}")
            }
            Self::IdNotPlain => "UID or GID is not a plain number; readers may see 0",
            Self::ReservedId => "UID or GID is reserved",
            Self::Uid0NotRoot => "account other than root has UID 0",
            Self::RootNotUid0 => "root does not have UID 0",
            Self::EmptyPassword => "account needs no password",
            Self::HashWorldReadable => "password hash in a file that every user can read",
            Self::PasswordSet => "account has a usable password",
            Self::WeakScheme(scheme) => {
                return write!(f, "password hash scheme {scheme} is not recommended")
            }
            Self::LowCost(scheme) => return write!(f, "cost of the {scheme} hash is too low"),
            Self::ShortSalt(scheme) => {
                return write!(f, "salt of the {scheme} hash is too short")
            }
            Self::CostNotEvaluated(scheme) => {
                return write!(f, "cost of the {scheme} hash was not evaluated")
            }
            Self::NotSupportedByMusl(scheme) => {
                return write!(f, "musl cannot verify this {scheme} hash")
            }
            Self::NotSupportedByCrypt(scheme) => {
                return write!(f, "neither musl nor libxcrypt can verify this {scheme} hash")
            }
            Self::LockedRemainder => "password is locked, but its old value is still there",
            Self::PasswordUnrecognised => {
                "password field has an unknown format; may be a clear text password"
            }
            Self::PasswordInBothFiles => "password fields in passwd and shadow compete",
            Self::ShadowEntryMissing => "account has no shadow entry",
            Self::PasswdEntryMissing => "shadow entry has no account",
            Self::ShadowNumberInvalid => "shadow entry has an invalid number",
            Self::ForcedChange => "password has to be changed at the next login",
            Self::ServiceAccountShell => "service account has a login shell",
            Self::PrivilegedGroupMember => "privileged group has members",
            Self::PrivilegedPrimaryGroup => "primary group of the account is privileged",
            Self::GroupPasswordEmpty => "privileged group has an empty password",
        })
    }
}

/// One result of an audit.
///
/// To learn the name of the account, look up the line in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The file concerned.
    pub file: AccountFile,
    /// Line in the file, counted from 1. `None` if the whole file is concerned.
    pub line: Option<u32>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.kind.code(), self.file)?;
        if let Some(line) = self.line {
            write!(f, " line {line}")?;
        }
        write!(f, ": {}", self.kind)
    }
}

/// The first `N` findings of an audit, and the number of all.
///
/// The number of findings depends on the files, so there is no `N` that is
/// always enough. Findings beyond `N` are counted in [`dropped`](Self::dropped)
/// and [`count`](Self::count) and influence
/// [`highest_severity`](Self::highest_severity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    /// Indexed by severity.
    counts: [usize; 4],
}

impl<const N: usize> Report<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            counts: [0; 4],
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        if let Some(count) = self.counts.get_mut(finding.severity as usize) {
            *count = count.saturating_add(1);
        }
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        }
    }

    /// Iterates over the stored findings, file by file and line by line.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the audit found nothing at all, dropped findings included.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.highest_severity().is_none()
    }

    /// Number of findings that did not fit into `N`.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.counts
            .iter()
            .fold(0usize, |sum, &count| sum.saturating_add(count))
            .saturating_sub(self.len)
    }

    /// Number of findings of one severity, dropped ones included.
    #[must_use]
    pub fn count(&self, severity: Severity) -> usize {
        self.counts.get(severity as usize).copied().unwrap_or(0)
    }

    /// Highest severity found, dropped findings included. `None` means that
    /// nothing was found.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        [
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
        .into_iter()
        .find(|&severity| self.count(severity) > 0)
    }

    /// Whether a finding of this kind is stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn finding(severity: Severity, line: Option<u32>) -> Finding {
        Finding {
            severity,
            kind: FindingKind::PasswordSet,
            file: AccountFile::Shadow,
            line,
        }
    }

    #[test]
    fn capacity_limits() {
        let mut none = Report::<0>::new();
        assert!(none.is_empty());
        assert_eq!(none.highest_severity(), None);
        none.push(finding(Severity::Low, None));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));

        let mut one = Report::<1>::new();
        one.push(finding(Severity::Info, Some(1)));
        assert_eq!((one.len(), one.dropped()), (1, 0));
        one.push(finding(Severity::High, Some(2)));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert_eq!(one.iter().count(), 1);
        assert_eq!(one.highest_severity(), Some(Severity::High));
        assert_eq!(one.count(Severity::High), 1);
        assert_eq!(one.count(Severity::Info), 1);
        assert_eq!(one.count(Severity::Medium), 0);
    }

    #[test]
    fn display_format() {
        assert_eq!(
            format!("{}", finding(Severity::Medium, Some(3))),
            "[medium] AFA-PW-SET: shadow line 3: account has a usable password"
        );
        assert_eq!(
            format!("{}", finding(Severity::Info, None)),
            "[info] AFA-PW-SET: shadow: account has a usable password"
        );
        assert_eq!(
            format!("{}", FindingKind::WeakScheme(HashScheme::Md5)),
            "password hash scheme MD5 is not recommended"
        );
    }
}
