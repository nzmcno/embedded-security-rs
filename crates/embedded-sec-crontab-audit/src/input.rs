//! What the caller gives.

use core::fmt;

use crate::finding::Severity;

/// The program that reads the crontabs. They differ in what they accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CronProgram {
    /// `cron` of Debian and Ubuntu, from Vixie cron 3.0.
    Debian,
    /// cronie, for example in Fedora, Arch Linux and Yocto.
    Cronie,
    /// `crond` of BusyBox, for example in OpenWrt, Alpine Linux and Buildroot.
    BusyBox,
    /// dcron.
    Dcron,
    /// Not known. Judged like the worst of the others for each finding.
    Unknown,
}

/// What a text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// `/etc/crontab`, with an account in front of each command.
    System,
    /// A file in `/etc/cron.d`, in the same form.
    Directory,
    /// The crontab of one account, without a column for it, such as
    /// `/var/spool/cron/crontabs/root` or `/etc/crontabs/root`.
    User,
    /// `/etc/anacrontab`. It is read by anacron, whatever the cron program is.
    Anacrontab,
    /// `cron.allow`.
    Allow,
    /// `cron.deny`.
    Deny,
}

/// One text with its kind and name.
///
/// `Debug` prints the kind and two lengths.
#[derive(Clone, Copy)]
pub struct File<'a> {
    pub(crate) kind: FileKind,
    pub(crate) name: &'a str,
    pub(crate) text: &'a [u8],
}

impl<'a> File<'a> {
    /// Describes a text.
    ///
    /// `name` is the file name, with or without its path. It counts for
    /// [`FileKind::Directory`], since cron skips some names, and for
    /// [`FileKind::User`], where it is the name of the account. If it is empty, the
    /// crontab is judged as that of root.
    #[must_use]
    pub const fn new(kind: FileKind, name: &'a str, text: &'a [u8]) -> Self {
        Self { kind, name, text }
    }

    /// The part of the name behind the last slash.
    pub(crate) fn file_name(&self) -> &'a [u8] {
        self.name.rsplit('/').next().unwrap_or_default().as_bytes()
    }
}

impl fmt::Debug for File<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("kind", &self.kind)
            .field("name_len", &self.name.len())
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// Longest name of an account that is compared. Linux allows 32 characters.
const NAME: usize = 32;

/// The account a command runs as. Has no `Debug`, since it holds a name.
#[derive(Clone, Copy)]
pub(crate) struct Account {
    root: bool,
    name: [u8; NAME],
    /// 0 if the name is not known.
    len: usize,
}

impl Account {
    pub(crate) const ROOT: Self = Self {
        root: true,
        name: [0; NAME],
        len: 0,
    };

    /// The account with this name. Without a name root is assumed.
    pub(crate) fn of(name: &[u8]) -> Self {
        if name.is_empty() || name == b"root" {
            return Self::ROOT;
        }
        let mut account = Self {
            root: false,
            ..Self::ROOT
        };
        if let Some(room) = account.name.get_mut(..name.len()) {
            room.copy_from_slice(name);
            account.len = name.len();
        }
        account
    }

    pub(crate) const fn is_root(&self) -> bool {
        self.root
    }

    /// How serious it is if others decide what this account runs.
    pub(crate) const fn grave(&self) -> Severity {
        if self.root {
            Severity::High
        } else {
            Severity::Medium
        }
    }

    /// How serious a smaller danger for this account is.
    pub(crate) const fn medium(&self) -> Severity {
        if self.root {
            Severity::Medium
        } else {
            Severity::Low
        }
    }

    /// Whether this is a known name and the same one. Never for root.
    pub(crate) fn is_named(&self, name: &[u8]) -> bool {
        self.len > 0 && self.name.get(..self.len) == Some(name)
    }
}

/// What holds for a whole crontab.
pub(crate) struct Context {
    pub(crate) program: CronProgram,
    pub(crate) kind: FileKind,
    /// Account of all commands, if the lines do not name one.
    pub(crate) account: Account,
}

impl Context {
    /// How serious a line is that cannot be read. If the whole file is ignored, all its
    /// jobs are missing.
    pub(crate) const fn unreadable(&self) -> Severity {
        match (self.kind, self.program) {
            (FileKind::Anacrontab, _) => Severity::Medium,
            (_, CronProgram::Debian | CronProgram::Unknown) => Severity::High,
            _ => Severity::Medium,
        }
    }

    /// Whether the lines name an account. The manual of dcron describes no such column.
    pub(crate) const fn has_accounts(&self) -> bool {
        match self.kind {
            FileKind::System => true,
            FileKind::Directory => !matches!(self.program, CronProgram::Dcron),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_shows_lengths_only() {
        let file = File::new(FileKind::User, "/x/marguerite", b"secret text");
        assert_eq!(
            format!("{file:?}"),
            "File { kind: User, name_len: 13, text_len: 11 }"
        );
        assert_eq!(file.file_name(), b"marguerite");
        assert_eq!(File::new(FileKind::System, "", b"").file_name(), b"");
    }

    #[test]
    fn accounts() {
        assert!(Account::of(b"root").is_root() && Account::of(b"").is_root());
        assert!(!Account::ROOT.is_named(b"root") && !Account::ROOT.is_named(b""));
        let bob = Account::of(b"bob");
        assert!(!bob.is_root() && bob.is_named(b"bob") && !bob.is_named(b"bo"));
        let long = [b'a'; NAME + 1];
        assert!(!Account::of(&long).is_root() && !Account::of(&long).is_named(&long));
        assert!(Account::of(&long[1..]).is_named(&long[1..]));
    }
}
