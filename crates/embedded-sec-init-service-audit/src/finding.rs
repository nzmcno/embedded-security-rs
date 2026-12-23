//! Findings and the report that collects them.

use core::fmt;

use crate::InitFile;

/// How serious a finding is, from least to most.
///
/// The severities are this crate's judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or something this crate cannot see.
    Info,
    /// Unusual or unnecessary; check that it is intended.
    Low,
    /// Weakens the device, or the line may be read in different ways.
    Medium,
    /// Gives access without a password or in clear text, or an important part was
    /// not evaluated.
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

/// A network service that transmits everything in clear text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClearTextService {
    /// Telnet
    Telnet,
    /// FTP. Some servers can use TLS, which cannot be seen in these files.
    Ftp,
    /// TFTP, which has no login either.
    Tftp,
    /// Remote shell (`rsh`), which trusts the address of the client.
    Rsh,
    /// Remote login (`rlogin`)
    Rlogin,
    /// Remote execution (`rexec`)
    Rexec,
    /// Finger, which lists users.
    Finger,
    /// A login program bound directly to a port.
    Login,
}

impl ClearTextService {
    pub(crate) const fn severity(self) -> Severity {
        match self {
            Self::Telnet | Self::Rsh | Self::Rlogin | Self::Rexec | Self::Login => Severity::High,
            Self::Ftp | Self::Tftp => Severity::Medium,
            Self::Finger => Severity::Low,
        }
    }
}

impl fmt::Display for ClearTextService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Telnet => "telnet",
            Self::Ftp => "FTP",
            Self::Tftp => "TFTP",
            Self::Rsh => "rsh",
            Self::Rlogin => "rlogin",
            Self::Rexec => "rexec",
            Self::Finger => "finger",
            Self::Login => "login",
        })
    }
}

/// What was found.
///
/// No variant carries text from the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The caller did not supply the file, so nothing in it was checked.
    NotSupplied,
    /// The image has no `inetd.conf`.
    Absent,
    /// The image has no `inittab`. According to its documentation BusyBox init
    /// then uses built-in defaults, with shells on the console and on further
    /// terminals that ask for no password.
    BuiltinDefaults,
    /// The file exceeds [`MAX_FILE_LEN`](crate::MAX_FILE_LEN) or
    /// [`MAX_LINES`](crate::MAX_LINES) and was not evaluated.
    TooLarge,
    /// `inittab` has no entry. Whether BusyBox init then uses its built-in
    /// defaults is not documented.
    NoEntries,
    /// A line exceeds [`MAX_LINE_LEN`](crate::MAX_LINE_LEN) and was not evaluated.
    LongLine,
    /// The line contains a NUL byte. It was evaluated up to there.
    NulByte,
    /// Lines end with a carriage return, which becomes part of the last word.
    /// Reported for the first such line of a file.
    CarriageReturn,
    /// The line continues or is continued: it ends with a backslash, or it is
    /// indented in `inetd.conf`. Programs differ in this.
    LineContinuation,
    /// Fields are missing. In `inittab` the line was not evaluated, in
    /// `inetd.conf` the existing fields were.
    FieldCount,
    /// The file has the SysV form of `inittab`. It was not judged as a file for
    /// BusyBox: id, runlevels and actions were not checked, commands were.
    SysVForm,
    /// The file has actions of procd (OpenWrt), which this crate does not cover.
    /// Commands were checked.
    ProcdForm,
    /// Runlevels are given, which BusyBox init ignores. The entry always
    /// applies. Reported for the first such line.
    RunlevelsIgnored,
    /// The entry has no action.
    ActionMissing,
    /// BusyBox init does not document the action, or not in this spelling. It
    /// probably does not start the command, which was evaluated all the same.
    ActionUnknown,
    /// The entry has no command.
    ProcessMissing,
    /// A shell runs at the console without a login.
    ConsoleShell {
        /// The user has to press Enter first. No password is asked for.
        ask_first: bool,
    },
    /// A user is logged in at the console without a password.
    AutoLogin,
    /// `sulogin` with `--force` starts a root shell without a password if the
    /// root account is locked.
    SuloginForce,
    /// A getty or telnet server starts a login program that this crate does not
    /// know. It may start a shell without a password.
    LoginProgramUnknown,
    /// A login at the console. It is as good as the accounts and passwords;
    /// check them with `embedded-sec-account-file-audit`.
    ConsoleLogin,
    /// A shell is bound to a network port without a login.
    NetworkShell,
    /// A service that transmits everything in clear text.
    ClearText(ClearTextService),
    /// A debug or test server, such as `gdbserver`.
    DebugServer,
    /// A tool that connects a port with a program or file, such as `nc` or
    /// `socat`. No shell was seen in its arguments.
    NetworkTool,
    /// A program or script is started from a directory in which usually every
    /// user can write, such as `/tmp`.
    WritablePlace,
    /// A script is started. What it does cannot be seen here.
    Script,
    /// What the program does was not judged: it is not known to this crate, runs
    /// commands from its own configuration, is behind a port, or sees files that are
    /// not those of the image, as behind `chroot`.
    ProgramNotJudged,
    /// The command could not be followed to the end, or a program gets the name of
    /// a shell or of a listed service without a known meaning.
    CommandUnclear,
    /// The command contains a `#` inside a word. Some programs end the line there.
    HashInCommand,
    /// `inetd` is started with a configuration file other than
    /// `/etc/inetd.conf`, or with other files, as behind `chroot`. That file was not
    /// evaluated.
    OtherInetdConfig,
    /// A network service is started as root. A program in its command, such as
    /// `su-exec`, may change the user afterwards.
    RunsAsRoot,
    /// Echo, discard, chargen, daytime or time.
    SmallService {
        /// Over UDP, where a forged sender address makes the device send data to
        /// others.
        udp: bool,
    },
    /// Another service built into inetd.
    OtherInternal,
    /// Socket type, protocol or wait field has a value this crate does not know.
    FieldUnknown,
    /// The line only sets the address for the lines that follow. Addresses are
    /// not judged.
    AddressLine,
    /// The line includes another file, or is another directive. It was not
    /// evaluated.
    Directive,
    /// The entry has the key-values form of NetBSD. Only the name of the service
    /// was evaluated, unless the entry is switched off.
    KeyValueForm,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotSupplied => "ISA-NOT-SUPPLIED",
            Self::Absent => "ISA-ABSENT",
            Self::BuiltinDefaults => "ISA-DEFAULTS",
            Self::TooLarge => "ISA-TOO-LARGE",
            Self::NoEntries => "ISA-NO-ENTRIES",
            Self::LongLine => "ISA-LONG-LINE",
            Self::NulByte => "ISA-NUL",
            Self::CarriageReturn => "ISA-CR",
            Self::LineContinuation => "ISA-CONTINUED",
            Self::FieldCount => "ISA-FIELDS",
            Self::SysVForm => "ISA-SYSV",
            Self::ProcdForm => "ISA-PROCD",
            Self::RunlevelsIgnored => "ISA-RUNLEVELS",
            Self::ActionMissing => "ISA-ACTION-MISSING",
            Self::ActionUnknown => "ISA-ACTION-UNKNOWN",
            Self::ProcessMissing => "ISA-PROCESS-MISSING",
            Self::ConsoleShell { .. } => "ISA-CONSOLE-SHELL",
            Self::AutoLogin => "ISA-AUTOLOGIN",
            Self::SuloginForce => "ISA-SULOGIN-FORCE",
            Self::LoginProgramUnknown => "ISA-LOGIN-PROGRAM",
            Self::ConsoleLogin => "ISA-CONSOLE-LOGIN",
            Self::NetworkShell => "ISA-NET-SHELL",
            Self::ClearText(_) => "ISA-CLEAR-TEXT",
            Self::DebugServer => "ISA-DEBUG",
            Self::NetworkTool => "ISA-NET-TOOL",
            Self::WritablePlace => "ISA-WRITABLE",
            Self::Script => "ISA-SCRIPT",
            Self::ProgramNotJudged => "ISA-PROGRAM",
            Self::CommandUnclear => "ISA-UNCLEAR",
            Self::HashInCommand => "ISA-HASH",
            Self::OtherInetdConfig => "ISA-INETD-CONFIG",
            Self::RunsAsRoot => "ISA-ROOT",
            Self::SmallService { .. } => "ISA-SMALL-SERVICE",
            Self::OtherInternal => "ISA-INTERNAL",
            Self::FieldUnknown => "ISA-FIELD-VALUE",
            Self::AddressLine => "ISA-ADDRESS-LINE",
            Self::Directive => "ISA-DIRECTIVE",
            Self::KeyValueForm => "ISA-KEY-VALUE",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotSupplied => "file was not supplied and not checked",
            Self::Absent => "file does not exist in the image",
            Self::BuiltinDefaults => {
                "file does not exist; BusyBox init then starts shells without a login"
            }
            Self::TooLarge => "file is too large and was not evaluated",
            Self::NoEntries => "file has no entry; behaviour of BusyBox init is not documented",
            Self::LongLine => "line is too long and was not evaluated",
            Self::NulByte => "line contains a NUL byte; evaluated up to it",
            Self::CarriageReturn => "line ends with a carriage return",
            Self::LineContinuation => "line may be joined with another one",
            Self::FieldCount => "fields are missing",
            Self::SysVForm => "SysV form of the file; not judged as BusyBox, only commands checked",
            Self::ProcdForm => "action of procd, which is not covered; only commands checked",
            Self::RunlevelsIgnored => "BusyBox init ignores the runlevels",
            Self::ActionMissing => "action is missing",
            Self::ActionUnknown => "action is not known to BusyBox init",
            Self::ProcessMissing => "command is missing",
            Self::ConsoleShell { ask_first: false } => "shell at the console without a login",
            Self::ConsoleShell { ask_first: true } => {
                "shell at the console after Enter, without a password"
            }
            Self::AutoLogin => "automatic login at the console without a password",
            Self::SuloginForce => "root shell without a password if the root account is locked",
            Self::LoginProgramUnknown => "unknown login program; may not ask for a password",
            Self::ConsoleLogin => "login at the console; as good as the accounts, check them too",
            Self::NetworkShell => "shell on a network port without a login",
            Self::ClearText(service) => {
                return write!(f, "{service} service, which transmits in clear text")
            }
            Self::DebugServer => "debug or test server",
            Self::NetworkTool => "tool that connects a network port with a program or file",
            Self::WritablePlace => "program or script from a directory that every user can write",
            Self::Script => "script is started; what it does was not checked",
            Self::ProgramNotJudged => "program was not judged",
            Self::CommandUnclear => "command could not be followed to the end",
            Self::HashInCommand => "command contains a # that may end the line",
            Self::OtherInetdConfig => "inetd uses another configuration file, not evaluated",
            Self::RunsAsRoot => "network service is started as root",
            Self::SmallService { udp: true } => "small test service over UDP",
            Self::SmallService { udp: false } => "small test service over TCP",
            Self::OtherInternal => "service built into inetd",
            Self::FieldUnknown => "field has an unknown value",
            Self::AddressLine => "address for the following lines; not judged",
            Self::Directive => "directive or included file; not evaluated",
            Self::KeyValueForm => "key-values form of NetBSD; not evaluated",
        })
    }
}

/// One result of an audit.
///
/// To see the command, look up the line in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The file concerned.
    pub file: InitFile,
    /// Line in the file, counted from 1. For an entry with continuation lines
    /// this is its first line. `None` if the whole file is concerned.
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

    /// Iterates over the stored findings, `inittab` first, then `inetd.conf`.
    /// Within a file they are roughly in the order of the lines.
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn finding(severity: Severity, line: Option<u32>) -> Finding {
        Finding {
            severity,
            kind: FindingKind::ClearText(ClearTextService::Telnet),
            file: InitFile::InetdConf,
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
        assert_eq!(one.count(Severity::Medium), 0);
    }

    #[test]
    fn display_format() {
        assert_eq!(
            format!("{}", finding(Severity::High, Some(3))),
            "[high] ISA-CLEAR-TEXT: inetd.conf line 3: telnet service, which transmits in clear text"
        );
        let whole_file = Finding {
            severity: Severity::Medium,
            kind: FindingKind::NotSupplied,
            file: InitFile::Inittab,
            line: None,
        };
        assert_eq!(
            format!("{whole_file}"),
            "[medium] ISA-NOT-SUPPLIED: inittab: file was not supplied and not checked"
        );
    }
}
