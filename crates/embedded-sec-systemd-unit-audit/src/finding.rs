//! Findings and the report that collects them.

use core::fmt;

use crate::{Protection, Protections};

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
    /// FTP. Some servers can use TLS, which cannot be seen in a unit.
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
    /// A login program bound directly to a socket.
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

/// The versions of IP over which a socket on all addresses is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersions {
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// IPv4 and IPv6.
    Both,
    /// IPv6, and IPv4 unless the system says otherwise
    /// (`net.ipv6.bindv6only`, which is usually off).
    V6AndUsuallyV4,
}

/// What was found.
///
/// No variant carries text from the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The caller supplied no file, so nothing was checked.
    NotSupplied,
    /// There are more than [`MAX_FILES`](crate::MAX_FILES) files. None was
    /// evaluated.
    TooManyFiles,
    /// The file exceeds [`MAX_FILE_LEN`](crate::MAX_FILE_LEN) or
    /// [`MAX_LINES`](crate::MAX_LINES) and was not evaluated.
    TooLarge,
    /// A line exceeds [`MAX_LINE_LEN`](crate::MAX_LINE_LEN) and was not evaluated.
    LongLine,
    /// The line ends at a NUL byte. What follows was evaluated as another line.
    NulByte,
    /// Lines end with a carriage return. Reported for the first such line of a
    /// file.
    CarriageReturn,
    /// The manual does not say where this line ends: whether it continues, or
    /// whether a single carriage return divides it. A byte order mark in front of a
    /// later line counts too. For the last two cases the first line of a file is
    /// reported.
    LineUnclear,
    /// The line is not UTF-8. systemd probably ignores it; it was evaluated.
    InvalidText,
    /// A setting stands in front of the first section, so it is not applied.
    /// Reported for the first such line of a file.
    OutsideSection,
    /// A section that this type of unit does not have, also because of its letter
    /// case. The settings in it are not applied and were not evaluated.
    SectionUnknown,
    /// The line is neither a section nor a setting. If it starts with a bracket,
    /// systemd may ignore the rest of the file.
    LineInvalid,
    /// A setting that this crate evaluates has another letter case or stands in the
    /// wrong section. systemd does not apply it.
    KeyNotApplied,
    /// A setting has a value that this crate cannot read.
    ValueUnclear,
    /// An empty value removes earlier lines, which were not evaluated.
    ListReset,
    /// The unit file is empty. systemd calls this masked: the unit cannot be
    /// started. Nothing else was evaluated.
    Masked,
    /// The caller does not know whether something starts the unit.
    ActivationUnknown,
    /// The unit has conditions, which were not evaluated. It was judged as if they
    /// were met.
    Conditional,
    /// The unit has no command.
    NoCommand,
    /// The service has several start commands, which only `Type=oneshot` may have.
    /// All were evaluated.
    SeveralCommands,
    /// A shell runs at a terminal without a login.
    ConsoleShell,
    /// A user is logged in at a terminal without a password.
    AutoLogin,
    /// `sulogin` starts a root shell without a password if the root account is
    /// locked.
    SuloginForce,
    /// A getty or telnet server starts a login program that this crate does not
    /// know. It may start a shell without a password.
    LoginProgramUnknown,
    /// A login at a terminal. It is as good as the accounts and passwords; check
    /// them with `embedded-sec-account-file-audit`.
    ConsoleLogin,
    /// A shell is bound to a socket without a login.
    NetworkShell,
    /// A shell without a command and without a terminal or socket. It ends at once.
    ShellWithoutInput,
    /// A service that transmits everything in clear text, recognised by its program
    /// or its port.
    ClearText(ClearTextService),
    /// The port of echo, discard, chargen, daytime or time.
    SmallService {
        /// Over UDP, where a forged sender address makes the device send data to
        /// others.
        udp: bool,
    },
    /// A debug or test server, such as `gdbserver`.
    DebugServer,
    /// A tool that connects a port with a program or file, such as `nc` or
    /// `socat`. No shell was seen in its arguments.
    NetworkTool,
    /// `inetd` is started. Check its file with `embedded-sec-init-service-audit`.
    Inetd,
    /// `inetd` is started with a configuration file other than
    /// `/etc/inetd.conf`, or with another root directory.
    OtherInetdConfig,
    /// A program, script, library or environment file comes from a directory in
    /// which others can write, such as `/tmp`.
    WritablePlace,
    /// A script is started. What it does cannot be seen here.
    Script,
    /// What the program does was not judged: it is not known to this crate, runs
    /// commands from its own configuration, or runs with another root directory or
    /// behind a socket.
    ProgramNotJudged,
    /// The command could not be followed to the end, or a program gets the name of
    /// a shell or of a listed service without a known meaning. Also a credential
    /// from elsewhere that may switch off the password of a login.
    CommandUnclear,
    /// The prefix `+`, `!` or `!!` lifts restrictions for one command.
    PrefixLiftsLimits {
        /// `!` and `!!`: only the change of user and groups is left to the program.
        /// Otherwise the command runs with full privileges.
        user_only: bool,
    },
    /// The prefix `-` hides that the command failed.
    ErrorsIgnored,
    /// Something in the line looks like a password, key or token.
    SecretLike,
    /// Environment variables come from another file, which was not evaluated.
    EnvironmentFile,
    /// The socket listens on all addresses.
    ListensOnAllAddresses(IpVersions),
    /// The socket listens on one address that is not loopback.
    ListensOnAddress,
    /// The socket listens on a loopback address.
    ListensOnLoopback,
    /// The socket listens for virtual machines or their host (`vsock`).
    ListensOnVsock,
    /// A socket, FIFO or message queue with a path.
    LocalSocket {
        /// Its mode lets every user on the device connect. That is the default.
        open_to_all: bool,
    },
    /// A local socket without a path. It has no file permissions, so every user on
    /// the device can connect.
    AbstractSocket,
    /// The path of a socket is in a directory in which others can write.
    SocketInWritablePlace,
    /// Something else to listen on: netlink, a special file or USB.
    OtherListen,
    /// An address that this crate cannot read. It may be open to the network.
    AddressUnclear,
    /// `FreeBind` is on: the socket can have an address that the device does not
    /// have yet.
    FreeBind,
    /// The socket unit has no address.
    NoAddress,
    /// The socket starts a service. Audit that unit too.
    StartsService {
        /// One instance for each connection (`Accept=yes`). `None` if the value
        /// cannot be read.
        per_connection: Option<bool>,
    },
    /// A protection was on and is switched off by a later line.
    ProtectionCancelled(Protection),
    /// A later line changes a protection, so that it may allow more than before.
    ProtectionWidened(Protection),
    /// Whether the protection is on cannot be said.
    ProtectionUnclear(Protection),
    /// The unit explicitly states the value without protection.
    ProtectionOff(Protection),
    /// The service uses none of the protections that this crate knows, apart from
    /// the user.
    NoProtection,
    /// The service is started as root. A program in its command, such as `su-exec`,
    /// may change the user afterwards.
    RunsAsRoot,
    /// `AmbientCapabilities` gives the program rights that its user does not have.
    GrantsCapabilities {
        /// All except the listed ones.
        nearly_all: bool,
    },
    /// The setting gives the service more access than its protections leave, such
    /// as `ReadWritePaths`, or restricts them to `ExecStart`, such as
    /// `PermissionsStartOnly`. It was not judged. Reported for every such line, also
    /// if a later one removes it.
    ExceptionNotJudged,
    /// The unit has another root directory. Its programs are not those of the
    /// image.
    OtherRoot,
    /// Filters for addresses, ports or interfaces are set. They were not judged.
    NetworkFilterNotJudged,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotSupplied => "SUA-NOT-SUPPLIED",
            Self::TooManyFiles => "SUA-TOO-MANY-FILES",
            Self::TooLarge => "SUA-TOO-LARGE",
            Self::LongLine => "SUA-LONG-LINE",
            Self::NulByte => "SUA-NUL",
            Self::CarriageReturn => "SUA-CR",
            Self::LineUnclear => "SUA-LINE-UNCLEAR",
            Self::InvalidText => "SUA-TEXT",
            Self::OutsideSection => "SUA-NO-SECTION",
            Self::SectionUnknown => "SUA-SECTION",
            Self::LineInvalid => "SUA-LINE",
            Self::KeyNotApplied => "SUA-KEY",
            Self::ValueUnclear => "SUA-VALUE",
            Self::ListReset => "SUA-RESET",
            Self::Masked => "SUA-MASKED",
            Self::ActivationUnknown => "SUA-ACTIVATION",
            Self::Conditional => "SUA-CONDITION",
            Self::NoCommand => "SUA-NO-COMMAND",
            Self::SeveralCommands => "SUA-SEVERAL",
            Self::ConsoleShell => "SUA-CONSOLE-SHELL",
            Self::AutoLogin => "SUA-AUTOLOGIN",
            Self::SuloginForce => "SUA-SULOGIN-FORCE",
            Self::LoginProgramUnknown => "SUA-LOGIN-PROGRAM",
            Self::ConsoleLogin => "SUA-CONSOLE-LOGIN",
            Self::NetworkShell => "SUA-NET-SHELL",
            Self::ShellWithoutInput => "SUA-NO-INPUT",
            Self::ClearText(_) => "SUA-CLEAR-TEXT",
            Self::SmallService { .. } => "SUA-SMALL-SERVICE",
            Self::DebugServer => "SUA-DEBUG",
            Self::NetworkTool => "SUA-NET-TOOL",
            Self::Inetd => "SUA-INETD",
            Self::OtherInetdConfig => "SUA-INETD-CONFIG",
            Self::WritablePlace => "SUA-WRITABLE",
            Self::Script => "SUA-SCRIPT",
            Self::ProgramNotJudged => "SUA-PROGRAM",
            Self::CommandUnclear => "SUA-UNCLEAR",
            Self::PrefixLiftsLimits { .. } => "SUA-PREFIX",
            Self::ErrorsIgnored => "SUA-ERRORS",
            Self::SecretLike => "SUA-SECRET",
            Self::EnvironmentFile => "SUA-ENV-FILE",
            Self::ListensOnAllAddresses(_) => "SUA-LISTEN-ALL",
            Self::ListensOnAddress => "SUA-LISTEN-ADDRESS",
            Self::ListensOnLoopback => "SUA-LISTEN-LOOPBACK",
            Self::ListensOnVsock => "SUA-LISTEN-VSOCK",
            Self::LocalSocket { .. } => "SUA-LISTEN-LOCAL",
            Self::AbstractSocket => "SUA-LISTEN-ABSTRACT",
            Self::SocketInWritablePlace => "SUA-SOCKET-PLACE",
            Self::OtherListen => "SUA-LISTEN-OTHER",
            Self::AddressUnclear => "SUA-ADDRESS",
            Self::FreeBind => "SUA-FREE-BIND",
            Self::NoAddress => "SUA-NO-ADDRESS",
            Self::StartsService { .. } => "SUA-STARTS-SERVICE",
            Self::ProtectionCancelled(_) => "SUA-CANCELLED",
            Self::ProtectionWidened(_) => "SUA-WIDENED",
            Self::ProtectionUnclear(_) => "SUA-PROTECTION-UNCLEAR",
            Self::ProtectionOff(_) => "SUA-OFF",
            Self::NoProtection => "SUA-NO-PROTECTION",
            Self::RunsAsRoot => "SUA-ROOT",
            Self::GrantsCapabilities { .. } => "SUA-CAPABILITIES",
            Self::ExceptionNotJudged => "SUA-EXCEPTION",
            Self::OtherRoot => "SUA-OTHER-ROOT",
            Self::NetworkFilterNotJudged => "SUA-FILTER",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotSupplied => "no file was supplied, nothing was checked",
            Self::TooManyFiles => "too many files, none was evaluated",
            Self::TooLarge => "file is too large and was not evaluated",
            Self::LongLine => "line is too long and was not evaluated",
            Self::NulByte => "line ends at a NUL byte",
            Self::CarriageReturn => "line ends with a carriage return",
            Self::LineUnclear => "it is not documented where this line ends",
            Self::InvalidText => "line is not UTF-8 and probably ignored",
            Self::OutsideSection => "setting in front of the first section is not applied",
            Self::SectionUnknown => "unknown section; its settings are not applied",
            Self::LineInvalid => "line is neither a section nor a setting",
            Self::KeyNotApplied => {
                "setting is not applied because of its letter case or its section"
            }
            Self::ValueUnclear => "value of the setting is not understood",
            Self::ListReset => "empty value removes earlier lines, which were not judged",
            Self::Masked => "unit file is empty, so the unit is masked",
            Self::ActivationUnknown => "it is not known whether the unit is started",
            Self::Conditional => "unit has conditions, which were not evaluated",
            Self::NoCommand => "service has no command",
            Self::SeveralCommands => "several start commands without Type=oneshot",
            Self::ConsoleShell => "shell at a terminal without a login",
            Self::AutoLogin => "automatic login at a terminal without a password",
            Self::SuloginForce => "root shell without a password if the root account is locked",
            Self::LoginProgramUnknown => "unknown login program; may not ask for a password",
            Self::ConsoleLogin => "login at a terminal; as good as the accounts, check them too",
            Self::NetworkShell => "shell on a socket without a login",
            Self::ShellWithoutInput => "shell without a command and without input",
            Self::ClearText(service) => {
                return write!(f, "{service} service, which transmits in clear text")
            }
            Self::SmallService { udp: true } => "small test service over UDP",
            Self::SmallService { udp: false } => "small test service over TCP",
            Self::DebugServer => "debug or test server",
            Self::NetworkTool => "tool that connects a network port with a program or file",
            Self::Inetd => "inetd is started; check its configuration file too",
            Self::OtherInetdConfig => "inetd uses another configuration file, not evaluated",
            Self::WritablePlace => "file from a directory in which others can write",
            Self::Script => "script is started; what it does was not checked",
            Self::ProgramNotJudged => "program was not judged",
            Self::CommandUnclear => "command could not be followed to the end",
            Self::PrefixLiftsLimits { user_only: false } => {
                "prefix gives the command full privileges"
            }
            Self::PrefixLiftsLimits { user_only: true } => {
                "prefix leaves the change of user to the program"
            }
            Self::ErrorsIgnored => "failure of the command is ignored",
            Self::SecretLike => "looks like a password, key or token",
            Self::EnvironmentFile => "environment variables from a file, not evaluated",
            Self::ListensOnAllAddresses(versions) => match versions {
                IpVersions::V4 => "listens on all IPv4 addresses",
                IpVersions::V6 => "listens on all IPv6 addresses",
                IpVersions::Both => "listens on all IPv4 and IPv6 addresses",
                IpVersions::V6AndUsuallyV4 => {
                    "listens on all IPv6 addresses, and usually on all IPv4 addresses"
                }
            },
            Self::ListensOnAddress => "listens on a network address",
            Self::ListensOnLoopback => "listens on a loopback address",
            Self::ListensOnVsock => "listens for virtual machines or their host",
            Self::LocalSocket { open_to_all: true } => {
                "local socket to which every user on the device can connect"
            }
            Self::LocalSocket { open_to_all: false } => "local socket with restricted access",
            Self::AbstractSocket => "local socket without a path and without permissions",
            Self::SocketInWritablePlace => "socket in a directory in which others can write",
            Self::OtherListen => "listens on something else than a socket address",
            Self::AddressUnclear => "address is not understood and may be open to the network",
            Self::FreeBind => "socket can have an address that the device does not have",
            Self::NoAddress => "socket unit has no address",
            Self::StartsService {
                per_connection: Some(true),
            } => "starts a service for each connection; audit that unit too",
            Self::StartsService { .. } => "starts a service; audit that unit too",
            Self::ProtectionCancelled(protection) => {
                return write!(f, "{protection} was on and is switched off by this line")
            }
            Self::ProtectionWidened(protection) => {
                return write!(f, "{protection} is changed by this line and may allow more")
            }
            Self::ProtectionUnclear(protection) => {
                return write!(f, "{protection} may be on or off")
            }
            Self::ProtectionOff(protection) => {
                return write!(f, "{protection} has the value without protection")
            }
            Self::NoProtection => "service uses none of the known protections",
            Self::RunsAsRoot => "service is started as root",
            Self::GrantsCapabilities { nearly_all: true } => "grants nearly all capabilities",
            Self::GrantsCapabilities { nearly_all: false } => "grants capabilities",
            Self::ExceptionNotJudged => "makes an exception from protections, not judged",
            Self::OtherRoot => "unit has another root directory",
            Self::NetworkFilterNotJudged => "network filters are set, not judged",
        })
    }
}

/// One result of an audit.
///
/// To see the setting, look up the line in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Position of the file in [`Unit::files`](crate::Unit::files), counted from 0.
    /// `None` if the whole unit is concerned.
    pub file: Option<usize>,
    /// Line in the file, counted from 1. For a line with continuation lines this is
    /// the first one. `None` if the whole file is concerned.
    pub line: Option<u32>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        match self.file {
            Some(file) => write!(f, "file {file}")?,
            None => f.write_str("unit")?,
        }
        if let Some(line) = self.line {
            write!(f, " line {line}")?;
        }
        write!(f, ": {}", self.kind)
    }
}

/// The first `N` findings of an audit, the number of all, and the protections.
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
    pub(crate) protections: Protections,
}

impl<const N: usize> Report<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            counts: [0; 4],
            protections: Protections::UNCLEAR,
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

    /// Iterates over the stored findings. Findings about single lines come first,
    /// in two rounds through the files, then those about the whole unit.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Which protections are on.
    #[must_use]
    pub const fn protections(&self) -> &Protections {
        &self.protections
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
            kind: FindingKind::ProtectionCancelled(Protection::User),
            file: Some(1),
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
            format!("{}", finding(Severity::Medium, Some(3))),
            "[medium] SUA-CANCELLED: file 1 line 3: User was on and is switched off by this line"
        );
        let whole_unit = Finding {
            severity: Severity::High,
            kind: FindingKind::NotSupplied,
            file: None,
            line: None,
        };
        assert_eq!(
            format!("{whole_unit}"),
            "[high] SUA-NOT-SUPPLIED: unit: no file was supplied, nothing was checked"
        );
    }
}
