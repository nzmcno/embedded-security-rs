//! Findings and the report that collects them.

use core::fmt;

use crate::Facts;

/// How serious a finding is, from least to most.
///
/// The severities are this crate's judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or something this crate cannot see.
    Info,
    /// A small weakness, or a protection of lesser effect is off.
    Low,
    /// Weakens the device, or an important part was not judged.
    Medium,
    /// Kernel memory is not protected, root can change the running kernel without a
    /// signature, or nothing was judged.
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

/// Why an option is not in the text, as far as the text shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MissingReason {
    /// The text switches off this option (name without `CONFIG_`), which the missing
    /// one needs.
    DependencyOff(&'static str),
    /// Mainline Linux does not offer it on this architecture.
    NotOnArchitecture,
    /// Mainline Linux got it in a later version. Stable and vendor kernels can differ.
    NotYetInVersion,
    /// Mainline Linux removed it before this version. Vendor kernels can differ.
    NoLongerInVersion,
    /// The text is not a complete configuration, so the option can have any value.
    Fragment,
    /// The text is complete and none of the other reasons fits. The build writes every
    /// option that can be chosen, so it is not active, unless a line was removed or this
    /// kernel has another name for it.
    Unexplained,
}

impl fmt::Display for MissingReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DependencyOff(name) => return write!(f, "CONFIG_{name} is off"),
            Self::NotOnArchitecture => "not offered on this architecture",
            Self::NotYetInVersion => "not yet in this version",
            Self::NoLongerInVersion => "no longer in this version",
            Self::Fragment => "the text is not complete",
            Self::Unexplained => "the text does not show why",
        })
    }
}

/// What the text says about an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OptionState {
    /// `=y`
    BuiltIn,
    /// `=m`
    Module,
    /// `=n`, which the kernel build reads but never writes into a `.config`.
    No,
    /// `# CONFIG_X is not set`
    NotSet,
    /// A text or a number. The value is not returned.
    Value,
    /// There is a line for it, but the kernel build would ignore its value.
    Invalid,
    /// There is no line for it.
    Missing(MissingReason),
}

/// State of one option that the audit looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct OptionReport {
    /// Name without `CONFIG_`.
    pub name: &'static str,
    /// What the text says.
    pub state: OptionState,
    /// Line that counts, from 1. `None` if the option is missing.
    pub line: Option<u32>,
}

/// Why a text is not judged as a complete configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IncompleteReason {
    /// The caller says that it is a fragment.
    Stated,
    /// It has no heading that names Linux.
    NoHeading,
    /// It has a heading, but the last menus are missing.
    EndMissing,
    /// No line says "is not set". Somebody removed the comments.
    CommentsRemoved,
    /// An option is missing for which the build always writes a line. Somebody removed lines.
    OptionsMissing,
}

/// How far `/dev/mem` is open for root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MemoryAccess {
    /// All memory, that of the kernel included.
    Unrestricted,
    /// Registers of devices, also while a driver uses them.
    DeviceRegisters,
    /// Only registers that no driver uses.
    UnusedRegisters,
    /// The text does not show it.
    Unknown,
}

/// How the kernel uses its built-in command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CommandLineUse {
    /// Only the built-in one. Arguments of the boot loader are ignored.
    Always,
    /// Together with the arguments of the boot loader.
    Combined,
    /// Only if the boot loader gives no arguments.
    Fallback,
    /// The text does not show it.
    Unknown,
}

/// What an argument of the built-in command line does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ArgumentEffect {
    /// Starts a shell instead of the init system.
    InitShell,
    /// Starts another program than the usual init.
    InitReplaced,
    /// Starts a rescue mode or a shell.
    MaintenanceShell,
    /// Switches a protection off, or a part of it.
    ProtectionOff,
    /// Switches access control, a signature check or an integrity check off.
    AccessControlOff,
    /// Kernel debugger.
    Debugger,
    /// The root file system comes from the network.
    NetworkRoot,
    /// The root file system is writable and no integrity check is visible.
    RootWritable,
    /// No integrity check of the root file system is visible.
    RootIntegrityNotSeen,
    /// A kernel console.
    Console,
    /// The built-in command line is the only one and names no console. Linux chooses one
    /// itself, often a serial port.
    ConsoleByDefault,
    /// More messages than usual.
    Verbose,
    /// Looks like a password or key. Every user of the running system can read it.
    Secret,
    /// Has an effect that is not judged.
    NotJudged,
    /// The word is too long. It was judged by its beginning.
    TooLong,
    /// Enables functions of the SysRq key. With a keyboard or a serial console it can print dumps,
    /// send signals and restart the device, but it gives no shell.
    SysRq,
    /// The value has no documented meaning, such as `selinux=no`. The kernel may keep its default.
    ValueUnclear,
    /// Its double quote is not closed. The kernel takes everything behind it as a part of this
    /// argument, so protections that stand there have no effect.
    QuoteOpen,
}

impl fmt::Display for ArgumentEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InitShell => "starts a shell instead of init",
            Self::InitReplaced => "names the first program",
            Self::MaintenanceShell => "starts a rescue mode or shell",
            Self::ProtectionOff => "switches a kernel protection off",
            Self::AccessControlOff => "switches access control or an integrity check off",
            Self::Debugger => "enables kernel debugging",
            Self::NetworkRoot => "takes the root file system from the network",
            Self::RootWritable => "root file system is writable, no integrity check is visible",
            Self::RootIntegrityNotSeen => "no integrity check of the root file system is visible",
            Self::Console => "enables a kernel console",
            Self::ConsoleByDefault => "is not named, so the kernel chooses one itself",
            Self::Verbose => "prints more kernel messages",
            Self::Secret => "looks like a secret",
            Self::NotJudged => "was not judged",
            Self::TooLong => "is too long, only its beginning was judged",
            Self::SysRq => "enables the SysRq key",
            Self::ValueUnclear => "has a value without a documented meaning",
            Self::QuoteOpen => "has a quote that is not closed, the kernel adds the rest to it",
        })
    }
}

/// What was found.
///
/// No variant carries text from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text exceeds [`MAX_FILE_LEN`](crate::MAX_FILE_LEN) and was not judged.
    TooLarge,
    /// The heading names another project that uses the same format, such as U-Boot,
    /// BusyBox or ESP-IDF. Nothing was judged.
    OtherProject,
    /// The text is not a complete configuration. Missing options can have any value.
    NotComplete(IncompleteReason),
    /// The version is not known, so missing options cannot be explained by it.
    VersionUnknown,
    /// The architecture is not known, so missing options cannot be explained by it.
    ArchitectureUnknown,
    /// The architecture is not covered. Only options that all have were judged.
    ArchitectureNotCovered,
    /// Heading and caller, or two headings, name different versions.
    VersionConflict,
    /// Heading, options and caller name different architectures.
    ArchitectureConflict,
    /// Lines that are neither comments nor assignments. The kernel build ignores them.
    UnexpectedLines {
        /// Number of such lines.
        count: u32,
    },
    /// A line contains a NUL byte. The rest of such lines was not read.
    NulByte,
    /// The kernel build would ignore this value.
    ValueInvalid,
    /// The option is assigned more than once. The last valid line counts.
    Duplicate {
        /// The lines have different effects.
        conflicting: bool,
    },
    /// Mainline Linux removed the option before this version. It has no effect there and
    /// was not judged.
    StaleName,

    /// Lockdown is always active. It lowers findings about access to kernel memory.
    LockdownForced,
    /// Lockdown is configured, but starts only if `CONFIG_LSM` or `lsm=` names it.
    LockdownNotCertain,
    /// The kernel is built without a memory management unit: programs can reach the memory
    /// of the kernel. Options that need the unit were not judged.
    NoMmu,
    /// A protection is off in the configuration. For `MODULE_SIG_FORCE`, other ways to require
    /// signatures are not seen: `module.sig_enforce=1`, lockdown started through `CONFIG_LSM` or
    /// `lsm=`, an IMA policy.
    ProtectionOff,
    /// A protection is not in the text.
    ProtectionMissing(MissingReason),
    /// Only the weaker form of the stack protector is on.
    StackProtectorWeak,
    /// The compiler decided about the stack protector.
    StackProtectorAutomatic,
    /// Programs may map memory at very low addresses.
    LowAddressesMappable,
    /// Modules are signed with SHA-1.
    ModuleHashWeak,

    /// An option that opens or eases access is on.
    RiskEnabled {
        /// `=m`: only after the module is loaded.
        module: bool,
    },
    /// Kernels of this version always have it. There is no option yet to switch it off.
    RiskAlwaysPresent,
    /// Such an option is not in the text.
    RiskMissing(MissingReason),
    /// `/dev/mem` exists.
    MemoryDevice(MemoryAccess),
    /// Another kernel can be started without a valid signature.
    KexecUnsigned,
    /// Another kernel can be started. The text does not show whether a signature is
    /// required.
    KexecSignatureUnknown,
    /// The kernel debugger is built in.
    KernelDebugger {
        /// Whether it can use a serial console. `None` if the text does not show it.
        serial: Option<bool>,
    },
    /// debugfs is built in.
    DebugFilesystem {
        /// Whether it can be mounted.
        mountable: bool,
    },
    /// The magic SysRq key is built in.
    SysRq {
        /// Functions that are allowed at boot. `None` if the text does not show it.
        mask: Option<u32>,
    },

    /// The kernel has a built-in command line.
    CommandLine(CommandLineUse),
    /// The text does not show whether there is a built-in command line.
    CommandLineMissing(MissingReason),
    /// The boot loader can add or replace arguments, and so switch protections off.
    BootLoaderArguments,
    /// An argument of the built-in command line.
    Argument {
        /// The parameter, from this crate's own table. `None` if it is not one of them.
        name: Option<&'static str>,
        /// What it does.
        effect: ArgumentEffect,
    },
    /// The command line has more than [`MAX_ARGUMENTS`](crate::MAX_ARGUMENTS) words. The
    /// rest was not judged.
    ArgumentLimit,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "KCA-TOO-LARGE",
            Self::OtherProject => "KCA-OTHER-PROJECT",
            Self::NotComplete(_) => "KCA-NOT-COMPLETE",
            Self::VersionUnknown => "KCA-VERSION",
            Self::ArchitectureUnknown => "KCA-ARCH",
            Self::ArchitectureNotCovered => "KCA-ARCH-OTHER",
            Self::VersionConflict => "KCA-VERSION-CONFLICT",
            Self::ArchitectureConflict => "KCA-ARCH-CONFLICT",
            Self::UnexpectedLines { .. } => "KCA-LINES",
            Self::NulByte => "KCA-NUL",
            Self::ValueInvalid => "KCA-VALUE",
            Self::Duplicate { .. } => "KCA-DUPLICATE",
            Self::StaleName => "KCA-STALE",
            Self::LockdownForced => "KCA-LOCKDOWN",
            Self::LockdownNotCertain => "KCA-LOCKDOWN-LSM",
            Self::NoMmu => "KCA-NO-MMU",
            Self::ProtectionOff => "KCA-OFF",
            Self::ProtectionMissing(_) => "KCA-MISSING",
            Self::StackProtectorWeak => "KCA-STACK-WEAK",
            Self::StackProtectorAutomatic => "KCA-STACK-AUTO",
            Self::LowAddressesMappable => "KCA-LOW-ADDRESS",
            Self::ModuleHashWeak => "KCA-MODULE-HASH",
            Self::RiskEnabled { .. } => "KCA-RISK",
            Self::RiskAlwaysPresent => "KCA-RISK-ALWAYS",
            Self::RiskMissing(_) => "KCA-RISK-MISSING",
            Self::MemoryDevice(_) => "KCA-DEVMEM",
            Self::KexecUnsigned => "KCA-KEXEC",
            Self::KexecSignatureUnknown => "KCA-KEXEC-UNKNOWN",
            Self::KernelDebugger { .. } => "KCA-KGDB",
            Self::DebugFilesystem { .. } => "KCA-DEBUGFS",
            Self::SysRq { .. } => "KCA-SYSRQ",
            Self::CommandLine(_) => "KCA-CMDLINE",
            Self::CommandLineMissing(_) => "KCA-CMDLINE-MISSING",
            Self::BootLoaderArguments => "KCA-BOOT-ARGS",
            Self::Argument { .. } => "KCA-ARG",
            Self::ArgumentLimit => "KCA-ARG-LIMIT",
        }
    }

    /// Whether the finding says that something could not be judged, in full or in part.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        match self {
            Self::TooLarge
            | Self::OtherProject
            | Self::NotComplete(_)
            | Self::VersionUnknown
            | Self::ArchitectureUnknown
            | Self::ArchitectureNotCovered
            | Self::VersionConflict
            | Self::ArchitectureConflict
            | Self::UnexpectedLines { .. }
            | Self::NulByte
            | Self::ValueInvalid
            | Self::StaleName
            | Self::LockdownNotCertain
            | Self::StackProtectorAutomatic
            | Self::KexecSignatureUnknown
            | Self::CommandLineMissing(_)
            | Self::ArgumentLimit => true,
            Self::ProtectionMissing(reason) | Self::RiskMissing(reason) => matches!(
                reason,
                MissingReason::NoLongerInVersion
                    | MissingReason::Fragment
                    | MissingReason::Unexplained
            ),
            Self::MemoryDevice(access) => matches!(access, MemoryAccess::Unknown),
            Self::KernelDebugger { serial } => serial.is_none(),
            Self::SysRq { mask } => mask.is_none(),
            Self::CommandLine(usage) => matches!(usage, CommandLineUse::Unknown),
            Self::Argument { effect, .. } => matches!(
                effect,
                ArgumentEffect::NotJudged | ArgumentEffect::TooLong | ArgumentEffect::ValueUnclear
            ),
            Self::Duplicate { .. }
            | Self::LockdownForced
            | Self::NoMmu
            | Self::ProtectionOff
            | Self::StackProtectorWeak
            | Self::LowAddressesMappable
            | Self::ModuleHashWeak
            | Self::RiskEnabled { .. }
            | Self::RiskAlwaysPresent
            | Self::KexecUnsigned
            | Self::DebugFilesystem { .. }
            | Self::BootLoaderArguments => false,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "text is too large and was not judged",
            Self::OtherProject => "text belongs to another project than Linux and was not judged",
            Self::NotComplete(IncompleteReason::Stated) => {
                "text is a fragment; missing options can have any value"
            }
            Self::NotComplete(IncompleteReason::NoHeading) => {
                "text has no heading of a complete configuration; missing options can have any value"
            }
            Self::NotComplete(IncompleteReason::EndMissing) => {
                "end of the text is missing; missing options can have any value"
            }
            Self::NotComplete(IncompleteReason::CommentsRemoved) => {
                "text has no disabled options; its comments were probably removed"
            }
            Self::NotComplete(IncompleteReason::OptionsMissing) => {
                "lines were removed from the text; missing options can have any value"
            }
            Self::VersionUnknown => "kernel version is not known",
            Self::ArchitectureUnknown => "architecture is not known",
            Self::ArchitectureNotCovered => "architecture is not covered",
            Self::VersionConflict => "different kernel versions are named",
            Self::ArchitectureConflict => "different architectures are named",
            Self::UnexpectedLines { count } => {
                return write!(f, "{count} line(s) that the kernel build ignores")
            }
            Self::NulByte => "line contains a NUL byte; read up to it",
            Self::ValueInvalid => "value has no effect in the kernel build",
            Self::Duplicate { conflicting: true } => {
                "assigned more than once with different values; the last valid one counts"
            }
            Self::Duplicate { conflicting: false } => "assigned more than once",
            Self::StaleName => "option was removed before this version; not judged",
            Self::LockdownForced => "lockdown is always active",
            Self::LockdownNotCertain => {
                "lockdown is configured, but starts only if CONFIG_LSM or lsm= names it"
            }
            Self::NoMmu => "no memory management unit; programs can reach kernel memory",
            Self::ProtectionOff => "protection is off",
            Self::ProtectionMissing(reason) => {
                return write!(f, "protection is not in the text: {reason}")
            }
            Self::StackProtectorWeak => "only the weaker form of the stack protector",
            Self::StackProtectorAutomatic => "the compiler decided about the stack protector",
            Self::LowAddressesMappable => "programs may map memory at very low addresses",
            Self::ModuleHashWeak => "modules are signed with SHA-1",
            Self::RiskEnabled { module: false } => "is on",
            Self::RiskEnabled { module: true } => "is on as a module",
            Self::RiskAlwaysPresent => "this version cannot switch it off",
            Self::RiskMissing(reason) => {
                return write!(f, "not in the text and not judged: {reason}")
            }
            Self::MemoryDevice(MemoryAccess::Unrestricted) => "/dev/mem gives root all memory",
            Self::MemoryDevice(MemoryAccess::DeviceRegisters) => {
                "/dev/mem gives root the registers of devices in use"
            }
            Self::MemoryDevice(MemoryAccess::UnusedRegisters) => {
                "/dev/mem exists, limited to registers that no driver uses"
            }
            Self::MemoryDevice(MemoryAccess::Unknown) => {
                "/dev/mem exists; the text does not show its limits"
            }
            Self::KexecUnsigned => "another kernel can be started without a valid signature",
            Self::KexecSignatureUnknown => {
                "another kernel can be started; the text does not show if a signature is required"
            }
            Self::KernelDebugger { serial: Some(true) } => "kernel debugger with a serial console",
            Self::KernelDebugger {
                serial: Some(false),
            } => "kernel debugger without a serial console",
            Self::KernelDebugger { serial: None } => {
                "kernel debugger; the text does not show if it can use a serial console"
            }
            Self::DebugFilesystem { mountable: true } => "debugfs can be mounted",
            Self::DebugFilesystem { mountable: false } => {
                "debugfs is built in but cannot be mounted"
            }
            Self::SysRq { mask: Some(mask) } => {
                return write!(f, "magic SysRq key, functions 0x{mask:x} at boot")
            }
            Self::SysRq { mask: None } => "magic SysRq key; the text does not show its functions",
            Self::CommandLine(CommandLineUse::Always) => "built-in command line, always used alone",
            Self::CommandLine(CommandLineUse::Combined) => {
                "built-in command line, used with the arguments of the boot loader"
            }
            Self::CommandLine(CommandLineUse::Fallback) => {
                "built-in command line, used if the boot loader gives none"
            }
            Self::CommandLine(CommandLineUse::Unknown) => {
                "built-in command line; the text does not show when it is used"
            }
            Self::CommandLineMissing(reason) => {
                return write!(f, "built-in command line is not in the text: {reason}")
            }
            Self::BootLoaderArguments => "the boot loader can add or replace kernel arguments",
            Self::Argument { name, effect } => {
                return match name {
                    Some(name) => write!(f, "{name} {effect}"),
                    None => write!(f, "an argument {effect}"),
                }
            }
            Self::ArgumentLimit => "too many arguments; the rest was not judged",
        })
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The option concerned, without `CONFIG_`. `None` if the whole text is concerned.
    pub option: Option<&'static str>,
    /// Line in the text, from 1. `None` if there is no line for it.
    pub line: Option<u32>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        if let Some(option) = self.option {
            write!(f, "CONFIG_{option}: ")?;
        }
        write!(f, "{}", self.kind)
    }
}

/// Up to `N` findings of an audit, and the number of all.
///
/// A text without any option gives about 50, so 64 is a good start. If there are more
/// findings than `N`, severe ones replace less severe ones. Lost findings are counted in
/// [`dropped`](Self::dropped) and [`count`](Self::count) and influence
/// [`highest_severity`](Self::highest_severity) and
/// [`is_incomplete`](Self::is_incomplete).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    /// Indexed by severity.
    counts: [usize; 4],
    incomplete: bool,
    facts: Facts,
}

impl<const N: usize> Report<N> {
    pub(crate) fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            counts: [0; 4],
            incomplete: false,
            facts: Facts::default(),
        }
    }

    pub(crate) fn set_facts(&mut self, facts: Facts) {
        self.facts = facts;
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        if let Some(count) = self.counts.get_mut(finding.severity as usize) {
            *count = count.saturating_add(1);
        }
        self.incomplete |= finding.kind.is_unknown();
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
            return;
        }
        let least = self
            .items
            .iter_mut()
            .flatten()
            .min_by_key(|stored| stored.severity);
        if let Some(stored) = least {
            if stored.severity < finding.severity {
                *stored = finding;
            }
        }
    }

    /// What the audit assumed about the text.
    #[must_use]
    pub const fn facts(&self) -> Facts {
        self.facts
    }

    /// Whether something could not be judged. Look at the findings for which
    /// [`FindingKind::is_unknown`] is true.
    ///
    /// `false` does not mean that every setting of the kernel was judged: the crate reads only the
    /// options that [`visit_options`](crate::visit_options) lists.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        self.incomplete
    }

    /// Iterates over the stored findings, those about the whole text first.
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

    /// Number of findings that are not stored.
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

    fn finding(severity: Severity, kind: FindingKind) -> Finding {
        Finding {
            severity,
            kind,
            option: Some("KEXEC"),
            line: Some(7),
        }
    }

    #[test]
    fn severe_findings_replace_others() {
        let mut report = Report::<2>::new();
        assert!(report.is_empty() && !report.is_incomplete());
        report.push(finding(Severity::Low, FindingKind::ProtectionOff));
        report.push(finding(Severity::Info, FindingKind::StaleName));
        report.push(finding(Severity::High, FindingKind::KexecUnsigned));
        report.push(finding(Severity::Low, FindingKind::NulByte));
        assert_eq!((report.len(), report.dropped()), (2, 2));
        assert_eq!(report.highest_severity(), Some(Severity::High));
        assert_eq!(report.count(Severity::Low), 2);
        assert!(report.is_incomplete());
        let mut stored = report.iter().map(|finding| finding.severity);
        assert_eq!(stored.next(), Some(Severity::Low));
        assert_eq!(stored.next(), Some(Severity::High));
        assert_eq!(stored.next(), None);
    }

    #[test]
    fn capacity_zero() {
        let mut report = Report::<0>::new();
        report.push(finding(Severity::Medium, FindingKind::ProtectionOff));
        assert!(!report.is_empty());
        assert_eq!((report.len(), report.dropped()), (0, 1));
        assert_eq!(report.highest_severity(), Some(Severity::Medium));
    }

    #[test]
    fn display_format() {
        assert_eq!(
            format!("{}", finding(Severity::High, FindingKind::KexecUnsigned)),
            "[high] KCA-KEXEC: line 7: CONFIG_KEXEC: \
             another kernel can be started without a valid signature"
        );
        let whole = Finding {
            severity: Severity::Info,
            kind: FindingKind::ProtectionMissing(MissingReason::DependencyOff("MMU")),
            option: None,
            line: None,
        };
        assert_eq!(
            format!("{whole}"),
            "[info] KCA-MISSING: protection is not in the text: CONFIG_MMU is off"
        );
        let argument = FindingKind::Argument {
            name: Some("nokaslr"),
            effect: ArgumentEffect::ProtectionOff,
        };
        assert_eq!(format!("{argument}"), "nokaslr switches a kernel protection off");
        let mask = FindingKind::SysRq { mask: Some(0xb0) };
        assert_eq!(format!("{mask}"), "magic SysRq key, functions 0xb0 at boot");
    }
}
