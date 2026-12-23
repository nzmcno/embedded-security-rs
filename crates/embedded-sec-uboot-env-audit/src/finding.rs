//! Findings, their codes and the bounded list that holds them.

use core::fmt;

use crate::image::Fit;
use crate::variables::Name;

/// Most findings kept in one report.
pub const MAX_FINDINGS: usize = 64;

/// Ordered severity of a finding. The grading is this crate's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational.
    Info,
    /// Worth a look.
    Low,
    /// Likely weakness, or a gap in what could be judged.
    Medium,
    /// A protection is off, or nothing could be judged.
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

/// Which supplied copy a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CopyIndex {
    /// First copy.
    First,
    /// Second copy.
    Second,
}

/// How a command in a boot script is reached. Conditions are never evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Reach {
    /// It may run: a comment, or a name that is built from a variable.
    Possible,
    /// It runs under a condition, on a key or button, or in a later boot.
    Conditional,
    /// A boot command comes before it, so it runs if that one fails or did not run.
    Fallback,
    /// It runs in every boot that gets this far.
    Direct,
}

impl fmt::Display for Reach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Possible => "possible",
            Self::Conditional => "conditional",
            Self::Fallback => "fallback",
            Self::Direct => "direct",
        })
    }
}

/// Why a part of the boot commands or kernel arguments could not be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnresolvedReason {
    /// The command name itself comes from a variable.
    CommandFromVariable,
    /// The command is not in this crate's table, for example a vendor command.
    UnknownCommand,
    /// An abbreviation that could stand for commands of different kinds.
    AmbiguousCommand,
    /// `run` with a name that comes from a variable.
    RunTargetFromVariable,
    /// `run` of a variable that is not in the environment.
    RunTargetMissing,
    /// A script sets a variable that a script runs. The stored content and the values seen before
    /// that point were looked at.
    RunTargetRewritten,
    /// A script gives a variable a value that depends on another variable or a calculation.
    ValueFromVariable,
    /// A script sets a variable whose name could not be read.
    NameFromVariable,
    /// The interface that a file is loaded from comes from a variable.
    InterfaceFromVariable,
    /// A word is too long to compare.
    WordTooLong,
    /// A kernel argument depends on a variable that is not in the environment.
    KernelArgument,
    /// The value of a kernel argument has no documented meaning, such as `selinux=no`. The kernel
    /// may keep its default.
    ValueUnclear,
}

impl fmt::Display for UnresolvedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CommandFromVariable => "command name comes from a variable",
            Self::UnknownCommand => "command not known to this crate",
            Self::AmbiguousCommand => "ambiguous abbreviation of a command",
            Self::RunTargetFromVariable => "name of the variable to run comes from a variable",
            Self::RunTargetMissing => "variable to run is not in the environment",
            Self::RunTargetRewritten => "a script sets a variable that is also run",
            Self::ValueFromVariable => "a script computes the value of a setting",
            Self::NameFromVariable => "a script sets a variable whose name could not be read",
            Self::InterfaceFromVariable => "load interface comes from a variable",
            Self::WordTooLong => "word too long to compare",
            Self::KernelArgument => "kernel argument depends on an unknown variable",
            Self::ValueUnclear => "value of a kernel argument has no documented meaning",
        })
    }
}

/// Which bound stopped a part of the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Limit {
    /// Nesting of `run` and of commands set with `setenv`.
    Depth,
    /// Variables visited while following commands.
    Visited,
    /// Names set by scripts.
    SetNames,
    /// Variables compared for duplicate names.
    Duplicates,
    /// Lookups of variables.
    Lookups,
    /// Kernel argument words, or nesting of the variables they refer to.
    KernelArguments,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Depth => "command nesting",
            Self::Visited => "visited variables",
            Self::SetNames => "variables set by scripts",
            Self::Duplicates => "duplicate check",
            Self::Lookups => "variable lookups",
            Self::KernelArguments => "kernel arguments",
        })
    }
}

/// What was found. Text fields hold names from this crate's own tables, never input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The CRC does not fit the stated layout. The loader ignores the copy.
    CrcMismatch,
    /// The copy is erased. The loader ignores it.
    CopyBlank,
    /// The size was not stated and no tried size fits. Nothing is known about the copy.
    NotVerified,
    /// Another layout than the stated one fits.
    OtherLayoutFits(Fit),
    /// The layout was found by trying, not stated.
    LayoutDetected(Fit),
    /// The loader uses its compiled-in environment, which cannot be seen here. With a reach, a
    /// script switches to it.
    BuiltInDefaultUsed,
    /// Both copies are valid and the flags do not decide. Both were audited.
    SelectionUndecided,
    /// The environment is redundant and only one copy was supplied.
    SecondCopyMissing,
    /// The two copies were detected with different layouts.
    CopiesDiffer,
    /// The other copy is valid too and was not audited. The loader takes it if this one breaks.
    OtherCopyNotAudited,
    /// Data behind the environment was not read.
    InputBeyondEnvironment {
        /// Number of bytes.
        bytes: usize,
    },
    /// The list of variables runs to the end of the block without an end marker.
    EndMarkerMissing,
    /// Data behind the end marker. It can hold variables that were deleted.
    ResidualData {
        /// Number of bytes.
        bytes: usize,
    },
    /// An entry without a name or without `=`. Its content is not shown.
    EntryMalformed {
        /// Length of the entry.
        bytes: usize,
    },
    /// The name has characters that a loader or a script may not handle.
    NameUnusual,
    /// The name occurs more than once. Every occurrence was judged.
    NameDuplicated,
    /// The input has no variable at all, or no copy that could be audited.
    NoVariables,
    /// The text goes on with variables behind its end. They were not read.
    TextNotRead {
        /// Number of bytes.
        bytes: usize,
    },
    /// Lines before the first variable have `=` but could not be read.
    TextLinesSkipped {
        /// Number of lines.
        lines: u32,
    },
    /// The tool that printed the text says that it shows a default environment, not the stored
    /// one.
    DefaultEnvironmentShown,
    /// The value was put together from several lines. Where it ends is a guess.
    ValueBoundaryGuessed,
    /// The value has a backslash. U-Boot removes one level of them when it loads the environment,
    /// so the value in use can differ from the one that was judged.
    ValueEscaped,

    /// The caller says that U-Boot does not use the stored environment.
    StoredEnvironmentUnused,
    /// The running system can change the boot configuration.
    WritableFromLinux,
    /// Not stated whether the running system can change the boot configuration.
    LinuxAccessUnknown,
    /// U-Boot loads only listed variables, so findings about others may not apply.
    WriteableListEnforced,
    /// `.flags` or `.callbacks` is stored and overrides the lists compiled into U-Boot.
    AccessListStored,

    /// The console can stop the boot within this time. Zero seconds is not safe either.
    AutobootInterruptible {
        /// Value of `bootdelay`.
        seconds: u32,
    },
    /// `bootdelay` is -1: the device stops at the prompt.
    AutobootDisabled,
    /// `bootdelay` has no documented meaning or is not a number.
    BootDelayUnclear,
    /// `bootdelay` is not set, so the compiled-in value counts.
    BootDelayMissing,
    /// The string that stops the boot is stored in plain text.
    StopStringPlain,
    /// A hash of the string that stops the boot is stored.
    StopStringHashed {
        /// Whether the value has a salt.
        salted: bool,
    },

    /// `verify` switches image checks off, which includes the check of FIT signatures. Every value
    /// that does not begin with 1, y or t does that.
    ImageCheckOff,
    /// `verify` is empty or depends on a variable.
    ImageCheckUnclear,
    /// `autostart` starts an image as soon as it is loaded, also from the network.
    AutostartEnabled,
    /// `bootm` without a FIT configuration, and legacy images are accepted or may be.
    LegacyImagePossible {
        /// What the caller stated about legacy images.
        accepted: Option<bool>,
    },
    /// `bootm` names a single image instead of a FIT configuration, or adds a separate RAM disk
    /// or device tree.
    ImageWithoutConfiguration,
    /// A boot command for a format that has no U-Boot signature.
    UnsignedFormat(&'static str),
    /// An EFI program is started. Whether it is checked depends on UEFI Secure Boot.
    EfiBoot,
    /// Standard boot starts what it finds on any device, which can include USB and network.
    StandardBootScan,
    /// A menu is shown. The U-Boot menu always offers the console.
    MenuShown(&'static str),

    /// Data is received from the network.
    NetworkLoad(&'static str),
    /// `boot_targets` has a network target.
    NetworkTarget,
    /// Data is loaded from USB.
    UsbLoad(&'static str),
    /// `boot_targets` has a USB target.
    UsbTarget,
    /// Data is received over the serial line.
    SerialLoad(&'static str),
    /// Data is loaded from MMC, which can be a soldered chip or a removable card.
    MmcLoad(&'static str),
    /// Storage or memory is opened to a connected computer or network peer.
    DeviceMode(&'static str),
    /// A script is run from memory. Its content is not part of the environment.
    ExternalScript(&'static str),
    /// Boot settings and kernel arguments come from a file outside the environment.
    ExternalBootConfiguration(&'static str),
    /// Variables are imported from outside this environment and can change every setting.
    EnvironmentImported,
    /// A boot script stores the environment.
    EnvironmentSaved,
    /// A script changes a variable that holds boot commands.
    BootCommandRewritten,
    /// A script asks for input on the console.
    UserInput(&'static str),
    /// `bootcmd` is not set.
    BootCommandMissing,
    /// `updatefile` is set: U-Boot can load an update by TFTP at boot, if built for it.
    NetworkUpdateFile,

    /// U-Boot's console goes over the network, without protection.
    NetworkConsole,
    /// U-Boot reads commands from a USB keyboard.
    UsbKeyboard,
    /// U-Boot's console is silent. That hides messages and does not stop input.
    ConsoleSilent,
    /// Network addresses are stored, possibly left from development.
    NetworkSettings,

    /// The value looks like a secret, judged by the name, a PEM header or a URL with a password.
    SecretStored {
        /// Length of the value.
        bytes: usize,
    },
    /// A kernel argument looks like a secret. The running system shows it to every user.
    SecretInKernelArguments,

    /// The kernel starts a shell instead of the init system.
    InitShell(&'static str),
    /// The kernel starts another program than the usual init.
    InitReplaced(&'static str),
    /// The system starts into a rescue mode or shell.
    MaintenanceShell(&'static str),
    /// The root file system is writable and no integrity check is visible.
    RootWritable,
    /// No integrity check of the root file system is visible in the arguments.
    RootIntegrityNotSeen,
    /// The root file system comes from the network.
    RootOnNetwork(&'static str),
    /// A kernel protection is switched off or weakened. For dm-verity the name is the one of the
    /// option.
    ProtectionOff(&'static str),
    /// A kernel debugger is enabled. High, Info in development.
    KernelDebugger(&'static str),
    /// Functions of the SysRq key are enabled. With a keyboard or a serial console it can print
    /// dumps, send signals and restart the device, but it gives no shell.
    KernelSysRq(&'static str),
    /// The kernel uses a console.
    KernelConsole(&'static str),
    /// The kernel prints more than usual.
    KernelVerbose(&'static str),
    /// A parameter whose effect is not judged here.
    KernelParameterNotJudged(&'static str),
    /// No kernel arguments were seen. They come from the device tree, a script or the kernel.
    KernelArgumentsNotSeen,
    /// `bootargs` names no console. Linux then uses the one that the device tree names, or the
    /// first one that registers.
    KernelConsoleDefault,
    /// The arguments have about 1024 bytes or more. Kernels for some architectures cut them there,
    /// and what is behind the cut has no effect.
    KernelArgumentsLong,
    /// The last double quote in the stored `bootargs` is not closed. The kernel takes everything
    /// behind it as a part of one argument, so protections that stand there have no effect.
    KernelQuoteOpen,

    /// A part of the boot commands or kernel arguments could not be judged.
    Unresolved(UnresolvedReason),
    /// A command chain runs itself again. Only one round was followed.
    RunCycle,
    /// A bound was reached and a part was not audited.
    LimitReached(Limit),
}

impl FindingKind {
    /// Number of the finding. Numbers are stable and never reused.
    #[must_use]
    pub const fn number(&self) -> u8 {
        match self {
            Self::CrcMismatch => 1,
            Self::CopyBlank => 2,
            Self::NotVerified => 3,
            Self::OtherLayoutFits(_) => 4,
            Self::LayoutDetected(_) => 5,
            Self::BuiltInDefaultUsed => 6,
            Self::SelectionUndecided => 7,
            Self::SecondCopyMissing => 8,
            Self::CopiesDiffer => 9,
            Self::OtherCopyNotAudited => 10,
            Self::InputBeyondEnvironment { .. } => 11,
            Self::EndMarkerMissing => 12,
            Self::ResidualData { .. } => 13,
            Self::EntryMalformed { .. } => 14,
            Self::NameUnusual => 15,
            Self::NameDuplicated => 16,
            Self::NoVariables => 17,
            Self::TextNotRead { .. } => 18,
            Self::TextLinesSkipped { .. } => 19,
            Self::DefaultEnvironmentShown => 20,
            Self::ValueBoundaryGuessed => 21,
            Self::StoredEnvironmentUnused => 22,
            Self::WritableFromLinux => 23,
            Self::LinuxAccessUnknown => 24,
            Self::WriteableListEnforced => 25,
            Self::AccessListStored => 26,
            Self::AutobootInterruptible { .. } => 27,
            Self::AutobootDisabled => 28,
            Self::BootDelayUnclear => 29,
            Self::BootDelayMissing => 30,
            Self::StopStringPlain => 31,
            Self::StopStringHashed { .. } => 32,
            Self::ImageCheckOff => 33,
            Self::ImageCheckUnclear => 34,
            Self::AutostartEnabled => 35,
            Self::LegacyImagePossible { .. } => 36,
            Self::ImageWithoutConfiguration => 37,
            Self::UnsignedFormat(_) => 38,
            Self::EfiBoot => 39,
            Self::StandardBootScan => 40,
            Self::MenuShown(_) => 41,
            Self::NetworkLoad(_) => 42,
            Self::NetworkTarget => 43,
            Self::UsbLoad(_) => 44,
            Self::UsbTarget => 45,
            Self::SerialLoad(_) => 46,
            Self::MmcLoad(_) => 47,
            Self::DeviceMode(_) => 48,
            Self::ExternalScript(_) => 49,
            Self::ExternalBootConfiguration(_) => 50,
            Self::EnvironmentImported => 51,
            Self::EnvironmentSaved => 52,
            Self::BootCommandRewritten => 53,
            Self::UserInput(_) => 54,
            Self::BootCommandMissing => 55,
            Self::NetworkUpdateFile => 56,
            Self::NetworkConsole => 57,
            Self::UsbKeyboard => 58,
            Self::ConsoleSilent => 59,
            Self::NetworkSettings => 60,
            Self::SecretStored { .. } => 61,
            Self::SecretInKernelArguments => 62,
            Self::InitShell(_) => 63,
            Self::InitReplaced(_) => 64,
            Self::MaintenanceShell(_) => 65,
            Self::RootWritable => 66,
            Self::RootIntegrityNotSeen => 67,
            Self::RootOnNetwork(_) => 68,
            Self::ProtectionOff(_) => 69,
            Self::KernelDebugger(_) => 70,
            Self::KernelConsole(_) => 71,
            Self::KernelVerbose(_) => 72,
            Self::KernelParameterNotJudged(_) => 73,
            Self::KernelArgumentsNotSeen => 74,
            Self::Unresolved(_) => 75,
            Self::RunCycle => 76,
            Self::LimitReached(_) => 77,
            Self::ValueEscaped => 78,
            Self::KernelConsoleDefault => 79,
            Self::KernelArgumentsLong => 80,
            Self::KernelSysRq(_) => 81,
            Self::KernelQuoteOpen => 82,
        }
    }

    /// `true` if the finding says that something could not be judged, not that it is weak.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(
            self,
            Self::NotVerified
                | Self::BuiltInDefaultUsed
                | Self::SelectionUndecided
                | Self::SecondCopyMissing
                | Self::OtherCopyNotAudited
                | Self::InputBeyondEnvironment { .. }
                | Self::EntryMalformed { .. }
                | Self::NoVariables
                | Self::TextNotRead { .. }
                | Self::TextLinesSkipped { .. }
                | Self::DefaultEnvironmentShown
                | Self::ValueBoundaryGuessed
                | Self::ValueEscaped
                | Self::StoredEnvironmentUnused
                | Self::LinuxAccessUnknown
                | Self::BootDelayUnclear
                | Self::BootDelayMissing
                | Self::ImageCheckUnclear
                | Self::ExternalScript(_)
                | Self::ExternalBootConfiguration(_)
                | Self::EnvironmentImported
                | Self::BootCommandMissing
                | Self::KernelParameterNotJudged(_)
                | Self::KernelArgumentsNotSeen
                | Self::Unresolved(_)
                | Self::LimitReached(_)
        )
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrcMismatch => f.write_str("CRC does not fit, the loader ignores this copy"),
            Self::CopyBlank => f.write_str("copy is erased"),
            Self::NotVerified => {
                f.write_str("no tried size fits the CRC; damaged, or not an environment")
            }
            Self::OtherLayoutFits(fit) => write!(
                f,
                "CRC fits another layout: {} bytes, {}",
                fit.size,
                header_text(fit.redundant)
            ),
            Self::LayoutDetected(fit) => write!(
                f,
                "layout found by trying: {} bytes, {}",
                fit.size,
                header_text(fit.redundant)
            ),
            Self::BuiltInDefaultUsed => {
                f.write_str("the loader uses its compiled-in environment, not visible here")
            }
            Self::SelectionUndecided => {
                f.write_str("both copies are valid and the flags do not decide")
            }
            Self::SecondCopyMissing => {
                f.write_str("only one copy of a redundant environment given")
            }
            Self::CopiesDiffer => f.write_str("the two copies have different layouts"),
            Self::OtherCopyNotAudited => f.write_str("the other valid copy was not audited"),
            Self::InputBeyondEnvironment { bytes } => {
                write!(f, "{bytes} bytes behind the environment were not read")
            }
            Self::EndMarkerMissing => f.write_str("list of variables has no end marker"),
            Self::ResidualData { bytes } => {
                write!(f, "{bytes} bytes of old data behind the end marker")
            }
            Self::EntryMalformed { bytes } => write!(f, "entry of {bytes} bytes is not name=value"),
            Self::NameUnusual => f.write_str("unusual characters in the name"),
            Self::NameDuplicated => f.write_str("name occurs more than once"),
            Self::NoVariables => f.write_str("no variable found"),
            Self::TextNotRead { bytes } => {
                write!(f, "{bytes} bytes behind the end of the listing were not read")
            }
            Self::TextLinesSkipped { lines } => {
                write!(f, "{lines} lines before the first variable were not read")
            }
            Self::DefaultEnvironmentShown => {
                f.write_str("the text shows a default environment, not the stored one")
            }
            Self::ValueBoundaryGuessed => {
                f.write_str("value spans several lines, its end is a guess")
            }
            Self::ValueEscaped => {
                f.write_str("value has backslashes; U-Boot may use a different value")
            }
            Self::StoredEnvironmentUnused => {
                f.write_str("U-Boot does not use the stored environment")
            }
            Self::WritableFromLinux => {
                f.write_str("the running system can change the boot configuration")
            }
            Self::LinuxAccessUnknown => {
                f.write_str("not stated whether the running system can change the environment")
            }
            Self::WriteableListEnforced => {
                f.write_str("U-Boot loads only listed variables; some findings may not apply")
            }
            Self::AccessListStored => f.write_str("stored list overrides the compiled-in one"),
            Self::AutobootInterruptible { seconds } => {
                write!(f, "the console can stop the boot (bootdelay {seconds})")
            }
            Self::AutobootDisabled => f.write_str("the device stops at the prompt (bootdelay -1)"),
            Self::BootDelayUnclear => f.write_str("bootdelay has no documented meaning"),
            Self::BootDelayMissing => {
                f.write_str("bootdelay is not set, the compiled-in value counts")
            }
            Self::StopStringPlain => {
                f.write_str("the string that stops the boot is stored in plain text")
            }
            Self::StopStringHashed { salted: true } => {
                f.write_str("salted hash of the string that stops the boot is stored")
            }
            Self::StopStringHashed { salted: false } => {
                f.write_str("unsalted hash of the string that stops the boot is stored")
            }
            Self::ImageCheckOff => f.write_str("image checks are switched off"),
            Self::ImageCheckUnclear => f.write_str("setting for image checks is not known"),
            Self::AutostartEnabled => f.write_str("loaded images start by themselves"),
            Self::LegacyImagePossible { accepted } => f.write_str(match accepted {
                Some(true) => "bootm accepts legacy images, which cannot be signed",
                _ => "bootm may accept legacy images, which cannot be signed",
            }),
            Self::ImageWithoutConfiguration => {
                f.write_str("bootm names an image outside a FIT configuration")
            }
            Self::UnsignedFormat(command) => {
                write!(f, "{command} starts a format without a U-Boot signature")
            }
            Self::EfiBoot => {
                f.write_str("bootefi relies on UEFI Secure Boot, which is not visible here")
            }
            Self::StandardBootScan => f.write_str("bootflow starts what it finds on any device"),
            Self::MenuShown(command) => write!(f, "{command} shows a menu on the console"),
            Self::NetworkLoad(command) => write!(f, "{command} uses the network at boot"),
            Self::NetworkTarget => f.write_str("network is a boot target"),
            Self::UsbLoad(command) => write!(f, "{command} loads from USB"),
            Self::UsbTarget => f.write_str("USB is a boot target"),
            Self::SerialLoad(command) => write!(f, "{command} loads over the serial line"),
            Self::MmcLoad(command) => {
                write!(f, "{command} loads from MMC; check that it is not a removable card")
            }
            Self::DeviceMode(command) => {
                write!(f, "{command} opens storage or memory to a connected peer")
            }
            Self::ExternalScript(command) => {
                write!(f, "{command} runs a script that is not part of the environment")
            }
            Self::ExternalBootConfiguration(command) => {
                write!(f, "{command} takes kernel arguments from an outside file")
            }
            Self::EnvironmentImported => f.write_str("variables are imported from outside"),
            Self::EnvironmentSaved => f.write_str("a boot script stores the environment"),
            Self::BootCommandRewritten => f.write_str("a script changes boot commands"),
            Self::UserInput(command) => write!(f, "{command} asks for input on the console"),
            Self::BootCommandMissing => f.write_str("bootcmd is not set"),
            Self::NetworkUpdateFile => f.write_str("an update file for TFTP is configured"),
            Self::NetworkConsole => f.write_str("U-Boot console over the network"),
            Self::UsbKeyboard => f.write_str("U-Boot reads a USB keyboard"),
            Self::ConsoleSilent => f.write_str("silent console; input still works"),
            Self::NetworkSettings => f.write_str("network address stored"),
            Self::SecretStored { bytes } => write!(f, "looks like a secret of {bytes} bytes"),
            Self::SecretInKernelArguments => f.write_str("a kernel argument looks like a secret"),
            Self::InitShell(name) => write!(f, "{name}= starts a shell"),
            Self::InitReplaced(name) => write!(f, "{name}= names the first program"),
            Self::MaintenanceShell(name) => write!(f, "{name} starts a rescue mode or shell"),
            Self::RootWritable => {
                f.write_str("root file system is writable and no integrity check is visible")
            }
            Self::RootIntegrityNotSeen => {
                f.write_str("no integrity check of the root file system is visible")
            }
            Self::RootOnNetwork(name) => {
                write!(f, "{name}= takes the root file system from the network")
            }
            Self::ProtectionOff(name) => {
                write!(f, "{name} switches a kernel protection off or weakens it")
            }
            Self::KernelDebugger(name) => write!(f, "{name} enables kernel debugging"),
            Self::KernelSysRq(name) => write!(f, "{name} enables the SysRq key"),
            Self::KernelConsole(name) => write!(f, "{name} enables a kernel console"),
            Self::KernelVerbose(name) => write!(f, "{name} prints more kernel messages"),
            Self::KernelParameterNotJudged(name) => write!(f, "{name} is set and not judged"),
            Self::KernelArgumentsNotSeen => f.write_str("no kernel arguments seen"),
            Self::KernelConsoleDefault => {
                f.write_str("no kernel console named, so Linux chooses one by itself")
            }
            Self::KernelArgumentsLong => f.write_str("kernel arguments may be cut by the kernel"),
            Self::KernelQuoteOpen => {
                f.write_str("quote is not closed, the kernel takes the rest as one argument")
            }
            Self::Unresolved(reason) => write!(f, "not judged: {reason}"),
            Self::RunCycle => f.write_str("command chain runs itself again"),
            Self::LimitReached(limit) => write!(f, "limit reached: {limit}"),
        }
    }
}

const fn header_text(redundant: bool) -> &'static str {
    if redundant {
        "with flag byte"
    } else {
        "without flag byte"
    }
}

/// One finding. It never contains a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding<'a> {
    /// What was found.
    pub kind: FindingKind,
    /// Severity, which can depend on the [`crate::Context`].
    pub severity: Severity,
    /// The variable it was found in. For a command, the variable that holds the command.
    pub variable: Option<Name<'a>>,
    /// How the command is reached, for findings from boot commands.
    pub reach: Option<Reach>,
    /// The copy, if the input was a binary image.
    pub copy: Option<CopyIndex>,
}

impl fmt::Display for Finding<'_> {
    /// Prints code, severity, variable, text and reach on one line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UEA-{:03} {}: ", self.kind.number(), self.severity)?;
        match self.copy {
            Some(CopyIndex::First) => f.write_str("copy 1: ")?,
            Some(CopyIndex::Second) => f.write_str("copy 2: ")?,
            None => {}
        }
        if let Some(variable) = self.variable {
            write!(f, "{variable}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(reach) = self.reach {
            write!(f, " [{reach}]")?;
        }
        Ok(())
    }
}

/// At most [`MAX_FINDINGS`] findings.
///
/// Equal findings are kept once. If the list is full, a more severe finding replaces a less
/// severe one, and [`FindingList::dropped`] counts what is lost.
#[derive(Debug, Clone, Copy)]
pub struct FindingList<'a> {
    slots: [Option<Finding<'a>>; MAX_FINDINGS],
    len: usize,
    dropped: u32,
}

impl<'a> FindingList<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding<'a>) {
        if self.iter().any(|known| *known == finding) {
            return;
        }
        if let Some(slot) = self.slots.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
            return;
        }
        self.dropped = self.dropped.saturating_add(1);
        let weakest = self
            .slots
            .iter_mut()
            .flatten()
            .min_by_key(|known| known.severity);
        if let Some(weakest) = weakest {
            if weakest.severity < finding.severity {
                *weakest = finding;
            }
        }
    }

    /// The findings, in the order in which they were found. In a full list, a later finding can
    /// stand in the place of a less severe one.
    pub fn iter(&self) -> impl Iterator<Item = &Finding<'a>> {
        self.slots.iter().flatten()
    }

    /// Number of findings kept.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` without findings. That does not mean that the device is safe.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit. If this is not 0, the list is incomplete.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Highest severity in the list. A dropped finding is never more severe.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(|finding| finding.severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn finding(kind: FindingKind, severity: Severity) -> Finding<'static> {
        Finding {
            kind,
            severity,
            variable: None,
            reach: None,
            copy: None,
        }
    }

    fn numbered(bytes: usize, severity: Severity) -> Finding<'static> {
        finding(FindingKind::EntryMalformed { bytes }, severity)
    }

    #[test]
    fn equal_findings_are_kept_once() {
        let mut list = FindingList::new();
        assert!(list.is_empty());
        list.push(numbered(1, Severity::Low));
        list.push(numbered(1, Severity::Low));
        list.push(numbered(2, Severity::Low));
        assert_eq!(list.len(), 2);
        assert_eq!(list.dropped(), 0);
    }

    #[test]
    fn full_list_keeps_the_severe_ones() {
        let mut list = FindingList::new();
        for bytes in 0..MAX_FINDINGS {
            list.push(numbered(bytes, Severity::Low));
        }
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 0);

        list.push(numbered(1000, Severity::Info));
        assert_eq!(list.dropped(), 1);
        assert!(list.iter().all(|kept| kept.severity == Severity::Low));

        list.push(numbered(1001, Severity::High));
        assert_eq!(list.dropped(), 2);
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.highest_severity(), Some(Severity::High));
        assert_eq!(list.iter().count(), MAX_FINDINGS);
    }

    #[test]
    fn display_is_one_line() {
        let mut shown = finding(FindingKind::NetworkLoad("dhcp"), Severity::High);
        shown.reach = Some(Reach::Fallback);
        shown.copy = Some(CopyIndex::Second);
        assert_eq!(
            format!("{shown}"),
            "UEA-042 high: copy 2: dhcp uses the network at boot [fallback]"
        );
    }

    #[test]
    fn reach_and_severity_are_ordered() {
        assert!(Reach::Possible < Reach::Conditional);
        assert!(Reach::Conditional < Reach::Fallback);
        assert!(Reach::Fallback < Reach::Direct);
        assert!(Severity::Info < Severity::High);
    }

    #[test]
    fn unknown_findings_are_marked() {
        assert!(FindingKind::Unresolved(UnresolvedReason::UnknownCommand).is_unknown());
        assert!(FindingKind::NoVariables.is_unknown());
        assert!(FindingKind::Unresolved(UnresolvedReason::ValueUnclear).is_unknown());
        assert!(!FindingKind::ImageCheckOff.is_unknown());
    }

    #[test]
    fn newest_numbers() {
        assert_eq!(FindingKind::ValueEscaped.number(), 78);
        assert_eq!(FindingKind::KernelConsoleDefault.number(), 79);
        assert_eq!(FindingKind::KernelArgumentsLong.number(), 80);
        assert_eq!(FindingKind::KernelSysRq("x").number(), 81);
        assert_eq!(FindingKind::KernelQuoteOpen.number(), 82);
        // Unchanged since SysRq has a number of its own.
        assert_eq!(FindingKind::KernelDebugger("x").number(), 70);
    }
}
