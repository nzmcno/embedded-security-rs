//! The options that the audit looks at.
//!
//! Versions come from comparing the Kconfig files of neighbouring mainline releases, see
//! the specification. `EARLY` means that the option is already in 3.10, the oldest release that
//! was compared.

use crate::{Architecture, KernelVersion};

/// Type of an option in Kconfig.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueType {
    Bool,
    Tristate,
    Text,
    Integer,
    Hexadecimal,
}

/// Facts about an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Definition {
    /// Name without `CONFIG_`.
    pub(crate) name: &'static str,
    pub(crate) value_type: ValueType,
    /// First mainline release that has it on any architecture.
    since: KernelVersion,
    /// Last mainline release that has it, if it was removed.
    pub(crate) last: Option<KernelVersion>,
}

const EARLY: KernelVersion = KernelVersion::new(0, 0);

const fn v(major: u16, minor: u16) -> KernelVersion {
    KernelVersion::new(major, minor)
}

macro_rules! symbols {
    ($($symbol:ident $name:literal $value_type:ident $since:expr, $last:expr;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Symbol {
            $($symbol),*
        }

        /// Every option, in the order of the enum.
        pub(crate) const SYMBOLS: &[Symbol] = &[$(Symbol::$symbol),*];

        impl Symbol {
            pub(crate) const fn definition(self) -> Definition {
                match self {
                    $(Self::$symbol => Definition {
                        name: $name,
                        value_type: ValueType::$value_type,
                        since: $since,
                        last: $last,
                    }),*
                }
            }
        }
    };
}

symbols! {
    // Architectures.
    X86 "X86" Bool EARLY, None;
    Arm "ARM" Bool EARLY, None;
    Arm64 "ARM64" Bool EARLY, None;
    Riscv "RISCV" Bool EARLY, None;
    Mips "MIPS" Bool EARLY, None;
    // Options that others need.
    Mmu "MMU" Bool EARLY, None;
    Net "NET" Bool EARLY, None;
    ProcFs "PROC_FS" Bool EARLY, None;
    DebugKernel "DEBUG_KERNEL" Bool EARLY, None;
    Relocatable "RELOCATABLE" Bool EARLY, None;
    // Memory protections.
    StrictKernelRwx "STRICT_KERNEL_RWX" Bool v(4, 11), None;
    DebugRodata "DEBUG_RODATA" Bool EARLY, Some(v(4, 10));
    StrictModuleRwx "STRICT_MODULE_RWX" Bool v(4, 11), None;
    DebugSetModuleRonx "DEBUG_SET_MODULE_RONX" Bool EARLY, Some(v(4, 10));
    Stackprotector "STACKPROTECTOR" Bool v(4, 18), None;
    StackprotectorStrong "STACKPROTECTOR_STRONG" Bool v(4, 18), None;
    CcStackprotector "CC_STACKPROTECTOR" Bool EARLY, Some(v(4, 15));
    CcStackprotectorNone "CC_STACKPROTECTOR_NONE" Bool v(3, 14), Some(v(4, 17));
    CcStackprotectorRegular "CC_STACKPROTECTOR_REGULAR" Bool v(3, 14), Some(v(4, 17));
    CcStackprotectorStrong "CC_STACKPROTECTOR_STRONG" Bool v(3, 14), Some(v(4, 17));
    CcStackprotectorAuto "CC_STACKPROTECTOR_AUTO" Bool v(4, 16), Some(v(4, 17));
    HardenedUsercopy "HARDENED_USERCOPY" Bool v(4, 8), None;
    HardenedUsercopyDefaultOn "HARDENED_USERCOPY_DEFAULT_ON" Bool v(6, 15), None;
    FortifySource "FORTIFY_SOURCE" Bool v(4, 13), None;
    RandomizeBase "RANDOMIZE_BASE" Bool v(3, 14), None;
    VmapStack "VMAP_STACK" Bool v(4, 9), None;
    InitOnAlloc "INIT_ON_ALLOC_DEFAULT_ON" Bool v(5, 3), None;
    SlabFreelistRandom "SLAB_FREELIST_RANDOM" Bool v(4, 7), None;
    SlabFreelistHardened "SLAB_FREELIST_HARDENED" Bool v(4, 14), None;
    DefaultMmapMinAddr "DEFAULT_MMAP_MIN_ADDR" Integer EARLY, None;
    CompatBrk "COMPAT_BRK" Bool EARLY, None;
    // Mitigations of CPU faults, and user memory out of reach for the kernel.
    CpuMitigations "CPU_MITIGATIONS" Bool v(6, 9), None;
    SpeculationMitigations "SPECULATION_MITIGATIONS" Bool v(5, 19), Some(v(6, 8));
    MitigationPti "MITIGATION_PAGE_TABLE_ISOLATION" Bool v(6, 9), None;
    PageTableIsolation "PAGE_TABLE_ISOLATION" Bool v(4, 15), Some(v(6, 8));
    UnmapKernelAtEl0 "UNMAP_KERNEL_AT_EL0" Bool v(4, 16), None;
    Arm64SwTtbr0Pan "ARM64_SW_TTBR0_PAN" Bool v(4, 10), None;
    ArmPan "ARM_PAN" Bool v(6, 10), None;
    CpuSwDomainPan "CPU_SW_DOMAIN_PAN" Bool v(4, 3), None;
    // Restrictions for programs.
    Seccomp "SECCOMP" Bool EARLY, None;
    SeccompFilter "SECCOMP_FILTER" Bool EARLY, None;
    BpfSyscall "BPF_SYSCALL" Bool v(3, 18), None;
    BpfUnprivDefaultOff "BPF_UNPRIV_DEFAULT_OFF" Bool v(5, 13), None;
    Security "SECURITY" Bool EARLY, None;
    SecurityYama "SECURITY_YAMA" Bool EARLY, None;
    SecurityDmesgRestrict "SECURITY_DMESG_RESTRICT" Bool EARLY, None;
    SecuritySelinux "SECURITY_SELINUX" Bool EARLY, None;
    SelinuxBootparam "SECURITY_SELINUX_BOOTPARAM" Bool EARLY, None;
    SelinuxDevelop "SECURITY_SELINUX_DEVELOP" Bool EARLY, None;
    SelinuxDisable "SECURITY_SELINUX_DISABLE" Bool EARLY, Some(v(6, 3));
    LockdownLsm "SECURITY_LOCKDOWN_LSM" Bool v(5, 4), None;
    LockdownEarly "SECURITY_LOCKDOWN_LSM_EARLY" Bool v(5, 4), None;
    LockdownNone "LOCK_DOWN_KERNEL_FORCE_NONE" Bool v(5, 4), None;
    LockdownIntegrity "LOCK_DOWN_KERNEL_FORCE_INTEGRITY" Bool v(5, 4), None;
    LockdownConfidentiality "LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY" Bool v(5, 4), None;
    // Modules.
    Modules "MODULES" Bool EARLY, None;
    ModuleSig "MODULE_SIG" Bool v(3, 7), None;
    ModuleSigForce "MODULE_SIG_FORCE" Bool v(3, 7), None;
    ModuleSigHash "MODULE_SIG_HASH" Text v(3, 7), None;
    ModuleForceLoad "MODULE_FORCE_LOAD" Bool EARLY, None;
    // Raw access to memory, ports and registers.
    Devmem "DEVMEM" Bool v(4, 0), None;
    StrictDevmem "STRICT_DEVMEM" Bool EARLY, None;
    IoStrictDevmem "IO_STRICT_DEVMEM" Bool v(4, 5), None;
    Devkmem "DEVKMEM" Bool EARLY, Some(v(5, 12));
    Devport "DEVPORT" Bool EARLY, None;
    ProcKcore "PROC_KCORE" Bool EARLY, None;
    X86Msr "X86_MSR" Tristate EARLY, None;
    // Replacing the running kernel.
    Kexec "KEXEC" Bool EARLY, None;
    KexecFile "KEXEC_FILE" Bool v(3, 17), None;
    KexecSig "KEXEC_SIG" Bool v(5, 4), None;
    KexecSigForce "KEXEC_SIG_FORCE" Bool v(5, 4), None;
    KexecVerifySig "KEXEC_VERIFY_SIG" Bool v(3, 17), Some(v(5, 3));
    Hibernation "HIBERNATION" Bool EARLY, None;
    // Debug interfaces.
    Kgdb "KGDB" Bool EARLY, None;
    KgdbSerialConsole "KGDB_SERIAL_CONSOLE" Tristate EARLY, None;
    DebugFs "DEBUG_FS" Bool EARLY, None;
    DebugFsAllowAll "DEBUG_FS_ALLOW_ALL" Bool v(5, 9), None;
    DebugFsDisallowMount "DEBUG_FS_DISALLOW_MOUNT" Bool v(5, 9), Some(v(6, 18));
    DebugFsAllowNone "DEBUG_FS_ALLOW_NONE" Bool v(5, 9), None;
    MagicSysrq "MAGIC_SYSRQ" Bool EARLY, None;
    MagicSysrqDefault "MAGIC_SYSRQ_DEFAULT_ENABLE" Hexadecimal v(3, 13), None;
    Kprobes "KPROBES" Bool EARLY, None;
    Lkdtm "LKDTM" Tristate EARLY, None;
    // Terminals.
    LdiscAutoload "LDISC_AUTOLOAD" Bool v(5, 1), None;
    LegacyTiocsti "LEGACY_TIOCSTI" Bool v(6, 2), None;
    // Command line.
    Cmdline "CMDLINE" Text EARLY, None;
    CmdlineBool "CMDLINE_BOOL" Bool EARLY, None;
    CmdlineForce "CMDLINE_FORCE" Bool EARLY, None;
    CmdlineOverride "CMDLINE_OVERRIDE" Bool EARLY, None;
    CmdlineExtend "CMDLINE_EXTEND" Bool EARLY, None;
    CmdlineFromBootloader "CMDLINE_FROM_BOOTLOADER" Bool EARLY, None;
    CmdlineFallback "CMDLINE_FALLBACK" Bool v(5, 0), None;
}

/// Number of options.
pub(crate) const COUNT: usize = SYMBOLS.len();

/// Options that say which architecture it is.
pub(crate) const ARCHITECTURES: [(Symbol, Architecture); 5] = [
    (Symbol::X86, Architecture::X86),
    (Symbol::Arm, Architecture::Arm),
    (Symbol::Arm64, Architecture::Arm64),
    (Symbol::Riscv, Architecture::Riscv),
    (Symbol::Mips, Architecture::Mips),
];

impl Symbol {
    /// Finds an option by its name without `CONFIG_`.
    pub(crate) fn find(name: &[u8]) -> Option<Self> {
        SYMBOLS
            .iter()
            .copied()
            .find(|symbol| symbol.definition().name.as_bytes() == name)
    }

    /// First mainline release that has the option on an architecture. `None` means that no
    /// release from 3.10 to 7.4 has it there. If the architecture is unknown or not covered, the
    /// first release for any architecture.
    pub(crate) fn since(self, architecture: Option<Architecture>) -> Option<KernelVersion> {
        let first = Some(self.definition().since);
        let column = match architecture {
            Some(Architecture::X86) => 0,
            Some(Architecture::Arm) => 1,
            Some(Architecture::Arm64) => 2,
            Some(Architecture::Riscv) => 3,
            Some(Architecture::Mips) => 4,
            Some(Architecture::Other) | None => return first,
        };
        match self.starts() {
            Some(starts) => starts.get(column).copied().flatten(),
            None => first,
        }
    }

    /// First releases on x86, ARM, arm64, RISC-V and MIPS. `None` if they do not differ.
    const fn starts(self) -> Option<[Option<KernelVersion>; 5]> {
        const NO: Option<KernelVersion> = None;
        const OLD: Option<KernelVersion> = Some(EARLY);
        const fn at(major: u16, minor: u16) -> Option<KernelVersion> {
            Some(v(major, minor))
        }

        Some(match self {
            Self::Relocatable => [OLD, NO, at(4, 6), at(6, 4), at(4, 7)],
            Self::StrictKernelRwx => [at(4, 11), at(4, 11), at(4, 11), at(5, 7), NO],
            Self::DebugRodata => [OLD, at(3, 19), at(4, 0), NO, NO],
            Self::StrictModuleRwx => [at(4, 11), at(4, 11), at(4, 11), at(5, 13), NO],
            Self::DebugSetModuleRonx => [OLD, at(3, 14), at(3, 18), NO, NO],
            Self::Stackprotector | Self::StackprotectorStrong => {
                [at(4, 18), at(4, 18), at(4, 18), at(5, 9), at(4, 18)]
            }
            Self::CcStackprotector => [OLD, OLD, at(3, 17), NO, at(3, 11)],
            Self::CcStackprotectorNone
            | Self::CcStackprotectorRegular
            | Self::CcStackprotectorStrong => [at(3, 14), at(3, 14), at(3, 17), NO, at(3, 14)],
            Self::CcStackprotectorAuto => [at(4, 16), at(4, 16), at(4, 16), NO, at(4, 16)],
            // RISC-V itself came with 4.15.
            Self::HardenedUsercopy => [at(4, 8), at(4, 8), at(4, 8), at(4, 15), at(4, 9)],
            Self::FortifySource => [at(4, 13), at(4, 17), at(4, 13), at(5, 13), at(5, 5)],
            Self::RandomizeBase => [at(3, 14), NO, at(4, 6), at(6, 6), at(4, 7)],
            Self::VmapStack => [at(4, 9), at(5, 18), at(4, 14), at(5, 14), NO],
            Self::SpeculationMitigations => [at(5, 19), NO, NO, NO, NO],
            Self::MitigationPti => [at(6, 9), NO, NO, NO, NO],
            Self::PageTableIsolation => [at(4, 15), NO, NO, NO, NO],
            Self::UnmapKernelAtEl0 => [NO, NO, at(4, 16), NO, NO],
            Self::Arm64SwTtbr0Pan => [NO, NO, at(4, 10), NO, NO],
            Self::ArmPan => [NO, at(6, 10), NO, NO, NO],
            Self::CpuSwDomainPan => [NO, at(4, 3), NO, NO, NO],
            Self::Seccomp => [OLD, OLD, at(3, 19), at(5, 5), OLD],
            Self::SeccompFilter => [OLD, OLD, at(3, 19), at(5, 5), at(3, 15)],
            Self::StrictDevmem => [OLD, OLD, at(3, 15), at(5, 11), NO],
            Self::IoStrictDevmem => [at(4, 5), at(4, 5), at(4, 5), at(5, 11), NO],
            // The prompt is hidden on 32-bit ARM and there is no default.
            Self::ProcKcore => [OLD, NO, OLD, OLD, OLD],
            Self::X86Msr => [OLD, NO, NO, NO, NO],
            Self::Kexec => [OLD, OLD, at(4, 8), at(5, 13), OLD],
            Self::KexecFile => [at(3, 17), NO, at(5, 0), at(5, 19), NO],
            Self::KexecSig => [at(5, 4), NO, at(5, 4), NO, NO],
            Self::KexecSigForce => [at(5, 4), NO, NO, NO, NO],
            Self::KexecVerifySig => [at(3, 17), NO, at(5, 0), NO, NO],
            Self::Hibernation => [OLD, at(3, 16), at(4, 7), at(6, 4), OLD],
            Self::Kgdb | Self::KgdbSerialConsole => [OLD, OLD, at(3, 15), at(5, 8), OLD],
            Self::Kprobes => [OLD, OLD, at(4, 8), at(5, 12), OLD],
            Self::CmdlineBool | Self::CmdlineOverride => [OLD, NO, NO, at(4, 15), OLD],
            Self::CmdlineForce => [NO, OLD, OLD, at(4, 17), NO],
            Self::CmdlineExtend => [NO, OLD, at(5, 11), at(5, 0), NO],
            Self::CmdlineFromBootloader => [NO, OLD, at(5, 11), NO, NO],
            Self::CmdlineFallback => [NO, NO, NO, at(5, 0), NO],
            _ => return None,
        })
    }

    /// Options without which this one does not exist. Not complete.
    pub(crate) const fn needs(self) -> &'static [Self] {
        match self {
            Self::StrictKernelRwx
            | Self::DebugRodata
            | Self::VmapStack
            | Self::ArmPan
            | Self::DefaultMmapMinAddr => &[Self::Mmu],
            Self::CpuSwDomainPan => &[Self::ArmPan, Self::Mmu],
            Self::StrictModuleRwx | Self::DebugSetModuleRonx => &[Self::Modules, Self::Mmu],
            Self::StackprotectorStrong => &[Self::Stackprotector],
            Self::HardenedUsercopyDefaultOn => &[Self::HardenedUsercopy],
            Self::RandomizeBase => &[Self::Mmu, Self::Relocatable],
            Self::MitigationPti => &[Self::CpuMitigations],
            Self::PageTableIsolation => &[Self::SpeculationMitigations],
            Self::SeccompFilter => &[Self::Seccomp, Self::Net],
            Self::BpfUnprivDefaultOff => &[Self::BpfSyscall],
            Self::SecurityYama | Self::SecuritySelinux | Self::LockdownLsm => &[Self::Security],
            Self::SelinuxBootparam | Self::SelinuxDevelop | Self::SelinuxDisable => {
                &[Self::SecuritySelinux, Self::Security]
            }
            Self::LockdownEarly
            | Self::LockdownNone
            | Self::LockdownIntegrity
            | Self::LockdownConfidentiality => &[Self::LockdownLsm, Self::Security],
            Self::ModuleSig | Self::ModuleForceLoad => &[Self::Modules],
            Self::ModuleSigForce | Self::ModuleSigHash => &[Self::ModuleSig, Self::Modules],
            Self::StrictDevmem => &[Self::Devmem, Self::Mmu],
            Self::IoStrictDevmem => &[Self::StrictDevmem, Self::Devmem, Self::Mmu],
            Self::ProcKcore => &[Self::ProcFs, Self::Mmu],
            Self::KexecSig | Self::KexecVerifySig => &[Self::KexecFile],
            Self::KexecSigForce => &[Self::KexecSig, Self::KexecFile],
            Self::Kgdb => &[Self::DebugKernel],
            Self::KgdbSerialConsole => &[Self::Kgdb, Self::DebugKernel],
            Self::DebugFsAllowAll
            | Self::DebugFsDisallowMount
            | Self::DebugFsAllowNone
            | Self::Lkdtm => &[Self::DebugFs],
            Self::MagicSysrqDefault => &[Self::MagicSysrq],
            Self::Cmdline | Self::CmdlineOverride => &[Self::CmdlineBool],
            _ => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn position_in_the_list_is_the_number_of_the_option() {
        for (index, symbol) in SYMBOLS.iter().enumerate() {
            assert_eq!(*symbol as usize, index);
        }
    }

    #[test]
    fn names_are_unique_and_found() {
        for symbol in SYMBOLS {
            let name = symbol.definition().name;
            assert_eq!(Symbol::find(name.as_bytes()), Some(*symbol));
            assert!(!name.starts_with("CONFIG_"));
        }
        assert_eq!(Symbol::find(b"CONFIG_DEVMEM"), None);
        assert_eq!(Symbol::find(b"devmem"), None);
        assert_eq!(Symbol::find(b""), None);
    }

    #[test]
    fn versions_are_in_order() {
        for symbol in SYMBOLS {
            let definition = symbol.definition();
            if let Some(last) = definition.last {
                assert!(definition.since <= last, "{}", definition.name);
            }
        }
    }

    #[test]
    fn architectures() {
        let since = |symbol: Symbol, architecture| symbol.since(Some(architecture));
        assert_eq!(since(Symbol::RandomizeBase, Architecture::Arm), None);
        assert_eq!(since(Symbol::RandomizeBase, Architecture::Riscv), Some(v(6, 6)));
        assert_eq!(since(Symbol::StrictDevmem, Architecture::Mips), None);
        assert_eq!(since(Symbol::StrictDevmem, Architecture::Other), Some(EARLY));
        assert_eq!(since(Symbol::X86Msr, Architecture::Arm64), None);
        assert_eq!(Symbol::X86Msr.since(None), Some(EARLY));
        assert_eq!(since(Symbol::StrictDevmem, Architecture::Riscv), Some(v(5, 11)));
        assert_eq!(since(Symbol::KexecFile, Architecture::Arm64), Some(v(5, 0)));
        assert_eq!(since(Symbol::CpuMitigations, Architecture::Arm64), Some(v(6, 9)));
    }

    #[test]
    fn first_release_is_the_earliest_of_all_architectures() {
        for symbol in SYMBOLS {
            if let Some(starts) = symbol.starts() {
                let earliest = starts.iter().flatten().min().copied();
                assert_eq!(earliest, Some(symbol.definition().since), "{symbol:?}");
            }
        }
    }
}
