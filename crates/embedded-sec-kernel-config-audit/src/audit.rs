//! Judges the options.

use crate::arguments::judge_arguments;
use crate::scan::{hexadecimal_digits, Raw, Scan, Slot, MAX_FILE_LEN};
use crate::symbol::{Symbol, ARCHITECTURES, SYMBOLS};
use crate::{
    Architecture, CommandLineUse, Context, DeviceStage, Facts, FileKind, Finding, FindingKind,
    IncompleteReason, KernelVersion, MemoryAccess, MissingReason, OptionReport, OptionState, Report,
    Severity,
};

/// SysRq functions that show memory (0x8) or end processes (0x40).
const SYSRQ_STRONG: u32 = 0x48;
/// Sync, read-only remount and reboot.
const SYSRQ_HARMLESS: u32 = 0xb0;
/// All documented bits. Larger values have no documented meaning.
const SYSRQ_LAST: u32 = 0x1ff;
/// Options without a dependency, from the beginning, the middle and the end of the file. The build
/// always writes a line for them.
const ALWAYS_WRITTEN: [Symbol; 3] = [Symbol::Modules, Symbol::Net, Symbol::DebugKernel];
/// Default of `DEFAULT_MMAP_MIN_ADDR`.
const LOW_ADDRESSES: u32 = 4096;

/// Audits the text of a `.config` and keeps up to `N` findings.
///
/// The text is only read and never returned. See the crate documentation for what a
/// missing option means.
#[must_use]
pub fn audit_config<const N: usize>(text: &[u8], context: &Context) -> Report<N> {
    let mut report = Report::new();
    let facts = visit_findings(text, context, |finding| report.push(finding));
    report.set_facts(facts);
    report
}

/// Audits the text of a `.config` and calls `sink` for every finding.
///
/// Findings about the whole text come first.
pub fn visit_findings(text: &[u8], context: &Context, sink: impl FnMut(Finding)) -> Facts {
    let mut audit = Audit {
        stage: context.stage,
        lockdown: false,
        no_mmu: false,
        sink,
    };
    if text.len() > MAX_FILE_LEN {
        audit.about_text(Severity::High, FindingKind::TooLarge);
        return Facts::default();
    }
    let scan = Scan::new(text);
    if scan.other_project {
        audit.about_text(Severity::High, FindingKind::OtherProject);
        return Facts::default();
    }
    let facts = facts(&scan, context, |severity, kind| {
        audit.about_text(severity, kind);
    });
    audit.run(&View { scan: &scan, facts });
    facts
}

/// Calls `sink` for every option that the audit knows, with its state.
///
/// Nothing is reported for a text that is too large or belongs to another project. The
/// `file_kind` of the result is `None` then.
pub fn visit_options(
    text: &[u8],
    context: &Context,
    mut sink: impl FnMut(OptionReport),
) -> Facts {
    if text.len() > MAX_FILE_LEN {
        return Facts::default();
    }
    let scan = Scan::new(text);
    if scan.other_project {
        return Facts::default();
    }
    let facts = facts(&scan, context, |_, _| {});
    let view = View { scan: &scan, facts };
    for &symbol in SYMBOLS {
        let slot = scan.slot(symbol);
        let (state, line) = match (slot.value, slot.invalid) {
            (Some(value), _) => {
                let state = match value {
                    Raw::NotSet => OptionState::NotSet,
                    Raw::No => OptionState::No,
                    Raw::Module => OptionState::Module,
                    Raw::Yes => OptionState::BuiltIn,
                    Raw::Text(_) => OptionState::Value,
                };
                (state, Some(slot.line))
            }
            (None, Some(line)) => (OptionState::Invalid, Some(line)),
            (None, None) => (OptionState::Missing(view.missing_reason(symbol)), None),
        };
        sink(OptionReport {
            name: symbol.definition().name,
            state,
            line,
        });
    }
    facts
}

/// Finds out version, architecture and kind of the text.
fn facts(
    scan: &Scan<'_>,
    context: &Context,
    mut report: impl FnMut(Severity, FindingKind),
) -> Facts {
    let version_conflict = scan.versions_differ
        || matches!((scan.version, context.version), (Some(one), Some(other)) if one != other);
    let version = if version_conflict {
        report(Severity::Medium, FindingKind::VersionConflict);
        None
    } else {
        let version = scan.version.or(context.version);
        if version.is_none() {
            report(Severity::Low, FindingKind::VersionUnknown);
        }
        version
    };

    let mut architecture: Option<Architecture> = None;
    let mut architecture_conflict = scan.architectures_differ;
    let from_options = ARCHITECTURES
        .iter()
        .filter(|(symbol, _)| matches!(scan.slot(*symbol).value, Some(Raw::Yes)))
        .map(|&(_, architecture)| architecture);
    for named in scan
        .architecture
        .into_iter()
        .chain(context.architecture)
        .chain(from_options)
    {
        architecture_conflict |= architecture.is_some_and(|before| before != named);
        architecture = Some(named);
    }
    if architecture_conflict {
        report(Severity::Medium, FindingKind::ArchitectureConflict);
        architecture = None;
    } else {
        match architecture {
            None => report(Severity::Low, FindingKind::ArchitectureUnknown),
            Some(Architecture::Other) => {
                report(Severity::Low, FindingKind::ArchitectureNotCovered);
            }
            Some(_) => {}
        }
    }

    let incomplete = if context.file_kind == Some(FileKind::Fragment) {
        Some(IncompleteReason::Stated)
    } else if !scan.linux_heading && context.file_kind.is_none() {
        Some(IncompleteReason::NoHeading)
    } else if !scan.has_end(version) {
        Some(IncompleteReason::EndMissing)
    } else if !scan.has_not_set {
        Some(IncompleteReason::CommentsRemoved)
    } else if lacks_a_written_option(scan, architecture) {
        Some(IncompleteReason::OptionsMissing)
    } else {
        None
    };
    if let Some(reason) = incomplete {
        let severity = if reason == IncompleteReason::Stated {
            Severity::Info
        } else {
            Severity::Medium
        };
        report(severity, FindingKind::NotComplete(reason));
    }
    Facts {
        version,
        architecture,
        file_kind: Some(if incomplete.is_some() {
            FileKind::Fragment
        } else {
            FileKind::Complete
        }),
    }
}

/// Whether an option has no line although the build writes one in every configuration. The option
/// that names the architecture is one of them.
fn lacks_a_written_option(scan: &Scan<'_>, architecture: Option<Architecture>) -> bool {
    let own_name = ARCHITECTURES
        .iter()
        .filter(|&&(_, known)| Some(known) == architecture)
        .map(|&(symbol, _)| symbol);
    ALWAYS_WRITTEN.into_iter().chain(own_name).any(|symbol| {
        let slot = scan.slot(symbol);
        slot.value.is_none() && slot.invalid.is_none()
    })
}

/// State of a switch, as far as it matters for a judgement.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    On { module: bool },
    Off,
    /// Has its own finding.
    Invalid,
    Missing(MissingReason),
}

impl Switch {
    const fn is_on(self) -> bool {
        matches!(self, Self::On { .. })
    }

    /// Whether the text shows that the option is not active.
    const fn is_surely_off(self) -> bool {
        match self {
            Self::On { .. } | Self::Invalid => false,
            Self::Off => true,
            Self::Missing(reason) => !is_open(reason),
        }
    }
}

/// Whether the option could be active although it is missing.
const fn is_open(reason: MissingReason) -> bool {
    matches!(reason, MissingReason::Fragment | MissingReason::Unexplained)
}

/// The text together with what is known about it.
struct View<'s, 't> {
    scan: &'s Scan<'t>,
    facts: Facts,
}

impl<'t> View<'_, 't> {
    /// The lines about an option. Empty for an option that this version no longer has.
    fn slot(&self, symbol: Symbol) -> Option<Slot<'t>> {
        (!self.is_stale(symbol)).then(|| self.scan.slot(symbol))
    }

    fn is_stale(&self, symbol: Symbol) -> bool {
        match (symbol.definition().last, self.facts.version) {
            (Some(last), Some(version)) => version > last,
            _ => false,
        }
    }

    fn switch(&self, symbol: Symbol) -> Switch {
        let Some(slot) = self.slot(symbol) else {
            return Switch::Missing(MissingReason::NoLongerInVersion);
        };
        match (slot.value, slot.invalid) {
            (Some(Raw::Yes | Raw::Text(_)), _) => Switch::On { module: false },
            (Some(Raw::Module), _) => Switch::On { module: true },
            (Some(Raw::No | Raw::NotSet), _) => Switch::Off,
            (None, Some(_)) => Switch::Invalid,
            (None, None) => Switch::Missing(self.missing_reason(symbol)),
        }
    }

    fn is_on(&self, symbol: Symbol) -> bool {
        self.switch(symbol).is_on()
    }

    fn any_on(&self, symbols: &[Symbol]) -> bool {
        symbols.iter().any(|&symbol| self.is_on(symbol))
    }

    /// Value of a text or number.
    fn text(&self, symbol: Symbol) -> Option<&'t [u8]> {
        match self.slot(symbol)?.value {
            Some(Raw::Text(text)) => Some(text),
            _ => None,
        }
    }

    /// Line that decides about the option.
    fn line(&self, symbol: Symbol) -> Option<u32> {
        let slot = self.slot(symbol)?;
        slot.value.map(|_| slot.line).or(slot.invalid)
    }

    fn missing_reason(&self, symbol: Symbol) -> MissingReason {
        let Facts {
            version,
            architecture,
            file_kind,
        } = self.facts;
        let needs_relocatable = match architecture {
            Some(Architecture::X86 | Architecture::Mips) => true,
            Some(Architecture::Riscv) => {
                version.is_some_and(|version| version >= KernelVersion::new(7, 2))
            }
            _ => false,
        };
        let off = symbol.needs().iter().find(|&&needed| {
            // Where it is no dependency, RANDOMIZE_BASE switches RELOCATABLE on itself.
            (needed != Symbol::Relocatable || needs_relocatable)
                && !self.is_stale(needed)
                && matches!(self.scan.slot(needed).value, Some(Raw::No | Raw::NotSet))
        });
        if let Some(needed) = off {
            return MissingReason::DependencyOff(needed.definition().name);
        }
        let Some(since) = symbol.since(architecture) else {
            return MissingReason::NotOnArchitecture;
        };
        if version.is_some_and(|version| version < since) {
            return MissingReason::NotYetInVersion;
        }
        if self.is_stale(symbol) {
            return MissingReason::NoLongerInVersion;
        }
        if file_kind == Some(FileKind::Complete) {
            MissingReason::Unexplained
        } else {
            MissingReason::Fragment
        }
    }

    /// Severity of a protection that is missing without a visible reason, if it is `severity`
    /// when off. The build writes every option that can be chosen, so the protection is not active.
    /// One step is taken off only if version or architecture is not known, because the option can
    /// have another name then.
    fn unexplained(&self, severity: Severity) -> Severity {
        let is_known = self.facts.version.is_some()
            && !matches!(self.facts.architecture, None | Some(Architecture::Other));
        match severity {
            _ if is_known => severity,
            Severity::High => Severity::Medium,
            Severity::Medium => Severity::Low,
            Severity::Low | Severity::Info => Severity::Info,
        }
    }
}

/// A protection that should be on.
struct Protection {
    /// Its names, the newest first.
    names: &'static [Symbol],
    severity: Severity,
    /// It matters only if this option is not surely off.
    only_with: Option<Symbol>,
    /// Kernels without the option behave as if it were on.
    on_before: bool,
}

const fn protection(names: &'static [Symbol], severity: Severity) -> Protection {
    Protection {
        names,
        severity,
        only_with: None,
        on_before: false,
    }
}

const PROTECTIONS: &[Protection] = &[
    protection(&[Symbol::StrictKernelRwx, Symbol::DebugRodata], Severity::High),
    Protection {
        only_with: Some(Symbol::Modules),
        ..protection(
            &[Symbol::StrictModuleRwx, Symbol::DebugSetModuleRonx],
            Severity::High,
        )
    },
    protection(&[Symbol::HardenedUsercopy], Severity::Medium),
    Protection {
        only_with: Some(Symbol::HardenedUsercopy),
        on_before: true,
        ..protection(&[Symbol::HardenedUsercopyDefaultOn], Severity::Medium)
    },
    protection(&[Symbol::FortifySource], Severity::Medium),
    protection(&[Symbol::RandomizeBase], Severity::Medium),
    protection(&[Symbol::VmapStack], Severity::Low),
    protection(&[Symbol::InitOnAlloc], Severity::Low),
    protection(&[Symbol::SlabFreelistRandom], Severity::Low),
    protection(&[Symbol::SlabFreelistHardened], Severity::Low),
    protection(&[Symbol::Seccomp], Severity::Medium),
    Protection {
        only_with: Some(Symbol::Seccomp),
        ..protection(&[Symbol::SeccompFilter], Severity::Medium)
    },
    Protection {
        only_with: Some(Symbol::BpfSyscall),
        ..protection(&[Symbol::BpfUnprivDefaultOff], Severity::Medium)
    },
    protection(&[Symbol::Security], Severity::Low),
    Protection {
        only_with: Some(Symbol::Security),
        ..protection(&[Symbol::SecurityYama], Severity::Low)
    },
    protection(&[Symbol::SecurityDmesgRestrict], Severity::Low),
    Protection {
        only_with: Some(Symbol::Modules),
        ..protection(&[Symbol::ModuleSig], Severity::High)
    },
];

/// Protections against faults that only some architectures have. Quiet on others.
const ARCHITECTURE_PROTECTIONS: &[Protection] = &[
    Protection {
        on_before: true,
        ..protection(
            &[Symbol::CpuMitigations, Symbol::SpeculationMitigations],
            Severity::Medium,
        )
    },
    protection(
        &[Symbol::MitigationPti, Symbol::PageTableIsolation],
        Severity::Medium,
    ),
    protection(&[Symbol::UnmapKernelAtEl0], Severity::Medium),
    protection(&[Symbol::Arm64SwTtbr0Pan], Severity::Low),
    protection(&[Symbol::ArmPan, Symbol::CpuSwDomainPan], Severity::Low),
];

/// An option that should be off.
struct Risk {
    symbol: Symbol,
    severity: Severity,
    /// It matters only if this option is not surely off.
    only_with: Option<Symbol>,
    /// Kernels without the option behave as if it were on.
    on_before: bool,
    /// Lockdown stops it.
    lockdown: bool,
    /// Expected during development.
    debug: bool,
}

const fn risk(symbol: Symbol, severity: Severity) -> Risk {
    Risk {
        symbol,
        severity,
        only_with: None,
        on_before: false,
        lockdown: false,
        debug: false,
    }
}

const fn selinux_risk(symbol: Symbol) -> Risk {
    Risk {
        only_with: Some(Symbol::SecuritySelinux),
        ..risk(symbol, Severity::Low)
    }
}

const fn locked_risk(symbol: Symbol, severity: Severity) -> Risk {
    Risk {
        lockdown: true,
        ..risk(symbol, severity)
    }
}

const RISKS: &[Risk] = &[
    locked_risk(Symbol::Devkmem, Severity::High),
    locked_risk(Symbol::Devport, Severity::Medium),
    risk(Symbol::ProcKcore, Severity::Medium),
    locked_risk(Symbol::X86Msr, Severity::Medium),
    locked_risk(Symbol::Hibernation, Severity::Low),
    risk(Symbol::CompatBrk, Severity::Low),
    Risk {
        only_with: Some(Symbol::Modules),
        ..risk(Symbol::ModuleForceLoad, Severity::Low)
    },
    selinux_risk(Symbol::SelinuxBootparam),
    selinux_risk(Symbol::SelinuxDevelop),
    selinux_risk(Symbol::SelinuxDisable),
    Risk {
        on_before: true,
        ..risk(Symbol::LdiscAutoload, Severity::Low)
    },
    Risk {
        on_before: true,
        ..risk(Symbol::LegacyTiocsti, Severity::Low)
    },
    Risk {
        debug: true,
        ..risk(Symbol::Lkdtm, Severity::Medium)
    },
    risk(Symbol::Kprobes, Severity::Info),
];

struct Audit<F: FnMut(Finding)> {
    stage: DeviceStage,
    /// Lockdown is always active.
    lockdown: bool,
    no_mmu: bool,
    sink: F,
}

impl<F: FnMut(Finding)> Audit<F> {
    fn about_text(&mut self, severity: Severity, kind: FindingKind) {
        (self.sink)(Finding {
            severity,
            kind,
            option: None,
            line: None,
        });
    }

    fn report(&mut self, severity: Severity, kind: FindingKind, symbol: Symbol, line: Option<u32>) {
        (self.sink)(Finding {
            severity,
            kind,
            option: Some(symbol.definition().name),
            line,
        });
    }

    /// Severity of a finding about something that lockdown stops.
    fn unless_locked(&self, severity: Severity) -> Severity {
        if self.lockdown {
            severity.min(Severity::Low)
        } else {
            severity
        }
    }

    /// Severity of a finding about a debug interface.
    fn unless_development(&self, severity: Severity) -> Severity {
        if self.stage == DeviceStage::Development {
            Severity::Info
        } else {
            severity
        }
    }

    fn run(&mut self, view: &View<'_, '_>) {
        self.lines(view);
        self.lockdown(view);
        self.no_mmu = view.switch(Symbol::Mmu) == Switch::Off;
        if self.no_mmu {
            let line = view.line(Symbol::Mmu);
            self.report(Severity::Medium, FindingKind::NoMmu, Symbol::Mmu, line);
        }
        self.stack_protector(view);
        for protection in PROTECTIONS {
            self.protection(view, protection, false);
        }
        for protection in ARCHITECTURE_PROTECTIONS {
            self.protection(view, protection, true);
        }
        self.lowest_address(view);
        self.module_signatures(view);
        self.memory_device(view);
        for risk in RISKS {
            self.risk(view, risk);
        }
        self.kexec(view);
        self.debugger(view);
        self.debug_filesystem(view);
        self.sysrq(view);
        self.command_line(view);
    }

    /// Findings about single lines.
    fn lines(&mut self, view: &View<'_, '_>) {
        if let Some(lines) = view.scan.unexpected {
            (self.sink)(Finding {
                severity: Severity::Low,
                kind: FindingKind::UnexpectedLines { count: lines.count },
                option: None,
                line: Some(lines.first),
            });
        }
        if let Some(line) = view.scan.nul {
            (self.sink)(Finding {
                severity: Severity::Low,
                kind: FindingKind::NulByte,
                option: None,
                line: Some(line),
            });
        }
        for &symbol in SYMBOLS {
            let slot = view.scan.slot(symbol);
            let line = slot.value.map(|_| slot.line).or(slot.invalid);
            if view.is_stale(symbol) {
                if line.is_some() {
                    self.report(Severity::Low, FindingKind::StaleName, symbol, line);
                }
                continue;
            }
            if let Some(line) = slot.invalid {
                let kind = FindingKind::ValueInvalid;
                self.report(Severity::Medium, kind, symbol, Some(line));
            }
            if let Some(duplicate) = slot.duplicate {
                let severity = if duplicate.conflicting {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let kind = FindingKind::Duplicate {
                    conflicting: duplicate.conflicting,
                };
                self.report(severity, kind, symbol, Some(duplicate.line));
            }
        }
    }

    fn lockdown(&mut self, view: &View<'_, '_>) {
        let forced = [Symbol::LockdownIntegrity, Symbol::LockdownConfidentiality]
            .into_iter()
            .find(|&symbol| view.is_on(symbol));
        let Some(forced) = forced else {
            return;
        };
        // A second mode in the text is a contradiction.
        self.lockdown = !view.is_on(Symbol::LockdownNone)
            && [Symbol::LockdownEarly, Symbol::LockdownLsm, Symbol::Security]
                .into_iter()
                .all(|needed| view.is_on(needed));
        let kind = if self.lockdown {
            FindingKind::LockdownForced
        } else {
            FindingKind::LockdownNotCertain
        };
        self.report(Severity::Info, kind, forced, view.line(forced));
    }

    /// Judges a protection under all its names. One name that is off counts more than
    /// another one that is on.
    fn protection(&mut self, view: &View<'_, '_>, rule: &Protection, quiet_elsewhere: bool) {
        if rule
            .only_with
            .is_some_and(|needed| view.switch(needed).is_surely_off())
        {
            return;
        }
        let mut is_settled = false;
        for &symbol in rule.names {
            match view.switch(symbol) {
                Switch::Off => {
                    let line = view.line(symbol);
                    self.report(rule.severity, FindingKind::ProtectionOff, symbol, line);
                    return;
                }
                Switch::On { .. } | Switch::Invalid => is_settled = true,
                Switch::Missing(_) => {}
            }
        }
        if is_settled {
            return;
        }
        let Some((symbol, reason)) = why_missing(view, rule.names) else {
            return;
        };
        let is_quiet = match (reason, view.facts.architecture) {
            (MissingReason::NotYetInVersion, _) if rule.on_before => true,
            (MissingReason::NotOnArchitecture, _) => quiet_elsewhere,
            (_, Some(Architecture::Other)) => quiet_elsewhere,
            // Only x86 lets the user choose. Elsewhere the option is always on.
            (_, Some(architecture)) => {
                symbol == Symbol::CpuMitigations && architecture != Architecture::X86
            }
            (_, None) => false,
        };
        if !is_quiet {
            self.missing_protection(view, symbol, reason, rule.severity);
        }
    }

    fn missing_protection(
        &mut self,
        view: &View<'_, '_>,
        symbol: Symbol,
        reason: MissingReason,
        severity: Severity,
    ) {
        let severity = match reason {
            // One finding says it for all of them.
            MissingReason::DependencyOff("MMU") if self.no_mmu => return,
            MissingReason::DependencyOff(_) => severity,
            MissingReason::NotOnArchitecture | MissingReason::NotYetInVersion => {
                severity.min(Severity::Medium)
            }
            MissingReason::Unexplained => view.unexplained(severity),
            MissingReason::Fragment | MissingReason::NoLongerInVersion => Severity::Info,
        };
        self.report(severity, FindingKind::ProtectionMissing(reason), symbol, None);
    }

    fn stack_protector(&mut self, view: &View<'_, '_>) {
        const STRONG: &[Symbol] = &[Symbol::StackprotectorStrong, Symbol::CcStackprotectorStrong];
        const ANY: &[Symbol] = &[Symbol::Stackprotector, Symbol::CcStackprotector];
        // 4.16 and 4.17 have only the choice, so a member of it stands for the option.
        const NAMES: &[Symbol] = &[
            Symbol::Stackprotector,
            Symbol::CcStackprotector,
            Symbol::CcStackprotectorStrong,
        ];

        let none = Symbol::CcStackprotectorNone;
        let off = ANY
            .iter()
            .copied()
            .find(|&symbol| view.switch(symbol) == Switch::Off)
            .or_else(|| view.is_on(none).then_some(none));
        if let Some(off) = off {
            let line = view.line(off);
            self.report(Severity::Medium, FindingKind::ProtectionOff, off, line);
            return;
        }
        let automatic = Symbol::CcStackprotectorAuto;
        if view.is_on(automatic) {
            let kind = FindingKind::StackProtectorAutomatic;
            self.report(Severity::Low, kind, automatic, view.line(automatic));
            return;
        }
        if view.any_on(STRONG) {
            return;
        }
        let regular = Symbol::CcStackprotectorRegular;
        let weak = STRONG
            .iter()
            .copied()
            .find(|&symbol| view.switch(symbol) == Switch::Off)
            .or_else(|| view.is_on(regular).then_some(regular));
        let is_invalid = |symbols: &[Symbol]| {
            symbols
                .iter()
                .any(|&symbol| view.switch(symbol) == Switch::Invalid)
        };
        if view.any_on(ANY) || view.is_on(regular) {
            if let Some(weak) = weak {
                let kind = FindingKind::StackProtectorWeak;
                self.report(Severity::Low, kind, weak, view.line(weak));
            } else if !is_invalid(STRONG) {
                if let Some((symbol, reason)) = why_missing(view, STRONG) {
                    self.missing_protection(view, symbol, reason, Severity::Low);
                }
            }
        } else if !is_invalid(NAMES) {
            if let Some((symbol, reason)) = why_missing(view, NAMES) {
                self.missing_protection(view, symbol, reason, Severity::Medium);
            }
        }
    }

    fn lowest_address(&mut self, view: &View<'_, '_>) {
        let symbol = Symbol::DefaultMmapMinAddr;
        match view.switch(symbol) {
            Switch::Missing(reason) => {
                self.missing_protection(view, symbol, reason, Severity::Medium);
            }
            Switch::On { .. } => {
                // A negative number is not a sensible address.
                let address = view.text(symbol).map_or(0, |text| number(text, 10));
                if address < LOW_ADDRESSES {
                    let kind = FindingKind::LowAddressesMappable;
                    self.report(Severity::Medium, kind, symbol, view.line(symbol));
                }
            }
            Switch::Off | Switch::Invalid => {}
        }
    }

    /// Whether modules need a signature. That they can have one is in [`PROTECTIONS`].
    fn module_signatures(&mut self, view: &View<'_, '_>) {
        if [Symbol::Modules, Symbol::ModuleSig]
            .into_iter()
            .any(|needed| view.switch(needed).is_surely_off())
        {
            return;
        }
        let severity = self.unless_locked(Severity::High);
        self.protection(
            view,
            &protection(&[Symbol::ModuleSigForce], severity),
            false,
        );
        if !view.is_on(Symbol::ModuleSig) {
            return;
        }
        let hash = Symbol::ModuleSigHash;
        match view.switch(hash) {
            Switch::Missing(reason) if is_open(reason) => {
                self.report(Severity::Info, FindingKind::RiskMissing(reason), hash, None);
            }
            _ if view.text(hash) == Some(&b"sha1"[..]) => {
                let kind = FindingKind::ModuleHashWeak;
                self.report(Severity::Low, kind, hash, view.line(hash));
            }
            _ => {}
        }
    }

    fn risk(&mut self, view: &View<'_, '_>, rule: &Risk) {
        if rule
            .only_with
            .is_some_and(|needed| view.switch(needed).is_surely_off())
        {
            return;
        }
        let mut severity = rule.severity;
        if rule.lockdown {
            severity = self.unless_locked(severity);
        }
        if rule.debug {
            severity = self.unless_development(severity);
        }
        let line = view.line(rule.symbol);
        match view.switch(rule.symbol) {
            Switch::On { module } => {
                self.report(severity, FindingKind::RiskEnabled { module }, rule.symbol, line);
            }
            Switch::Missing(MissingReason::NotYetInVersion) if rule.on_before => {
                self.report(severity, FindingKind::RiskAlwaysPresent, rule.symbol, None);
            }
            other => self.missing_risk(other, rule.symbol),
        }
    }

    /// Reports an option that should be off and could be on.
    fn missing_risk(&mut self, switch: Switch, symbol: Symbol) {
        if let Switch::Missing(reason) = switch {
            if is_open(reason) {
                self.report(Severity::Info, FindingKind::RiskMissing(reason), symbol, None);
            }
        }
    }

    fn memory_device(&mut self, view: &View<'_, '_>) {
        let symbol = Symbol::Devmem;
        let switch = view.switch(symbol);
        // It could not be switched off before 4.0.
        let always = switch == Switch::Missing(MissingReason::NotYetInVersion);
        if !switch.is_on() && !always {
            self.missing_risk(switch, symbol);
            return;
        }
        let strict = view.switch(Symbol::StrictDevmem);
        let strict_io = view.switch(Symbol::IoStrictDevmem);
        let (severity, access) = if strict.is_surely_off() {
            (Severity::High, MemoryAccess::Unrestricted)
        } else if strict == Switch::Missing(MissingReason::Unexplained) {
            (view.unexplained(Severity::High), MemoryAccess::Unknown)
        } else if !strict.is_on() {
            (Severity::Medium, MemoryAccess::Unknown)
        } else if strict_io.is_on() {
            (Severity::Low, MemoryAccess::UnusedRegisters)
        } else if strict_io.is_surely_off() {
            (Severity::Medium, MemoryAccess::DeviceRegisters)
        } else {
            (Severity::Medium, MemoryAccess::Unknown)
        };
        let severity = self.unless_locked(severity);
        let line = view.line(symbol);
        self.report(severity, FindingKind::MemoryDevice(access), symbol, line);
    }

    fn kexec(&mut self, view: &View<'_, '_>) {
        const FORCED: &[Symbol] = &[Symbol::KexecSigForce, Symbol::KexecVerifySig];
        // This system call cannot check a signature.
        let symbol = Symbol::Kexec;
        if view.is_on(symbol) {
            let severity = self.unless_locked(Severity::High);
            self.report(severity, FindingKind::KexecUnsigned, symbol, view.line(symbol));
        } else {
            self.missing_risk(view.switch(symbol), symbol);
        }

        let symbol = Symbol::KexecFile;
        if !view.is_on(symbol) {
            self.missing_risk(view.switch(symbol), symbol);
            return;
        }
        if view.any_on(FORCED) {
            return;
        }
        let mut forced = FORCED.iter().map(|&symbol| view.switch(symbol));
        let (severity, kind) = if forced.clone().all(Switch::is_surely_off) {
            (Severity::High, FindingKind::KexecUnsigned)
        } else if forced.any(|switch| switch == Switch::Missing(MissingReason::Unexplained)) {
            let severity = view.unexplained(Severity::High);
            (severity, FindingKind::KexecSignatureUnknown)
        } else {
            (Severity::Medium, FindingKind::KexecSignatureUnknown)
        };
        // Without KEXEC_SIG the kernel does not ask lockdown about this system call.
        let severity = if view.is_on(Symbol::KexecSig) {
            self.unless_locked(severity)
        } else {
            severity
        };
        self.report(severity, kind, symbol, view.line(symbol));
    }

    fn debugger(&mut self, view: &View<'_, '_>) {
        let symbol = Symbol::Kgdb;
        if !view.is_on(symbol) {
            self.missing_risk(view.switch(symbol), symbol);
            return;
        }
        let console = view.switch(Symbol::KgdbSerialConsole);
        let (severity, serial) = if console.is_on() {
            (Severity::High, Some(true))
        } else if console.is_surely_off() {
            (Severity::Medium, Some(false))
        } else {
            (Severity::Medium, None)
        };
        let severity = self.unless_development(severity);
        let kind = FindingKind::KernelDebugger { serial };
        self.report(severity, kind, symbol, view.line(symbol));
    }

    fn debug_filesystem(&mut self, view: &View<'_, '_>) {
        let symbol = Symbol::DebugFs;
        if !view.is_on(symbol) {
            self.missing_risk(view.switch(symbol), symbol);
            return;
        }
        // A second mode in the text is a contradiction.
        if view.is_on(Symbol::DebugFsAllowNone) && !view.is_on(Symbol::DebugFsAllowAll) {
            return;
        }
        let mountable = !view.is_on(Symbol::DebugFsDisallowMount);
        let severity = if mountable {
            Severity::Medium
        } else {
            Severity::Low
        };
        let severity = self.unless_development(self.unless_locked(severity));
        let kind = FindingKind::DebugFilesystem { mountable };
        self.report(severity, kind, symbol, view.line(symbol));
    }

    fn sysrq(&mut self, view: &View<'_, '_>) {
        let symbol = Symbol::MagicSysrq;
        if !view.is_on(symbol) {
            self.missing_risk(view.switch(symbol), symbol);
            return;
        }
        let mask = view
            .text(Symbol::MagicSysrqDefault)
            .map(|text| number(hexadecimal_digits(text), 16));
        let severity = match mask {
            Some(mask) if mask & !SYSRQ_HARMLESS == 0 => Severity::Info,
            Some(mask @ 2..=SYSRQ_LAST) if mask & SYSRQ_STRONG == 0 => Severity::Low,
            _ => Severity::Medium,
        };
        let severity = self.unless_development(severity);
        self.report(severity, FindingKind::SysRq { mask }, symbol, view.line(symbol));
    }

    fn command_line(&mut self, view: &View<'_, '_>) {
        let symbol = Symbol::Cmdline;
        let text = view
            .text(symbol)
            .filter(|text| !text.iter().all(u8::is_ascii_whitespace));
        let mut usage = CommandLineUse::Unknown;
        if let Some(text) = text {
            usage = command_line_use(view);
            let line = view.line(symbol);
            self.report(Severity::Info, FindingKind::CommandLine(usage), symbol, line);
            let stage = self.stage;
            let is_alone = usage == CommandLineUse::Always;
            let is_whole = judge_arguments(text, is_alone, stage, |(severity, name, effect)| {
                self.report(severity, FindingKind::Argument { name, effect }, symbol, line);
            });
            if !is_whole {
                self.report(Severity::Medium, FindingKind::ArgumentLimit, symbol, line);
            }
        } else if let Switch::Missing(reason) = view.switch(symbol) {
            if is_open(reason) {
                let kind = FindingKind::CommandLineMissing(reason);
                self.report(Severity::Info, kind, symbol, None);
            }
        }
        if usage != CommandLineUse::Always {
            self.about_text(Severity::Info, FindingKind::BootLoaderArguments);
        }
    }
}

/// Chooses the name to report if none of them is in the text: the first that the option could
/// have here, else the first one.
fn why_missing(view: &View<'_, '_>, names: &[Symbol]) -> Option<(Symbol, MissingReason)> {
    let mut first = None;
    for &symbol in names {
        let Switch::Missing(reason) = view.switch(symbol) else {
            continue;
        };
        match reason {
            MissingReason::DependencyOff(_)
            | MissingReason::Fragment
            | MissingReason::Unexplained => return Some((symbol, reason)),
            _ => first = first.or(Some((symbol, reason))),
        }
    }
    first
}

fn command_line_use(view: &View<'_, '_>) -> CommandLineUse {
    let always = view.any_on(&[Symbol::CmdlineForce, Symbol::CmdlineOverride]);
    let combined = view.is_on(Symbol::CmdlineExtend);
    let fallback = view.any_on(&[Symbol::CmdlineFromBootloader, Symbol::CmdlineFallback]);
    match (always, combined, fallback) {
        (true, false, false) => CommandLineUse::Always,
        (false, true, false) => CommandLineUse::Combined,
        (false, false, true) => CommandLineUse::Fallback,
        (false, false, false)
            if view.facts.architecture == Some(Architecture::X86)
                && view.is_on(Symbol::CmdlineBool)
                && view.switch(Symbol::CmdlineOverride) == Switch::Off =>
        {
            CommandLineUse::Combined
        }
        _ => CommandLineUse::Unknown,
    }
}

/// Reads digits. Too large numbers become the largest one, a minus sign gives 0.
fn number(digits: &[u8], radix: u32) -> u32 {
    let mut value = 0u32;
    for &digit in digits {
        let Some(digit) = char::from(digit).to_digit(radix) else {
            return 0;
        };
        value = value.saturating_mul(radix).saturating_add(digit);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'s, 't>(
        scan: &'s Scan<'t>,
        version: KernelVersion,
        architecture: Architecture,
        file_kind: FileKind,
    ) -> View<'s, 't> {
        View {
            scan,
            facts: Facts {
                version: Some(version),
                architecture: Some(architecture),
                file_kind: Some(file_kind),
            },
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(number(b"4096", 10), 4096);
        assert_eq!(number(b"1b6", 16), 0x1b6);
        assert_eq!(number(b"B0", 16), 0xb0);
        assert_eq!(number(b"-1", 10), 0);
        assert_eq!(number(b"99999999999", 10), u32::MAX);
        assert_eq!(number(b"", 10), 0);
    }

    #[test]
    fn reasons_are_checked_in_order() {
        let scan = Scan::new(b"# CONFIG_MODULES is not set\n");
        let new = KernelVersion::new(6, 12);
        let complete = view(&scan, new, Architecture::Arm64, FileKind::Complete);
        assert_eq!(
            complete.missing_reason(Symbol::StrictModuleRwx),
            MissingReason::DependencyOff("MODULES")
        );
        assert_eq!(
            complete.missing_reason(Symbol::X86Msr),
            MissingReason::NotOnArchitecture
        );
        assert_eq!(
            complete.missing_reason(Symbol::HardenedUsercopyDefaultOn),
            MissingReason::NotYetInVersion
        );
        assert_eq!(
            complete.missing_reason(Symbol::Devkmem),
            MissingReason::NoLongerInVersion
        );
        assert_eq!(
            complete.missing_reason(Symbol::Kexec),
            MissingReason::Unexplained
        );
        let fragment = view(&scan, new, Architecture::Arm64, FileKind::Fragment);
        assert_eq!(
            fragment.missing_reason(Symbol::Kexec),
            MissingReason::Fragment
        );
    }

    #[test]
    fn name_that_fits_the_version_is_reported() {
        let scan = Scan::new(b"");
        let names = [Symbol::StrictKernelRwx, Symbol::DebugRodata];
        let reported = |version| {
            let view = view(&scan, version, Architecture::Arm64, FileKind::Complete);
            why_missing(&view, &names)
        };
        assert!(
            reported(KernelVersion::new(6, 1))
                == Some((Symbol::StrictKernelRwx, MissingReason::Unexplained))
        );
        assert!(
            reported(KernelVersion::new(4, 10))
                == Some((Symbol::DebugRodata, MissingReason::Unexplained))
        );
    }

    #[test]
    fn relocatable_is_not_a_dependency_everywhere() {
        let scan = Scan::new(b"# CONFIG_RELOCATABLE is not set\n");
        let reason_in = |version, architecture| {
            view(&scan, version, architecture, FileKind::Complete)
                .missing_reason(Symbol::RandomizeBase)
        };
        let reason = |architecture| reason_in(KernelVersion::new(6, 12), architecture);
        assert_eq!(
            reason(Architecture::X86),
            MissingReason::DependencyOff("RELOCATABLE")
        );
        assert_eq!(reason(Architecture::Arm64), MissingReason::Unexplained);
        assert_eq!(reason(Architecture::Arm), MissingReason::NotOnArchitecture);
        assert_eq!(reason(Architecture::Riscv), MissingReason::Unexplained);
        assert_eq!(
            reason_in(KernelVersion::new(7, 2), Architecture::Riscv),
            MissingReason::DependencyOff("RELOCATABLE")
        );
    }
}
