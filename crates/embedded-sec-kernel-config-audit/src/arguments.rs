//! Judges the arguments of the built-in command line.
//!
//! The table and the severities follow `src/kernel.rs` of the sibling package
//! `embedded-sec-uboot-env-audit`, so that both say the same about the same argument. Its
//! source is `admin-guide/kernel-parameters` of the kernel documentation, except where a
//! comment names another one. The rules for weak options of dm-verity and for a console that
//! nobody names follow `embedded-sec-device-tree-audit`. `docs/design.md` lists the differences.

use crate::{ArgumentEffect, DeviceStage, Severity};

/// Largest number of arguments that is judged.
pub const MAX_ARGUMENTS: usize = 1024;

/// Longest beginning of an argument that is kept, in bytes. A device mapper table for dm-verity
/// with two hashes in hexadecimal and its options takes about 300.
const MAX_WORD_LEN: usize = 512;

/// When a parameter of the table matches.
#[derive(Clone, Copy)]
enum When {
    /// Always.
    Present,
    /// Present without a value that means "off".
    NotOff,
    /// Present, unless the value is one of these.
    Unless(&'static [&'static str]),
    /// The value means "off" for a yes/no parameter, see [`is_off`].
    Off,
    /// The value is the number 0. The number 1 means "on". Nothing else has a documented meaning,
    /// words such as "no" included: the kernel may keep its default.
    Zero,
    /// The value begins with one of these.
    Starts(&'static [&'static str]),
    /// The value is a list with commas, and one of these is in it.
    Lists(&'static [&'static str]),
    /// The value is a list with commas, and a part of it begins with one of these.
    ListStarts(&'static [&'static str]),
    /// The value is none of these. Without `=` it does not match.
    Except(&'static [&'static str]),
    /// The value is one of the first words. The second words are harmless. Nothing else has a
    /// documented meaning.
    Words(&'static [&'static str], &'static [&'static str]),
    /// The value is a number below this one. Anything but a number has no documented meaning.
    Below(u32),
    /// Always, but the documentation does not settle what these values do.
    Unsettled(&'static [&'static str]),
}

struct Rule {
    name: &'static str,
    when: When,
    effect: ArgumentEffect,
    /// `None` for the usual severity of the effect.
    severity: Option<Severity>,
}

const fn rule(name: &'static str, when: When, effect: ArgumentEffect) -> Rule {
    Rule {
        name,
        when,
        effect,
        severity: None,
    }
}

/// A part of a protection is off, or one that few devices rely on: Low. `docs/design.md` has the
/// reasons.
const fn slightly_weaker(name: &'static str, when: When) -> Rule {
    Rule {
        name,
        when,
        effect: WEAKER,
        severity: Some(Severity::Low),
    }
}

const SHELL: ArgumentEffect = ArgumentEffect::MaintenanceShell;
const WEAKER: ArgumentEffect = ArgumentEffect::ProtectionOff;
const NO_ACCESS_CONTROL: ArgumentEffect = ArgumentEffect::AccessControlOff;

/// Parameters that take words compare them with "off".
const OFF_WORD: When = When::Starts(&["off"]);

/// Level 7 and everything above it print debug messages.
const HIGH_LOG_LEVELS: When =
    When::Starts(&["7", "8", "9", "10", "11", "12", "13", "14", "15"]);

/// The rules for a shell come first, see [`init_word`].
const RULES: &[Rule] = &[
    // systemd, kernel-command-line(7).
    rule("single", When::Present, SHELL),
    rule("s", When::Present, SHELL),
    rule("S", When::Present, SHELL),
    rule("1", When::Present, SHELL),
    rule("-b", When::Present, SHELL),
    rule("emergency", When::Present, SHELL),
    rule("rescue", When::Present, SHELL),
    rule("rd.emergency", When::Present, SHELL),
    rule("rd.rescue", When::Present, SHELL),
    rule("systemd.debug_shell", When::NotOff, SHELL),
    rule("systemd.break", When::Present, SHELL),
    rule("rd.systemd.break", When::Present, SHELL),
    // dracut.cmdline(7) and initramfs-tools(7).
    rule("rd.break", When::Present, SHELL),
    rule("rd.shell", When::NotOff, SHELL),
    rule("break", When::Present, SHELL),
    // Mitigations and hardening.
    rule("mitigations", When::Except(&["auto", "auto,nosmt"]), WEAKER),
    rule("nokaslr", When::Present, WEAKER),
    rule("nopti", When::Present, WEAKER),
    rule("nospectre_v1", When::Present, WEAKER),
    rule("nospectre_v2", When::Present, WEAKER),
    rule("nospectre_bhb", When::Present, WEAKER),
    rule("nospec_store_bypass_disable", When::Present, WEAKER),
    rule("no_entry_flush", When::Present, WEAKER),
    rule("no_uaccess_flush", When::Present, WEAKER),
    rule("norandmaps", When::Present, WEAKER),
    rule("nosmep", When::Present, WEAKER),
    rule("nosmap", When::Present, WEAKER),
    rule("no_hash_pointers", When::Present, WEAKER),
    rule("arm64.nobti", When::Present, WEAKER),
    rule("arm64.nogcs", When::Present, WEAKER),
    rule("arm64.nomte", When::Present, WEAKER),
    rule("arm64.nopauth", When::Present, WEAKER),
    rule("pti", OFF_WORD, WEAKER),
    rule("kpti", When::Off, WEAKER),
    rule("spectre_v2", OFF_WORD, WEAKER),
    rule("spectre_v2_user", OFF_WORD, WEAKER),
    rule("spectre_bhi", OFF_WORD, WEAKER),
    rule("spec_store_bypass_disable", OFF_WORD, WEAKER),
    rule("spec_rstack_overflow", OFF_WORD, WEAKER),
    rule("retbleed", OFF_WORD, WEAKER),
    rule("l1tf", OFF_WORD, WEAKER),
    rule("mds", OFF_WORD, WEAKER),
    rule("tsa", OFF_WORD, WEAKER),
    rule("tsx_async_abort", OFF_WORD, WEAKER),
    rule("mmio_stale_data", OFF_WORD, WEAKER),
    rule("reg_file_data_sampling", OFF_WORD, WEAKER),
    rule("gather_data_sampling", OFF_WORD, WEAKER),
    rule("indirect_target_selection", OFF_WORD, WEAKER),
    rule("srbds", OFF_WORD, WEAKER),
    rule("vmscape", OFF_WORD, WEAKER),
    rule("ssbd", When::Starts(&["force-off"]), WEAKER),
    rule("rodata", OFF_WORD, WEAKER),
    rule("randomize_kstack_offset", When::Off, WEAKER),
    rule("init_on_alloc", When::Off, WEAKER),
    // Documented in 5.10, not in 6.12.
    rule("noexec", OFF_WORD, WEAKER),
    rule("noexec32", OFF_WORD, WEAKER),
    // With `warn`, the kernel reports a violation and goes on.
    rule("cfi", When::Lists(&["off", "warn"]), WEAKER),
    rule("hash_pointers", When::Starts(&["never"]), WEAKER),
    rule("vsyscall", When::Starts(&["emulate", "native"]), WEAKER),
    rule("iomem", When::Starts(&["relaxed"]), WEAKER),
    // Undoes DEBUG_FS_ALLOW_NONE and DEBUG_FS_DISALLOW_MOUNT.
    rule("debugfs", When::Starts(&["on"]), WEAKER),
    rule("audit", When::Off, WEAKER),
    // Kconfig help of HARDENED_USERCOPY_DEFAULT_ON.
    rule("hardened_usercopy", When::Off, WEAKER),
    rule("riscv_nousercfi", When::Starts(&["all", "bcfi", "fcfi"]), WEAKER),
    // Protects the bus to the TPM.
    rule("tpm.disable_pcr_integrity", When::NotOff, WEAKER),
    // For s390. No value but 0 is documented, in the list of `mitigations=off`.
    rule("nobp", When::Words(&["0"], &[]), WEAKER),
    rule("kvm-intel.vmentry_l1d_flush", When::Words(&["never"], &["cond", "always"]), WEAKER),
    // A guest can then stop the host, no more than that.
    slightly_weaker("kvm.nx_huge_pages", When::Words(&["off"], &["auto", "force"])),
    // `dev-tools/kasan`: a protection in the mode with hardware tags.
    rule("kasan", OFF_WORD, WEAKER),
    slightly_weaker("init_on_free", When::Off),
    // In pages. The default is 256.
    rule("stack_guard_gap", When::Below(256), WEAKER),
    // Since 6.12. `always` is the default up to 7.0, `ptrace` in 7.4.
    slightly_weaker("proc_mem.force_override", When::Words(&["always"], &["ptrace", "never"])),
    // Works up to 6.1. Later kernels have lost the function.
    rule("checkreqprot", When::Words(&["1"], &["0"]), WEAKER),
    // They imply `no_hash_pointers`, says the documentation since 6.18. `-` switches the debugging
    // off, and nothing is said about the hashing then. `slub_debug` is the old name.
    rule("slab_debug", When::Unsettled(&["-"]), WEAKER),
    rule("slub_debug", When::Unsettled(&["-"]), WEAKER),
    slightly_weaker("debug_boot_weak_hash", When::Present),
    // Kconfig help of SLAB_MERGE_DEFAULT: an overflow then reaches objects of other caches.
    slightly_weaker("slab_merge", When::Present),
    slightly_weaker("slub_merge", When::Present),
    // Up to 6.6, a kernel could be built with encryption on by default.
    slightly_weaker("mem_encrypt", OFF_WORD),
    slightly_weaker("nopku", When::Present),
    // Without the IOMMU, a device reaches all memory. `soft` goes around it with a buffer.
    rule("iommu", When::Lists(&["off", "pt", "soft"]), WEAKER),
    rule("iommu.passthrough", When::Words(&["1", "on"], &["0", "off"]), WEAKER),
    slightly_weaker("iommu.strict", When::Words(&["0"], &["1"])),
    rule("intel_iommu", When::Lists(&["off"]), WEAKER),
    rule("amd_iommu", When::Lists(&["off"]), WEAKER),
    // Kconfig help of the Arm SMMU: devices that Linux did not attach then get past it.
    rule("arm-smmu.disable_bypass", When::Off, WEAKER),
    // Memory stays protected, but a device can send interrupts that are not its own.
    slightly_weaker("intremap", When::Lists(&["off", "nosid"])),
    slightly_weaker("nointremap", When::Present),
    // The named devices are no longer isolated from each other.
    slightly_weaker("pci", When::ListStarts(&["disable_acs_redir="])),
    // Undoes EFI_DISABLE_PCI_DMA, for the time until Linux has set up the IOMMU.
    slightly_weaker("efi", When::Lists(&["no_disable_early_pci_dma"])),
    // Trusted keys: traces with secrets, and no test for a key of zeros.
    rule("trusted.debug", When::NotOff, WEAKER),
    rule("trusted.dcp_skip_zk_test", When::NotOff, WEAKER),
    // Access control and integrity.
    // Documented values of the next three: 0 and 1. The default of `enforcing` is 0, permissive.
    rule("selinux", When::Zero, NO_ACCESS_CONTROL),
    rule("enforcing", When::Zero, NO_ACCESS_CONTROL),
    rule("apparmor", When::Zero, NO_ACCESS_CONTROL),
    // The same as a module parameter, from the project's page about its interfaces.
    rule("apparmor.enabled", When::Off, NO_ACCESS_CONTROL),
    rule("ipe.enforce", When::Off, NO_ACCESS_CONTROL),
    // `LSM/LoadPin`. `enabled` is the name in 5.10.
    rule("loadpin.enforce", When::Off, NO_ACCESS_CONTROL),
    rule("loadpin.enabled", When::Off, NO_ACCESS_CONTROL),
    slightly_weaker("loadpin.exclude", When::Except(&[""])),
    rule("ima_appraise", When::Starts(&["off", "log", "fix"]), NO_ACCESS_CONTROL),
    rule("evm", When::Starts(&["fix"]), NO_ACCESS_CONTROL),
    // systemd-veritysetup-generator(8).
    rule("systemd.verity", When::Off, NO_ACCESS_CONTROL),
    rule("rd.systemd.verity", When::Off, NO_ACCESS_CONTROL),
    // Debugging.
    rule("kgdboc", When::Present, ArgumentEffect::Debugger),
    rule("kgdboc.kgdboc", When::Present, ArgumentEffect::Debugger),
    rule("kgdboc_earlycon", When::Present, ArgumentEffect::Debugger),
    rule("ekgdboc", When::Present, ArgumentEffect::Debugger),
    rule("kgdbdbgp", When::Present, ArgumentEffect::Debugger),
    rule("kgdbwait", When::Present, ArgumentEffect::Debugger),
    // The debugger of PowerPC. `nobt` begins like "no", but only turns a backtrace off (Kconfig).
    rule("xmon", When::Unless(&["off"]), ArgumentEffect::Debugger),
    // Memory over FireWire, `core-api/debugging-via-ohci1394`.
    rule("ohci1394_dma", When::Starts(&["early"]), ArgumentEffect::Debugger),
    rule("firewire_ohci.remote_dma", When::NotOff, ArgumentEffect::Debugger),
    // Every function, whatever `kernel.sysrq` says.
    rule("sysrq_always_enabled", When::Present, ArgumentEffect::SysRq),
    // Network root.
    rule("nfsroot", When::Present, ArgumentEffect::NetworkRoot),
    rule("cifsroot", When::Present, ArgumentEffect::NetworkRoot),
    rule(
        "root",
        When::Starts(&["/dev/nfs", "/dev/cifs", "nfs", "cifs"]),
        ArgumentEffect::NetworkRoot,
    ),
    // Consoles and messages. `console=` and `console=null` mean "no console".
    rule("console", When::Except(&["", "null", "ttynull"]), ArgumentEffect::Console),
    rule("earlycon", When::Present, ArgumentEffect::Console),
    rule("earlyprintk", When::Present, ArgumentEffect::Console),
    rule("netconsole", When::Present, ArgumentEffect::Console),
    rule("netconsole.netconsole", When::Present, ArgumentEffect::Console),
    rule("debug", When::Present, ArgumentEffect::Verbose),
    rule("ignore_loglevel", When::Present, ArgumentEffect::Verbose),
    rule("printk.ignore_loglevel", When::NotOff, ArgumentEffect::Verbose),
    rule("initcall_debug", When::Present, ArgumentEffect::Verbose),
    rule("loglevel", HIGH_LOG_LEVELS, ArgumentEffect::Verbose),
    // Judging these needs more than the command line.
    rule("systemd.unit", When::Present, ArgumentEffect::NotJudged),
    rule("rd.systemd.unit", When::Present, ArgumentEffect::NotJudged),
    rule("lsm", When::Present, ArgumentEffect::NotJudged),
    rule("security", When::Present, ArgumentEffect::NotJudged),
    rule("bootconfig", When::Present, ArgumentEffect::NotJudged),
    // User space can add keys. What that means depends on what it does before it closes the
    // keyring.
    rule("dm_verity.keyring_unsealed", When::NotOff, ArgumentEffect::NotJudged),
    rule("bpf.keyring_unsealed", When::NotOff, ArgumentEffect::NotJudged),
    // Documented in 7.0, not in 7.4. The effect depends on the CPU feature that is named.
    rule("clearcpuid", When::Present, ArgumentEffect::NotJudged),
    // The effect depends on the function that is named.
    rule("initcall_blacklist", When::Present, ArgumentEffect::NotJudged),
    // Both can only ask for signatures. If the build asks for them, "off" changes nothing.
    rule("module.sig_enforce", When::Off, ArgumentEffect::NotJudged),
    rule("dm_verity.require_signatures", When::Off, ArgumentEffect::NotJudged),
    // Can set up a verified root file system.
    rule("dm_mod.create", When::Present, ArgumentEffect::NotJudged),
    rule("dm", When::Present, ArgumentEffect::NotJudged),
];

/// Values that leave a part of the protection on, or let some devices around it. Each is compared
/// with the parts of a list with commas. The names are in [`RULES`] as well.
const PARTIAL: [(&str, &[&str]); 6] = [
    ("spectre_bhi", &["vmexit"]),
    ("spec_rstack_overflow", &["microcode", "ibpb-vmexit"]),
    ("tsa", &["user", "vm"]),
    ("indirect_target_selection", &["vmexit"]),
    // For arm64.
    ("rodata", &["noalias"]),
    // `nobounce` is documented in 5.10, not in 5.15.
    ("intel_iommu", &["igfx_off", "tboot_noforce", "nobounce"]),
];

const SYSRQ: &str = "sysctl.kernel.sysrq";
const RANDOMIZE: &str = "sysctl.kernel.randomize_va_space";
const BPF: &str = "sysctl.kernel.unprivileged_bpf_disabled";
const DUMPABLE: &str = "sysctl.fs.suid_dumpable";
const SYMLINKS: &str = "sysctl.fs.protected_symlinks";
const HARDLINKS: &str = "sysctl.fs.protected_hardlinks";

/// The settings of `/proc/sys` that are judged, with the severities of
/// `embedded-sec-sysctl-config-audit`. One number decides each of them. The table is small on
/// purpose; all other settings give "not judged", also some that are Medium in that crate.
const SETTINGS: [&str; 6] = [SYSRQ, RANDOMIZE, BPF, DUMPABLE, SYMLINKS, HARDLINKS];

/// All documented bits of `kernel.sysrq`, see `admin-guide/sysrq`.
const SYSRQ_BITS: u32 = 0x1FF;
/// Dumps of processes, and signals to them.
const SYSRQ_STRONG_BITS: u32 = 8 | 64;
/// Sync, remount read-only, restart: for a clean end of a system that hangs.
const SYSRQ_RESTART_BITS: u32 = 16 | 32 | 128;

/// Usual severity of an effect. Settings of `/proc/sys` have their own, see [`judge_setting`], and
/// so have some rules and the values in [`PARTIAL`].
const fn severity(effect: ArgumentEffect, stage: DeviceStage) -> Severity {
    let is_development = matches!(stage, DeviceStage::Development);
    match effect {
        ArgumentEffect::InitShell
        | ArgumentEffect::MaintenanceShell
        | ArgumentEffect::AccessControlOff
        | ArgumentEffect::NetworkRoot
        | ArgumentEffect::Secret => Severity::High,
        ArgumentEffect::Debugger => {
            if is_development {
                Severity::Info
            } else {
                Severity::High
            }
        }
        ArgumentEffect::SysRq => {
            if is_development {
                Severity::Info
            } else {
                Severity::Medium
            }
        }
        ArgumentEffect::ProtectionOff
        | ArgumentEffect::ValueUnclear
        | ArgumentEffect::RootWritable
        | ArgumentEffect::QuoteOpen
        | ArgumentEffect::TooLong => Severity::Medium,
        ArgumentEffect::InitReplaced | ArgumentEffect::RootIntegrityNotSeen => Severity::Low,
        ArgumentEffect::Console | ArgumentEffect::ConsoleByDefault => match stage {
            DeviceStage::Production => Severity::Medium,
            DeviceStage::Development => Severity::Info,
            DeviceStage::Unknown => Severity::Low,
        },
        ArgumentEffect::Verbose | ArgumentEffect::NotJudged => Severity::Info,
    }
}

/// A finding about one argument: severity, parameter, effect.
pub(crate) type ArgumentFinding = (Severity, Option<&'static str>, ArgumentEffect);

/// Hands the findings on.
struct Output<F> {
    sink: F,
    stage: DeviceStage,
}

impl<F: FnMut(ArgumentFinding)> Output<F> {
    /// With the usual severity of the effect.
    fn report(&mut self, name: Option<&'static str>, effect: ArgumentEffect) {
        (self.sink)((severity(effect, self.stage), name, effect));
    }

    /// With a severity that depends on the parameter or on its value.
    fn report_as(&mut self, name: &'static str, effect: ArgumentEffect, by_value: Severity) {
        // In development, SysRq is expected with any function.
        let is_expected =
            effect == ArgumentEffect::SysRq && matches!(self.stage, DeviceStage::Development);
        let severity = if is_expected { Severity::Info } else { by_value };
        (self.sink)((severity, Some(name), effect));
    }
}

/// Judges a command line, given as the inner part of the string in the configuration.
/// `is_alone` means that the boot loader cannot add arguments. Returns `false` if there are more
/// than [`MAX_ARGUMENTS`].
pub(crate) fn judge_arguments(
    text: &[u8],
    is_alone: bool,
    stage: DeviceStage,
    sink: impl FnMut(ArgumentFinding),
) -> bool {
    let mut output = Output { sink, stage };
    let mut bytes = Unescaped(text.iter());
    let mut root = false;
    let mut network_root = false;
    let mut writable = false;
    let mut integrity = false;
    let mut names_console = false;
    let mut for_init = false;

    for count in 0.. {
        let Some(word) = Word::read(&mut bytes) else {
            break;
        };
        if count >= MAX_ARGUMENTS {
            return false;
        }
        let (name, value) = word.parts();
        // Also in words for init, because the running system shows them as well.
        let has_secret = has_secret_value(name) || value.is_some_and(has_secret_value);
        let has_url = value.is_some_and(|value| value.windows(3).any(|part| part == b"://"));
        if for_init {
            if let Some(known) = init_word(name).filter(|_| value.is_none()) {
                output.report(Some(known), SHELL);
                continue;
            }
            // Other programs read some parameters all the same. They are judged below.
            if !is_for_user_space(name) && !is_secret_name(name) {
                if has_secret {
                    output.report(None, ArgumentEffect::Secret);
                }
                if word.is_cut && (value.is_none() || has_url) {
                    output.report(None, ArgumentEffect::TooLong);
                }
                continue;
            }
        }
        if name == b"--" && value.is_none() {
            for_init = true;
            continue;
        }
        if has_secret || (value.is_some_and(|value| !value.is_empty()) && is_secret_name(name)) {
            output.report(None, ArgumentEffect::Secret);
        }
        // The kernel ignores `rw` and `ro` with a value.
        if value.is_none() && same_name(name, "rw") {
            writable = true;
        } else if value.is_none() && same_name(name, "ro") {
            writable = false;
        } else if same_name(name, "console") {
            names_console |= value.is_some();
        } else if same_name(name, "root") {
            root = true;
        } else if same_name(name, "roothash") {
            integrity |= value.is_some_and(|value| !value.is_empty());
        } else if same_name(name, "dm_mod.create") || same_name(name, "dm") {
            // The end of a long table is not known. It is reported as too long.
            integrity |= word.is_cut
                || value.is_some_and(|value| value.windows(8).any(|part| part == b" verity "));
        }
        let verity = VERITY_OPTIONS
            .into_iter()
            .find(|known| same_name(name, known));
        if verity.is_some() {
            for (option, effect) in weak_verity(value.unwrap_or(&[])) {
                output.report(Some(option), effect);
            }
        }
        let init = ["init", "rdinit"]
            .into_iter()
            .find(|known| same_name(name, known));
        let known = if let Some(known) = init {
            match value {
                None | Some([]) => {}
                Some(path) if is_shell_path(path) => {
                    output.report(Some(known), ArgumentEffect::InitShell);
                }
                Some(_) => output.report(Some(known), ArgumentEffect::InitReplaced),
            }
            Some(known)
        } else if let Some([b'.' | b'/', ..]) = name.strip_prefix(b"sysctl") {
            let (known, found) = judge_sysctl(name, value);
            if let Some((effect, by_value)) = found {
                output.report_as(known, effect, by_value);
            }
            Some(known)
        } else if let Some(rule) = RULES.iter().find(|rule| same_name(name, rule.name)) {
            if rule.effect == ArgumentEffect::NotJudged
                && rule.name.ends_with("systemd.unit")
                && value.is_some_and(is_maintenance_unit)
            {
                output.report(Some(rule.name), SHELL);
            } else if let Some((effect, own)) = effect_of(rule, value) {
                match own {
                    Some(severity) => output.report_as(rule.name, effect, severity),
                    None => output.report(Some(rule.name), effect),
                }
                network_root |= effect == ArgumentEffect::NetworkRoot;
            }
            Some(rule.name)
        } else {
            verity
        };
        // The end of an unknown argument matters if its name was cut, or a URL that can hold a
        // password. Long partition tables should not be reported.
        if word.is_cut && (value.is_none() || known.is_some() || has_url) {
            output.report(known, ArgumentEffect::TooLong);
        }
    }

    if !network_root && !integrity {
        if writable {
            output.report(Some("rw"), ArgumentEffect::RootWritable);
        } else if root {
            output.report(Some("root"), ArgumentEffect::RootIntegrityNotSeen);
        }
    }
    if is_alone && !names_console {
        output.report(Some("console"), ArgumentEffect::ConsoleByDefault);
    }
    // `Word::read` turns around at each quote, so an odd number leaves the last one open.
    if Unescaped(text.iter()).fold(false, |open, byte| open ^ (byte == b'"')) {
        output.report(None, ArgumentEffect::QuoteOpen);
    }
    true
}

/// Parameters that hold options of dm-verity: a device mapper table, or a list for
/// systemd-veritysetup-generator(8).
const VERITY_OPTIONS: [&str; 4] = [
    "dm_mod.create",
    "dm",
    "systemd.verity_root_options",
    "systemd.verity_usr_options",
];

/// Options that weaken dm-verity: it goes on with changed data, or it checks each block only
/// once.
const WEAK_OPTIONS: [(&str, ArgumentEffect); 2] = [
    ("ignore_corruption", NO_ACCESS_CONTROL),
    ("check_at_most_once", WEAKER),
];

/// The weak options of dm-verity in `value`, in any case and with hyphens or underscores.
fn weak_verity(value: &[u8]) -> impl Iterator<Item = (&'static str, ArgumentEffect)> + '_ {
    WEAK_OPTIONS.into_iter().filter(move |(option, _)| {
        value.windows(option.len()).any(|part| {
            part.iter().zip(option.as_bytes()).all(|(&one, &other)| {
                let one = if one == b'-' { b'_' } else { one };
                one.eq_ignore_ascii_case(&other)
            })
        })
    })
}

/// Name, and effect with severity unless the value is good. `sysctl.NAME=VALUE` writes to
/// `/proc/sys` before init starts. `name` includes `sysctl`.
fn judge_sysctl(
    name: &[u8],
    value: Option<&[u8]>,
) -> (&'static str, Option<(ArgumentEffect, Severity)>) {
    let setting = SETTINGS
        .into_iter()
        .find(|known| same_setting(name, known));
    let (Some(setting), Some(value)) = (setting, value) else {
        return ("sysctl.*", Some((ArgumentEffect::NotJudged, Severity::Info)));
    };
    let found = match setting_number(value) {
        Some(number) => judge_setting(setting, number),
        None => Some((ArgumentEffect::ValueUnclear, Severity::Medium)),
    };
    (setting, found)
}

/// `setting` is an entry of [`SETTINGS`]. `None` for a good value.
fn judge_setting(setting: &'static str, number: u32) -> Option<(ArgumentEffect, Severity)> {
    Some(match (setting, number) {
        (SYSRQ | DUMPABLE, 0)
        | (RANDOMIZE, 2)
        | (BPF, 1 | 2)
        | (SYMLINKS | HARDLINKS, 1) => return None,
        (SYSRQ, 1..=SYSRQ_BITS) => (ArgumentEffect::SysRq, sysrq_severity(number)),
        (RANDOMIZE | BPF | SYMLINKS | HARDLINKS, 0) => (WEAKER, Severity::Medium),
        (RANDOMIZE, 1) | (DUMPABLE, 2) => (WEAKER, Severity::Low),
        // The kernel documentation calls it insecure.
        (DUMPABLE, 1) => (WEAKER, Severity::High),
        _ => (ArgumentEffect::ValueUnclear, Severity::Medium),
    })
}

/// Severity of a value of `kernel.sysrq` that is not 0. The key needs a keyboard or a serial
/// console and gives no shell, so it is Medium at most.
const fn sysrq_severity(mask: u32) -> Severity {
    if mask == 1 || mask & SYSRQ_STRONG_BITS != 0 {
        Severity::Medium
    } else if mask & !SYSRQ_RESTART_BITS != 0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

/// The number in a kernel parameter: decimal, `0x` for hexadecimal, or a leading 0 for octal.
/// `None` if the text is no such number, or needs more than 32 bits.
fn kernel_number(value: &[u8]) -> Option<u32> {
    let (radix, digits) = match value {
        [b'0', b'x' | b'X', hex @ ..] => (16, hex),
        [b'0', octal @ ..] if !octal.is_empty() => (8, octal),
        _ => (10, value),
    };
    if digits.is_empty() {
        return None;
    }
    let mut number = 0u32;
    for &byte in digits {
        let digit = char::from(byte).to_digit(radix)?;
        number = number.checked_mul(radix)?.checked_add(digit)?;
    }
    Some(number)
}

/// The number for a file in `/proc/sys`. With a zero in front it is accepted only if octal and
/// decimal agree, because the base is not documented.
fn setting_number(value: &[u8]) -> Option<u32> {
    let is_octal = matches!(value, [b'0', second, ..] if second.is_ascii_digit());
    kernel_number(value).filter(|&number| !is_octal || number < 8)
}

/// Effect of a parameter of the table with its severity, if that is not the usual one, or `None` if
/// the value is harmless.
fn effect_of(rule: &Rule, value: Option<&[u8]>) -> Option<(ArgumentEffect, Option<Severity>)> {
    match matches(rule, value) {
        None => Some((ArgumentEffect::ValueUnclear, None)),
        Some(true) => Some((rule.effect, rule.severity)),
        Some(false) => value
            .is_some_and(|value| is_partial(rule.name, value))
            .then_some((WEAKER, Some(Severity::Low))),
    }
}

/// `None` if the documentation does not say what the value does.
fn matches(rule: &Rule, value: Option<&[u8]>) -> Option<bool> {
    Some(match (rule.when, value) {
        (When::Present, _) | (When::NotOff | When::Unless(_) | When::Unsettled(_), None) => true,
        (When::NotOff, Some(value)) => !is_no(value),
        (_, None) => false,
        (When::Off, Some(value)) => is_off(rule.name, value),
        (When::Zero, Some(value)) => match kernel_number(value) {
            Some(0) => true,
            Some(1) => false,
            _ => return None,
        },
        (When::Starts(list), Some(value)) => {
            list.iter().any(|start| value.starts_with(start.as_bytes()))
        }
        (When::Lists(list), Some(value)) => has_part(value, list),
        (When::ListStarts(list), Some(value)) => has_part_with_start(value, list),
        (When::Except(list) | When::Unless(list), Some(value)) => !is_one_of(value, list),
        (When::Words(weak, harmless), Some(value)) => {
            let is_weak = is_one_of(value, weak);
            if !is_weak && !is_one_of(value, harmless) {
                return None;
            }
            is_weak
        }
        (When::Below(limit), Some(value)) => kernel_number(value)? < limit,
        (When::Unsettled(list), Some(value)) => {
            if is_one_of(value, list) {
                return None;
            }
            true
        }
    })
}

/// Whether the value is one of [`PARTIAL`]. `name` is the one of a rule.
fn is_partial(name: &str, value: &[u8]) -> bool {
    PARTIAL
        .iter()
        .any(|(known, words)| *known == name && has_part(value, words))
}

fn is_one_of(value: &[u8], words: &[&str]) -> bool {
    words.iter().any(|word| word.as_bytes() == value)
}

/// Whether a list with commas has one of the words.
fn has_part(value: &[u8], words: &[&str]) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|part| is_one_of(part, words))
}

/// Whether a part of a list with commas begins with one of the words.
fn has_part_with_start(value: &[u8], words: &[&str]) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|part| words.iter().any(|word| part.starts_with(word.as_bytes())))
}

/// Words that init understands behind `--`.
fn init_word(word: &[u8]) -> Option<&'static str> {
    RULES
        .iter()
        .take_while(|rule| rule.effect == SHELL)
        .find(|rule| matches!(rule.when, When::Present) && same_name(word, rule.name))
        .map(|rule| rule.name)
}

/// Whether programs read the parameter from `/proc/cmdline`. They do not stop at `--`: systemd,
/// dracut (`rd.`), and the scripts of initramfs-tools, which know the names below. `ro` is left
/// out, because the kernel mounts the root file system by what is before `--`.
fn is_for_user_space(name: &[u8]) -> bool {
    name.starts_with(b"systemd.")
        || name.starts_with(b"rd.")
        || ["init", "break", "root", "nfsroot", "rw"]
            .iter()
            .any(|known| same_name(name, known))
}

/// Compares names with hyphen and underscore taken as equal, as the kernel does.
fn same_name(name: &[u8], known: &str) -> bool {
    let plain = |byte: u8| if byte == b'-' { b'_' } else { byte };
    name.len() == known.len()
        && name
            .iter()
            .zip(known.as_bytes())
            .all(|(&one, &other)| plain(one) == plain(other))
}

/// Compares names of settings with `.` and `/` taken as equal. A hyphen is no underscore here,
/// because the name is that of a file.
fn same_setting(name: &[u8], known: &str) -> bool {
    name.len() == known.len()
        && name
            .iter()
            .zip(known.as_bytes())
            .all(|(&one, &other)| one == other || (one == b'/' && other == b'.'))
}

/// "No" for a yes/no parameter, by its first letters.
fn is_no(value: &[u8]) -> bool {
    matches!(
        value,
        [b'0' | b'n' | b'N' | b'f' | b'F', ..] | [b'o' | b'O', b'f' | b'F', ..]
    )
}

/// Whether the value switches a yes/no parameter off. Since 7.0 the kernel also takes a `d`, as in
/// "disable", for "no". The version is not known here, so it counts for every kernel. systemd does
/// not know that word.
fn is_off(name: &str, value: &[u8]) -> bool {
    is_no(value) || (matches!(value, [b'd' | b'D', ..]) && !is_for_user_space(name.as_bytes()))
}

/// Whether a unit of systemd starts a rescue mode or a shell, by its name.
fn is_maintenance_unit(unit: &[u8]) -> bool {
    ["rescue", "emergency", "debug", "runlevel1"]
        .iter()
        .any(|known| {
            unit.windows(known.len())
                .any(|window| window.eq_ignore_ascii_case(known.as_bytes()))
        })
}

/// Whether the last part of the path is a shell or a program that offers one.
fn is_shell_path(path: &[u8]) -> bool {
    let base = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
    [
        "sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "hush", "busybox", "toybox", "sulogin",
    ]
    .iter()
    .any(|shell| shell.as_bytes() == base)
}

fn is_secret_name(name: &[u8]) -> bool {
    const PARTS: [&str; 9] = [
        "passw",
        "passphrase",
        "psk",
        "secret",
        "token",
        "credential",
        "private",
        "privkey",
        "wpa",
    ];
    const WORDS: [&str; 6] = ["pass", "pw", "pwd", "pin", "key", "auth"];
    let ends_with = |end: &str| {
        name.len()
            .checked_sub(end.len())
            .and_then(|at| name.get(at..))
            .is_some_and(|last| last.eq_ignore_ascii_case(end.as_bytes()))
    };
    let is_key = ends_with("key") && !ends_with("menukey") && !ends_with("hotkey");
    is_key || PARTS.iter().any(|part| {
        name.windows(part.len())
            .any(|window| window.eq_ignore_ascii_case(part.as_bytes()))
    }) || name
        .split(|byte| !byte.is_ascii_alphanumeric())
        .any(|word| {
            WORDS
                .iter()
                .any(|known| word.eq_ignore_ascii_case(known.as_bytes()))
        })
}

/// Whether the text itself shows that it holds a secret: a private key in PEM form, or a URL with
/// a password.
fn has_secret_value(text: &[u8]) -> bool {
    const PEM: &[u8] = b"PRIVATE KEY-----";
    text.windows(PEM.len())
        .any(|window| window.eq_ignore_ascii_case(PEM))
        || has_url_password(text)
}

/// `scheme://user:password@host`
fn has_url_password(value: &[u8]) -> bool {
    value.windows(3).enumerate().any(|(at, window)| {
        if window != b"://" {
            return false;
        }
        let rest = value.get(at.saturating_add(3)..).unwrap_or(&[]);
        let authority = rest
            .split(|&byte| is_space(byte) || matches!(byte, b'/' | b'\'' | b'"' | b';'))
            .next()
            .unwrap_or(rest);
        let user = authority
            .iter()
            .rposition(|&byte| byte == b'@')
            .and_then(|end| authority.get(..end));
        user.is_some_and(|user| user.contains(&b':'))
    })
}

/// Bytes of a string of the configuration, without its backslashes.
struct Unescaped<'t>(core::slice::Iter<'t, u8>);

impl Iterator for Unescaped<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        match self.0.next() {
            Some(b'\\') => self.0.next().copied(),
            byte => byte.copied(),
        }
    }
}

/// White space of the kernel, with the no-break space of Latin-1.
const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r' | 0xA0)
}

/// One argument as it stands in the command line, quotes included.
struct Word {
    bytes: [u8; MAX_WORD_LEN],
    len: usize,
    /// It is longer than `bytes`.
    is_cut: bool,
}

impl Word {
    /// Collects the next argument. White space ends it, except behind an odd number of quotes.
    fn read(bytes: &mut impl Iterator<Item = u8>) -> Option<Self> {
        let first = bytes.find(|&byte| !is_space(byte))?;
        let mut word = Self {
            bytes: [0; MAX_WORD_LEN],
            len: 0,
            is_cut: false,
        };
        word.push(first);
        let mut is_open = first == b'"';
        let rest = bytes.take_while(|&byte| {
            is_open ^= byte == b'"';
            is_open || !is_space(byte)
        });
        rest.for_each(|byte| word.push(byte));
        Some(word)
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        } else {
            self.is_cut = true;
        }
    }

    /// Name, and value if there is a `=` behind the first byte. A quote in front of the argument
    /// or of its value goes together with one quote at the end.
    fn parts(&self) -> (&[u8], Option<&[u8]>) {
        let raw = self.bytes.get(..self.len).unwrap_or(&[]);
        let inner = raw
            .strip_prefix(b"\"")
            .map(|rest| self.without_last_quote(rest));
        let word = inner.unwrap_or(raw);
        let equals = word.iter().skip(1).position(|&byte| byte == b'=');
        let Some((name, rest)) =
            equals.and_then(|at| word.split_at_checked(at.saturating_add(1)))
        else {
            return (word, None);
        };
        let value = rest.get(1..).unwrap_or(&[]);
        let value = match value.strip_prefix(b"\"") {
            Some(quoted) if inner.is_none() => self.without_last_quote(quoted),
            Some(quoted) => quoted,
            None => value,
        };
        (name, Some(value))
    }

    /// Takes off a quote at the end. The end of a cut word is not known.
    fn without_last_quote<'w>(&self, text: &'w [u8]) -> &'w [u8] {
        match text.strip_suffix(b"\"") {
            Some(rest) if !self.is_cut => rest,
            _ => text,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn found(text: &str) -> Vec<(Option<&'static str>, ArgumentEffect)> {
        let mut all = Vec::new();
        let complete = judge_arguments(text.as_bytes(), false, DeviceStage::Production, |finding| {
            all.push((finding.1, finding.2));
        });
        assert!(complete);
        all
    }

    fn words(text: &str) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        let mut bytes = text.bytes();
        let mut all = Vec::new();
        while let Some(word) = Word::read(&mut bytes) {
            let (name, value) = word.parts();
            all.push((name.to_vec(), value.map(<[u8]>::to_vec)));
        }
        all
    }

    #[test]
    fn names_are_unique() {
        for (index, rule) in RULES.iter().enumerate() {
            assert!(RULES
                .iter()
                .skip(index + 1)
                .all(|other| !same_name(other.name.as_bytes(), rule.name)));
        }
    }

    #[test]
    fn words_are_split_like_in_the_kernel() {
        let word = |name: &str, value: Option<&str>| {
            (
                name.as_bytes().to_vec(),
                value.map(|value| value.as_bytes().to_vec()),
            )
        };
        assert!(words(" \t").is_empty());
        assert_eq!(
            words("a  b=c d=\"e f\" \"g=h i\" \"j\" k\"l m\" =n o="),
            [
                word("a", None),
                word("b", Some("c")),
                word("d", Some("e f")),
                word("g", Some("h i")),
                word("j", None),
                word("k\"l m\"", None),
                word("=n", None),
                word("o", Some("")),
            ]
        );
        assert_eq!(words("\"a=\"b\""), [word("a", Some("b"))]);
        assert_eq!(words("a=\"b\"c d"), [word("a", Some("b\"c")), word("d", None)]);
        assert_eq!(words("a=\"b c"), [word("a", Some("b c"))]);
        assert_eq!(words("a=\" \""), [word("a", Some(" "))]);
        assert_eq!(words("\""), [word("", None)]);
    }

    #[test]
    fn protections() {
        use ArgumentEffect::{AccessControlOff, NotJudged, ProtectionOff};
        assert!(found("quiet mitigations=auto pti=on selinux=1 debugfs=off").is_empty());
        assert_eq!(found("debugfs=on"), [(Some("debugfs"), ProtectionOff)]);
        assert_eq!(
            found("nokaslr mitigations=off selinux=0 selinux=1 module.sig-enforce=0"),
            [
                (Some("nokaslr"), ProtectionOff),
                (Some("mitigations"), ProtectionOff),
                (Some("selinux"), AccessControlOff),
                (Some("module.sig_enforce"), NotJudged),
            ]
        );
        assert_eq!(found("\\\"nokaslr\\\""), [(Some("nokaslr"), ProtectionOff)]);
    }

    #[test]
    fn root_and_init() {
        use ArgumentEffect::{
            InitReplaced, InitShell, NetworkRoot, NotJudged, RootIntegrityNotSeen, RootWritable,
        };
        assert_eq!(
            found("root=/dev/mmcblk0p2 rw"),
            [(Some("rw"), RootWritable)]
        );
        assert_eq!(
            found("root=/dev/mmcblk0p2 rw ro"),
            [(Some("root"), RootIntegrityNotSeen)]
        );
        // With a value, the kernel ignores them.
        assert_eq!(
            found("root=/dev/mmcblk0p2 rw ro=1"),
            [(Some("rw"), RootWritable)]
        );
        assert_eq!(
            found("root=/dev/mmcblk0p2 rw=1"),
            [(Some("root"), RootIntegrityNotSeen)]
        );
        assert!(found("root=/dev/dm-0 roothash=00ff rw").is_empty());
        assert_eq!(
            found("root=/dev/dm-0 dm-mod.create=\\\"r,,,ro,0 8 verity 1 /dev/sda1\\\""),
            [(Some("dm_mod.create"), NotJudged)]
        );
        assert_eq!(
            found("root=/dev/dm-0 dm-mod.create=\\\"r,,,ro,0 8 linear /dev/sda1 0\\\""),
            [
                (Some("dm_mod.create"), NotJudged),
                (Some("root"), RootIntegrityNotSeen),
            ]
        );
        assert_eq!(found("root=/dev/nfs rw"), [(Some("root"), NetworkRoot)]);
        assert_eq!(
            found("init=/bin/sh rdinit=/opt/start init="),
            [(Some("init"), InitShell), (Some("rdinit"), InitReplaced)]
        );
    }

    #[test]
    fn weak_options_of_dm_verity() {
        use ArgumentEffect::{AccessControlOff, NotJudged, ProtectionOff};
        let hash = "0".repeat(64);
        let table = |options: &str| {
            found(&std::format!(
                "root=/dev/dm-0 dm-mod.create=\\\"r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2 \
                 4096 4096 1 1 sha256 {hash} {hash} {options}\\\""
            ))
        };
        let present = (Some("dm_mod.create"), NotJudged);
        assert_eq!(table("1 restart_on_corruption"), [present]);
        assert_eq!(
            table("1 Ignore_Corruption"),
            [(Some("ignore_corruption"), AccessControlOff), present]
        );
        assert_eq!(
            table("1 check_at_most_once"),
            [(Some("check_at_most_once"), ProtectionOff), present]
        );
        // Both, and with mixed spellings.
        assert_eq!(
            found("systemd.verity_root_options=check-at_most-once,ignore-corruption"),
            [
                (Some("ignore_corruption"), AccessControlOff),
                (Some("check_at_most_once"), ProtectionOff),
            ]
        );
        assert!(found("board.note=ignore_corruption").is_empty());
        // The end of a long list is not known.
        let long = "x".repeat(MAX_WORD_LEN);
        assert_eq!(
            found(&std::format!("systemd.verity_usr_options={long},ignore-corruption")),
            [(Some("systemd.verity_usr_options"), ArgumentEffect::TooLong)]
        );
    }

    /// Severity, name and effect of the only finding, or `None` without one.
    fn only(text: &str, stage: DeviceStage) -> Option<ArgumentFinding> {
        let mut all = Vec::new();
        judge_arguments(text.as_bytes(), false, stage, |finding| all.push(finding));
        assert!(all.len() < 2, "{text}");
        all.pop()
    }

    /// The only finding of `name=value` in production.
    fn of(name: &str, value: &str) -> Option<ArgumentFinding> {
        only(&std::format!("{name}={value}"), DeviceStage::Production)
    }

    const fn weaker(name: &'static str, severity: Severity) -> Option<ArgumentFinding> {
        Some((severity, Some(name), WEAKER))
    }

    const fn unclear(name: &'static str) -> Option<ArgumentFinding> {
        Some((Severity::Medium, Some(name), ArgumentEffect::ValueUnclear))
    }

    #[test]
    fn words_that_weaken_and_words_that_do_not() {
        use Severity::{Low, Medium};
        // Name, weak value, harmless value.
        for (name, weak, harmless, severity) in [
            ("kvm-intel.vmentry_l1d_flush", "never", "cond", Medium),
            ("kvm-intel.vmentry_l1d_flush", "never", "always", Medium),
            ("kvm.nx_huge_pages", "off", "auto", Low),
            ("kvm.nx_huge_pages", "off", "force", Low),
            ("proc_mem.force_override", "always", "ptrace", Low),
            ("proc_mem.force_override", "always", "never", Low),
            ("checkreqprot", "1", "0", Medium),
            ("iommu.passthrough", "1", "0", Medium),
            ("iommu.passthrough", "on", "off", Medium),
            ("iommu.strict", "0", "1", Low),
        ] {
            assert_eq!(of(name, weak), weaker(name, severity), "{name}");
            assert_eq!(of(name, harmless), None, "{name}");
            for value in ["", "2", "maybe", "offx"] {
                assert_eq!(of(name, value), unclear(name), "{name}={value}");
            }
            assert!(found(name).is_empty(), "{name}");
        }
        assert_eq!(of("nobp", "0"), weaker("nobp", Medium));
        assert_eq!(of("nobp", "1"), unclear("nobp"));
    }

    #[test]
    fn memory_and_its_debugging() {
        use Severity::{Low, Medium};
        let gap = "stack_guard_gap";
        for value in ["0", "255", "0xff"] {
            assert_eq!(of(gap, value), weaker(gap, Medium), "{value}");
        }
        for value in ["256", "0x100", "1024"] {
            assert_eq!(of(gap, value), None, "{value}");
        }
        assert_eq!(of(gap, "1M"), unclear(gap));

        for name in ["slab_debug", "slub_debug"] {
            assert_eq!(only(name, DeviceStage::Production), weaker(name, Medium));
            for value in ["FZ", "", "P,dentry"] {
                assert_eq!(of(name, value), weaker(name, Medium), "{name}={value}");
            }
            assert_eq!(of(name, "-"), unclear(name));
        }

        assert_eq!(of("init_on_free", "0"), weaker("init_on_free", Low));
        assert_eq!(of("init_on_free", "1"), None);
        assert_eq!(of("kasan", "off"), weaker("kasan", Medium));
        assert_eq!(of("kasan", "on"), None);
        let hash = "debug_boot_weak_hash";
        assert_eq!(only(hash, DeviceStage::Production), weaker(hash, Low));
    }

    #[test]
    fn iommu_and_trusted_keys() {
        use Severity::Medium;
        for value in ["off", "pt", "soft", "force,pt"] {
            assert_eq!(of("iommu", value), weaker("iommu", Medium), "{value}");
        }
        for value in ["force", "nopt", "nobypass", ""] {
            assert_eq!(of("iommu", value), None, "{value}");
        }
        for name in ["intel_iommu", "amd_iommu"] {
            assert_eq!(of(name, "off"), weaker(name, Medium));
            assert_eq!(of(name, "on"), None);
        }
        for name in ["trusted.debug", "trusted.dcp_skip_zk_test"] {
            assert_eq!(of(name, "1"), weaker(name, Medium));
            assert_eq!(only(name, DeviceStage::Production), weaker(name, Medium));
            assert_eq!(of(name, "0"), None);
        }
    }

    #[test]
    fn isolation_of_devices() {
        use Severity::{Low, Medium};
        let bypass = "arm-smmu.disable_bypass";
        for value in ["0", "n", "off"] {
            assert_eq!(of(bypass, value), weaker(bypass, Medium), "{value}");
        }
        assert_eq!(of(bypass, "1"), None);
        assert!(found(bypass).is_empty());

        for (name, value) in [
            ("intremap", "off"),
            ("intremap", "nosid"),
            ("intremap", "no_x2apic_optout,off"),
            ("pci", "disable_acs_redir=0000:00:1c.0"),
            ("pci", "nomsi,disable_acs_redir=pci:1af4:1;pci:1af4:2"),
            ("efi", "debug,no_disable_early_pci_dma"),
            ("intel_iommu", "on,nobounce"),
        ] {
            assert_eq!(of(name, value), weaker(name, Low), "{name}={value}");
        }
        let remapping = "nointremap";
        assert_eq!(only(remapping, DeviceStage::Production), weaker(remapping, Low));
        for (name, value) in [
            ("intremap", "on"),
            ("intremap", "nopost"),
            ("pci", "nomsi"),
            ("pci", "disable_acs_redir"),
            ("efi", "debug,disable_early_pci_dma"),
        ] {
            assert_eq!(of(name, value), None, "{name}={value}");
        }
    }

    #[test]
    fn hardening_of_the_build_that_is_undone() {
        use Severity::Low;
        for name in ["slab_merge", "slub_merge", "nopku"] {
            assert_eq!(only(name, DeviceStage::Production), weaker(name, Low));
        }
        assert_eq!(of("mem_encrypt", "off"), weaker("mem_encrypt", Low));
        assert_eq!(of("mem_encrypt", "on"), None);
        assert!(found("slab_nomerge").is_empty());
    }

    #[test]
    fn values_that_mean_off() {
        use Severity::{High, Medium};
        for value in ["0", "OFF", "No", "false", "disable", "D"] {
            assert_eq!(of("kpti", value), weaker("kpti", Medium), "{value}");
        }
        assert_eq!(of("kpti", "on"), None);
        let verity = "systemd.verity";
        assert_eq!(of(verity, "no"), Some((High, Some(verity), NO_ACCESS_CONTROL)));
        assert_eq!(of(verity, "disable"), None);
    }

    #[test]
    fn a_part_of_a_protection() {
        use Severity::{Low, Medium};
        for (name, value) in [
            ("spectre_bhi", "vmexit"),
            ("spec_rstack_overflow", "microcode"),
            ("spec_rstack_overflow", "ibpb-vmexit"),
            ("tsa", "user"),
            ("tsa", "vm"),
            ("indirect_target_selection", "vmexit"),
            ("rodata", "noalias"),
            ("intel_iommu", "igfx_off"),
            ("intel_iommu", "on,tboot_noforce"),
        ] {
            assert_eq!(of(name, value), weaker(name, Low), "{name}={value}");
        }
        assert_eq!(of("intel_iommu", "igfx_off,off"), weaker("intel_iommu", Medium));
        for (name, value) in [
            ("spectre_bhi", "on"),
            ("spec_rstack_overflow", "safe-ret"),
            ("spec_rstack_overflow", "ibpb"),
            ("tsa", "on"),
            ("indirect_target_selection", "stuff"),
            ("rodata", "on"),
            ("spectre_v2_user", "prctl"),
            ("l1tf", "flush"),
        ] {
            assert_eq!(of(name, value), None, "{name}={value}");
        }
        for (name, _) in PARTIAL {
            assert!(RULES.iter().any(|rule| rule.name == name), "{name}");
        }
    }

    #[test]
    fn loadpin_and_requests_for_signatures() {
        use Severity::{High, Info, Low};
        let not_judged = |name| Some((Info, Some(name), ArgumentEffect::NotJudged));
        for name in ["loadpin.enforce", "loadpin.enabled"] {
            assert_eq!(of(name, "0"), Some((High, Some(name), NO_ACCESS_CONTROL)));
            assert_eq!(of(name, "1"), None);
        }
        let exclude = "loadpin.exclude";
        assert_eq!(of(exclude, "kernel-module"), weaker(exclude, Low));
        assert_eq!(of(exclude, ""), None);

        for name in ["module.sig_enforce", "dm_verity.require_signatures"] {
            assert_eq!(of(name, "0"), not_judged(name));
            assert_eq!(of(name, "1"), None);
            assert!(found(name).is_empty());
        }
        let keyring = "bpf.keyring_unsealed";
        assert_eq!(of(keyring, "1"), not_judged(keyring));
        assert_eq!(of(keyring, "0"), None);
        let skipped = "initcall_blacklist";
        assert_eq!(of(skipped, "some_init"), not_judged(skipped));
    }

    #[test]
    fn names_with_the_module_in_front() {
        use ArgumentEffect::{Console, Debugger, Verbose};
        for (short, long, value, effect) in [
            ("apparmor", "apparmor.enabled", "0", NO_ACCESS_CONTROL),
            ("kgdboc", "kgdboc.kgdboc", "ttyS0", Debugger),
            ("netconsole", "netconsole.netconsole", "@/,@192.0.2.1/", Console),
            ("ignore_loglevel", "printk.ignore_loglevel", "1", Verbose),
        ] {
            assert_eq!(found(&std::format!("{short}={value}")), [(Some(short), effect)]);
            assert_eq!(found(&std::format!("{long}={value}")), [(Some(long), effect)]);
        }
        assert_eq!(of("apparmor.enabled", "N"), of("apparmor.enabled", "0"));
        assert_eq!(of("apparmor.enabled", "Y"), None);
        assert_eq!(of("printk.ignore_loglevel", "0"), None);
    }

    #[test]
    fn quotes_that_are_not_closed() {
        let open = (None::<&'static str>, ArgumentEffect::QuoteOpen);
        assert_eq!(found("note=\\\"a selinux=0"), [open]);
        // The third one opens again. A single quote is an ordinary character.
        assert_eq!(found("a=\\\"b\\\"\\\"c"), [open]);
        for text in ["", "a='b", "a=\\\"b\\\"", "\\\"a=b c\\\" d"] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn lists_with_commas() {
        for value in ["off", "warn", "kcfi,warn", "auto,off", "warn,norand"] {
            let weaker = [(Some("cfi"), WEAKER)];
            assert_eq!(found(&std::format!("cfi={value}")), weaker, "{value}");
        }
        for value in ["", "auto", "kcfi,norand", "offx", "warning"] {
            assert!(found(&std::format!("cfi={value}")).is_empty(), "{value}");
        }
        assert_eq!(
            found("noexec=off arm64.nogcs ipe.enforce=0"),
            [
                (Some("noexec"), WEAKER),
                (Some("arm64.nogcs"), WEAKER),
                (Some("ipe.enforce"), NO_ACCESS_CONTROL),
            ]
        );
        assert!(found("noexec=on ipe.enforce=1").is_empty());
    }

    #[test]
    fn selinux_and_apparmor_take_a_number() {
        use ArgumentEffect::{AccessControlOff, ValueUnclear};
        for name in ["selinux", "enforcing", "apparmor"] {
            for value in ["0", "00", "0x0"] {
                let off = [(Some(name), AccessControlOff)];
                assert_eq!(found(&std::format!("{name}={value}")), off, "{value}");
            }
            for value in ["1", "01", "0x1"] {
                assert!(found(&std::format!("{name}={value}")).is_empty(), "{value}");
            }
            for value in ["no", "off", "on", "false", "08", "2", "-1", ""] {
                let unclear = [(Some(name), ValueUnclear)];
                assert_eq!(found(&std::format!("{name}={value}")), unclear, "{value}");
            }
            assert!(found(name).is_empty());
        }
    }

    #[test]
    fn kernel_numbers() {
        for (text, number) in [
            ("0", 0),
            ("0X00", 0),
            ("10", 10),
            ("010", 8),
            ("0x1fF", 511),
            ("4294967295", u32::MAX),
        ] {
            assert_eq!(kernel_number(text.as_bytes()), Some(number), "{text}");
        }
        for bad in ["", "no", "-1", "+1", "08", "0x", "0x1g", "4294967296"] {
            assert_eq!(kernel_number(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn sysrq_has_one_scale() {
        use Severity::{Info, Low, Medium};
        for (text, name, by_value) in [
            ("sysrq_always_enabled", "sysrq_always_enabled", Medium),
            ("sysctl.kernel.sysrq=1", SYSRQ, Medium),
            ("sysctl/kernel/sysrq=0x1ff", SYSRQ, Medium),
            ("sysctl.kernel.sysrq=510", SYSRQ, Medium),
            ("sysctl.kernel.sysrq=8", SYSRQ, Medium),
            ("sysctl.kernel.sysrq=64", SYSRQ, Medium),
            // The lowest bit has no documented meaning in a mask.
            ("sysctl.kernel.sysrq=17", SYSRQ, Low),
            // Everything but 8, 64 and the lowest bit.
            ("sysctl.kernel.sysrq=0x1b6", SYSRQ, Low),
            ("sysctl.kernel.sysrq=176", SYSRQ, Info),
        ] {
            let expected = |severity| Some((severity, Some(name), ArgumentEffect::SysRq));
            for stage in [DeviceStage::Production, DeviceStage::Unknown] {
                assert_eq!(only(text, stage), expected(by_value), "{text}");
            }
            assert_eq!(only(text, DeviceStage::Development), expected(Info), "{text}");
        }
        assert_eq!(only("sysctl.kernel.sysrq=0", DeviceStage::Production), None);
        for value in ["", "512", "-1", "on", "010"] {
            let text = std::format!("sysctl.kernel.sysrq={value}");
            let unclear = Some((Medium, Some(SYSRQ), ArgumentEffect::ValueUnclear));
            assert_eq!(only(&text, DeviceStage::Development), unclear, "{text}");
        }
    }

    #[test]
    fn settings_with_one_number() {
        use Severity::{High, Low, Medium};
        for (setting, severities) in [
            (RANDOMIZE, [Some(Medium), Some(Low), None]),
            (BPF, [Some(Medium), None, None]),
            (DUMPABLE, [None, Some(High), Some(Low)]),
        ] {
            for (value, by_value) in ["0", "1", "2"].into_iter().zip(severities) {
                let text = std::format!("{setting}={value}");
                let expected = by_value.map(|severity| (severity, Some(setting), WEAKER));
                assert_eq!(only(&text, DeviceStage::Production), expected, "{text}");
            }
        }
        for setting in [SYMLINKS, HARDLINKS] {
            let of = |value: &str| {
                only(&std::format!("{setting}={value}"), DeviceStage::Production)
            };
            assert_eq!(of("0"), Some((Medium, Some(setting), WEAKER)));
            assert_eq!(of("1"), None);
            let unclear = (Medium, Some(setting), ArgumentEffect::ValueUnclear);
            assert_eq!(of("2"), Some(unclear));
        }
        for text in [
            "sysctl.vm.swappiness=1",
            "sysctl/vm/swappiness=1",
            "sysctl.fs.suid-dumpable=1",
            "sysctl.kernel.sysrq",
        ] {
            let other = (Severity::Info, Some("sysctl.*"), ArgumentEffect::NotJudged);
            assert_eq!(only(text, DeviceStage::Production), Some(other), "{text}");
        }
        assert_eq!(only("sysctlx.kernel.sysrq=1", DeviceStage::Production), None);
    }

    #[test]
    fn tpm_keyring_and_cpu_features() {
        use ArgumentEffect::{NotJudged, ProtectionOff};
        for value in ["all", "bcfi", "fcfi"] {
            let weaker = [(Some("riscv_nousercfi"), ProtectionOff)];
            assert_eq!(found(&std::format!("riscv_nousercfi={value}")), weaker);
        }
        let tpm = [(Some("tpm.disable_pcr_integrity"), ProtectionOff)];
        assert_eq!(found("tpm.disable_pcr_integrity=1"), tpm);
        assert_eq!(found("tpm.disable_pcr_integrity"), tpm);
        assert_eq!(
            found("dm-verity.keyring_unsealed=1 clearcpuid=smap"),
            [
                (Some("dm_verity.keyring_unsealed"), NotJudged),
                (Some("clearcpuid"), NotJudged),
            ]
        );
        assert!(found("tpm.disable_pcr_integrity=0 dm_verity.keyring_unsealed=0").is_empty());
    }

    #[test]
    fn debuggers() {
        for (text, name) in [
            ("kgdboc=ttyS0", "kgdboc"),
            ("kgdboc_earlycon", "kgdboc_earlycon"),
            ("ekgdboc=kbd", "ekgdboc"),
            ("kgdbdbgp=0", "kgdbdbgp"),
            ("kgdbwait", "kgdbwait"),
            ("xmon", "xmon"),
            ("xmon=ro", "xmon"),
            ("xmon=nobt", "xmon"),
            ("ohci1394_dma=early", "ohci1394_dma"),
            ("firewire_ohci.remote_dma=1", "firewire_ohci.remote_dma"),
        ] {
            assert_eq!(found(text), [(Some(name), ArgumentEffect::Debugger)], "{text}");
        }
        assert!(found("xmon=off firewire_ohci.remote_dma=0").is_empty());
    }

    #[test]
    fn console_that_nobody_names() {
        let found = |text: &str, is_alone| {
            let mut count = 0;
            judge_arguments(text.as_bytes(), is_alone, DeviceStage::Unknown, |finding| {
                if finding.2 == ArgumentEffect::ConsoleByDefault {
                    count += 1;
                }
            });
            count
        };
        assert_eq!(found("quiet", true), 1);
        assert_eq!(found("quiet console", true), 1);
        assert_eq!(found("quiet -- console=null", true), 1);
        assert_eq!(found("quiet", false), 0);
        for text in ["console=", "console=null", "console=ttyS0"] {
            assert_eq!(found(text, true), 0);
        }
    }

    #[test]
    fn words_for_init() {
        use ArgumentEffect::{Console, MaintenanceShell};
        assert_eq!(
            found("console=ttyS0 console= -- single nokaslr"),
            [(Some("console"), Console), (Some("single"), MaintenanceShell)]
        );
        assert_eq!(
            found("systemd.unit=rescue.target rd.systemd.unit=a.target"),
            [
                (Some("systemd.unit"), MaintenanceShell),
                (Some("rd.systemd.unit"), ArgumentEffect::NotJudged),
            ]
        );
    }

    #[test]
    fn programs_read_what_is_after_two_dashes() {
        use ArgumentEffect::{InitShell, RootIntegrityNotSeen, RootWritable, Secret, TooLong};
        for (text, name, effect) in [
            ("-- init=/bin/sh", Some("init"), InitShell),
            ("-- systemd.unit=rescue.target", Some("systemd.unit"), SHELL),
            ("-- systemd.debug_shell", Some("systemd.debug_shell"), SHELL),
            ("-- rd.shell=1", Some("rd.shell"), SHELL),
            ("-- break=premount", Some("break"), SHELL),
            ("-- systemd.verity=0", Some("systemd.verity"), NO_ACCESS_CONTROL),
            (
                "-- systemd.verity_root_options=ignore-corruption",
                Some("ignore_corruption"),
                NO_ACCESS_CONTROL,
            ),
            ("root=/dev/sda1 ro -- rw", Some("rw"), RootWritable),
            ("root=/dev/sda1 rw -- ro", Some("rw"), RootWritable),
            ("-- root=/dev/sda1", Some("root"), RootIntegrityNotSeen),
            ("-- wifi_psk=x", None, Secret),
        ] {
            assert_eq!(found(text), [(name, effect)], "{text}");
        }
        // The kernel stops there.
        let words = "-- nokaslr selinux=0 rdinit=/bin/sh systemd.debug_shell=0 rd.shell=0";
        assert!(found(words).is_empty());

        // The end of a long word is not known here either.
        let long = "x".repeat(MAX_WORD_LEN);
        let url = std::format!("-- a=http://b:{long}@192.0.2.1/");
        assert_eq!(found(&url), [(None::<&'static str>, TooLong)]);
        assert!(found(&std::format!("-- a={long}")).is_empty());
    }

    #[test]
    fn secrets() {
        let secret = [(None::<&'static str>, ArgumentEffect::Secret)];
        for text in [
            "wifi_psk=x",
            "devicekey=x",
            "board.KEY=x",
            "url=http://user:x@192.0.2.1/a",
            "adminPassword=\\\"x y\\\"",
            "http://user:x@192.0.2.1/a",
            "-- http://user:x@192.0.2.1/a",
            concat!("note=\\\"-----BEGIN ", "PRIVATE KEY-----\\\""),
        ] {
            assert_eq!(found(text), secret, "{text}");
        }
        for text in [
            "wifi_psk=",
            "keyboard=x",
            "hotkey=x",
            "url=http://192.0.2.1:80/a@b",
            "note=\\\"http://192.0.2.1:80 a@b\\\"",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn long_words() {
        let long = "x".repeat(MAX_WORD_LEN);
        assert!(found(&long).is_empty());
        assert_eq!(
            found(&std::format!("{long}x")),
            [(None::<&'static str>, ArgumentEffect::TooLong)]
        );
        assert!(found(&std::format!("a={long}")).is_empty());
        assert_eq!(
            found(&std::format!("a=http://b:{long}@192.0.2.1/")),
            [(None::<&'static str>, ArgumentEffect::TooLong)]
        );
        assert_eq!(
            found(&std::format!("init=/{long}/sh")),
            [
                (Some("init"), ArgumentEffect::InitReplaced),
                (Some("init"), ArgumentEffect::TooLong),
            ]
        );
    }

    #[test]
    fn number_of_words_is_limited() {
        let exact = "a ".repeat(MAX_ARGUMENTS);
        let judge =
            |text: &str| judge_arguments(text.as_bytes(), false, DeviceStage::Unknown, |_| {});
        assert!(judge(&exact));
        assert!(!judge(&std::format!("{exact}a")));
    }

    #[test]
    fn severity_depends_on_the_stage() {
        let of = |stage| severity(ArgumentEffect::Console, stage);
        assert_eq!(of(DeviceStage::Production), Severity::Medium);
        assert_eq!(of(DeviceStage::Unknown), Severity::Low);
        assert_eq!(of(DeviceStage::Development), Severity::Info);
        let of = |stage| severity(ArgumentEffect::Debugger, stage);
        assert_eq!(of(DeviceStage::Production), Severity::High);
        assert_eq!(of(DeviceStage::Unknown), Severity::High);
        assert_eq!(of(DeviceStage::Development), Severity::Info);
    }
}
