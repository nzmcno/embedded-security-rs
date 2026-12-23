//! Linux kernel arguments: how they are split, and which ones matter for this audit.
//!
//! Source of the table: `admin-guide/kernel-parameters` of the kernel documentation, except where a comment
//! names another one. The severities are the judgement of this project. The table is the one of
//! `embedded-sec-uboot-env-audit` of the same repository, so that both give the same answer.

use crate::finding::Severity;
use crate::text::contains_ignore_case;

/// What a matching parameter means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Starts a shell or a rescue mode.
    MaintenanceShell,
    /// A protection is switched off.
    ProtectionOff(Severity),
    /// Kernel debugger.
    Debugger,
    /// Functions of the SysRq key, with the severity of the strongest one.
    SysRq(Severity),
    /// The root file system comes from the network.
    NetworkRoot,
    /// A kernel console.
    Console,
    /// More messages than usual.
    Verbose,
    /// Has an effect that is not judged here.
    NotJudged,
    /// The value has no documented meaning.
    ValueUnclear,
}

/// When a parameter matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// Always.
    Present,
    /// Present without a value that means "off".
    NotOff,
    /// Present, unless the value is one of these.
    Unless(&'static [&'static str]),
    /// The value means "off" for a boolean parameter, see [`is_off`].
    Off,
    /// The value is the number 0. The number 1 means "on". Nothing else has a documented meaning, words such
    /// as "no" included: the kernel may keep its default.
    Zero,
    /// The value begins with one of these.
    Starts(&'static [&'static str]),
    /// The value is a list with commas, and one of these is in it.
    Lists(&'static [&'static str]),
    /// The value is a list with commas, and a part of it begins with one of these.
    ListStarts(&'static [&'static str]),
    /// There is a value, and it is none of these.
    Except(&'static [&'static str]),
    /// The value is one of the first words. The second words are harmless. Nothing else has a documented
    /// meaning.
    Words(&'static [&'static str], &'static [&'static str]),
    /// The value is a number below this one. Anything but a number has no documented meaning.
    Below(u32),
    /// Always, but the documentation does not settle what these values do.
    Unsettled(&'static [&'static str]),
}

struct Rule {
    name: &'static str,
    when: When,
    effect: Effect,
}

const fn rule(name: &'static str, when: When, effect: Effect) -> Rule {
    Rule { name, when, effect }
}

/// Parameters that take words compare them with "off". Their other values can begin with the same
/// letters as "no" or "false", such as "full".
const OFF_WORD: When = When::Starts(&["off"]);

/// Level 7 and everything above it print debug messages.
const HIGH_LOG_LEVELS: &[&str] = &["7", "8", "9", "10", "11", "12", "13", "14", "15"];

const WEAKER: Effect = Effect::ProtectionOff(Severity::Medium);
/// A part of a protection is off, or one that few devices rely on. `docs/design.md` has the reasons.
const SLIGHTLY_WEAKER: Effect = Effect::ProtectionOff(Severity::Low);
const NO_ACCESS_CONTROL: Effect = Effect::ProtectionOff(Severity::High);

const RULES: &[Rule] = &[
    // systemd, kernel-command-line(7).
    rule("single", When::Present, Effect::MaintenanceShell),
    rule("s", When::Present, Effect::MaintenanceShell),
    rule("S", When::Present, Effect::MaintenanceShell),
    rule("1", When::Present, Effect::MaintenanceShell),
    rule("-b", When::Present, Effect::MaintenanceShell),
    rule("emergency", When::Present, Effect::MaintenanceShell),
    rule("rescue", When::Present, Effect::MaintenanceShell),
    rule("rd.emergency", When::Present, Effect::MaintenanceShell),
    rule("rd.rescue", When::Present, Effect::MaintenanceShell),
    rule("systemd.debug_shell", When::NotOff, Effect::MaintenanceShell),
    rule("systemd.break", When::Present, Effect::MaintenanceShell),
    rule("rd.systemd.break", When::Present, Effect::MaintenanceShell),
    // dracut.cmdline(7) and initramfs-tools(7).
    rule("rd.break", When::Present, Effect::MaintenanceShell),
    rule("rd.shell", When::NotOff, Effect::MaintenanceShell),
    rule("break", When::Present, Effect::MaintenanceShell),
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
    rule("hardened_usercopy", When::Off, WEAKER),
    rule("riscv_nousercfi", When::Starts(&["all", "bcfi", "fcfi"]), WEAKER),
    // Protects the bus to the TPM.
    rule("tpm.disable_pcr_integrity", When::NotOff, WEAKER),
    // Every function, also if the kernel was built with a stricter default.
    rule("debugfs", When::Starts(&["on"]), WEAKER),
    rule("audit", When::Off, WEAKER),
    // For s390. No value but 0 is documented, in the list of `mitigations=off`.
    rule("nobp", When::Words(&["0"], &[]), WEAKER),
    rule("kvm-intel.vmentry_l1d_flush", When::Words(&["never"], &["cond", "always"]), WEAKER),
    // A guest can then stop the host, no more than that.
    rule("kvm.nx_huge_pages", When::Words(&["off"], &["auto", "force"]), SLIGHTLY_WEAKER),
    // `dev-tools/kasan`: a protection in the mode with hardware tags.
    rule("kasan", OFF_WORD, WEAKER),
    rule("init_on_free", When::Off, SLIGHTLY_WEAKER),
    // In pages. The default is 256.
    rule("stack_guard_gap", When::Below(256), WEAKER),
    // Since 6.12. `always` is the default up to 7.0, `ptrace` in 7.4.
    rule("proc_mem.force_override", When::Words(&["always"], &["ptrace", "never"]), SLIGHTLY_WEAKER),
    // Works up to 6.1. Later kernels have lost the function.
    rule("checkreqprot", When::Words(&["1"], &["0"]), WEAKER),
    // They imply `no_hash_pointers`, says the documentation since 6.18. `-` switches the debugging off, and
    // nothing is said about the hashing then. `slub_debug` is the old name.
    rule("slab_debug", When::Unsettled(&["-"]), WEAKER),
    rule("slub_debug", When::Unsettled(&["-"]), WEAKER),
    rule("debug_boot_weak_hash", When::Present, SLIGHTLY_WEAKER),
    // Kconfig help of SLAB_MERGE_DEFAULT: an overflow then reaches objects of other caches.
    rule("slab_merge", When::Present, SLIGHTLY_WEAKER),
    rule("slub_merge", When::Present, SLIGHTLY_WEAKER),
    // Up to 6.6, a kernel could be built with encryption on by default.
    rule("mem_encrypt", OFF_WORD, SLIGHTLY_WEAKER),
    rule("nopku", When::Present, SLIGHTLY_WEAKER),
    // Without the IOMMU, a device reaches all memory. `soft` goes around it with a buffer.
    rule("iommu", When::Lists(&["off", "pt", "soft"]), WEAKER),
    rule("iommu.passthrough", When::Words(&["1", "on"], &["0", "off"]), WEAKER),
    rule("iommu.strict", When::Words(&["0"], &["1"]), SLIGHTLY_WEAKER),
    rule("intel_iommu", When::Lists(&["off"]), WEAKER),
    rule("amd_iommu", When::Lists(&["off"]), WEAKER),
    // Kconfig help of the Arm SMMU: devices that Linux did not attach then get past it.
    rule("arm-smmu.disable_bypass", When::Off, WEAKER),
    // Memory stays protected, but a device can send interrupts that are not its own.
    rule("intremap", When::Lists(&["off", "nosid"]), SLIGHTLY_WEAKER),
    rule("nointremap", When::Present, SLIGHTLY_WEAKER),
    // The named devices are no longer isolated from each other.
    rule("pci", When::ListStarts(&["disable_acs_redir="]), SLIGHTLY_WEAKER),
    // Undoes EFI_DISABLE_PCI_DMA, for the time until Linux has set up the IOMMU.
    rule("efi", When::Lists(&["no_disable_early_pci_dma"]), SLIGHTLY_WEAKER),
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
    rule("loadpin.exclude", When::Except(&[""]), SLIGHTLY_WEAKER),
    rule("ima_appraise", When::Starts(&["off", "log", "fix"]), NO_ACCESS_CONTROL),
    rule("evm", When::Starts(&["fix"]), NO_ACCESS_CONTROL),
    // systemd-veritysetup-generator(8). Without it `roothash=` has no effect.
    rule("systemd.verity", When::Off, NO_ACCESS_CONTROL),
    rule("rd.systemd.verity", When::Off, NO_ACCESS_CONTROL),
    // Debugging.
    rule("kgdboc", When::Present, Effect::Debugger),
    rule("kgdboc.kgdboc", When::Present, Effect::Debugger),
    rule("kgdboc_earlycon", When::Present, Effect::Debugger),
    rule("ekgdboc", When::Present, Effect::Debugger),
    rule("kgdbdbgp", When::Present, Effect::Debugger),
    rule("kgdbwait", When::Present, Effect::Debugger),
    // The debugger of PowerPC. `nobt` begins like "no", but only turns a backtrace off (Kconfig).
    rule("xmon", When::Unless(&["off"]), Effect::Debugger),
    // Memory over FireWire, `core-api/debugging-via-ohci1394`.
    rule("ohci1394_dma", When::Starts(&["early"]), Effect::Debugger),
    rule("firewire_ohci.remote_dma", When::NotOff, Effect::Debugger),
    // Every function, whatever `kernel.sysrq` says.
    rule("sysrq_always_enabled", When::Present, Effect::SysRq(Severity::Medium)),
    // Network root.
    rule("nfsroot", When::Present, Effect::NetworkRoot),
    rule("cifsroot", When::Present, Effect::NetworkRoot),
    rule("root", When::Starts(&["/dev/nfs", "/dev/cifs", "nfs", "cifs"]), Effect::NetworkRoot),
    // Consoles and messages. `console=` and `console=null` mean "no console".
    rule("console", When::Except(&["", "null", "ttynull"]), Effect::Console),
    rule("earlycon", When::Present, Effect::Console),
    rule("earlyprintk", When::Present, Effect::Console),
    rule("netconsole", When::Present, Effect::Console),
    rule("netconsole.netconsole", When::Present, Effect::Console),
    rule("debug", When::Present, Effect::Verbose),
    rule("ignore_loglevel", When::Present, Effect::Verbose),
    rule("printk.ignore_loglevel", When::NotOff, Effect::Verbose),
    rule("initcall_debug", When::Present, Effect::Verbose),
    rule("loglevel", When::Starts(HIGH_LOG_LEVELS), Effect::Verbose),
    // Judging these needs more than the command line.
    rule("lsm", When::Present, Effect::NotJudged),
    rule("security", When::Present, Effect::NotJudged),
    rule("bootconfig", When::Present, Effect::NotJudged),
    // User space can add keys. What that means depends on what it does before it closes the keyring.
    rule("dm_verity.keyring_unsealed", When::NotOff, Effect::NotJudged),
    rule("bpf.keyring_unsealed", When::NotOff, Effect::NotJudged),
    // Documented in 7.0, not in 7.4. The effect depends on the CPU feature that is named.
    rule("clearcpuid", When::Present, Effect::NotJudged),
    // The effect depends on the function that is named.
    rule("initcall_blacklist", When::Present, Effect::NotJudged),
    // Both can only ask for signatures. If the build asks for them, "off" changes nothing.
    rule("module.sig_enforce", When::Off, Effect::NotJudged),
    rule("dm_verity.require_signatures", When::Off, Effect::NotJudged),
];

/// Values that leave a part of the protection on, or let some devices around it. Each is compared with the
/// parts of a list with commas. The names are in [`RULES`] as well.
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

/// The settings of `/proc/sys` that are judged, with the severities of `embedded-sec-sysctl-config-audit`.
/// One number decides each of them. The table is small on purpose; all other settings give "not judged", also
/// some that are Medium in that crate.
const SETTINGS: [&str; 6] = [SYSRQ, RANDOMIZE, BPF, DUMPABLE, SYMLINKS, HARDLINKS];

/// All documented bits of `kernel.sysrq`, see `admin-guide/sysrq`.
const SYSRQ_BITS: u32 = 0x1ff;
/// Dumps of processes, and signals to them.
const SYSRQ_STRONG_BITS: u32 = 8 | 64;
/// Sync, remount read-only, restart: for a clean end of a system that hangs.
const SYSRQ_RESTART_BITS: u32 = 16 | 32 | 128;

/// Judges a parameter by the table. Hyphen and underscore are equal in names. `None` if the parameter is
/// not in the table or has a harmless value.
pub(crate) fn judge(name: &[u8], value: Option<&[u8]>) -> Option<(&'static str, Effect)> {
    if let Some([b'.' | b'/', ..]) = name.strip_prefix(b"sysctl") {
        return judge_sysctl(name, value);
    }
    for unit in ["systemd.unit", "rd.systemd.unit"] {
        if same_name(name, unit) {
            return Some((unit, judge_unit(value.unwrap_or(&[]))));
        }
    }
    let rule = RULES.iter().find(|rule| same_name(name, rule.name))?;
    let matches = match (rule.when, value) {
        (When::Present, _) | (When::NotOff | When::Unless(_) | When::Unsettled(_), None) => true,
        (When::NotOff, Some(value)) => !is_no(value),
        (_, None) => false,
        (When::Off, Some(value)) => is_off(rule.name, value),
        (When::Zero, Some(value)) => match kernel_number(value) {
            Some(0) => true,
            Some(1) => false,
            _ => return Some((rule.name, Effect::ValueUnclear)),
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
                return Some((rule.name, Effect::ValueUnclear));
            }
            is_weak
        }
        (When::Below(limit), Some(value)) => match kernel_number(value) {
            Some(number) => number < limit,
            None => return Some((rule.name, Effect::ValueUnclear)),
        },
        (When::Unsettled(list), Some(value)) => {
            if is_one_of(value, list) {
                return Some((rule.name, Effect::ValueUnclear));
            }
            true
        }
    };
    if matches {
        Some((rule.name, rule.effect))
    } else if value.is_some_and(|value| is_partial(rule.name, value)) {
        Some((rule.name, SLIGHTLY_WEAKER))
    } else {
        None
    }
}

/// `true` if the value is one of [`PARTIAL`]. `name` is the one of a rule.
fn is_partial(name: &str, value: &[u8]) -> bool {
    PARTIAL
        .iter()
        .any(|(known, words)| *known == name && has_part(value, words))
}

fn is_one_of(value: &[u8], words: &[&str]) -> bool {
    words.iter().any(|word| word.as_bytes() == value)
}

/// `true` if a list with commas has one of the words.
fn has_part(value: &[u8], words: &[&str]) -> bool {
    value.split(|byte| *byte == b',').any(|part| is_one_of(part, words))
}

/// `true` if a part of a list with commas begins with one of the words.
fn has_part_with_start(value: &[u8], words: &[&str]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|part| words.iter().any(|word| part.starts_with(word.as_bytes())))
}

/// `true` if the value switches a boolean parameter off. Since 7.0 the kernel also takes a `d`, as in
/// "disable", for "no". The version is not known here, so it counts for every kernel. systemd does not know
/// that word.
fn is_off(name: &str, value: &[u8]) -> bool {
    is_no(value) || (matches!(value, [b'd' | b'D', ..]) && !is_for_user_space(name.as_bytes()))
}

fn judge_unit(unit: &[u8]) -> Effect {
    let rescue = ["rescue", "emergency", "debug", "runlevel1"]
        .iter()
        .any(|part| contains_ignore_case(unit, part.as_bytes()));
    if rescue {
        Effect::MaintenanceShell
    } else {
        Effect::NotJudged
    }
}

/// `sysctl.NAME=VALUE` writes to `/proc/sys` before init starts. `name` includes `sysctl`.
fn judge_sysctl(name: &[u8], value: Option<&[u8]>) -> Option<(&'static str, Effect)> {
    let setting = SETTINGS.into_iter().find(|known| same_setting(name, known));
    let (Some(setting), Some(value)) = (setting, value) else {
        return Some(("sysctl.*", Effect::NotJudged));
    };
    let effect = match setting_number(value) {
        Some(number) => judge_setting(setting, number)?,
        None => Effect::ValueUnclear,
    };
    Some((setting, effect))
}

/// `setting` is an entry of [`SETTINGS`]. `None` for a good value.
fn judge_setting(setting: &'static str, number: u32) -> Option<Effect> {
    Some(match (setting, number) {
        (SYSRQ | DUMPABLE, 0)
        | (RANDOMIZE, 2)
        | (BPF, 1 | 2)
        | (SYMLINKS | HARDLINKS, 1) => return None,
        (SYSRQ, 1..=SYSRQ_BITS) => Effect::SysRq(sysrq_severity(number)),
        (RANDOMIZE | BPF | SYMLINKS | HARDLINKS, 0) => WEAKER,
        (RANDOMIZE, 1) | (DUMPABLE, 2) => Effect::ProtectionOff(Severity::Low),
        // The kernel documentation calls it insecure.
        (DUMPABLE, 1) => Effect::ProtectionOff(Severity::High),
        _ => Effect::ValueUnclear,
    })
}

/// Severity of a value of `kernel.sysrq` that is not 0. The key needs a keyboard or a serial console and gives
/// no shell, so it is Medium at most.
const fn sysrq_severity(mask: u32) -> Severity {
    if mask == 1 || mask & SYSRQ_STRONG_BITS != 0 {
        Severity::Medium
    } else if mask & !SYSRQ_RESTART_BITS != 0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

/// The number in a kernel parameter: decimal, `0x` for hexadecimal, or a leading 0 for octal. `None` if the
/// text is no such number, or needs more than 32 bits.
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
    for byte in digits {
        let digit = char::from(*byte).to_digit(radix)?;
        number = number.checked_mul(radix)?.checked_add(digit)?;
    }
    Some(number)
}

/// The number for a file in `/proc/sys`. With a zero in front it is accepted only if octal and decimal agree,
/// because the base is not documented.
fn setting_number(value: &[u8]) -> Option<u32> {
    let is_octal = matches!(value, [b'0', second, ..] if second.is_ascii_digit());
    kernel_number(value).filter(|number| !is_octal || *number < 8)
}

/// `true` if the parameter sets up a verified root file system: a root hash, or a device mapper table with
/// a verity target.
pub(crate) fn is_integrity_hint(name: &[u8], value: &[u8]) -> bool {
    (same_name(name, "roothash") && !value.is_empty())
        || ((same_name(name, "dm_mod.create") || same_name(name, "dm"))
            && contains_ignore_case(value, b" verity "))
}

/// Parameters that hold options of dm-verity: a device mapper table, or a list for
/// systemd-veritysetup-generator(8).
const VERITY_OPTIONS: [&str; 4] =
    ["dm-mod.create", "dm", "systemd.verity_root_options", "systemd.verity_usr_options"];

/// Options that weaken dm-verity: it goes on with changed data, or it checks each block only once. The
/// severities are those of `embedded-sec-avb-vbmeta-inspect`.
const WEAK_OPTIONS: [(&str, Severity); 2] =
    [("ignore_corruption", Severity::High), ("check_at_most_once", Severity::Medium)];

/// The weak options of dm-verity in a parameter that can hold them, in any case and with hyphens or
/// underscores.
pub(crate) fn weak_verity<'a>(
    name: &[u8],
    value: &'a [u8],
) -> impl Iterator<Item = (&'static str, Severity)> + 'a {
    let has_options = VERITY_OPTIONS.iter().any(|known| same_name(name, known));
    WEAK_OPTIONS.into_iter().filter(move |(option, _)| {
        has_options
            && value.windows(option.len()).any(|window| {
                window
                    .iter()
                    .zip(option.as_bytes())
                    .all(|(a, b)| plain(a.to_ascii_lowercase()) == plain(*b))
            })
    })
}

/// Words that init understands after `--`.
pub(crate) fn judge_init_word(word: &[u8]) -> Option<&'static str> {
    RULES
        .iter()
        .take_while(|rule| rule.effect == Effect::MaintenanceShell)
        .find(|rule| matches!(rule.when, When::Present) && same_name(word, rule.name))
        .map(|rule| rule.name)
}

/// `true` for a parameter that programs read from `/proc/cmdline`. They do not stop at `--`: systemd, dracut
/// (`rd.`), and the scripts of initramfs-tools, which know the names below. `ro` is left out, because the
/// kernel mounts the root file system by what is before `--`.
pub(crate) fn is_for_user_space(name: &[u8]) -> bool {
    name.starts_with(b"systemd.")
        || name.starts_with(b"rd.")
        || ["init", "break", "root", "nfsroot", "rw"]
            .iter()
            .any(|known| same_name(name, known))
}

/// `true` if the last path component is a shell or a program that offers one.
pub(crate) fn is_shell_path(path: &[u8]) -> bool {
    let base = path.rsplit(|byte| *byte == b'/').next().unwrap_or(path);
    [
        "sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "hush", "busybox", "toybox", "sulogin",
    ]
    .iter()
    .any(|shell| shell.as_bytes() == base)
}

/// `true` if the name suggests a secret.
pub(crate) fn is_secret(name: &[u8]) -> bool {
    const PARTS: [&[u8]; 9] = [
        b"passw",
        b"passphrase",
        b"psk",
        b"secret",
        b"token",
        b"credential",
        b"private",
        b"privkey",
        b"wpa",
    ];
    const WORDS: [&[u8]; 6] = [b"pass", b"pw", b"pwd", b"pin", b"key", b"auth"];
    const HARMLESS_KEYS: [&[u8]; 2] = [b"menukey", b"hotkey"];

    let ends_with_key = name
        .len()
        .checked_sub(3)
        .and_then(|at| name.get(at..))
        .is_some_and(|end| end.eq_ignore_ascii_case(b"key"));
    let is_harmless = HARMLESS_KEYS.iter().any(|known| name.eq_ignore_ascii_case(known));
    (ends_with_key && !is_harmless)
        || PARTS.iter().any(|part| contains_ignore_case(name, part))
        || name
            .split(|byte| !byte.is_ascii_alphanumeric())
            .any(|word| WORDS.iter().any(|known| word.eq_ignore_ascii_case(known)))
}

/// `true` if the text itself shows that it holds a secret: a private key in PEM form, or a URL with a
/// password.
pub(crate) fn has_secret_value(text: &[u8]) -> bool {
    contains_ignore_case(text, b"PRIVATE KEY-----") || has_url_password(text)
}

fn has_url_password(text: &[u8]) -> bool {
    text.windows(3).enumerate().any(|(at, window)| {
        if window != b"://" {
            return false;
        }
        // It ends at the next `/`, so no byte is read again for another URL.
        let authority = text
            .get(at.saturating_add(3)..)
            .unwrap_or(&[])
            .split(|byte| is_space(*byte) || matches!(byte, b'/' | b'\'' | b'"' | b';'))
            .next()
            .unwrap_or(&[]);
        authority
            .iter()
            .rposition(|byte| *byte == b'@')
            .and_then(|end| authority.get(..end))
            .is_some_and(|user| user.contains(&b':'))
    })
}

/// The byte with a hyphen turned into an underscore.
const fn plain(byte: u8) -> u8 {
    if byte == b'-' {
        b'_'
    } else {
        byte
    }
}

/// Compares names with hyphen and underscore taken as equal.
pub(crate) fn same_name(name: &[u8], known: &str) -> bool {
    name.len() == known.len()
        && name.iter().zip(known.as_bytes()).all(|(a, b)| plain(*a) == plain(*b))
}

/// Compares names of settings with `.` and `/` taken as equal. A hyphen is no underscore here, because the
/// name is that of a file.
fn same_setting(name: &[u8], known: &str) -> bool {
    name.len() == known.len()
        && name
            .iter()
            .zip(known.as_bytes())
            .all(|(a, b)| a == b || (*a == b'/' && *b == b'.'))
}

/// A boolean "no", judged by the first letters: 0, n, f, or "of" as in "off", in any case.
fn is_no(value: &[u8]) -> bool {
    matches!(
        value,
        [b'0' | b'n' | b'N' | b'f' | b'F', ..] | [b'o' | b'O', b'f' | b'F', ..]
    )
}

/// One kernel argument. The value has no quotes around it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Argument<'a> {
    pub(crate) name: &'a [u8],
    /// `None` without `=`.
    pub(crate) value: Option<&'a [u8]>,
}

/// Splits a list of kernel arguments the way Linux reads it. White space inside quotes belongs to the
/// argument, and an `=` at its start belongs to the name.
pub(crate) struct Arguments<'a> {
    rest: &'a [u8],
}

impl<'a> Arguments<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self { rest: text }
    }
}

/// `true` if the last double quote of a list is not closed. [`Arguments`] turns around at each quote, so the
/// number of quotes decides.
pub(crate) fn has_open_quote(list: &[u8]) -> bool {
    list.iter().fold(false, |open, byte| open ^ (*byte == b'"'))
}

/// White space of the kernel. It counts the Latin-1 no-break space as well.
const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r' | 0xa0)
}

/// Length of the argument at the start of `text`, quotes included.
fn argument_len(text: &[u8]) -> usize {
    let mut quoted = false;
    text.iter()
        .position(|byte| {
            quoted ^= *byte == b'"';
            !quoted && is_space(*byte)
        })
        .unwrap_or(text.len())
}

fn without_last_quote(text: &[u8]) -> &[u8] {
    text.strip_suffix(b"\"").unwrap_or(text)
}

impl<'a> Iterator for Arguments<'a> {
    type Item = Argument<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.rest.iter().position(|byte| !is_space(*byte))?;
        let text = self.rest.get(start..)?;
        // At least one byte, because the first one is no white space.
        let (raw, rest) = text.split_at_checked(argument_len(text))?;
        self.rest = rest;

        // A quote in front of the argument or of its value goes together with one quote at the end.
        let inner = raw.strip_prefix(b"\"").map(without_last_quote);
        let word = inner.unwrap_or(raw);
        let Some(before) = word.iter().skip(1).position(|byte| *byte == b'=') else {
            return Some(Argument { name: word, value: None });
        };
        let (name, tail) = word.split_at_checked(before.saturating_add(1))?;
        let value = tail.get(1..)?;
        let value = match value.strip_prefix(b"\"") {
            Some(value) if inner.is_some() => value,
            Some(value) => without_last_quote(value),
            None => value,
        };
        Some(Argument { name, value: Some(value) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn known(name: &str, value: &str) -> Option<(&'static str, Effect)> {
        judge(name.as_bytes(), Some(value.as_bytes()))
    }

    fn bare(name: &str) -> Option<(&'static str, Effect)> {
        judge(name.as_bytes(), None)
    }

    fn split(text: &[u8]) -> Vec<(&[u8], Option<&[u8]>)> {
        Arguments::new(text).map(|one| (one.name, one.value)).collect()
    }

    #[test]
    fn arguments_are_split_like_in_the_kernel() {
        assert_eq!(
            split(b" a  b=c\td=\n"),
            [
                (&b"a"[..], None),
                (&b"b"[..], Some(&b"c"[..])),
                (&b"d"[..], Some(&b""[..])),
            ]
        );
        assert_eq!(split(b"a=b=c"), [(&b"a"[..], Some(&b"b=c"[..]))]);
        assert_eq!(split(b"=a=b"), [(&b"=a"[..], Some(&b"b"[..]))]);
        assert_eq!(split(b"=a"), [(&b"=a"[..], None)]);
        assert_eq!(split(b"a\xa0b"), [(&b"a"[..], None), (&b"b"[..], None)]);
        assert!(split(b"  ").is_empty());
        assert!(split(b"").is_empty());
    }

    #[test]
    fn quotes_hold_spaces_together() {
        assert_eq!(split(b"a=\"b c\" d"), [(&b"a"[..], Some(&b"b c"[..])), (&b"d"[..], None)]);
        assert_eq!(split(b"\"a=b c\" d"), [(&b"a"[..], Some(&b"b c"[..])), (&b"d"[..], None)]);
        assert_eq!(split(b"a=b\" \"c"), [(&b"a"[..], Some(&b"b\" \"c"[..]))]);
        assert_eq!(split(b"\"init=/bin/sh\""), [(&b"init"[..], Some(&b"/bin/sh"[..]))]);
        assert_eq!(split(b"a=\"b c"), [(&b"a"[..], Some(&b"b c"[..]))]);
        assert_eq!(split(b"\""), [(&b""[..], None)]);
        assert_eq!(split(b"a=\""), [(&b"a"[..], Some(&b""[..]))]);
        assert_eq!(split(b"a=\"b\"c"), [(&b"a"[..], Some(&b"b\"c"[..]))]);
        assert_eq!(split(b"\"a=\"b\""), [(&b"a"[..], Some(&b"b"[..]))]);
    }

    #[test]
    fn open_quotes() {
        for list in [&b"a=\"b c"[..], b"\"", b"a=\"b\" c=\"d e"] {
            assert!(has_open_quote(list));
        }
        for list in [&b""[..], b"a='b", b"a=\"b\"", b"\"a=b\" c=\"d\""] {
            assert!(!has_open_quote(list));
        }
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
    fn hyphen_equals_underscore() {
        assert!(same_name(b"spectre-v2", "spectre_v2"));
        assert!(!same_name(b"spectre_v2x", "spectre_v2"));
        assert!(!same_name(b"NOKASLR", "nokaslr"));
        assert_eq!(judge_init_word(b"-b"), Some("-b"));
    }

    #[test]
    fn mitigations_need_an_accepted_value() {
        assert_eq!(known("mitigations", "auto"), None);
        assert_eq!(known("mitigations", "auto,nosmt"), None);
        assert_eq!(bare("mitigations"), None);
        for value in ["off", "auto;no_user_kernel", ""] {
            assert_eq!(known("mitigations", value), Some(("mitigations", WEAKER)));
        }
    }

    #[test]
    fn off_has_many_spellings() {
        for value in ["0", "off", "OFF", "n", "No", "false", "disable", "D"] {
            assert_eq!(known("kpti", value), Some(("kpti", WEAKER)));
            assert_eq!(known("ipe.enforce", value), Some(("ipe.enforce", NO_ACCESS_CONTROL)));
        }
        let verity = Some(("systemd.verity", NO_ACCESS_CONTROL));
        assert_eq!(known("systemd.verity", "no"), verity);
        assert_eq!(known("systemd.verity", "disable"), None);
        for value in ["1", "on", "auto", ""] {
            assert_eq!(known("kpti", value), None);
            assert_eq!(known("pti", value), None);
        }
        assert_eq!(known("pti", "off"), Some(("pti", WEAKER)));
        assert_eq!(known("mds", "full"), None);
        assert_eq!(known("l1tf", "flush,nosmt"), None);
        assert_eq!(known("systemd.debug_shell", "0"), None);
        assert_eq!(
            bare("systemd.debug-shell"),
            Some(("systemd.debug_shell", Effect::MaintenanceShell))
        );
    }

    #[test]
    fn debugfs_tpm_keyring_and_cpu_features() {
        assert_eq!(known("debugfs", "on"), Some(("debugfs", WEAKER)));
        for value in ["off", "no-mount", ""] {
            assert_eq!(known("debugfs", value), None);
        }
        for value in ["all", "bcfi", "fcfi"] {
            assert_eq!(known("riscv_nousercfi", value), Some(("riscv_nousercfi", WEAKER)));
        }
        let tpm = "tpm.disable_pcr_integrity";
        assert_eq!(known(tpm, "1"), Some((tpm, WEAKER)));
        assert_eq!(bare(tpm), Some((tpm, WEAKER)));
        assert_eq!(known(tpm, "0"), None);
        let keyring = "dm_verity.keyring_unsealed";
        assert_eq!(known("dm-verity.keyring_unsealed", "1"), Some((keyring, Effect::NotJudged)));
        assert_eq!(known(keyring, "0"), None);
        assert_eq!(known("clearcpuid", "smap"), Some(("clearcpuid", Effect::NotJudged)));
    }

    #[test]
    fn lists_with_commas() {
        for value in ["off", "warn", "kcfi,warn", "auto,off", "warn,norand"] {
            assert_eq!(known("cfi", value), Some(("cfi", WEAKER)), "{value}");
        }
        for value in ["", "auto", "kcfi,norand", "offx", "warning"] {
            assert_eq!(known("cfi", value), None, "{value}");
        }
        assert_eq!(known("noexec", "off"), Some(("noexec", WEAKER)));
        assert_eq!(known("noexec", "on"), None);
        assert_eq!(bare("arm64.nogcs"), Some(("arm64.nogcs", WEAKER)));
    }

    #[test]
    fn selinux_and_apparmor_take_a_number() {
        for name in ["selinux", "enforcing", "apparmor"] {
            for value in ["0", "00", "0x0"] {
                assert_eq!(known(name, value), Some((name, NO_ACCESS_CONTROL)), "{value}");
            }
            for value in ["1", "01", "0x1"] {
                assert_eq!(known(name, value), None, "{value}");
            }
            for value in ["no", "off", "on", "false", "08", "2", "-1", ""] {
                assert_eq!(known(name, value), Some((name, Effect::ValueUnclear)), "{value}");
            }
            assert_eq!(bare(name), None);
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
        for bad in [&b""[..], b"no", b"-1", b"+1", b"08", b"0x", b"0x1g", b"4294967296"] {
            assert_eq!(kernel_number(bad), None);
        }
    }

    #[test]
    fn sysrq_has_one_scale() {
        use Severity::{Info, Low, Medium};
        assert_eq!(
            bare("sysrq_always_enabled"),
            Some(("sysrq_always_enabled", Effect::SysRq(Medium)))
        );
        assert_eq!(known(SYSRQ, "0"), None);
        for (value, severity) in [
            ("1", Medium),
            ("0x1", Medium),
            ("8", Medium),
            ("64", Medium),
            ("510", Medium),
            ("0x1ff", Medium),
            ("2", Low),
            // The lowest bit has no documented meaning in a mask.
            ("17", Low),
            // Everything but 8, 64 and the lowest bit.
            ("0x1b6", Low),
            ("16", Info),
            ("176", Info),
        ] {
            assert_eq!(known(SYSRQ, value), Some((SYSRQ, Effect::SysRq(severity))), "{value}");
        }
        for value in ["", "512", "-1", "on", "010", "1 1"] {
            assert_eq!(known(SYSRQ, value), Some((SYSRQ, Effect::ValueUnclear)), "{value}");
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
            for (value, severity) in ["0", "1", "2"].into_iter().zip(severities) {
                let expected = severity.map(|severity| (setting, Effect::ProtectionOff(severity)));
                assert_eq!(known(setting, value), expected, "{setting} {value}");
            }
            assert_eq!(known(setting, "3"), Some((setting, Effect::ValueUnclear)), "{setting}");
        }
        for setting in [SYMLINKS, HARDLINKS] {
            assert_eq!(known(setting, "0"), Some((setting, WEAKER)));
            assert_eq!(known(setting, "1"), None);
            assert_eq!(known(setting, "2"), Some((setting, Effect::ValueUnclear)));
        }
    }

    #[test]
    fn names_of_settings() {
        for name in ["sysctl/fs/suid_dumpable", "sysctl.fs/suid_dumpable"] {
            let expected = Some((DUMPABLE, Effect::ProtectionOff(Severity::High)));
            assert_eq!(known(name, "1"), expected, "{name}");
        }
        let not_judged = Some(("sysctl.*", Effect::NotJudged));
        for name in [
            "sysctl.vm.swappiness",
            "sysctl.fs.suid-dumpable",
            "sysctl.kernel.sysrq2",
            "sysctl/",
        ] {
            assert_eq!(known(name, "1"), not_judged, "{name}");
        }
        assert_eq!(bare(SYSRQ), not_judged);
        assert_eq!(known("sysctl", "1"), None);
        assert_eq!(known("sysctlx.kernel.sysrq", "1"), None);
    }

    #[test]
    fn words_that_weaken_and_words_that_do_not() {
        // Name, weak value, harmless value.
        for (name, weak, harmless, effect) in [
            ("kvm-intel.vmentry_l1d_flush", "never", "cond", WEAKER),
            ("kvm-intel.vmentry_l1d_flush", "never", "always", WEAKER),
            ("kvm.nx_huge_pages", "off", "auto", SLIGHTLY_WEAKER),
            ("kvm.nx_huge_pages", "off", "force", SLIGHTLY_WEAKER),
            ("proc_mem.force_override", "always", "ptrace", SLIGHTLY_WEAKER),
            ("proc_mem.force_override", "always", "never", SLIGHTLY_WEAKER),
            ("checkreqprot", "1", "0", WEAKER),
            ("iommu.passthrough", "1", "0", WEAKER),
            ("iommu.passthrough", "on", "off", WEAKER),
            ("iommu.strict", "0", "1", SLIGHTLY_WEAKER),
        ] {
            assert_eq!(known(name, weak), Some((name, effect)), "{name}");
            assert_eq!(known(name, harmless), None, "{name}");
            for value in ["", "2", "maybe", "offx"] {
                assert_eq!(known(name, value), Some((name, Effect::ValueUnclear)), "{name}={value}");
            }
            assert_eq!(bare(name), None, "{name}");
        }
        assert_eq!(known("nobp", "0"), Some(("nobp", WEAKER)));
        assert_eq!(known("nobp", "1"), Some(("nobp", Effect::ValueUnclear)));
    }

    #[test]
    fn memory_and_its_debugging() {
        let gap = "stack_guard_gap";
        for value in ["0", "255", "0xff"] {
            assert_eq!(known(gap, value), Some((gap, WEAKER)), "{value}");
        }
        for value in ["256", "0x100", "1024"] {
            assert_eq!(known(gap, value), None, "{value}");
        }
        assert_eq!(known(gap, "1M"), Some((gap, Effect::ValueUnclear)));

        for name in ["slab_debug", "slub_debug"] {
            assert_eq!(bare(name), Some((name, WEAKER)));
            for value in ["FZ", "", "P,dentry"] {
                assert_eq!(known(name, value), Some((name, WEAKER)), "{name}={value}");
            }
            assert_eq!(known(name, "-"), Some((name, Effect::ValueUnclear)));
        }

        assert_eq!(known("init_on_free", "0"), Some(("init_on_free", SLIGHTLY_WEAKER)));
        assert_eq!(known("init_on_free", "1"), None);
        assert_eq!(known("kasan", "off"), Some(("kasan", WEAKER)));
        assert_eq!(known("kasan", "on"), None);
        let hash = "debug_boot_weak_hash";
        assert_eq!(bare(hash), Some((hash, SLIGHTLY_WEAKER)));
    }

    #[test]
    fn iommu_and_trusted_keys() {
        for value in ["off", "pt", "soft", "force,pt"] {
            assert_eq!(known("iommu", value), Some(("iommu", WEAKER)), "{value}");
        }
        for value in ["force", "nopt", "nobypass", ""] {
            assert_eq!(known("iommu", value), None, "{value}");
        }
        for name in ["intel_iommu", "amd_iommu"] {
            assert_eq!(known(name, "off"), Some((name, WEAKER)));
            assert_eq!(known(name, "on"), None);
        }
        for name in ["trusted.debug", "trusted.dcp_skip_zk_test"] {
            assert_eq!(known(name, "1"), Some((name, WEAKER)));
            assert_eq!(bare(name), Some((name, WEAKER)));
            assert_eq!(known(name, "0"), None);
        }
    }

    #[test]
    fn isolation_of_devices() {
        let bypass = "arm-smmu.disable_bypass";
        for value in ["0", "n", "off"] {
            assert_eq!(known(bypass, value), Some((bypass, WEAKER)), "{value}");
        }
        assert_eq!(known(bypass, "1"), None);
        assert_eq!(bare(bypass), None);

        for (name, value) in [
            ("intremap", "off"),
            ("intremap", "nosid"),
            ("intremap", "no_x2apic_optout,off"),
            ("pci", "disable_acs_redir=0000:00:1c.0"),
            ("pci", "nomsi,disable_acs_redir=pci:1af4:1;pci:1af4:2"),
            ("efi", "debug,no_disable_early_pci_dma"),
            ("intel_iommu", "on,nobounce"),
        ] {
            assert_eq!(known(name, value), Some((name, SLIGHTLY_WEAKER)), "{name}={value}");
        }
        assert_eq!(bare("nointremap"), Some(("nointremap", SLIGHTLY_WEAKER)));
        for (name, value) in [
            ("intremap", "on"),
            ("intremap", "nopost"),
            ("pci", "nomsi"),
            ("pci", "disable_acs_redir"),
            ("efi", "debug,disable_early_pci_dma"),
        ] {
            assert_eq!(known(name, value), None, "{name}={value}");
        }
    }

    #[test]
    fn hardening_of_the_build_that_is_undone() {
        for name in ["slab_merge", "slub_merge", "nopku"] {
            assert_eq!(bare(name), Some((name, SLIGHTLY_WEAKER)));
        }
        assert_eq!(known("mem_encrypt", "off"), Some(("mem_encrypt", SLIGHTLY_WEAKER)));
        assert_eq!(known("mem_encrypt", "on"), None);
        assert_eq!(bare("slab_nomerge"), None);
    }

    #[test]
    fn a_part_of_a_protection() {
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
            assert_eq!(known(name, value), Some((name, SLIGHTLY_WEAKER)), "{name}={value}");
        }
        assert_eq!(known("intel_iommu", "igfx_off,off"), Some(("intel_iommu", WEAKER)));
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
            assert_eq!(known(name, value), None, "{name}={value}");
        }
        for (name, _) in PARTIAL {
            assert!(RULES.iter().any(|rule| rule.name == name), "{name}");
        }
    }

    #[test]
    fn loadpin_and_requests_for_signatures() {
        for name in ["loadpin.enforce", "loadpin.enabled"] {
            assert_eq!(known(name, "0"), Some((name, NO_ACCESS_CONTROL)));
            assert_eq!(known(name, "1"), None);
        }
        let exclude = "loadpin.exclude";
        assert_eq!(known(exclude, "kernel-module"), Some((exclude, SLIGHTLY_WEAKER)));
        assert_eq!(known(exclude, ""), None);

        for name in ["module.sig_enforce", "dm_verity.require_signatures"] {
            assert_eq!(known(name, "0"), Some((name, Effect::NotJudged)));
            assert_eq!(known(name, "1"), None);
            assert_eq!(bare(name), None);
        }
        let keyring = "bpf.keyring_unsealed";
        assert_eq!(known(keyring, "1"), Some((keyring, Effect::NotJudged)));
        assert_eq!(known(keyring, "0"), None);
        let skipped = "initcall_blacklist";
        assert_eq!(known(skipped, "some_init"), Some((skipped, Effect::NotJudged)));
    }

    #[test]
    fn names_with_the_module_in_front() {
        for (short, long, value, effect) in [
            ("apparmor", "apparmor.enabled", "0", NO_ACCESS_CONTROL),
            ("kgdboc", "kgdboc.kgdboc", "ttyS0", Effect::Debugger),
            ("netconsole", "netconsole.netconsole", "@/,@192.0.2.1/", Effect::Console),
            ("ignore_loglevel", "printk.ignore_loglevel", "1", Effect::Verbose),
        ] {
            assert_eq!(known(short, value), Some((short, effect)));
            assert_eq!(known(long, value), Some((long, effect)));
        }
        assert_eq!(known("apparmor.enabled", "N"), known("apparmor.enabled", "0"));
        assert_eq!(known("apparmor.enabled", "Y"), None);
        assert_eq!(known("printk.ignore_loglevel", "0"), None);
    }

    #[test]
    fn debuggers() {
        for (name, value) in [
            ("xmon", "early"),
            ("xmon", "ro"),
            ("xmon", "nobt"),
            ("ohci1394_dma", "early"),
            ("firewire_ohci.remote_dma", "1"),
        ] {
            assert_eq!(known(name, value), Some((name, Effect::Debugger)), "{name}");
        }
        assert_eq!(bare("xmon"), Some(("xmon", Effect::Debugger)));
        for (name, value) in [("xmon", "off"), ("firewire_ohci.remote_dma", "0")] {
            assert_eq!(known(name, value), None, "{name}");
        }
    }

    #[test]
    fn consoles_and_units() {
        assert_eq!(known("console", "ttyS0,115200"), Some(("console", Effect::Console)));
        for value in ["", "null", "ttynull"] {
            assert_eq!(known("console", value), None);
        }
        assert_eq!(
            known("systemd.unit", "rescue.target"),
            Some(("systemd.unit", Effect::MaintenanceShell))
        );
        assert_eq!(
            known("systemd.unit", "multi-user.target"),
            Some(("systemd.unit", Effect::NotJudged))
        );
    }

    #[test]
    fn init_words() {
        for word in [&b"single"[..], b"s", b"S", b"1", b"emergency"] {
            assert!(judge_init_word(word).is_some());
        }
        for word in [&b"5"[..], b"nokaslr", b"systemd.debug_shell", b""] {
            assert_eq!(judge_init_word(word), None);
        }
    }

    #[test]
    fn names_that_count_after_two_dashes() {
        for name in [
            &b"systemd.unit"[..],
            b"systemd.verity_root_options",
            b"rd.shell",
            b"init",
            b"break",
            b"rw",
        ] {
            assert!(is_for_user_space(name));
        }
        for name in [&b"nokaslr"[..], b"selinux", b"console", b"rdinit", b"ro", b"--", b""] {
            assert!(!is_for_user_space(name));
        }
    }

    #[test]
    fn integrity_hints() {
        let table: &[u8] = b"r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2";
        assert!(is_integrity_hint(b"dm-mod.create", table));
        assert!(is_integrity_hint(b"roothash", b"00ff"));
        assert!(!is_integrity_hint(b"roothash", b""));
        assert!(!is_integrity_hint(b"dm-mod.create", b"r,,,rw,0 8 linear /dev/sda1 0"));
        assert!(!is_integrity_hint(b"note", b"a verity b"));
    }

    #[test]
    fn weak_options_of_dm_verity() {
        fn options(name: &[u8], value: &[u8]) -> Vec<(&'static str, Severity)> {
            weak_verity(name, value).collect()
        }
        let corrupt = ("ignore_corruption", Severity::High);
        let once = ("check_at_most_once", Severity::Medium);

        let table = b"r,,,ro,0 8 verity 1 /dev/a /dev/b 4096 4096 1 1 sha256 00 00 1 Ignore_Corruption";
        assert_eq!(options(b"dm_mod.create", table), [corrupt]);
        assert_eq!(options(b"systemd.verity_root_options", b"check-at-most-once"), [once]);
        // Both, and with mixed spellings.
        let both = b"x,check-at_most-once,ignore-corruption";
        assert_eq!(options(b"systemd.verity_usr_options", both), [corrupt, once]);
        assert!(options(b"dm-mod.create", b"r,,,ro,0 8 verity 1 /dev/a /dev/b").is_empty());
        assert!(options(b"note", b"ignore_corruption").is_empty());
    }

    #[test]
    fn shells() {
        for path in [&b"/bin/sh"[..], b"/bin//sh", b"sh", b"/usr/bin/bash", b"/bin/busybox"] {
            assert!(is_shell_path(path));
        }
        for path in [&b"/sbin/init"[..], b"", b"/bin/", b"/bin/sh.old"] {
            assert!(!is_shell_path(path));
        }
    }

    #[test]
    fn secrets_by_name() {
        for name in [&b"wifi_psk"[..], b"adminPassword", b"api-token", b"user.pw", b"authkey"] {
            assert!(is_secret(name));
        }
        for name in [&b"console"[..], b"keyboard", b"pinmux", b"compass", b"hotkey", b""] {
            assert!(!is_secret(name));
        }
    }

    #[test]
    fn secrets_by_value() {
        for text in [
            &b"root=http://user:SYNTHETIC@192.0.2.1/x"[..],
            b"a ftp://u:p@host b",
            concat!("-----BEGIN ", "PRIVATE KEY-----").as_bytes(),
        ] {
            assert!(has_secret_value(text));
        }
        for text in [
            &b"http://192.0.2.1:80/x"[..],
            b"http://user@host/a:b",
            b"http://host:80 user@host",
            b"://",
            b"",
        ] {
            assert!(!has_secret_value(text));
        }
    }
}
