//! Linux kernel parameters that matter for this audit.
//!
//! Source: `admin-guide/kernel-parameters` of the kernel documentation, except where a comment
//! names another one. The severities are this crate's own.

use crate::bytes::{contains_ignore_case, is_no, split_once};
use crate::finding::Severity;

/// What a matching parameter means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Starts a shell or a rescue mode.
    MaintenanceShell,
    /// A protection is switched off.
    ProtectionOff(Severity),
    /// Kernel debugger or SysRq.
    Debugger,
    /// The root file system comes from the network.
    NetworkRoot,
    /// A kernel console.
    Console,
    /// More messages than usual.
    Verbose,
    /// Has an effect that is not judged here.
    NotJudged,
}

/// When a parameter matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// Always.
    Present,
    /// Present without a value that means "off".
    NotOff,
    /// The value means "off" for a boolean parameter.
    Off,
    /// The value begins with one of these.
    Starts(&'static [&'static str]),
    /// The value is none of these.
    Except(&'static [&'static str]),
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
    rule("noexec32", OFF_WORD, WEAKER),
    rule("cfi", OFF_WORD, WEAKER),
    rule("hash_pointers", When::Starts(&["never"]), WEAKER),
    rule("vsyscall", When::Starts(&["emulate", "native"]), WEAKER),
    rule("iomem", When::Starts(&["relaxed"]), WEAKER),
    rule("audit", When::Off, WEAKER),
    // Access control and integrity.
    rule("selinux", When::Off, NO_ACCESS_CONTROL),
    rule("enforcing", When::Off, NO_ACCESS_CONTROL),
    rule("apparmor", When::Off, NO_ACCESS_CONTROL),
    rule("module.sig_enforce", When::Off, NO_ACCESS_CONTROL),
    rule("ima_appraise", When::Starts(&["off", "log", "fix"]), NO_ACCESS_CONTROL),
    rule("evm", When::Starts(&["fix"]), NO_ACCESS_CONTROL),
    // systemd-veritysetup-generator(8). Without it `roothash=` has no effect.
    rule("systemd.verity", When::Off, NO_ACCESS_CONTROL),
    rule("rd.systemd.verity", When::Off, NO_ACCESS_CONTROL),
    // Debugging.
    rule("kgdboc", When::Present, Effect::Debugger),
    rule("kgdbwait", When::Present, Effect::Debugger),
    rule("sysrq_always_enabled", When::Present, Effect::Debugger),
    // Network root.
    rule("nfsroot", When::Present, Effect::NetworkRoot),
    rule("cifsroot", When::Present, Effect::NetworkRoot),
    rule("root", When::Starts(&["/dev/nfs", "/dev/cifs", "nfs", "cifs"]), Effect::NetworkRoot),
    // Consoles and messages. `console=` and `console=null` mean "no console".
    rule("console", When::Except(&["", "null", "ttynull"]), Effect::Console),
    rule("earlycon", When::Present, Effect::Console),
    rule("earlyprintk", When::Present, Effect::Console),
    rule("netconsole", When::Present, Effect::Console),
    rule("debug", When::Present, Effect::Verbose),
    rule("ignore_loglevel", When::Present, Effect::Verbose),
    rule("initcall_debug", When::Present, Effect::Verbose),
    rule("loglevel", When::Starts(HIGH_LOG_LEVELS), Effect::Verbose),
    // Judging these needs more than the command line.
    rule("lsm", When::Present, Effect::NotJudged),
    rule("security", When::Present, Effect::NotJudged),
    rule("bootconfig", When::Present, Effect::NotJudged),
];

/// Value of a parameter, as far as it is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgValue<'v> {
    /// No `=`.
    Missing,
    Known(&'v [u8]),
    /// Depends on a variable that is not known, or was cut.
    Unknown,
}

/// Verdict on one parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Not in the table, or without the effect.
    Nothing,
    Match(&'static str, Effect),
    /// In the table, but the value is not known.
    ValueUnknown,
}

/// Judge a parameter by the table. Hyphen and underscore are equal in names.
pub(crate) fn judge(name: &[u8], value: ArgValue<'_>) -> Verdict {
    if same_start(name, "sysctl.") {
        return Verdict::Match("sysctl.*", Effect::NotJudged);
    }
    for unit in ["systemd.unit", "rd.systemd.unit"] {
        if same_name(name, unit) {
            return judge_unit(unit, value);
        }
    }
    let Some(rule) = RULES.iter().find(|rule| same_name(name, rule.name)) else {
        return Verdict::Nothing;
    };
    let matches = match (rule.when, value) {
        (When::Present, _) => true,
        (When::NotOff | When::Except(_), ArgValue::Unknown) => true,
        (When::NotOff, ArgValue::Missing) => true,
        (When::NotOff, ArgValue::Known(value)) => !is_no(value),
        (When::Off | When::Starts(_), ArgValue::Unknown) => return Verdict::ValueUnknown,
        (_, ArgValue::Missing) => false,
        (When::Off, ArgValue::Known(value)) => is_no(value),
        (When::Starts(list), ArgValue::Known(value)) => list
            .iter()
            .any(|start| value.starts_with(start.as_bytes())),
        (When::Except(list), ArgValue::Known(value)) => {
            !list.iter().any(|allowed| allowed.as_bytes() == value)
        }
    };
    if matches {
        Verdict::Match(rule.name, rule.effect)
    } else {
        Verdict::Nothing
    }
}

fn judge_unit(name: &'static str, value: ArgValue<'_>) -> Verdict {
    match value {
        ArgValue::Unknown => Verdict::ValueUnknown,
        ArgValue::Known(unit)
            if ["rescue", "emergency", "debug", "runlevel1"]
                .iter()
                .any(|part| contains_ignore_case(unit, part.as_bytes())) =>
        {
            Verdict::Match(name, Effect::MaintenanceShell)
        }
        _ => Verdict::Match(name, Effect::NotJudged),
    }
}

/// `true` if the parameter sets up a verified root file system: a root hash, or a device mapper
/// table with a verity target.
pub(crate) fn is_integrity_hint(name: &[u8], raw: &[u8]) -> bool {
    let Some((_, value)) = split_once(raw, b'=') else {
        return false;
    };
    (same_name(name, "roothash") && !value.is_empty())
        || ((same_name(name, "dm_mod.create") || same_name(name, "dm"))
            && contains_ignore_case(value, b" verity "))
}

/// Words that init understands after `--`.
pub(crate) fn judge_init_word(word: &[u8]) -> Option<&'static str> {
    RULES
        .iter()
        .take_while(|rule| rule.effect == Effect::MaintenanceShell)
        .find(|rule| matches!(rule.when, When::Present) && same_name(word, rule.name))
        .map(|rule| rule.name)
}

/// `true` if the last path component is a shell or a program that offers one.
pub(crate) fn is_shell_path(path: &[u8]) -> bool {
    let base = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
    [
        "sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "hush", "busybox", "toybox", "sulogin",
    ]
    .iter()
    .any(|shell| shell.as_bytes() == base)
}

/// Compare names with hyphen and underscore taken as equal.
pub(crate) fn same_name(name: &[u8], known: &str) -> bool {
    name.len() == known.len() && same_start(name, known)
}

fn same_start(name: &[u8], known: &str) -> bool {
    let plain = |byte: u8| if byte == b'-' { b'_' } else { byte };
    name.len() >= known.len()
        && name
            .iter()
            .zip(known.as_bytes())
            .all(|(&a, &b)| plain(a) == plain(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(name: &str, value: &'static str) -> Verdict {
        judge(name.as_bytes(), ArgValue::Known(value.as_bytes()))
    }

    fn bare(name: &str) -> Verdict {
        judge(name.as_bytes(), ArgValue::Missing)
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
        assert!(same_name(b"arm64.nobti", "arm64.nobti"));
        assert!(same_name(b"spectre-v2", "spectre_v2"));
        assert!(!same_name(b"spectre_v2x", "spectre_v2"));
        assert!(!same_name(b"NOKASLR", "nokaslr"));
        assert_eq!(judge_init_word(b"-b"), Some("-b"));
    }

    #[test]
    fn mitigations_need_an_accepted_value() {
        assert_eq!(known("mitigations", "auto"), Verdict::Nothing);
        assert_eq!(known("mitigations", "auto,nosmt"), Verdict::Nothing);
        for value in ["off", "auto;no_user_kernel", ""] {
            assert_eq!(known("mitigations", value), Verdict::Match("mitigations", WEAKER));
        }
    }

    #[test]
    fn off_has_many_spellings() {
        for value in ["0", "off", "OFF", "n", "No", "false"] {
            assert_eq!(known("kpti", value), Verdict::Match("kpti", WEAKER));
            assert_eq!(known("selinux", value), Verdict::Match("selinux", NO_ACCESS_CONTROL));
        }
        for value in ["1", "on", "auto", ""] {
            assert_eq!(known("kpti", value), Verdict::Nothing);
            assert_eq!(known("pti", value), Verdict::Nothing);
        }
        assert_eq!(known("pti", "off"), Verdict::Match("pti", WEAKER));
        assert_eq!(known("mds", "full"), Verdict::Nothing);
        assert_eq!(known("l1tf", "flush,nosmt"), Verdict::Nothing);
        assert_eq!(judge(b"pti", ArgValue::Unknown), Verdict::ValueUnknown);
        assert_eq!(known("systemd.debug_shell", "0"), Verdict::Nothing);
        assert_eq!(
            bare("systemd.debug-shell"),
            Verdict::Match("systemd.debug_shell", Effect::MaintenanceShell)
        );
    }

    #[test]
    fn consoles() {
        let console = Verdict::Match("console", Effect::Console);
        assert_eq!(known("console", "ttyS0,115200"), console);
        assert_eq!(judge(b"console", ArgValue::Unknown), console);
        for value in ["", "null", "ttynull"] {
            assert_eq!(known("console", value), Verdict::Nothing);
        }
    }

    #[test]
    fn units_and_sysctl() {
        assert_eq!(
            known("systemd.unit", "rescue.target"),
            Verdict::Match("systemd.unit", Effect::MaintenanceShell)
        );
        assert_eq!(
            known("systemd.unit", "multi-user.target"),
            Verdict::Match("systemd.unit", Effect::NotJudged)
        );
        assert_eq!(
            known("sysctl.kernel.sysrq", "1"),
            Verdict::Match("sysctl.*", Effect::NotJudged)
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
    fn integrity_hints() {
        let table: &[u8] = b"dm-mod.create=\"r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2\"";
        assert!(is_integrity_hint(b"dm-mod.create", table));
        assert!(is_integrity_hint(b"roothash", b"roothash=00ff"));
        assert!(!is_integrity_hint(b"roothash", b"roothash="));
        let plain: &[u8] = b"dm-mod.create=\"r,,,rw,0 8 linear /dev/sda1 0\"";
        assert!(!is_integrity_hint(b"dm-mod.create", plain));
        assert!(!is_integrity_hint(b"note", b"note=verity"));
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
}
