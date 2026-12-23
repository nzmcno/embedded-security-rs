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
    /// There is a value, and it is none of these.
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

/// Judges a parameter by the table. Hyphen and underscore are equal in names. `None` if the parameter is
/// not in the table or has a harmless value.
pub(crate) fn judge(name: &[u8], value: Option<&[u8]>) -> Option<(&'static str, Effect)> {
    if same_start(name, "sysctl.") {
        return Some(("sysctl.*", Effect::NotJudged));
    }
    for unit in ["systemd.unit", "rd.systemd.unit"] {
        if same_name(name, unit) {
            return Some((unit, judge_unit(value.unwrap_or(&[]))));
        }
    }
    let rule = RULES.iter().find(|rule| same_name(name, rule.name))?;
    let matches = match (rule.when, value) {
        (When::Present, _) | (When::NotOff, None) => true,
        (When::NotOff, Some(value)) => !is_no(value),
        (When::Off | When::Starts(_) | When::Except(_), None) => false,
        (When::Off, Some(value)) => is_no(value),
        (When::Starts(list), Some(value)) => {
            list.iter().any(|start| value.starts_with(start.as_bytes()))
        }
        (When::Except(list), Some(value)) => {
            !list.iter().any(|allowed| allowed.as_bytes() == value)
        }
    };
    matches.then_some((rule.name, rule.effect))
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

/// An option that weakens dm-verity: it goes on with changed data, or it checks each block only once. The
/// kernel ignores the case. The severities are those of `embedded-sec-avb-vbmeta-inspect`.
pub(crate) fn weak_verity(name: &[u8], value: &[u8]) -> Option<(&'static str, Severity)> {
    let known = VERITY_OPTIONS.into_iter().find(|known| same_name(name, known))?;
    let has = |spellings: [&str; 2]| {
        spellings
            .iter()
            .any(|option| contains_ignore_case(value, option.as_bytes()))
    };
    if has(["ignore_corruption", "ignore-corruption"]) {
        Some((known, Severity::High))
    } else if has(["check_at_most_once", "check-at-most-once"]) {
        Some((known, Severity::Medium))
    } else {
        None
    }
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

    let ends_with_key = name
        .len()
        .checked_sub(3)
        .and_then(|at| name.get(at..))
        .is_some_and(|end| end.eq_ignore_ascii_case(b"key"));
    ends_with_key
        || PARTS.iter().any(|part| contains_ignore_case(name, part))
        || name
            .split(|byte| !byte.is_ascii_alphanumeric())
            .any(|word| WORDS.iter().any(|known| word.eq_ignore_ascii_case(known)))
}

/// Compares names with hyphen and underscore taken as equal.
pub(crate) fn same_name(name: &[u8], known: &str) -> bool {
    name.len() == known.len() && same_start(name, known)
}

fn same_start(name: &[u8], known: &str) -> bool {
    let plain = |byte: u8| if byte == b'-' { b'_' } else { byte };
    name.len() >= known.len()
        && name.iter().zip(known.as_bytes()).all(|(a, b)| plain(*a) == plain(*b))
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
        for value in ["0", "off", "OFF", "n", "No", "false"] {
            assert_eq!(known("kpti", value), Some(("kpti", WEAKER)));
            assert_eq!(known("selinux", value), Some(("selinux", NO_ACCESS_CONTROL)));
        }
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
    fn consoles_units_and_sysctl() {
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
        assert_eq!(known("sysctl.kernel.sysrq", "1"), Some(("sysctl.*", Effect::NotJudged)));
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
        let table: &[u8] = b"r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2";
        assert!(is_integrity_hint(b"dm-mod.create", table));
        assert!(is_integrity_hint(b"roothash", b"00ff"));
        assert!(!is_integrity_hint(b"roothash", b""));
        assert!(!is_integrity_hint(b"dm-mod.create", b"r,,,rw,0 8 linear /dev/sda1 0"));
        assert!(!is_integrity_hint(b"note", b"a verity b"));
    }

    #[test]
    fn weak_options_of_dm_verity() {
        let table = b"r,,,ro,0 8 verity 1 /dev/a /dev/b 4096 4096 1 1 sha256 00 00 1 Ignore_Corruption";
        assert_eq!(weak_verity(b"dm_mod.create", table), Some(("dm-mod.create", Severity::High)));
        assert_eq!(
            weak_verity(b"systemd.verity_root_options", b"check-at-most-once"),
            Some(("systemd.verity_root_options", Severity::Medium))
        );
        assert_eq!(weak_verity(b"dm-mod.create", b"r,,,ro,0 8 verity 1 /dev/a /dev/b"), None);
        assert_eq!(weak_verity(b"note", b"ignore_corruption"), None);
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
        for name in [&b"console"[..], b"keyboard", b"pinmux", b"compass", b""] {
            assert!(!is_secret(name));
        }
    }
}
