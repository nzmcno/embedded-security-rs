//! Judges the arguments of the built-in command line.
//!
//! The table and the severities follow `src/kernel.rs` of the sibling package
//! `embedded-sec-uboot-env-audit`, so that both say the same about the same argument. Its
//! source is `admin-guide/kernel-parameters` of the kernel documentation, except where a
//! comment names another one. The rules for weak options of dm-verity and for a console that
//! nobody names follow `embedded-sec-device-tree-audit`. `debugfs` is only here.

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
    /// The value means "off" for a yes/no parameter.
    Off,
    /// The value begins with one of these.
    Starts(&'static [&'static str]),
    /// The value is none of these. Without `=` it does not match.
    Except(&'static [&'static str]),
}

struct Rule {
    name: &'static str,
    when: When,
    effect: ArgumentEffect,
}

const fn rule(name: &'static str, when: When, effect: ArgumentEffect) -> Rule {
    Rule { name, when, effect }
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
    // Undoes DEBUG_FS_ALLOW_NONE and DEBUG_FS_DISALLOW_MOUNT.
    rule("debugfs", When::Starts(&["on"]), WEAKER),
    rule("audit", When::Off, WEAKER),
    // Kconfig help of HARDENED_USERCOPY_DEFAULT_ON.
    rule("hardened_usercopy", When::Off, WEAKER),
    // Access control and integrity.
    rule("selinux", When::Off, NO_ACCESS_CONTROL),
    rule("enforcing", When::Off, NO_ACCESS_CONTROL),
    rule("apparmor", When::Off, NO_ACCESS_CONTROL),
    rule("module.sig_enforce", When::Off, NO_ACCESS_CONTROL),
    rule("ima_appraise", When::Starts(&["off", "log", "fix"]), NO_ACCESS_CONTROL),
    rule("evm", When::Starts(&["fix"]), NO_ACCESS_CONTROL),
    // systemd-veritysetup-generator(8).
    rule("systemd.verity", When::Off, NO_ACCESS_CONTROL),
    rule("rd.systemd.verity", When::Off, NO_ACCESS_CONTROL),
    // Debugging.
    rule("kgdboc", When::Present, ArgumentEffect::Debugger),
    rule("kgdbwait", When::Present, ArgumentEffect::Debugger),
    rule("sysrq_always_enabled", When::Present, ArgumentEffect::Debugger),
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
    rule("debug", When::Present, ArgumentEffect::Verbose),
    rule("ignore_loglevel", When::Present, ArgumentEffect::Verbose),
    rule("initcall_debug", When::Present, ArgumentEffect::Verbose),
    rule("loglevel", HIGH_LOG_LEVELS, ArgumentEffect::Verbose),
    // Judging these needs more than the command line.
    rule("systemd.unit", When::Present, ArgumentEffect::NotJudged),
    rule("rd.systemd.unit", When::Present, ArgumentEffect::NotJudged),
    rule("lsm", When::Present, ArgumentEffect::NotJudged),
    rule("security", When::Present, ArgumentEffect::NotJudged),
    rule("bootconfig", When::Present, ArgumentEffect::NotJudged),
    // Can set up a verified root file system.
    rule("dm_mod.create", When::Present, ArgumentEffect::NotJudged),
    rule("dm", When::Present, ArgumentEffect::NotJudged),
];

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
        ArgumentEffect::ProtectionOff
        | ArgumentEffect::RootWritable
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

/// Judges a command line, given as the inner part of the string in the configuration.
/// `is_alone` means that the boot loader cannot add arguments. Returns `false` if there are more
/// than [`MAX_ARGUMENTS`].
pub(crate) fn judge_arguments(
    text: &[u8],
    is_alone: bool,
    stage: DeviceStage,
    mut sink: impl FnMut(ArgumentFinding),
) -> bool {
    let mut report = |name: Option<&'static str>, effect: ArgumentEffect| {
        sink((severity(effect, stage), name, effect));
    };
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
        if for_init {
            if let Some(known) = init_word(name).filter(|_| value.is_none()) {
                report(Some(known), SHELL);
            }
            continue;
        }
        if name == b"--" && value.is_none() {
            for_init = true;
            continue;
        }
        if value.is_some_and(|value| !value.is_empty())
            && (is_secret_name(name) || value.is_some_and(has_url_password))
        {
            report(None, ArgumentEffect::Secret);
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
        if let Some((known, effect)) = value.and_then(|value| weak_verity(name, value)) {
            report(Some(known), effect);
        }
        let init = ["init", "rdinit"]
            .into_iter()
            .find(|known| same_name(name, known));
        let known = if let Some(known) = init {
            match value {
                None | Some([]) => {}
                Some(path) if is_shell_path(path) => {
                    report(Some(known), ArgumentEffect::InitShell);
                }
                Some(_) => report(Some(known), ArgumentEffect::InitReplaced),
            }
            Some(known)
        } else if name.starts_with(b"sysctl.") {
            report(Some("sysctl.*"), ArgumentEffect::NotJudged);
            Some("sysctl.*")
        } else if let Some(rule) = RULES.iter().find(|rule| same_name(name, rule.name)) {
            if rule.effect == ArgumentEffect::NotJudged
                && rule.name.ends_with("systemd.unit")
                && value.is_some_and(is_maintenance_unit)
            {
                report(Some(rule.name), SHELL);
            } else if matches(rule.when, value) {
                report(Some(rule.name), rule.effect);
                network_root |= rule.effect == ArgumentEffect::NetworkRoot;
            }
            Some(rule.name)
        } else {
            None
        };
        // The end of an unknown argument matters if its name was cut, or a URL that can hold a
        // password. Long partition tables should not be reported.
        let is_end_needed = match value {
            None => true,
            Some(value) => known.is_some() || value.windows(3).any(|part| part == b"://"),
        };
        if word.is_cut && is_end_needed {
            report(known, ArgumentEffect::TooLong);
        }
    }

    if !network_root && !integrity {
        if writable {
            report(Some("rw"), ArgumentEffect::RootWritable);
        } else if root {
            report(Some("root"), ArgumentEffect::RootIntegrityNotSeen);
        }
    }
    if is_alone && !names_console {
        report(Some("console"), ArgumentEffect::ConsoleByDefault);
    }
    true
}

/// An option that weakens dm-verity: it goes on with changed data, or it checks each block only
/// once. The kernel ignores the case. The first two parameters hold a device mapper table, the
/// others a list for systemd-veritysetup-generator(8).
fn weak_verity(name: &[u8], value: &[u8]) -> Option<(&'static str, ArgumentEffect)> {
    let known = [
        "dm_mod.create",
        "dm",
        "systemd.verity_root_options",
        "systemd.verity_usr_options",
    ]
    .into_iter()
    .find(|known| same_name(name, known))?;
    let has = |option: &str| {
        value.windows(option.len()).any(|part| {
            part.iter().zip(option.as_bytes()).all(|(&one, &other)| {
                let one = if one == b'-' { b'_' } else { one };
                one.eq_ignore_ascii_case(&other)
            })
        })
    };
    if has("ignore_corruption") {
        Some((known, NO_ACCESS_CONTROL))
    } else if has("check_at_most_once") {
        Some((known, WEAKER))
    } else {
        None
    }
}

fn matches(when: When, value: Option<&[u8]>) -> bool {
    match (when, value) {
        (When::Present, _) | (When::NotOff, None) => true,
        (When::NotOff, Some(value)) => !is_no(value),
        (_, None) => false,
        (When::Off, Some(value)) => is_no(value),
        (When::Starts(list), Some(value)) => {
            list.iter().any(|start| value.starts_with(start.as_bytes()))
        }
        (When::Except(list), Some(value)) => {
            !list.iter().any(|allowed| allowed.as_bytes() == value)
        }
    }
}

/// Words that init understands behind `--`.
fn init_word(word: &[u8]) -> Option<&'static str> {
    RULES
        .iter()
        .take_while(|rule| rule.effect == SHELL)
        .find(|rule| matches!(rule.when, When::Present) && rule.name.as_bytes() == word)
        .map(|rule| rule.name)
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

/// "No" for a yes/no parameter, by its first letters.
fn is_no(value: &[u8]) -> bool {
    matches!(
        value,
        [b'0' | b'n' | b'N' | b'f' | b'F', ..] | [b'o' | b'O', b'f' | b'F', ..]
    )
}

/// Whether a unit of systemd starts a rescue mode or a shell, by its name.
fn is_maintenance_unit(unit: &[u8]) -> bool {
    ["rescue", "emergency", "debug", "runlevel1"]
        .iter()
        .any(|known| {
            unit.windows(known.len())
                .any(|window| window == known.as_bytes())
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

/// `scheme://user:password@host`
fn has_url_password(value: &[u8]) -> bool {
    value.windows(3).enumerate().any(|(at, window)| {
        if window != b"://" {
            return false;
        }
        let rest = value.get(at.saturating_add(3)..).unwrap_or(&[]);
        let authority = rest.split(|&byte| byte == b'/').next().unwrap_or(rest);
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
        use ArgumentEffect::{AccessControlOff, ProtectionOff};
        assert!(found("quiet mitigations=auto pti=on selinux=1 debugfs=off").is_empty());
        assert_eq!(found("debugfs=on"), [(Some("debugfs"), ProtectionOff)]);
        assert_eq!(
            found("nokaslr mitigations=off selinux=0 selinux=1 module.sig-enforce=0"),
            [
                (Some("nokaslr"), ProtectionOff),
                (Some("mitigations"), ProtectionOff),
                (Some("selinux"), AccessControlOff),
                (Some("module.sig_enforce"), AccessControlOff),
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
            [(Some("dm_mod.create"), AccessControlOff), present]
        );
        assert_eq!(
            table("1 check_at_most_once"),
            [(Some("dm_mod.create"), ProtectionOff), present]
        );
        assert_eq!(
            found("systemd.verity_root_options=ignore-corruption"),
            [(Some("systemd.verity_root_options"), AccessControlOff)]
        );
        assert!(found("board.note=ignore_corruption").is_empty());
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
    fn secrets() {
        let secret = [(None::<&'static str>, ArgumentEffect::Secret)];
        for text in [
            "wifi_psk=x",
            "devicekey=x",
            "board.KEY=x",
            "url=http://user:x@192.0.2.1/a",
            "adminPassword=\\\"x y\\\"",
        ] {
            assert_eq!(found(text), secret, "{text}");
        }
        for text in ["wifi_psk=", "keyboard=x", "hotkey=x", "url=http://192.0.2.1:80/a@b"] {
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
        assert_eq!(
            severity(ArgumentEffect::Debugger, DeviceStage::Unknown),
            Severity::High
        );
    }
}
