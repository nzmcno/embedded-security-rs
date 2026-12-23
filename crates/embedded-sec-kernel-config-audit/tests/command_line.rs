//! The built-in command line.

mod common;

use common::{changed, found_in, kinds, with};
use embedded_sec_kernel_config_audit::{
    ArgumentEffect, CommandLineUse, Context, DeviceStage, FindingKind, MAX_ARGUMENTS,
};

fn usage(text: &str) -> Option<CommandLineUse> {
    kinds(text, &Context::new())
        .into_iter()
        .find_map(|kind| match kind {
            FindingKind::CommandLine(usage) => Some(usage),
            _ => None,
        })
}

fn has_boot_loader_note(text: &str) -> bool {
    kinds(text, &Context::new()).contains(&FindingKind::BootLoaderArguments)
}

#[test]
fn use_of_the_text() {
    for (options, expected) in [
        ("CONFIG_CMDLINE_FORCE=y\n", CommandLineUse::Always),
        ("CONFIG_CMDLINE_OVERRIDE=y\n", CommandLineUse::Always),
        ("CONFIG_CMDLINE_EXTEND=y\n", CommandLineUse::Combined),
        ("CONFIG_CMDLINE_FROM_BOOTLOADER=y\n", CommandLineUse::Fallback),
        ("CONFIG_CMDLINE_FALLBACK=y\n", CommandLineUse::Fallback),
        ("", CommandLineUse::Unknown),
        ("CONFIG_CMDLINE_BOOL=y\n", CommandLineUse::Unknown),
        (
            "CONFIG_X86=y\nCONFIG_CMDLINE_BOOL=y\n# CONFIG_CMDLINE_OVERRIDE is not set\n",
            CommandLineUse::Combined,
        ),
        // Contradictory, so nobody is told that the boot loader has no influence.
        (
            "CONFIG_CMDLINE_FORCE=y\nCONFIG_CMDLINE_EXTEND=y\n",
            CommandLineUse::Unknown,
        ),
    ] {
        let text = format!("CONFIG_CMDLINE=\"quiet\"\n{options}");
        assert_eq!(usage(&text), Some(expected), "{options}");
        assert_eq!(
            has_boot_loader_note(&text),
            expected != CommandLineUse::Always,
            "{options}"
        );
    }
}

#[test]
fn no_text() {
    let empty = ("CMDLINE", "CONFIG_CMDLINE=\"\"");
    assert_eq!(changed(&[empty]), ["info BOOT-ARGS -"]);
    assert_eq!(
        changed(&[("CMDLINE", "")]),
        ["info CMDLINE-MISSING CMDLINE", "info BOOT-ARGS -"]
    );
    let switched_off = "# CONFIG_CMDLINE_BOOL is not set\n";
    let found = found_in(switched_off, &Context::new());
    assert!(!found.iter().any(|finding| finding.contains("CMDLINE")));
}

#[test]
fn arguments() {
    let line = "CONFIG_CMDLINE=\"console=ttyS0 nokaslr selinux=0 init=/bin/sh\"";
    let text = with(&[("CMDLINE", line)]);
    let effects = |context: &Context| -> Vec<(String, Option<&'static str>, ArgumentEffect)> {
        common::visited(&text, context)
            .iter()
            .filter_map(|finding| match finding.kind {
                FindingKind::Argument { name, effect } => {
                    Some((finding.severity.to_string(), name, effect))
                }
                _ => None,
            })
            .collect()
    };
    let expected = |console: &str| {
        [
            (console, "console", ArgumentEffect::Console),
            ("medium", "nokaslr", ArgumentEffect::ProtectionOff),
            ("high", "selinux", ArgumentEffect::AccessControlOff),
            ("high", "init", ArgumentEffect::InitShell),
        ]
        .map(|(severity, name, effect)| (severity.to_owned(), Some(name), effect))
    };
    assert_eq!(effects(&Context::new()), expected("low"));
    assert_eq!(
        effects(&Context::new().with_stage(DeviceStage::Production)),
        expected("medium")
    );
}

#[test]
fn escaped_quotes() {
    let line = "CONFIG_CMDLINE=\"console=null board.note=\\\"a nokaslr b\\\" pti=off\"";
    assert_eq!(changed(&[("CMDLINE", line)]), ["medium ARG CMDLINE"]);
}

#[test]
fn too_many_arguments() {
    let words = format!("console=null {}", "a ".repeat(MAX_ARGUMENTS - 1));
    let line = |end: &str| format!("CONFIG_CMDLINE=\"{words}{end}\"");
    assert!(changed(&[("CMDLINE", &line(""))]).is_empty());
    assert_eq!(
        changed(&[("CMDLINE", &line("nokaslr"))]),
        ["medium ARG-LIMIT CMDLINE"]
    );
}

#[test]
fn console_that_nobody_names() {
    // The boot loader can name one, unless the built-in text is the only one.
    let line = ("CMDLINE", "CONFIG_CMDLINE=\"quiet\"");
    assert_eq!(changed(&[line]), ["low ARG CMDLINE"]);
    let fallback = [
        line,
        ("CMDLINE_FORCE", ""),
        ("CMDLINE_FROM_BOOTLOADER", "CONFIG_CMDLINE_FROM_BOOTLOADER=y"),
    ];
    assert_eq!(changed(&fallback), ["info BOOT-ARGS -"]);
}

#[test]
fn weak_integrity_check_of_the_root_file_system() {
    let line = |options: &str| {
        format!("CONFIG_CMDLINE=\"console=null systemd.verity_root_options={options}\"")
    };
    assert_eq!(
        changed(&[("CMDLINE", &line("ignore-corruption"))]),
        ["high ARG CMDLINE"]
    );
    assert_eq!(
        changed(&[("CMDLINE", &line("check-at-most-once"))]),
        ["medium ARG CMDLINE"]
    );
}

#[test]
fn sysrq_settings_and_unclear_values() {
    for (argument, expected) in [
        ("sysrq_always_enabled", "medium ARG CMDLINE"),
        ("sysctl.kernel.sysrq=1", "medium ARG CMDLINE"),
        ("sysctl/kernel/sysrq=4", "low ARG CMDLINE"),
        ("sysctl.kernel.sysrq=176", "info ARG CMDLINE"),
        ("sysctl.fs.suid_dumpable=1", "high ARG CMDLINE"),
        ("sysctl.vm.swappiness=1", "info ARG CMDLINE"),
        ("selinux=no", "medium ARG CMDLINE"),
        ("apparmor=no", "medium ARG CMDLINE"),
        ("cfi=kcfi,warn", "medium ARG CMDLINE"),
        ("kgdbwait", "high ARG CMDLINE"),
        // systemd reads the whole line, the kernel stops at the dashes.
        ("-- systemd.unit=rescue.target nokaslr", "high ARG CMDLINE"),
    ] {
        let line = format!("CONFIG_CMDLINE=\"console=null {argument}\"");
        assert_eq!(changed(&[("CMDLINE", &line)]), [expected], "{argument}");
    }

    let unclear = FindingKind::Argument {
        name: Some("enforcing"),
        effect: ArgumentEffect::ValueUnclear,
    };
    assert!(unclear.is_unknown());
    assert_eq!(
        unclear.to_string(),
        "enforcing has a value without a documented meaning"
    );
    let text = with(&[("CMDLINE", "CONFIG_CMDLINE=\"console=null enforcing=on\"")]);
    assert!(common::kinds(&text, &Context::new()).contains(&unclear));
}
