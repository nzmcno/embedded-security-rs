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
fn parameters_that_weaken_a_part() {
    for (argument, expected) in [
        ("init_on_free=0", "low"),
        ("proc_mem.force_override=always", "low"),
        ("proc_mem.force_override=x", "medium"),
        ("iommu.passthrough=1", "medium"),
        ("iommu.strict=0", "low"),
        ("iommu=pt", "medium"),
        ("kvm.nx_huge_pages=off", "low"),
        ("checkreqprot=1", "medium"),
        ("nobp=0", "medium"),
        ("slub_debug", "medium"),
        ("slab_debug=-", "medium"),
        ("stack_guard_gap=1", "medium"),
        ("tsa=user", "low"),
        ("tsa=off", "medium"),
        ("spectre-bhi=vmexit", "low"),
        ("rodata=noalias", "low"),
        ("loadpin.enforce=0", "high"),
        ("apparmor.enabled=0", "high"),
        ("kgdboc.kgdboc=ttyS0", "high"),
        ("xmon=on", "high"),
        ("xmon=nobt", "high"),
        ("kpti=disable", "medium"),
        ("slab_merge", "low"),
        ("mem_encrypt=off", "low"),
        ("intremap=off", "low"),
        ("pci=disable_acs_redir=0000:00:1c.0", "low"),
        ("efi=no_disable_early_pci_dma", "low"),
        ("arm-smmu.disable_bypass=0", "medium"),
        ("module.sig_enforce=0", "info"),
        ("dm_verity.require_signatures=0", "info"),
        ("bpf.keyring_unsealed=1", "info"),
        ("initcall_blacklist=some_init", "info"),
    ] {
        let line = format!("CONFIG_CMDLINE=\"console=null {argument}\"");
        let expected = format!("{expected} ARG CMDLINE");
        assert_eq!(changed(&[("CMDLINE", &line)]), [expected], "{argument}");
    }
    let line = "CONFIG_CMDLINE=\"console=null init_on_free=1 iommu.passthrough=0 iommu.strict=1 \
                checkreqprot=0 tsa=on proc_mem.force_override=never module.sig_enforce=1 \
                loadpin.enforce=1\"";
    assert!(changed(&[("CMDLINE", line)]).is_empty());
}

#[test]
fn quotes_that_are_not_closed() {
    let line = |list: &str| format!("CONFIG_CMDLINE=\"console=null {list}\"");
    let open = line("note=\\\"a selinux=0");
    assert_eq!(changed(&[("CMDLINE", &open)]), ["medium ARG CMDLINE"]);
    let kind = FindingKind::Argument {
        name: None,
        effect: ArgumentEffect::QuoteOpen,
    };
    assert!(common::kinds(&with(&[("CMDLINE", &open)]), &Context::new()).contains(&kind));
    assert!(!kind.is_unknown());

    let closed = line("note=\\\"a\\\" selinux=0");
    assert_eq!(changed(&[("CMDLINE", &closed)]), ["high ARG CMDLINE"]);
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
