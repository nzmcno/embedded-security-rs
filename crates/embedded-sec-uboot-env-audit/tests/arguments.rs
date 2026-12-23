//! Kernel arguments, stored and set by scripts.

mod common;

use common::*;
use embedded_sec_uboot_env_audit::{
    audit_text, Context, DeviceStage, FindingKind, Limit, Reach, Severity, UnresolvedReason,
};

#[test]
fn arguments_and_their_findings() {
    use FindingKind as K;
    use Severity::{High, Info, Low, Medium};
    let unknown = K::Unresolved(UnresolvedReason::KernelArgument);
    let unclear = K::Unresolved(UnresolvedReason::ValueUnclear);
    let cases = [
        ("init=/bin/sh", K::InitShell("init"), High),
        ("\"init=/bin/sh\"", K::InitShell("init"), High),
        ("rdinit=/bin/busybox", K::InitShell("rdinit"), High),
        ("init=/opt/start", K::InitReplaced("init"), Low),
        ("single", K::MaintenanceShell("single"), High),
        ("quiet -- single", K::MaintenanceShell("single"), High),
        (
            "systemd.unit=rescue.target",
            K::MaintenanceShell("systemd.unit"),
            High,
        ),
        ("nokaslr", K::ProtectionOff("nokaslr"), Medium),
        ("mitigations=off", K::ProtectionOff("mitigations"), Medium),
        ("spectre-v2=off", K::ProtectionOff("spectre_v2"), Medium),
        ("selinux=0", K::ProtectionOff("selinux"), High),
        ("selinux=no", unclear, Medium),
        ("enforcing=on", unclear, Medium),
        ("selinux=2", unclear, Medium),
        ("apparmor=0", K::ProtectionOff("apparmor"), High),
        ("apparmor=no", unclear, Medium),
        ("ipe.enforce=0", K::ProtectionOff("ipe.enforce"), High),
        ("cfi=kcfi,warn", K::ProtectionOff("cfi"), Medium),
        ("noexec=off", K::ProtectionOff("noexec"), Medium),
        ("arm64.nogcs", K::ProtectionOff("arm64.nogcs"), Medium),
        ("hardened-usercopy=off", K::ProtectionOff("hardened_usercopy"), Medium),
        ("debugfs=on", K::ProtectionOff("debugfs"), Medium),
        ("riscv_nousercfi=all", K::ProtectionOff("riscv_nousercfi"), Medium),
        (
            "tpm.disable_pcr_integrity=1",
            K::ProtectionOff("tpm.disable_pcr_integrity"),
            Medium,
        ),
        ("clearcpuid=smap", K::KernelParameterNotJudged("clearcpuid"), Info),
        (
            "dm_verity.keyring_unsealed=1",
            K::KernelParameterNotJudged("dm_verity.keyring_unsealed"),
            Info,
        ),
        ("sysctl.kernel.sysrq=1", K::KernelSysRq("sysctl.kernel.sysrq"), Medium),
        ("sysctl/kernel/sysrq=0x1ff", K::KernelSysRq("sysctl.kernel.sysrq"), Medium),
        ("sysctl.kernel.sysrq=\"1\"", K::KernelSysRq("sysctl.kernel.sysrq"), Medium),
        ("sysctl.kernel.sysrq=4", K::KernelSysRq("sysctl.kernel.sysrq"), Low),
        ("sysctl.kernel.sysrq=176", K::KernelSysRq("sysctl.kernel.sysrq"), Info),
        ("sysctl.kernel.sysrq=yes", unclear, Medium),
        ("sysctl.kernel.sysrq=${x}", unknown, Medium),
        (
            "sysctl.fs.suid_dumpable=1",
            K::ProtectionOff("sysctl.fs.suid_dumpable"),
            High,
        ),
        (
            "sysctl.kernel.randomize_va_space=0",
            K::ProtectionOff("sysctl.kernel.randomize_va_space"),
            Medium,
        ),
        ("sysctl.vm.swappiness=40", K::KernelParameterNotJudged("sysctl.*"), Info),
        ("quiet\x0binit=/bin/sh", K::InitShell("init"), High),
        ("root=/dev/nfs", K::RootOnNetwork("root"), High),
        ("root=/dev/mmcblk0p2 rw", K::RootWritable, Medium),
        ("root=/dev/mmcblk0p2 ro", K::RootIntegrityNotSeen, Low),
        ("root=/dev/mmcblk0p2 rw ro", K::RootIntegrityNotSeen, Low),
        ("root=/dev/mmcblk0p2 rw ro=1", K::RootWritable, Medium),
        ("root=/dev/mmcblk0p2 rw=1", K::RootIntegrityNotSeen, Low),
        ("console=ttyS0,115200", K::KernelConsole("console"), Low),
        ("kgdboc=ttyS0", K::KernelDebugger("kgdboc"), High),
        ("kgdboc_earlycon", K::KernelDebugger("kgdboc_earlycon"), High),
        ("ekgdboc=kbd", K::KernelDebugger("ekgdboc"), High),
        ("kgdbdbgp=0", K::KernelDebugger("kgdbdbgp"), High),
        ("sysrq_always_enabled", K::KernelSysRq("sysrq_always_enabled"), Medium),
        ("debug", K::KernelVerbose("debug"), Info),
        ("lsm=x", K::KernelParameterNotJudged("lsm"), Info),
        ("wifi_psk=abc", K::SecretInKernelArguments, High),
        ("pti=${x}", unknown, Medium),
        ("${x}", unknown, Medium),
        ("init=${x}", K::InitReplaced("init"), Medium),
    ];
    for (arguments, kind, expected) in cases {
        let text = format!("bootargs={arguments}\n");
        let report = audit(&text);
        let found = find(&report, kind).unwrap_or_else(|| panic!("nothing for {arguments}"));
        assert_eq!(found.severity, expected, "{arguments}");
        assert_eq!(found.reach, None, "{arguments}");
    }
}

#[test]
fn parameters_that_weaken_a_part() {
    use FindingKind as K;
    use Severity::{High, Info, Low, Medium};
    let unknown = K::Unresolved(UnresolvedReason::KernelArgument);
    let unclear = K::Unresolved(UnresolvedReason::ValueUnclear);
    for (arguments, kind, expected) in [
        ("init_on_free=0", K::ProtectionOff("init_on_free"), Low),
        (
            "proc_mem.force_override=always",
            K::ProtectionOff("proc_mem.force_override"),
            Low,
        ),
        ("proc_mem.force_override=x", unclear, Medium),
        ("iommu.passthrough=1", K::ProtectionOff("iommu.passthrough"), Medium),
        ("iommu.passthrough=${x}", unknown, Medium),
        ("iommu.strict=0", K::ProtectionOff("iommu.strict"), Low),
        ("iommu=pt", K::ProtectionOff("iommu"), Medium),
        ("kvm.nx_huge_pages=off", K::ProtectionOff("kvm.nx_huge_pages"), Low),
        ("checkreqprot=1", K::ProtectionOff("checkreqprot"), Medium),
        ("nobp=0", K::ProtectionOff("nobp"), Medium),
        ("slub_debug", K::ProtectionOff("slub_debug"), Medium),
        ("slab_debug=-", unclear, Medium),
        ("stack_guard_gap=1", K::ProtectionOff("stack_guard_gap"), Medium),
        ("tsa=user", K::ProtectionOff("tsa"), Low),
        ("tsa=off", K::ProtectionOff("tsa"), Medium),
        ("spectre-bhi=vmexit", K::ProtectionOff("spectre_bhi"), Low),
        ("rodata=noalias", K::ProtectionOff("rodata"), Low),
        ("loadpin.enforce=0", K::ProtectionOff("loadpin.enforce"), High),
        ("apparmor.enabled=0", K::ProtectionOff("apparmor.enabled"), High),
        ("kgdboc.kgdboc=ttyS0", K::KernelDebugger("kgdboc.kgdboc"), High),
        ("xmon=on", K::KernelDebugger("xmon"), High),
        ("xmon=nobt", K::KernelDebugger("xmon"), High),
        ("kpti=disable", K::ProtectionOff("kpti"), Medium),
        ("slab_merge", K::ProtectionOff("slab_merge"), Low),
        ("mem_encrypt=off", K::ProtectionOff("mem_encrypt"), Low),
        ("intremap=off", K::ProtectionOff("intremap"), Low),
        ("pci=disable_acs_redir=0000:00:1c.0", K::ProtectionOff("pci"), Low),
        ("efi=no_disable_early_pci_dma", K::ProtectionOff("efi"), Low),
        (
            "arm-smmu.disable_bypass=0",
            K::ProtectionOff("arm-smmu.disable_bypass"),
            Medium,
        ),
        (
            "module.sig_enforce=0",
            K::KernelParameterNotJudged("module.sig_enforce"),
            Info,
        ),
        (
            "dm_verity.require_signatures=0",
            K::KernelParameterNotJudged("dm_verity.require_signatures"),
            Info,
        ),
        (
            "bpf.keyring_unsealed=1",
            K::KernelParameterNotJudged("bpf.keyring_unsealed"),
            Info,
        ),
        (
            "initcall_blacklist=some_init",
            K::KernelParameterNotJudged("initcall_blacklist"),
            Info,
        ),
    ] {
        let text = format!("bootargs={arguments}\n");
        assert_eq!(severity(&audit(&text), kind), Some(expected), "{arguments}");
    }
}

#[test]
fn quotes_that_are_not_closed() {
    let kind = FindingKind::KernelQuoteOpen;
    let selinux = FindingKind::ProtectionOff("selinux");
    let report = audit("bootargs=console=null note=\"a selinux=0\n");
    assert_eq!(severity(&report, kind), Some(Severity::Medium));
    assert!(!has(&report, selinux) && !kind.is_unknown());

    let report = audit("bootargs=console=null note=\"a\" selinux=0\n");
    assert!(!has(&report, kind) && has(&report, selinux));
    // The third one opens again. A single quote is an ordinary character.
    assert!(has(&audit("bootargs=a=\"b\"\"c\n"), kind));
    assert!(!has(&audit("bootargs=a='b\n"), kind));
    // A part of a list, and the quotes of a script.
    assert!(!has(&audit("extraargs=a=\"b\n"), kind));
    assert!(!has(&audit("bootcmd=setenv bootargs a=\\\"b\n"), kind));
}

#[test]
fn hardened_arguments_have_no_finding() {
    for arguments in [
        "console=null root=/dev/dm-0 roothash=00ff ro quiet",
        "console=null root=/dev/dm-0 dm-mod.create=\"r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2\"",
        "mitigations=auto pti=on console=null l1tf=full selinux=1 enforcing=1 debugfs=off",
        "console=null sysctl.kernel.sysrq=0 sysctl.kernel.randomize_va_space=2",
        "console=null sysctl/fs/protected_symlinks=1 sysctl.fs.suid_dumpable=0",
        "console=null init_on_free=1 iommu.passthrough=0 iommu.strict=1 checkreqprot=0 tsa=on",
        "console=null proc_mem.force_override=never module.sig_enforce=1 loadpin.enforce=1",
    ] {
        let text = format!("bootdelay=-2\nbootcmd=reset\nbootargs={arguments}\n");
        assert_eq!(
            kinds(&audit(&text)),
            [FindingKind::LinuxAccessUnknown],
            "{arguments}"
        );
    }
}

#[test]
fn console_severity_follows_the_stage() {
    let text = b"bootargs=console=ttyS0\n";
    let with = |stage| {
        let context = Context::new().with_stage(stage);
        severity(
            &audit_text(text, &context),
            FindingKind::KernelConsole("console"),
        )
    };
    assert_eq!(with(DeviceStage::Production), Some(Severity::Medium));
    assert_eq!(with(DeviceStage::Development), Some(Severity::Info));
    assert_eq!(with(DeviceStage::Unknown), Some(Severity::Low));
}

#[test]
fn sysrq_and_debuggers_are_wanted_in_development() {
    let text = b"bootargs=sysrq_always_enabled sysctl.kernel.sysrq=4 kgdbwait kgdboc=ttyS0\n";
    for (stage, always, mask, debugger) in [
        (DeviceStage::Production, Severity::Medium, Severity::Low, Severity::High),
        (DeviceStage::Unknown, Severity::Medium, Severity::Low, Severity::High),
        (DeviceStage::Development, Severity::Info, Severity::Info, Severity::Info),
    ] {
        let report = audit_text(text, &Context::new().with_stage(stage));
        let severity = |kind| severity(&report, kind);
        assert_eq!(
            severity(FindingKind::KernelSysRq("sysrq_always_enabled")),
            Some(always),
            "{stage:?}"
        );
        assert_eq!(
            severity(FindingKind::KernelSysRq("sysctl.kernel.sysrq")),
            Some(mask),
            "{stage:?}"
        );
        for name in ["kgdbwait", "kgdboc"] {
            let kind = FindingKind::KernelDebugger(name);
            assert_eq!(severity(kind), Some(debugger), "{stage:?} {name}");
        }
    }
}

#[test]
fn programs_read_what_is_after_two_dashes() {
    use FindingKind as K;
    use Severity::{High, Low, Medium};
    for (arguments, kind, expected) in [
        ("-- init=/bin/sh", K::InitShell("init"), High),
        ("-- systemd.unit=rescue.target", K::MaintenanceShell("systemd.unit"), High),
        ("-- systemd.debug_shell", K::MaintenanceShell("systemd.debug_shell"), High),
        ("-- rd.shell=1", K::MaintenanceShell("rd.shell"), High),
        ("-- break=premount", K::MaintenanceShell("break"), High),
        ("-- systemd.verity=0", K::ProtectionOff("systemd.verity"), High),
        (
            "-- systemd.verity_root_options=ignore-corruption",
            K::ProtectionOff("ignore_corruption"),
            High,
        ),
        ("root=/dev/sda1 ro -- rw", K::RootWritable, Medium),
        ("-- root=/dev/sda1", K::RootIntegrityNotSeen, Low),
        ("-- wifi_psk=abc", K::SecretInKernelArguments, High),
        ("-- a=${x}", K::Unresolved(UnresolvedReason::KernelArgument), Medium),
    ] {
        let text = format!("bootargs=console=null {arguments}\n");
        assert_eq!(severity(&audit(&text), kind), Some(expected), "{arguments}");
    }

    // The kernel stops there. `ro` does not take back what it read before.
    let words = "nokaslr selinux=0 rdinit=/bin/sh systemd.debug_shell=0 rd.shell=0";
    let text = format!("bootdelay=-2\nbootcmd=reset\nbootargs=console=null -- {words}\n");
    assert_eq!(kinds(&audit(&text)), [K::LinuxAccessUnknown]);
    assert!(has(&audit("bootargs=root=/dev/sda1 rw -- ro\n"), K::RootWritable));
    assert!(has(&audit("bootargs=quiet -- console=ttyS0\n"), K::KernelConsoleDefault));
}

#[test]
fn settings_from_variables() {
    let kind = FindingKind::KernelSysRq("sysctl.kernel.sysrq");
    let text = "bootargs=sysctl.kernel.sysrq=${keys}\nkeys=64\n";
    assert_eq!(severity(&audit(text), kind), Some(Severity::Medium));

    // A setting that is not in the table is not judged, whether its value is known or not.
    let report = audit("bootargs=sysctl.vm.swappiness=${x}\n");
    assert!(has(&report, FindingKind::KernelParameterNotJudged("sysctl.*")));
    assert!(!has(&report, FindingKind::Unresolved(UnresolvedReason::KernelArgument)));

    // The value is too long to be read.
    let text = format!("bootargs=sysctl.kernel.sysrq={}1\n", "0".repeat(64));
    let too_long = FindingKind::Unresolved(UnresolvedReason::WordTooLong);
    assert_eq!(severity(&audit(&text), too_long), Some(Severity::Medium));
}

#[test]
fn stored_references_are_resolved() {
    let console = FindingKind::KernelConsole("console");
    assert!(has(&audit("bootargs=console=${con}\ncon=ttyS0\n"), console));
    assert!(!has(&audit("bootargs=console=${con}\ncon=null\n"), console));

    let report = audit("bootargs=quiet ${extra}\nextra=init=/bin/sh\n");
    assert!(has(&report, FindingKind::InitShell("init")));
}

#[test]
fn arguments_set_by_scripts() {
    let text = "bootcmd=run mmcargs; bootm 0x1#c\n\
                mmcargs=setenv bootargs console=${console} init=/bin/sh\n\
                console=ttyS0\n";
    let report = audit(text);
    let shell = find(&report, FindingKind::InitShell("init")).unwrap();
    assert_eq!(shell.reach, Some(Reach::Direct));
    assert_eq!(shell.variable.unwrap().as_bytes(), Some(&b"mmcargs"[..]));
    assert!(has(&report, FindingKind::KernelConsole("console")));
    assert!(!has(&report, FindingKind::KernelArgumentsNotSeen));

    // Arguments that reach `bootargs` through another variable.
    let report = audit("bootcmd=setenv x 'rw init=/bin/sh'; setenv bootargs ${x}\n");
    assert!(has(&report, FindingKind::InitShell("init")));

    // The name is not known completely, but it says "args".
    let report = audit("bootcmd=setenv ${p}args init=/bin/sh\n");
    assert!(has(&report, FindingKind::InitShell("init")));
}

#[test]
fn appending_is_no_circle_but_circles_end() {
    let limit = FindingKind::LimitReached(Limit::KernelArguments);
    let report = audit(
        "bootargs=quiet\n\
         bootcmd=setenv bootargs ${bootargs} a; setenv bootargs ${bootargs} b\n",
    );
    assert!(!has(&report, limit));
    let report = audit("bootargs=${bootargs} quiet\n");
    assert!(!has(&report, limit));
    let report = audit("bootargs=${a}\na=${b}\nb=${a}\n");
    assert!(has(&report, limit));
}

#[test]
fn word_limit_is_reported() {
    let limit = FindingKind::LimitReached(Limit::KernelArguments);
    let text = format!("bootargs={}\n", "q ".repeat(4096));
    assert!(!has(&audit(&text), limit));
    let text = format!("bootargs={}\n", "q ".repeat(4097));
    assert!(has(&audit(&text), limit));
}

#[test]
fn arguments_after_parentheses_are_seen() {
    let report = audit("bootcmd=setenv bootargs mtdparts=x:1M(boot),- init=/bin/sh\n");
    let shell = find(&report, FindingKind::InitShell("init")).unwrap();
    assert_eq!(shell.reach, Some(Reach::Direct));
    // `boot` is the name of a partition here, not a command.
    assert!(!has(&report, FindingKind::RunCycle));
}

#[test]
fn root_hash_from_a_variable() {
    let missing = FindingKind::RootIntegrityNotSeen;
    let unknown = FindingKind::Unresolved(UnresolvedReason::KernelArgument);
    let arguments = "bootargs=root=/dev/dm-0 roothash=${h} ro\n";
    let report = audit(arguments);
    assert!(has(&report, missing) && has(&report, unknown));

    let text = format!("{arguments}h=\n");
    assert!(has(&audit(&text), missing));

    let text = format!("{arguments}h=00ff\n");
    let report = audit(&text);
    assert!(!has(&report, missing) && !has(&report, unknown));
}

#[test]
fn verity_can_be_switched_off() {
    let kind = FindingKind::ProtectionOff("systemd.verity");
    let report = audit("bootargs=root=/dev/dm-0 roothash=00ff systemd.verity=0 ro\n");
    assert_eq!(severity(&report, kind), Some(Severity::High));
    assert!(!has(&audit("bootargs=systemd.verity=yes\n"), kind));
}

#[test]
fn weak_verity_options_are_reported() {
    let corrupt = FindingKind::ProtectionOff("ignore_corruption");
    let once = FindingKind::ProtectionOff("check_at_most_once");
    let table = "r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2 4096 4096 1 1 sha256 00 11";

    // The table is longer than a word that is kept. The check is there, but weak.
    let text = format!("bootargs=root=/dev/dm-0 dm-mod.create=\"{table} 1 ignore_corruption\"\n");
    let report = audit(&text);
    assert_eq!(severity(&report, corrupt), Some(Severity::High));
    assert!(!has(&report, once));
    assert!(!has(&report, FindingKind::RootIntegrityNotSeen));

    let text = format!("bootargs=dm=\"{table} 1 Check_At_Most_Once\"\n");
    assert_eq!(severity(&audit(&text), once), Some(Severity::Medium));
    let text = format!("bootargs=dm=\"{table}\"\n");
    let report = audit(&text);
    assert!(!has(&report, corrupt) && !has(&report, once));

    // systemd writes hyphens.
    let report = audit("bootargs=systemd.verity_root_options=ignore-corruption roothash=00ff\n");
    assert!(has(&report, corrupt));
    // Another parameter with the same text.
    assert!(!has(&audit("bootargs=note=ignore_corruption\n"), corrupt));

    // In a `setenv` the words of the table stand apart.
    let text = format!(
        "bootcmd=setenv bootargs dm-mod.create=\\\"{table} 1 ignore_corruption\\\"\n"
    );
    let report = audit(&text);
    let found = find(&report, corrupt).unwrap();
    assert_eq!((found.severity, found.reach), (Severity::High, Some(Reach::Direct)));
}

#[test]
fn verity_tables_from_variables() {
    let corrupt = FindingKind::ProtectionOff("ignore_corruption");
    let missing = FindingKind::RootIntegrityNotSeen;
    let unknown = FindingKind::Unresolved(UnresolvedReason::KernelArgument);
    let table = "0 8 verity 1 /dev/sda1 /dev/sda2 1";

    // With quotes around the reference, or in the stored value.
    for (reference, quote) in [("\"${t}\"", ""), ("${t}", "\"")] {
        let arguments = format!("bootargs=root=/dev/dm-0 dm={reference}\n");
        let text = format!("{arguments}t={quote}{table} ignore_corruption{quote}\n");
        let report = audit(&text);
        assert!(has(&report, corrupt), "{text}");
        assert!(!has(&report, missing) && !has(&report, unknown), "{text}");

        let report = audit(&arguments);
        assert!(has(&report, unknown) && has(&report, missing), "{arguments}");
    }

    // The options are not known.
    let text = format!("bootargs=dm=\"{table} ${{options}}\"\n");
    assert!(has(&audit(&text), unknown));
}

#[test]
fn a_blank_in_a_stored_value_ends_the_argument() {
    let shell = FindingKind::InitShell("init");
    assert!(has(&audit("bootargs=root=${r}\nr=/dev/sda1 init=/bin/sh\n"), shell));
    assert!(has(&audit("bootargs=init=${i}\ni=/bin/sh quiet\n"), shell));
    assert!(has(&audit("bootargs=init=${i}\ni=\"/bin/sh\"\n"), shell));
    // Quotes hold it together.
    assert!(!has(&audit("bootargs=root=\"${r}\"\nr=/dev/sda1 init=/bin/sh\n"), shell));
}

#[test]
fn arguments_without_a_console() {
    let kind = FindingKind::KernelConsoleDefault;
    let with = |text: &str, stage| {
        severity(&audit_text(text.as_bytes(), &Context::new().with_stage(stage)), kind)
    };
    let text = "bootargs=quiet\n";
    assert_eq!(with(text, DeviceStage::Unknown), Some(Severity::Low));
    assert_eq!(with(text, DeviceStage::Production), Some(Severity::Medium));
    assert_eq!(with(text, DeviceStage::Development), Some(Severity::Info));

    let named = |text: &str| !has(&audit(text), kind);
    // Without a value, `console` names nothing.
    assert!(!named("bootargs=quiet console\n"));
    for value in ["ttyS0", "null", ""] {
        assert!(named(&format!("bootargs=quiet console={value}\n")), "{value}");
    }
    assert!(named("bootargs=quiet ${extra}\nextra=console=ttyS0\n"));
    assert!(!named("bootargs=quiet ${extra}\nextra=ro\n"));
    // A part of the list, and a list with a part that is not known.
    assert!(named("extraargs=quiet\n"));
    assert!(named("bootargs=quiet ${extra}\n"));

    // The first list has no console. The second one adds to a list that was judged before.
    let report = audit("bootcmd=setenv bootargs quiet; setenv bootargs ${bootargs} ro\n");
    let found: Vec<_> = kinds(&report).into_iter().filter(|found| *found == kind).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(find(&report, kind).unwrap().reach, Some(Reach::Direct));
    assert!(named("bootcmd=setenv bootargs console=ttyS0; setenv bootargs ${bootargs} ro\n"));
}

#[test]
fn empty_arguments_count_as_not_seen() {
    let kind = FindingKind::KernelArgumentsNotSeen;
    for text in ["bootargs=\n", "bootargs=  \n", "bootargs=${x}\nx=\n"] {
        let report = audit(text);
        assert!(has(&report, kind), "{text}");
        assert!(!has(&report, FindingKind::KernelConsoleDefault), "{text}");
    }
    // Not known is something else than empty.
    assert!(!has(&audit("bootargs=${x}\n"), kind));
    assert!(!has(&audit("bootargs=quiet\n"), kind));
}

#[test]
fn long_arguments_may_be_cut() {
    let kind = FindingKind::KernelArgumentsLong;
    let list = |len: usize| format!("bootargs=console=null {}\n", "x".repeat(len - 13));
    assert!(!has(&audit(&list(1023)), kind));
    assert_eq!(severity(&audit(&list(1024)), kind), Some(Severity::Low));

    // The list that is followed counts too.
    let half = "x".repeat(600);
    let text = format!("bootargs={half} ${{more}}\nmore={half}\n");
    assert!(has(&audit(&text), kind));
}

#[test]
fn many_equal_names_and_a_long_table_stay_bounded() {
    // Every stored `x` is judged once, whatever the length of the text around the reference.
    let mut text = format!("bootargs=dm={}${{x}}\n", "\"".repeat(2_000));
    text.push_str(&"x=0 8 verity 1 ignore_corruption\n".repeat(500));
    let report = audit(&text);
    assert!(has(&report, FindingKind::ProtectionOff("ignore_corruption")));
}

#[test]
fn lookup_limit_holds_for_arguments() {
    let limit = FindingKind::LimitReached(Limit::Lookups);
    let text = format!("bootargs={}\nx=quiet\n", " ${x}".repeat(512));
    assert!(!has(&audit(&text), limit));
    let text = format!("bootargs={}\nx=quiet\n", " ${x}".repeat(513));
    assert!(has(&audit(&text), limit));
}
