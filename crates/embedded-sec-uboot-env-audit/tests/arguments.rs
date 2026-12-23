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
        ("root=/dev/nfs", K::RootOnNetwork("root"), High),
        ("root=/dev/mmcblk0p2 rw", K::RootWritable, Medium),
        ("root=/dev/mmcblk0p2 ro", K::RootIntegrityNotSeen, Low),
        ("root=/dev/mmcblk0p2 rw ro", K::RootIntegrityNotSeen, Low),
        ("console=ttyS0,115200", K::KernelConsole("console"), Low),
        ("kgdboc=ttyS0", K::KernelDebugger("kgdboc"), High),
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
fn hardened_arguments_have_no_finding() {
    for arguments in [
        "root=/dev/dm-0 roothash=00ff ro quiet",
        "root=/dev/dm-0 dm-mod.create=\"r,,,ro,0 8 verity 1 /dev/sda1 /dev/sda2\"",
        "mitigations=auto pti=on console=null l1tf=full",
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
fn lookup_limit_holds_for_arguments() {
    let limit = FindingKind::LimitReached(Limit::Lookups);
    let text = format!("bootargs={}\nx=quiet\n", " ${x}".repeat(512));
    assert!(!has(&audit(&text), limit));
    let text = format!("bootargs={}\nx=quiet\n", " ${x}".repeat(513));
    assert!(has(&audit(&text), limit));
}
