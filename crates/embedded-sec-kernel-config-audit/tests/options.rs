//! Judgement of single options.

mod common;

use common::{about, changed, found_in, hardened, kinds, not_set, state, with};
use embedded_sec_kernel_config_audit::{
    audit_config, Architecture, Context, DeviceStage, FileKind, FindingKind, KernelVersion,
    MemoryAccess, MissingReason, OptionState,
};

/// Protections of the hardened file, and the severity when they are off or missing.
const PROTECTIONS: [(&str, &str); 19] = [
    ("STRICT_KERNEL_RWX", "high"),
    ("STRICT_MODULE_RWX", "high"),
    ("MODULE_SIG", "high"),
    ("MODULE_SIG_FORCE", "high"),
    ("HARDENED_USERCOPY", "medium"),
    ("FORTIFY_SOURCE", "medium"),
    ("RANDOMIZE_BASE", "medium"),
    ("UNMAP_KERNEL_AT_EL0", "medium"),
    ("SECCOMP", "medium"),
    ("SECCOMP_FILTER", "medium"),
    ("BPF_UNPRIV_DEFAULT_OFF", "medium"),
    ("VMAP_STACK", "low"),
    ("INIT_ON_ALLOC_DEFAULT_ON", "low"),
    ("SLAB_FREELIST_RANDOM", "low"),
    ("SLAB_FREELIST_HARDENED", "low"),
    ("ARM64_SW_TTBR0_PAN", "low"),
    ("SECURITY", "low"),
    ("SECURITY_YAMA", "low"),
    ("SECURITY_DMESG_RESTRICT", "low"),
];

fn fragment(major: u16, minor: u16, architecture: Architecture) -> Context {
    Context::new()
        .with_version(KernelVersion::new(major, minor))
        .with_architecture(architecture)
        .with_file_kind(FileKind::Fragment)
}

#[test]
fn hardened_file_has_no_weakness() {
    let report = audit_config::<8>(hardened().as_bytes(), &Context::new());
    assert_eq!(found_in(&hardened(), &Context::new()), ["info CMDLINE CMDLINE"]);
    assert!(!report.is_incomplete());
    let facts = report.facts();
    assert_eq!(facts.version, Some(KernelVersion::new(6, 12)));
    assert_eq!(facts.architecture, Some(Architecture::Arm64));
    assert_eq!(facts.file_kind, Some(FileKind::Complete));
}

#[test]
fn protections_that_are_off_or_missing() {
    for (name, severity) in PROTECTIONS {
        let expected = [format!("{severity} OFF {name}")];
        assert_eq!(changed(&[(name, &not_set(name))]), expected);
        assert_eq!(changed(&[(name, &format!("CONFIG_{name}=n"))]), expected);
        assert_eq!(changed(&[(name, "")]), [format!("{severity} MISSING {name}")]);
    }
}

#[test]
fn missing_without_version_or_architecture_is_less_severe() {
    let text = with(&[("STRICT_KERNEL_RWX", ""), ("ARM64", "")]);
    let text = text.replace("Linux/arm64", "Linux/powerpc");
    assert_eq!(
        about("STRICT_KERNEL_RWX", &text, &Context::new()),
        ["medium MISSING STRICT_KERNEL_RWX"]
    );
    let text = with(&[("SECCOMP", "")]).replace("6.12.0", "unknown");
    assert_eq!(about("SECCOMP", &text, &Context::new())[0], "low MISSING SECCOMP");
}

#[test]
fn first_release_depends_on_the_architecture() {
    // RISC-V got the filter for /dev/mem with 5.11, so it is surely not there in 5.10.
    let text = "CONFIG_DEVMEM=y\n";
    assert_eq!(
        about("DEVMEM", text, &fragment(5, 10, Architecture::Riscv)),
        ["high DEVMEM DEVMEM"]
    );
    assert_eq!(
        about("DEVMEM", text, &fragment(5, 11, Architecture::Riscv)),
        ["medium DEVMEM DEVMEM"]
    );
    assert_eq!(
        about("KERNEL_RWX", "", &fragment(5, 6, Architecture::Riscv)),
        ["medium MISSING STRICT_KERNEL_RWX"]
    );
    assert!(about("KEXEC_FILE", "", &fragment(6, 12, Architecture::Arm)).is_empty());
}

#[test]
fn mitigations_can_be_chosen_on_x86_only() {
    let found = |architecture| about("CPU_MITIGATIONS", "", &fragment(6, 12, architecture));
    assert_eq!(found(Architecture::X86), ["info MISSING CPU_MITIGATIONS"]);
    assert!(found(Architecture::Arm64).is_empty());
}

#[test]
fn user_memory_on_arm() {
    let found = |text: &str| about("PAN", text, &fragment(6, 12, Architecture::Arm));
    // With large page tables there is no CPU_SW_DOMAIN_PAN, but the protection is on.
    assert!(found("CONFIG_ARM_PAN=y\n").is_empty());
    assert_eq!(found("# CONFIG_ARM_PAN is not set\n"), ["low OFF ARM_PAN"]);
    assert_eq!(found(""), ["info MISSING ARM_PAN"]);
    assert_eq!(
        about("PAN", "", &fragment(4, 9, Architecture::Arm)),
        ["info MISSING CPU_SW_DOMAIN_PAN"]
    );
}

#[test]
fn risks_that_are_on_or_missing() {
    for (name, severity) in [
        ("DEVPORT", "medium"),
        ("PROC_KCORE", "medium"),
        ("HIBERNATION", "low"),
        ("COMPAT_BRK", "low"),
        ("MODULE_FORCE_LOAD", "low"),
        ("LDISC_AUTOLOAD", "low"),
        ("LEGACY_TIOCSTI", "low"),
        ("KPROBES", "info"),
    ] {
        assert_eq!(
            changed(&[(name, &format!("CONFIG_{name}=y"))]),
            [format!("{severity} RISK {name}")]
        );
        assert_eq!(changed(&[(name, "")]), [format!("info RISK-MISSING {name}")]);
    }
    for name in ["DEVMEM", "KEXEC", "KEXEC_FILE", "KGDB", "MAGIC_SYSRQ"] {
        assert_eq!(changed(&[(name, "")]), [format!("info RISK-MISSING {name}")]);
    }
}

#[test]
fn off_no_and_missing_are_different_states() {
    let state_of = |line: &str| state("DEVMEM", &with(&[("DEVMEM", line)]), &Context::new());
    let (set, at) = state_of("CONFIG_DEVMEM=y");
    assert_eq!(set, OptionState::BuiltIn);
    assert!(at.is_some());
    assert_eq!(state_of("CONFIG_DEVMEM=n"), (OptionState::No, at));
    assert_eq!(
        state_of("# CONFIG_DEVMEM is not set"),
        (OptionState::NotSet, at)
    );
    assert_eq!(state_of("CONFIG_DEVMEM=1"), (OptionState::Invalid, at));
    assert_eq!(
        state_of(""),
        (OptionState::Missing(MissingReason::Unexplained), None)
    );
    let text = with(&[("LKDTM", "CONFIG_LKDTM=m")]);
    assert_eq!(state("LKDTM", &text, &Context::new()).0, OptionState::Module);
    let (value, _) = state("CMDLINE", &hardened(), &Context::new());
    assert_eq!(value, OptionState::Value);
}

#[test]
fn reasons_for_a_missing_option() {
    let reason = |name: &str, text: &str, context: &Context| match state(name, text, context).0 {
        OptionState::Missing(reason) => Some(reason),
        _ => None,
    };
    let none = Context::new();
    assert_eq!(
        reason("SECURITY_SELINUX_BOOTPARAM", &hardened(), &none),
        Some(MissingReason::DependencyOff("SECURITY_SELINUX"))
    );
    assert_eq!(
        reason("X86_MSR", &hardened(), &none),
        Some(MissingReason::NotOnArchitecture)
    );
    assert_eq!(
        reason("HARDENED_USERCOPY_DEFAULT_ON", &hardened(), &none),
        Some(MissingReason::NotYetInVersion)
    );
    assert_eq!(
        reason("DEVKMEM", &hardened(), &none),
        Some(MissingReason::NoLongerInVersion)
    );
    assert_eq!(
        reason("RELOCATABLE", &hardened(), &none),
        Some(MissingReason::Unexplained)
    );
    assert_eq!(
        reason("RELOCATABLE", "CONFIG_NET=y\n", &none),
        Some(MissingReason::Fragment)
    );
}

#[test]
fn severity_of_a_missing_protection_depends_on_the_reason() {
    let rwx = |major, minor, architecture| {
        about("STRICT_KERNEL_RWX", "", &fragment(major, minor, architecture))
    };
    assert_eq!(rwx(6, 12, Architecture::Arm64), ["info MISSING STRICT_KERNEL_RWX"]);
    assert_eq!(rwx(6, 12, Architecture::Mips), ["medium MISSING STRICT_KERNEL_RWX"]);
    let usercopy = about("USERCOPY", "", &fragment(4, 7, Architecture::Arm));
    assert_eq!(usercopy, ["medium MISSING HARDENED_USERCOPY"]);
}

#[test]
fn old_names() {
    let text = "# CONFIG_DEBUG_RODATA is not set\n";
    assert_eq!(
        about("RODATA", text, &fragment(4, 9, Architecture::Arm64)),
        ["high OFF DEBUG_RODATA"]
    );
    let new = fragment(6, 12, Architecture::Arm64);
    assert_eq!(about("RODATA", text, &new), ["low STALE DEBUG_RODATA"]);
    assert_eq!(
        about("STRICT_KERNEL_RWX", text, &new),
        ["info MISSING STRICT_KERNEL_RWX"]
    );
    assert_eq!(
        about("", "CONFIG_DEBUG_RODATA=y\n", &fragment(4, 9, Architecture::Arm64))
            .iter()
            .filter(|finding| finding.contains("KERNEL_RWX") || finding.contains("RODATA"))
            .count(),
        0
    );
    // An unknown version: both names count, and "off" counts more.
    assert_eq!(
        about(
            "RODATA",
            "CONFIG_STRICT_KERNEL_RWX=y\n# CONFIG_DEBUG_RODATA is not set\n",
            &Context::new()
        ),
        ["high OFF DEBUG_RODATA"]
    );
}

#[test]
fn stack_protector() {
    let found = |text: &str, major, minor| {
        about("STACKPROTECTOR", text, &fragment(major, minor, Architecture::Arm))
    };
    assert_eq!(
        found("CONFIG_CC_STACKPROTECTOR=y\nCONFIG_CC_STACKPROTECTOR_REGULAR=y\n", 4, 9),
        ["low STACK-WEAK CC_STACKPROTECTOR_REGULAR"]
    );
    assert_eq!(
        found("CONFIG_CC_STACKPROTECTOR_NONE=y\n", 4, 9),
        ["medium OFF CC_STACKPROTECTOR_NONE"]
    );
    assert_eq!(
        found("CONFIG_CC_STACKPROTECTOR_AUTO=y\n", 4, 16),
        ["low STACK-AUTO CC_STACKPROTECTOR_AUTO"]
    );
    assert!(found("CONFIG_CC_STACKPROTECTOR_STRONG=y\n", 4, 17).is_empty());
    assert_eq!(found("", 4, 9), ["info MISSING CC_STACKPROTECTOR"]);
    assert_eq!(
        found("CONFIG_STACKPROTECTOR=y\n", 6, 1),
        ["info MISSING STACKPROTECTOR_STRONG"]
    );
    assert_eq!(
        changed(&[("STACKPROTECTOR_STRONG", &not_set("STACKPROTECTOR_STRONG"))]),
        ["low STACK-WEAK STACKPROTECTOR_STRONG"]
    );
    assert_eq!(
        changed(&[("STACKPROTECTOR", &not_set("STACKPROTECTOR"))]),
        ["medium OFF STACKPROTECTOR"]
    );
}

#[test]
fn memory_device() {
    let access = |changes: &[(&str, &str)]| {
        let mut all = vec![("DEVMEM", "CONFIG_DEVMEM=y")];
        all.extend_from_slice(changes);
        let found = kinds(&with(&all), &Context::new());
        found.into_iter().find_map(|kind| match kind {
            FindingKind::MemoryDevice(access) => Some(access),
            _ => None,
        })
    };
    let strict = ("STRICT_DEVMEM", "CONFIG_STRICT_DEVMEM=y");
    let not_strict = ("STRICT_DEVMEM", "# CONFIG_STRICT_DEVMEM is not set");
    let io = ("IO_STRICT_DEVMEM", "CONFIG_IO_STRICT_DEVMEM=y");
    let not_io = ("IO_STRICT_DEVMEM", "# CONFIG_IO_STRICT_DEVMEM is not set");
    assert_eq!(access(&[]), Some(MemoryAccess::Unknown));
    assert_eq!(access(&[not_strict]), Some(MemoryAccess::Unrestricted));
    assert_eq!(access(&[strict]), Some(MemoryAccess::Unknown));
    assert_eq!(access(&[strict, not_io]), Some(MemoryAccess::DeviceRegisters));
    assert_eq!(access(&[strict, io]), Some(MemoryAccess::UnusedRegisters));

    let device = ("DEVMEM", "CONFIG_DEVMEM=y");
    // The file is complete, so the missing filter is as bad as one that is off.
    assert_eq!(changed(&[device]), ["high DEVMEM DEVMEM"]);
    assert_eq!(changed(&[device, not_strict]), ["high DEVMEM DEVMEM"]);
    assert_eq!(changed(&[device, strict, not_io]), ["medium DEVMEM DEVMEM"]);
    assert_eq!(changed(&[device, strict, io]), ["low DEVMEM DEVMEM"]);

    // Always there before 4.0. MIPS has no strict mode.
    let found = |text: &str, context: &Context| about("DEVMEM", text, context);
    assert_eq!(found("", &fragment(3, 18, Architecture::Arm)), ["medium DEVMEM DEVMEM"]);
    assert_eq!(found("", &fragment(3, 18, Architecture::Mips)), ["high DEVMEM DEVMEM"]);
    assert_eq!(
        found("", &fragment(4, 0, Architecture::Mips)),
        ["info RISK-MISSING DEVMEM"]
    );
}

#[test]
fn removed_devices_and_options_that_were_always_on() {
    let old = fragment(5, 0, Architecture::Arm);
    assert_eq!(about("DEVKMEM", "CONFIG_DEVKMEM=y\n", &old), ["high RISK DEVKMEM"]);
    assert_eq!(about("LDISC", "", &old), ["low RISK-ALWAYS LDISC_AUTOLOAD"]);
    assert_eq!(about("TIOCSTI", "", &old), ["low RISK-ALWAYS LEGACY_TIOCSTI"]);
    let new = fragment(5, 13, Architecture::Arm);
    assert_eq!(about("DEVKMEM", "CONFIG_DEVKMEM=y\n", &new), ["low STALE DEVKMEM"]);
    assert!(about("DEVKMEM", "", &new).is_empty());
}

#[test]
fn kexec() {
    let found = |text: &str, context: &Context| about("KEXEC", text, context);
    let x86 = fragment(5, 10, Architecture::X86);
    let file = "# CONFIG_KEXEC is not set\nCONFIG_KEXEC_FILE=y\n";
    assert_eq!(found(file, &x86), ["medium KEXEC-UNKNOWN KEXEC_FILE"]);
    assert!(found(&format!("{file}CONFIG_KEXEC_SIG_FORCE=y\n"), &x86).is_empty());
    assert_eq!(
        found(&format!("{file}# CONFIG_KEXEC_SIG is not set\n"), &x86),
        ["high KEXEC KEXEC_FILE"]
    );
    assert_eq!(
        found(
            &format!("{file}CONFIG_KEXEC_SIG=y\n# CONFIG_KEXEC_SIG_FORCE is not set\n"),
            &x86
        ),
        ["high KEXEC KEXEC_FILE"]
    );
    // The signature cannot be enforced by the configuration there.
    assert_eq!(
        found(file, &fragment(6, 1, Architecture::Arm64)),
        ["high KEXEC KEXEC_FILE"]
    );
    let old = format!("{file}CONFIG_KEXEC_VERIFY_SIG=y\n");
    assert!(found(&old, &fragment(4, 19, Architecture::X86)).is_empty());
    assert_eq!(
        found(&old, &x86),
        ["low STALE KEXEC_VERIFY_SIG", "medium KEXEC-UNKNOWN KEXEC_FILE"]
    );
    assert_eq!(changed(&[("KEXEC", "CONFIG_KEXEC=y")]), ["high KEXEC KEXEC"]);
}

#[test]
fn modules() {
    assert!(changed(&[("MODULES", &not_set("MODULES"))]).is_empty());
    assert_eq!(
        changed(&[("MODULE_SIG_HASH", "CONFIG_MODULE_SIG_HASH=\"sha1\"")]),
        ["low MODULE-HASH MODULE_SIG_HASH"]
    );
    assert_eq!(
        changed(&[("MODULE_SIG_HASH", "")]),
        ["info RISK-MISSING MODULE_SIG_HASH"]
    );
}

#[test]
fn lowest_address() {
    for (value, is_low) in [("0", true), ("4095", true), ("-1", true), ("4096", false)] {
        let line = format!("CONFIG_DEFAULT_MMAP_MIN_ADDR={value}");
        let found = changed(&[("DEFAULT_MMAP_MIN_ADDR", &line)]);
        if is_low {
            assert_eq!(found, ["medium LOW-ADDRESS DEFAULT_MMAP_MIN_ADDR"]);
        } else {
            assert!(found.is_empty());
        }
    }
}

#[test]
fn sysrq_masks() {
    let key = ("MAGIC_SYSRQ", "CONFIG_MAGIC_SYSRQ=y");
    for (mask, severity) in [
        ("0x0", "info"),
        ("0xb0", "info"),
        ("0x1b6", "low"),
        ("0x1", "medium"),
        ("0x8", "medium"),
        ("0x40", "medium"),
        ("0x1ff", "medium"),
        // No documented function.
        ("0x200", "medium"),
        ("0x1ffffffff", "medium"),
    ] {
        let line = format!("CONFIG_MAGIC_SYSRQ_DEFAULT_ENABLE={mask}");
        assert_eq!(
            changed(&[key, ("MAGIC_SYSRQ_DEFAULT_ENABLE", &line)]),
            [format!("{severity} SYSRQ MAGIC_SYSRQ")],
            "{mask}"
        );
    }
    assert_eq!(changed(&[key]), ["medium SYSRQ MAGIC_SYSRQ"]);
    assert!(kinds(&with(&[key]), &Context::new()).contains(&FindingKind::SysRq { mask: None }));
}

#[test]
fn debug_interfaces() {
    let debugger = ("KGDB", "CONFIG_KGDB=y");
    let console = ("KGDB_SERIAL_CONSOLE", "CONFIG_KGDB_SERIAL_CONSOLE=m");
    let files = ("DEBUG_FS", "CONFIG_DEBUG_FS=y");
    let no_test_module = ("LKDTM", "# CONFIG_LKDTM is not set");
    assert_eq!(changed(&[debugger]), ["medium KGDB KGDB"]);
    assert_eq!(changed(&[debugger, console]), ["high KGDB KGDB"]);
    assert_eq!(changed(&[files, no_test_module]), ["medium DEBUGFS DEBUG_FS"]);
    assert_eq!(
        changed(&[
            files,
            no_test_module,
            ("DEBUG_FS_DISALLOW_MOUNT", "CONFIG_DEBUG_FS_DISALLOW_MOUNT=y")
        ]),
        ["low DEBUGFS DEBUG_FS"]
    );
    let no_access = ("DEBUG_FS_ALLOW_NONE", "CONFIG_DEBUG_FS_ALLOW_NONE=y");
    let all_access = ("DEBUG_FS_ALLOW_ALL", "CONFIG_DEBUG_FS_ALLOW_ALL=y");
    assert!(changed(&[files, no_test_module, no_access]).is_empty());
    assert_eq!(
        changed(&[files, no_test_module, no_access, all_access]),
        ["medium DEBUGFS DEBUG_FS"]
    );
    assert_eq!(
        changed(&[files, ("LKDTM", "CONFIG_LKDTM=m")]),
        ["medium RISK LKDTM", "medium DEBUGFS DEBUG_FS"]
    );

    let text = with(&[
        debugger,
        console,
        files,
        ("LKDTM", "CONFIG_LKDTM=y"),
        ("MAGIC_SYSRQ", "CONFIG_MAGIC_SYSRQ=y"),
    ]);
    let context = Context::new().with_stage(DeviceStage::Development);
    assert!(found_in(&text, &context)
        .iter()
        .all(|finding| finding.starts_with("info ")));
}

#[test]
fn lockdown() {
    let open = [
        ("DEVMEM", "CONFIG_DEVMEM=y"),
        ("STRICT_DEVMEM", "# CONFIG_STRICT_DEVMEM is not set"),
        ("KEXEC", "CONFIG_KEXEC=y"),
        ("MODULE_SIG_FORCE", "# CONFIG_MODULE_SIG_FORCE is not set"),
        ("SECURITY_LOCKDOWN_LSM", "CONFIG_SECURITY_LOCKDOWN_LSM=y"),
        (
            "LOCK_DOWN_KERNEL_FORCE_INTEGRITY",
            "CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y",
        ),
    ];
    let mut early = open.to_vec();
    early.push((
        "SECURITY_LOCKDOWN_LSM_EARLY",
        "CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y",
    ));
    assert_eq!(
        changed(&early),
        [
            "info LOCKDOWN LOCK_DOWN_KERNEL_FORCE_INTEGRITY",
            "low OFF MODULE_SIG_FORCE",
            "low DEVMEM DEVMEM",
            "low KEXEC KEXEC",
        ]
    );
    assert_eq!(
        changed(&open),
        [
            "info LOCKDOWN-LSM LOCK_DOWN_KERNEL_FORCE_INTEGRITY",
            "high OFF MODULE_SIG_FORCE",
            "high DEVMEM DEVMEM",
            "high KEXEC KEXEC",
        ]
    );
    // Lockdown must not be assumed if a part of it is off, not shown or contradicted.
    for part in [
        ("SECURITY", "# CONFIG_SECURITY is not set"),
        ("SECURITY", ""),
        ("SECURITY_LOCKDOWN_LSM", ""),
        (
            "LOCK_DOWN_KERNEL_FORCE_NONE",
            "CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y",
        ),
    ] {
        let mut changes = early.clone();
        changes.push(part);
        assert!(changed(&changes).contains(&"high KEXEC KEXEC".to_owned()));
    }

    // Without KEXEC_SIG, lockdown has no effect on kexec_file_load.
    let file = ("KEXEC_FILE", "CONFIG_KEXEC_FILE=y");
    for (signature, expected) in [
        ("# CONFIG_KEXEC_SIG is not set", "high KEXEC KEXEC_FILE"),
        ("CONFIG_KEXEC_SIG=y", "low KEXEC KEXEC_FILE"),
    ] {
        let mut changes = early.clone();
        changes.extend([file, ("KEXEC_SIG", signature)]);
        assert!(changed(&changes).contains(&expected.to_owned()));
    }
}

#[test]
fn no_memory_management_unit() {
    let text = "CONFIG_RISCV=y\n# CONFIG_MMU is not set\n";
    let context = Context::new().with_version(KernelVersion::new(6, 12));
    let found = found_in(text, &context);
    assert!(found.contains(&"medium NO-MMU MMU".to_owned()));
    for name in [
        "STRICT_KERNEL_RWX",
        "STRICT_MODULE_RWX",
        "VMAP_STACK",
        "RANDOMIZE_BASE",
        "DEFAULT_MMAP_MIN_ADDR",
    ] {
        assert!(!found.iter().any(|finding| finding.ends_with(name)), "{name}");
    }
}

#[test]
fn selinux() {
    let on = ("SECURITY_SELINUX", "CONFIG_SECURITY_SELINUX=y");
    let develop = ("SECURITY_SELINUX_DEVELOP", "CONFIG_SECURITY_SELINUX_DEVELOP=y");
    let no_argument = (
        "SECURITY_SELINUX_BOOTPARAM",
        "# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set",
    );
    assert_eq!(
        changed(&[on, develop, no_argument]),
        ["low RISK SECURITY_SELINUX_DEVELOP"]
    );
    assert!(changed(&[develop]).is_empty());
}

#[test]
fn faults_of_x86_processors() {
    let found = |text: &str, major, minor| {
        about("MITIGATION", text, &fragment(major, minor, Architecture::X86))
    };
    assert_eq!(
        found("# CONFIG_CPU_MITIGATIONS is not set\n", 6, 12),
        [
            "medium OFF CPU_MITIGATIONS",
            "medium MISSING MITIGATION_PAGE_TABLE_ISOLATION",
        ]
    );
    assert_eq!(
        found("# CONFIG_SPECULATION_MITIGATIONS is not set\n", 6, 1),
        ["medium OFF SPECULATION_MITIGATIONS"]
    );
    // Before 5.19 there was no common option, and the mitigations were on.
    assert!(found("CONFIG_PAGE_TABLE_ISOLATION=y\n", 5, 10).is_empty());
    let other = fragment(6, 12, Architecture::Other);
    assert!(about("MITIGATION", "", &other).is_empty());
}
