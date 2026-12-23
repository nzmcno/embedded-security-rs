//! The tree for Linux: kernel arguments, seeds, devices, reserved memory.

mod common;

use common::{cells, codes, detail, found, good_linux, N};
use embedded_sec_device_tree_audit::{
    audit, Context, DeviceStage, FindingKind, Purpose, Severity,
};

const LINUX: Purpose = Purpose::LinuxTree;

fn linux_codes(tree: &N) -> Vec<&'static str> {
    codes(tree, LINUX)
}

/// The good tree with other kernel arguments. `console=null` keeps the console out of the way.
fn with_arguments(arguments: &str) -> N {
    with_only(&format!("console=null {arguments}"))
}

/// The good tree with exactly these kernel arguments.
fn with_only(arguments: &str) -> N {
    let mut tree = good_linux();
    tree.at("chosen").set_text("bootargs", arguments);
    tree
}

fn argument_codes(arguments: &str) -> Vec<&'static str> {
    linux_codes(&with_arguments(arguments))
}

/// The good tree with one more device.
fn with_device(device: N) -> N {
    let mut tree = good_linux();
    tree.at("soc").children.push(device);
    tree
}

#[test]
fn a_good_tree_gives_no_finding() {
    assert!(linux_codes(&good_linux()).is_empty());
    let dtb = good_linux().dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert!(report.is_complete());
    assert_eq!(report.highest_severity(), None);
}

#[test]
fn shells_and_rescue_modes() {
    assert_eq!(argument_codes("root=/dev/mmcblk0p2 init=/bin/sh"), ["DTA-035", "DTA-039"]);
    assert_eq!(argument_codes("rdinit=/bin/busybox"), ["DTA-035"]);
    assert_eq!(argument_codes("init=/sbin/vendor-init"), ["DTA-036"]);
    assert_eq!(argument_codes("quiet single"), ["DTA-037"]);
    assert_eq!(argument_codes("quiet -- single nokaslr"), ["DTA-037"]);
    // Quotes do not hide a parameter.
    assert_eq!(argument_codes("\"init=/bin/sh\""), ["DTA-035"]);
}

#[test]
fn programs_read_what_is_after_two_dashes() {
    for (arguments, expected) in [
        ("-- init=/bin/sh", ("DTA-035", Severity::High)),
        ("-- systemd.unit=rescue.target", ("DTA-037", Severity::High)),
        ("-- systemd.debug_shell", ("DTA-037", Severity::High)),
        ("-- rd.shell=1", ("DTA-037", Severity::High)),
        ("-- break=premount", ("DTA-037", Severity::High)),
        ("-- systemd.verity=0", ("DTA-041", Severity::High)),
        ("-- systemd.verity_root_options=ignore-corruption", ("DTA-041", Severity::High)),
        ("root=/dev/sda1 ro -- rw", ("DTA-038", Severity::Medium)),
        ("root=/dev/sda1 rw -- ro", ("DTA-038", Severity::Medium)),
        ("-- root=/dev/sda1", ("DTA-039", Severity::Low)),
        ("-- wifi_psk=SYNTHETIC", ("DTA-034", Severity::High)),
    ] {
        let dtb = with_arguments(arguments).dtb();
        let report = audit(&dtb, LINUX, &Context::new()).unwrap();
        assert_eq!(found(&report), [expected], "{arguments}");
    }
    // The kernel stops there.
    let words = "-- nokaslr selinux=0 rdinit=/bin/sh systemd.debug_shell=0 rd.shell=0";
    assert_eq!(argument_codes(words), Vec::<&str>::new());
    assert_eq!(linux_codes(&with_only("quiet -- console=ttyS0")), ["DTA-053"]);
}

#[test]
fn root_file_system() {
    assert_eq!(argument_codes("root=/dev/mmcblk0p2 rw"), ["DTA-038"]);
    assert_eq!(argument_codes("root=/dev/mmcblk0p2 rw ro"), ["DTA-039"]);
    assert_eq!(argument_codes("root=/dev/dm-0 rw roothash=00ff"), Vec::<&str>::new());
    assert_eq!(argument_codes("root=/dev/nfs rw"), ["DTA-040"]);
    let verity = "root=/dev/dm-0 dm-mod.create=\"r,,,ro,0 8 verity 1 /dev/a /dev/b\"";
    assert_eq!(argument_codes(verity), Vec::<&str>::new());
    // Linux ignores `ro` and `rw` with a value.
    assert_eq!(argument_codes("root=/dev/mmcblk0p2 rw ro=1"), ["DTA-038"]);
    assert_eq!(argument_codes("root=/dev/mmcblk0p2 rw=1"), ["DTA-039"]);
}

#[test]
fn dm_verity_that_accepts_changed_data() {
    let dtb = with_arguments(
        "root=/dev/dm-0 dm-mod.create=\"r,,,ro,0 8 verity 1 /dev/a /dev/b 1 ignore_corruption\" \
         systemd.verity_root_options=check-at-most-once",
    )
    .dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(found(&report), [("DTA-041", Severity::Medium), ("DTA-041", Severity::High)]);
    // One finding for each option.
    let subjects: Vec<_> = report.findings().map(|finding| finding.subject).collect();
    assert_eq!(subjects, [Some("ignore_corruption"), Some("check_at_most_once")]);
}

#[test]
fn values_without_a_documented_meaning() {
    for arguments in [
        "selinux=no",
        "enforcing=off",
        "enforcing=2",
        "apparmor=no",
        "sysctl.kernel.sysrq=on",
    ] {
        let dtb = with_arguments(arguments).dtb();
        let report = audit(&dtb, LINUX, &Context::new()).unwrap();
        assert_eq!(found(&report), [("DTA-055", Severity::Medium)], "{arguments}");
    }
    assert!(FindingKind::KernelValueUnclear.is_unknown());
    assert_eq!(argument_codes("selinux=1 enforcing=0x1"), Vec::<&str>::new());
}

#[test]
fn debugfs_tpm_and_parameters_that_need_more() {
    for weak in [
        "debugfs=on",
        "riscv_nousercfi=bcfi",
        "tpm.disable_pcr_integrity=1",
        "cfi=kcfi,warn",
        "noexec=off",
        "arm64.nogcs",
    ] {
        let dtb = with_arguments(weak).dtb();
        let report = audit(&dtb, LINUX, &Context::new()).unwrap();
        assert_eq!(found(&report), [("DTA-041", Severity::Medium)], "{weak}");
    }
    for unclear in ["clearcpuid=smap", "dm_verity.keyring_unsealed=1"] {
        assert_eq!(argument_codes(unclear), ["DTA-045"], "{unclear}");
    }
    assert_eq!(argument_codes("debugfs=off"), Vec::<&str>::new());
}

#[test]
fn parameters_that_weaken_a_part() {
    for (arguments, expected) in [
        ("init_on_free=0", ("DTA-041", Severity::Low)),
        ("proc_mem.force_override=always", ("DTA-041", Severity::Low)),
        ("proc_mem.force_override=x", ("DTA-055", Severity::Medium)),
        ("iommu.passthrough=1", ("DTA-041", Severity::Medium)),
        ("iommu.strict=0", ("DTA-041", Severity::Low)),
        ("iommu=pt", ("DTA-041", Severity::Medium)),
        ("kvm.nx_huge_pages=off", ("DTA-041", Severity::Low)),
        ("checkreqprot=1", ("DTA-041", Severity::Medium)),
        ("nobp=0", ("DTA-041", Severity::Medium)),
        ("slub_debug", ("DTA-041", Severity::Medium)),
        ("slab_debug=-", ("DTA-055", Severity::Medium)),
        ("stack_guard_gap=1", ("DTA-041", Severity::Medium)),
        ("tsa=user", ("DTA-041", Severity::Low)),
        ("tsa=off", ("DTA-041", Severity::Medium)),
        ("spectre-bhi=vmexit", ("DTA-041", Severity::Low)),
        ("rodata=noalias", ("DTA-041", Severity::Low)),
        ("loadpin.enforce=0", ("DTA-041", Severity::High)),
        ("apparmor.enabled=0", ("DTA-041", Severity::High)),
        ("kgdboc.kgdboc=ttyS0", ("DTA-042", Severity::High)),
        ("xmon=on", ("DTA-042", Severity::High)),
        ("xmon=nobt", ("DTA-042", Severity::High)),
        ("kpti=disable", ("DTA-041", Severity::Medium)),
        ("slab_merge", ("DTA-041", Severity::Low)),
        ("mem_encrypt=off", ("DTA-041", Severity::Low)),
        ("intremap=off", ("DTA-041", Severity::Low)),
        ("pci=disable_acs_redir=0000:00:1c.0", ("DTA-041", Severity::Low)),
        ("efi=no_disable_early_pci_dma", ("DTA-041", Severity::Low)),
        ("arm-smmu.disable_bypass=0", ("DTA-041", Severity::Medium)),
        ("module.sig_enforce=0", ("DTA-045", Severity::Info)),
        ("dm_verity.require_signatures=0", ("DTA-045", Severity::Info)),
        ("bpf.keyring_unsealed=1", ("DTA-045", Severity::Info)),
        ("initcall_blacklist=some_init", ("DTA-045", Severity::Info)),
    ] {
        let dtb = with_arguments(arguments).dtb();
        let report = audit(&dtb, LINUX, &Context::new()).unwrap();
        assert_eq!(found(&report), [expected], "{arguments}");
    }
    let good = "init_on_free=1 iommu.passthrough=0 iommu.strict=1 checkreqprot=0 tsa=on \
                proc_mem.force_override=never module.sig_enforce=1 loadpin.enforce=1";
    assert_eq!(argument_codes(good), Vec::<&str>::new());
}

#[test]
fn quotes_that_are_not_closed() {
    // `selinux=0` belongs to the note, as in the kernel.
    let dtb = with_arguments("note=\"a selinux=0").dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(found(&report), [("DTA-056", Severity::Medium)]);
    assert!(!FindingKind::KernelQuoteOpen.is_unknown());

    assert_eq!(argument_codes("note=\"a\" selinux=0"), ["DTA-041"]);
    // The third one opens again. A single quote is an ordinary character.
    assert_eq!(argument_codes("a=\"b\"\"c"), ["DTA-056"]);
    assert_eq!(argument_codes("a='b"), Vec::<&str>::new());
}

#[test]
fn sysrq_is_not_a_debugger() {
    let severity = |arguments: &str, stage| {
        let dtb = with_arguments(arguments).dtb();
        let report = audit(&dtb, LINUX, &Context::new().with_stage(stage)).unwrap();
        found(&report)
    };
    for (arguments, expected) in [
        ("sysrq_always_enabled", Severity::Medium),
        ("sysctl.kernel.sysrq=1", Severity::Medium),
        ("sysctl/kernel/sysrq=\"510\"", Severity::Medium),
        ("sysctl.kernel.sysrq=0x40", Severity::Medium),
        ("sysctl.kernel.sysrq=4", Severity::Low),
        ("sysctl.kernel.sysrq=176", Severity::Info),
    ] {
        for stage in [DeviceStage::Production, DeviceStage::Unknown] {
            assert_eq!(severity(arguments, stage), [("DTA-054", expected)], "{arguments}");
        }
        let in_development = severity(arguments, DeviceStage::Development);
        assert_eq!(in_development, [("DTA-054", Severity::Info)], "{arguments}");
    }
    assert_eq!(argument_codes("sysctl.kernel.sysrq=0"), Vec::<&str>::new());
    for debugger in ["kgdbwait", "kgdboc=ttyS0", "ekgdboc=kbd", "kgdboc_earlycon", "kgdbdbgp=0"] {
        for stage in [DeviceStage::Production, DeviceStage::Unknown] {
            assert_eq!(severity(debugger, stage), [("DTA-042", Severity::High)], "{debugger}");
        }
        let in_development = severity(debugger, DeviceStage::Development);
        assert_eq!(in_development, [("DTA-042", Severity::Info)], "{debugger}");
    }
}

#[test]
fn settings_of_proc_sys() {
    let dtb = with_arguments(
        "sysctl.fs.suid_dumpable=1 sysctl.kernel.randomize_va_space=0 sysctl.vm.swappiness=40 \
         sysctl/net/ipv4/ip_forward=1",
    )
    .dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    let shown: Vec<_> = report
        .findings()
        .map(|finding| (finding.kind.code(), finding.severity, finding.subject, finding.count))
        .collect();
    assert_eq!(
        shown,
        [
            ("DTA-041", Severity::High, Some("sysctl.fs.suid_dumpable"), 1),
            ("DTA-041", Severity::Medium, Some("sysctl.kernel.randomize_va_space"), 1),
            ("DTA-045", Severity::Info, Some("sysctl.*"), 2),
        ]
    );
    let good = "sysctl.fs.suid_dumpable=0 sysctl.kernel.randomize_va_space=2";
    assert_eq!(argument_codes(good), Vec::<&str>::new());
}

#[test]
fn protections_and_debugging() {
    let dtb = with_arguments("nokaslr selinux=0 selinux=0 kgdboc=ttyS0 debug lsm=x").dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(
        found(&report),
        [
            ("DTA-041", Severity::Medium),
            ("DTA-041", Severity::High),
            ("DTA-042", Severity::High),
            ("DTA-044", Severity::Info),
            ("DTA-045", Severity::Info),
        ]
    );
    let selinux = report
        .findings()
        .find(|finding| finding.subject == Some("selinux"))
        .unwrap();
    assert_eq!((selinux.count, selinux.first.property()), (2, Some("bootargs")));
    assert_eq!(
        selinux.to_string(),
        "DTA-041 [high] kernel protection switched off, selinux: /chosen (bootargs) and 1 more"
    );
}

#[test]
fn secrets_are_reported_and_not_shown() {
    let dtb = with_arguments("wifi_psk=SYNTHETIC").dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(found(&report), [("DTA-034", Severity::High)]);
    let text = format!("{report:?} {}", report.findings().next().unwrap());
    assert!(!text.contains("SYNTHETIC") && !text.contains("wifi"));
    assert_eq!(argument_codes("wifi_psk="), Vec::<&str>::new());

    // A password inside a URL, wherever it stands.
    for arguments in [
        "server=https://user:SYNTHETIC@192.0.2.1/x",
        "quiet -- https://user:SYNTHETIC@192.0.2.1/x",
    ] {
        let dtb = with_arguments(arguments).dtb();
        let report = audit(&dtb, LINUX, &Context::new()).unwrap();
        assert_eq!(found(&report), [("DTA-034", Severity::High)], "{arguments}");
        let text = format!("{report:?} {}", report.findings().next().unwrap());
        assert!(!text.contains("SYNTHETIC"));
    }
    assert_eq!(argument_codes("server=https://192.0.2.1:443/x"), Vec::<&str>::new());
}

#[test]
fn consoles_depend_on_the_stage() {
    let severity = |stage| {
        let dtb = with_arguments("console=ttyS0,115200").dtb();
        let report = audit(&dtb, LINUX, &Context::new().with_stage(stage)).unwrap();
        found(&report)
    };
    assert_eq!(severity(DeviceStage::Unknown), [("DTA-043", Severity::Low)]);
    assert_eq!(severity(DeviceStage::Production), [("DTA-043", Severity::Medium)]);
    assert_eq!(severity(DeviceStage::Development), [("DTA-043", Severity::Info)]);
}

#[test]
fn stdout_path_counts_without_a_console_parameter() {
    let mut tree = with_only("quiet");
    tree.at("chosen").set_text("stdout-path", "serial0:115200n8");
    assert_eq!(linux_codes(&tree), ["DTA-046"]);
    // `earlycon` alone does not replace it.
    tree.at("chosen").set_text("bootargs", "earlycon");
    assert_eq!(linux_codes(&tree), ["DTA-043", "DTA-046"]);
    tree.at("chosen").set_text("bootargs", "console=null");
    assert_eq!(linux_codes(&tree), Vec::<&str>::new());

    let mut tree = with_only("quiet");
    tree.at("chosen").set_text("linux,stdout-path", "/soc/serial@1");
    assert_eq!(linux_codes(&tree), ["DTA-046"]);
    // An empty `stdout-path` comes first and names nothing.
    tree.at("chosen").set_text("stdout-path", "");
    assert_eq!(linux_codes(&tree), ["DTA-053"]);
}

#[test]
fn a_console_that_nobody_names() {
    let tree = with_only("quiet");
    assert_eq!(linux_codes(&tree), ["DTA-053"]);
    let dtb = tree.dtb();
    let context = Context::new().with_stage(DeviceStage::Production);
    let report = audit(&dtb, LINUX, &context).unwrap();
    assert_eq!(
        detail(&report, FindingKind::ConsoleByDefault),
        (Severity::Medium, 1, None, "/chosen".into())
    );
    // An empty value means "no console".
    assert_eq!(linux_codes(&with_only("quiet console=")), Vec::<&str>::new());
}

#[test]
fn missing_and_unusual_arguments() {
    let mut tree = good_linux();
    tree.at("chosen").remove("bootargs");
    assert_eq!(linux_codes(&tree), ["DTA-032"]);
    assert_eq!(linux_codes(&with_only("  ")), ["DTA-032"]);
    tree.children.retain(|child| child.name != "chosen");
    assert_eq!(linux_codes(&tree), ["DTA-032"]);

    // Linux ends at the first NUL.
    let mut tree = good_linux();
    tree.at("chosen").set("bootargs", b"console=null\0init=/bin/sh\0");
    assert_eq!(linux_codes(&tree), ["DTA-008"]);
    // Without a NUL, it loses the last byte.
    tree.at("chosen").set("bootargs", b"console=null init=/bin/shX");
    assert_eq!(linux_codes(&tree), ["DTA-008", "DTA-035"]);
    // Zeros at the end are a common reserve for the loader.
    tree.at("chosen").set("bootargs", b"console=null\0\0\0\0\0");
    assert_eq!(linux_codes(&tree), Vec::<&str>::new());

    // `console=null` and a space are 13 bytes.
    assert_eq!(argument_codes(&"x".repeat(1010)), Vec::<&str>::new());
    assert_eq!(argument_codes(&"x".repeat(1011)), ["DTA-033"]);
}

#[test]
fn seeds_are_reported_without_their_bytes() {
    let mut tree = good_linux();
    tree.at("chosen").set("rng-seed", &[0xa5; 32]);
    tree.at("chosen").set("kaslr-seed", &[0; 8]);
    let dtb = tree.dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(found(&report), [("DTA-031", Severity::Info), ("DTA-031", Severity::Medium)]);
    let subjects: Vec<_> = report.findings().map(|finding| finding.subject).collect();
    assert_eq!(subjects, [Some("kaslr-seed"), Some("rng-seed")]);
    let chosen = report.tree().root().child("chosen").unwrap();
    let shown = format!("{:?}", chosen.properties().collect::<Vec<_>>());
    assert!(shown.contains("rng-seed") && !shown.contains("165"));

    // Linux uses an `rng-seed` of zeros like any other.
    tree.at("chosen").set("rng-seed", &[0; 32]);
    tree.at("chosen").remove("kaslr-seed");
    let dtb = tree.dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(found(&report), [("DTA-031", Severity::Medium)]);

    tree.at("chosen").set("rng-seed", &[]);
    assert_eq!(linux_codes(&tree), Vec::<&str>::new());
}

#[test]
fn seeds_in_a_control_tree_belong_to_the_other_purpose() {
    let tree = N::new("").child(N::new("chosen").prop("rng-seed", &[1; 8]));
    let found = codes(&tree, Purpose::ControlTree);
    assert!(found.contains(&"DTA-010") && !found.contains(&"DTA-031"));
}

#[test]
fn debug_nodes_and_serial_ports() {
    let etm = || N::new("etm@0").text("compatible", "arm,coresight-etm4x");
    let dtb = with_device(etm()).dtb();
    let context = Context::new().with_stage(DeviceStage::Production);
    let report = audit(&dtb, LINUX, &context).unwrap();
    assert_eq!(
        detail(&report, FindingKind::DebugNodeEnabled),
        (Severity::Medium, 1, Some("CoreSight"), "/soc/etm@0".into())
    );
    assert_eq!(linux_codes(&with_device(etm().text("status", "okay"))), ["DTA-047"]);
    assert_eq!(linux_codes(&with_device(etm().text("status", "ok"))), ["DTA-047"]);
    for off in ["disabled", "reserved", "fail", "fail-sss"] {
        assert!(linux_codes(&with_device(etm().text("status", off))).is_empty());
    }
    assert_eq!(linux_codes(&with_device(etm().text("status", "enabled"))), ["DTA-049"]);
    // Without a NUL, kernels differ. The node counts as enabled.
    let open = with_device(etm().prop("status", b"okay"));
    assert_eq!(linux_codes(&open), ["DTA-008", "DTA-047"]);

    let mut tree = good_linux();
    tree.at("soc/serial@1").remove("status");
    assert_eq!(linux_codes(&tree), ["DTA-048"]);
}

#[test]
fn nodes_below_a_disabled_one_are_off() {
    let inner = N::new("bus").child(N::new("uart@0").text("compatible", "vendor,x"));
    let mut tree = good_linux();
    tree.children.push(N::new("bridge").text("status", "disabled").child(inner.clone()));
    assert_eq!(linux_codes(&tree), Vec::<&str>::new());
    // The state ends with the disabled node.
    tree.children.push(inner);
    assert_eq!(linux_codes(&tree), ["DTA-048"]);
}

#[test]
fn firmware_nodes_are_facts() {
    let mut tree = good_linux();
    tree.children.push(
        N::new("firmware")
            .child(N::new("optee").text("compatible", "linaro,optee-tz").text("method", "smc")),
    );
    tree.children.push(N::new("psci").prop("compatible", b"arm,psci-1.0\0arm,psci-0.2\0"));
    let dtb = tree.dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    let shown: Vec<_> = report
        .findings()
        .map(|finding| (finding.kind.code(), finding.subject, finding.first.to_string()))
        .collect();
    assert_eq!(
        shown,
        [
            ("DTA-052", Some("OP-TEE"), String::from("/firmware/optee")),
            ("DTA-052", Some("PSCI"), String::from("/psci")),
        ]
    );
}

#[test]
fn overlapping_regions() {
    let mut tree = good_linux();
    tree.at("reserved-memory/shared@2000").set("reg", &cells(&[0x1fff, 0x10]));
    let dtb = tree.dtb();
    let report = audit(&dtb, LINUX, &Context::new()).unwrap();
    assert_eq!(
        detail(&report, FindingKind::ReservedMemoryOverlap),
        (Severity::Medium, 1, None, "/reserved-memory/secure@1000".into())
    );
    // A region that is not in use does not count.
    tree.at("reserved-memory/secure@1000").set_text("status", "disabled");
    assert_eq!(linux_codes(&tree), Vec::<&str>::new());
}

#[test]
fn regions_that_linux_does_not_reserve() {
    for reg in [&[0x5000][..], &[0x5000, 0], &[0x5000, 1, 0x6000, 1], &[]] {
        let mut tree = good_linux();
        tree.at("reserved-memory/shared@2000").set("reg", &cells(reg));
        assert_eq!(linux_codes(&tree), ["DTA-051"]);
    }
    let changes: [fn(&mut N); 4] = [
        |tree| tree.at("reserved-memory").remove("ranges"),
        |tree| tree.at("reserved-memory").set_cell("#size-cells", 2),
        |tree| tree.remove("#address-cells"),
        |tree| {
            tree.set_cell("#address-cells", 3);
            tree.at("reserved-memory").set_cell("#address-cells", 3);
        },
    ];
    for change in changes {
        let mut tree = good_linux();
        change(&mut tree);
        assert_eq!(linux_codes(&tree), ["DTA-051"]);
    }
    // Without `reg`, Linux chooses the place.
    let mut tree = good_linux();
    tree.at("reserved-memory/shared@2000").remove("reg");
    assert_eq!(linux_codes(&tree), Vec::<&str>::new());
}
