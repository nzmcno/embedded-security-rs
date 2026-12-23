//! Container defects and hostile input: no panic, and the promises of the report hold.

mod common;

use common::{
    assemble, codes, exercise, good_control, good_linux, header_word, pad, push, set_header_word,
    strings, N,
};
use embedded_sec_device_tree_audit::{
    audit, find_trees, Context, Enforcement, Error, FindingKind, Purpose, MAX_FINDINGS,
};
use proptest::prelude::*;

fn run(dtb: &[u8]) {
    for purpose in [Purpose::ControlTree, Purpose::LinuxTree, Purpose::Both] {
        if let Ok(report) = audit(dtb, purpose, &Context::new()) {
            exercise(&report);
        }
    }
}

/// Everything in one tree.
fn full_tree() -> N {
    let mut tree = good_linux();
    tree.children.extend(good_control().children);
    tree
}

#[test]
fn every_truncation_is_an_error() {
    let dtb = full_tree().dtb();
    for len in 0..dtb.len() {
        // The strings block is the last part.
        let result = audit(&dtb[..len], Purpose::Both, &Context::new());
        assert!(matches!(result, Err(Error::Truncated { .. })));
    }
}

#[test]
fn a_shorter_structure_block_is_damaged_and_proves_nothing() {
    let mut dtb = full_tree().dtb();
    // The root node needs eight bytes.
    for shorter in 8..header_word(&dtb, 9) {
        set_header_word(&mut dtb, 9, shorter);
        let report = audit(&dtb, Purpose::Both, &Context::new()).unwrap();
        exercise(&report);
        assert!(report.finding(FindingKind::StructureDamaged).is_some());
        assert!(report.finding(FindingKind::NoKeys).is_none());
        assert!(!report.is_complete());
        assert_eq!(report.enforcement(), Enforcement::Unknown);
    }
}

#[test]
fn container_findings() {
    let tree = good_control();
    let codes_of = |dtb: &[u8]| {
        let report = audit(dtb, Purpose::ControlTree, &Context::new()).unwrap();
        common::found(&report).into_iter().map(|(code, _)| code).collect::<Vec<_>>()
    };
    let good = tree.dtb();

    let mut longer = good.clone();
    set_header_word(&mut longer, 1, header_word(&good, 1) + 1);
    assert_eq!(codes_of(&longer), ["DTA-001", "DTA-020"]);

    assert_eq!(codes_of(&tree.dtb_with_tail(&[0])), ["DTA-003", "DTA-020"]);

    // Bytes after the tree belong to somebody else.
    let mut appended = good.clone();
    appended.push(0xff);
    assert_eq!(codes_of(&appended), ["DTA-020"]);

    // The strings block now begins with the end token, which moves every name.
    let mut overlapping = good.clone();
    set_header_word(&mut overlapping, 3, header_word(&good, 3) - 4);
    let report = audit(&overlapping, Purpose::ControlTree, &Context::new()).unwrap();
    assert!(report.finding(FindingKind::BlocksOverlap).is_some());
}

#[test]
fn version_16_gives_the_same_answer() {
    let mut dtb = good_control().dtb();
    set_header_word(&mut dtb, 5, 16);
    let report = audit(&dtb, Purpose::ControlTree, &Context::new()).unwrap();
    assert_eq!(report.findings().count(), 1);
    assert_eq!(report.enforcement(), Enforcement::Configurations);
    assert_eq!(report.tree().header().structure_size, None);
}

#[test]
fn an_empty_budget_is_said_aloud() {
    let dtb = full_tree().dtb();
    let context = Context::new().with_max_work(0);
    let report = audit(&dtb, Purpose::Both, &context).unwrap();
    assert!(report.finding(FindingKind::AnalysisIncomplete).is_some());
    assert_eq!(report.findings().count(), 1);
    assert_eq!(report.enforcement(), Enforcement::Unknown);
    assert!(!report.is_complete());
}

#[test]
fn many_regions_use_up_the_budget() {
    let mut memory = N::new("reserved-memory")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .prop("ranges", &[]);
    for index in 0..2_000 {
        memory = memory.child(N::new("r").cells("reg", &[index, 1]));
    }
    let tree = N::new("")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .child(memory);
    assert_eq!(codes(&tree, Purpose::LinuxTree), ["DTA-009", "DTA-032"]);
}

#[test]
fn long_values_in_regions_use_up_the_budget() {
    // Each comparison reads the whole `status`, so its length has to count.
    let mut memory = N::new("reserved-memory")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .prop("ranges", &[]);
    for index in 0..200 {
        memory = memory.child(N::new("r").cells("reg", &[index, 1]));
    }
    memory = memory.child(N::new("long").prop("status", &[b'x'; 400_000]));
    let tree = N::new("")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .child(memory);
    assert!(codes(&tree, Purpose::LinuxTree).contains(&"DTA-009"));
}

#[test]
fn a_flood_of_findings_keeps_the_severe_ones() {
    // More kernel parameters than the list has places, all of medium severity.
    let weak = [
        "nokaslr", "nopti", "nospectre_v1", "nospectre_v2", "nospectre_bhb", "no_entry_flush",
        "nospec_store_bypass_disable", "no_uaccess_flush", "norandmaps", "nosmep", "nosmap",
        "no_hash_pointers", "arm64.nobti", "arm64.nomte", "arm64.nopauth", "pti=off", "kpti=0",
        "spectre_v2=off", "spectre_v2_user=off", "spectre_bhi=off", "retbleed=off", "l1tf=off",
        "spec_store_bypass_disable=off", "spec_rstack_overflow=off", "mds=off", "tsa=off",
        "tsx_async_abort=off", "mmio_stale_data=off", "reg_file_data_sampling=off", "srbds=off",
        "gather_data_sampling=off", "indirect_target_selection=off", "vmscape=off", "cfi=off",
        "ssbd=force-off", "rodata=off", "randomize_kstack_offset=0", "init_on_alloc=0",
        "noexec32=off", "hash_pointers=never", "vsyscall=native", "iomem=relaxed", "audit=0",
        "mitigations=off", "debug", "ignore_loglevel", "initcall_debug", "loglevel=8", "lsm=x",
        "security=x", "bootconfig",
    ];
    assert!(weak.len() > MAX_FINDINGS);
    let arguments = format!("{} init=/bin/sh", weak.join(" "));
    let tree = N::new("").child(N::new("chosen").text("bootargs", &arguments));
    let dtb = tree.dtb();
    let report = audit(&dtb, Purpose::LinuxTree, &Context::new()).unwrap();
    exercise(&report);
    assert_eq!(report.findings().count(), MAX_FINDINGS);
    assert!(report.dropped() > 0);
    assert!(!report.is_complete());
    assert!(report.finding(FindingKind::InitShell).is_some());
}

#[test]
fn deep_nesting_needs_no_stack() {
    let mut structure = Vec::new();
    push(&mut structure, 1);
    push(&mut structure, 0);
    for _ in 0..50_000 {
        push(&mut structure, 1);
        structure.extend_from_slice(b"a\0\0\0");
    }
    for _ in 0..50_001 {
        push(&mut structure, 2);
    }
    push(&mut structure, 9);
    let dtb = assemble(&structure, b"");
    let report = audit(&dtb, Purpose::Both, &Context::new()).unwrap();
    assert_eq!((report.tree().defect(), report.tree().node_count()), (None, 50_001));
    exercise(&report);
}

#[test]
fn hostile_names_are_escaped() {
    let mut tree = good_control();
    let key = tree.at("signature/key-dev");
    key.name = "\u{1b}[2J\n".into();
    key.remove("algo");
    let dtb = tree.dtb();
    let report = audit(&dtb, Purpose::ControlTree, &Context::new()).unwrap();
    exercise(&report);
    let finding = report.finding(FindingKind::KeyUnusable).unwrap();
    assert_eq!(finding.first.to_string(), "/signature/\\x1b[2J\\n");
}

#[test]
fn trees_inside_an_image() {
    let (control, linux) = (good_control().dtb(), good_linux().dtb());
    let mut image = vec![0u8; 13];
    image.extend_from_slice(&control);
    image.extend_from_slice(&linux);
    let found: Vec<_> = find_trees(&image).collect();
    assert_eq!(found.len(), 2);
    assert_eq!((found[0].offset, found[0].bytes), (13, &control[..]));
    assert_eq!((found[1].offset, found[1].bytes), (13 + control.len(), &linux[..]));
}

const NAMES: [&str; 14] = [
    "signature",
    "signature@1",
    "key-dev",
    "config",
    "image",
    "pre-load",
    "sig",
    "chosen",
    "reserved-memory",
    "region@0",
    "serial@0",
    "etm",
    "x",
    "",
];

const PROPERTIES: [&str; 18] = [
    "required",
    "required-mode",
    "algo",
    "rsa,num-bits",
    "mandatory",
    "bootdelay",
    "bootcmd",
    "bootsecure",
    "load-environment",
    "bootargs",
    "stdout-path",
    "kaslr-seed",
    "status",
    "compatible",
    "#address-cells",
    "#size-cells",
    "ranges",
    "reg",
];

const VALUES: [&[u8]; 15] = [
    b"sysctl.kernel.sysrq=1 sysctl/fs/x selinux=no dm=ignore_corruption a://b:c@d\0",
    b"",
    b"conf\0",
    b"image",
    b"any\0",
    b"yes\0",
    b"okay\0",
    b"disabled\0",
    b"sha1,rsa1024\0",
    b"init=/bin/sh rw \"console=ttyS0\" -- single\0",
    b"arm,coresight-etm4x\0linaro,optee-tz\0",
    b"\0\0\0\x01",
    b"\0\0\0\x02",
    b"\xff\xff\xff\xff",
    b"\0\0\0\0\xff\xff\xff\xff",
];

/// A step of a random structure block.
#[derive(Debug, Clone)]
enum Step {
    Begin(usize),
    End,
    Property(usize, usize),
    Nop,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (0..NAMES.len()).prop_map(Step::Begin),
        2 => Just(Step::End),
        6 => (0..PROPERTIES.len(), 0..VALUES.len())
            .prop_map(|(name, value)| Step::Property(name, value)),
        1 => Just(Step::Nop),
    ]
}

/// A tree that starts with the root node and closes every open node.
fn tree(steps: &[Step]) -> Vec<u8> {
    let names = strings(&PROPERTIES);
    let offset = |index: usize| {
        let before: usize = PROPERTIES[..index].iter().map(|name| name.len() + 1).sum();
        u32::try_from(before).unwrap()
    };
    let mut structure = Vec::new();
    push(&mut structure, 1);
    push(&mut structure, 0);
    let mut depth = 1;
    for step in steps {
        match step {
            Step::Begin(name) => {
                push(&mut structure, 1);
                structure.extend_from_slice(&strings(&[NAMES[*name]]));
                pad(&mut structure);
                depth += 1;
            }
            Step::End if depth > 1 => {
                push(&mut structure, 2);
                depth -= 1;
            }
            Step::End => {}
            Step::Property(name, value) => {
                push(&mut structure, 3);
                push(&mut structure, u32::try_from(VALUES[*value].len()).unwrap());
                push(&mut structure, offset(*name));
                structure.extend_from_slice(VALUES[*value]);
                pad(&mut structure);
            }
            Step::Nop => push(&mut structure, 4),
        }
    }
    for _ in 0..depth {
        push(&mut structure, 2);
    }
    push(&mut structure, 9);
    assemble(&structure, &names)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        run(&bytes);
        prop_assert!(find_trees(&bytes).count() <= bytes.len());
    }

    #[test]
    fn changed_bytes_never_panic(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12),
    ) {
        let mut dtb = full_tree().dtb();
        for (index, byte) in &changes {
            let at = index.index(dtb.len());
            dtb[at] = *byte;
        }
        run(&dtb);
    }

    #[test]
    fn random_arguments_never_panic(
        arguments in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        run(&N::new("").child(N::new("chosen").prop("bootargs", &arguments)).dtb());
    }

    #[test]
    fn random_trees_are_read_completely(steps in proptest::collection::vec(step(), 0..100)) {
        let dtb = tree(&steps);
        let report = audit(&dtb, Purpose::Both, &Context::new()).unwrap();
        prop_assert_eq!(report.tree().defect(), None);
        run(&dtb);
    }

    #[test]
    fn any_budget_is_safe(
        steps in proptest::collection::vec(step(), 0..60),
        budget in 0u64..6000,
    ) {
        let dtb = tree(&steps);
        let context = Context::new().with_max_work(budget);
        let report = audit(&dtb, Purpose::Both, &context).unwrap();
        exercise(&report);
        // A smaller budget may hide findings, never without saying so.
        if report.is_complete() {
            let full = audit(&dtb, Purpose::Both, &Context::new()).unwrap();
            prop_assert_eq!(report.findings().count(), full.findings().count());
            prop_assert_eq!(report.enforcement(), full.enforcement());
        }
    }
}
