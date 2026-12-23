//! Hostile input: no panic, and the promises of the report hold.

mod common;

use common::{assemble, exercise, good_control, good_fit, pad, push, strings};
use embedded_sec_fit_image_inspect::{inspect, FindingKind, Policy, Tree};
use proptest::prelude::*;

fn run(fit: &[u8], control: Option<&[u8]>) {
    if let Ok(report) = inspect(fit, control, &Policy::DEFAULT) {
        exercise(&report);
    }
}

#[test]
fn every_truncation() {
    let (fit, control) = (good_fit().dtb(), good_control().dtb());
    for len in 0..fit.len() {
        // The strings block is the last part, so every shorter input is an error.
        assert!(inspect(&fit[..len], None, &Policy::DEFAULT).is_err());
    }
    for len in 0..control.len() {
        let report = inspect(&fit, Some(&control[..len]), &Policy::DEFAULT).unwrap();
        assert!(report.finding(FindingKind::ControlUnreadable).is_some());
    }
}

#[test]
fn every_shorter_structure_block_is_damaged() {
    let mut fit = good_fit().dtb();
    let size = common::header_word(&fit, 9);
    // The root node needs eight bytes.
    for shorter in 8..size {
        common::set_header_word(&mut fit, 9, shorter);
        let report = inspect(&fit, None, &Policy::DEFAULT).unwrap();
        assert!(report.finding(FindingKind::StructureDamaged).is_some());
        exercise(&report);
    }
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
    let bytes = assemble(&structure, b"");
    let tree = Tree::parse(&bytes).unwrap();
    assert_eq!((tree.defect(), tree.node_count()), (None, 50_001));
    assert_eq!(tree.root().children().count(), 1);
    run(&bytes, Some(&bytes));
}

const NAMES: [&str; 12] = [
    "images",
    "configurations",
    "signature",
    "kernel",
    "kernel@1",
    "conf-1",
    "hash-1",
    "signature-1",
    "key-dev",
    "cipher",
    "dm-verity",
    "",
];

const PROPERTIES: [&str; 16] = [
    "data",
    "data-size",
    "data-offset",
    "data-position",
    "algo",
    "value",
    "default",
    "kernel",
    "loadables",
    "hashed-nodes",
    "hashed-strings",
    "sign-images",
    "required",
    "required-mode",
    "uboot-ignore",
    "rsa,num-bits",
];

const VALUES: [&[u8]; 11] = [
    b"",
    b"kernel\0",
    b"kernel\0conf-1\0",
    b"conf-1\0",
    b"conf\0",
    b"any\0",
    b"sha256,rsa2048\0",
    b"crc32\0",
    b"/\0/images/kernel\0",
    b"\xff\xff\xff\xff",
    b"\0\0\0\0\0\0\0\x20",
];

/// A step of a random structure block. Most results are damaged somewhere, but not at once.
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
        run(&bytes, Some(&bytes));
    }

    #[test]
    fn changed_bytes_never_panic(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12),
    ) {
        let (mut fit, mut control) = (good_fit().dtb(), good_control().dtb());
        for (index, byte) in &changes {
            let at = index.index(fit.len());
            fit[at] = *byte;
            let at = index.index(control.len());
            control[at] = *byte;
        }
        run(&fit, Some(&control));
    }

    #[test]
    fn random_trees_are_read_completely(
        fit in proptest::collection::vec(step(), 0..80),
        control in proptest::collection::vec(step(), 0..80),
    ) {
        let (fit, control) = (tree(&fit), tree(&control));
        prop_assert_eq!(Tree::parse(&fit).unwrap().defect(), None);
        run(&fit, Some(&control));
    }

    #[test]
    fn any_budget_is_safe(
        steps in proptest::collection::vec(step(), 0..60),
        budget in 0u64..2000,
    ) {
        let bytes = tree(&steps);
        let policy = Policy::DEFAULT.with_max_work(budget);
        let report = inspect(&bytes, Some(&bytes), &policy).unwrap();
        exercise(&report);
        // A smaller budget may hide findings, never without saying so.
        if report.is_complete() {
            let full = inspect(&bytes, Some(&bytes), &Policy::DEFAULT).unwrap();
            prop_assert_eq!(report.findings().count(), full.findings().count());
        }
    }
}
