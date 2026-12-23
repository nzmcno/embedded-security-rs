//! Property tests: no input makes the public API panic, and the answers about one input agree.

mod common;

use common::*;
use embedded_sec_avb_vbmeta_inspect::{
    assess, compare_digest, coverage, parse_footer, parse_partition, parse_vbmeta, Algorithm,
    CheckedBy, Coverage, DigestComparison, ExpectedPartition, Finding, ImageRole, Policy,
    Severity, VbmetaImage,
};
use proptest::prelude::*;

/// Uses every kind of descriptor.
fn rich() -> Vec<u8> {
    let mut spec = Spec::clean();
    spec.metadata = vec![9; 20];
    spec.descriptors.extend([
        chain("vendor", 1, 1, &rsa_key()),
        cmdline(1, b"androidboot.veritymode=logging init=/bin/sh \"a b\" selinux=0x0"),
        property(b"key", b"value"),
        descriptor(9, &[&[1; 24]]),
        Hash::named("dtbo_a").build(),
    ]);
    spec.build()
}

fn exercise(input: &[u8]) {
    let _ = parse_footer(input, input.len() as u64);
    if let Ok(image) = parse_partition(input) {
        exercise_image(&image);
    }
    match parse_vbmeta(input) {
        Ok(image) => {
            assert!(image.struct_len() <= input.len());
            exercise_image(&image);
        }
        Err(error) => {
            let _ = format!("{error}");
        }
    }
}

fn exercise_image(image: &VbmetaImage<'_>) {
    let _ = format!("{image:?} {:?}", image.release_string());
    let mut hides_nothing = true;
    for item in image.descriptors() {
        match item {
            Ok(located) => assert!(located.offset < image.struct_len()),
            Err(error) => {
                hides_nothing = false;
                assert!(error.offset() < image.struct_len());
            }
        }
    }

    let expected = [ExpectedPartition::new("boot", CheckedBy::Bootloader)];
    for role in [ImageRole::TopLevel, ImageRole::Chained, ImageRole::Embedded] {
        let report = assess(image, &Policy::new(role).with_expected_partitions(&expected));
        for entry in report.iter() {
            assert!(entry.count() > 0);
            let _ = format!("{entry}");
        }
        assert!(hides_nothing || report.highest_severity() >= Some(Severity::Medium));
        let judged = role != ImageRole::Embedded;
        assert_eq!(
            report.contains(Finding::AlgorithmNone),
            judged && image.algorithm() == Algorithm::None
        );
        let covered = coverage(image, "boot");
        assert_eq!(
            report.contains(Finding::PartitionNotCovered),
            matches!(covered, Coverage::Missing | Coverage::Unknown)
        );
    }

    // Only the digest of the descriptor can match.
    if compare_digest(image, "boot", &[0x52; 32]) == DigestComparison::Match {
        assert_eq!(compare_digest(image, "boot", &[0x53; 32]), DigestComparison::Mismatch);
    }
}

#[test]
fn the_rich_structure() {
    exercise(&rich());
    exercise(&partition(&rich()));
    assert_eq!(parse_vbmeta(&rich()).unwrap().descriptors().filter(Result::is_ok).count(), 7);
}

proptest! {
    #[test]
    fn arbitrary_bytes(input in proptest::collection::vec(any::<u8>(), 0..1024)) {
        exercise(&input);
    }

    #[test]
    fn arbitrary_header(contents in proptest::collection::vec(any::<u8>(), 252..700)) {
        let mut input = b"AVB0\0\0\0\x01".to_vec();
        input.extend(contents);
        exercise(&input);
    }

    #[test]
    fn arbitrary_descriptors(
        tag in 0_u64..6,
        contents in proptest::collection::vec(prop_oneof![Just(0_u8), any::<u8>()], 0..300),
    ) {
        let mut spec = Spec::clean();
        spec.descriptors.insert(0, descriptor(tag, &[&contents]));
        exercise(&spec.build());
    }

    #[test]
    fn arbitrary_command_line(text in proptest::collection::vec(any::<u8>(), 0..200)) {
        let mut spec = Spec::clean();
        spec.descriptors.push(cmdline(0, &text));
        exercise(&spec.build());
    }

    #[test]
    fn changed(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        in_partition in any::<bool>(),
    ) {
        let mut input = if in_partition { partition(&rich()) } else { rich() };
        for (position, value) in changes {
            let position = position.index(input.len());
            input[position] = value;
        }
        exercise(&input);
    }

    #[test]
    fn truncated_and_spliced(
        first in any::<prop::sample::Index>(),
        second in any::<prop::sample::Index>(),
    ) {
        let input = rich();
        let (first, second) = (first.index(input.len()), second.index(input.len()));
        exercise(&input[..first]);
        exercise(&[&input[..first], &input[second..]].concat());
    }

    #[test]
    fn a_wrong_digest_never_matches(digest in proptest::collection::vec(any::<u8>(), 0..70)) {
        let input = rich();
        let image = parse_vbmeta(&input).unwrap();
        let matches = compare_digest(&image, "boot", &digest) == DigestComparison::Match;
        prop_assert_eq!(matches, digest == [0x52; 32]);
    }
}
