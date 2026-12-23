//! Fuzz target: reading and judging never panic, offsets stay inside the structure, and an
//! unsigned structure is always reported.
#![no_main]

use embedded_sec_avb_vbmeta_inspect::{
    assess, compare_digest, coverage, parse_partition, parse_vbmeta, Algorithm, CheckedBy,
    Coverage, ExpectedPartition, Finding, ImageRole, Policy, VbmetaImage,
};
use libfuzzer_sys::fuzz_target;

fn exercise(image: &VbmetaImage<'_>) {
    for item in image.descriptors() {
        let offset = match item {
            Ok(located) => located.offset,
            Err(error) => error.offset(),
        };
        assert!(offset < image.struct_len());
    }
    let expected = [ExpectedPartition::new("boot", CheckedBy::Bootloader)];
    let policy = Policy::new(ImageRole::TopLevel).with_expected_partitions(&expected);
    let report = assess(image, &policy);
    assert_eq!(report.contains(Finding::AlgorithmNone), image.algorithm() == Algorithm::None);
    let missing = matches!(coverage(image, "boot"), Coverage::Missing | Coverage::Unknown);
    assert_eq!(report.contains(Finding::PartitionNotCovered), missing);
    let _ = compare_digest(image, "boot", &[0; 32]);
}

fuzz_target!(|data: &[u8]| {
    if let Ok(image) = parse_vbmeta(data) {
        exercise(&image);
    }
    if let Ok(image) = parse_partition(data) {
        exercise(&image);
    }
});
