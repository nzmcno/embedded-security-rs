//! Integration tests for `assess` via the public API. Fixtures are synthetic.

mod common;

use common::{app_desc, typical_s3, ImageBuilder};
use embedded_sec_firmware_metadata::{
    assess, parse_image, ChipId, Finding, FindingList, HashStatus, ImageInfo, ImagePolicy,
    LoadRegion, RegionKind, Severity, TextError, TextFieldId,
};

fn run(img: &ImageInfo<'_>, policy: &ImagePolicy<'_>, hash: HashStatus) -> Vec<Finding> {
    let mut v = Vec::new();
    let n = assess(img, policy, hash, |f| v.push(f));
    assert_eq!(n, v.len());
    v
}

#[test]
fn clean_typical_image_has_no_findings_under_s3_policy() {
    let bytes = typical_s3().build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::esp32s3(), img.unchecked_hash_status());
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn chip_mismatch_and_unknown_chip() {
    let mut b = typical_s3();
    b.chip_id = 0x0005; // ESP32-C3
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::new().with_expected_chip(ChipId::Esp32S3), HashStatus::NotAppended);
    assert_eq!(
        f,
        vec![Finding::ChipIdMismatch { expected: ChipId::Esp32S3, found: ChipId::Esp32C3 }]
    );

    let mut b = typical_s3();
    b.chip_id = 0x0042;
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::new(), HashStatus::NotAppended);
    assert_eq!(f, vec![Finding::UnknownChipId { raw: 0x0042 }]);
    assert_eq!(f[0].severity(), Severity::Medium);
}

#[test]
fn chip_revision_range_inverted() {
    let mut b = typical_s3();
    b.min_rev_full = 2;
    b.max_rev_full = 1;
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::new(), HashStatus::NotAppended);
    assert_eq!(f, vec![Finding::ChipRevisionRangeInverted { min_full: 2, max_full: 1 }]);
}

#[test]
fn overlapping_segments() {
    let bytes = ImageBuilder::new()
        .segment(0x3C00_0020, app_desc(1, b"1", b"p"))
        .segment(0x3FC8_8000, vec![0; 16])
        .segment(0x3FC8_8008, vec![0; 16])
        .build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::new(), HashStatus::NotAppended);
    assert_eq!(f, vec![Finding::SegmentOverlap { first: 1, second: 2 }]);
}

#[test]
fn padding_segment_at_address_zero_is_ignored() {
    let bytes = typical_s3().segment(0, vec![0; 64]).segment(0, vec![0; 64]).build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::esp32s3(), HashStatus::NotAppended);
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn segment_outside_regions_and_unaligned_length() {
    let bytes = typical_s3().segment(0x2000_0000, vec![0; 6]).build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::esp32s3(), HashStatus::NotAppended);
    assert_eq!(
        f,
        vec![
            Finding::SegmentLengthUnaligned { index: 3, data_len: 6 },
            Finding::SegmentOutsideLoadRegions { index: 3, load_addr: 0x2000_0000, data_len: 6 },
        ]
    );
}

#[test]
fn segment_straddling_region_end_is_outside() {
    // DRAM ends at 0x3FD0_0000; 8 bytes starting 4 bytes before the end straddle it.
    let bytes = typical_s3().segment(0x3FCF_FFFC, vec![0; 8]).build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::esp32s3(), HashStatus::NotAppended);
    assert_eq!(
        f,
        vec![Finding::SegmentOutsideLoadRegions { index: 3, load_addr: 0x3FCF_FFFC, data_len: 8 }]
    );
}

#[test]
fn mapped_segment_misaligned() {
    // Data offset 32, load address 0x3C00_0000: 32 != 0 modulo 64 KiB.
    let bytes = ImageBuilder::new().segment(0x3C00_0000, app_desc(1, b"1", b"p")).build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::esp32s3(), HashStatus::NotAppended);
    assert_eq!(
        f,
        vec![Finding::MappedSegmentMisaligned { index: 0, data_offset: 32, load_addr: 0x3C00_0000 }]
    );
}

#[test]
fn custom_regions_are_honoured() {
    static REGIONS: [LoadRegion; 1] = [LoadRegion::new(0x3FC8_8000, 0x3FC9_0000, RegionKind::InternalRam)];
    let bytes = typical_s3().build();
    let img = parse_image(&bytes).unwrap();
    let policy = ImagePolicy::new().with_load_regions(&REGIONS);
    let f = run(&img, &policy, HashStatus::NotAppended);
    // DROM (index 0) and IRAM (index 1) segments are outside the single allowed region.
    assert_eq!(f.len(), 2);
    assert!(f.iter().all(|x| matches!(x, Finding::SegmentOutsideLoadRegions { .. })));
}

#[test]
fn secure_version_policy() {
    let bytes = typical_s3().build(); // secure_version 3
    let img = parse_image(&bytes).unwrap();
    assert!(run(&img, &ImagePolicy::new().with_min_secure_version(3), HashStatus::NotAppended)
        .is_empty());
    let f = run(&img, &ImagePolicy::new().with_min_secure_version(4), HashStatus::NotAppended);
    assert_eq!(f, vec![Finding::SecureVersionBelowPolicy { found: 3, minimum: 4 }]);
    assert_eq!(f[0].severity(), Severity::High);
}

#[test]
fn missing_descriptor_respects_policy() {
    let bytes = ImageBuilder::new().segment(0x3FC8_8000, vec![0; 16]).build();
    let img = parse_image(&bytes).unwrap();
    assert_eq!(
        run(&img, &ImagePolicy::new(), HashStatus::NotAppended),
        vec![Finding::AppDescMissing]
    );
    let lenient = ImagePolicy::new().with_required_app_desc(false);
    assert!(run(&img, &lenient, HashStatus::NotAppended).is_empty());
    // A secure-version policy cannot be evaluated without a descriptor.
    let versioned = lenient.with_min_secure_version(1);
    assert_eq!(run(&img, &versioned, HashStatus::NotAppended), vec![Finding::AppDescMissing]);
}

#[test]
fn truncated_descriptor_and_invalid_text() {
    let short = app_desc(1, b"x", b"y")[..64].to_vec();
    let bytes = ImageBuilder::new().segment(0x3C00_0020, short).build();
    let img = parse_image(&bytes).unwrap();
    assert_eq!(
        run(&img, &ImagePolicy::new(), HashStatus::NotAppended),
        vec![Finding::AppDescTruncated]
    );

    let mut desc = app_desc(1, b"ok", b"p");
    desc[112] = 0x07; // idf_ver starts with a control byte
    let bytes = ImageBuilder::new().segment(0x3C00_0020, desc).build();
    let img = parse_image(&bytes).unwrap();
    assert_eq!(
        run(&img, &ImagePolicy::new(), HashStatus::NotAppended),
        vec![Finding::AppDescTextInvalid { field: TextFieldId::IdfVer, error: TextError::NonPrintable }]
    );
}

#[test]
fn integrity_findings() {
    let mut b = typical_s3();
    b.corrupt_checksum = true;
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::new(), HashStatus::NotAppended);
    assert_eq!(f.len(), 1);
    assert!(matches!(f[0], Finding::ChecksumMismatch { .. }));

    let bytes = typical_s3().build();
    let img = parse_image(&bytes).unwrap();
    let strict = ImagePolicy::new().with_required_appended_hash(true);
    assert_eq!(run(&img, &strict, HashStatus::NotAppended), vec![Finding::AppendedHashMissing]);
    assert_eq!(
        run(&img, &ImagePolicy::new(), HashStatus::Mismatch),
        vec![Finding::AppendedHashMismatch]
    );
    assert_eq!(
        run(&img, &ImagePolicy::new(), HashStatus::NotChecked),
        vec![Finding::AppendedHashNotChecked]
    );
    assert!(run(&img, &ImagePolicy::new(), HashStatus::Match).is_empty());
}

#[test]
fn non_canonical_hash_flag() {
    let mut b = typical_s3();
    b.hash_flag = 2;
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    assert!(img.appended_hash().is_some());
    let f = run(&img, &ImagePolicy::new(), img.unchecked_hash_status());
    assert_eq!(
        f,
        vec![
            Finding::HashAppendedFlagNonCanonical { value: 2 },
            Finding::AppendedHashNotChecked
        ]
    );
}

#[test]
fn no_segments_finding() {
    let bytes = ImageBuilder::new().build();
    let img = parse_image(&bytes).unwrap();
    let f = run(&img, &ImagePolicy::new().with_required_app_desc(false), HashStatus::NotAppended);
    assert_eq!(f, vec![Finding::NoSegments]);
}

#[test]
fn finding_list_collects_with_bound() {
    let mut b = typical_s3();
    b.chip_id = 0x0042;
    b.corrupt_checksum = true;
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    let mut list = FindingList::<1>::new();
    let n = assess(&img, &ImagePolicy::esp32s3(), HashStatus::NotAppended, |f| {
        list.push(f);
    });
    // UnknownChipId, ChipIdMismatch, ChecksumMismatch.
    assert_eq!(n, 3);
    assert_eq!(list.len(), 1);
    assert_eq!(list.dropped(), 2);
}
