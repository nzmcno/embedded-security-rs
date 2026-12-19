//! Integration tests for `parse_image` via the public API. Fixtures are synthetic.

mod common;

use common::{app_desc, typical_s3, ImageBuilder};
use embedded_sec_firmware_metadata::{
    parse_image, AppDescError, ChipId, Error, FlashSize, HashStatus, SpiMode, SpiSpeed,
    TextError, HEADER_LEN, MAX_SEGMENTS,
};
use sha2::{Digest, Sha256};

#[test]
fn typical_image_decodes() {
    let bytes = typical_s3().build();
    let img = parse_image(&bytes).unwrap();
    let h = img.header();
    assert_eq!(h.chip_id, ChipId::Esp32S3);
    assert_eq!(h.spi_mode, SpiMode::Dio);
    assert_eq!(h.spi_speed, SpiSpeed::Div1);
    assert_eq!(h.flash_size, FlashSize::Mb4);
    assert_eq!(h.entry_addr, 0x4037_5000);
    assert_eq!(img.segments().len(), 3);
    assert_eq!(img.segments()[0].data_offset, 32);
    assert_eq!(img.segments()[1].data_offset, 32 + 256 + 8);
    assert!(img.checksum().is_valid());
    assert_eq!(img.image_len(), bytes.len());
    assert_eq!(img.image_len() % 16, 0);

    let desc = img.app_descriptor().unwrap();
    assert_eq!(desc.secure_version, 3);
    assert_eq!(desc.version.value(), Ok("1.0.0"));
    assert_eq!(desc.project_name.value(), Ok("synthetic"));
    assert_eq!(desc.idf_ver.value(), Ok("v5.3"));
}

#[test]
fn segment_data_is_borrowed_exactly() {
    let bytes = typical_s3().build();
    let img = parse_image(&bytes).unwrap();
    let seg = img.segments()[1];
    assert_eq!(img.segment_data(&seg), Some(&[0x11u8; 64][..]));
}

#[test]
fn checksum_mismatch_is_detected_not_an_error() {
    let mut b = typical_s3();
    b.corrupt_checksum = true;
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    assert!(!img.checksum().is_valid());
    assert_eq!(img.checksum().stored, img.checksum().computed ^ 0xFF);
}

#[test]
fn appended_hash_match_and_mismatch_with_external_sha() {
    let bytes = typical_s3().with_hash().build();
    let img = parse_image(&bytes).unwrap();
    assert_eq!(img.unchecked_hash_status(), HashStatus::NotChecked);
    assert_eq!(img.hashed_region().len() + 32, img.image_len());
    let computed: [u8; 32] = Sha256::digest(img.hashed_region()).into();
    assert_eq!(img.check_appended_hash_with(&computed), HashStatus::Match);
    let mut wrong = computed;
    wrong[31] ^= 0x80;
    assert_eq!(img.check_appended_hash_with(&wrong), HashStatus::Mismatch);

    let mut corrupt = typical_s3().with_hash();
    corrupt.corrupt_hash = true;
    let bytes = corrupt.build();
    let img = parse_image(&bytes).unwrap();
    let computed: [u8; 32] = Sha256::digest(img.hashed_region()).into();
    assert_eq!(img.check_appended_hash_with(&computed), HashStatus::Mismatch);
}

#[test]
fn no_hash_reports_not_appended() {
    let bytes = typical_s3().build();
    let img = parse_image(&bytes).unwrap();
    assert_eq!(img.appended_hash(), None);
    assert_eq!(img.check_appended_hash_with(&[0; 32]), HashStatus::NotAppended);
}

#[cfg(feature = "sha2")]
#[test]
fn builtin_sha2_verification() {
    let bytes = typical_s3().with_hash().build();
    assert_eq!(parse_image(&bytes).unwrap().verify_appended_hash(), HashStatus::Match);
    let mut corrupt = typical_s3().with_hash();
    corrupt.corrupt_hash = true;
    let bytes = corrupt.build();
    assert_eq!(parse_image(&bytes).unwrap().verify_appended_hash(), HashStatus::Mismatch);
    let bytes = typical_s3().build();
    assert_eq!(parse_image(&bytes).unwrap().verify_appended_hash(), HashStatus::NotAppended);
}

#[test]
fn trailing_bytes_are_allowed_and_counted() {
    let mut b = typical_s3().with_hash();
    b.trailing = vec![0xFF; 100];
    let bytes = b.build();
    let img = parse_image(&bytes).unwrap();
    assert_eq!(img.trailing_len(), 100);
    assert_eq!(img.image_len() + 100, bytes.len());
}

#[test]
fn truncation_at_every_length_is_an_error() {
    let bytes = typical_s3().with_hash().build();
    for len in 0..bytes.len() {
        assert!(parse_image(&bytes[..len]).is_err(), "len {len} should fail");
    }
    assert!(parse_image(&bytes).is_ok());
}

#[test]
fn specific_truncation_errors() {
    let bytes = typical_s3().with_hash().build();
    assert_eq!(parse_image(&[]).err(), Some(Error::TruncatedHeader));
    assert_eq!(parse_image(&bytes[..HEADER_LEN - 1]).err(), Some(Error::TruncatedHeader));
    assert_eq!(
        parse_image(&bytes[..HEADER_LEN]).err(),
        Some(Error::TruncatedSegmentHeader { index: 0 })
    );
    assert_eq!(
        parse_image(&bytes[..HEADER_LEN + 8]).err(),
        Some(Error::TruncatedSegmentData { index: 0 })
    );
    assert_eq!(
        parse_image(&bytes[..HEADER_LEN + 8 + 256]).err(),
        Some(Error::TruncatedSegmentHeader { index: 1 })
    );
    let img_len_without_hash = bytes.len() - 32;
    assert_eq!(
        parse_image(&bytes[..img_len_without_hash - 1]).err(),
        Some(Error::TruncatedChecksum)
    );
    assert_eq!(
        parse_image(&bytes[..img_len_without_hash]).err(),
        Some(Error::TruncatedAppendedHash)
    );
    assert_eq!(
        parse_image(&bytes[..bytes.len() - 1]).err(),
        Some(Error::TruncatedAppendedHash)
    );
}

#[test]
fn magic_and_segment_count_limits() {
    let mut bytes = typical_s3().build();
    bytes[0] = 0x00;
    assert_eq!(parse_image(&bytes).err(), Some(Error::InvalidMagic(0x00)));

    let mut b = ImageBuilder::new();
    for i in 0..MAX_SEGMENTS {
        b = b.segment(0x3FC8_8000 + 4 * u32::try_from(i).unwrap(), vec![0; 4]);
    }
    let bytes = b.build();
    assert_eq!(parse_image(&bytes).unwrap().segments().len(), MAX_SEGMENTS);

    let mut bytes = bytes;
    bytes[1] = 17;
    assert_eq!(parse_image(&bytes).err(), Some(Error::TooManySegments(17)));
    bytes[1] = 0xFF;
    assert_eq!(parse_image(&bytes).err(), Some(Error::TooManySegments(0xFF)));
}

#[test]
fn huge_declared_segment_length_does_not_panic() {
    let mut bytes = typical_s3().build();
    bytes[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    let err = parse_image(&bytes).err();
    assert!(matches!(
        err,
        Some(Error::TruncatedSegmentData { index: 0 }) | Some(Error::LengthOverflow)
    ));
}

#[test]
fn app_desc_absent_truncated_and_invalid_text() {
    // First segment without the magic word.
    let bytes = ImageBuilder::new().segment(0x3C00_0020, vec![0; 256]).build();
    assert_eq!(
        parse_image(&bytes).unwrap().app_descriptor().err(),
        Some(AppDescError::NotPresent)
    );

    // Magic present but only 128 bytes in the first segment.
    let short = app_desc(1, b"x", b"y")[..128].to_vec();
    let bytes = ImageBuilder::new().segment(0x3C00_0020, short).build();
    assert_eq!(
        parse_image(&bytes).unwrap().app_descriptor().err(),
        Some(AppDescError::Truncated)
    );

    // A 32-byte version field without a terminator.
    let bytes = ImageBuilder::new()
        .segment(0x3C00_0020, app_desc(1, &[b'A'; 32], b"p"))
        .build();
    let img = parse_image(&bytes).unwrap();
    let desc = img.app_descriptor().unwrap();
    assert_eq!(desc.version.value(), Err(TextError::NotTerminated));
    assert_eq!(desc.project_name.value(), Ok("p"));
}

#[test]
fn zero_segment_image_has_no_descriptor() {
    let bytes = ImageBuilder::new().build();
    let img = parse_image(&bytes).unwrap();
    assert!(img.segments().is_empty());
    assert_eq!(img.app_descriptor().err(), Some(AppDescError::NotPresent));
    assert_eq!(bytes.len(), 32);
}
