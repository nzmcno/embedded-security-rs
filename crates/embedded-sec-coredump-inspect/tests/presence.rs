//! Erased partitions, remains of older dumps, lengths, and findings from the context.

mod common;

use common::*;
use embedded_sec_coredump_inspect::{
    inspect, segments, Context, DeviceStage, Error, Finding, FlashProtection, Integrity,
    NotCheckedReason, Posture, Severity,
};

fn has(image: &[u8], context: &Context, expected: Finding) -> bool {
    inspect(image, context)
        .unwrap()
        .findings
        .iter()
        .any(|finding| *finding == expected)
}

#[test]
fn erased_partition() {
    let report = inspect(&[0xFF; 8192], &Context::new()).unwrap();
    assert_eq!(report.posture, Posture::NoDump);
    assert!(!report.may_disclose());
    assert_eq!(
        report.integrity,
        Integrity::NotChecked(NotCheckedReason::NoDump)
    );
    assert_eq!(codes(&report), ["NO_DUMP"]);
    assert_eq!(report.findings.max_severity(), Some(Severity::Info));
    assert!(segments(&[0xFF; 8192], &Context::new()).is_none());
}

#[test]
fn erase_marker_counts_as_erased() {
    // esp_core_dump_image_erase: FFFFFFFF, then three zero words at offsets 4 to 15.
    let mut partition = vec![0xFF; 4096];
    partition[4..16].fill(0);
    let report = inspect(&partition, &Context::new()).unwrap();
    assert_eq!(report.posture, Posture::NoDump);

    // A zero behind the marker is data.
    partition[16] = 0;
    let report = inspect(&partition, &Context::new()).unwrap();
    assert_eq!(report.posture, Posture::ResidualData);
    assert!(report.may_disclose());
    assert_eq!(codes(&report), ["RESIDUAL_DATA", "ENCRYPTION_UNKNOWN"]);
    assert!(has(
        &partition,
        &Context::new(),
        Finding::ResidualData {
            offset: 16,
            bytes: 1
        }
    ));
}

#[test]
fn erased_header_with_remains_of_a_dump() {
    let mut partition = s3_dump(0x0102);
    partition[..4].fill(0xFF);
    partition.resize(8192, 0xFF);
    let context = Context::new().with_device_stage(DeviceStage::Production);
    let report = inspect(&partition, &context).unwrap();
    assert_eq!(report.posture, Posture::ResidualData);
    assert!(codes(&report).contains(&"DUMP_IN_PRODUCTION"));
}

#[test]
fn erased_part_of_a_partition_proves_nothing() {
    // Not a whole number of sectors, so it cannot be a whole partition.
    let report = inspect(&[0xFF; 100], &Context::new()).unwrap();
    assert_eq!(report.posture, Posture::Undetermined);
    assert!(report.may_disclose());
    assert_eq!(codes(&report), ["INPUT_INCOMPLETE"]);

    let context = Context::new().with_partition_size(0x1_0000);
    let report = inspect(&[0xFF; 4096], &context).unwrap();
    assert_eq!(report.posture, Posture::Undetermined);
    assert!(report.may_disclose());
}

#[test]
fn input_behind_the_partition() {
    let mut flash = vec![0xFF; 8192];
    let context = Context::new().with_partition_size(4096);
    let report = inspect(&flash, &context).unwrap();
    assert_eq!(report.posture, Posture::NoDump);
    assert_eq!(codes(&report), ["INPUT_BEYOND_PARTITION", "NO_DUMP"]);

    // Data there may belong to the partition if the stated size is wrong.
    flash[8191] = 0;
    let report = inspect(&flash, &context).unwrap();
    assert_eq!(report.posture, Posture::Undetermined);
    assert!(report.may_disclose());
    assert_eq!(codes(&report), ["INPUT_BEYOND_PARTITION"]);
}

#[test]
fn partition_size_that_is_not_a_whole_number_of_sectors() {
    for size in [8, 4095, 4097] {
        let context = Context::new().with_partition_size(size);
        let report = inspect(&[0xFF; 8192], &context).unwrap();
        assert_eq!(report.posture, Posture::Undetermined, "{size}");
        assert_eq!(
            codes(&report),
            ["INPUT_BEYOND_PARTITION", "INPUT_INCOMPLETE"],
            "{size}"
        );
    }
}

#[test]
fn input_below_eight_bytes_is_an_error() {
    for len in 0..8 {
        assert_eq!(
            inspect(&[0xFF; 8][..len], &Context::new()).unwrap_err(),
            Error::Truncated {
                needed: 8,
                actual: len
            }
        );
    }
    // The same for an impossible partition size.
    let context = Context::new().with_partition_size(7);
    assert!(inspect(&[0xFF; 4096], &context).is_err());
}

#[test]
fn remains_behind_a_dump() {
    let image = s3_dump(0x0102);
    let end = image.len();
    let mut partition = image;
    partition.resize(8192, 0xFF);
    let context = quiet_context().with_partition_size(8192);
    assert_eq!(
        codes(&inspect(&partition, &context).unwrap()),
        ["TASK_STACKS_CAPTURED", "EXTRA_RAM_CAPTURED"]
    );

    // ESP-IDF v4.4 to v5.5: 28 zero bytes follow the CRC-32.
    partition[end..end + 28].fill(0);
    assert!(!codes(&inspect(&partition, &context).unwrap()).contains(&"RESIDUAL_DATA"));

    partition[end + 28] = 0;
    partition[8191] = b'x';
    let expected = Finding::ResidualData {
        offset: u32::try_from(end + 28).unwrap(),
        bytes: 2,
    };
    assert!(has(&partition, &context, expected));
}

#[test]
fn zeros_behind_a_sha256_image_are_reported() {
    let mut partition = s3_dump(0x0104);
    let end = partition.len();
    partition.resize(8192, 0xFF);
    partition[end] = 0;
    let expected = Finding::ResidualData {
        offset: u32::try_from(end).unwrap(),
        bytes: 1,
    };
    assert!(has(&partition, &quiet_context(), expected));
}

#[test]
fn rest_of_the_partition_not_supplied() {
    let image = s3_dump(0x0102);
    let context = quiet_context().with_partition_size(0x1_0000);
    let supplied = u32::try_from(image.len()).unwrap();
    assert!(has(&image, &context, Finding::InputIncomplete { supplied }));
}

#[test]
fn length_larger_than_the_partition() {
    let mut partition = s3_dump(0x0102);
    partition.resize(8192, 0xFF);
    put_u32(&mut partition, 0, 8193);
    let context = quiet_context().with_partition_size(8192);
    let report = inspect(&partition, &context).unwrap();
    assert_eq!(report.posture, Posture::Dump);
    assert_eq!(
        report.integrity,
        Integrity::NotChecked(NotCheckedReason::Truncated)
    );
    assert!(has(
        &partition,
        &context,
        Finding::LengthExceedsPartition {
            data_len: 8193,
            partition_size: 8192
        }
    ));
    assert!(!codes(&report).contains(&"TRUNCATED"));
}

#[test]
fn length_too_small_for_header_and_checksum() {
    let mut image = s3_dump(0x0102);
    // Header 24 plus CRC 4 is the minimum.
    put_u32(&mut image, 0, 27);
    let report = inspect(&image, &quiet_context()).unwrap();
    assert_eq!(
        report.integrity,
        Integrity::NotChecked(NotCheckedReason::LengthInvalid)
    );
    // The contents are still found.
    assert_eq!(report.posture, Posture::Dump);
    assert_eq!(report.task_count(), 2);
    assert!(has(
        &image,
        &quiet_context(),
        Finding::LengthInvalid { data_len: 27 }
    ));
}

#[test]
fn intact_image_without_an_elf_file() {
    let image = container_unpadded(0x0102, CHIP_S3, &[]);
    assert_eq!(image.len(), 28);
    let report = inspect(&image, &quiet_context()).unwrap();
    assert!(matches!(report.integrity, Integrity::Valid(_)));
    assert_eq!(report.posture, Posture::Unreadable);
    assert_eq!(codes(&report), ["ELF_HEADER_INVALID", "CONTENT_UNREADABLE"]);
}

#[test]
fn zero_filled_partition_is_not_reported_as_empty() {
    let report = inspect(&[0; 4096], &quiet_context()).unwrap();
    assert_eq!(report.posture, Posture::Unreadable);
    assert!(report.may_disclose());
}

#[test]
fn exposure_follows_the_context() {
    let image = s3_dump(0x0102);
    let exposure = |context: Context| -> Vec<&'static str> {
        codes(&inspect(&image, &context).unwrap())
            .into_iter()
            .filter(|code| {
                [
                    "DUMP_IN_PRODUCTION",
                    "READABLE_WITHOUT_ENCRYPTION",
                    "ENCRYPTION_UNKNOWN",
                ]
                .contains(code)
            })
            .collect()
    };
    assert_eq!(exposure(Context::new()), ["ENCRYPTION_UNKNOWN"]);
    assert!(exposure(quiet_context()).is_empty());
    let production = quiet_context().with_device_stage(DeviceStage::Production);
    assert_eq!(exposure(production), ["DUMP_IN_PRODUCTION"]);
    for protection in [
        FlashProtection::EncryptionDisabled,
        FlashProtection::PartitionNotEncrypted,
    ] {
        assert_eq!(
            exposure(quiet_context().with_flash_protection(protection)),
            ["READABLE_WITHOUT_ENCRYPTION"]
        );
    }
}
