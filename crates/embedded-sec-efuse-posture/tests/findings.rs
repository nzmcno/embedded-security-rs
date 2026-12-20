//! Every finding switched on (from the zero-finding HARDENED baseline) and off.

mod common;

use common::{codes, findings_of, hardened, set_rd_dis, set_wr_dis};
use embedded_sec_efuse_posture::{Block0, Field, FindingCode, Subject, WrDisBit};

/// Asserts that `block` yields exactly the listed codes, in order.
fn assert_codes(block: Block0, expected: &[FindingCode]) {
    let f = findings_of(block);
    assert_eq!(codes(&f), expected, "\n{f}");
    assert_eq!(f.dropped(), 0);
}

#[test]
fn baseline_is_clean() {
    assert_codes(hardened(), &[]);
}

#[test]
fn efp001_flash_encryption_disabled() {
    // 0b011: two bits -> even -> disabled.
    assert_codes(
        hardened().with_field(Field::SpiBootCryptCnt, 0b011),
        &[FindingCode::FlashEncryptionDisabled],
    );
    assert_codes(
        hardened().with_field(Field::SpiBootCryptCnt, 0),
        &[FindingCode::FlashEncryptionDisabled],
    );
}

#[test]
fn efp002_development_mode() {
    assert_codes(
        hardened().with_field(Field::DisDownloadManualEncrypt, 0),
        &[FindingCode::FlashEncryptionDevelopmentMode],
    );
    assert_codes(
        set_wr_dis(hardened(), WrDisBit::SpiBootCryptCnt, false),
        &[FindingCode::FlashEncryptionDevelopmentMode],
    );
    // Off: counter at maximum (0b111) replaces the write protection.
    assert_codes(
        set_wr_dis(
            hardened().with_field(Field::SpiBootCryptCnt, 0b111),
            WrDisBit::SpiBootCryptCnt,
            false,
        ),
        &[],
    );
}

#[test]
fn efp003_secure_boot_disabled() {
    assert_codes(
        hardened().with_field(Field::SecureBootEn, 0),
        &[FindingCode::SecureBootDisabled],
    );
}

#[test]
fn efp004_no_active_digest() {
    // Slot 0 revoked: no active slot left.
    assert_codes(
        hardened().with_field(Field::SecureBootKeyRevoke0, 1),
        &[FindingCode::SecureBootNoActiveDigest],
    );
    // Digest purpose removed: slot 0 unused and unrevoked as well.
    assert_codes(
        hardened().with_field(Field::KeyPurpose1, 0),
        &[
            FindingCode::SecureBootNoActiveDigest,
            FindingCode::UnusedDigestSlotNotRevoked,
        ],
    );
}

#[test]
fn efp005_pad_jtag_enabled() {
    assert_codes(
        hardened().with_field(Field::DisPadJtag, 0),
        &[FindingCode::PadJtagEnabled],
    );
    // Even soft count (2 bits) does not disable.
    assert_codes(
        hardened()
            .with_field(Field::DisPadJtag, 0)
            .with_field(Field::SoftDisJtag, 0b110),
        &[FindingCode::PadJtagEnabled],
    );
}

#[test]
fn efp006_usb_jtag_enabled() {
    assert_codes(
        hardened().with_field(Field::DisUsbJtag, 0),
        &[FindingCode::UsbJtagEnabled],
    );
    // DIS_USB_SERIAL_JTAG alone is not counted as disabling USB JTAG.
    assert_codes(
        hardened()
            .with_field(Field::DisUsbJtag, 0)
            .with_field(Field::DisUsbSerialJtag, 1),
        &[FindingCode::UsbJtagEnabled],
    );
}

#[test]
fn efp007_soft_disable_incomplete() {
    // Pad JTAG relies on one soft-disable bit: incomplete.
    assert_codes(
        hardened()
            .with_field(Field::DisPadJtag, 0)
            .with_field(Field::SoftDisJtag, 0b001),
        &[FindingCode::JtagSoftDisableIncomplete],
    );
    // Three bits but no HMAC JTAG key: still incomplete.
    assert_codes(
        hardened()
            .with_field(Field::DisPadJtag, 0)
            .with_field(Field::SoftDisJtag, 0b111),
        &[FindingCode::JtagSoftDisableIncomplete],
    );
    // Off: three bits plus a properly protected HMAC_DOWN_JTAG key in KEY2.
    let mut b = hardened()
        .with_field(Field::DisPadJtag, 0)
        .with_field(Field::SoftDisJtag, 0b111)
        .with_field(Field::KeyPurpose2, 6);
    b = set_rd_dis(b, 2, true);
    b = set_wr_dis(b, WrDisBit::BlockKey2, true);
    b = set_wr_dis(b, WrDisBit::KeyPurpose2, true);
    assert_codes(b, &[]);
    // Off: soft bits set but both sources hard-disabled -> nothing relies on it.
    assert_codes(hardened().with_field(Field::SoftDisJtag, 0b001), &[]);
}

#[test]
fn efp008_download_mode_unrestricted() {
    assert_codes(
        hardened().with_field(Field::EnableSecurityDownload, 0),
        &[FindingCode::DownloadModeUnrestricted],
    );
    // Off: download mode disabled outright.
    assert_codes(
        hardened()
            .with_field(Field::EnableSecurityDownload, 0)
            .with_field(Field::DisDownloadMode, 1),
        &[],
    );
}

#[test]
fn efp009_secret_key_not_read_protected() {
    let f = findings_of(set_rd_dis(hardened(), 0, false));
    assert_eq!(codes(&f), [FindingCode::SecretKeyNotReadProtected]);
    assert!(f.contains_exact(FindingCode::SecretKeyNotReadProtected, Subject::KeyBlock(0)));
    // HMAC purposes are secrets too.
    for purpose in 5..=8u32 {
        let mut b = hardened().with_field(Field::KeyPurpose3, purpose);
        b = set_wr_dis(b, WrDisBit::BlockKey3, true);
        b = set_wr_dis(b, WrDisBit::KeyPurpose3, true);
        let f = findings_of(b);
        assert_eq!(codes(&f), [FindingCode::SecretKeyNotReadProtected], "{purpose}");
        assert!(f.contains_exact(FindingCode::SecretKeyNotReadProtected, Subject::KeyBlock(3)));
    }
}

#[test]
fn efp010_key_not_write_protected() {
    let f = findings_of(set_wr_dis(hardened(), WrDisBit::BlockKey0, false));
    assert_eq!(codes(&f), [FindingCode::KeyNotWriteProtected]);
    assert!(f.contains_exact(FindingCode::KeyNotWriteProtected, Subject::KeyBlock(0)));
    // Active digest block.
    let f = findings_of(set_wr_dis(hardened(), WrDisBit::BlockKey1, false));
    assert_eq!(codes(&f), [FindingCode::KeyNotWriteProtected]);
    assert!(f.contains_exact(FindingCode::KeyNotWriteProtected, Subject::KeyBlock(1)));
    // Off: USER blocks are not checked.
    assert_codes(set_wr_dis(hardened(), WrDisBit::BlockKey4, false), &[]);
}

#[test]
fn efp011_key_purpose_not_write_protected() {
    let f = findings_of(set_wr_dis(hardened(), WrDisBit::KeyPurpose0, false));
    assert_eq!(codes(&f), [FindingCode::KeyPurposeNotWriteProtected]);
    assert!(f.contains_exact(FindingCode::KeyPurposeNotWriteProtected, Subject::KeyBlock(0)));
    let f = findings_of(set_wr_dis(hardened(), WrDisBit::KeyPurpose1, false));
    assert!(f.contains_exact(FindingCode::KeyPurposeNotWriteProtected, Subject::KeyBlock(1)));
    assert_eq!(f.len(), 1);
}

#[test]
fn efp012_rd_dis_not_write_protected() {
    assert_codes(
        set_wr_dis(hardened(), WrDisBit::RdDis, false),
        &[FindingCode::ReadProtectionNotWriteProtected],
    );
    // Off when secure boot is disabled.
    assert_codes(
        set_wr_dis(hardened(), WrDisBit::RdDis, false).with_field(Field::SecureBootEn, 0),
        &[FindingCode::SecureBootDisabled],
    );
}

#[test]
fn efp013_disable_flags_not_write_protected() {
    assert_codes(
        set_wr_dis(hardened(), WrDisBit::DisableFlagsGroup, false),
        &[FindingCode::DisableFlagsNotWriteProtected],
    );
    // Off when flash encryption is disabled.
    assert_codes(
        set_wr_dis(hardened(), WrDisBit::DisableFlagsGroup, false)
            .with_field(Field::SpiBootCryptCnt, 0),
        &[FindingCode::FlashEncryptionDisabled],
    );
}

#[test]
fn efp014_download_cache_not_disabled() {
    // On ESP32-S3 both download-cache bits are also release-mode
    // preconditions (ESP-IDF `esp_get_flash_encryption_mode`), so clearing
    // either one demotes the hardened baseline to development mode (EFP-002).
    assert_codes(
        hardened().with_field(Field::DisDownloadDcache, 0),
        &[
            FindingCode::FlashEncryptionDevelopmentMode,
            FindingCode::DownloadCacheNotDisabled,
        ],
    );
    assert_codes(
        hardened().with_field(Field::DisDownloadIcache, 0),
        &[
            FindingCode::FlashEncryptionDevelopmentMode,
            FindingCode::DownloadCacheNotDisabled,
        ],
    );
    assert_codes(
        hardened()
            .with_field(Field::DisDownloadIcache, 0)
            .with_field(Field::SpiBootCryptCnt, 0),
        &[FindingCode::FlashEncryptionDisabled],
    );
}

#[test]
fn efp015_direct_boot_not_disabled() {
    assert_codes(
        hardened().with_field(Field::DisDirectBoot, 0),
        &[FindingCode::DirectBootNotDisabled],
    );
    // Still reported with only secure boot on.
    assert_codes(
        hardened()
            .with_field(Field::DisDirectBoot, 0)
            .with_field(Field::SpiBootCryptCnt, 0),
        &[
            FindingCode::FlashEncryptionDisabled,
            FindingCode::DirectBootNotDisabled,
        ],
    );
    // Off when both features are off.
    assert_codes(
        hardened()
            .with_field(Field::DisDirectBoot, 0)
            .with_field(Field::SpiBootCryptCnt, 0)
            .with_field(Field::SecureBootEn, 0),
        &[
            FindingCode::FlashEncryptionDisabled,
            FindingCode::SecureBootDisabled,
        ],
    );
}

#[test]
fn efp016_unused_digest_slot_not_revoked() {
    let f = findings_of(hardened().with_field(Field::SecureBootKeyRevoke2, 0));
    assert_eq!(codes(&f), [FindingCode::UnusedDigestSlotNotRevoked]);
    assert!(f.contains_exact(FindingCode::UnusedDigestSlotNotRevoked, Subject::DigestSlot(2)));
    assert_codes(
        hardened()
            .with_field(Field::SecureBootKeyRevoke2, 0)
            .with_field(Field::SecureBootEn, 0),
        &[FindingCode::SecureBootDisabled],
    );
}

#[test]
fn efp017_digest_block_read_protected() {
    let f = findings_of(set_rd_dis(hardened(), 1, true));
    assert_eq!(codes(&f), [FindingCode::SecureBootDigestReadProtected]);
    assert!(f.contains_exact(FindingCode::SecureBootDigestReadProtected, Subject::KeyBlock(1)));
    // Off when the slot is revoked (ESP-IDF skips revoked slots).
    assert_codes(
        set_rd_dis(hardened(), 1, true).with_field(Field::SecureBootKeyRevoke0, 1),
        &[FindingCode::SecureBootNoActiveDigest],
    );
}

#[test]
fn efp018_xts_key_in_block_key5() {
    // Move the XTS-AES-128 key from KEY0 to KEY5, fully protected.
    let mut b = hardened()
        .with_field(Field::KeyPurpose0, 0)
        .with_field(Field::KeyPurpose5, 4);
    b = set_rd_dis(b, 5, true);
    b = set_wr_dis(b, WrDisBit::BlockKey5, true);
    b = set_wr_dis(b, WrDisBit::KeyPurpose5, true);
    let f = findings_of(b);
    assert_eq!(codes(&f), [FindingCode::XtsKeyInBlockKey5]);
    assert!(f.contains_exact(FindingCode::XtsKeyInBlockKey5, Subject::KeyBlock(5)));
    // Off: non-XTS secret (HMAC_UP) in KEY5.
    let b = b.with_field(Field::KeyPurpose5, 8);
    assert_codes(b, &[]);
}

#[test]
fn efp019_xts_config_inconsistent() {
    // XTS_AES_256_KEY_1 added in KEY2 next to the existing XTS_AES_128_KEY.
    let mut b = hardened().with_field(Field::KeyPurpose2, 2);
    b = set_rd_dis(b, 2, true);
    b = set_wr_dis(b, WrDisBit::BlockKey2, true);
    b = set_wr_dis(b, WrDisBit::KeyPurpose2, true);
    assert_codes(b, &[FindingCode::XtsKeyConfigInconsistent]);
    // Replacing the 128-bit key by the second half makes a valid 512-bit pair.
    let mut b = b.with_field(Field::KeyPurpose0, 3);
    b = set_rd_dis(b, 0, true);
    assert_codes(b, &[]);
}

#[test]
fn efp020_unrecognized_purpose() {
    for raw in [1u32, 12, 13, 14, 15] {
        let f = findings_of(hardened().with_field(Field::KeyPurpose3, raw));
        assert_eq!(codes(&f), [FindingCode::UnrecognizedKeyPurpose], "{raw}");
        assert!(f.contains_exact(FindingCode::UnrecognizedKeyPurpose, Subject::KeyBlock(3)));
    }
}

#[test]
fn efp021_aggressive_revoke_off() {
    assert_codes(
        hardened().with_field(Field::SecureBootAggressiveRevoke, 0),
        &[FindingCode::AggressiveRevokeDisabled],
    );
    assert_codes(
        hardened()
            .with_field(Field::SecureBootAggressiveRevoke, 0)
            .with_field(Field::SecureBootEn, 0),
        &[FindingCode::SecureBootDisabled],
    );
}

#[test]
fn every_code_is_reachable() {
    // Union of the "on" cases above covers all 21 codes; this guards against
    // a code being added without a test.
    let blocks = [
        Block0::ZERO,
        Block0::from_words(common::DEVELOPMENT),
        hardened().with_field(Field::SecureBootKeyRevoke0, 1),
        hardened().with_field(Field::DisPadJtag, 0).with_field(Field::SoftDisJtag, 1),
        set_rd_dis(hardened(), 0, false),
        set_wr_dis(hardened(), WrDisBit::BlockKey0, false),
        set_wr_dis(hardened(), WrDisBit::KeyPurpose0, false),
        set_wr_dis(hardened(), WrDisBit::RdDis, false),
        hardened().with_field(Field::DisDownloadDcache, 0),
        hardened().with_field(Field::DisDirectBoot, 0),
        hardened().with_field(Field::SecureBootKeyRevoke2, 0),
        set_rd_dis(hardened(), 1, true),
        hardened().with_field(Field::KeyPurpose5, 2),
        hardened().with_field(Field::KeyPurpose3, 14),
        hardened().with_field(Field::SecureBootAggressiveRevoke, 0),
    ];
    for code in FindingCode::ALL {
        let hit = blocks.iter().any(|b| findings_of(*b).contains(code));
        assert!(hit, "{code} not reachable from the sample set");
    }
}
