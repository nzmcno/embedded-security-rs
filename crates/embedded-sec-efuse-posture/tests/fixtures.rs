//! Hand-derived fixtures decoded through the public API.

mod common;

use common::{codes, posture, DEVELOPMENT, FACTORY_FRESH, HARDENED};
use embedded_sec_efuse_posture::{
    decode, decode_le_bytes, Block0, Chip, DownloadMode, Error, FindingCode, FlashEncryption,
    JtagState, KeyPurpose, Severity, Subject, BLOCK0_BYTES,
};

#[test]
fn factory_fresh_posture() {
    let p = posture(FACTORY_FRESH);
    assert_eq!(p.chip(), Chip::Esp32S3);
    assert_eq!(p.spi_boot_crypt_cnt(), 0);
    assert_eq!(p.flash_encryption(), FlashEncryption::Disabled);
    assert!(!p.secure_boot_enabled());
    assert_eq!(p.active_digest_count(), 0);
    assert_eq!(p.pad_jtag(), JtagState::Enabled);
    assert_eq!(p.usb_jtag(), JtagState::Enabled);
    assert_eq!(p.download_mode(), DownloadMode::Enabled);
    assert_eq!(p.secure_version(), 0);
    for key in p.keys() {
        assert_eq!(key.purpose(), KeyPurpose::User);
        assert!(!key.is_read_protected());
    }
    let f = p.findings();
    assert_eq!(
        codes(&f),
        [
            FindingCode::FlashEncryptionDisabled,
            FindingCode::SecureBootDisabled,
            FindingCode::PadJtagEnabled,
            FindingCode::UsbJtagEnabled,
            FindingCode::DownloadModeUnrestricted,
        ]
    );
    assert!(f.iter().all(|x| x.subject() == Subject::Device));
    assert_eq!(f.max_severity(), Some(Severity::High));
}

#[test]
fn hardened_posture_has_no_findings() {
    let p = posture(HARDENED);
    assert_eq!(p.spi_boot_crypt_cnt(), 0b001);
    assert_eq!(p.flash_encryption(), FlashEncryption::Release);
    assert!(p.secure_boot_enabled());
    assert!(p.aggressive_revoke());
    assert_eq!(p.active_digest_count(), 1);
    assert_eq!(p.digest_slot_key(0).map(|k| k.index()), Some(1));
    assert_eq!(p.digest_slot_revoked(0), Some(false));
    assert_eq!(p.digest_slot_revoked(1), Some(true));
    assert_eq!(p.digest_slot_revoked(2), Some(true));
    assert_eq!(p.pad_jtag(), JtagState::HardDisabled);
    assert_eq!(p.usb_jtag(), JtagState::HardDisabled);
    assert_eq!(p.soft_dis_jtag_bits(), 0);
    assert_eq!(p.download_mode(), DownloadMode::Secure);
    assert!(p.usb_serial_jtag_download_disabled());
    assert!(p.usb_otg_download_disabled());
    assert!(p.force_download_disabled());
    assert!(p.direct_boot_disabled());
    assert_eq!(p.secure_version_raw(), 0b11);
    assert_eq!(p.secure_version(), 2);

    let keys = p.keys();
    assert_eq!(keys[0].purpose(), KeyPurpose::XtsAes128Key);
    assert!(keys[0].is_read_protected());
    assert!(keys[0].is_write_protected());
    assert!(keys[0].is_purpose_write_protected());
    assert_eq!(keys[1].purpose(), KeyPurpose::SecureBootDigest0);
    assert!(!keys[1].is_read_protected());
    assert!(keys[1].is_write_protected());
    assert!(keys[1].is_purpose_write_protected());
    for key in &keys[2..] {
        assert_eq!(key.purpose(), KeyPurpose::User);
    }

    let f = p.findings();
    assert!(f.is_empty(), "unexpected findings:\n{f}");
    assert_eq!(f.max_severity(), None);
}

#[test]
fn development_fixture() {
    let p = posture(DEVELOPMENT);
    assert_eq!(p.flash_encryption(), FlashEncryption::Development);
    assert!(!p.download_manual_encrypt_disabled());
    assert_eq!(p.pad_jtag(), JtagState::HardDisabled);
    assert_eq!(p.usb_jtag(), JtagState::Enabled);
    assert_eq!(
        codes(&p.findings()),
        [
            FindingCode::FlashEncryptionDevelopmentMode,
            FindingCode::SecureBootDisabled,
            FindingCode::UsbJtagEnabled,
            FindingCode::DownloadModeUnrestricted,
            FindingCode::DisableFlagsNotWriteProtected,
        ]
    );
}

#[test]
fn byte_form_equals_word_form() {
    let block = Block0::from_words(HARDENED);
    let bytes = block.to_le_bytes();
    assert_eq!(bytes.len(), BLOCK0_BYTES);
    // Word 0 = 0x818D_8315 little-endian.
    assert_eq!(&bytes[..4], &[0x15, 0x83, 0x8D, 0x81]);
    let from_bytes = decode_le_bytes(Chip::Esp32S3, &bytes).unwrap();
    let from_words = decode(Chip::Esp32S3, &block).unwrap();
    assert_eq!(from_bytes, from_words);
    assert_eq!(from_bytes.block0().words(), HARDENED);
}

#[test]
fn length_boundaries() {
    for len in [0usize, 1, 23, 25, 32] {
        let buf = vec![0u8; len];
        assert_eq!(
            decode_le_bytes(Chip::Esp32S3, &buf),
            Err(Error::InvalidLength {
                expected: 24,
                actual: len
            })
        );
    }
    assert!(decode_le_bytes(Chip::Esp32S3, &[0u8; 24]).is_ok());
}

#[test]
fn unsupported_chips() {
    let chips = [
        Chip::Esp32,
        Chip::Esp32S2,
        Chip::Esp32C2,
        Chip::Esp32C3,
        Chip::Esp32C5,
        Chip::Esp32C6,
        Chip::Esp32H2,
        Chip::Esp32P4,
    ];
    for chip in chips {
        assert_eq!(
            decode(chip, &Block0::from_words(HARDENED)),
            Err(Error::UnsupportedChip(chip))
        );
        // Chip is checked before length.
        assert_eq!(
            decode_le_bytes(chip, &[0u8; 5]),
            Err(Error::UnsupportedChip(chip))
        );
    }
}

#[test]
fn report_display_for_hardened() {
    let p = posture(HARDENED);
    let text = p.report().to_string();
    assert!(text.contains("flash encryption: enabled, release mode (SPI_BOOT_CRYPT_CNT=0b001)"));
    assert!(text.contains(
        "secure boot: enabled, active digests 1/3, revoked [- R R], aggressive revoke on"
    ));
    assert!(text.contains("jtag: pad hard-disabled, usb hard-disabled, SOFT_DIS_JTAG bits 0"));
    assert!(text.contains(
        "download: secure download mode; usb-serial-jtag download off, usb-otg download off, forced download off"
    ));
    assert!(text.contains("secure version: 2 (raw 0x0003)"));
    assert!(text.contains("KEY0/BLOCK4 XTS_AES_128_KEY rd-prot=yes wr-prot=yes purpose-wr-prot=yes"));
    assert!(text.contains("KEY1/BLOCK5 SECURE_BOOT_DIGEST0 rd-prot=no wr-prot=yes purpose-wr-prot=yes"));
    assert!(text.ends_with("findings: 0\n"));
}
