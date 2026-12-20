//! Typed security posture derived from BLOCK0.

use crate::block0::Block0;
use crate::chip::Chip;
use crate::error::Error;
use crate::finding::Findings;
use crate::purpose::KeyPurpose;
use crate::report::Report;
use crate::table::{Field, WrDisBit, DIGEST_SLOTS, FIRST_KEY_EFUSE_BLOCK, KEY_BLOCKS};

/// Flash encryption state.
///
/// Source: ESP-IDF v6.1.1 ESP32-S3 Flash Encryption guide, sections
/// "Relevant eFuses" (enabled iff an odd number of `SPI_BOOT_CRYPT_CNT` bits
/// is set) and "Flash Encryption Process" (release mode additionally sets
/// `DIS_DOWNLOAD_MANUAL_ENCRYPT` and write-protects `SPI_BOOT_CRYPT_CNT`);
/// `esp_get_flash_encryption_mode` in
/// `components/bootloader_support/src/flash_encrypt.c`: the counter counts as
/// locked when write-protected or at its maximum (`0b111`), and on ESP32-S3
/// (`SOC_EFUSE_DIS_DOWNLOAD_ICACHE` / `SOC_EFUSE_DIS_DOWNLOAD_DCACHE` = 1)
/// release mode also requires `DIS_DOWNLOAD_ICACHE` and `DIS_DOWNLOAD_DCACHE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlashEncryption {
    /// Even number of `SPI_BOOT_CRYPT_CNT` bits set.
    Disabled,
    /// Enabled, but the counter is neither write-protected nor at its
    /// maximum, or any of `DIS_DOWNLOAD_MANUAL_ENCRYPT`,
    /// `DIS_DOWNLOAD_ICACHE`, `DIS_DOWNLOAD_DCACHE` is clear.
    Development,
    /// Enabled, the counter locked (write-protected or `0b111`) and
    /// `DIS_DOWNLOAD_MANUAL_ENCRYPT`, `DIS_DOWNLOAD_ICACHE` and
    /// `DIS_DOWNLOAD_DCACHE` all set.
    Release,
}

/// State of one JTAG signal source.
///
/// Source: ESP32-S3 TRM v1.8 Table 8.5-1 (JTAG signal source control) and
/// §21.2.2 (an odd number of `SOFT_DIS_JTAG` bits disables JTAG until it is
/// re-enabled through the HMAC peripheral).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JtagState {
    /// Not disabled by eFuse.
    Enabled,
    /// Disabled by an odd `SOFT_DIS_JTAG` count only; HMAC re-enable possible.
    SoftDisabled,
    /// Permanently disabled by its hard-disable eFuse.
    HardDisabled,
}

/// ROM download (Joint Download Boot) mode state.
///
/// Source: ESP32-S3 TRM v1.8 Chapter 8 (`EFUSE_DIS_DOWNLOAD_MODE` disables all
/// download modes; `EFUSE_ENABLE_SECURITY_DOWNLOAD` restricts them and is
/// ignored when download mode is disabled); ESP-IDF Security Overview,
/// "UART Download Mode".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DownloadMode {
    /// Download mode available with the full command set.
    Enabled,
    /// Secure download mode: restricted command set.
    Secure,
    /// All download modes disabled.
    Disabled,
}

/// Protection and purpose of one key block (`BLOCK_KEYn`, eFuse BLOCK4+n).
///
/// The key material itself is never an input of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyBlock {
    index: u8,
    purpose: KeyPurpose,
    read_protected: bool,
    write_protected: bool,
    purpose_write_protected: bool,
}

impl KeyBlock {
    const PLACEHOLDER: Self = Self {
        index: 0,
        purpose: KeyPurpose::User,
        read_protected: false,
        write_protected: false,
        purpose_write_protected: false,
    };

    /// Key index `n` (0..=5).
    #[must_use]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// eFuse block number (`4 + n`).
    #[must_use]
    pub const fn efuse_block(&self) -> u8 {
        FIRST_KEY_EFUSE_BLOCK + self.index
    }

    /// Decoded `KEY_PURPOSE_n`.
    #[must_use]
    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    /// `RD_DIS` bit `n` is set.
    #[must_use]
    pub const fn is_read_protected(&self) -> bool {
        self.read_protected
    }

    /// `WR_DIS` bit `23 + n` (`BLOCK_KEYn`) is set.
    #[must_use]
    pub const fn is_write_protected(&self) -> bool {
        self.write_protected
    }

    /// `WR_DIS` bit `8 + n` (`KEY_PURPOSE_n`) is set.
    #[must_use]
    pub const fn is_purpose_write_protected(&self) -> bool {
        self.purpose_write_protected
    }
}

/// Security posture of an ESP32-S3 decoded from supplied BLOCK0 words.
///
/// Built by [`decode`] / [`decode_le_bytes`]. All accessors are computed from
/// the stored words, so they are always mutually consistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Posture {
    chip: Chip,
    block0: Block0,
}

/// Decodes the security posture of `chip` from BLOCK0.
///
/// Total for [`Chip::Esp32S3`]: every word combination decodes.
///
/// # Errors
///
/// [`Error::UnsupportedChip`] for any chip other than ESP32-S3.
pub fn decode(chip: Chip, block0: &Block0) -> Result<Posture, Error> {
    if chip.is_supported() {
        Ok(Posture {
            chip,
            block0: *block0,
        })
    } else {
        Err(Error::UnsupportedChip(chip))
    }
}

/// Decodes the 24-byte little-endian byte form (see [`Block0`]).
///
/// # Errors
///
/// [`Error::UnsupportedChip`] first (for a non-S3 chip), otherwise
/// [`Error::InvalidLength`] when `bytes.len() != 24`.
pub fn decode_le_bytes(chip: Chip, bytes: &[u8]) -> Result<Posture, Error> {
    if !chip.is_supported() {
        return Err(Error::UnsupportedChip(chip));
    }
    let block0 = Block0::from_le_bytes(bytes)?;
    decode(chip, &block0)
}

impl Posture {
    /// The chip the words were decoded for.
    #[must_use]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    /// The input words.
    #[must_use]
    pub const fn block0(&self) -> &Block0 {
        &self.block0
    }

    /// Raw value of a decoded field.
    #[must_use]
    pub fn field(&self, field: Field) -> u32 {
        self.block0.get(field)
    }

    fn flag(&self, field: Field) -> bool {
        self.block0.flag(field)
    }

    // ----- protection bits -------------------------------------------------

    /// Raw 32-bit `WR_DIS`.
    #[must_use]
    pub fn wr_dis(&self) -> u32 {
        self.field(Field::WrDis)
    }

    /// Raw 7-bit `RD_DIS`.
    #[must_use]
    pub fn rd_dis(&self) -> u8 {
        // Width 7: the value always fits.
        (self.field(Field::RdDis) & 0x7F) as u8
    }

    /// Whether the given `WR_DIS` bit is set.
    #[must_use]
    pub fn is_write_protected(&self, bit: WrDisBit) -> bool {
        // bit() <= 31 for every variant.
        (self.wr_dis() >> (u32::from(bit.bit()) & 31)) & 1 == 1
    }

    // ----- flash encryption -----------------------------------------------

    /// Raw 3-bit `SPI_BOOT_CRYPT_CNT`.
    #[must_use]
    pub fn spi_boot_crypt_cnt(&self) -> u8 {
        (self.field(Field::SpiBootCryptCnt) & 0b111) as u8
    }

    /// Flash encryption enabled: odd number of `SPI_BOOT_CRYPT_CNT` bits set.
    #[must_use]
    pub fn flash_encryption_enabled(&self) -> bool {
        self.spi_boot_crypt_cnt().count_ones() % 2 == 1
    }

    /// Flash encryption mode (see [`FlashEncryption`] for the exact rule).
    #[must_use]
    pub fn flash_encryption(&self) -> FlashEncryption {
        if !self.flash_encryption_enabled() {
            return FlashEncryption::Disabled;
        }
        let counter_locked = self.spi_boot_crypt_cnt() == 0b111
            || self.is_write_protected(WrDisBit::SpiBootCryptCnt);
        let download_restricted = self.download_manual_encrypt_disabled()
            && self.download_icache_disabled()
            && self.download_dcache_disabled();
        if download_restricted && counter_locked {
            FlashEncryption::Release
        } else {
            FlashEncryption::Development
        }
    }

    /// `DIS_DOWNLOAD_MANUAL_ENCRYPT`.
    #[must_use]
    pub fn download_manual_encrypt_disabled(&self) -> bool {
        self.flag(Field::DisDownloadManualEncrypt)
    }

    /// `DIS_DOWNLOAD_ICACHE`.
    #[must_use]
    pub fn download_icache_disabled(&self) -> bool {
        self.flag(Field::DisDownloadIcache)
    }

    /// `DIS_DOWNLOAD_DCACHE`.
    #[must_use]
    pub fn download_dcache_disabled(&self) -> bool {
        self.flag(Field::DisDownloadDcache)
    }

    // ----- secure boot -----------------------------------------------------

    /// `SECURE_BOOT_EN`.
    #[must_use]
    pub fn secure_boot_enabled(&self) -> bool {
        self.flag(Field::SecureBootEn)
    }

    /// `SECURE_BOOT_AGGRESSIVE_REVOKE`.
    #[must_use]
    pub fn aggressive_revoke(&self) -> bool {
        self.flag(Field::SecureBootAggressiveRevoke)
    }

    /// `SECURE_BOOT_KEY_REVOKEs` for slot 0..=2; `None` for other slots.
    #[must_use]
    pub fn digest_slot_revoked(&self, slot: u8) -> Option<bool> {
        Field::secure_boot_key_revoke(slot).map(|field| self.flag(field))
    }

    /// First key block whose purpose is `SECURE_BOOT_DIGESTs`
    /// (same rule as ESP-IDF `esp_efuse_find_purpose`), or `None`.
    #[must_use]
    pub fn digest_slot_key(&self, slot: u8) -> Option<KeyBlock> {
        self.keys()
            .into_iter()
            .find(|key| key.purpose().secure_boot_digest_slot() == Some(slot))
    }

    /// Slot `s` has a digest key block and is not revoked.
    #[must_use]
    pub fn digest_slot_active(&self, slot: u8) -> bool {
        self.digest_slot_key(slot).is_some() && self.digest_slot_revoked(slot) == Some(false)
    }

    /// Number of active digest slots (0..=3).
    #[must_use]
    pub fn active_digest_count(&self) -> u8 {
        let mut count = 0u8;
        for slot in 0..DIGEST_SLOTS {
            if self.digest_slot_active(slot) {
                count += 1;
            }
        }
        count
    }

    // ----- JTAG ------------------------------------------------------------

    /// Raw 3-bit `SOFT_DIS_JTAG`.
    #[must_use]
    pub fn soft_dis_jtag(&self) -> u8 {
        (self.field(Field::SoftDisJtag) & 0b111) as u8
    }

    /// Number of `SOFT_DIS_JTAG` bits set (0..=3).
    #[must_use]
    pub fn soft_dis_jtag_bits(&self) -> u8 {
        // At most 3 bits: the cast is lossless.
        self.soft_dis_jtag().count_ones() as u8
    }

    /// JTAG soft-disabled (odd `SOFT_DIS_JTAG` count).
    #[must_use]
    pub fn jtag_soft_disabled(&self) -> bool {
        self.soft_dis_jtag_bits() % 2 == 1
    }

    /// ESP-IDF's notion of a *complete* soft disable: all three
    /// `SOFT_DIS_JTAG` bits set and a key block with purpose
    /// `HMAC_DOWN_JTAG` or `HMAC_DOWN_ALL` present
    /// (`esp_flash_encryption_cfg_verify_release_mode` /
    /// `esp_secure_boot_cfg_verify_release_mode`, ESP-IDF v6.1.1).
    #[must_use]
    pub fn jtag_soft_disable_complete(&self) -> bool {
        self.soft_dis_jtag_bits() == 3
            && self.keys().iter().any(|key| {
                matches!(
                    key.purpose(),
                    KeyPurpose::HmacDownJtag | KeyPurpose::HmacDownAll
                )
            })
    }

    /// `DIS_PAD_JTAG` (alias `HARD_DIS_JTAG`).
    #[must_use]
    pub fn pad_jtag_hard_disabled(&self) -> bool {
        self.flag(Field::DisPadJtag)
    }

    /// `DIS_USB_JTAG`.
    #[must_use]
    pub fn usb_jtag_hard_disabled(&self) -> bool {
        self.flag(Field::DisUsbJtag)
    }

    /// `DIS_USB_SERIAL_JTAG` (whole USB Serial/JTAG peripheral). Reported only;
    /// not counted as disabling USB JTAG (see crate docs).
    #[must_use]
    pub fn usb_serial_jtag_disabled(&self) -> bool {
        self.flag(Field::DisUsbSerialJtag)
    }

    /// `STRAP_JTAG_SEL`.
    #[must_use]
    pub fn strap_jtag_sel(&self) -> bool {
        self.flag(Field::StrapJtagSel)
    }

    fn jtag_state(&self, hard_disabled: bool) -> JtagState {
        if hard_disabled {
            JtagState::HardDisabled
        } else if self.jtag_soft_disabled() {
            JtagState::SoftDisabled
        } else {
            JtagState::Enabled
        }
    }

    /// Pad JTAG (MTDI/MTCK/MTMS/MTDO) state.
    #[must_use]
    pub fn pad_jtag(&self) -> JtagState {
        self.jtag_state(self.pad_jtag_hard_disabled())
    }

    /// USB Serial/JTAG controller JTAG state.
    ///
    /// Assumption (documented in the specification): the soft disable covers
    /// both sources, as ESP-IDF's release checks skip both hard-disable checks
    /// when the soft disable is complete.
    #[must_use]
    pub fn usb_jtag(&self) -> JtagState {
        self.jtag_state(self.usb_jtag_hard_disabled())
    }

    // ----- download modes --------------------------------------------------

    /// `DIS_DOWNLOAD_MODE`.
    #[must_use]
    pub fn download_mode_disabled(&self) -> bool {
        self.flag(Field::DisDownloadMode)
    }

    /// `ENABLE_SECURITY_DOWNLOAD`.
    #[must_use]
    pub fn security_download_enabled(&self) -> bool {
        self.flag(Field::EnableSecurityDownload)
    }

    /// ROM download mode state.
    #[must_use]
    pub fn download_mode(&self) -> DownloadMode {
        if self.download_mode_disabled() {
            DownloadMode::Disabled
        } else if self.security_download_enabled() {
            DownloadMode::Secure
        } else {
            DownloadMode::Enabled
        }
    }

    /// `DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE`.
    #[must_use]
    pub fn usb_serial_jtag_download_disabled(&self) -> bool {
        self.flag(Field::DisUsbSerialJtagDownloadMode)
    }

    /// `DIS_USB_OTG_DOWNLOAD_MODE`.
    #[must_use]
    pub fn usb_otg_download_disabled(&self) -> bool {
        self.flag(Field::DisUsbOtgDownloadMode)
    }

    /// `DIS_FORCE_DOWNLOAD`.
    #[must_use]
    pub fn force_download_disabled(&self) -> bool {
        self.flag(Field::DisForceDownload)
    }

    /// `DIS_DIRECT_BOOT` (alias `DIS_LEGACY_SPI_BOOT`).
    #[must_use]
    pub fn direct_boot_disabled(&self) -> bool {
        self.flag(Field::DisDirectBoot)
    }

    // ----- anti-rollback ---------------------------------------------------

    /// Raw 16-bit `SECURE_VERSION`.
    #[must_use]
    pub fn secure_version_raw(&self) -> u16 {
        (self.field(Field::SecureVersion) & 0xFFFF) as u16
    }

    /// Secure version as ESP-IDF counts it: number of bits set
    /// (`esp_efuse_read_secure_version`). ESP-IDF may be configured to use
    /// fewer than 16 bits; this counts all 16.
    #[must_use]
    pub fn secure_version(&self) -> u8 {
        // At most 16 bits: the cast is lossless.
        self.secure_version_raw().count_ones() as u8
    }

    // ----- key blocks ------------------------------------------------------

    /// Key block `index` (0..=5), or `None` for other indices.
    #[must_use]
    pub fn key(&self, index: u8) -> Option<KeyBlock> {
        let purpose_field = Field::key_purpose(index)?;
        let key_wp = WrDisBit::block_key(index)?;
        let purpose_wp = WrDisBit::key_purpose(index)?;
        // Width 4: the value always fits in u8.
        let raw = (self.field(purpose_field) & 0xF) as u8;
        Some(KeyBlock {
            index,
            purpose: KeyPurpose::from_raw(raw),
            read_protected: (u32::from(self.rd_dis()) >> index) & 1 == 1,
            write_protected: self.is_write_protected(key_wp),
            purpose_write_protected: self.is_write_protected(purpose_wp),
        })
    }

    /// All six key blocks in index order.
    #[must_use]
    pub fn keys(&self) -> [KeyBlock; KEY_BLOCKS] {
        let mut out = [KeyBlock::PLACEHOLDER; KEY_BLOCKS];
        for (index, slot) in (0u8..).zip(out.iter_mut()) {
            if let Some(key) = self.key(index) {
                *slot = key;
            }
        }
        out
    }

    // ----- outputs ---------------------------------------------------------

    /// Evaluates the findings (same as [`assess`](fn@crate::assess)).
    #[must_use]
    pub fn findings(&self) -> Findings {
        crate::assess::assess(self)
    }

    /// Posture plus findings, for `Display`.
    #[must_use]
    pub fn report(&self) -> Report<'_> {
        Report::new(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn posture(block0: Block0) -> Posture {
        decode(Chip::Esp32S3, &block0).unwrap()
    }

    fn with(field: Field, value: u32) -> Posture {
        posture(Block0::ZERO.with_field(field, value))
    }

    #[test]
    fn unsupported_chips_are_rejected() {
        assert_eq!(
            decode(Chip::Esp32, &Block0::ZERO),
            Err(Error::UnsupportedChip(Chip::Esp32))
        );
        assert_eq!(
            decode_le_bytes(Chip::Esp32C3, &[0u8; 3]),
            Err(Error::UnsupportedChip(Chip::Esp32C3))
        );
        assert_eq!(
            decode_le_bytes(Chip::Esp32S3, &[0u8; 3]),
            Err(Error::InvalidLength {
                expected: 24,
                actual: 3
            })
        );
        assert!(decode_le_bytes(Chip::Esp32S3, &[0u8; 24]).is_ok());
    }

    #[test]
    fn spi_boot_crypt_cnt_parity_all_values() {
        // 0b000 -> 0 bits, 0b001/010/100 -> 1 bit, 0b011/101/110 -> 2 bits, 0b111 -> 3 bits.
        let expected = [false, true, true, false, true, false, false, true];
        for (value, enabled) in (0u32..8).zip(expected) {
            let p = with(Field::SpiBootCryptCnt, value);
            assert_eq!(p.spi_boot_crypt_cnt(), value as u8);
            assert_eq!(p.flash_encryption_enabled(), enabled, "cnt={value:03b}");
            assert_eq!(
                p.flash_encryption() == FlashEncryption::Disabled,
                !enabled,
                "cnt={value:03b}"
            );
        }
    }

    #[test]
    fn flash_encryption_modes() {
        let base = Block0::ZERO.with_field(Field::SpiBootCryptCnt, 0b001);
        // Enabled, nothing else: development.
        assert_eq!(posture(base).flash_encryption(), FlashEncryption::Development);
        // Download restrictions (manual encrypt, ICache, DCache) set but
        // counter not locked: development.
        let restricted = base
            .with_field(Field::DisDownloadManualEncrypt, 1)
            .with_field(Field::DisDownloadIcache, 1)
            .with_field(Field::DisDownloadDcache, 1);
        assert_eq!(
            posture(restricted).flash_encryption(),
            FlashEncryption::Development
        );
        // + WR_DIS bit 4: release.
        let b = restricted.with_field(Field::WrDis, 1 << 4);
        assert_eq!(posture(b).flash_encryption(), FlashEncryption::Release);
        // Any one of the three download restrictions missing: development
        // (ESP-IDF `esp_get_flash_encryption_mode` on ESP32-S3).
        for field in [
            Field::DisDownloadManualEncrypt,
            Field::DisDownloadIcache,
            Field::DisDownloadDcache,
        ] {
            assert_eq!(
                posture(b.with_field(field, 0)).flash_encryption(),
                FlashEncryption::Development,
                "{field}"
            );
        }
        // Counter write-protected but downloads unrestricted: development.
        let b = base.with_field(Field::WrDis, 1 << 4);
        assert_eq!(posture(b).flash_encryption(), FlashEncryption::Development);
        // Counter at maximum 0b111 replaces the write protection.
        let b = restricted.with_field(Field::SpiBootCryptCnt, 0b111);
        assert_eq!(posture(b).flash_encryption(), FlashEncryption::Release);
        // 0b011 (two bits) is disabled whatever else is set.
        let b = restricted
            .with_field(Field::SpiBootCryptCnt, 0b011)
            .with_field(Field::WrDis, 1 << 4);
        assert_eq!(posture(b).flash_encryption(), FlashEncryption::Disabled);
    }

    #[test]
    fn jtag_state_table() {
        // (DIS_PAD_JTAG, DIS_USB_JTAG, SOFT_DIS_JTAG) -> (pad, usb)
        use JtagState::{Enabled as E, HardDisabled as H, SoftDisabled as S};
        let cases = [
            (0, 0, 0b000, E, E),
            (1, 0, 0b000, H, E),
            (0, 1, 0b000, E, H),
            (1, 1, 0b000, H, H),
            (0, 0, 0b001, S, S),
            (0, 0, 0b011, E, E),
            (0, 0, 0b111, S, S),
            (1, 0, 0b100, H, S),
            (0, 1, 0b010, S, H),
            (1, 1, 0b111, H, H),
        ];
        for (pad, usb, soft, want_pad, want_usb) in cases {
            let p = posture(
                Block0::ZERO
                    .with_field(Field::DisPadJtag, pad)
                    .with_field(Field::DisUsbJtag, usb)
                    .with_field(Field::SoftDisJtag, soft),
            );
            assert_eq!(p.pad_jtag(), want_pad, "{pad} {usb} {soft:03b}");
            assert_eq!(p.usb_jtag(), want_usb, "{pad} {usb} {soft:03b}");
        }
    }

    #[test]
    fn soft_disable_completeness() {
        let three = Block0::ZERO.with_field(Field::SoftDisJtag, 0b111);
        assert!(!posture(three).jtag_soft_disable_complete());
        for purpose in [5u32, 6] {
            let b = three.with_field(Field::KeyPurpose3, purpose);
            assert!(posture(b).jtag_soft_disable_complete(), "purpose {purpose}");
        }
        // HMAC_UP (8) or DS (7) do not count.
        for purpose in [7u32, 8] {
            let b = three.with_field(Field::KeyPurpose3, purpose);
            assert!(!posture(b).jtag_soft_disable_complete(), "purpose {purpose}");
        }
        let one = Block0::ZERO
            .with_field(Field::SoftDisJtag, 0b001)
            .with_field(Field::KeyPurpose0, 6);
        assert!(!posture(one).jtag_soft_disable_complete());
    }

    #[test]
    fn download_mode_precedence() {
        let cases = [
            (0, 0, DownloadMode::Enabled),
            (0, 1, DownloadMode::Secure),
            (1, 0, DownloadMode::Disabled),
            (1, 1, DownloadMode::Disabled),
        ];
        for (dis, sec, want) in cases {
            let p = posture(
                Block0::ZERO
                    .with_field(Field::DisDownloadMode, dis)
                    .with_field(Field::EnableSecurityDownload, sec),
            );
            assert_eq!(p.download_mode(), want);
        }
    }

    #[test]
    fn key_blocks_map_purpose_and_protection_bits() {
        // KEY3: purpose 2, RD_DIS bit 3, WR_DIS bits 26 (BLOCK_KEY3) and 11 (KEY_PURPOSE_3).
        let p = posture(
            Block0::ZERO
                .with_field(Field::KeyPurpose3, 2)
                .with_field(Field::RdDis, 1 << 3)
                .with_field(Field::WrDis, (1 << 26) | (1 << 11)),
        );
        let keys = p.keys();
        for key in keys {
            let is3 = key.index() == 3;
            assert_eq!(key.efuse_block(), 4 + key.index());
            assert_eq!(key.is_read_protected(), is3);
            assert_eq!(key.is_write_protected(), is3);
            assert_eq!(key.is_purpose_write_protected(), is3);
            let want = if is3 {
                KeyPurpose::XtsAes256Key1
            } else {
                KeyPurpose::User
            };
            assert_eq!(key.purpose(), want);
        }
        assert_eq!(p.key(6), None);
        assert_eq!(p.key(3), Some(keys[3]));
        // RD_DIS bit 6 (BLOCK10) does not mark any key block.
        let p = with(Field::RdDis, 1 << 6);
        assert!(p.keys().iter().all(|k| !k.is_read_protected()));
    }

    #[test]
    fn digest_slots() {
        // KEY0 = DIGEST1, KEY4 = DIGEST1 (duplicate), KEY5 = DIGEST2; slot 2 revoked.
        let p = posture(
            Block0::ZERO
                .with_field(Field::KeyPurpose0, 10)
                .with_field(Field::KeyPurpose4, 10)
                .with_field(Field::KeyPurpose5, 11)
                .with_field(Field::SecureBootKeyRevoke2, 1),
        );
        assert_eq!(p.digest_slot_key(0), None);
        assert_eq!(p.digest_slot_key(1).map(|k| k.index()), Some(0));
        assert_eq!(p.digest_slot_key(2).map(|k| k.index()), Some(5));
        assert!(!p.digest_slot_active(0));
        assert!(p.digest_slot_active(1));
        assert!(!p.digest_slot_active(2));
        assert_eq!(p.active_digest_count(), 1);
        assert_eq!(p.digest_slot_revoked(2), Some(true));
        assert_eq!(p.digest_slot_revoked(3), None);
        assert!(!p.digest_slot_active(3));
    }

    #[test]
    fn secure_version_is_popcount() {
        assert_eq!(with(Field::SecureVersion, 0).secure_version(), 0);
        assert_eq!(with(Field::SecureVersion, 0b111).secure_version(), 3);
        assert_eq!(with(Field::SecureVersion, 0xFFFF).secure_version(), 16);
        assert_eq!(with(Field::SecureVersion, 0x8001).secure_version_raw(), 0x8001);
    }

    #[test]
    fn write_protect_bits() {
        let p = with(Field::WrDis, 1 << 31);
        assert!(p.is_write_protected(WrDisBit::SoftDisJtag));
        assert!(!p.is_write_protected(WrDisBit::RdDis));
        let p = with(Field::WrDis, 1);
        assert!(p.is_write_protected(WrDisBit::RdDis));
        assert!(!p.is_write_protected(WrDisBit::SoftDisJtag));
    }
}
