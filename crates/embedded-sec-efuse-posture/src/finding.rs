//! Findings: severity, stable codes and a fixed-capacity list.
//!
//! Abbreviations in the source references below:
//! - *FE guide*: ESP-IDF v6.1.1 ESP32-S3 "Flash Encryption"
//!   (<https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/security/flash-encryption.html>).
//! - *SBv2 guide*: ESP-IDF v6.1.1 ESP32-S3 "Secure Boot v2"
//!   (<https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/security/secure-boot-v2.html>).
//! - *Security overview*: ESP-IDF v6.1.1 ESP32-S3 "Security Overview"
//!   (<https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/security/security.html>).
//! - *eFuse manager*: ESP-IDF v6.1.1 ESP32-S3 "eFuse Manager"
//!   (<https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/api-reference/system/efuse.html>).
//! - *FE release check* / *SB release check*: ESP-IDF v6.1.1
//!   `esp_flash_encryption_cfg_verify_release_mode`
//!   (`components/bootloader_support/src/flash_encrypt.c`) /
//!   `esp_secure_boot_cfg_verify_release_mode`
//!   (`components/bootloader_support/src/secure_boot.c`), Apache-2.0.
//! - *TRM*: ESP32-S3 Technical Reference Manual v1.8.
//!
//! Findings state the observed configuration and its risk. They contain no
//! instructions for changing eFuses and no guidance on circumventing them.

use core::fmt;

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; hardening opportunity.
    Info,
    /// Low risk.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
    /// Critical risk.
    Critical,
}

impl Severity {
    /// Upper-case label, e.g. `"HIGH"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Subject {
    /// The chip as a whole.
    Device,
    /// Key block `BLOCK_KEYn` (`n` = 0..=5, eFuse BLOCK4+n).
    KeyBlock(u8),
    /// Secure Boot v2 digest slot `s` (0..=2).
    DigestSlot(u8),
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Device => f.write_str("device"),
            Self::KeyBlock(n) => write!(f, "KEY{n}/BLOCK{}", u16::from(*n) + 4),
            Self::DigestSlot(s) => write!(f, "digest slot {s}"),
        }
    }
}

/// Stable finding identifier. The code string (`EFP-NNN`) never changes
/// meaning; new codes are appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum FindingCode {
    /// `EFP-001` (High): flash encryption is disabled (even number of
    /// `SPI_BOOT_CRYPT_CNT` bits). Flash contents are stored in plaintext.
    /// Source: FE guide, "Relevant eFuses".
    FlashEncryptionDisabled,
    /// `EFP-002` (High): flash encryption is in development mode
    /// (`DIS_DOWNLOAD_MANUAL_ENCRYPT`, `DIS_DOWNLOAD_ICACHE` or
    /// `DIS_DOWNLOAD_DCACHE` clear, or `SPI_BOOT_CRYPT_CNT` neither
    /// write-protected nor at `0b111`; ESP-IDF `esp_get_flash_encryption_mode`
    /// for ESP32-S3). The guide notes that development mode
    /// allows plaintext re-flashing that the hardware encrypts, which
    /// indirectly exposes firmware plaintext. Source: FE guide, "Flash
    /// Encryption Process", "Development Mode", "Release Mode"; FE release check.
    FlashEncryptionDevelopmentMode,
    /// `EFP-003` (High): `SECURE_BOOT_EN` is clear; unsigned bootloaders and
    /// applications run. Source: SBv2 guide, "eFuse Usage".
    SecureBootDisabled,
    /// `EFP-004` (High): Secure Boot is enabled but no digest slot is active
    /// (no `KEY_PURPOSE_n` = `SECURE_BOOT_DIGESTs` with the slot unrevoked).
    /// Source: SB release check ("No secure boot key found"); SBv2 guide,
    /// "eFuse Usage".
    SecureBootNoActiveDigest,
    /// `EFP-005` (High): pad JTAG is not disabled (`DIS_PAD_JTAG` clear and
    /// `SOFT_DIS_JTAG` count even). Source: TRM Table 8.5-1; Security
    /// overview, "JTAG".
    PadJtagEnabled,
    /// `EFP-006` (High): USB Serial/JTAG JTAG is not disabled (`DIS_USB_JTAG`
    /// clear and `SOFT_DIS_JTAG` count even). Source: TRM Table 8.5-1;
    /// Security overview, "JTAG".
    UsbJtagEnabled,
    /// `EFP-007` (Medium): a JTAG source relies on the soft disable, but the
    /// soft disable is not complete in ESP-IDF's sense (all three
    /// `SOFT_DIS_JTAG` bits set and an `HMAC_DOWN_JTAG`/`HMAC_DOWN_ALL` key
    /// present). Source: FE/SB release checks; TRM §21.2.2.
    JtagSoftDisableIncomplete,
    /// `EFP-008` (High): ROM download mode is available with the full command
    /// set (`DIS_DOWNLOAD_MODE` and `ENABLE_SECURITY_DOWNLOAD` both clear).
    /// Source: Security overview, "UART Download Mode"; FE guide, "Best
    /// Practices"; TRM Chapter 8; SB release check.
    DownloadModeUnrestricted,
    /// `EFP-009` (Critical): a key block with an XTS-AES or HMAC purpose is
    /// not read-protected (`RD_DIS` bit `n` clear), so software can read the
    /// key. Source: `esp_efuse_write_key` (read-protects these purposes); FE
    /// guide, "Flash Encryption Process"; FE release check.
    SecretKeyNotReadProtected,
    /// `EFP-010` (Medium): a security key block (XTS-AES, HMAC or active
    /// Secure Boot digest) is not write-protected (`WR_DIS` bit `23 + n`).
    /// Source: `esp_efuse_write_key`; SBv2 guide, "eFuse Usage"; FE/SB release
    /// checks.
    KeyNotWriteProtected,
    /// `EFP-011` (Medium): the purpose of a security key block is not
    /// write-protected (`WR_DIS` bit `8 + n`). Source: `esp_efuse_write_key`;
    /// FE/SB release checks.
    KeyPurposeNotWriteProtected,
    /// `EFP-012` (Medium): Secure Boot is enabled but `RD_DIS` itself is not
    /// write-protected (`WR_DIS` bit 0), so further read protection can still
    /// be programmed, including on a digest block. Source: SBv2 guide,
    /// "Restrictions After Secure Boot Is Enabled"; SB release check.
    ReadProtectionNotWriteProtected,
    /// `EFP-013` (Low): flash encryption is enabled but the `WR_DIS` bit 2
    /// group (`DIS_ICACHE`, `DIS_DOWNLOAD_*CACHE`, `DIS_PAD_JTAG`,
    /// `DIS_USB_JTAG`, `DIS_DOWNLOAD_MANUAL_ENCRYPT`, ...) is not
    /// write-protected. Source: FE release check (`WR_DIS_DIS_ICACHE`); CSV
    /// `WR_DIS.*` rows at bit 2.
    DisableFlagsNotWriteProtected,
    /// `EFP-014` (Medium): flash encryption is enabled but ICache or DCache is
    /// still enabled in download mode (`DIS_DOWNLOAD_ICACHE` /
    /// `DIS_DOWNLOAD_DCACHE`). Source: FE guide, "Flash Encryption Process"
    /// (set in both development and release mode); FE release check. On
    /// ESP32-S3 both bits are also release-mode preconditions, so this code
    /// is always accompanied by `EFP-002`.
    DownloadCacheNotDisabled,
    /// `EFP-015` (Medium): flash encryption or Secure Boot is enabled but
    /// direct boot is not disabled (`DIS_DIRECT_BOOT`). Source: FE guide,
    /// "Flash Encryption Process" (`DIS_LEGACY_SPI_BOOT`); FE/SB release checks.
    DirectBootNotDisabled,
    /// `EFP-016` (Low): Secure Boot is enabled and a digest slot is unused but
    /// not revoked (`SECURE_BOOT_KEY_REVOKEs` clear). Source: SBv2 guide,
    /// "eFuse Usage" and "Key Management".
    UnusedDigestSlotNotRevoked,
    /// `EFP-017` (Medium): an active Secure Boot digest block is
    /// read-protected; the guide requires the read-protection bit to stay
    /// clear for digest blocks (the ROM must read them). Source: SBv2 guide,
    /// "eFuse Usage".
    SecureBootDigestReadProtected,
    /// `EFP-018` (Medium): an XTS-AES purpose is set on `BLOCK_KEY5`
    /// (BLOCK9), which cannot be used for flash encryption due to a hardware
    /// erratum. Source: eFuse manager (block list); ESP-IDF `soc_caps.h`
    /// `SOC_EFUSE_BLOCK9_KEY_PURPOSE_QUIRK`.
    XtsKeyInBlockKey5,
    /// `EFP-019` (Medium): XTS-AES key purposes are inconsistent: only one
    /// half of `XTS_AES_256_KEY_1/2` is present, or `XTS_AES_128_KEY` is
    /// combined with a 256-bit half. Source: FE guide, "Relevant eFuses"
    /// (`KEY_PURPOSE_N`); `flash_encrypt.c` comment (128 and 256 are mutually
    /// exclusive).
    XtsKeyConfigInconsistent,
    /// `EFP-020` (Low): a key purpose is `RESERVED` (1) or unassigned
    /// (12..=15). Source: `esp_efuse_purpose_t`; TRM Table 5.3-2.
    UnrecognizedKeyPurpose,
    /// `EFP-021` (Info): Secure Boot is enabled without aggressive key
    /// revocation (`SECURE_BOOT_AGGRESSIVE_REVOKE`). Source: SBv2 guide,
    /// "Key Revocation", "Aggressive Approach".
    AggressiveRevokeDisabled,
}

impl FindingCode {
    /// Every code, in code order.
    pub const ALL: [Self; 21] = [
        Self::FlashEncryptionDisabled,
        Self::FlashEncryptionDevelopmentMode,
        Self::SecureBootDisabled,
        Self::SecureBootNoActiveDigest,
        Self::PadJtagEnabled,
        Self::UsbJtagEnabled,
        Self::JtagSoftDisableIncomplete,
        Self::DownloadModeUnrestricted,
        Self::SecretKeyNotReadProtected,
        Self::KeyNotWriteProtected,
        Self::KeyPurposeNotWriteProtected,
        Self::ReadProtectionNotWriteProtected,
        Self::DisableFlagsNotWriteProtected,
        Self::DownloadCacheNotDisabled,
        Self::DirectBootNotDisabled,
        Self::UnusedDigestSlotNotRevoked,
        Self::SecureBootDigestReadProtected,
        Self::XtsKeyInBlockKey5,
        Self::XtsKeyConfigInconsistent,
        Self::UnrecognizedKeyPurpose,
        Self::AggressiveRevokeDisabled,
    ];

    /// Stable code string, `EFP-001` .. `EFP-021`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::FlashEncryptionDisabled => "EFP-001",
            Self::FlashEncryptionDevelopmentMode => "EFP-002",
            Self::SecureBootDisabled => "EFP-003",
            Self::SecureBootNoActiveDigest => "EFP-004",
            Self::PadJtagEnabled => "EFP-005",
            Self::UsbJtagEnabled => "EFP-006",
            Self::JtagSoftDisableIncomplete => "EFP-007",
            Self::DownloadModeUnrestricted => "EFP-008",
            Self::SecretKeyNotReadProtected => "EFP-009",
            Self::KeyNotWriteProtected => "EFP-010",
            Self::KeyPurposeNotWriteProtected => "EFP-011",
            Self::ReadProtectionNotWriteProtected => "EFP-012",
            Self::DisableFlagsNotWriteProtected => "EFP-013",
            Self::DownloadCacheNotDisabled => "EFP-014",
            Self::DirectBootNotDisabled => "EFP-015",
            Self::UnusedDigestSlotNotRevoked => "EFP-016",
            Self::SecureBootDigestReadProtected => "EFP-017",
            Self::XtsKeyInBlockKey5 => "EFP-018",
            Self::XtsKeyConfigInconsistent => "EFP-019",
            Self::UnrecognizedKeyPurpose => "EFP-020",
            Self::AggressiveRevokeDisabled => "EFP-021",
        }
    }

    /// Fixed severity of the code.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::SecretKeyNotReadProtected => Severity::Critical,
            Self::FlashEncryptionDisabled
            | Self::FlashEncryptionDevelopmentMode
            | Self::SecureBootDisabled
            | Self::SecureBootNoActiveDigest
            | Self::PadJtagEnabled
            | Self::UsbJtagEnabled
            | Self::DownloadModeUnrestricted => Severity::High,
            Self::JtagSoftDisableIncomplete
            | Self::KeyNotWriteProtected
            | Self::KeyPurposeNotWriteProtected
            | Self::ReadProtectionNotWriteProtected
            | Self::DownloadCacheNotDisabled
            | Self::DirectBootNotDisabled
            | Self::SecureBootDigestReadProtected
            | Self::XtsKeyInBlockKey5
            | Self::XtsKeyConfigInconsistent => Severity::Medium,
            Self::DisableFlagsNotWriteProtected
            | Self::UnusedDigestSlotNotRevoked
            | Self::UnrecognizedKeyPurpose => Severity::Low,
            Self::AggressiveRevokeDisabled => Severity::Info,
        }
    }

    /// One-line description.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::FlashEncryptionDisabled => "flash encryption disabled",
            Self::FlashEncryptionDevelopmentMode => "flash encryption in development mode",
            Self::SecureBootDisabled => "secure boot disabled",
            Self::SecureBootNoActiveDigest => "secure boot enabled without an active key digest",
            Self::PadJtagEnabled => "pad JTAG not disabled",
            Self::UsbJtagEnabled => "USB JTAG not disabled",
            Self::JtagSoftDisableIncomplete => "JTAG soft disable incomplete",
            Self::DownloadModeUnrestricted => "ROM download mode unrestricted",
            Self::SecretKeyNotReadProtected => "secret key block not read-protected",
            Self::KeyNotWriteProtected => "key block not write-protected",
            Self::KeyPurposeNotWriteProtected => "key purpose not write-protected",
            Self::ReadProtectionNotWriteProtected => "RD_DIS not write-protected",
            Self::DisableFlagsNotWriteProtected => "WR_DIS bit 2 group not write-protected",
            Self::DownloadCacheNotDisabled => "cache not disabled in download mode",
            Self::DirectBootNotDisabled => "direct boot not disabled",
            Self::UnusedDigestSlotNotRevoked => "unused secure boot digest slot not revoked",
            Self::SecureBootDigestReadProtected => "secure boot digest block read-protected",
            Self::XtsKeyInBlockKey5 => "XTS-AES purpose on BLOCK_KEY5 (unsupported)",
            Self::XtsKeyConfigInconsistent => "inconsistent XTS-AES key purposes",
            Self::UnrecognizedKeyPurpose => "reserved or unknown key purpose",
            Self::AggressiveRevokeDisabled => "aggressive key revocation off",
        }
    }
}

impl fmt::Display for FindingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// One finding: a code (which fixes the severity) and its subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Finding {
    code: FindingCode,
    subject: Subject,
}

impl Finding {
    /// Creates a finding.
    #[must_use]
    pub const fn new(code: FindingCode, subject: Subject) -> Self {
        Self { code, subject }
    }

    /// The stable code.
    #[must_use]
    pub const fn code(&self) -> FindingCode {
        self.code
    }

    /// What the finding is about.
    #[must_use]
    pub const fn subject(&self) -> Subject {
        self.subject
    }

    /// Severity (fixed per code).
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.code.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} {}",
            self.severity(),
            self.code.code(),
            self.code.title()
        )?;
        match self.subject {
            Subject::Device => Ok(()),
            other => write!(f, " ({other})"),
        }
    }
}

/// Capacity of [`Findings`]. The assessment emits at most 33 findings
/// (11 device-level, 3 digest-slot, 19 key-block), so it never truncates.
pub const MAX_FINDINGS: usize = 40;

/// Fixed-capacity, ordered list of findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Findings {
    items: [Finding; MAX_FINDINGS],
    len: usize,
    dropped: usize,
}

impl Findings {
    const FILLER: Finding = Finding::new(FindingCode::AggressiveRevokeDisabled, Subject::Device);

    /// Empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [Self::FILLER; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    /// Appends a finding; counts it in [`Findings::dropped`] when full.
    pub fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = finding;
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The findings, in emission order.
    #[must_use]
    pub fn as_slice(&self) -> &[Finding] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Iterator over the findings.
    pub fn iter(&self) -> core::slice::Iter<'_, Finding> {
        self.as_slice().iter()
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// No findings stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (always 0 for [`assess`](fn@crate::assess)).
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Whether any finding has `code`.
    #[must_use]
    pub fn contains(&self, code: FindingCode) -> bool {
        self.iter().any(|f| f.code() == code)
    }

    /// Whether a finding with `code` and `subject` is present.
    #[must_use]
    pub fn contains_exact(&self, code: FindingCode, subject: Subject) -> bool {
        self.iter().any(|f| f.code() == code && f.subject() == subject)
    }

    /// Number of findings with `code`.
    #[must_use]
    pub fn count(&self, code: FindingCode) -> usize {
        self.iter().filter(|f| f.code() == code).count()
    }

    /// Highest severity present, if any.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl Default for Findings {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> IntoIterator for &'a Findings {
    type Item = &'a Finding;
    type IntoIter = core::slice::Iter<'a, Finding>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Display for Findings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "findings: {}", self.len)?;
        for finding in self {
            writeln!(f, "  {finding}")?;
        }
        if self.dropped > 0 {
            writeln!(f, "  ({} findings dropped: capacity exceeded)", self.dropped)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn codes_are_unique_sequential_and_ordered() {
        for (i, code) in FindingCode::ALL.iter().enumerate() {
            let expected = std::format!("EFP-{:03}", i + 1);
            assert_eq!(code.code(), expected);
            assert!(!code.title().is_empty());
            if i > 0 {
                assert!(FindingCode::ALL[i - 1] < *code);
            }
        }
    }

    #[test]
    fn severities_per_spec() {
        assert_eq!(
            FindingCode::SecretKeyNotReadProtected.severity(),
            Severity::Critical
        );
        assert_eq!(FindingCode::FlashEncryptionDisabled.severity(), Severity::High);
        assert_eq!(FindingCode::JtagSoftDisableIncomplete.severity(), Severity::Medium);
        assert_eq!(FindingCode::UnusedDigestSlotNotRevoked.severity(), Severity::Low);
        assert_eq!(FindingCode::AggressiveRevokeDisabled.severity(), Severity::Info);
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn push_until_full_counts_dropped() {
        let mut list = Findings::new();
        assert!(list.is_empty());
        assert_eq!(list.max_severity(), None);
        let f = Finding::new(FindingCode::PadJtagEnabled, Subject::Device);
        for _ in 0..MAX_FINDINGS {
            list.push(f);
        }
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 0);
        list.push(f);
        list.push(f);
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 2);
        assert_eq!(list.count(FindingCode::PadJtagEnabled), MAX_FINDINGS);
        assert_eq!(list.max_severity(), Some(Severity::High));
        assert!(list.to_string().contains("2 findings dropped"));
    }

    #[test]
    fn display_formats() {
        let f = Finding::new(FindingCode::SecretKeyNotReadProtected, Subject::KeyBlock(2));
        assert_eq!(
            f.to_string(),
            "[CRITICAL] EFP-009 secret key block not read-protected (KEY2/BLOCK6)"
        );
        let f = Finding::new(FindingCode::UnusedDigestSlotNotRevoked, Subject::DigestSlot(1));
        assert_eq!(
            f.to_string(),
            "[LOW] EFP-016 unused secure boot digest slot not revoked (digest slot 1)"
        );
        let f = Finding::new(FindingCode::SecureBootDisabled, Subject::Device);
        assert_eq!(f.to_string(), "[HIGH] EFP-003 secure boot disabled");
        assert_eq!(FindingCode::SecureBootDisabled.to_string(), "EFP-003");
        assert_eq!(Subject::KeyBlock(255).to_string(), "KEY255/BLOCK259");
    }

    #[test]
    fn contains_helpers() {
        let mut list = Findings::default();
        list.push(Finding::new(FindingCode::KeyNotWriteProtected, Subject::KeyBlock(4)));
        assert!(list.contains(FindingCode::KeyNotWriteProtected));
        assert!(list.contains_exact(FindingCode::KeyNotWriteProtected, Subject::KeyBlock(4)));
        assert!(!list.contains_exact(FindingCode::KeyNotWriteProtected, Subject::KeyBlock(3)));
        assert!(!list.contains(FindingCode::PadJtagEnabled));
        assert_eq!((&list).into_iter().count(), 1);
    }
}
