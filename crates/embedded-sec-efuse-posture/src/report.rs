//! Compact human-readable report (`Display` implementations).

use core::fmt;

use crate::finding::Findings;
use crate::posture::{DownloadMode, FlashEncryption, JtagState, KeyBlock, Posture};
use crate::table::DIGEST_SLOTS;

impl fmt::Display for FlashEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Disabled => "disabled",
            Self::Development => "enabled, development mode",
            Self::Release => "enabled, release mode",
        })
    }
}

impl fmt::Display for JtagState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enabled => "enabled",
            Self::SoftDisabled => "soft-disabled",
            Self::HardDisabled => "hard-disabled",
        })
    }
}

impl fmt::Display for DownloadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enabled => "enabled",
            Self::Secure => "secure download mode",
            Self::Disabled => "disabled",
        })
    }
}

const fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

const fn on_off(value: bool) -> &'static str {
    if value {
        "on"
    } else {
        "off"
    }
}

impl fmt::Display for KeyBlock {
    /// One line, e.g.
    /// `KEY0/BLOCK4 XTS_AES_128_KEY rd-prot=yes wr-prot=yes purpose-wr-prot=yes`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KEY{}/BLOCK{} {} rd-prot={} wr-prot={} purpose-wr-prot={}",
            self.index(),
            u16::from(self.efuse_block()),
            self.purpose(),
            yes_no(self.is_read_protected()),
            yes_no(self.is_write_protected()),
            yes_no(self.is_purpose_write_protected()),
        )
    }
}

impl fmt::Display for Posture {
    /// Multi-line compact posture summary (no findings; see [`Report`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} eFuse BLOCK0 security posture", self.chip())?;
        writeln!(
            f,
            "  flash encryption: {} (SPI_BOOT_CRYPT_CNT=0b{:03b})",
            self.flash_encryption(),
            self.spi_boot_crypt_cnt()
        )?;
        write!(
            f,
            "  secure boot: {}, active digests {}/{}, revoked [",
            if self.secure_boot_enabled() {
                "enabled"
            } else {
                "disabled"
            },
            self.active_digest_count(),
            DIGEST_SLOTS
        )?;
        for slot in 0..DIGEST_SLOTS {
            if slot > 0 {
                f.write_str(" ")?;
            }
            let revoked = self.digest_slot_revoked(slot).unwrap_or(false);
            f.write_str(if revoked { "R" } else { "-" })?;
        }
        writeln!(f, "], aggressive revoke {}", on_off(self.aggressive_revoke()))?;
        writeln!(
            f,
            "  jtag: pad {}, usb {}, SOFT_DIS_JTAG bits {}",
            self.pad_jtag(),
            self.usb_jtag(),
            self.soft_dis_jtag_bits()
        )?;
        writeln!(
            f,
            "  download: {}; usb-serial-jtag download {}, usb-otg download {}, forced download {}",
            self.download_mode(),
            on_off(!self.usb_serial_jtag_download_disabled()),
            on_off(!self.usb_otg_download_disabled()),
            on_off(!self.force_download_disabled())
        )?;
        writeln!(
            f,
            "  secure version: {} (raw 0x{:04x})",
            self.secure_version(),
            self.secure_version_raw()
        )?;
        for key in self.keys() {
            writeln!(f, "  {key}")?;
        }
        Ok(())
    }
}

/// Posture plus its findings, rendered together by `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report<'a> {
    posture: &'a Posture,
    findings: Findings,
}

impl<'a> Report<'a> {
    /// Evaluates `posture` and bundles the result.
    #[must_use]
    pub fn new(posture: &'a Posture) -> Self {
        Self {
            posture,
            findings: crate::assess::assess(posture),
        }
    }

    /// The posture.
    #[must_use]
    pub const fn posture(&self) -> &'a Posture {
        self.posture
    }

    /// The findings.
    #[must_use]
    pub const fn findings(&self) -> &Findings {
        &self.findings
    }
}

impl fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.posture, f)?;
        fmt::Display::fmt(&self.findings, f)
    }
}

#[cfg(test)]
mod tests {
    use crate::block0::Block0;
    use crate::chip::Chip;
    use crate::posture::decode;
    use crate::table::Field;
    use std::string::ToString;

    #[test]
    fn factory_fresh_report_lines() {
        let p = decode(Chip::Esp32S3, &Block0::ZERO).unwrap();
        let text = p.report().to_string();
        assert!(text.starts_with("ESP32-S3 eFuse BLOCK0 security posture\n"));
        assert!(text.contains("  flash encryption: disabled (SPI_BOOT_CRYPT_CNT=0b000)\n"));
        assert!(text.contains(
            "  secure boot: disabled, active digests 0/3, revoked [- - -], aggressive revoke off\n"
        ));
        assert!(text.contains("  jtag: pad enabled, usb enabled, SOFT_DIS_JTAG bits 0\n"));
        assert!(text.contains(
            "  download: enabled; usb-serial-jtag download on, usb-otg download on, forced download on\n"
        ));
        assert!(text.contains("  secure version: 0 (raw 0x0000)\n"));
        assert!(text.contains("  KEY5/BLOCK9 USER rd-prot=no wr-prot=no purpose-wr-prot=no\n"));
        assert!(text.contains("findings: 5\n"));
        assert!(text.contains("  [HIGH] EFP-001 flash encryption disabled\n"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn revoked_and_counter_rendering() {
        let b = Block0::ZERO
            .with_field(Field::SecureBootKeyRevoke1, 1)
            .with_field(Field::SpiBootCryptCnt, 0b101)
            .with_field(Field::KeyPurpose2, 13);
        let text = decode(Chip::Esp32S3, &b).unwrap().to_string();
        assert!(text.contains("revoked [- R -]"));
        assert!(text.contains("SPI_BOOT_CRYPT_CNT=0b101"));
        assert!(text.contains("KEY2/BLOCK6 UNKNOWN(13) "));
        // Posture Display alone has no findings section.
        assert!(!text.contains("findings:"));
    }
}
