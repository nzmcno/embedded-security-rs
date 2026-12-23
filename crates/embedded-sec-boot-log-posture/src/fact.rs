//! Facts extracted from log lines.
//!
//! A fact says that a line **with this content was printed**. It does not say that the
//! content is true.

use core::fmt;

use crate::text::Text;

/// Reset reason code printed by the ROM as `rst:0x..`.
///
/// Codes from `components/esp_rom/esp32s3/include/esp32s3/rom/rtc.h:73-92`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResetReason {
    /// 1: power-on (the chip also reports some brown-out and super-watchdog resets so).
    PowerOn,
    /// 3: software reset of the digital core.
    SoftwareSystem,
    /// 5: wake from deep sleep.
    DeepSleep,
    /// 7: timer group 0 watchdog, digital core.
    TimerGroup0WatchdogSystem,
    /// 8: timer group 1 watchdog, digital core.
    TimerGroup1WatchdogSystem,
    /// 9: RTC watchdog, digital core.
    RtcWatchdogSystem,
    /// 10: intrusion test reset.
    Intrusion,
    /// 11: timer group 0 watchdog, CPU.
    TimerGroup0WatchdogCpu,
    /// 12: software reset of the CPU.
    SoftwareCpu,
    /// 13: RTC watchdog, CPU.
    RtcWatchdogCpu,
    /// 15: brown-out.
    BrownOut,
    /// 16: RTC watchdog, digital core and RTC module.
    RtcWatchdogRtc,
    /// 17: timer group 1 watchdog, CPU.
    TimerGroup1WatchdogCpu,
    /// 18: super watchdog.
    SuperWatchdog,
    /// 19: clock glitch detected.
    ClockGlitch,
    /// 20: eFuse error.
    Efuse,
    /// 21: USB UART.
    UsbUart,
    /// 22: USB JTAG.
    UsbJtag,
    /// 23: power glitch detected.
    PowerGlitch,
    /// Any other code.
    Unknown(u8),
}

impl ResetReason {
    /// Maps the numeric code.
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => Self::PowerOn,
            3 => Self::SoftwareSystem,
            5 => Self::DeepSleep,
            7 => Self::TimerGroup0WatchdogSystem,
            8 => Self::TimerGroup1WatchdogSystem,
            9 => Self::RtcWatchdogSystem,
            10 => Self::Intrusion,
            11 => Self::TimerGroup0WatchdogCpu,
            12 => Self::SoftwareCpu,
            13 => Self::RtcWatchdogCpu,
            15 => Self::BrownOut,
            16 => Self::RtcWatchdogRtc,
            17 => Self::TimerGroup1WatchdogCpu,
            18 => Self::SuperWatchdog,
            19 => Self::ClockGlitch,
            20 => Self::Efuse,
            21 => Self::UsbUart,
            22 => Self::UsbJtag,
            23 => Self::PowerGlitch,
            other => Self::Unknown(other),
        }
    }

    /// `true` for watchdog, brown-out, glitch, eFuse-error and intrusion resets.
    #[must_use]
    pub const fn is_abnormal(self) -> bool {
        matches!(
            self,
            Self::TimerGroup0WatchdogSystem
                | Self::TimerGroup1WatchdogSystem
                | Self::RtcWatchdogSystem
                | Self::Intrusion
                | Self::TimerGroup0WatchdogCpu
                | Self::RtcWatchdogCpu
                | Self::BrownOut
                | Self::RtcWatchdogRtc
                | Self::TimerGroup1WatchdogCpu
                | Self::SuperWatchdog
                | Self::ClockGlitch
                | Self::Efuse
                | Self::PowerGlitch
        )
    }
}

/// Boot mode text printed by the ROM as `boot:0x.. (TEXT)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BootMode {
    /// `SPI_FAST_FLASH_BOOT`: normal boot from flash.
    SpiFastFlash,
    /// Any text starting with `DOWNLOAD`: serial or USB download mode.
    Download,
    /// Any other text (not stored).
    Other,
}

/// One row of the partition table printed by the bootloader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PartitionRow {
    /// Row number.
    pub index: u8,
    /// Partition label.
    pub label: Text<16>,
    /// Partition type byte (0 app, 1 data).
    pub kind: u8,
    /// Partition subtype byte.
    pub subtype: u8,
    /// Flash offset.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
}

/// Secure Boot V2 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecureBootMessage {
    /// The bootloader is built with Secure Boot V2 and entered its enable step.
    EnableStepStarted,
    /// Secure Boot V2 is already enabled.
    AlreadyEnabled,
    /// Secure Boot was enabled during this boot.
    PermanentlyEnabled,
    /// Not enabled, configured to require it: the bootloader refuses to boot.
    RefusedNotEnabled,
    /// Not enabled yet and no key digest in eFuse.
    NotYetEnabled,
    /// The enable step failed.
    EnableFailed,
    /// The application is configured for Secure Boot but the eFuse is not set.
    AppConfigWithoutEfuse,
    /// An image signature check started. Also possible with signed apps without Secure Boot.
    SignatureCheckStarted,
    /// An image signature was accepted.
    SignatureAccepted,
    /// An image signature was rejected.
    SignatureRejected,
}

/// Flash-encryption message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FlashEncryptionMessage {
    /// The bootloader is built with flash encryption and checks its state.
    CheckStarted,
    /// Enabled, with the number of plaintext re-flashes still possible.
    ///
    /// Zero does not prove release mode, which needs further eFuses: a development-mode
    /// device that was re-flashed once in plaintext also prints zero.
    Enabled {
        /// Remaining plaintext flashes.
        plaintext_flashes_left: u8,
    },
    /// The eFuse counter is being set to its maximum (release configuration).
    SettingPermanent,
    /// First-boot encryption completed. ESP-IDF prints this even when writing the eFuse
    /// counter failed; [`EnableFailed`](Self::EnableFailed) then follows.
    Completed,
    /// Reset requested after first-boot encryption.
    ResettingToApply,
    /// Not enabled, configured to require it: the bootloader refuses to boot.
    RefusedNotEnabled,
    /// Cannot be enabled because the eFuse counter is write-protected.
    CannotEnable,
    /// Key setup, first-boot encryption or setting the eFuse counter failed.
    EnableFailed,
    /// The application expects flash encryption but the eFuse is not set.
    AppConfigWithoutEfuse,
    /// The application reports development mode.
    ModeDevelopment,
    /// The application reports release mode.
    ModeRelease,
    /// The application is built for release mode but the eFuses are in development mode.
    ReleaseAppOnDevelopmentEfuses,
}

/// A hardening step that ESP-IDF reported as skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityControl {
    /// JTAG left enabled.
    Jtag,
    /// Flash cache access from UART download mode left enabled.
    DownloadModeCache,
    /// Encrypted writes from UART download mode left enabled.
    DownloadModeEncryption,
    /// ROM download mode left enabled.
    RomDownloadMode,
    /// Read-protecting further eFuses left possible.
    EfuseReadProtection,
    /// An unused Secure Boot key digest slot left un-revoked, so that whoever can write
    /// eFuses could still add a signing key.
    UnusedDigestSlot,
}

/// Application slot named in a "not bootable" message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PartitionSlot {
    /// Factory application.
    Factory,
    /// Test application.
    Test,
    /// OTA slot.
    Ota(u8),
}

/// OTA, rollback and boot-selection message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OtaMessage {
    /// Anti-rollback checking is compiled into the bootloader.
    AntiRollbackChecked,
    /// Secure version read from eFuse.
    EfuseSecureVersion {
        /// Version.
        version: u32,
    },
    /// Both `otadata` entries are in the initial state.
    OtadataInitial,
    /// `otadata` invalid, falling back to the factory application.
    OtadataInvalidUsingFactory,
    /// `otadata` invalid and no factory application.
    OtadataInvalidNoFactory,
    /// No OTA selection; factory application used.
    DefaultingToFactory,
    /// No factory application; OTA slot 0 tried.
    TryingOta0,
    /// An application partition could not be booted.
    NotBootable {
        /// Which one.
        slot: PartitionSlot,
    },
    /// No application partition could be booted.
    NoBootableApp,
    /// Factory reset condition (GPIO) detected.
    FactoryResetTriggered,
    /// Test-firmware condition (GPIO) detected.
    TestAppTriggered,
    /// The running application has not confirmed itself.
    PendingVerify,
    /// Rolled back to the previous application.
    RolledBack,
    /// Rollback requested but no suitable application exists.
    RollbackImpossible,
    /// New image rejected: its secure version is lower than the eFuse value.
    SecureVersionTooLow,
}

/// One fact printed in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Fact {
    /// ROM identity, e.g. chip name and ROM build date.
    RomIdentity {
        /// Text after `ESP-ROM:`.
        id: Text<24>,
    },
    /// Reset reason and boot mode.
    Reset {
        /// Reset reason.
        reason: ResetReason,
        /// Boot mode.
        boot_mode: BootMode,
        /// Strapping register value.
        strapping: u32,
    },
    /// The ROM waits for a download.
    RomWaitingForDownload,
    /// ESP-IDF version of the second-stage bootloader.
    BootloaderIdfVersion {
        /// Version string.
        version: Text<32>,
    },
    /// Chip revision.
    ChipRevision {
        /// Major revision, or the single number printed by older ESP-IDF versions.
        major: u16,
        /// Minor revision, absent in the older form.
        minor: Option<u16>,
    },
    /// Partition table row.
    Partition(PartitionRow),
    /// The bootloader loaded the application.
    AppPartitionLoaded {
        /// Flash offset of the partition.
        offset: u32,
        /// Loaded through the fast-boot path.
        fast_boot: bool,
    },
    /// Secure Boot message.
    SecureBoot(SecureBootMessage),
    /// Flash-encryption message.
    FlashEncryption(FlashEncryptionMessage),
    /// A hardening step was skipped.
    ControlLeftOpen(SecurityControl),
    /// eFuses are emulated, so Secure Boot and flash encryption protect nothing.
    VirtualEfuses,
    /// Application project name.
    AppProjectName {
        /// Name.
        name: Text<32>,
    },
    /// Application version.
    AppVersion {
        /// Version string.
        version: Text<32>,
    },
    /// Application secure version (anti-rollback).
    AppSecureVersion {
        /// Version.
        version: u32,
    },
    /// Application compile time.
    AppCompileTime {
        /// Date and time as printed.
        time: Text<32>,
    },
    /// Leading digits of the application ELF SHA-256.
    AppElfSha256Prefix {
        /// Hexadecimal digits.
        hex: Text<16>,
    },
    /// ESP-IDF version of the application.
    AppIdfVersion {
        /// Version string.
        version: Text<32>,
    },
    /// OTA, rollback and boot-selection message.
    Ota(OtaMessage),
    /// The application crashed (Guru Meditation).
    Panic {
        /// CPU core.
        core: u8,
    },
}

impl Fact {
    /// `true` when the message claims something about a security control. Such claims get
    /// lower confidence once the application has started.
    #[must_use]
    pub const fn is_security_claim(&self) -> bool {
        matches!(
            self,
            Self::SecureBoot(_)
                | Self::FlashEncryption(_)
                | Self::ControlLeftOpen(_)
                | Self::VirtualEfuses
                | Self::AppSecureVersion { .. }
                | Self::Ota(
                    OtaMessage::AntiRollbackChecked
                        | OtaMessage::EfuseSecureVersion { .. }
                        | OtaMessage::SecureVersionTooLow
                )
        )
    }

    /// `true` when the message states whether Secure Boot is enabled.
    pub(crate) const fn states_secure_boot(&self) -> bool {
        matches!(
            self,
            Self::SecureBoot(
                SecureBootMessage::AlreadyEnabled
                    | SecureBootMessage::PermanentlyEnabled
                    | SecureBootMessage::RefusedNotEnabled
                    | SecureBootMessage::NotYetEnabled
                    | SecureBootMessage::EnableFailed
            )
        )
    }

    /// `true` when the message states whether flash encryption is enabled.
    pub(crate) const fn states_flash_encryption(&self) -> bool {
        matches!(
            self,
            Self::FlashEncryption(
                FlashEncryptionMessage::Enabled { .. }
                    | FlashEncryptionMessage::Completed
                    | FlashEncryptionMessage::RefusedNotEnabled
                    | FlashEncryptionMessage::CannotEnable
                    | FlashEncryptionMessage::EnableFailed
            )
        )
    }
}

impl fmt::Display for ResetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PowerOn => "power-on",
            Self::SoftwareSystem => "software reset (system)",
            Self::DeepSleep => "deep-sleep wake",
            Self::TimerGroup0WatchdogSystem => "timer group 0 watchdog (system)",
            Self::TimerGroup1WatchdogSystem => "timer group 1 watchdog (system)",
            Self::RtcWatchdogSystem => "rtc watchdog (system)",
            Self::Intrusion => "intrusion test",
            Self::TimerGroup0WatchdogCpu => "timer group 0 watchdog (cpu)",
            Self::SoftwareCpu => "software reset (cpu)",
            Self::RtcWatchdogCpu => "rtc watchdog (cpu)",
            Self::BrownOut => "brown-out",
            Self::RtcWatchdogRtc => "rtc watchdog (rtc)",
            Self::TimerGroup1WatchdogCpu => "timer group 1 watchdog (cpu)",
            Self::SuperWatchdog => "super watchdog",
            Self::ClockGlitch => "clock glitch",
            Self::Efuse => "efuse error",
            Self::UsbUart => "usb uart",
            Self::UsbJtag => "usb jtag",
            Self::PowerGlitch => "power glitch",
            Self::Unknown(code) => return write!(f, "unknown reset code {code}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn known_reset_codes() {
        // Codes defined in rom/rtc.h (0 is NO_MEAN and stays unknown).
        let known = [
            1, 3, 5, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23,
        ];
        for code in 0..=u8::MAX {
            let reason = ResetReason::from_code(code);
            if known.contains(&code) {
                assert!(!matches!(reason, ResetReason::Unknown(_)), "code {code}");
            } else {
                assert_eq!(reason, ResetReason::Unknown(code));
                assert!(!reason.is_abnormal());
            }
        }
    }

    #[test]
    fn abnormal_resets() {
        for code in [7, 8, 9, 10, 11, 13, 15, 16, 17, 18, 19, 20, 23] {
            assert!(ResetReason::from_code(code).is_abnormal(), "code {code}");
        }
        for code in [1, 3, 5, 12, 21, 22] {
            assert!(!ResetReason::from_code(code).is_abnormal(), "code {code}");
        }
    }

    #[test]
    fn reset_display() {
        assert_eq!(format!("{}", ResetReason::BrownOut), "brown-out");
        assert_eq!(
            format!("{}", ResetReason::Unknown(99)),
            "unknown reset code 99"
        );
    }

    #[test]
    fn security_claim_classification() {
        assert!(Fact::VirtualEfuses.is_security_claim());
        assert!(Fact::SecureBoot(SecureBootMessage::AlreadyEnabled).is_security_claim());
        assert!(Fact::Ota(OtaMessage::EfuseSecureVersion { version: 1 }).is_security_claim());
        assert!(!Fact::Ota(OtaMessage::OtadataInitial).is_security_claim());
        assert!(!Fact::Panic { core: 0 }.is_security_claim());
        assert!(!Fact::SecureBoot(SecureBootMessage::SignatureAccepted).states_secure_boot());
        assert!(!Fact::FlashEncryption(FlashEncryptionMessage::ModeRelease)
            .states_flash_encryption());
    }
}
