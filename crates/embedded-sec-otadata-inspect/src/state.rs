//! OTA image states (`esp_ota_img_states_t`).

use core::fmt;

/// Raw value of `ESP_OTA_IMG_NEW`.
pub const STATE_NEW: u32 = 0x0;
/// Raw value of `ESP_OTA_IMG_PENDING_VERIFY`.
pub const STATE_PENDING_VERIFY: u32 = 0x1;
/// Raw value of `ESP_OTA_IMG_VALID`.
pub const STATE_VALID: u32 = 0x2;
/// Raw value of `ESP_OTA_IMG_INVALID`.
pub const STATE_INVALID: u32 = 0x3;
/// Raw value of `ESP_OTA_IMG_ABORTED`.
pub const STATE_ABORTED: u32 = 0x4;
/// Raw value of `ESP_OTA_IMG_UNDEFINED` (also the erased-flash value).
pub const STATE_UNDEFINED: u32 = 0xFFFF_FFFF;

/// The `ota_state` field of an OTA select entry.
///
/// Values and meanings from ESP-IDF `esp_flash_partitions.h` (v6.1.1), paraphrased:
///
/// | Variant | Raw | Meaning |
/// |---|---|---|
/// | `New` | 0 | written by an update with app rollback enabled; first boot not yet monitored |
/// | `PendingVerify` | 1 | the bootloader started the image once; the app has not confirmed it |
/// | `Valid` | 2 | the app confirmed it works, or the bootloader initialised entry 0 (see [`crate::BootPrediction::initial_rewrite`]) |
/// | `Invalid` | 3 | the app declared it non-working; never selected |
/// | `Aborted` | 4 | not confirmed before the next reboot (rollback); never selected |
/// | `Undefined` | 0xFFFFFFFF | no state tracking (rollback disabled) or erased flash; bootable |
///
/// Any other value is [`OtaImageState::Unknown`]. ESP-IDF's validity check only rejects
/// `Invalid` and `Aborted`, so unknown values are treated as bootable.
///
/// [`OtaImageState::from_raw`] never yields `Unknown` for one of the six defined values;
/// constructing `Unknown(2)` by hand produces a value that compares unequal to `Valid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtaImageState {
    /// `ESP_OTA_IMG_NEW` (0).
    New,
    /// `ESP_OTA_IMG_PENDING_VERIFY` (1).
    PendingVerify,
    /// `ESP_OTA_IMG_VALID` (2).
    Valid,
    /// `ESP_OTA_IMG_INVALID` (3).
    Invalid,
    /// `ESP_OTA_IMG_ABORTED` (4).
    Aborted,
    /// `ESP_OTA_IMG_UNDEFINED` (0xFFFFFFFF).
    Undefined,
    /// A value not defined by ESP-IDF.
    Unknown(u32),
}

impl OtaImageState {
    /// Decodes a raw `ota_state` value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            STATE_NEW => Self::New,
            STATE_PENDING_VERIFY => Self::PendingVerify,
            STATE_VALID => Self::Valid,
            STATE_INVALID => Self::Invalid,
            STATE_ABORTED => Self::Aborted,
            STATE_UNDEFINED => Self::Undefined,
            other => Self::Unknown(other),
        }
    }

    /// The raw `ota_state` value.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::New => STATE_NEW,
            Self::PendingVerify => STATE_PENDING_VERIFY,
            Self::Valid => STATE_VALID,
            Self::Invalid => STATE_INVALID,
            Self::Aborted => STATE_ABORTED,
            Self::Undefined => STATE_UNDEFINED,
            Self::Unknown(raw) => raw,
        }
    }

    /// `true` for `Invalid` and `Aborted`: ESP-IDF never selects such an entry
    /// (`bootloader_common_ota_select_invalid`).
    #[must_use]
    pub const fn is_rejected(self) -> bool {
        matches!(self, Self::Invalid | Self::Aborted)
    }

    /// `true` for states that only an update written with app rollback enabled produces
    /// (`New`, `PendingVerify`).
    #[must_use]
    pub const fn is_rollback_tracking(self) -> bool {
        matches!(self, Self::New | Self::PendingVerify)
    }

    /// The ESP-IDF name of the state, or `"UNKNOWN"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::New => "NEW",
            Self::PendingVerify => "PENDING_VERIFY",
            Self::Valid => "VALID",
            Self::Invalid => "INVALID",
            Self::Aborted => "ABORTED",
            Self::Undefined => "UNDEFINED",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

impl fmt::Display for OtaImageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(raw) => write!(f, "UNKNOWN(0x{raw:08x})"),
            other => f.write_str(other.name()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn defined_values_decode() {
        assert_eq!(OtaImageState::from_raw(0), OtaImageState::New);
        assert_eq!(OtaImageState::from_raw(1), OtaImageState::PendingVerify);
        assert_eq!(OtaImageState::from_raw(2), OtaImageState::Valid);
        assert_eq!(OtaImageState::from_raw(3), OtaImageState::Invalid);
        assert_eq!(OtaImageState::from_raw(4), OtaImageState::Aborted);
        assert_eq!(
            OtaImageState::from_raw(0xFFFF_FFFF),
            OtaImageState::Undefined
        );
    }

    #[test]
    fn unknown_values_preserved() {
        for raw in [5u32, 6, 0x10, 0x8000_0000, 0xFFFF_FFFE] {
            assert_eq!(OtaImageState::from_raw(raw), OtaImageState::Unknown(raw));
            assert_eq!(OtaImageState::from_raw(raw).to_raw(), raw);
        }
    }

    #[test]
    fn round_trip_defined() {
        for raw in [0u32, 1, 2, 3, 4, 0xFFFF_FFFF] {
            assert_eq!(OtaImageState::from_raw(raw).to_raw(), raw);
        }
    }

    #[test]
    fn only_invalid_and_aborted_are_rejected() {
        let rejected: [bool; 7] = [
            OtaImageState::New.is_rejected(),
            OtaImageState::PendingVerify.is_rejected(),
            OtaImageState::Valid.is_rejected(),
            OtaImageState::Invalid.is_rejected(),
            OtaImageState::Aborted.is_rejected(),
            OtaImageState::Undefined.is_rejected(),
            OtaImageState::Unknown(9).is_rejected(),
        ];
        assert_eq!(rejected, [false, false, false, true, true, false, false]);
    }

    #[test]
    fn rollback_tracking_states() {
        assert!(OtaImageState::New.is_rollback_tracking());
        assert!(OtaImageState::PendingVerify.is_rollback_tracking());
        assert!(!OtaImageState::Valid.is_rollback_tracking());
        assert!(!OtaImageState::Undefined.is_rollback_tracking());
    }

    #[test]
    fn display() {
        assert_eq!(OtaImageState::PendingVerify.to_string(), "PENDING_VERIFY");
        assert_eq!(OtaImageState::Unknown(5).to_string(), "UNKNOWN(0x00000005)");
    }
}
