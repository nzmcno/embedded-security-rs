//! Chip selection.

use core::fmt;

/// Espressif chip whose eFuse layout the caller claims the words come from.
///
/// eFuse BLOCK0 layouts differ between chips (field positions, key purpose
/// sets, number of words), so the chip is an explicit input rather than a
/// guess. Only [`Chip::Esp32S3`] is implemented; every other variant makes
/// [`decode`](crate::decode) return
/// [`Error::UnsupportedChip`](crate::Error::UnsupportedChip).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Chip {
    /// ESP32 (not implemented).
    Esp32,
    /// ESP32-S2 (not implemented).
    Esp32S2,
    /// ESP32-S3 (implemented; layout from ESP-IDF v6.1.1).
    Esp32S3,
    /// ESP32-C2 (not implemented).
    Esp32C2,
    /// ESP32-C3 (not implemented).
    Esp32C3,
    /// ESP32-C5 (not implemented).
    Esp32C5,
    /// ESP32-C6 (not implemented).
    Esp32C6,
    /// ESP32-H2 (not implemented).
    Esp32H2,
    /// ESP32-P4 (not implemented).
    Esp32P4,
}

impl Chip {
    /// Marketing name, e.g. `"ESP32-S3"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Esp32 => "ESP32",
            Self::Esp32S2 => "ESP32-S2",
            Self::Esp32S3 => "ESP32-S3",
            Self::Esp32C2 => "ESP32-C2",
            Self::Esp32C3 => "ESP32-C3",
            Self::Esp32C5 => "ESP32-C5",
            Self::Esp32C6 => "ESP32-C6",
            Self::Esp32H2 => "ESP32-H2",
            Self::Esp32P4 => "ESP32-P4",
        }
    }

    /// Whether this crate implements the chip's BLOCK0 layout.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Esp32S3)
    }
}

impl fmt::Display for Chip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::Chip;
    use std::string::ToString;

    #[test]
    fn only_s3_is_supported() {
        let all = [
            Chip::Esp32,
            Chip::Esp32S2,
            Chip::Esp32S3,
            Chip::Esp32C2,
            Chip::Esp32C3,
            Chip::Esp32C5,
            Chip::Esp32C6,
            Chip::Esp32H2,
            Chip::Esp32P4,
        ];
        for chip in all {
            assert_eq!(chip.is_supported(), chip == Chip::Esp32S3, "{chip}");
            assert!(!chip.name().is_empty());
        }
    }

    #[test]
    fn display_is_name() {
        assert_eq!(Chip::Esp32S3.to_string(), "ESP32-S3");
        assert_eq!(Chip::Esp32C3.to_string(), "ESP32-C3");
    }
}
