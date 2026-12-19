//! Validated CAN identifier.

use core::fmt;

/// An 11-bit (standard) or 29-bit (extended) CAN identifier.
///
/// Equality distinguishes formats: standard 0x100 and extended 0x100 are different IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanId {
    raw: u32,
    extended: bool,
}

impl CanId {
    /// Largest standard identifier.
    pub const STANDARD_MAX: u16 = 0x7FF;
    /// Largest extended identifier.
    pub const EXTENDED_MAX: u32 = 0x1FFF_FFFF;

    /// 11-bit identifier; `None` above 0x7FF.
    #[must_use]
    pub const fn standard(raw: u16) -> Option<Self> {
        if raw > Self::STANDARD_MAX {
            None
        } else {
            Some(Self {
                raw: raw as u32,
                extended: false,
            })
        }
    }

    /// 29-bit identifier; `None` above 0x1FFF_FFFF.
    #[must_use]
    pub const fn extended(raw: u32) -> Option<Self> {
        if raw > Self::EXTENDED_MAX {
            None
        } else {
            Some(Self {
                raw,
                extended: true,
            })
        }
    }

    /// Build from parts, masking `raw` to the format's width (used by adapters whose types
    /// already guarantee the range).
    #[cfg_attr(not(feature = "embedded-can"), allow(dead_code))]
    pub(crate) const fn from_masked(raw: u32, extended: bool) -> Self {
        if extended {
            Self {
                raw: raw & Self::EXTENDED_MAX,
                extended: true,
            }
        } else {
            Self {
                raw: raw & Self::STANDARD_MAX as u32,
                extended: false,
            }
        }
    }

    /// Raw identifier value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.raw
    }

    /// `true` for 29-bit identifiers.
    #[must_use]
    pub const fn is_extended(self) -> bool {
        self.extended
    }
}

impl fmt::Display for CanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Standard IDs print 3 hex digits, extended IDs 8, so the formats stay distinguishable.
        if self.extended {
            write!(f, "{:#010X}", self.raw)
        } else {
            write!(f, "{:#05X}", self.raw)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn standard_bounds() {
        assert_eq!(CanId::standard(0).map(CanId::raw), Some(0));
        assert_eq!(CanId::standard(0x7FF).map(CanId::raw), Some(0x7FF));
        assert_eq!(CanId::standard(0x800), None);
        assert_eq!(CanId::standard(u16::MAX), None);
    }

    #[test]
    fn extended_bounds() {
        assert!(CanId::extended(0x1FFF_FFFF).is_some());
        assert_eq!(CanId::extended(0x2000_0000), None);
        assert_eq!(CanId::extended(u32::MAX), None);
    }

    #[test]
    fn formats_are_distinct() {
        assert_ne!(CanId::standard(0x100), CanId::extended(0x100));
    }

    #[test]
    fn masking() {
        assert_eq!(CanId::from_masked(0xFFFF, false).raw(), 0x7FF);
        assert_eq!(CanId::from_masked(u32::MAX, true).raw(), 0x1FFF_FFFF);
    }

    #[test]
    fn display() {
        // `#` adds a lowercase "0x" prefix; the width includes the prefix.
        assert_eq!(CanId::standard(0x123).unwrap().to_string(), "0x123");
        assert_eq!(CanId::standard(0x7).unwrap().to_string(), "0x007");
        assert_eq!(CanId::extended(0x18DA_F110).unwrap().to_string(), "0x18DAF110");
        assert_eq!(CanId::extended(0x123).unwrap().to_string(), "0x00000123");
    }
}
