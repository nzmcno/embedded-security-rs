//! Identifier newtypes with redacting `Debug`.
//!
//! IEEE 64-bit extended addresses and Zigbee extended PAN IDs identify devices
//! and networks; `standards/security.md` treats them as personal data. Their
//! `Debug` output therefore never prints the value. Use [`ExtendedAddress::get`]
//! explicitly when an authorized export needs it.

use core::fmt;

/// IEEE 802.15.4 64-bit extended address (EUI-64), decoded little-endian from the frame.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtendedAddress(u64);

impl ExtendedAddress {
    /// Wrap a 64-bit value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw 64-bit value. Treat as personal data.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for ExtendedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtendedAddress(<redacted>)")
    }
}

/// Zigbee 64-bit extended PAN identifier, decoded little-endian.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtendedPanId(u64);

impl ExtendedPanId {
    /// Wrap a 64-bit value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw 64-bit value. Treat as an identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for ExtendedPanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtendedPanId(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::{ExtendedAddress, ExtendedPanId};
    use std::format;

    #[test]
    fn debug_is_redacted() {
        let a = ExtendedAddress::new(0x0200_0000_0000_0001);
        let s = format!("{a:?}");
        assert!(!s.contains("200"));
        assert!(s.contains("redacted"));
        let p = ExtendedPanId::new(0x0200_0000_0000_00AA);
        assert!(format!("{p:?}").contains("redacted"));
        assert_eq!(a.get(), 0x0200_0000_0000_0001);
        assert_eq!(p.get(), 0x0200_0000_0000_00AA);
    }
}
