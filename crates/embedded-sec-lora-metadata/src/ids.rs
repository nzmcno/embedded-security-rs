//! Identifier and opaque-byte wrappers with redacting `Debug`.
//!
//! DevAddr, DevEUI and JoinEUI identify devices and operators and are treated
//! as personal data (`standards/security.md`); encrypted payloads are never
//! printed. Values are available through explicit accessors.

use core::fmt;

/// 32-bit device address, decoded little-endian from the FHDR.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DevAddr(u32);

impl DevAddr {
    /// Wrap a value.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Raw value. Treat as personal data.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Debug for DevAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DevAddr(<redacted>)")
    }
}

/// 64-bit EUI (DevEUI or JoinEUI/AppEUI), decoded little-endian.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Eui64(u64);

impl Eui64 {
    /// Wrap a value.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Raw value. Treat as personal data.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for Eui64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Eui64(<redacted>)")
    }
}

/// Borrowed bytes that are never printed (`Debug` shows the length only).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Opaque<'a>(&'a [u8]);

impl<'a> Opaque<'a> {
    /// Wrap a slice.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.0
    }

    /// Length in octets.
    #[must_use]
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Whether empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Opaque<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Opaque(len={})", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_redacts() {
        assert_eq!(format!("{:?}", DevAddr::new(0x2601_0203)), "DevAddr(<redacted>)");
        assert_eq!(format!("{:?}", Eui64::new(0x0200_0000_0000_0001)), "Eui64(<redacted>)");
        assert_eq!(format!("{:?}", Opaque::new(&[1, 2, 3])), "Opaque(len=3)");
        assert_eq!(DevAddr::new(7).get(), 7);
        assert_eq!(Opaque::new(&[9]).as_bytes(), &[9]);
    }
}
