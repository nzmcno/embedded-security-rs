//! Usages and the small subset of HID Usage Tables needed for classification.
//!
//! Page and usage numbers are factual identifiers from the HID Usage Tables
//! (Generic Desktop page 0x01, Consumer page 0x0C, Digitizers page 0x0D,
//! vendor-defined pages 0xFF00–0xFFFF).

/// Generic Desktop usage page.
pub const PAGE_GENERIC_DESKTOP: u16 = 0x01;
/// Keyboard/Keypad (key codes) usage page.
pub const PAGE_KEYBOARD: u16 = 0x07;
/// Consumer usage page.
pub const PAGE_CONSUMER: u16 = 0x0C;
/// Digitizers usage page.
pub const PAGE_DIGITIZERS: u16 = 0x0D;
/// First vendor-defined usage page.
pub const PAGE_VENDOR_FIRST: u16 = 0xFF00;

/// A full usage: page and ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Usage {
    /// Usage page.
    pub page: u16,
    /// Usage ID within the page.
    pub id: u16,
}

impl Usage {
    /// Build a usage.
    #[must_use]
    pub const fn new(page: u16, id: u16) -> Self {
        Self { page, id }
    }

    /// Split a 32-bit extended usage (high 16 bits page, low 16 bits ID;
    /// HID 1.11 §6.2.2.8).
    #[must_use]
    pub const fn from_extended(value: u32) -> Self {
        let [a, b, c, d] = value.to_le_bytes();
        Self {
            page: u16::from_le_bytes([c, d]),
            id: u16::from_le_bytes([a, b]),
        }
    }

    /// `true` for vendor-defined pages 0xFF00–0xFFFF.
    #[must_use]
    pub const fn is_vendor_defined(&self) -> bool {
        self.page >= PAGE_VENDOR_FIRST
    }

    /// `true` for Generic Desktop / Keyboard (0x01/0x06).
    #[must_use]
    pub const fn is_keyboard(&self) -> bool {
        self.page == PAGE_GENERIC_DESKTOP && self.id == 0x06
    }

    /// Coarse classification of an application collection usage.
    #[must_use]
    pub const fn kind(&self) -> ApplicationKind {
        if self.is_vendor_defined() {
            return ApplicationKind::VendorDefined;
        }
        match (self.page, self.id) {
            (PAGE_GENERIC_DESKTOP, 0x01) => ApplicationKind::Pointer,
            (PAGE_GENERIC_DESKTOP, 0x02) => ApplicationKind::Mouse,
            (PAGE_GENERIC_DESKTOP, 0x04) => ApplicationKind::Joystick,
            (PAGE_GENERIC_DESKTOP, 0x05) => ApplicationKind::Gamepad,
            (PAGE_GENERIC_DESKTOP, 0x06) => ApplicationKind::Keyboard,
            (PAGE_GENERIC_DESKTOP, 0x07) => ApplicationKind::Keypad,
            (PAGE_GENERIC_DESKTOP, 0x08) => ApplicationKind::MultiAxisController,
            (PAGE_GENERIC_DESKTOP, 0x80) => ApplicationKind::SystemControl,
            (PAGE_CONSUMER, 0x01) => ApplicationKind::ConsumerControl,
            (PAGE_DIGITIZERS, _) => ApplicationKind::Digitizer,
            _ => ApplicationKind::Other,
        }
    }
}

/// Coarse class of an application collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApplicationKind {
    /// Generic Desktop Pointer (0x01/0x01).
    Pointer,
    /// Generic Desktop Mouse (0x01/0x02).
    Mouse,
    /// Generic Desktop Joystick (0x01/0x04).
    Joystick,
    /// Generic Desktop Gamepad (0x01/0x05).
    Gamepad,
    /// Generic Desktop Keyboard (0x01/0x06): can inject keystrokes.
    Keyboard,
    /// Generic Desktop Keypad (0x01/0x07).
    Keypad,
    /// Generic Desktop Multi-axis Controller (0x01/0x08).
    MultiAxisController,
    /// Generic Desktop System Control (0x01/0x80): power/sleep keys.
    SystemControl,
    /// Consumer Control (0x0C/0x01): media keys, application launch keys.
    ConsumerControl,
    /// Any usage on the Digitizers page (0x0D).
    Digitizer,
    /// Vendor-defined page (0xFF00–0xFFFF): opaque, needs review.
    VendorDefined,
    /// Anything else.
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_usage_split() {
        let u = Usage::from_extended(0x000C_00E9);
        assert_eq!(u, Usage::new(0x000C, 0x00E9));
        let v = Usage::from_extended(0xFF00_0001);
        assert!(v.is_vendor_defined());
        assert_eq!(v.kind(), ApplicationKind::VendorDefined);
    }

    #[test]
    fn classification() {
        assert_eq!(Usage::new(1, 6).kind(), ApplicationKind::Keyboard);
        assert!(Usage::new(1, 6).is_keyboard());
        assert!(!Usage::new(1, 7).is_keyboard());
        assert_eq!(Usage::new(1, 2).kind(), ApplicationKind::Mouse);
        assert_eq!(Usage::new(0x0C, 1).kind(), ApplicationKind::ConsumerControl);
        assert_eq!(Usage::new(0x0D, 0x22).kind(), ApplicationKind::Digitizer);
        assert_eq!(Usage::new(0x0C, 2).kind(), ApplicationKind::Other);
        assert_eq!(Usage::new(0xFEFF, 1).kind(), ApplicationKind::Other);
        assert_eq!(Usage::new(0xFFFF, 1).kind(), ApplicationKind::VendorDefined);
    }
}
