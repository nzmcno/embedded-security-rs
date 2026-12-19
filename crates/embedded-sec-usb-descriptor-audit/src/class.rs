//! USB-IF class codes, class triples and allowlist patterns.

/// USB-IF base class codes ("Defined Class Codes" page, usb.org; values are
/// factual identifiers). Unassigned values are preserved in
/// [`UsbClass::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UsbClass {
    /// 0x00: device-level "use interface descriptors" (reserved at interface level).
    PerInterface,
    /// 0x01 audio.
    Audio,
    /// 0x02 communications and CDC control.
    CdcControl,
    /// 0x03 human interface device.
    Hid,
    /// 0x05 physical.
    Physical,
    /// 0x06 image.
    Image,
    /// 0x07 printer.
    Printer,
    /// 0x08 mass storage.
    MassStorage,
    /// 0x09 hub.
    Hub,
    /// 0x0A CDC data.
    CdcData,
    /// 0x0B smart card.
    SmartCard,
    /// 0x0D content security.
    ContentSecurity,
    /// 0x0E video.
    Video,
    /// 0x0F personal healthcare.
    PersonalHealthcare,
    /// 0x10 audio/video devices.
    AudioVideo,
    /// 0x11 billboard.
    Billboard,
    /// 0x12 USB Type-C bridge.
    TypeCBridge,
    /// 0x13 bulk display protocol.
    BulkDisplay,
    /// 0x14 MCTP over USB.
    Mctp,
    /// 0x3C I3C.
    I3c,
    /// 0xDC diagnostic device.
    Diagnostic,
    /// 0xE0 wireless controller.
    WirelessController,
    /// 0xEF miscellaneous.
    Miscellaneous,
    /// 0xFE application specific (DFU, IrDA bridge, test and measurement).
    ApplicationSpecific,
    /// 0xFF vendor specific.
    VendorSpecific,
    /// Unassigned code, preserved verbatim.
    Unknown(u8),
}

impl UsbClass {
    /// Raw class code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PerInterface => 0x00,
            Self::Audio => 0x01,
            Self::CdcControl => 0x02,
            Self::Hid => 0x03,
            Self::Physical => 0x05,
            Self::Image => 0x06,
            Self::Printer => 0x07,
            Self::MassStorage => 0x08,
            Self::Hub => 0x09,
            Self::CdcData => 0x0A,
            Self::SmartCard => 0x0B,
            Self::ContentSecurity => 0x0D,
            Self::Video => 0x0E,
            Self::PersonalHealthcare => 0x0F,
            Self::AudioVideo => 0x10,
            Self::Billboard => 0x11,
            Self::TypeCBridge => 0x12,
            Self::BulkDisplay => 0x13,
            Self::Mctp => 0x14,
            Self::I3c => 0x3C,
            Self::Diagnostic => 0xDC,
            Self::WirelessController => 0xE0,
            Self::Miscellaneous => 0xEF,
            Self::ApplicationSpecific => 0xFE,
            Self::VendorSpecific => 0xFF,
            Self::Unknown(code) => code,
        }
    }

    /// `true` unless the code is unassigned in the class-code table this
    /// crate knows.
    #[must_use]
    pub const fn is_assigned(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

impl From<u8> for UsbClass {
    fn from(code: u8) -> Self {
        match code {
            0x00 => Self::PerInterface,
            0x01 => Self::Audio,
            0x02 => Self::CdcControl,
            0x03 => Self::Hid,
            0x05 => Self::Physical,
            0x06 => Self::Image,
            0x07 => Self::Printer,
            0x08 => Self::MassStorage,
            0x09 => Self::Hub,
            0x0A => Self::CdcData,
            0x0B => Self::SmartCard,
            0x0D => Self::ContentSecurity,
            0x0E => Self::Video,
            0x0F => Self::PersonalHealthcare,
            0x10 => Self::AudioVideo,
            0x11 => Self::Billboard,
            0x12 => Self::TypeCBridge,
            0x13 => Self::BulkDisplay,
            0x14 => Self::Mctp,
            0x3C => Self::I3c,
            0xDC => Self::Diagnostic,
            0xE0 => Self::WirelessController,
            0xEF => Self::Miscellaneous,
            0xFE => Self::ApplicationSpecific,
            0xFF => Self::VendorSpecific,
            other => Self::Unknown(other),
        }
    }
}

/// A `(class, subclass, protocol)` triple as found in device, interface and
/// interface association descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ClassTriple {
    /// Class code.
    pub class: u8,
    /// Subclass code.
    pub subclass: u8,
    /// Protocol code.
    pub protocol: u8,
}

impl ClassTriple {
    /// Build a triple.
    #[must_use]
    pub const fn new(class: u8, subclass: u8, protocol: u8) -> Self {
        Self {
            class,
            subclass,
            protocol,
        }
    }

    /// Decoded base class.
    #[must_use]
    pub fn usb_class(self) -> UsbClass {
        UsbClass::from(self.class)
    }

    /// HID boot-interface keyboard: class 0x03, subclass 0x01 (boot),
    /// protocol 0x01 (keyboard) — HID 1.11 §4.2/§4.3.
    ///
    /// Non-boot keyboards (subclass 0) are only identifiable from their report
    /// descriptor; pass their interface numbers via
    /// [`Policy::keyboard_interfaces`](crate::Policy::keyboard_interfaces).
    #[must_use]
    pub const fn is_hid_boot_keyboard(self) -> bool {
        self.class == 0x03 && self.subclass == 0x01 && self.protocol == 0x01
    }

    /// Device Firmware Upgrade: class 0xFE (application specific), subclass
    /// 0x01 (USB DFU 1.1 §4.1/§4.2).
    #[must_use]
    pub const fn is_dfu(self) -> bool {
        self.class == 0xFE && self.subclass == 0x01
    }

    /// Vendor-specific class 0xFF.
    #[must_use]
    pub const fn is_vendor_specific(self) -> bool {
        self.class == 0xFF
    }

    /// Mass storage class 0x08.
    #[must_use]
    pub const fn is_mass_storage(self) -> bool {
        self.class == 0x08
    }

    /// CDC control (0x02) or CDC data (0x0A).
    #[must_use]
    pub const fn is_cdc(self) -> bool {
        self.class == 0x02 || self.class == 0x0A
    }
}

/// Allowlist pattern for expected class triples. `None` fields match any
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClassPattern {
    /// Required class code.
    pub class: u8,
    /// Required subclass, or any.
    pub subclass: Option<u8>,
    /// Required protocol, or any.
    pub protocol: Option<u8>,
}

impl ClassPattern {
    /// Match exactly one triple.
    #[must_use]
    pub const fn exact(class: u8, subclass: u8, protocol: u8) -> Self {
        Self {
            class,
            subclass: Some(subclass),
            protocol: Some(protocol),
        }
    }

    /// Match every subclass and protocol of `class`.
    #[must_use]
    pub const fn class(class: u8) -> Self {
        Self {
            class,
            subclass: None,
            protocol: None,
        }
    }

    /// Match every protocol of `class`/`subclass`.
    #[must_use]
    pub const fn class_subclass(class: u8, subclass: u8) -> Self {
        Self {
            class,
            subclass: Some(subclass),
            protocol: None,
        }
    }

    /// `true` if `triple` matches this pattern.
    #[must_use]
    pub fn matches(&self, triple: ClassTriple) -> bool {
        self.class == triple.class
            && self.subclass.map_or(true, |s| s == triple.subclass)
            && self.protocol.map_or(true, |p| p == triple.protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_codes_round_trip() {
        for code in 0..=u8::MAX {
            assert_eq!(UsbClass::from(code).code(), code);
        }
    }

    #[test]
    fn unassigned_class_is_unknown() {
        assert_eq!(UsbClass::from(0x04), UsbClass::Unknown(0x04));
        assert!(!UsbClass::from(0x04).is_assigned());
        assert!(UsbClass::from(0xFF).is_assigned());
    }

    #[test]
    fn triple_predicates() {
        assert!(ClassTriple::new(0x03, 0x01, 0x01).is_hid_boot_keyboard());
        assert!(!ClassTriple::new(0x03, 0x01, 0x02).is_hid_boot_keyboard());
        assert!(ClassTriple::new(0xFE, 0x01, 0x02).is_dfu());
        assert!(!ClassTriple::new(0xFE, 0x02, 0x00).is_dfu());
        assert!(ClassTriple::new(0x0A, 0x00, 0x00).is_cdc());
        assert!(ClassTriple::new(0x08, 0x06, 0x50).is_mass_storage());
    }

    #[test]
    fn pattern_wildcards() {
        let t = ClassTriple::new(0x08, 0x06, 0x50);
        assert!(ClassPattern::class(0x08).matches(t));
        assert!(ClassPattern::class_subclass(0x08, 0x06).matches(t));
        assert!(ClassPattern::exact(0x08, 0x06, 0x50).matches(t));
        assert!(!ClassPattern::exact(0x08, 0x06, 0x62).matches(t));
        assert!(!ClassPattern::class(0x03).matches(t));
    }
}
