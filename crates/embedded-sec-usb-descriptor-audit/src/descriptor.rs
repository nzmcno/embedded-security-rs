//! Generic descriptor records and the lazy, bounded descriptor iterator.

use core::iter::FusedIterator;

use crate::error::Error;
use crate::views::{
    BosDescriptor, ConfigurationDescriptor, DeviceDescriptor, EndpointDescriptor,
    InterfaceAssociationDescriptor, InterfaceDescriptor, StringDescriptorHeader,
};

/// `bDescriptorType` code points (USB 2.0 Table 9-5, Interface Association
/// ECN, USB 3.x BOS/companion types, HID 1.11 §7.1, common class-specific
/// types). Unassigned values are preserved in [`DescriptorType::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DescriptorType {
    /// 0x01 device.
    Device,
    /// 0x02 configuration.
    Configuration,
    /// 0x03 string.
    String,
    /// 0x04 interface.
    Interface,
    /// 0x05 endpoint.
    Endpoint,
    /// 0x06 device qualifier.
    DeviceQualifier,
    /// 0x07 other-speed configuration.
    OtherSpeedConfiguration,
    /// 0x08 interface power.
    InterfacePower,
    /// 0x09 OTG.
    Otg,
    /// 0x0A debug.
    DebugDescriptor,
    /// 0x0B interface association.
    InterfaceAssociation,
    /// 0x0F binary device object store (BOS).
    Bos,
    /// 0x10 device capability (inside a BOS).
    DeviceCapability,
    /// 0x21 HID class descriptor.
    Hid,
    /// 0x22 HID report descriptor.
    HidReport,
    /// 0x24 class-specific interface.
    ClassSpecificInterface,
    /// 0x25 class-specific endpoint.
    ClassSpecificEndpoint,
    /// 0x30 SuperSpeed endpoint companion.
    SuperSpeedEndpointCompanion,
    /// Any other code, preserved verbatim.
    Unknown(u8),
}

impl DescriptorType {
    /// Raw `bDescriptorType` code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Device => 0x01,
            Self::Configuration => 0x02,
            Self::String => 0x03,
            Self::Interface => 0x04,
            Self::Endpoint => 0x05,
            Self::DeviceQualifier => 0x06,
            Self::OtherSpeedConfiguration => 0x07,
            Self::InterfacePower => 0x08,
            Self::Otg => 0x09,
            Self::DebugDescriptor => 0x0A,
            Self::InterfaceAssociation => 0x0B,
            Self::Bos => 0x0F,
            Self::DeviceCapability => 0x10,
            Self::Hid => 0x21,
            Self::HidReport => 0x22,
            Self::ClassSpecificInterface => 0x24,
            Self::ClassSpecificEndpoint => 0x25,
            Self::SuperSpeedEndpointCompanion => 0x30,
            Self::Unknown(code) => code,
        }
    }

    /// Minimum `bLength` for this type (2 for types without a defined minimum).
    ///
    /// Sources: USB 2.0 §9.6.1–§9.6.7, IAD ECN, USB 3.x §9.6.2/§9.6.7
    /// (BOS 5 bytes, companion 6 bytes, device capability header 3 bytes),
    /// HID 1.11 §6.2.1 (HID descriptor with one class descriptor: 9 bytes).
    #[must_use]
    pub const fn minimum_length(self) -> u8 {
        match self {
            Self::Device => 18,
            Self::Configuration | Self::OtherSpeedConfiguration | Self::Interface | Self::Hid => 9,
            Self::Endpoint => 7,
            Self::DeviceQualifier => 10,
            Self::InterfaceAssociation => 8,
            Self::Bos => 5,
            Self::SuperSpeedEndpointCompanion => 6,
            Self::DeviceCapability | Self::ClassSpecificInterface | Self::ClassSpecificEndpoint => {
                3
            }
            _ => 2,
        }
    }

    /// Exact standard `bLength` for fixed-size types, if any.
    ///
    /// A longer descriptor is legal (USB 2.0 §9.5: a host ignores extra
    /// bytes) but is reported as informational.
    #[must_use]
    pub const fn standard_length(self) -> Option<u8> {
        match self {
            Self::Device => Some(18),
            Self::Configuration | Self::OtherSpeedConfiguration | Self::Interface => Some(9),
            Self::Endpoint => Some(7),
            Self::DeviceQualifier => Some(10),
            Self::InterfaceAssociation => Some(8),
            Self::Bos => Some(5),
            Self::SuperSpeedEndpointCompanion => Some(6),
            _ => None,
        }
    }
}

impl From<u8> for DescriptorType {
    fn from(code: u8) -> Self {
        match code {
            0x01 => Self::Device,
            0x02 => Self::Configuration,
            0x03 => Self::String,
            0x04 => Self::Interface,
            0x05 => Self::Endpoint,
            0x06 => Self::DeviceQualifier,
            0x07 => Self::OtherSpeedConfiguration,
            0x08 => Self::InterfacePower,
            0x09 => Self::Otg,
            0x0A => Self::DebugDescriptor,
            0x0B => Self::InterfaceAssociation,
            0x0F => Self::Bos,
            0x10 => Self::DeviceCapability,
            0x21 => Self::Hid,
            0x22 => Self::HidReport,
            0x24 => Self::ClassSpecificInterface,
            0x25 => Self::ClassSpecificEndpoint,
            0x30 => Self::SuperSpeedEndpointCompanion,
            other => Self::Unknown(other),
        }
    }
}

impl From<DescriptorType> for u8 {
    fn from(t: DescriptorType) -> Self {
        t.code()
    }
}

/// One `bLength`/`bDescriptorType` record borrowed from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RawDescriptor<'a> {
    offset: usize,
    length: u8,
    descriptor_type: DescriptorType,
    bytes: &'a [u8],
}

impl<'a> RawDescriptor<'a> {
    /// Byte offset of this descriptor in the walked input.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Declared `bLength` (always `>= 2` and equal to `bytes().len()`).
    #[must_use]
    pub const fn length(&self) -> u8 {
        self.length
    }

    /// Decoded `bDescriptorType`.
    #[must_use]
    pub const fn descriptor_type(&self) -> DescriptorType {
        self.descriptor_type
    }

    /// The whole descriptor including its two header bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The descriptor body after the two header bytes.
    #[must_use]
    pub fn body(&self) -> &'a [u8] {
        self.bytes.get(2..).unwrap_or(&[])
    }

    /// Typed view of this descriptor.
    ///
    /// Types without a typed view (class-specific, HID, unknown, …) are
    /// returned as [`DescriptorView::Other`].
    ///
    /// # Errors
    ///
    /// [`Error::TooShortForType`] if `bLength` is below
    /// [`DescriptorType::minimum_length`] for a type that has a typed view.
    pub fn view(&self) -> Result<DescriptorView<'a>, Error> {
        let has_view = matches!(
            self.descriptor_type,
            DescriptorType::Device
                | DescriptorType::Configuration
                | DescriptorType::OtherSpeedConfiguration
                | DescriptorType::Interface
                | DescriptorType::Endpoint
                | DescriptorType::InterfaceAssociation
                | DescriptorType::String
                | DescriptorType::Bos
        );
        if !has_view {
            return Ok(DescriptorView::Other(*self));
        }
        let minimum = self.descriptor_type.minimum_length();
        if self.length < minimum {
            return Err(Error::TooShortForType {
                descriptor_type: self.descriptor_type,
                length: self.length,
                minimum,
            });
        }
        let b = self.bytes;
        Ok(match self.descriptor_type {
            DescriptorType::Device => DescriptorView::Device(DeviceDescriptor::parse(b)?),
            DescriptorType::Configuration | DescriptorType::OtherSpeedConfiguration => {
                DescriptorView::Configuration(ConfigurationDescriptor::parse(b)?)
            }
            DescriptorType::Interface => DescriptorView::Interface(InterfaceDescriptor::parse(b)?),
            DescriptorType::Endpoint => DescriptorView::Endpoint(EndpointDescriptor::parse(b)?),
            DescriptorType::InterfaceAssociation => {
                DescriptorView::InterfaceAssociation(InterfaceAssociationDescriptor::parse(b)?)
            }
            DescriptorType::String => DescriptorView::String(StringDescriptorHeader::parse(b)?),
            DescriptorType::Bos => DescriptorView::Bos(BosDescriptor::parse(b)?),
            _ => DescriptorView::Other(*self),
        })
    }
}

/// Typed view of one descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DescriptorView<'a> {
    /// Device descriptor.
    Device(DeviceDescriptor),
    /// Configuration or other-speed configuration header.
    Configuration(ConfigurationDescriptor),
    /// Interface descriptor.
    Interface(InterfaceDescriptor),
    /// Endpoint descriptor.
    Endpoint(EndpointDescriptor),
    /// Interface association descriptor.
    InterfaceAssociation(InterfaceAssociationDescriptor),
    /// String descriptor header (content is not decoded).
    String(StringDescriptorHeader),
    /// BOS header (device capabilities are not decoded).
    Bos(BosDescriptor),
    /// Any other descriptor, preserved as raw bytes.
    Other(RawDescriptor<'a>),
}

/// Lazy iterator over consecutive descriptors in a byte slice.
///
/// Yields `Err` once and then stops (fused) when a descriptor declares
/// `bLength < 2` or runs past the end of the input. Each successful step
/// advances by at least two bytes, so the number of iterations is bounded by
/// `input.len() / 2 + 1`.
#[derive(Debug, Clone)]
pub struct Descriptors<'a> {
    input: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> Descriptors<'a> {
    /// Iterate over the descriptors in `input`, starting at offset 0.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            offset: 0,
            done: false,
        }
    }

    /// Offset of the next descriptor to be read.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }
}

/// Iterate over the descriptors in `input`. See [`Descriptors`].
#[must_use]
pub const fn descriptors(input: &[u8]) -> Descriptors<'_> {
    Descriptors::new(input)
}

impl<'a> Iterator for Descriptors<'a> {
    type Item = Result<RawDescriptor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let offset = self.offset;
        let Some(rest) = self.input.get(offset..) else {
            self.done = true;
            return None;
        };
        let Some(&length) = rest.first() else {
            self.done = true;
            return None;
        };
        if length < 2 {
            self.done = true;
            return Some(Err(Error::LengthTooSmall { offset, length }));
        }
        let overrun = Error::Overrun {
            offset,
            length,
            available: rest.len(),
        };
        let Some(bytes) = rest.get(..usize::from(length)) else {
            self.done = true;
            return Some(Err(overrun));
        };
        let Some(&type_code) = bytes.get(1) else {
            self.done = true;
            return Some(Err(overrun));
        };
        self.offset = offset.saturating_add(usize::from(length));
        Some(Ok(RawDescriptor {
            offset,
            length,
            descriptor_type: DescriptorType::from(type_code),
            bytes,
        }))
    }
}

impl FusedIterator for Descriptors<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_codes_round_trip() {
        for code in 0..=u8::MAX {
            assert_eq!(DescriptorType::from(code).code(), code);
        }
    }

    #[test]
    fn unknown_type_is_preserved() {
        assert_eq!(DescriptorType::from(0x77), DescriptorType::Unknown(0x77));
    }

    #[test]
    fn empty_input_yields_nothing() {
        assert!(descriptors(&[]).next().is_none());
    }

    #[test]
    fn walks_two_descriptors() {
        // [len=2, type=0x24] [len=3, type=0x25, 0xAA]
        let input = [0x02, 0x24, 0x03, 0x25, 0xAA];
        let mut it = descriptors(&input);
        let a = it.next().unwrap().unwrap();
        assert_eq!((a.offset(), a.length()), (0, 2));
        assert_eq!(a.descriptor_type(), DescriptorType::ClassSpecificInterface);
        assert!(a.body().is_empty());
        let b = it.next().unwrap().unwrap();
        assert_eq!((b.offset(), b.length()), (2, 3));
        assert_eq!(b.body(), &[0xAA]);
        assert!(it.next().is_none());
    }

    #[test]
    fn zero_length_stops_with_error() {
        let input = [0x00, 0x04, 0x09, 0x04];
        let mut it = descriptors(&input);
        assert_eq!(
            it.next(),
            Some(Err(Error::LengthTooSmall {
                offset: 0,
                length: 0
            }))
        );
        assert!(it.next().is_none());
    }

    #[test]
    fn length_one_stops_with_error() {
        let mut it = descriptors(&[0x01]);
        assert_eq!(
            it.next(),
            Some(Err(Error::LengthTooSmall {
                offset: 0,
                length: 1
            }))
        );
        assert!(it.next().is_none());
    }

    #[test]
    fn overrun_is_reported_with_available_bytes() {
        // Second descriptor claims 9 bytes, only 3 remain.
        let input = [0x02, 0x24, 0x09, 0x04, 0x00];
        let mut it = descriptors(&input);
        assert!(it.next().unwrap().is_ok());
        assert_eq!(
            it.next(),
            Some(Err(Error::Overrun {
                offset: 2,
                length: 9,
                available: 3
            }))
        );
        assert!(it.next().is_none());
    }

    #[test]
    fn view_of_short_interface_is_error() {
        // bLength 4 interface (minimum 9).
        let input = [0x04, 0x04, 0x00, 0x00];
        let raw = descriptors(&input).next().unwrap().unwrap();
        assert_eq!(
            raw.view(),
            Err(Error::TooShortForType {
                descriptor_type: DescriptorType::Interface,
                length: 4,
                minimum: 9
            })
        );
    }

    #[test]
    fn view_of_class_specific_is_other() {
        let input = [0x03, 0x24, 0x01];
        let raw = descriptors(&input).next().unwrap().unwrap();
        assert!(matches!(raw.view(), Ok(DescriptorView::Other(_))));
    }
}
