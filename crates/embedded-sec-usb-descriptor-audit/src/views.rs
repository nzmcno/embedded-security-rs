//! Typed, `Copy` views of standard descriptors (USB 2.0 §9.6). Multi-byte
//! fields are little-endian (USB 2.0 §8.1).
//!
//! The `parse` functions are lenient about `bLength`: they require the input
//! slice to hold the standard number of bytes and record the declared
//! `bLength` in `length` so that callers (and the audit functions) can report
//! a mismatch.

use crate::class::ClassTriple;
use crate::descriptor::DescriptorType;
use crate::error::Error;

/// Check `bDescriptorType` (if present) and borrow the first `N` bytes.
fn fixed<const N: usize>(bytes: &[u8], expected: DescriptorType) -> Result<&[u8; N], Error> {
    if let Some(&found) = bytes.get(1) {
        if found != expected.code() {
            return Err(Error::WrongDescriptorType {
                expected: expected.code(),
                found,
            });
        }
    }
    bytes.first_chunk::<N>().ok_or(Error::Truncated {
        needed: N,
        available: bytes.len(),
    })
}

/// Device descriptor, 18 bytes (USB 2.0 §9.6.1, Table 9-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DeviceDescriptor {
    /// Declared `bLength` (standard: 18).
    pub length: u8,
    /// `bcdUSB`, binary-coded decimal release number (e.g. 0x0200).
    pub bcd_usb: u16,
    /// `bDeviceClass`, `bDeviceSubClass`, `bDeviceProtocol`.
    pub class: ClassTriple,
    /// `bMaxPacketSize0`: bytes for USB 2.0 speeds, exponent (9 → 512) for
    /// SuperSpeed.
    pub max_packet_size0: u8,
    /// `idVendor`.
    pub vendor_id: u16,
    /// `idProduct`.
    pub product_id: u16,
    /// `bcdDevice`.
    pub bcd_device: u16,
    /// `iManufacturer` string index (0 = none).
    pub manufacturer_index: u8,
    /// `iProduct` string index (0 = none).
    pub product_index: u8,
    /// `iSerialNumber` string index (0 = none).
    pub serial_number_index: u8,
    /// `bNumConfigurations`.
    pub num_configurations: u8,
}

impl DeviceDescriptor {
    /// Standard length in bytes.
    pub const LENGTH: usize = 18;

    /// Parse the first 18 bytes of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] if byte 1 is not 0x01,
    /// [`Error::Truncated`] if fewer than 18 bytes are supplied.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 18] = fixed(bytes, DescriptorType::Device)?;
        Ok(Self {
            length: b[0],
            bcd_usb: u16::from_le_bytes([b[2], b[3]]),
            class: ClassTriple::new(b[4], b[5], b[6]),
            max_packet_size0: b[7],
            vendor_id: u16::from_le_bytes([b[8], b[9]]),
            product_id: u16::from_le_bytes([b[10], b[11]]),
            bcd_device: u16::from_le_bytes([b[12], b[13]]),
            manufacturer_index: b[14],
            product_index: b[15],
            serial_number_index: b[16],
            num_configurations: b[17],
        })
    }
}

/// Configuration or other-speed configuration header, 9 bytes
/// (USB 2.0 §9.6.3/§9.6.4, Table 9-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConfigurationDescriptor {
    /// Declared `bLength` (standard: 9).
    pub length: u8,
    /// [`DescriptorType::Configuration`] or
    /// [`DescriptorType::OtherSpeedConfiguration`].
    pub descriptor_type: DescriptorType,
    /// `wTotalLength`: bytes of the whole configuration blob.
    pub total_length: u16,
    /// `bNumInterfaces`.
    pub num_interfaces: u8,
    /// `bConfigurationValue`.
    pub configuration_value: u8,
    /// `iConfiguration` string index (0 = none).
    pub configuration_index: u8,
    /// `bmAttributes`.
    pub attributes: u8,
    /// `bMaxPower` in units of 2 mA (USB 2.0) or 8 mA (SuperSpeed).
    pub max_power: u8,
}

impl ConfigurationDescriptor {
    /// Standard length in bytes.
    pub const LENGTH: usize = 9;

    /// Parse the first 9 bytes of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] if byte 1 is neither 0x02 nor 0x07,
    /// [`Error::Truncated`] if fewer than 9 bytes are supplied.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let descriptor_type = match bytes.get(1) {
            Some(&0x07) => DescriptorType::OtherSpeedConfiguration,
            _ => DescriptorType::Configuration,
        };
        let b: &[u8; 9] = fixed(bytes, descriptor_type)?;
        Ok(Self {
            length: b[0],
            descriptor_type,
            total_length: u16::from_le_bytes([b[2], b[3]]),
            num_interfaces: b[4],
            configuration_value: b[5],
            configuration_index: b[6],
            attributes: b[7],
            max_power: b[8],
        })
    }

    /// `bmAttributes` bit 6.
    #[must_use]
    pub const fn self_powered(&self) -> bool {
        self.attributes & 0x40 != 0
    }

    /// `bmAttributes` bit 5.
    #[must_use]
    pub const fn remote_wakeup(&self) -> bool {
        self.attributes & 0x20 != 0
    }
}

/// Interface descriptor, 9 bytes (USB 2.0 §9.6.5, Table 9-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct InterfaceDescriptor {
    /// Declared `bLength` (standard: 9).
    pub length: u8,
    /// `bInterfaceNumber`.
    pub interface_number: u8,
    /// `bAlternateSetting`.
    pub alternate_setting: u8,
    /// `bNumEndpoints` (excluding endpoint 0).
    pub num_endpoints: u8,
    /// `bInterfaceClass`, `bInterfaceSubClass`, `bInterfaceProtocol`.
    pub class: ClassTriple,
    /// `iInterface` string index (0 = none).
    pub interface_index: u8,
}

impl InterfaceDescriptor {
    /// Standard length in bytes.
    pub const LENGTH: usize = 9;

    /// Parse the first 9 bytes of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] or [`Error::Truncated`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 9] = fixed(bytes, DescriptorType::Interface)?;
        Ok(Self {
            length: b[0],
            interface_number: b[2],
            alternate_setting: b[3],
            num_endpoints: b[4],
            class: ClassTriple::new(b[5], b[6], b[7]),
            interface_index: b[8],
        })
    }
}

/// Endpoint direction (`bEndpointAddress` bit 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Host to device.
    Out,
    /// Device to host.
    In,
}

/// Transfer type (`bmAttributes` bits 1..0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferType {
    /// 0b00.
    Control,
    /// 0b01.
    Isochronous,
    /// 0b10.
    Bulk,
    /// 0b11.
    Interrupt,
}

/// Endpoint descriptor, 7 bytes (USB 2.0 §9.6.6, Table 9-13). Audio class 1.0
/// endpoints append two bytes (`bLength` 9); the extra bytes are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct EndpointDescriptor {
    /// Declared `bLength` (standard: 7).
    pub length: u8,
    /// `bEndpointAddress`: bits 3..0 number, bits 6..4 reserved, bit 7 direction.
    pub address: u8,
    /// `bmAttributes`.
    pub attributes: u8,
    /// Raw `wMaxPacketSize` including the additional-transaction and reserved bits.
    pub max_packet_size: u16,
    /// `bInterval`.
    pub interval: u8,
}

impl EndpointDescriptor {
    /// Standard length in bytes.
    pub const LENGTH: usize = 7;

    /// Parse the first 7 bytes of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] or [`Error::Truncated`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 7] = fixed(bytes, DescriptorType::Endpoint)?;
        Ok(Self {
            length: b[0],
            address: b[2],
            attributes: b[3],
            max_packet_size: u16::from_le_bytes([b[4], b[5]]),
            interval: b[6],
        })
    }

    /// Endpoint number, bits 3..0 of the address.
    #[must_use]
    pub const fn number(&self) -> u8 {
        self.address & 0x0F
    }

    /// Direction, bit 7 of the address.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        if self.address & 0x80 != 0 {
            Direction::In
        } else {
            Direction::Out
        }
    }

    /// Transfer type, bits 1..0 of `bmAttributes`.
    #[must_use]
    pub const fn transfer_type(&self) -> TransferType {
        match self.attributes & 0x03 {
            0 => TransferType::Control,
            1 => TransferType::Isochronous,
            2 => TransferType::Bulk,
            _ => TransferType::Interrupt,
        }
    }

    /// Maximum packet size in bytes, bits 10..0 of `wMaxPacketSize`.
    #[must_use]
    pub const fn max_packet_bytes(&self) -> u16 {
        self.max_packet_size & 0x07FF
    }

    /// Additional transactions per microframe, bits 12..11 of
    /// `wMaxPacketSize` (high-speed periodic endpoints only; 3 is reserved).
    #[must_use]
    pub const fn additional_transactions(&self) -> u8 {
        // Masked to two bits, so the cast cannot truncate meaningful data.
        ((self.max_packet_size >> 11) & 0x03) as u8
    }
}

/// Interface association descriptor, 8 bytes (USB Interface Association
/// Descriptor ECN, Table 9-Z).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct InterfaceAssociationDescriptor {
    /// Declared `bLength` (standard: 8).
    pub length: u8,
    /// `bFirstInterface`.
    pub first_interface: u8,
    /// `bInterfaceCount`.
    pub interface_count: u8,
    /// `bFunctionClass`, `bFunctionSubClass`, `bFunctionProtocol`.
    pub function_class: ClassTriple,
    /// `iFunction` string index (0 = none).
    pub function_index: u8,
}

impl InterfaceAssociationDescriptor {
    /// Standard length in bytes.
    pub const LENGTH: usize = 8;

    /// Parse the first 8 bytes of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] or [`Error::Truncated`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 8] = fixed(bytes, DescriptorType::InterfaceAssociation)?;
        Ok(Self {
            length: b[0],
            first_interface: b[2],
            interface_count: b[3],
            function_class: ClassTriple::new(b[4], b[5], b[6]),
            function_index: b[7],
        })
    }
}

/// String descriptor header (USB 2.0 §9.6.7). The UTF-16LE content is not
/// decoded; only its size is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct StringDescriptorHeader {
    /// Declared `bLength`.
    pub length: u8,
    /// Bytes after the two header bytes that are present in the input (at
    /// most `bLength - 2`).
    pub payload_len: usize,
}

impl StringDescriptorHeader {
    /// Parse the header of a string descriptor.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] or [`Error::Truncated`] (fewer than two
    /// bytes).
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 2] = fixed(bytes, DescriptorType::String)?;
        let declared_payload = usize::from(b[0]).saturating_sub(2);
        let present = bytes.len().saturating_sub(2);
        Ok(Self {
            length: b[0],
            payload_len: declared_payload.min(present),
        })
    }

    /// Number of whole UTF-16 code units (or LANGIDs for string index 0).
    #[must_use]
    pub const fn code_units(&self) -> usize {
        self.payload_len / 2
    }

    /// `true` if the payload has an odd number of bytes (malformed UTF-16).
    #[must_use]
    pub const fn has_odd_payload(&self) -> bool {
        self.payload_len % 2 != 0
    }
}

/// BOS descriptor header, 5 bytes (USB 3.x §9.6.2). Device capabilities are
/// not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BosDescriptor {
    /// Declared `bLength` (standard: 5).
    pub length: u8,
    /// `wTotalLength` of the BOS and all device capabilities.
    pub total_length: u16,
    /// `bNumDeviceCaps`.
    pub num_device_caps: u8,
}

impl BosDescriptor {
    /// Standard length in bytes.
    pub const LENGTH: usize = 5;

    /// Parse the first 5 bytes of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongDescriptorType`] or [`Error::Truncated`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 5] = fixed(bytes, DescriptorType::Bos)?;
        Ok(Self {
            length: b[0],
            total_length: u16::from_le_bytes([b[2], b[3]]),
            num_device_caps: b[4],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Full-speed device, bcdUSB 2.00, class per interface, MPS0 64,
    /// placeholder IDs 0xFFFF/0x0001, strings 1/2/0, one configuration.
    const DEVICE: [u8; 18] = [
        0x12, // bLength 18
        0x01, // bDescriptorType DEVICE
        0x00, 0x02, // bcdUSB 0x0200 (LE)
        0x00, // bDeviceClass (per interface)
        0x00, // bDeviceSubClass
        0x00, // bDeviceProtocol
        0x40, // bMaxPacketSize0 64
        0xFF, 0xFF, // idVendor 0xFFFF (placeholder)
        0x01, 0x00, // idProduct 0x0001 (placeholder)
        0x00, 0x01, // bcdDevice 0x0100
        0x01, // iManufacturer
        0x02, // iProduct
        0x00, // iSerialNumber
        0x01, // bNumConfigurations
    ];

    #[test]
    fn device_fields_little_endian() {
        let d = DeviceDescriptor::parse(&DEVICE).unwrap();
        assert_eq!(d.length, 18);
        assert_eq!(d.bcd_usb, 0x0200);
        assert_eq!(d.max_packet_size0, 64);
        assert_eq!(d.vendor_id, 0xFFFF);
        assert_eq!(d.product_id, 0x0001);
        assert_eq!(d.bcd_device, 0x0100);
        assert_eq!(
            (d.manufacturer_index, d.product_index, d.serial_number_index),
            (1, 2, 0)
        );
        assert_eq!(d.num_configurations, 1);
    }

    #[test]
    fn device_truncated_at_every_length() {
        for n in 0..18 {
            let r = DeviceDescriptor::parse(&DEVICE[..n]);
            assert_eq!(
                r,
                Err(Error::Truncated {
                    needed: 18,
                    available: n
                }),
                "n = {n}"
            );
        }
    }

    #[test]
    fn device_wrong_type() {
        let mut d = DEVICE;
        d[1] = 0x02;
        assert_eq!(
            DeviceDescriptor::parse(&d),
            Err(Error::WrongDescriptorType {
                expected: 1,
                found: 2
            })
        );
    }

    #[test]
    fn configuration_accepts_other_speed() {
        // other-speed configuration, wTotalLength 0x0020, 1 interface, value 1.
        let c = [0x09, 0x07, 0x20, 0x00, 0x01, 0x01, 0x00, 0xC0, 0x32];
        let v = ConfigurationDescriptor::parse(&c).unwrap();
        assert_eq!(v.descriptor_type, DescriptorType::OtherSpeedConfiguration);
        assert_eq!(v.total_length, 0x20);
        assert!(v.self_powered());
        assert!(!v.remote_wakeup());
    }

    #[test]
    fn endpoint_accessors() {
        // EP 0x81 IN, interrupt, wMaxPacketSize 0x1400 → 1024 bytes, 2 extra
        // transactions (bits 12..11 = 0b10), bInterval 4.
        let e = [0x07, 0x05, 0x81, 0x03, 0x00, 0x14, 0x04];
        let v = EndpointDescriptor::parse(&e).unwrap();
        assert_eq!(v.number(), 1);
        assert_eq!(v.direction(), Direction::In);
        assert_eq!(v.transfer_type(), TransferType::Interrupt);
        assert_eq!(v.max_packet_bytes(), 1024);
        assert_eq!(v.additional_transactions(), 2);
        assert_eq!(v.interval, 4);
    }

    #[test]
    fn string_header_counts_units_and_odd_payload() {
        // bLength 7: 5 payload bytes → 2 whole code units, odd.
        let s = [0x07, 0x03, 0x41, 0x00, 0x42, 0x00, 0x43];
        let h = StringDescriptorHeader::parse(&s).unwrap();
        assert_eq!(h.payload_len, 5);
        assert_eq!(h.code_units(), 2);
        assert!(h.has_odd_payload());
    }

    #[test]
    fn string_header_payload_limited_by_input() {
        // bLength claims 10 but only 4 bytes supplied.
        let s = [0x0A, 0x03, 0x09, 0x04];
        let h = StringDescriptorHeader::parse(&s).unwrap();
        assert_eq!(h.payload_len, 2);
    }

    #[test]
    fn bos_header() {
        let b = [0x05, 0x0F, 0x16, 0x00, 0x02];
        let v = BosDescriptor::parse(&b).unwrap();
        assert_eq!(v.total_length, 0x16);
        assert_eq!(v.num_device_caps, 2);
    }

    #[test]
    fn iad_fields() {
        let a = [0x08, 0x0B, 0x00, 0x02, 0x02, 0x02, 0x01, 0x00];
        let v = InterfaceAssociationDescriptor::parse(&a).unwrap();
        assert_eq!((v.first_interface, v.interface_count), (0, 2));
        assert_eq!(v.function_class, ClassTriple::new(2, 2, 1));
    }
}
