//! Typed findings and the bounded findings sink.

use core::fmt;

use crate::class::{ClassTriple, UsbClass};
use crate::descriptor::DescriptorType;
use crate::speed::Speed;
use crate::views::TransferType;

/// How a finding should be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational; nothing is wrong.
    Info,
    /// Security policy heuristic: legal, may be benign, needs human review.
    Review,
    /// Legal or tolerated by hosts, but inconsistent or suspicious.
    Warning,
    /// Violates USB 2.0 chapter 9 (or the cited class specification).
    Error,
}

/// Which string-index field a [`FindingKind::StringIndexOutOfRange`] refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StringField {
    /// Device `iManufacturer`.
    Manufacturer,
    /// Device `iProduct`.
    Product,
    /// Device `iSerialNumber`.
    SerialNumber,
    /// Configuration `iConfiguration`.
    Configuration,
    /// Interface `iInterface`.
    Interface,
    /// Interface association `iFunction`.
    Function,
}

/// What was found. Every variant carries only descriptor field values, never
/// string contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    // ----- structure ------------------------------------------------------
    /// `bLength < 2`; the walk stopped here.
    DescriptorLengthTooSmall {
        /// Declared `bLength`.
        length: u8,
    },
    /// `bLength` runs past the end of the walked bytes; the walk stopped here.
    DescriptorTruncated {
        /// Declared `bLength`.
        length: u8,
        /// Bytes remaining.
        available: usize,
    },
    /// `bLength` below the standard size; the typed fields are not trusted.
    DescriptorShorterThanStandard {
        /// Descriptor type.
        descriptor_type: DescriptorType,
        /// Declared `bLength`.
        length: u8,
        /// Minimum length.
        minimum: u8,
    },
    /// `bLength` above the standard size (hosts ignore the extra bytes).
    DescriptorLongerThanStandard {
        /// Descriptor type.
        descriptor_type: DescriptorType,
        /// Declared `bLength`.
        length: u8,
        /// Standard length.
        standard: u8,
    },
    /// A descriptor type that does not belong inside a configuration blob
    /// (device, configuration, string, BOS, device qualifier, …).
    UnexpectedDescriptorType {
        /// Descriptor type.
        descriptor_type: DescriptorType,
    },
    /// Supplied bytes continue after the device descriptor.
    TrailingBytes {
        /// Number of extra bytes.
        count: usize,
    },
    /// `wTotalLength` is larger than the supplied blob.
    TotalLengthExceedsInput {
        /// Declared `wTotalLength`.
        declared: u16,
        /// Supplied bytes.
        available: usize,
    },
    /// `wTotalLength` is smaller than the supplied blob; the rest is not walked.
    TotalLengthShorterThanInput {
        /// Declared `wTotalLength`.
        declared: u16,
        /// Supplied bytes.
        available: usize,
    },
    /// `wTotalLength` is smaller than the 9-byte header.
    TotalLengthTooSmall {
        /// Declared `wTotalLength`.
        declared: u16,
    },
    // ----- device ---------------------------------------------------------
    /// `bcdUSB` contains a nibble above 9.
    InvalidBcdUsb {
        /// Raw `bcdUSB`.
        bcd_usb: u16,
    },
    /// `bMaxPacketSize0` is not allowed (for the speed, if supplied).
    InvalidMaxPacketSize0 {
        /// Raw value.
        value: u8,
        /// Speed supplied by the caller.
        speed: Option<Speed>,
    },
    /// `bMaxPacketSize0` is the SuperSpeed exponent 9 but `bcdUSB < 0x0300`.
    MaxPacketSize0BcdMismatch {
        /// Raw value.
        value: u8,
        /// Raw `bcdUSB`.
        bcd_usb: u16,
    },
    /// `bcdUSB` is too old for the operating speed (high speed needs ≥ 2.00,
    /// SuperSpeed needs ≥ 3.00).
    BcdUsbSpeedMismatch {
        /// Raw `bcdUSB`.
        bcd_usb: u16,
        /// Speed supplied by the caller.
        speed: Speed,
    },
    /// `bNumConfigurations` is 0.
    NoConfigurations,
    /// A string index exceeds the caller-supplied maximum.
    StringIndexOutOfRange {
        /// Field holding the index.
        field: StringField,
        /// Index value.
        index: u8,
        /// Caller-supplied highest valid index.
        max: u8,
    },
    // ----- configuration ----------------------------------------------------
    /// `bConfigurationValue` is 0 (0 means "not configured" in SET_CONFIGURATION).
    ConfigurationValueZero,
    /// `bmAttributes` bit 7 is clear or reserved bits 4..0 are set.
    ReservedConfigurationAttributes {
        /// Raw `bmAttributes`.
        attributes: u8,
    },
    /// `bNumInterfaces` differs from the number of distinct interface numbers.
    InterfaceCountMismatch {
        /// Declared `bNumInterfaces`.
        declared: u8,
        /// Distinct interface numbers found.
        found: u16,
    },
    /// `bInterfaceNumber` is not below `bNumInterfaces`.
    InterfaceNumberOutOfRange {
        /// Interface number.
        interface: u8,
        /// Declared `bNumInterfaces`.
        declared: u8,
    },
    /// Alternate setting 0 of the same interface number appears twice.
    DuplicateInterface {
        /// Interface number.
        interface: u8,
    },
    /// A non-zero alternate setting appears before alternate setting 0.
    AlternateWithoutDefault {
        /// Interface number.
        interface: u8,
        /// Alternate setting.
        alternate: u8,
    },
    /// `bNumEndpoints` differs from the endpoint descriptors that follow.
    EndpointCountMismatch {
        /// Interface number.
        interface: u8,
        /// Alternate setting.
        alternate: u8,
        /// Declared `bNumEndpoints`.
        declared: u8,
        /// Endpoint descriptors found.
        found: u16,
    },
    /// Endpoint descriptor before any interface descriptor.
    EndpointOutsideInterface {
        /// `bEndpointAddress`.
        address: u8,
    },
    /// Endpoint number 0 described by an endpoint descriptor (endpoint 0 is
    /// never described, USB 2.0 §9.6.6).
    EndpointNumberZero {
        /// `bEndpointAddress`.
        address: u8,
    },
    /// Reserved address bits 6..4 set.
    ReservedEndpointAddressBits {
        /// `bEndpointAddress`.
        address: u8,
    },
    /// Same endpoint address used twice in one alternate setting or by two
    /// different interfaces.
    DuplicateEndpointAddress {
        /// `bEndpointAddress`.
        address: u8,
        /// Interface number of the second use.
        interface: u8,
    },
    /// Reserved `bmAttributes` bits set (bits 7..6 always; bits 5..2 for
    /// non-isochronous; usage type 3 for isochronous).
    ReservedEndpointAttributeBits {
        /// `bEndpointAddress`.
        address: u8,
        /// Raw `bmAttributes`.
        attributes: u8,
    },
    /// Reserved `wMaxPacketSize` bits 15..13 set.
    ReservedMaxPacketBits {
        /// `bEndpointAddress`.
        address: u8,
        /// Raw `wMaxPacketSize`.
        raw: u16,
    },
    /// Transfer type does not exist at this speed.
    TransferTypeNotAllowedAtSpeed {
        /// `bEndpointAddress`.
        address: u8,
        /// Transfer type.
        transfer: TransferType,
        /// Speed supplied by the caller.
        speed: Speed,
    },
    /// Maximum packet size not allowed for the transfer type (and speed).
    InvalidMaxPacketSize {
        /// `bEndpointAddress`.
        address: u8,
        /// Transfer type.
        transfer: TransferType,
        /// Speed supplied by the caller.
        speed: Option<Speed>,
        /// Size in bytes (bits 10..0).
        size: u16,
    },
    /// Additional-transactions bits (12..11) reserved, not allowed, or
    /// inconsistent with the size (USB 2.0 Table 9-14).
    InvalidAdditionalTransactions {
        /// `bEndpointAddress`.
        address: u8,
        /// Raw `wMaxPacketSize`.
        raw: u16,
    },
    /// `bInterval` out of range for the transfer type (and speed).
    InvalidInterval {
        /// `bEndpointAddress`.
        address: u8,
        /// Transfer type.
        transfer: TransferType,
        /// Speed supplied by the caller.
        speed: Option<Speed>,
        /// Raw `bInterval`.
        interval: u8,
    },
    /// Interface association with `bInterfaceCount` 0.
    InterfaceAssociationEmpty {
        /// `bFirstInterface`.
        first_interface: u8,
    },
    /// Interface association range reaches past `bNumInterfaces`.
    InterfaceAssociationOutOfRange {
        /// `bFirstInterface`.
        first_interface: u8,
        /// `bInterfaceCount`.
        interface_count: u8,
        /// Declared `bNumInterfaces`.
        declared: u8,
    },
    /// The interface following an association is not its `bFirstInterface`
    /// (`found` is `None` if no interface followed).
    InterfaceAssociationMismatch {
        /// `bFirstInterface`.
        first_interface: u8,
        /// Interface number that followed, if any.
        found: Option<u8>,
    },
    // ----- policy (review) -------------------------------------------------
    /// A keyboard interface and a mass-storage or CDC interface in one
    /// configuration ("BadUSB-like" combination), not fully allowlisted.
    KeyboardWithStorageOrCdc {
        /// First keyboard interface number.
        keyboard_interface: u8,
        /// First mass-storage/CDC interface number.
        other_interface: u8,
        /// Class of that interface.
        other_class: UsbClass,
    },
    /// Vendor-specific (0xFF) interface not in the expected-class allowlist.
    VendorSpecificInterface {
        /// Interface number.
        interface: u8,
        /// Alternate setting.
        alternate: u8,
        /// Class triple.
        class: ClassTriple,
    },
    /// Vendor-specific (0xFF) device class not in the expected-class allowlist.
    VendorSpecificDevice {
        /// Class triple.
        class: ClassTriple,
    },
    /// Device Firmware Upgrade interface (0xFE/0x01) not in the allowlist.
    DfuInterface {
        /// Interface number.
        interface: u8,
        /// Class triple (protocol 1 = runtime, 2 = DFU mode).
        class: ClassTriple,
    },
    /// Interface class triple not matched by a non-empty allowlist.
    InterfaceNotAllowlisted {
        /// Interface number.
        interface: u8,
        /// Alternate setting.
        alternate: u8,
        /// Class triple.
        class: ClassTriple,
    },
    /// Interface class code not assigned in the USB-IF table known to this crate.
    UnassignedClassCode {
        /// Interface number.
        interface: u8,
        /// Raw class code.
        class: u8,
    },
}

impl FindingKind {
    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::DescriptorLongerThanStandard { .. }
            | Self::TrailingBytes { .. }
            | Self::UnassignedClassCode { .. } => Severity::Info,
            Self::KeyboardWithStorageOrCdc { .. }
            | Self::VendorSpecificInterface { .. }
            | Self::VendorSpecificDevice { .. }
            | Self::DfuInterface { .. }
            | Self::InterfaceNotAllowlisted { .. } => Severity::Review,
            Self::TotalLengthShorterThanInput { .. }
            | Self::BcdUsbSpeedMismatch { .. }
            | Self::ConfigurationValueZero
            | Self::ReservedConfigurationAttributes { .. }
            | Self::InterfaceNumberOutOfRange { .. }
            | Self::AlternateWithoutDefault { .. }
            | Self::ReservedEndpointAttributeBits { .. }
            | Self::InterfaceAssociationOutOfRange { .. }
            | Self::InterfaceAssociationMismatch { .. } => Severity::Warning,
            Self::DescriptorLengthTooSmall { .. }
            | Self::DescriptorTruncated { .. }
            | Self::DescriptorShorterThanStandard { .. }
            | Self::UnexpectedDescriptorType { .. }
            | Self::TotalLengthExceedsInput { .. }
            | Self::TotalLengthTooSmall { .. }
            | Self::InvalidBcdUsb { .. }
            | Self::InvalidMaxPacketSize0 { .. }
            | Self::MaxPacketSize0BcdMismatch { .. }
            | Self::NoConfigurations
            | Self::StringIndexOutOfRange { .. }
            | Self::InterfaceCountMismatch { .. }
            | Self::DuplicateInterface { .. }
            | Self::EndpointCountMismatch { .. }
            | Self::EndpointOutsideInterface { .. }
            | Self::EndpointNumberZero { .. }
            | Self::ReservedEndpointAddressBits { .. }
            | Self::DuplicateEndpointAddress { .. }
            | Self::ReservedMaxPacketBits { .. }
            | Self::TransferTypeNotAllowedAtSpeed { .. }
            | Self::InvalidMaxPacketSize { .. }
            | Self::InvalidAdditionalTransactions { .. }
            | Self::InvalidInterval { .. }
            | Self::InterfaceAssociationEmpty { .. } => Severity::Error,
        }
    }

    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::DescriptorLengthTooSmall { .. } => "usb.descriptor_length_too_small",
            Self::DescriptorTruncated { .. } => "usb.descriptor_truncated",
            Self::DescriptorShorterThanStandard { .. } => "usb.descriptor_shorter_than_standard",
            Self::DescriptorLongerThanStandard { .. } => "usb.descriptor_longer_than_standard",
            Self::UnexpectedDescriptorType { .. } => "usb.unexpected_descriptor_type",
            Self::TrailingBytes { .. } => "usb.trailing_bytes",
            Self::TotalLengthExceedsInput { .. } => "usb.total_length_exceeds_input",
            Self::TotalLengthShorterThanInput { .. } => "usb.total_length_shorter_than_input",
            Self::TotalLengthTooSmall { .. } => "usb.total_length_too_small",
            Self::InvalidBcdUsb { .. } => "usb.invalid_bcd_usb",
            Self::InvalidMaxPacketSize0 { .. } => "usb.invalid_max_packet_size0",
            Self::MaxPacketSize0BcdMismatch { .. } => "usb.max_packet_size0_bcd_mismatch",
            Self::BcdUsbSpeedMismatch { .. } => "usb.bcd_usb_speed_mismatch",
            Self::NoConfigurations => "usb.no_configurations",
            Self::StringIndexOutOfRange { .. } => "usb.string_index_out_of_range",
            Self::ConfigurationValueZero => "usb.configuration_value_zero",
            Self::ReservedConfigurationAttributes { .. } => "usb.reserved_configuration_attributes",
            Self::InterfaceCountMismatch { .. } => "usb.interface_count_mismatch",
            Self::InterfaceNumberOutOfRange { .. } => "usb.interface_number_out_of_range",
            Self::DuplicateInterface { .. } => "usb.duplicate_interface",
            Self::AlternateWithoutDefault { .. } => "usb.alternate_without_default",
            Self::EndpointCountMismatch { .. } => "usb.endpoint_count_mismatch",
            Self::EndpointOutsideInterface { .. } => "usb.endpoint_outside_interface",
            Self::EndpointNumberZero { .. } => "usb.endpoint_number_zero",
            Self::ReservedEndpointAddressBits { .. } => "usb.reserved_endpoint_address_bits",
            Self::DuplicateEndpointAddress { .. } => "usb.duplicate_endpoint_address",
            Self::ReservedEndpointAttributeBits { .. } => "usb.reserved_endpoint_attribute_bits",
            Self::ReservedMaxPacketBits { .. } => "usb.reserved_max_packet_bits",
            Self::TransferTypeNotAllowedAtSpeed { .. } => "usb.transfer_type_not_allowed_at_speed",
            Self::InvalidMaxPacketSize { .. } => "usb.invalid_max_packet_size",
            Self::InvalidAdditionalTransactions { .. } => "usb.invalid_additional_transactions",
            Self::InvalidInterval { .. } => "usb.invalid_interval",
            Self::InterfaceAssociationEmpty { .. } => "usb.interface_association_empty",
            Self::InterfaceAssociationOutOfRange { .. } => "usb.interface_association_out_of_range",
            Self::InterfaceAssociationMismatch { .. } => "usb.interface_association_mismatch",
            Self::KeyboardWithStorageOrCdc { .. } => "usb.policy.keyboard_with_storage_or_cdc",
            Self::VendorSpecificInterface { .. } => "usb.policy.vendor_specific_interface",
            Self::VendorSpecificDevice { .. } => "usb.policy.vendor_specific_device",
            Self::DfuInterface { .. } => "usb.policy.dfu_interface",
            Self::InterfaceNotAllowlisted { .. } => "usb.policy.interface_not_allowlisted",
            Self::UnassignedClassCode { .. } => "usb.policy.unassigned_class_code",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DescriptorLengthTooSmall { length } => {
                write!(f, "descriptor bLength {length} is below 2; walk stopped")
            }
            Self::DescriptorTruncated { length, available } => write!(
                f,
                "descriptor bLength {length} exceeds the {available} remaining bytes; walk stopped"
            ),
            Self::DescriptorShorterThanStandard {
                descriptor_type,
                length,
                minimum,
            } => write!(
                f,
                "{descriptor_type:?} descriptor bLength {length} is below the standard {minimum}"
            ),
            Self::DescriptorLongerThanStandard {
                descriptor_type,
                length,
                standard,
            } => write!(
                f,
                "{descriptor_type:?} descriptor bLength {length} exceeds the standard {standard}"
            ),
            Self::UnexpectedDescriptorType { descriptor_type } => write!(
                f,
                "{descriptor_type:?} descriptor does not belong in a configuration"
            ),
            Self::TrailingBytes { count } => {
                write!(f, "{count} bytes follow the device descriptor")
            }
            Self::TotalLengthExceedsInput {
                declared,
                available,
            } => write!(
                f,
                "wTotalLength {declared} exceeds the {available} supplied bytes"
            ),
            Self::TotalLengthShorterThanInput {
                declared,
                available,
            } => write!(
                f,
                "wTotalLength {declared} is shorter than the {available} supplied bytes"
            ),
            Self::TotalLengthTooSmall { declared } => {
                write!(f, "wTotalLength {declared} is below the 9-byte header")
            }
            Self::InvalidBcdUsb { bcd_usb } => {
                write!(f, "bcdUSB {bcd_usb:#06x} is not binary-coded decimal")
            }
            Self::InvalidMaxPacketSize0 { value, speed } => {
                write!(f, "bMaxPacketSize0 {value} is invalid (speed {speed:?})")
            }
            Self::MaxPacketSize0BcdMismatch { value, bcd_usb } => write!(
                f,
                "bMaxPacketSize0 {value} (SuperSpeed exponent) with bcdUSB {bcd_usb:#06x}"
            ),
            Self::BcdUsbSpeedMismatch { bcd_usb, speed } => {
                write!(f, "bcdUSB {bcd_usb:#06x} is too low for {speed:?} speed")
            }
            Self::NoConfigurations => f.write_str("bNumConfigurations is 0"),
            Self::StringIndexOutOfRange { field, index, max } => write!(
                f,
                "{field:?} string index {index} exceeds the highest valid index {max}"
            ),
            Self::ConfigurationValueZero => f.write_str("bConfigurationValue is 0"),
            Self::ReservedConfigurationAttributes { attributes } => write!(
                f,
                "configuration bmAttributes {attributes:#04x} violates reserved bits"
            ),
            Self::InterfaceCountMismatch { declared, found } => write!(
                f,
                "bNumInterfaces {declared} but {found} distinct interfaces found"
            ),
            Self::InterfaceNumberOutOfRange {
                interface,
                declared,
            } => write!(
                f,
                "interface number {interface} is not below bNumInterfaces {declared}"
            ),
            Self::DuplicateInterface { interface } => {
                write!(f, "interface {interface} alternate setting 0 appears twice")
            }
            Self::AlternateWithoutDefault {
                interface,
                alternate,
            } => write!(
                f,
                "interface {interface} alternate setting {alternate} precedes alternate setting 0"
            ),
            Self::EndpointCountMismatch {
                interface,
                alternate,
                declared,
                found,
            } => write!(
                f,
                "interface {interface}/{alternate} declares {declared} endpoints, {found} found"
            ),
            Self::EndpointOutsideInterface { address } => write!(
                f,
                "endpoint {address:#04x} appears before any interface"
            ),
            Self::EndpointNumberZero { address } => {
                write!(f, "endpoint descriptor {address:#04x} describes endpoint 0")
            }
            Self::ReservedEndpointAddressBits { address } => write!(
                f,
                "endpoint address {address:#04x} sets reserved bits 6..4"
            ),
            Self::DuplicateEndpointAddress { address, interface } => write!(
                f,
                "endpoint address {address:#04x} reused (interface {interface})"
            ),
            Self::ReservedEndpointAttributeBits {
                address,
                attributes,
            } => write!(
                f,
                "endpoint {address:#04x} bmAttributes {attributes:#04x} sets reserved bits"
            ),
            Self::ReservedMaxPacketBits { address, raw } => write!(
                f,
                "endpoint {address:#04x} wMaxPacketSize {raw:#06x} sets reserved bits 15..13"
            ),
            Self::TransferTypeNotAllowedAtSpeed {
                address,
                transfer,
                speed,
            } => write!(
                f,
                "endpoint {address:#04x}: {transfer:?} transfers do not exist at {speed:?} speed"
            ),
            Self::InvalidMaxPacketSize {
                address,
                transfer,
                speed,
                size,
            } => write!(
                f,
                "endpoint {address:#04x}: {transfer:?} max packet size {size} invalid (speed {speed:?})"
            ),
            Self::InvalidAdditionalTransactions { address, raw } => write!(
                f,
                "endpoint {address:#04x}: wMaxPacketSize {raw:#06x} has invalid additional-transaction bits"
            ),
            Self::InvalidInterval {
                address,
                transfer,
                speed,
                interval,
            } => write!(
                f,
                "endpoint {address:#04x}: {transfer:?} bInterval {interval} out of range (speed {speed:?})"
            ),
            Self::InterfaceAssociationEmpty { first_interface } => write!(
                f,
                "interface association at interface {first_interface} has bInterfaceCount 0"
            ),
            Self::InterfaceAssociationOutOfRange {
                first_interface,
                interface_count,
                declared,
            } => write!(
                f,
                "interface association {first_interface}+{interface_count} exceeds bNumInterfaces {declared}"
            ),
            Self::InterfaceAssociationMismatch {
                first_interface,
                found,
            } => write!(
                f,
                "interface association expects interface {first_interface}, found {found:?}"
            ),
            Self::KeyboardWithStorageOrCdc {
                keyboard_interface,
                other_interface,
                other_class,
            } => write!(
                f,
                "keyboard interface {keyboard_interface} combined with {other_class:?} interface {other_interface}; review against expected device function"
            ),
            Self::VendorSpecificInterface {
                interface,
                alternate,
                class,
            } => write!(
                f,
                "unexpected vendor-specific interface {interface}/{alternate} ({:#04x}/{:#04x}/{:#04x})",
                class.class, class.subclass, class.protocol
            ),
            Self::VendorSpecificDevice { class } => write!(
                f,
                "unexpected vendor-specific device class ({:#04x}/{:#04x}/{:#04x})",
                class.class, class.subclass, class.protocol
            ),
            Self::DfuInterface { interface, class } => write!(
                f,
                "firmware upgrade (DFU) interface {interface}, protocol {:#04x}; review update authorization",
                class.protocol
            ),
            Self::InterfaceNotAllowlisted {
                interface,
                alternate,
                class,
            } => write!(
                f,
                "interface {interface}/{alternate} class {:#04x}/{:#04x}/{:#04x} is not in the expected list",
                class.class, class.subclass, class.protocol
            ),
            Self::UnassignedClassCode { interface, class } => write!(
                f,
                "interface {interface} uses unassigned class code {class:#04x}"
            ),
        }
    }
}

/// One finding: what was found and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Finding {
    /// Byte offset in the supplied input of the descriptor the finding refers
    /// to (0 for whole-blob findings).
    pub offset: usize,
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    /// Severity of the finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{:?}] {} at offset {}: {}",
            self.kind.severity(),
            self.kind.code(),
            self.offset,
            self.kind
        )
    }
}

/// Bounded findings sink with capacity `N`.
///
/// When full, further findings are counted in [`Findings::dropped`] and
/// discarded; analysis continues. RAM: `N * size_of::<Option<Finding>>()`
/// plus two counters (estimate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Empty sink.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Record a finding. Returns `false` (and counts it as dropped) if full.
    pub fn push(&mut self, finding: Finding) -> bool {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no finding is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings discarded because the sink was full (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Highest severity among stored findings, if any.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }

    /// `true` if a stored finding satisfies `predicate`.
    pub fn any(&self, predicate: impl Fn(&FindingKind) -> bool) -> bool {
        self.iter().any(|f| predicate(&f.kind))
    }

    /// Remove all findings and reset the dropped counter.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn sample() -> Finding {
        Finding {
            offset: 9,
            kind: FindingKind::NoConfigurations,
        }
    }

    #[test]
    fn sink_capacity_and_dropped() {
        let mut f: Findings<2> = Findings::new();
        assert!(f.is_empty());
        assert!(f.push(sample()));
        assert!(f.push(sample()));
        assert!(!f.push(sample()));
        assert_eq!(f.len(), 2);
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.iter().count(), 2);
        f.clear();
        assert!(f.is_empty());
        assert_eq!(f.dropped(), 0);
    }

    #[test]
    fn zero_capacity_sink_only_counts() {
        let mut f: Findings<0> = Findings::new();
        assert!(!f.push(sample()));
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.max_severity(), None);
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Error > Severity::Warning);
        assert!(Severity::Warning > Severity::Review);
        assert!(Severity::Review > Severity::Info);
    }

    #[test]
    fn display_contains_code_and_offset() {
        let text = sample().to_string();
        assert!(text.contains("usb.no_configurations"));
        assert!(text.contains("offset 9"));
    }

    #[test]
    fn policy_kinds_are_review() {
        let k = FindingKind::DfuInterface {
            interface: 1,
            class: ClassTriple::new(0xFE, 0x01, 0x01),
        };
        assert_eq!(k.severity(), Severity::Review);
        assert!(k.code().starts_with("usb.policy."));
    }
}
