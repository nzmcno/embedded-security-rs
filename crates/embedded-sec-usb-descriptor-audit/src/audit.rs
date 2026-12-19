//! Device and configuration audits (USB 2.0 chapter 9 checks plus policy).

use crate::class::UsbClass;
use crate::descriptor::{DescriptorType, DescriptorView, Descriptors, RawDescriptor};
use crate::error::Error;
use crate::finding::{Finding, FindingKind, Findings, StringField};
use crate::policy::AuditConfig;
use crate::rules::{self, PacketProblem};
use crate::speed::Speed;
use crate::views::{
    ConfigurationDescriptor, DeviceDescriptor, EndpointDescriptor, InterfaceAssociationDescriptor,
    InterfaceDescriptor, TransferType,
};

fn emit<const N: usize>(findings: &mut Findings<N>, offset: usize, kind: FindingKind) {
    // A full sink counts the finding as dropped; the audit continues.
    let _stored = findings.push(Finding { offset, kind });
}

fn check_string<const N: usize>(
    config: &AuditConfig<'_>,
    findings: &mut Findings<N>,
    offset: usize,
    field: StringField,
    index: u8,
) {
    if let Some(max) = config.max_string_index {
        // Index 0 means "no string" and can never exceed `max`.
        if index > max {
            emit(
                findings,
                offset,
                FindingKind::StringIndexOutOfRange { field, index, max },
            );
        }
    }
}

/// Audit an 18-byte device descriptor.
///
/// Checks `bLength`, trailing bytes, `bcdUSB` encoding, `bMaxPacketSize0`
/// against the speed and `bcdUSB`, `bcdUSB` against the speed,
/// `bNumConfigurations`, string indices and the vendor-specific device class
/// policy. All findings use offset 0 (the descriptor start).
///
/// # Errors
///
/// [`Error::Truncated`] if fewer than 18 bytes are supplied,
/// [`Error::WrongDescriptorType`] if byte 1 is not 0x01.
pub fn audit_device<const N: usize>(
    bytes: &[u8],
    config: &AuditConfig<'_>,
    findings: &mut Findings<N>,
) -> Result<DeviceDescriptor, Error> {
    let d = DeviceDescriptor::parse(bytes)?;
    let standard = DescriptorType::Device.minimum_length();

    if d.length < standard {
        emit(
            findings,
            0,
            FindingKind::DescriptorShorterThanStandard {
                descriptor_type: DescriptorType::Device,
                length: d.length,
                minimum: standard,
            },
        );
    } else if d.length > standard {
        emit(
            findings,
            0,
            FindingKind::DescriptorLongerThanStandard {
                descriptor_type: DescriptorType::Device,
                length: d.length,
                standard,
            },
        );
    }
    let consumed = usize::from(d.length).max(DeviceDescriptor::LENGTH);
    if bytes.len() > consumed {
        emit(
            findings,
            0,
            FindingKind::TrailingBytes {
                count: bytes.len() - consumed,
            },
        );
    }

    if !rules::bcd_valid(d.bcd_usb) {
        emit(findings, 0, FindingKind::InvalidBcdUsb { bcd_usb: d.bcd_usb });
    }
    if !rules::max_packet_size0_valid(config.speed, d.max_packet_size0) {
        emit(
            findings,
            0,
            FindingKind::InvalidMaxPacketSize0 {
                value: d.max_packet_size0,
                speed: config.speed,
            },
        );
    }
    if d.max_packet_size0 == 9 && d.bcd_usb < 0x0300 {
        emit(
            findings,
            0,
            FindingKind::MaxPacketSize0BcdMismatch {
                value: d.max_packet_size0,
                bcd_usb: d.bcd_usb,
            },
        );
    }
    if let Some(speed) = config.speed {
        let minimum_bcd: Option<u16> = match speed {
            Speed::Low | Speed::Full => None,
            Speed::High => Some(0x0200),
            Speed::Super | Speed::SuperPlus => Some(0x0300),
        };
        if let Some(minimum) = minimum_bcd {
            if d.bcd_usb < minimum {
                emit(
                    findings,
                    0,
                    FindingKind::BcdUsbSpeedMismatch {
                        bcd_usb: d.bcd_usb,
                        speed,
                    },
                );
            }
        }
    }
    if d.num_configurations == 0 {
        emit(findings, 0, FindingKind::NoConfigurations);
    }
    check_string(config, findings, 0, StringField::Manufacturer, d.manufacturer_index);
    check_string(config, findings, 0, StringField::Product, d.product_index);
    check_string(config, findings, 0, StringField::SerialNumber, d.serial_number_index);

    let policy = config.policy;
    if d.class.is_vendor_specific() && policy.review_vendor_specific && !policy.is_expected(d.class)
    {
        emit(findings, 0, FindingKind::VendorSpecificDevice { class: d.class });
    }
    Ok(d)
}

/// Summary of one configuration blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConfigurationSummary {
    /// The configuration header.
    pub header: ConfigurationDescriptor,
    /// Descriptors walked, including the header (saturating).
    pub descriptors: u16,
    /// Interface descriptors (all alternate settings).
    pub interface_descriptors: u16,
    /// Distinct `bInterfaceNumber` values.
    pub distinct_interfaces: u16,
    /// Endpoint descriptors.
    pub endpoints: u16,
    /// Interface association descriptors.
    pub interface_associations: u16,
    /// Class-specific, unknown, too-short or misplaced descriptors.
    pub other_descriptors: u16,
    /// A HID (class 0x03) interface is present.
    pub has_hid: bool,
    /// A keyboard interface is present (HID boot keyboard or caller-designated).
    pub has_keyboard: bool,
    /// A mass storage (0x08) interface is present.
    pub has_mass_storage: bool,
    /// A CDC control (0x02) or data (0x0A) interface is present.
    pub has_cdc: bool,
    /// A DFU (0xFE/0x01) interface is present.
    pub has_dfu: bool,
    /// A vendor-specific (0xFF) interface is present.
    pub has_vendor_specific: bool,
    /// `true` if the walk reached the end of the declared bytes without a
    /// structural error.
    pub complete: bool,
}

impl ConfigurationSummary {
    const fn new(header: ConfigurationDescriptor) -> Self {
        Self {
            header,
            descriptors: 0,
            interface_descriptors: 0,
            distinct_interfaces: 0,
            endpoints: 0,
            interface_associations: 0,
            other_descriptors: 0,
            has_hid: false,
            has_keyboard: false,
            has_mass_storage: false,
            has_cdc: false,
            has_dfu: false,
            has_vendor_specific: false,
            complete: true,
        }
    }
}

/// 256-bit set indexed by a `u8`.
#[derive(Clone, Copy)]
struct ByteSet([u32; 8]);

impl ByteSet {
    const fn new() -> Self {
        Self([0; 8])
    }

    /// Insert `n`; returns `true` if it was not present before.
    fn insert(&mut self, n: u8) -> bool {
        let bit = 1u32 << (n & 31);
        match self.0.get_mut(usize::from(n >> 5)) {
            Some(word) => {
                let fresh = *word & bit == 0;
                *word |= bit;
                fresh
            }
            None => false,
        }
    }

    fn contains(&self, n: u8) -> bool {
        let bit = 1u32 << (n & 31);
        self.0
            .get(usize::from(n >> 5))
            .is_some_and(|word| *word & bit != 0)
    }

    fn count(&self) -> u16 {
        let total: u32 = self.0.iter().map(|word| word.count_ones()).sum();
        u16::try_from(total).unwrap_or(u16::MAX)
    }
}

#[derive(Clone, Copy)]
struct CurrentInterface {
    number: u8,
    alternate: u8,
    declared_endpoints: u8,
    found_endpoints: u16,
    offset: usize,
}

struct ConfigAuditor<'r, 'p, const N: usize> {
    config: &'r AuditConfig<'p>,
    findings: &'r mut Findings<N>,
    summary: ConfigurationSummary,
    interfaces: ByteSet,
    defaults: ByteSet,
    current: Option<CurrentInterface>,
    /// Interface number that first used each endpoint address
    /// (index = number | direction << 4).
    endpoint_owner: [Option<u8>; 32],
    /// Endpoint addresses used by the current alternate setting.
    alt_endpoints: u32,
    /// `(bFirstInterface, offset)` of an association awaiting its first interface.
    pending_association: Option<(u8, usize)>,
    keyboard: Option<u8>,
    keyboard_unexpected: bool,
    storage_or_cdc: Option<(u8, UsbClass)>,
    storage_or_cdc_unexpected: bool,
}

impl<'r, 'p, const N: usize> ConfigAuditor<'r, 'p, N> {
    fn new(
        config: &'r AuditConfig<'p>,
        findings: &'r mut Findings<N>,
        header: ConfigurationDescriptor,
    ) -> Self {
        Self {
            config,
            findings,
            summary: ConfigurationSummary::new(header),
            interfaces: ByteSet::new(),
            defaults: ByteSet::new(),
            current: None,
            endpoint_owner: [None; 32],
            alt_endpoints: 0,
            pending_association: None,
            keyboard: None,
            keyboard_unexpected: false,
            storage_or_cdc: None,
            storage_or_cdc_unexpected: false,
        }
    }

    fn emit(&mut self, offset: usize, kind: FindingKind) {
        emit(&mut *self.findings, offset, kind);
    }

    fn header_checks(&mut self) {
        let header = self.summary.header;
        if header.configuration_value == 0 {
            self.emit(0, FindingKind::ConfigurationValueZero);
        }
        // USB 2.0 Table 9-10: D7 reserved (set to one), D4..D0 reserved (zero).
        if header.attributes & 0x80 == 0 || header.attributes & 0x1F != 0 {
            self.emit(
                0,
                FindingKind::ReservedConfigurationAttributes {
                    attributes: header.attributes,
                },
            );
        }
        check_string(
            self.config,
            self.findings,
            0,
            StringField::Configuration,
            header.configuration_index,
        );
    }

    /// Length checks shared by all descriptors. Returns `true` if the
    /// descriptor is long enough for its typed view.
    fn length_checks(&mut self, raw: &RawDescriptor<'_>) -> bool {
        let descriptor_type = raw.descriptor_type();
        let length = raw.length();
        let minimum = descriptor_type.minimum_length();
        if length < minimum {
            self.emit(
                raw.offset(),
                FindingKind::DescriptorShorterThanStandard {
                    descriptor_type,
                    length,
                    minimum,
                },
            );
            return false;
        }
        if let Some(standard) = descriptor_type.standard_length() {
            // Audio class 1.0 endpoints legitimately use 9 bytes.
            let audio_endpoint = descriptor_type == DescriptorType::Endpoint && length == 9;
            if length > standard && !audio_endpoint {
                self.emit(
                    raw.offset(),
                    FindingKind::DescriptorLongerThanStandard {
                        descriptor_type,
                        length,
                        standard,
                    },
                );
            }
        }
        true
    }

    fn descriptor(&mut self, raw: &RawDescriptor<'_>) {
        let long_enough = self.length_checks(raw);
        let descriptor_type = raw.descriptor_type();
        let misplaced = matches!(
            descriptor_type,
            DescriptorType::Device
                | DescriptorType::Configuration
                | DescriptorType::OtherSpeedConfiguration
                | DescriptorType::String
                | DescriptorType::DeviceQualifier
                | DescriptorType::Bos
                | DescriptorType::DeviceCapability
        );
        if misplaced {
            self.emit(
                raw.offset(),
                FindingKind::UnexpectedDescriptorType { descriptor_type },
            );
        }
        if misplaced || !long_enough {
            self.summary.other_descriptors = self.summary.other_descriptors.saturating_add(1);
            return;
        }
        match raw.view() {
            Ok(DescriptorView::Interface(interface)) => self.interface(&interface, raw.offset()),
            Ok(DescriptorView::Endpoint(endpoint)) => self.endpoint(&endpoint, raw.offset()),
            Ok(DescriptorView::InterfaceAssociation(association)) => {
                self.association(&association, raw.offset());
            }
            Ok(_) | Err(_) => {
                self.summary.other_descriptors = self.summary.other_descriptors.saturating_add(1);
            }
        }
    }

    fn finish_interface(&mut self) {
        if let Some(current) = self.current.take() {
            if u16::from(current.declared_endpoints) != current.found_endpoints {
                self.emit(
                    current.offset,
                    FindingKind::EndpointCountMismatch {
                        interface: current.number,
                        alternate: current.alternate,
                        declared: current.declared_endpoints,
                        found: current.found_endpoints,
                    },
                );
            }
        }
    }

    fn interface(&mut self, interface: &InterfaceDescriptor, offset: usize) {
        self.finish_interface();
        self.summary.interface_descriptors = self.summary.interface_descriptors.saturating_add(1);
        let number = interface.interface_number;
        let alternate = interface.alternate_setting;
        let declared = self.summary.header.num_interfaces;

        if let Some((first_interface, _)) = self.pending_association.take() {
            if first_interface != number {
                self.emit(
                    offset,
                    FindingKind::InterfaceAssociationMismatch {
                        first_interface,
                        found: Some(number),
                    },
                );
            }
        }
        if number >= declared {
            self.emit(
                offset,
                FindingKind::InterfaceNumberOutOfRange {
                    interface: number,
                    declared,
                },
            );
        }
        let _first_use = self.interfaces.insert(number);
        if alternate == 0 {
            if !self.defaults.insert(number) {
                self.emit(offset, FindingKind::DuplicateInterface { interface: number });
            }
        } else if !self.defaults.contains(number) {
            self.emit(
                offset,
                FindingKind::AlternateWithoutDefault {
                    interface: number,
                    alternate,
                },
            );
        }
        check_string(
            self.config,
            self.findings,
            offset,
            StringField::Interface,
            interface.interface_index,
        );
        self.current = Some(CurrentInterface {
            number,
            alternate,
            declared_endpoints: interface.num_endpoints,
            found_endpoints: 0,
            offset,
        });
        self.alt_endpoints = 0;
        self.classify(interface, offset);
    }

    fn classify(&mut self, interface: &InterfaceDescriptor, offset: usize) {
        let policy = self.config.policy;
        let triple = interface.class;
        let number = interface.interface_number;
        let alternate = interface.alternate_setting;
        let expected = policy.is_expected(triple);

        if !policy.expected_classes.is_empty() && !expected {
            self.emit(
                offset,
                FindingKind::InterfaceNotAllowlisted {
                    interface: number,
                    alternate,
                    class: triple,
                },
            );
        }
        if triple.is_vendor_specific() {
            self.summary.has_vendor_specific = true;
            if policy.review_vendor_specific && !expected {
                self.emit(
                    offset,
                    FindingKind::VendorSpecificInterface {
                        interface: number,
                        alternate,
                        class: triple,
                    },
                );
            }
        }
        if triple.is_dfu() {
            self.summary.has_dfu = true;
            if policy.review_dfu && !expected {
                self.emit(
                    offset,
                    FindingKind::DfuInterface {
                        interface: number,
                        class: triple,
                    },
                );
            }
        }
        if policy.report_unassigned_class && !triple.usb_class().is_assigned() {
            self.emit(
                offset,
                FindingKind::UnassignedClassCode {
                    interface: number,
                    class: triple.class,
                },
            );
        }
        if triple.usb_class() == UsbClass::Hid {
            self.summary.has_hid = true;
        }
        if triple.is_hid_boot_keyboard() || policy.keyboard_interfaces.contains(&number) {
            self.summary.has_keyboard = true;
            if self.keyboard.is_none() {
                self.keyboard = Some(number);
            }
            if !expected {
                self.keyboard_unexpected = true;
            }
        }
        if triple.is_mass_storage() || triple.is_cdc() {
            if triple.is_mass_storage() {
                self.summary.has_mass_storage = true;
            } else {
                self.summary.has_cdc = true;
            }
            if self.storage_or_cdc.is_none() {
                self.storage_or_cdc = Some((number, triple.usb_class()));
            }
            if !expected {
                self.storage_or_cdc_unexpected = true;
            }
        }
    }

    fn endpoint(&mut self, endpoint: &EndpointDescriptor, offset: usize) {
        self.summary.endpoints = self.summary.endpoints.saturating_add(1);
        let address = endpoint.address;
        let owner = match self.current.as_mut() {
            Some(current) => {
                current.found_endpoints = current.found_endpoints.saturating_add(1);
                Some(current.number)
            }
            None => None,
        };
        if owner.is_none() {
            self.emit(offset, FindingKind::EndpointOutsideInterface { address });
        }
        if endpoint.number() == 0 {
            self.emit(offset, FindingKind::EndpointNumberZero { address });
        } else if let Some(interface) = owner {
            self.duplicate_check(address, interface, offset);
        }
        if address & 0x70 != 0 {
            self.emit(offset, FindingKind::ReservedEndpointAddressBits { address });
        }
        self.endpoint_fields(endpoint, offset);
    }

    fn duplicate_check(&mut self, address: u8, interface: u8, offset: usize) {
        // 0..=31: endpoint number in bits 3..0, direction in bit 4.
        let index = usize::from(address & 0x0F) | (usize::from(address >> 7) << 4);
        let bit = 1u32 << index;
        let same_alternate = self.alt_endpoints & bit != 0;
        self.alt_endpoints |= bit;
        let other_interface = match self.endpoint_owner.get_mut(index) {
            Some(slot) => match *slot {
                Some(previous) => previous != interface,
                None => {
                    *slot = Some(interface);
                    false
                }
            },
            None => false,
        };
        if same_alternate || other_interface {
            self.emit(
                offset,
                FindingKind::DuplicateEndpointAddress { address, interface },
            );
        }
    }

    fn endpoint_fields(&mut self, endpoint: &EndpointDescriptor, offset: usize) {
        let address = endpoint.address;
        let speed = self.config.speed;
        let transfer = endpoint.transfer_type();
        let attributes = endpoint.attributes;

        // USB 2.0 Table 9-13: bits 7..6 reserved; bits 5..2 reserved unless
        // isochronous (sync type 3..2, usage type 5..4 where 3 is reserved).
        // USB 3.x: interrupt endpoints use bits 5..4 as usage type (0, 1).
        let superspeed = speed.is_some_and(Speed::is_superspeed_family);
        let reserved = match transfer {
            TransferType::Isochronous => attributes & 0xC0 != 0 || (attributes >> 4) & 0x03 == 0x03,
            TransferType::Interrupt if superspeed || speed.is_none() => {
                attributes & 0xCC != 0 || (attributes >> 4) & 0x03 >= 2
            }
            _ => attributes & 0xFC != 0,
        };
        if reserved {
            self.emit(
                offset,
                FindingKind::ReservedEndpointAttributeBits {
                    address,
                    attributes,
                },
            );
        }

        let raw = endpoint.max_packet_size;
        if raw & 0xE000 != 0 {
            self.emit(offset, FindingKind::ReservedMaxPacketBits { address, raw });
        }
        let size = endpoint.max_packet_bytes();
        match rules::check_max_packet(transfer, speed, size, endpoint.additional_transactions()) {
            Some(PacketProblem::NotAllowedAtSpeed) => {
                if let Some(speed) = speed {
                    self.emit(
                        offset,
                        FindingKind::TransferTypeNotAllowedAtSpeed {
                            address,
                            transfer,
                            speed,
                        },
                    );
                }
            }
            Some(PacketProblem::InvalidSize) => self.emit(
                offset,
                FindingKind::InvalidMaxPacketSize {
                    address,
                    transfer,
                    speed,
                    size,
                },
            ),
            Some(PacketProblem::InvalidAdditionalTransactions) => self.emit(
                offset,
                FindingKind::InvalidAdditionalTransactions { address, raw },
            ),
            None => {}
        }
        if !rules::interval_valid(transfer, speed, endpoint.interval) {
            self.emit(
                offset,
                FindingKind::InvalidInterval {
                    address,
                    transfer,
                    speed,
                    interval: endpoint.interval,
                },
            );
        }
    }

    fn association(&mut self, association: &InterfaceAssociationDescriptor, offset: usize) {
        self.finish_interface();
        self.summary.interface_associations =
            self.summary.interface_associations.saturating_add(1);
        if let Some((first_interface, previous_offset)) = self.pending_association.take() {
            self.emit(
                previous_offset,
                FindingKind::InterfaceAssociationMismatch {
                    first_interface,
                    found: None,
                },
            );
        }
        let first_interface = association.first_interface;
        let interface_count = association.interface_count;
        let declared = self.summary.header.num_interfaces;
        if interface_count == 0 {
            self.emit(offset, FindingKind::InterfaceAssociationEmpty { first_interface });
        } else if u16::from(first_interface) + u16::from(interface_count) > u16::from(declared) {
            self.emit(
                offset,
                FindingKind::InterfaceAssociationOutOfRange {
                    first_interface,
                    interface_count,
                    declared,
                },
            );
        }
        self.pending_association = Some((first_interface, offset));
        check_string(
            self.config,
            self.findings,
            offset,
            StringField::Function,
            association.function_index,
        );
    }

    fn finish(mut self) -> ConfigurationSummary {
        if self.summary.complete {
            self.finish_interface();
            if let Some((first_interface, offset)) = self.pending_association.take() {
                self.emit(
                    offset,
                    FindingKind::InterfaceAssociationMismatch {
                        first_interface,
                        found: None,
                    },
                );
            }
        }
        let found = self.interfaces.count();
        self.summary.distinct_interfaces = found;
        let declared = self.summary.header.num_interfaces;
        if self.summary.complete && found != u16::from(declared) {
            self.emit(0, FindingKind::InterfaceCountMismatch { declared, found });
        }
        if self.config.policy.review_keyboard_composite
            && (self.keyboard_unexpected || self.storage_or_cdc_unexpected)
        {
            if let (Some(keyboard_interface), Some((other_interface, other_class))) =
                (self.keyboard, self.storage_or_cdc)
            {
                self.emit(
                    0,
                    FindingKind::KeyboardWithStorageOrCdc {
                        keyboard_interface,
                        other_interface,
                        other_class,
                    },
                );
            }
        }
        self.summary
    }
}

/// Audit a configuration (or other-speed configuration) blob: the 9-byte
/// header followed by its interface association, interface, endpoint and
/// class-specific descriptors.
///
/// The walk covers `min(wTotalLength, bytes.len())` bytes (all bytes if
/// `wTotalLength < 9`). It stops at the first descriptor with `bLength < 2`
/// or a `bLength` past the end, recording a finding; findings collected
/// before that point are kept. Offsets in findings are relative to `bytes`.
///
/// # Errors
///
/// [`Error::Truncated`] if fewer than 9 bytes are supplied,
/// [`Error::WrongDescriptorType`] if byte 1 is neither 0x02 nor 0x07.
pub fn audit_configuration<const N: usize>(
    bytes: &[u8],
    config: &AuditConfig<'_>,
    findings: &mut Findings<N>,
) -> Result<ConfigurationSummary, Error> {
    let header = ConfigurationDescriptor::parse(bytes)?;
    let declared = usize::from(header.total_length);
    let window: &[u8] = if declared < ConfigurationDescriptor::LENGTH {
        emit(
            findings,
            0,
            FindingKind::TotalLengthTooSmall {
                declared: header.total_length,
            },
        );
        bytes
    } else if declared > bytes.len() {
        emit(
            findings,
            0,
            FindingKind::TotalLengthExceedsInput {
                declared: header.total_length,
                available: bytes.len(),
            },
        );
        bytes
    } else {
        if declared < bytes.len() {
            emit(
                findings,
                0,
                FindingKind::TotalLengthShorterThanInput {
                    declared: header.total_length,
                    available: bytes.len(),
                },
            );
        }
        bytes.get(..declared).unwrap_or(bytes)
    };

    let mut auditor = ConfigAuditor::new(config, findings, header);
    auditor.header_checks();
    for (index, item) in Descriptors::new(window).enumerate() {
        match item {
            Ok(raw) => {
                auditor.summary.descriptors = auditor.summary.descriptors.saturating_add(1);
                if index == 0 {
                    // The header itself: only its length is checked here.
                    let _long_enough = auditor.length_checks(&raw);
                } else {
                    auditor.descriptor(&raw);
                }
            }
            Err(error) => {
                auditor.summary.complete = false;
                match error {
                    Error::LengthTooSmall { offset, length } => {
                        auditor.emit(offset, FindingKind::DescriptorLengthTooSmall { length });
                    }
                    Error::Overrun {
                        offset,
                        length,
                        available,
                    } => auditor.emit(
                        offset,
                        FindingKind::DescriptorTruncated { length, available },
                    ),
                    // The iterator yields no other error variants.
                    _ => {}
                }
                break;
            }
        }
    }
    Ok(auditor.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(findings: &Findings<32>, pred: impl Fn(&FindingKind) -> bool) -> bool {
        findings.any(pred)
    }

    /// Minimal full-speed configuration: one vendor-neutral HID boot
    /// keyboard interface with one interrupt IN endpoint.
    const KEYBOARD: [u8; 34] = [
        // configuration: bLength 9, type 2, wTotalLength 34, 1 interface,
        // value 1, iConfiguration 0, bmAttributes 0xA0, bMaxPower 50 (100 mA)
        0x09, 0x02, 0x22, 0x00, 0x01, 0x01, 0x00, 0xA0, 0x32,
        // interface 0 alt 0, 1 endpoint, class 3/1/1 (HID boot keyboard)
        0x09, 0x04, 0x00, 0x00, 0x01, 0x03, 0x01, 0x01, 0x00,
        // HID descriptor: bcdHID 1.11, country 0, 1 descriptor, report 63 bytes
        0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x3F, 0x00,
        // endpoint 0x81 IN, interrupt, 8 bytes, bInterval 10
        0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x0A,
    ];

    #[test]
    fn keyboard_only_is_clean_at_full_speed() {
        let mut findings: Findings<32> = Findings::new();
        let config = AuditConfig::new().with_speed(Speed::Full);
        let summary = audit_configuration(&KEYBOARD, &config, &mut findings).unwrap();
        assert!(findings.is_empty(), "{:?}", findings);
        assert!(summary.complete);
        assert_eq!(summary.descriptors, 4);
        assert_eq!(summary.distinct_interfaces, 1);
        assert_eq!(summary.endpoints, 1);
        assert_eq!(summary.other_descriptors, 1);
        assert!(summary.has_keyboard && summary.has_hid);
    }

    #[test]
    fn byteset_insert_contains_count() {
        let mut s = ByteSet::new();
        assert!(s.insert(0));
        assert!(!s.insert(0));
        assert!(s.insert(255));
        assert!(s.contains(255));
        assert!(!s.contains(31));
        assert_eq!(s.count(), 2);
    }

    #[test]
    fn duplicate_address_same_alternate() {
        // KEYBOARD plus a second, identical endpoint 0x81 in the same
        // alternate setting.
        let mut blob = [0u8; 41];
        blob[..34].copy_from_slice(&KEYBOARD);
        blob[34..].copy_from_slice(&[0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x0A]);
        blob[2] = 41; // wTotalLength
        blob[13] = 0x02; // bNumEndpoints 2
        let mut findings: Findings<32> = Findings::new();
        let _ = audit_configuration(&blob, &AuditConfig::new(), &mut findings).unwrap();
        assert!(has(&findings, |k| matches!(
            k,
            FindingKind::DuplicateEndpointAddress {
                address: 0x81,
                interface: 0
            }
        )));
        assert!(!has(&findings, |k| matches!(
            k,
            FindingKind::EndpointCountMismatch { .. }
        )));
    }
}
