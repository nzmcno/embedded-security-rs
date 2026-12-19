//! Hand-built, synthetic descriptor fixtures (USB 2.0 §9.6 layouts).
//! Vendor/product IDs are placeholders (0xFFFF/0x0001), not a real vendor's.
#![allow(dead_code)]

/// Full-speed device descriptor, bcdUSB 2.00, class per interface.
pub const DEVICE_FS: [u8; 18] = [
    0x12, // bLength 18
    0x01, // bDescriptorType DEVICE
    0x00, 0x02, // bcdUSB 0x0200 (little-endian)
    0x00, // bDeviceClass 0: per interface
    0x00, // bDeviceSubClass
    0x00, // bDeviceProtocol
    0x40, // bMaxPacketSize0 64
    0xFF, 0xFF, // idVendor 0xFFFF (placeholder)
    0x01, 0x00, // idProduct 0x0001 (placeholder)
    0x00, 0x01, // bcdDevice 1.00
    0x01, // iManufacturer 1
    0x02, // iProduct 2
    0x00, // iSerialNumber 0 (none)
    0x01, // bNumConfigurations 1
];

/// One HID boot keyboard interface (wTotalLength 34).
pub const KEYBOARD_CONFIG: [u8; 34] = [
    // --- configuration (9) ---
    0x09, // bLength
    0x02, // CONFIGURATION
    0x22, 0x00, // wTotalLength 34
    0x01, // bNumInterfaces 1
    0x01, // bConfigurationValue 1
    0x00, // iConfiguration
    0xA0, // bmAttributes: D7 reserved-one, remote wakeup
    0x32, // bMaxPower 50 * 2 mA
    // --- interface 0 (9), offset 9 ---
    0x09, 0x04, // bLength, INTERFACE
    0x00, // bInterfaceNumber 0
    0x00, // bAlternateSetting 0
    0x01, // bNumEndpoints 1
    0x03, 0x01, 0x01, // HID / boot / keyboard
    0x00, // iInterface
    // --- HID class descriptor (9), offset 18 ---
    0x09, 0x21, // bLength, HID
    0x11, 0x01, // bcdHID 1.11
    0x00, // bCountryCode
    0x01, // bNumDescriptors
    0x22, 0x3F, 0x00, // REPORT descriptor, 63 bytes
    // --- endpoint (7), offset 27 ---
    0x07, 0x05, // bLength, ENDPOINT
    0x81, // EP 1 IN
    0x03, // interrupt
    0x08, 0x00, // wMaxPacketSize 8
    0x0A, // bInterval 10 ms
];

/// HID boot keyboard (interface 0) + mass storage (interface 1), full speed.
pub const KEYBOARD_STORAGE_CONFIG: [u8; 57] = [
    // --- configuration (9) ---
    0x09, 0x02, // bLength, CONFIGURATION
    0x39, 0x00, // wTotalLength 57
    0x02, // bNumInterfaces 2
    0x01, // bConfigurationValue 1
    0x00, // iConfiguration
    0x80, // bmAttributes: D7 reserved-one
    0x32, // bMaxPower
    // --- interface 0: HID boot keyboard, offset 9 ---
    0x09, 0x04, 0x00, 0x00, 0x01, // len, type, number 0, alt 0, 1 endpoint
    0x03, 0x01, 0x01, // HID / boot / keyboard
    0x00, // iInterface
    // --- HID descriptor, offset 18 ---
    0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x3F, 0x00,
    // --- endpoint 0x81 interrupt IN 8 bytes / 10 ms, offset 27 ---
    0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x0A,
    // --- interface 1: mass storage, offset 34 ---
    0x09, 0x04, 0x01, 0x00, 0x02, // len, type, number 1, alt 0, 2 endpoints
    0x08, 0x06, 0x50, // mass storage / SCSI transparent / bulk-only
    0x00, // iInterface
    // --- endpoint 0x02 bulk OUT 64, offset 43 ---
    0x07, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00,
    // --- endpoint 0x82 bulk IN 64, offset 50 ---
    0x07, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00,
];

/// CDC ACM function grouped by an IAD (interfaces 0-1) plus a non-boot HID
/// interface 2, full speed (wTotalLength 86).
pub const CDC_HID_CONFIG: [u8; 86] = [
    // --- configuration (9) ---
    0x09, 0x02, // bLength, CONFIGURATION
    0x56, 0x00, // wTotalLength 86
    0x03, // bNumInterfaces 3
    0x01, 0x00, 0x80, 0x32, // value 1, iConfiguration 0, attrs, power
    // --- IAD (8), offset 9 ---
    0x08, 0x0B, // bLength, INTERFACE_ASSOCIATION
    0x00, // bFirstInterface 0
    0x02, // bInterfaceCount 2
    0x02, 0x02, 0x01, // CDC / ACM / AT commands
    0x00, // iFunction
    // --- interface 0: CDC control, offset 17 ---
    0x09, 0x04, 0x00, 0x00, 0x01, 0x02, 0x02, 0x01, 0x00,
    // --- CDC header functional descriptor (5), offset 26 ---
    0x05, 0x24, 0x00, 0x10, 0x01, // CS_INTERFACE, header, bcdCDC 1.10
    // --- endpoint 0x83 interrupt IN 8 bytes / 16 ms, offset 31 ---
    0x07, 0x05, 0x83, 0x03, 0x08, 0x00, 0x10,
    // --- interface 1: CDC data, 2 endpoints, offset 38 ---
    0x09, 0x04, 0x01, 0x00, 0x02, 0x0A, 0x00, 0x00, 0x00,
    // --- endpoint 0x01 bulk OUT 64, offset 47 ---
    0x07, 0x05, 0x01, 0x02, 0x40, 0x00, 0x00,
    // --- endpoint 0x81 bulk IN 64, offset 54 ---
    0x07, 0x05, 0x81, 0x02, 0x40, 0x00, 0x00,
    // --- interface 2: HID, no boot subclass, offset 61 ---
    0x09, 0x04, 0x02, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00,
    // --- HID descriptor, offset 70 ---
    0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x3F, 0x00,
    // --- endpoint 0x82 interrupt IN 8 bytes / 10 ms, offset 79 ---
    0x07, 0x05, 0x82, 0x03, 0x08, 0x00, 0x0A,
];

/// DFU runtime interface with its functional descriptor (wTotalLength 27).
pub const DFU_RUNTIME_CONFIG: [u8; 27] = [
    // --- configuration (9) ---
    0x09, 0x02, 0x1B, 0x00, // bLength, CONFIGURATION, wTotalLength 27
    0x01, 0x01, 0x00, 0x80, 0x32, // 1 interface, value 1, -, attrs, power
    // --- interface 0: application specific / DFU / runtime, offset 9 ---
    0x09, 0x04, 0x00, 0x00, 0x00, // number 0, alt 0, 0 endpoints
    0xFE, 0x01, 0x01, // 0xFE / DFU / runtime protocol
    0x00,
    // --- DFU functional descriptor (USB DFU 1.1 §4.1.3), offset 18 ---
    0x09, 0x21, // bLength 9, DFU FUNCTIONAL
    0x0B, // bmAttributes: will-detach, manifestation tolerant, download
    0xFF, 0x00, // wDetachTimeOut 255 ms
    0x00, 0x04, // wTransferSize 1024
    0x10, 0x01, // bcdDFUVersion 1.10
];

/// Vendor-specific interface with two bulk endpoints (wTotalLength 32).
pub const VENDOR_CONFIG: [u8; 32] = [
    0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, // configuration
    0x09, 0x04, 0x00, 0x00, 0x02, 0xFF, 0x00, 0x00, 0x00, // interface 0: 0xFF/0/0
    0x07, 0x05, 0x01, 0x02, 0x40, 0x00, 0x00, // EP 0x01 bulk OUT 64
    0x07, 0x05, 0x81, 0x02, 0x40, 0x00, 0x00, // EP 0x81 bulk IN 64
];

/// One interface with three alternate settings; alternates 1 and 2 both use
/// endpoint 0x81 (legal: only one alternate is active at a time).
pub const ALTERNATES_CONFIG: [u8; 50] = [
    0x09, 0x02, 0x32, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, // config, total 50
    0x09, 0x04, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, // if 0 alt 0, 0 EPs, CDC data
    0x09, 0x04, 0x00, 0x01, 0x01, 0x0A, 0x00, 0x00, 0x00, // if 0 alt 1, 1 EP
    0x07, 0x05, 0x81, 0x02, 0x40, 0x00, 0x00, // EP 0x81 bulk IN 64
    0x09, 0x04, 0x00, 0x02, 0x01, 0x0A, 0x00, 0x00, 0x00, // if 0 alt 2, 1 EP
    0x07, 0x05, 0x81, 0x02, 0x20, 0x00, 0x00, // EP 0x81 bulk IN 32
];

/// Write `total` into the wTotalLength field of a configuration blob.
pub fn set_total_length(blob: &mut [u8], total: u16) {
    let [lo, hi] = total.to_le_bytes();
    blob[2] = lo;
    blob[3] = hi;
}
