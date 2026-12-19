//! Audit a synthetic keyboard + mass-storage composite configuration.
//!
//! Host-side example (uses `std` for printing); the library itself is `no_std`.

use embedded_sec_usb_descriptor_audit::{
    audit_configuration, audit_device, AuditConfig, ClassPattern, Findings, Policy, Speed,
};

/// Synthetic full-speed device descriptor (placeholder IDs).
const DEVICE: [u8; 18] = [
    0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, // len, type, bcdUSB 2.00, class 0, MPS0 64
    0xFF, 0xFF, 0x01, 0x00, 0x00, 0x01, // idVendor 0xFFFF, idProduct 0x0001, bcdDevice 1.00
    0x01, 0x02, 0x00, 0x01, // iManufacturer 1, iProduct 2, iSerial 0, 1 configuration
];

/// HID boot keyboard (interface 0) + mass storage (interface 1).
const CONFIG: [u8; 57] = [
    0x09, 0x02, 0x39, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, // configuration, 57 bytes, 2 ifaces
    0x09, 0x04, 0x00, 0x00, 0x01, 0x03, 0x01, 0x01, 0x00, // if 0: HID boot keyboard
    0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x3F, 0x00, // HID descriptor
    0x07, 0x05, 0x81, 0x03, 0x08, 0x00, 0x0A, // EP 0x81 interrupt IN 8 B / 10 ms
    0x09, 0x04, 0x01, 0x00, 0x02, 0x08, 0x06, 0x50, 0x00, // if 1: mass storage BOT
    0x07, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00, // EP 0x02 bulk OUT 64
    0x07, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00, // EP 0x82 bulk IN 64
];

fn main() {
    // The operator only expects a keyboard on this device.
    let expected = [ClassPattern::exact(0x03, 0x01, 0x01)];
    let config = AuditConfig::new()
        .with_speed(Speed::Full)
        .with_max_string_index(2)
        .with_policy(Policy::new().with_expected_classes(&expected));

    let mut findings: Findings<16> = Findings::new();
    match audit_device(&DEVICE, &config, &mut findings) {
        Ok(device) => println!(
            "device: bcdUSB {:#06x}, {} configuration(s)",
            device.bcd_usb, device.num_configurations
        ),
        Err(error) => println!("device descriptor unusable: {error}"),
    }
    match audit_configuration(&CONFIG, &config, &mut findings) {
        Ok(summary) => println!(
            "configuration: {} interfaces, {} endpoints, keyboard={}, storage={}",
            summary.distinct_interfaces,
            summary.endpoints,
            summary.has_keyboard,
            summary.has_mass_storage
        ),
        Err(error) => println!("configuration unusable: {error}"),
    }
    for finding in findings.iter() {
        println!("{finding}");
    }
    if findings.dropped() > 0 {
        println!("{} findings dropped (sink full)", findings.dropped());
    }
}
