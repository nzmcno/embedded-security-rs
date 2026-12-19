//! Mock-hardware tests for the `embedded-hal` adapter using
//! `embedded-hal-mock` 0.11 (`eh1::i2c::{Mock, Transaction}`). Every mock is
//! finished with `.done()`, which asserts that all expectations were consumed
//! (and therefore that no unexpected bus traffic happened).
//!
//! Run with `cargo test --features embedded-hal`.
#![cfg(feature = "embedded-hal")]

use embedded_hal::i2c::{ErrorKind, NoAcknowledgeSource};
use embedded_hal_mock::eh1::i2c::{Mock as I2cMock, Transaction};
use embedded_sec_i2c_inventory::probe::{
    probe, scan, BusRiskAcknowledgement, ProbeMethod, ProbeOutcome, ScanConfig, ScanPolicy,
};
use embedded_sec_i2c_inventory::{
    Address7, BusFault, BusId, DeviceAddress, Error, IdBytes, IdStatus, Identification, Inventory,
    DEVICE_ADDRESS_COUNT,
};

const NACK_ADDR: ErrorKind = ErrorKind::NoAcknowledge(NoAcknowledgeSource::Address);

fn a7(raw: u8) -> Address7 {
    Address7::new_device(raw).expect("non-reserved test address")
}

fn dev(raw: u8) -> DeviceAddress {
    DeviceAddress::Seven(a7(raw))
}

fn sweep_policy() -> ScanPolicy<'static> {
    ScanPolicy::AllowFullSweep(BusRiskAcknowledgement::accept_bus_side_effect_risk())
}

#[test]
fn allowlist_zero_length_write_records_present_and_absent() {
    let expectations = [
        Transaction::write(0x48, vec![]).with_error(NACK_ADDR),
        Transaction::write(0x68, vec![]),
    ];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x48), a7(0x68)];
    let cfg = ScanConfig::new(
        BusId(0),
        ScanPolicy::Allowlist(&allow),
        ProbeMethod::ZeroLengthWrite,
        8,
        100,
    );
    let mut inv: Inventory<8> = Inventory::new();

    let report = scan(&mut i2c, &cfg, &mut inv).expect("scan succeeds");
    i2c.done();

    assert_eq!(report.probed, 2);
    assert_eq!(report.present, 1);
    assert_eq!(report.absent, 1);
    assert_eq!(report.skipped_budget, 0);
    assert_eq!(report.recorded, 2);
    assert!(report.is_complete());

    let absent = inv.get(BusId(0), dev(0x48)).expect("absent device recorded for allowlist");
    assert!(!absent.responded());
    let present = inv.get(BusId(0), dev(0x68)).expect("present device recorded");
    assert!(present.responded());
    assert_eq!(present.first_seen(), 100);

    // Caller reads WHO_AM_I itself (not this crate) and attaches it.
    let id = Identification::new(0x75, IdBytes::from_u8(0x68)).with_expected(IdBytes::from_u8(0x68));
    assert_eq!(inv.set_identification(BusId(0), dev(0x68), id), Ok(IdStatus::Match));
}

#[test]
fn allowlist_one_byte_read() {
    let expectations = [
        Transaction::read(0x20, vec![0x00]),
        Transaction::read(0x21, vec![0x00]).with_error(NACK_ADDR),
    ];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x20), a7(0x21)];
    let cfg = ScanConfig::new(BusId(3), ScanPolicy::Allowlist(&allow), ProbeMethod::OneByteRead, 2, 7);
    let mut inv: Inventory<4> = Inventory::new();

    let report = scan(&mut i2c, &cfg, &mut inv).expect("scan succeeds");
    i2c.done();

    assert_eq!((report.present, report.absent), (1, 1));
    assert!(inv.get(BusId(3), dev(0x20)).expect("recorded").responded());
    assert_eq!(inv.on_bus(BusId(3)).count(), 2);
}

#[test]
fn reserved_allowlist_entry_rejected_without_bus_traffic() {
    let expectations: [Transaction; 0] = [];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x48), Address7::new(0x00).expect("in range")];
    let cfg = ScanConfig::new(BusId(0), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 8, 0);
    let mut inv: Inventory<4> = Inventory::new();

    assert_eq!(scan(&mut i2c, &cfg, &mut inv), Err(Error::ReservedAddress(0x00)));
    i2c.done();
    assert!(inv.is_empty());
}

#[test]
fn duplicate_allowlist_entry_rejected_without_bus_traffic() {
    let expectations: [Transaction; 0] = [];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x48), a7(0x49), a7(0x48)];
    let cfg = ScanConfig::new(BusId(0), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 8, 0);
    let mut inv: Inventory<4> = Inventory::new();

    assert_eq!(scan(&mut i2c, &cfg, &mut inv), Err(Error::DuplicateAddress(0x48)));
    i2c.done();
}

#[test]
fn single_probe_of_reserved_address_issues_nothing() {
    let expectations: [Transaction; 0] = [];
    let mut i2c = I2cMock::new(&expectations);
    let reserved = Address7::new(0x7C).expect("in range");
    assert_eq!(
        probe(&mut i2c, reserved, ProbeMethod::OneByteRead),
        Err(Error::ReservedAddress(0x7C))
    );
    i2c.done();
}

#[test]
fn budget_limits_bus_operations() {
    let expectations = [Transaction::write(0x10, vec![]), Transaction::write(0x11, vec![])];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x10), a7(0x11), a7(0x12)];
    let cfg = ScanConfig::new(BusId(0), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 2, 1);
    let mut inv: Inventory<4> = Inventory::new();

    let report = scan(&mut i2c, &cfg, &mut inv).expect("scan succeeds");
    i2c.done();

    assert_eq!(report.probed, 2);
    assert_eq!(report.skipped_budget, 1);
    assert!(!report.is_complete());
    assert!(!inv.contains(BusId(0), dev(0x12)));
}

#[test]
fn bus_fault_stops_scan_and_keeps_earlier_results() {
    let expectations = [
        Transaction::write(0x20, vec![]),
        Transaction::write(0x21, vec![]).with_error(ErrorKind::Bus),
    ];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x20), a7(0x21), a7(0x22)];
    let cfg = ScanConfig::new(BusId(1), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 8, 5);
    let mut inv: Inventory<4> = Inventory::new();

    assert_eq!(
        scan(&mut i2c, &cfg, &mut inv),
        Err(Error::Bus {
            address: 0x21,
            fault: BusFault::Bus
        })
    );
    i2c.done();
    assert!(inv.get(BusId(1), dev(0x20)).expect("kept").responded());
    assert!(!inv.contains(BusId(1), dev(0x21)));
    assert!(!inv.contains(BusId(1), dev(0x22)));
}

#[test]
fn arbitration_loss_maps_to_typed_fault() {
    let expectations = [Transaction::read(0x30, vec![0x00]).with_error(ErrorKind::ArbitrationLoss)];
    let mut i2c = I2cMock::new(&expectations);
    assert_eq!(
        probe(&mut i2c, a7(0x30), ProbeMethod::OneByteRead),
        Err(Error::Bus {
            address: 0x30,
            fault: BusFault::ArbitrationLoss
        })
    );
    i2c.done();
}

#[test]
fn nack_source_unknown_is_absent_and_data_nack_is_present() {
    let expectations = [
        Transaction::write(0x40, vec![]).with_error(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Unknown)),
        Transaction::write(0x41, vec![]).with_error(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Data)),
    ];
    let mut i2c = I2cMock::new(&expectations);
    assert_eq!(
        probe(&mut i2c, a7(0x40), ProbeMethod::ZeroLengthWrite),
        Ok(ProbeOutcome::NotAcknowledged)
    );
    assert_eq!(
        probe(&mut i2c, a7(0x41), ProbeMethod::ZeroLengthWrite),
        Ok(ProbeOutcome::DataNotAcknowledged)
    );
    i2c.done();
}

#[test]
fn full_sweep_probes_112_addresses_in_order_and_records_responders_only() {
    let expectations: Vec<Transaction> = (0x08u8..=0x77)
        .map(|addr| {
            if addr == 0x50 {
                Transaction::write(addr, vec![])
            } else {
                Transaction::write(addr, vec![]).with_error(NACK_ADDR)
            }
        })
        .collect();
    assert_eq!(expectations.len(), DEVICE_ADDRESS_COUNT);
    let mut i2c = I2cMock::new(&expectations);
    let cfg = ScanConfig::new(BusId(0), sweep_policy(), ProbeMethod::ZeroLengthWrite, 200, 9);
    let mut inv: Inventory<8> = Inventory::new();

    let report = scan(&mut i2c, &cfg, &mut inv).expect("scan succeeds");
    i2c.done();

    assert_eq!(usize::from(report.probed), DEVICE_ADDRESS_COUNT);
    assert_eq!(report.present, 1);
    assert_eq!(report.absent, 111);
    assert_eq!(report.recorded, 1);
    assert_eq!(inv.len(), 1);
    assert!(inv.get(BusId(0), dev(0x50)).expect("responder").responded());
}

#[test]
fn full_sweep_with_zero_budget_issues_nothing() {
    let expectations: [Transaction; 0] = [];
    let mut i2c = I2cMock::new(&expectations);
    let cfg = ScanConfig::new(BusId(0), sweep_policy(), ProbeMethod::ZeroLengthWrite, 0, 0);
    let mut inv: Inventory<8> = Inventory::new();

    let report = scan(&mut i2c, &cfg, &mut inv).expect("nothing to do");
    i2c.done();

    assert_eq!(report.probed, 0);
    assert_eq!(usize::from(report.skipped_budget), DEVICE_ADDRESS_COUNT);
    assert!(inv.is_empty());
}

#[test]
fn full_sweep_updates_known_device_that_disappeared() {
    let mut inv: Inventory<4> = Inventory::new();
    inv.record_presence(BusId(0), dev(0x50), true, 1).expect("fits");

    let expectations: Vec<Transaction> = (0x08u8..=0x77)
        .map(|addr| Transaction::write(addr, vec![]).with_error(NACK_ADDR))
        .collect();
    let mut i2c = I2cMock::new(&expectations);
    let cfg = ScanConfig::new(BusId(0), sweep_policy(), ProbeMethod::ZeroLengthWrite, 112, 2);

    let report = scan(&mut i2c, &cfg, &mut inv).expect("scan succeeds");
    i2c.done();

    assert_eq!(report.recorded, 1);
    let rec = inv.get(BusId(0), dev(0x50)).expect("still recorded");
    assert!(!rec.responded());
    assert_eq!(rec.last_seen(), 2);
    assert_eq!(inv.len(), 1);
}

#[test]
fn capacity_exhaustion_during_scan_is_reported() {
    let expectations = [Transaction::write(0x10, vec![]), Transaction::write(0x11, vec![])];
    let mut i2c = I2cMock::new(&expectations);
    let allow = [a7(0x10), a7(0x11)];
    let cfg = ScanConfig::new(BusId(0), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 8, 0);
    let mut inv: Inventory<1> = Inventory::new();

    assert_eq!(scan(&mut i2c, &cfg, &mut inv), Err(Error::CapacityExhausted));
    i2c.done();
    assert_eq!(inv.len(), 1);
}
