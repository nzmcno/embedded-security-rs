//! Allowlist scan against a simulated bus (no hardware). Requires the
//! `embedded-hal` feature. Not executed in the authoring phase.
//!
//! On real hardware, replace `SimulatedBus` with the HAL's I2C driver (or an
//! `embedded-hal-bus` device wrapper) for a bus you are authorized to probe.

use embedded_hal::i2c::{ErrorKind, ErrorType, I2c, NoAcknowledgeSource, Operation, SevenBitAddress};
use embedded_sec_i2c_inventory::probe::{scan, ProbeMethod, ScanConfig, ScanPolicy};
use embedded_sec_i2c_inventory::{
    Address7, BusId, DeviceAddress, Error, IdBytes, Identification, Inventory,
};

/// Synthetic bus on which only the listed addresses acknowledge.
struct SimulatedBus {
    present: &'static [u8],
}

impl ErrorType for SimulatedBus {
    type Error = ErrorKind;
}

impl I2c<SevenBitAddress> for SimulatedBus {
    fn transaction(&mut self, address: u8, operations: &mut [Operation<'_>]) -> Result<(), Self::Error> {
        if !self.present.contains(&address) {
            return Err(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Address));
        }
        for op in operations {
            if let Operation::Read(buf) = op {
                buf.fill(0);
            }
        }
        Ok(())
    }
}

fn main() -> Result<(), Error> {
    let mut bus = SimulatedBus { present: &[0x68] };
    // Expected bill of materials for the authorized board under test.
    let allow = [Address7::new_device(0x48)?, Address7::new_device(0x68)?];
    let cfg = ScanConfig::new(
        BusId(0),
        ScanPolicy::Allowlist(&allow),
        ProbeMethod::ZeroLengthWrite,
        4,
        1_000,
    );
    let mut inv: Inventory<8> = Inventory::new();
    let report = scan(&mut bus, &cfg, &mut inv)?;
    println!(
        "probed={} present={} absent={} skipped={}",
        report.probed, report.present, report.absent, report.skipped_budget
    );

    // The caller performs its own identification read and records it.
    let id = Identification::new(0x75, IdBytes::from_u8(0x68)).with_expected(IdBytes::from_u8(0x68));
    let status = inv.set_identification(BusId(0), DeviceAddress::Seven(allow[1]), id)?;
    println!("0x68 identification: {status:?}");

    for rec in inv.iter() {
        println!("bus {} {} responded={}", rec.bus().0, rec.address(), rec.responded());
    }
    Ok(())
}
