//! `embedded-sec-i2c-inventory`: inventory records for I2C peripherals on
//! buses the operator is authorized to examine, plus an optional,
//! deliberately conservative presence check over `embedded_hal::i2c::I2c`
//! (feature `embedded-hal`).
//!
//! - Pure records (always available, `no_std`, no dependencies): validated
//!   7-bit/10-bit addresses with reserved-range classification (UM10204
//!   §3.1.12), a bounded sorted [`Inventory`], caller-supplied
//!   identification values (e.g. `WHO_AM_I`) with expected-value checks.
//! - Adapter (`embedded-hal` feature): `probe::scan` touches only an
//!   explicit allowlist unless the caller passes
//!   `probe::ScanPolicy::AllowFullSweep` with a
//!   `probe::BusRiskAcknowledgement`; reserved addresses are never probed;
//!   a per-scan operation budget bounds bus traffic; NACK means absent and any
//!   other HAL error stops the scan with a typed error.
//!
//! The crate names no ESP types; it works with any HAL (or bus-sharing
//! wrapper such as those in `embedded-hal-bus`) implementing `I2c`.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_i2c_inventory::{probe::*, Address7, BusId, Inventory};
//!
//! let allow = [Address7::new_device(0x48)?, Address7::new_device(0x68)?];
//! let cfg = ScanConfig::new(BusId(0), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 8, now_ms);
//! let mut inv: Inventory<16> = Inventory::new();
//! let report = scan(&mut i2c, &cfg, &mut inv)?;
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod error;
mod inventory;
#[cfg(feature = "embedded-hal")]
pub mod probe;
mod record;

pub use address::{
    Address10, Address7, BusId, DeviceAddress, ReservedClass, DEVICE_ADDRESS_COUNT,
    FIRST_DEVICE_ADDRESS, LAST_DEVICE_ADDRESS,
};
pub use error::{BusFault, Error};
pub use inventory::{Inventory, RecordOutcome};
pub use record::{DeviceRecord, IdBytes, IdStatus, Identification, MAX_ID_LEN};
