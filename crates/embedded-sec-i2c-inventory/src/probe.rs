//! Allowlist-gated, budgeted presence check over `embedded_hal::i2c::I2c`
//! (feature `embedded-hal`).
//!
//! # Bus and device risk
//!
//! A presence probe is not side-effect free:
//! - some devices act on any addressed access (state machines, clear-on-read
//!   status, FIFO pops on read, command interpretation of a write);
//! - some controllers/HALs do not support zero-length writes;
//! - a misbehaving device can hold SDA low and lock the bus.
//!
//! The caller chooses the [`ProbeMethod`] and is responsible for knowing the
//! parts on an authorized bus. The default is an explicit allowlist; a full
//! sweep needs a [`BusRiskAcknowledgement`]. Reserved addresses are never
//! probed. The scan stops at the first non-NACK error so the caller can run
//! its own bus recovery.

use embedded_hal::i2c::{Error as _, ErrorKind, I2c, NoAcknowledgeSource, SevenBitAddress};

use crate::address::{Address7, BusId, DeviceAddress, DEVICE_ADDRESS_COUNT, FIRST_DEVICE_ADDRESS};
use crate::error::BusFault;
use crate::inventory::Inventory;
use crate::Error;

/// How a single address is probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeMethod {
    /// `I2c::write(address, &[])`: START, address + W, STOP. No data byte is
    /// transmitted. Not supported by every controller.
    ZeroLengthWrite,
    /// `I2c::read(address, &mut [0u8; 1])`: START, address + R, one byte
    /// read and discarded, STOP. Reads can have side effects on some devices.
    OneByteRead,
}

/// Outcome of one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeOutcome {
    /// The transfer completed: the address was acknowledged.
    Acknowledged,
    /// `NoAcknowledge(Address)` or `NoAcknowledge(Unknown)`: treated as absent.
    NotAcknowledged,
    /// `NoAcknowledge(Data)`: the address phase was acknowledged, so a device
    /// is present, but a data byte was not. Counted as present.
    DataNotAcknowledged,
}

impl ProbeOutcome {
    /// `true` when the outcome implies a device acknowledged its address.
    #[must_use]
    pub const fn is_present(self) -> bool {
        matches!(self, Self::Acknowledged | Self::DataNotAcknowledged)
    }
}

/// Proof that the caller deliberately accepted the risk of probing every
/// non-reserved address (see the module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BusRiskAcknowledgement {
    _private: (),
}

impl BusRiskAcknowledgement {
    /// Acknowledges that probing all 112 non-reserved addresses can trigger
    /// device side effects or lock the bus, and that the bus is authorized
    /// for this operation.
    #[must_use]
    pub const fn accept_bus_side_effect_risk() -> Self {
        Self { _private: () }
    }
}

/// Which addresses a scan may touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanPolicy<'a> {
    /// Only these addresses, in the given order. Validated before any bus
    /// operation: no reserved addresses, no duplicates, at most 112 entries.
    Allowlist(&'a [Address7]),
    /// Every non-reserved address 0x08..=0x77 in ascending order.
    AllowFullSweep(BusRiskAcknowledgement),
}

/// Scan configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ScanConfig<'a> {
    /// Bus identifier recorded in the inventory.
    pub bus: BusId,
    /// Address policy.
    pub policy: ScanPolicy<'a>,
    /// Probe method.
    pub method: ProbeMethod,
    /// Maximum number of bus transactions in this scan.
    pub max_operations: u16,
    /// Caller time recorded as first/last seen.
    pub now: u64,
}

impl<'a> ScanConfig<'a> {
    /// Builds a configuration. Every field is a deliberate caller choice.
    #[must_use]
    pub const fn new(
        bus: BusId,
        policy: ScanPolicy<'a>,
        method: ProbeMethod,
        max_operations: u16,
        now: u64,
    ) -> Self {
        Self {
            bus,
            policy,
            method,
            max_operations,
            now,
        }
    }
}

/// Totals of a completed scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct ScanReport {
    /// Bus transactions issued.
    pub probed: u16,
    /// Probes that found a device (including `DataNotAcknowledged`).
    pub present: u16,
    /// Probes that found no device.
    pub absent: u16,
    /// Targets not probed because `max_operations` was reached.
    pub skipped_budget: u16,
    /// Inventory records written (inserted or updated).
    pub recorded: u16,
}

impl ScanReport {
    /// `true` when every target was probed.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.skipped_budget == 0
    }
}

/// Maps an `embedded-hal` error kind to a probe outcome or a bus fault.
pub fn classify(kind: ErrorKind) -> Result<ProbeOutcome, BusFault> {
    match kind {
        ErrorKind::NoAcknowledge(NoAcknowledgeSource::Address)
        | ErrorKind::NoAcknowledge(NoAcknowledgeSource::Unknown) => Ok(ProbeOutcome::NotAcknowledged),
        ErrorKind::NoAcknowledge(NoAcknowledgeSource::Data) => Ok(ProbeOutcome::DataNotAcknowledged),
        ErrorKind::Bus => Err(BusFault::Bus),
        ErrorKind::ArbitrationLoss => Err(BusFault::ArbitrationLoss),
        ErrorKind::Overrun => Err(BusFault::Overrun),
        // `ErrorKind` is `#[non_exhaustive]`: future kinds are faults too.
        _ => Err(BusFault::Other),
    }
}

/// Probes one explicitly named, non-reserved address. One bus transaction.
///
/// # Errors
///
/// [`Error::ReservedAddress`] (no bus operation is issued) or
/// [`Error::Bus`] for non-NACK HAL errors.
pub fn probe<I>(i2c: &mut I, address: Address7, method: ProbeMethod) -> Result<ProbeOutcome, Error>
where
    I: I2c<SevenBitAddress>,
{
    if address.is_reserved() {
        return Err(Error::ReservedAddress(address.get()));
    }
    let raw = address.get();
    let result = match method {
        ProbeMethod::ZeroLengthWrite => i2c.write(raw, &[]),
        ProbeMethod::OneByteRead => {
            let mut buf = [0u8; 1];
            i2c.read(raw, &mut buf)
        }
    };
    match result {
        Ok(()) => Ok(ProbeOutcome::Acknowledged),
        Err(e) => classify(e.kind()).map_err(|fault| Error::Bus {
            address: raw,
            fault,
        }),
    }
}

/// Validates an allowlist without touching the bus.
///
/// # Errors
///
/// [`Error::AllowlistTooLong`], [`Error::ReservedAddress`] or
/// [`Error::DuplicateAddress`] for the first offending entry.
pub fn validate_allowlist(list: &[Address7]) -> Result<(), Error> {
    if list.len() > DEVICE_ADDRESS_COUNT {
        return Err(Error::AllowlistTooLong);
    }
    let mut seen: u128 = 0;
    for a in list {
        let raw = a.get();
        if a.is_reserved() {
            return Err(Error::ReservedAddress(raw));
        }
        // `raw <= 0x7F`, so the shift is in range for u128.
        let bit = 1u128.checked_shl(u32::from(raw)).unwrap_or(0);
        if seen & bit != 0 {
            return Err(Error::DuplicateAddress(raw));
        }
        seen |= bit;
    }
    Ok(())
}

fn target(policy: &ScanPolicy<'_>, index: usize) -> Option<Address7> {
    match policy {
        ScanPolicy::Allowlist(list) => list.get(index).copied(),
        ScanPolicy::AllowFullSweep(_) => {
            if index >= DEVICE_ADDRESS_COUNT {
                return None;
            }
            let offset = u8::try_from(index).ok()?;
            let raw = FIRST_DEVICE_ADDRESS.checked_add(offset)?;
            Address7::new(raw).ok()
        }
    }
}

/// Runs a policy-gated scan and records results in `inventory`.
///
/// - Allowlist scans record every probed address (present or absent), so an
///   expected-but-missing part shows up as `responded == false`.
/// - Full sweeps record responders only, plus updates of addresses already
///   in the inventory.
/// - At most `max_operations` transactions are issued; the rest are counted
///   in [`ScanReport::skipped_budget`].
///
/// # Errors
///
/// Validation errors (before any bus operation), [`Error::Bus`] on the first
/// non-NACK error (scan stops; earlier results stay recorded) and
/// [`Error::CapacityExhausted`] when a record does not fit (scan stops).
pub fn scan<I, const N: usize>(
    i2c: &mut I,
    config: &ScanConfig<'_>,
    inventory: &mut Inventory<N>,
) -> Result<ScanReport, Error>
where
    I: I2c<SevenBitAddress>,
{
    let (count, record_absent) = match config.policy {
        ScanPolicy::Allowlist(list) => {
            validate_allowlist(list)?;
            (list.len(), true)
        }
        ScanPolicy::AllowFullSweep(_) => (DEVICE_ADDRESS_COUNT, false),
    };
    let mut report = ScanReport::default();
    // `count <= 112`, so the loop and every u16 counter are bounded.
    for index in 0..count {
        let Some(address) = target(&config.policy, index) else {
            break;
        };
        if report.probed >= config.max_operations {
            report.skipped_budget = report.skipped_budget.saturating_add(1);
            continue;
        }
        report.probed = report.probed.saturating_add(1);
        let outcome = probe(i2c, address, config.method)?;
        let present = outcome.is_present();
        if present {
            report.present = report.present.saturating_add(1);
        } else {
            report.absent = report.absent.saturating_add(1);
        }
        let device = DeviceAddress::Seven(address);
        if present || record_absent || inventory.contains(config.bus, device) {
            inventory.record_presence(config.bus, device, present, config.now)?;
            report.recorded = report.recorded.saturating_add(1);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_maps_nack_sources() {
        assert_eq!(
            classify(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Address)),
            Ok(ProbeOutcome::NotAcknowledged)
        );
        assert_eq!(
            classify(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Unknown)),
            Ok(ProbeOutcome::NotAcknowledged)
        );
        assert_eq!(
            classify(ErrorKind::NoAcknowledge(NoAcknowledgeSource::Data)),
            Ok(ProbeOutcome::DataNotAcknowledged)
        );
        assert_eq!(classify(ErrorKind::Bus), Err(BusFault::Bus));
        assert_eq!(classify(ErrorKind::ArbitrationLoss), Err(BusFault::ArbitrationLoss));
        assert_eq!(classify(ErrorKind::Overrun), Err(BusFault::Overrun));
        assert_eq!(classify(ErrorKind::Other), Err(BusFault::Other));
    }

    #[test]
    fn presence_semantics() {
        assert!(ProbeOutcome::Acknowledged.is_present());
        assert!(ProbeOutcome::DataNotAcknowledged.is_present());
        assert!(!ProbeOutcome::NotAcknowledged.is_present());
    }

    #[test]
    fn allowlist_validation() {
        let a = |r| Address7::new(r).unwrap();
        assert_eq!(validate_allowlist(&[]), Ok(()));
        assert_eq!(validate_allowlist(&[a(0x08), a(0x77)]), Ok(()));
        assert_eq!(validate_allowlist(&[a(0x08), a(0x00)]), Err(Error::ReservedAddress(0x00)));
        assert_eq!(validate_allowlist(&[a(0x7F)]), Err(Error::ReservedAddress(0x7F)));
        assert_eq!(validate_allowlist(&[a(0x48), a(0x49), a(0x48)]), Err(Error::DuplicateAddress(0x48)));
        let too_long = [a(0x08); DEVICE_ADDRESS_COUNT + 1];
        assert_eq!(validate_allowlist(&too_long), Err(Error::AllowlistTooLong));
    }

    #[test]
    fn full_sweep_targets_cover_non_reserved_range() {
        let policy = ScanPolicy::AllowFullSweep(BusRiskAcknowledgement::accept_bus_side_effect_risk());
        assert_eq!(target(&policy, 0).map(Address7::get), Some(0x08));
        assert_eq!(target(&policy, DEVICE_ADDRESS_COUNT - 1).map(Address7::get), Some(0x77));
        assert_eq!(target(&policy, DEVICE_ADDRESS_COUNT), None);
        for i in 0..DEVICE_ADDRESS_COUNT {
            let t = target(&policy, i).unwrap();
            assert!(!t.is_reserved());
        }
    }
}
