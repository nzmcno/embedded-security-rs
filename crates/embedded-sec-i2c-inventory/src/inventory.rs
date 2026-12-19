//! Fixed-capacity, sorted I2C device inventory.

use core::cmp::Ordering;

use crate::address::{BusId, DeviceAddress};
use crate::record::{DeviceRecord, IdStatus, Identification};
use crate::Error;

/// Result of [`Inventory::record_presence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordOutcome {
    /// A new record was created.
    Inserted,
    /// The responded/not-responded state flipped.
    Changed,
    /// Same state confirmed; `last_seen` advanced.
    Refreshed,
    /// Older than the record's `last_seen`: state untouched (only
    /// `first_seen` may move earlier; counters still increment).
    Stale,
}

/// Bounded inventory of at most `N` device records, sorted by
/// (bus, address). RAM: about `N` × 48–56 bytes (estimate, not measured).
#[derive(Debug, Clone)]
pub struct Inventory<const N: usize> {
    slots: [Option<DeviceRecord>; N],
    len: usize,
}

impl<const N: usize> Default for Inventory<N> {
    fn default() -> Self {
        Self::new()
    }
}

fn reject_reserved(address: DeviceAddress) -> Result<(), Error> {
    match address {
        DeviceAddress::Seven(a) if a.is_reserved() => Err(Error::ReservedAddress(a.get())),
        _ => Ok(()),
    }
}

impl<const N: usize> Inventory<N> {
    /// An empty inventory.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
        }
    }

    /// Number of records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    fn occupied(&self) -> &[Option<DeviceRecord>] {
        self.slots.get(..self.len).unwrap_or(&[])
    }

    fn search(&self, bus: BusId, address: DeviceAddress) -> Result<usize, usize> {
        self.occupied().binary_search_by(|slot| match slot {
            Some(r) => (r.bus, r.address).cmp(&(bus, address)),
            None => Ordering::Greater,
        })
    }

    /// Records whether `address` on `bus` acknowledged at time `now`.
    ///
    /// # Errors
    ///
    /// [`Error::ReservedAddress`] for reserved 7-bit addresses (never device
    /// addresses); [`Error::CapacityExhausted`] when a new record does not fit.
    pub fn record_presence(
        &mut self,
        bus: BusId,
        address: DeviceAddress,
        responded: bool,
        now: u64,
    ) -> Result<RecordOutcome, Error> {
        reject_reserved(address)?;
        match self.search(bus, address) {
            Ok(idx) => {
                let Some(Some(rec)) = self.slots.get_mut(idx) else {
                    return Err(Error::NotFound);
                };
                rec.observations = rec.observations.saturating_add(1);
                if responded {
                    rec.responses = rec.responses.saturating_add(1);
                }
                if now < rec.first_seen {
                    rec.first_seen = now;
                }
                if now < rec.last_seen {
                    return Ok(RecordOutcome::Stale);
                }
                rec.last_seen = now;
                if rec.responded == responded {
                    Ok(RecordOutcome::Refreshed)
                } else {
                    rec.responded = responded;
                    Ok(RecordOutcome::Changed)
                }
            }
            Err(idx) => {
                if self.len >= N {
                    return Err(Error::CapacityExhausted);
                }
                let window = self
                    .slots
                    .get_mut(idx..=self.len)
                    .ok_or(Error::CapacityExhausted)?;
                window.rotate_right(1);
                let slot = window.first_mut().ok_or(Error::CapacityExhausted)?;
                *slot = Some(DeviceRecord::new(bus, address, responded, now));
                self.len += 1;
                Ok(RecordOutcome::Inserted)
            }
        }
    }

    /// Attaches a caller-read identification to an existing record and
    /// returns its status.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when no record exists (record presence first).
    pub fn set_identification(
        &mut self,
        bus: BusId,
        address: DeviceAddress,
        identification: Identification,
    ) -> Result<IdStatus, Error> {
        let idx = self.search(bus, address).map_err(|_| Error::NotFound)?;
        let Some(Some(rec)) = self.slots.get_mut(idx) else {
            return Err(Error::NotFound);
        };
        rec.identification = Some(identification);
        Ok(identification.status())
    }

    /// Looks up a record.
    #[must_use]
    pub fn get(&self, bus: BusId, address: DeviceAddress) -> Option<&DeviceRecord> {
        let idx = self.search(bus, address).ok()?;
        self.slots.get(idx)?.as_ref()
    }

    /// `true` when a record exists.
    #[must_use]
    pub fn contains(&self, bus: BusId, address: DeviceAddress) -> bool {
        self.get(bus, address).is_some()
    }

    /// Removes and returns a record.
    pub fn remove(&mut self, bus: BusId, address: DeviceAddress) -> Option<DeviceRecord> {
        let idx = self.search(bus, address).ok()?;
        let window = self.slots.get_mut(idx..self.len)?;
        window.rotate_left(1);
        let removed = window.last_mut()?.take();
        self.len -= 1;
        removed
    }

    /// Iterates all records in (bus, address) order.
    pub fn iter(&self) -> impl Iterator<Item = &DeviceRecord> + '_ {
        self.occupied().iter().filter_map(Option::as_ref)
    }

    /// Iterates records of one bus in address order.
    pub fn on_bus(&self, bus: BusId) -> impl Iterator<Item = &DeviceRecord> + '_ {
        self.iter().filter(move |r| r.bus() == bus)
    }

    /// Iterates records that currently respond.
    pub fn responders(&self) -> impl Iterator<Item = &DeviceRecord> + '_ {
        self.iter().filter(|r| r.responded())
    }

    /// Iterates records whose identification did not match the expectation.
    pub fn mismatches(&self) -> impl Iterator<Item = &DeviceRecord> + '_ {
        self.iter().filter(|r| r.id_status() == IdStatus::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{Address10, Address7};
    use crate::record::IdBytes;

    fn a7(raw: u8) -> DeviceAddress {
        DeviceAddress::Seven(Address7::new(raw).unwrap())
    }

    #[test]
    fn insert_refresh_change_stale() {
        let mut inv: Inventory<4> = Inventory::new();
        let bus = BusId(0);
        assert_eq!(inv.record_presence(bus, a7(0x48), true, 10), Ok(RecordOutcome::Inserted));
        assert_eq!(inv.record_presence(bus, a7(0x48), true, 11), Ok(RecordOutcome::Refreshed));
        assert_eq!(inv.record_presence(bus, a7(0x48), false, 12), Ok(RecordOutcome::Changed));
        assert_eq!(inv.record_presence(bus, a7(0x48), true, 5), Ok(RecordOutcome::Stale));
        let r = inv.get(bus, a7(0x48)).unwrap();
        assert!(!r.responded());
        assert_eq!(r.first_seen(), 5);
        assert_eq!(r.last_seen(), 12);
        assert_eq!(r.observations(), 4);
        assert_eq!(r.responses(), 3);
    }

    #[test]
    fn reserved_addresses_rejected() {
        let mut inv: Inventory<4> = Inventory::new();
        for raw in [0x00, 0x03, 0x07, 0x78, 0x7F] {
            assert_eq!(
                inv.record_presence(BusId(0), a7(raw), true, 0),
                Err(Error::ReservedAddress(raw))
            );
        }
        assert!(inv.is_empty());
        // 10-bit addresses have no reserved range here.
        let ten = DeviceAddress::Ten(Address10::new(0x000).unwrap());
        assert_eq!(inv.record_presence(BusId(0), ten, true, 0), Ok(RecordOutcome::Inserted));
    }

    #[test]
    fn capacity_and_order() {
        let mut inv: Inventory<3> = Inventory::new();
        inv.record_presence(BusId(1), a7(0x10), true, 0).unwrap();
        inv.record_presence(BusId(0), a7(0x50), true, 0).unwrap();
        inv.record_presence(BusId(0), a7(0x20), false, 0).unwrap();
        assert_eq!(
            inv.record_presence(BusId(0), a7(0x30), true, 0),
            Err(Error::CapacityExhausted)
        );
        let order: [(u8, DeviceAddress); 3] = [(0, a7(0x20)), (0, a7(0x50)), (1, a7(0x10))];
        for (rec, (bus, addr)) in inv.iter().zip(order) {
            assert_eq!(rec.bus(), BusId(bus));
            assert_eq!(rec.address(), addr);
        }
        assert_eq!(inv.on_bus(BusId(0)).count(), 2);
        assert_eq!(inv.responders().count(), 2);
    }

    #[test]
    fn identification_requires_record() {
        let mut inv: Inventory<2> = Inventory::new();
        let id = Identification::new(0x75, IdBytes::from_u8(0x68)).with_expected(IdBytes::from_u8(0x71));
        assert_eq!(inv.set_identification(BusId(0), a7(0x68), id), Err(Error::NotFound));
        inv.record_presence(BusId(0), a7(0x68), true, 1).unwrap();
        assert_eq!(inv.set_identification(BusId(0), a7(0x68), id), Ok(IdStatus::Mismatch));
        assert_eq!(inv.mismatches().count(), 1);
        assert_eq!(inv.get(BusId(0), a7(0x68)).unwrap().id_status(), IdStatus::Mismatch);
    }

    #[test]
    fn remove_record() {
        let mut inv: Inventory<2> = Inventory::new();
        inv.record_presence(BusId(0), a7(0x40), true, 1).unwrap();
        inv.record_presence(BusId(0), a7(0x41), true, 1).unwrap();
        assert!(inv.remove(BusId(0), a7(0x40)).is_some());
        assert!(inv.remove(BusId(0), a7(0x40)).is_none());
        assert_eq!(inv.len(), 1);
        assert!(inv.contains(BusId(0), a7(0x41)));
    }

    #[test]
    fn zero_capacity() {
        let mut inv: Inventory<0> = Inventory::new();
        assert_eq!(
            inv.record_presence(BusId(0), a7(0x40), true, 1),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(inv.iter().count(), 0);
    }
}
