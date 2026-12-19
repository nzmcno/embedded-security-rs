//! Device records and caller-supplied identification values.

use core::fmt;

use crate::address::{BusId, DeviceAddress};
use crate::Error;

/// Maximum length of an identification value in bytes.
pub const MAX_ID_LEN: usize = 4;

/// An identification value of 1 to [`MAX_ID_LEN`] bytes, in the order the
/// device returned them (e.g. a one-byte `WHO_AM_I` value or a two-byte
/// chip id).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdBytes {
    bytes: [u8; MAX_ID_LEN],
    len: u8,
}

impl IdBytes {
    /// Copies `value`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIdLength`] for an empty value or more than
    /// [`MAX_ID_LEN`] bytes.
    pub fn new(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || value.len() > MAX_ID_LEN {
            return Err(Error::InvalidIdLength);
        }
        let len = u8::try_from(value.len()).map_err(|_| Error::InvalidIdLength)?;
        let mut bytes = [0u8; MAX_ID_LEN];
        let dst = bytes.get_mut(..value.len()).ok_or(Error::InvalidIdLength)?;
        dst.copy_from_slice(value);
        Ok(Self { bytes, len })
    }

    /// One-byte value (the common `WHO_AM_I` case).
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        Self {
            bytes: [value, 0, 0, 0],
            len: 1,
        }
    }

    /// The value bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

impl fmt::Debug for IdBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdBytes(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Result of comparing an observed identification with the expected one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdStatus {
    /// Observed value equals the expected value.
    Match,
    /// Observed value differs from the expected value (wrong part, different
    /// revision, counterfeit, or a different device at that address).
    Mismatch,
    /// No expected value was supplied.
    NotChecked,
}

/// A caller-read identification register value and, optionally, the value
/// expected for the authorized bill of materials.
///
/// This crate does not read registers itself; the caller performs (and is
/// responsible for the side effects of) the identification read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identification {
    register: u8,
    observed: IdBytes,
    expected: Option<IdBytes>,
}

impl Identification {
    /// Observed `value` read from `register`, no expectation.
    #[must_use]
    pub const fn new(register: u8, observed: IdBytes) -> Self {
        Self {
            register,
            observed,
            expected: None,
        }
    }

    /// Adds the expected value.
    #[must_use]
    pub const fn with_expected(self, expected: IdBytes) -> Self {
        Self {
            expected: Some(expected),
            ..self
        }
    }

    /// Register the value was read from.
    #[must_use]
    pub const fn register(&self) -> u8 {
        self.register
    }

    /// Observed value.
    #[must_use]
    pub const fn observed(&self) -> &IdBytes {
        &self.observed
    }

    /// Expected value, if supplied.
    #[must_use]
    pub const fn expected(&self) -> Option<&IdBytes> {
        self.expected.as_ref()
    }

    /// Compares observed with expected.
    #[must_use]
    pub fn status(&self) -> IdStatus {
        match &self.expected {
            None => IdStatus::NotChecked,
            Some(e) if *e == self.observed => IdStatus::Match,
            Some(_) => IdStatus::Mismatch,
        }
    }
}

/// Inventory record for one address on one bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceRecord {
    pub(crate) bus: BusId,
    pub(crate) address: DeviceAddress,
    pub(crate) responded: bool,
    pub(crate) identification: Option<Identification>,
    pub(crate) first_seen: u64,
    pub(crate) last_seen: u64,
    pub(crate) observations: u32,
    pub(crate) responses: u32,
}

impl DeviceRecord {
    pub(crate) fn new(bus: BusId, address: DeviceAddress, responded: bool, now: u64) -> Self {
        Self {
            bus,
            address,
            responded,
            identification: None,
            first_seen: now,
            last_seen: now,
            observations: 1,
            responses: u32::from(responded),
        }
    }

    /// Bus the device sits on.
    #[must_use]
    pub const fn bus(&self) -> BusId {
        self.bus
    }
    /// Device address.
    #[must_use]
    pub const fn address(&self) -> DeviceAddress {
        self.address
    }
    /// Whether the latest applied observation saw an acknowledge.
    #[must_use]
    pub const fn responded(&self) -> bool {
        self.responded
    }
    /// Caller-supplied identification, if any.
    #[must_use]
    pub const fn identification(&self) -> Option<&Identification> {
        self.identification.as_ref()
    }
    /// Identification status (`NotChecked` when no identification is stored).
    #[must_use]
    pub fn id_status(&self) -> IdStatus {
        self.identification
            .as_ref()
            .map_or(IdStatus::NotChecked, Identification::status)
    }
    /// Earliest observation time (caller units).
    #[must_use]
    pub const fn first_seen(&self) -> u64 {
        self.first_seen
    }
    /// Latest applied observation time (caller units).
    #[must_use]
    pub const fn last_seen(&self) -> u64 {
        self.last_seen
    }
    /// Number of observations merged (saturating, includes stale ones).
    #[must_use]
    pub const fn observations(&self) -> u32 {
        self.observations
    }
    /// Number of observations that saw an acknowledge (saturating).
    #[must_use]
    pub const fn responses(&self) -> u32 {
        self.responses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn id_bytes_length_bounds() {
        assert_eq!(IdBytes::new(&[]), Err(Error::InvalidIdLength));
        assert_eq!(IdBytes::new(&[1]).unwrap().as_bytes(), &[1]);
        assert_eq!(IdBytes::new(&[1, 2, 3, 4]).unwrap().as_bytes(), &[1, 2, 3, 4]);
        assert_eq!(IdBytes::new(&[1, 2, 3, 4, 5]), Err(Error::InvalidIdLength));
        assert_eq!(IdBytes::from_u8(0x68), IdBytes::new(&[0x68]).unwrap());
    }

    #[test]
    fn id_bytes_debug_is_hex() {
        assert_eq!(format!("{:?}", IdBytes::new(&[0x0a, 0xff]).unwrap()), "IdBytes(0aff)");
    }

    #[test]
    fn identification_status() {
        let id = Identification::new(0x75, IdBytes::from_u8(0x68));
        assert_eq!(id.status(), IdStatus::NotChecked);
        assert_eq!(id.with_expected(IdBytes::from_u8(0x68)).status(), IdStatus::Match);
        assert_eq!(id.with_expected(IdBytes::from_u8(0x70)).status(), IdStatus::Mismatch);
        // Length is part of the value: 0x68 != 0x68 0x00.
        assert_eq!(
            id.with_expected(IdBytes::new(&[0x68, 0x00]).unwrap()).status(),
            IdStatus::Mismatch
        );
        assert_eq!(id.register(), 0x75);
    }
}
