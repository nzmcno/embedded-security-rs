//! Format departures that bridges tolerate.

use core::fmt;

/// A departure from the BPDU format that a bridge accepts or ignores, so the
/// BPDU still counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Deviation {
    /// Configuration or TCN BPDU with a version other than 0.
    UnexpectedVersion,
    /// Version above 3. The part after the MST parameters is not decoded.
    NewerVersion,
    /// Flag bits are set that the BPDU type does not use.
    UnusedFlags,
    /// RST or MST BPDU with port role 0, which is not used for this tree.
    PortRoleZero,
    /// Version 1 length is not 0.
    Version1Length,
    /// Version 3 or above with fewer than 102 octets; read as an RST BPDU.
    MstTooShort,
    /// Version 3 length is not 64 + 16 n with n up to 64; read as an RST BPDU.
    Version3Length,
    /// Fewer MSTI records are present than announced.
    MstiRecordsTruncated,
    /// The format selector of a version 3 BPDU is not 0.
    MstFormatSelector,
    /// Octets follow the BPDU inside the 802.3 length.
    TrailingOctets,
    /// A standard BPDU arrived with a VLAN tag. Bridges send them untagged.
    VlanTag,
    /// A PVST+ BPDU has no valid VLAN record.
    PvstVlanMissing,
    /// The VLAN record of a PVST+ BPDU differs from the VLAN tag.
    PvstVlanMismatch,
}

impl Deviation {
    const ALL: [Self; 13] = [
        Self::UnexpectedVersion,
        Self::NewerVersion,
        Self::UnusedFlags,
        Self::PortRoleZero,
        Self::Version1Length,
        Self::MstTooShort,
        Self::Version3Length,
        Self::MstiRecordsTruncated,
        Self::MstFormatSelector,
        Self::TrailingOctets,
        Self::VlanTag,
        Self::PvstVlanMissing,
        Self::PvstVlanMismatch,
    ];

    const fn bit(self) -> u16 {
        1 << (self as u16)
    }
}

/// Set of [`Deviation`]s.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Deviations(u16);

impl Deviations {
    /// The empty set.
    pub const NONE: Self = Self(0);

    pub(crate) fn insert(&mut self, deviation: Deviation) {
        self.0 |= deviation.bit();
    }

    /// `true` if `deviation` is in the set.
    #[must_use]
    pub const fn contains(self, deviation: Deviation) -> bool {
        self.0 & deviation.bit() != 0
    }

    /// `true` if nothing deviates.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Iterates over the set in declaration order.
    pub fn iter(self) -> impl Iterator<Item = Deviation> {
        Deviation::ALL
            .into_iter()
            .filter(move |d| self.contains(*d))
    }
}

impl fmt::Debug for Deviations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn every_deviation_has_its_own_bit() {
        let mut all = Deviations::NONE;
        for d in Deviation::ALL {
            assert!(!all.contains(d));
            all.insert(d);
            assert!(all.contains(d));
        }
        assert_eq!(all.iter().count(), 13);
        assert!(!all.is_empty() && Deviations::NONE.is_empty());
    }

    #[test]
    fn debug_lists_names() {
        let mut d = Deviations::NONE;
        d.insert(Deviation::VlanTag);
        assert_eq!(format!("{d:?}"), "{VlanTag}");
    }
}
