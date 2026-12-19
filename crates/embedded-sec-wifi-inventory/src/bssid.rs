//! BSSID (48-bit MAC address) newtype.
//!
//! Bit layout per IEEE Std 802-2014, clause 8 (paraphrased): in the first
//! octet as transmitted/printed, bit 0x01 is the Individual/Group (I/G) bit
//! and bit 0x02 is the Universal/Local (U/L) bit. A set U/L bit marks a
//! locally administered address; randomized MAC addresses set it, but a set
//! bit alone does not prove randomization.

use core::fmt;

use crate::Error;

/// A 6-octet BSSID in transmission order (`aa:bb:cc:dd:ee:ff`).
///
/// BSSIDs are identifiers and are treated as personal data: `Debug` prints
/// only the first three octets. Use [`crate::ExportPolicy`] or the
/// `pseudonymize` feature before exporting.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bssid([u8; 6]);

impl Bssid {
    /// Wraps six octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Copies a BSSID from a slice.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidBssidLength`] unless `bytes.len() == 6`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; 6]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidBssidLength { len: bytes.len() })
    }

    /// The six octets.
    #[must_use]
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// `true` when the Universal/Local bit (0x02 of the first octet) is set.
    ///
    /// Randomized MAC addresses set this bit, but so does any administratively
    /// assigned address.
    #[must_use]
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// `true` when the Individual/Group bit (0x01 of the first octet) is set.
    /// A valid BSSID of an infrastructure AP is an individual address.
    #[must_use]
    pub const fn is_group(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// The first three octets. They identify a registered organization only
    /// when the address is universally administered.
    #[must_use]
    pub const fn oui(&self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    /// The address as a 48-bit integer (first octet most significant).
    pub(crate) fn to_u64(self) -> u64 {
        let o = self.0;
        u64::from_be_bytes([0, 0, o[0], o[1], o[2], o[3], o[4], o[5]])
    }

    /// Builds an address from the low 48 bits of `value`.
    pub(crate) fn from_u64(value: u64) -> Self {
        let b = value.to_be_bytes();
        Self([b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}

impl fmt::Debug for Bssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c] = self.oui();
        write!(f, "Bssid({a:02x}:{b:02x}:{c:02x}:**:**:**)")
    }
}

/// Writes six octets as lower-case colon-separated hex.
pub(crate) fn write_octets(f: &mut fmt::Formatter<'_>, octets: &[u8; 6]) -> fmt::Result {
    for (i, octet) in octets.iter().enumerate() {
        if i > 0 {
            f.write_str(":")?;
        }
        write!(f, "{octet:02x}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn from_slice_requires_six_octets() {
        assert_eq!(
            Bssid::from_slice(&[0x02, 0, 0, 0, 0]),
            Err(Error::InvalidBssidLength { len: 5 })
        );
        assert_eq!(
            Bssid::from_slice(&[0x02, 0, 0, 0, 0, 1, 2]),
            Err(Error::InvalidBssidLength { len: 7 })
        );
        assert_eq!(
            Bssid::from_slice(&[]),
            Err(Error::InvalidBssidLength { len: 0 })
        );
        assert_eq!(
            Bssid::from_slice(&[0x02, 0, 0, 0, 0, 1]),
            Ok(Bssid::new([0x02, 0, 0, 0, 0, 1]))
        );
    }

    #[test]
    fn address_bits() {
        let la = Bssid::new([0x02, 0, 0, 0, 0, 1]);
        assert!(la.is_locally_administered());
        assert!(!la.is_group());
        let ua = Bssid::new([0x00, 0, 0, 0, 0, 1]);
        assert!(!ua.is_locally_administered());
        let group = Bssid::new([0x03, 0, 0, 0, 0, 1]);
        assert!(group.is_group());
        assert!(group.is_locally_administered());
        assert_eq!(la.oui(), [0x02, 0, 0]);
    }

    #[test]
    fn u64_round_trip() {
        let b = Bssid::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(b.to_u64(), 0x0211_2233_4455);
        assert_eq!(Bssid::from_u64(b.to_u64()), b);
        assert_eq!(
            Bssid::from_u64(u64::MAX),
            Bssid::new([0xff; 6])
        );
    }

    #[test]
    fn debug_redacts_lower_octets() {
        let b = Bssid::new([0x02, 0x00, 0x00, 0xab, 0xcd, 0xef]);
        let s = format!("{b:?}");
        assert_eq!(s, "Bssid(02:00:00:**:**:**)");
        assert!(!s.contains("ab"));
    }

    #[test]
    fn ordering_is_lexicographic() {
        assert!(Bssid::new([0x02, 0, 0, 0, 0, 1]) < Bssid::new([0x02, 0, 0, 0, 0, 2]));
        assert!(Bssid::new([0x02, 0, 0, 0, 1, 0]) > Bssid::new([0x02, 0, 0, 0, 0, 0xff]));
    }
}
