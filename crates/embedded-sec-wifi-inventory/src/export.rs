//! Privacy-filtered export views.
//!
//! BSSIDs and SSIDs are identifiers and may be personal data. Before records
//! leave the device (logs, reports, uplinks), apply an [`ExportPolicy`]. The
//! default policy keeps only the BSSID's first three octets and the SSID's
//! length.

use core::fmt;

use crate::bssid::{write_octets, Bssid};
use crate::inventory::ApEntry;
use crate::ssid::Ssid;
use crate::Error;

/// Number of bits in a BSSID.
pub const BSSID_BITS: u8 = 48;

/// Mask for the low 48 bits of a `u64`.
const LOW_48: u64 = 0xFFFF_FFFF_FFFF;

/// How the BSSID is exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BssidMask {
    /// Export all six octets unchanged (explicit opt-in).
    Full,
    /// Keep octets 0–2 (the OUI position), zero octets 3–5.
    ///
    /// For locally administered (often randomized) addresses the first three
    /// octets are not an organization identifier and may themselves be random.
    OuiOnly,
    /// Zero the given number of least significant bits (0–48).
    ZeroLowerBits(u8),
    /// Do not export the BSSID.
    Omit,
}

impl BssidMask {
    /// Applies the mask. `ZeroLowerBits` values above 48 are treated as 48
    /// (use [`ExportPolicy::new`] to reject them instead).
    #[must_use]
    pub fn apply(self, bssid: &Bssid) -> Option<MaskedBssid> {
        let value = bssid.to_u64();
        let masked = match self {
            Self::Full => value,
            Self::OuiOnly => value & (LOW_48 & !0xFF_FFFF),
            Self::ZeroLowerBits(bits) => {
                let keep = if bits >= BSSID_BITS {
                    0
                } else {
                    u64::MAX.checked_shl(u32::from(bits)).unwrap_or(0) & LOW_48
                };
                value & keep
            }
            Self::Omit => return None,
        };
        Some(MaskedBssid(Bssid::from_u64(masked).octets()))
    }
}

/// How the SSID is exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SsidExport {
    /// Export the SSID octets (explicit opt-in).
    Full,
    /// Export only the length and hidden flag.
    LengthOnly,
    /// Export neither SSID nor length (the hidden flag is still exported).
    Omit,
}

/// Export policy for [`ApEntry::export`] and
/// [`Inventory::export_iter`](crate::Inventory::export_iter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExportPolicy {
    bssid: BssidMask,
    ssid: SsidExport,
}

impl Default for ExportPolicy {
    /// [`ExportPolicy::minimal`].
    fn default() -> Self {
        Self::minimal()
    }
}

impl ExportPolicy {
    /// Validates and builds a policy.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidMaskBits`] if `bssid` is `ZeroLowerBits(n)` with
    /// `n > 48`.
    pub fn new(bssid: BssidMask, ssid: SsidExport) -> Result<Self, Error> {
        if let BssidMask::ZeroLowerBits(bits) = bssid {
            if bits > BSSID_BITS {
                return Err(Error::InvalidMaskBits(bits));
            }
        }
        Ok(Self { bssid, ssid })
    }

    /// Privacy-preserving default: `OuiOnly` BSSID, `LengthOnly` SSID.
    #[must_use]
    pub const fn minimal() -> Self {
        Self {
            bssid: BssidMask::OuiOnly,
            ssid: SsidExport::LengthOnly,
        }
    }

    /// The BSSID rule.
    #[must_use]
    pub const fn bssid_mask(&self) -> BssidMask {
        self.bssid
    }

    /// The SSID rule.
    #[must_use]
    pub const fn ssid_export(&self) -> SsidExport {
        self.ssid
    }
}

/// A BSSID after masking. `Display` and `Debug` print colon-separated
/// lower-case hex; what remains depends on the [`BssidMask`] applied.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MaskedBssid([u8; 6]);

impl MaskedBssid {
    /// The masked octets.
    #[must_use]
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MaskedBssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_octets(f, &self.0)
    }
}

impl fmt::Debug for MaskedBssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MaskedBssid(")?;
        write_octets(f, &self.0)?;
        f.write_str(")")
    }
}

/// Privacy-filtered copy of an [`ApEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ExportedAp {
    /// Masked BSSID, `None` under [`BssidMask::Omit`].
    pub bssid: Option<MaskedBssid>,
    /// Locally administered bit of the original BSSID.
    pub locally_administered: bool,
    /// SSID, only under [`SsidExport::Full`].
    pub ssid: Option<Ssid>,
    /// SSID length, under [`SsidExport::Full`] and [`SsidExport::LengthOnly`].
    pub ssid_len: Option<u8>,
    /// Hidden-SSID flag (always exported).
    pub ssid_hidden: bool,
    /// Channel from the most recent sighting.
    pub channel: u8,
    /// RSSI (dBm) from the most recent sighting.
    pub last_rssi_dbm: i8,
    /// Opaque security flags from the most recent sighting.
    pub security_flags: u8,
    /// First sighting timestamp (ms).
    pub first_seen_ms: u64,
    /// Last sighting timestamp (ms).
    pub last_seen_ms: u64,
    /// Number of sightings.
    pub seen_count: u32,
}

impl ExportedAp {
    pub(crate) fn from_entry(entry: &ApEntry, policy: &ExportPolicy) -> Self {
        let bssid = entry.bssid();
        let ssid = entry.ssid();
        let ssid_len = u8::try_from(ssid.len()).ok();
        let (exported_ssid, exported_len) = match policy.ssid {
            SsidExport::Full => (Some(*ssid), ssid_len),
            SsidExport::LengthOnly => (None, ssid_len),
            SsidExport::Omit => (None, None),
        };
        Self {
            bssid: policy.bssid.apply(&bssid),
            locally_administered: bssid.is_locally_administered(),
            ssid: exported_ssid,
            ssid_len: exported_len,
            ssid_hidden: ssid.is_hidden(),
            channel: entry.channel(),
            last_rssi_dbm: entry.last_rssi_dbm(),
            security_flags: entry.security_flags(),
            first_seen_ms: entry.first_seen_ms(),
            last_seen_ms: entry.last_seen_ms(),
            seen_count: entry.seen_count(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn sample() -> Bssid {
        Bssid::new([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
    }

    #[test]
    fn masks() {
        let b = sample();
        assert_eq!(
            BssidMask::Full.apply(&b).map(|m| m.octets()),
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(
            BssidMask::OuiOnly.apply(&b).map(|m| m.octets()),
            Some([0x02, 0x11, 0x22, 0, 0, 0])
        );
        assert_eq!(
            BssidMask::ZeroLowerBits(0).apply(&b).map(|m| m.octets()),
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(
            BssidMask::ZeroLowerBits(8).apply(&b).map(|m| m.octets()),
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0])
        );
        // 12 bits: 0x...4455 -> 0x...4000
        assert_eq!(
            BssidMask::ZeroLowerBits(12).apply(&b).map(|m| m.octets()),
            Some([0x02, 0x11, 0x22, 0x33, 0x40, 0])
        );
        assert_eq!(
            BssidMask::ZeroLowerBits(48).apply(&b).map(|m| m.octets()),
            Some([0; 6])
        );
        // Out-of-range values clamp when applied directly.
        assert_eq!(
            BssidMask::ZeroLowerBits(200).apply(&b).map(|m| m.octets()),
            Some([0; 6])
        );
        assert_eq!(BssidMask::Omit.apply(&b), None);
    }

    #[test]
    fn policy_validation() {
        assert!(ExportPolicy::new(BssidMask::ZeroLowerBits(48), SsidExport::Omit).is_ok());
        assert_eq!(
            ExportPolicy::new(BssidMask::ZeroLowerBits(49), SsidExport::Omit),
            Err(Error::InvalidMaskBits(49))
        );
        assert_eq!(ExportPolicy::default(), ExportPolicy::minimal());
        assert_eq!(ExportPolicy::minimal().bssid_mask(), BssidMask::OuiOnly);
        assert_eq!(
            ExportPolicy::minimal().ssid_export(),
            SsidExport::LengthOnly
        );
    }

    #[test]
    fn masked_display() {
        let m = BssidMask::OuiOnly.apply(&sample()).unwrap();
        assert_eq!(format!("{m}"), "02:11:22:00:00:00");
        assert_eq!(format!("{m:?}"), "MaskedBssid(02:11:22:00:00:00)");
    }
}
