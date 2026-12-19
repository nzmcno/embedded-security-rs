//! Timestamp resolution (`if_tsresol`) and per-interface metadata
//! (draft-ietf-opsawg-pcapng-06, sections 4.2 and 4.3).

use crate::Error;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Timestamp resolution from the IDB `if_tsresol` option.
///
/// Encoding (draft section 4.2): most significant bit 0 means the remaining
/// seven bits are a negative power of 10, bit set means a negative power of
/// 2. Absent option means 10^-6 (microseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TsResolution {
    /// One unit is `10^-n` seconds (e.g. 6 = microseconds, 9 = nanoseconds).
    DecimalExponent(u8),
    /// One unit is `2^-n` seconds (e.g. 10 = 1/1024 s).
    BinaryExponent(u8),
}

impl TsResolution {
    /// Default resolution when `if_tsresol` is absent: microseconds.
    pub const MICROSECONDS: Self = Self::DecimalExponent(6);
    /// Nanosecond resolution.
    pub const NANOSECONDS: Self = Self::DecimalExponent(9);

    /// Decodes the single `if_tsresol` octet. Every octet value is defined.
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        if b & 0x80 == 0 {
            Self::DecimalExponent(b)
        } else {
            Self::BinaryExponent(b & 0x7F)
        }
    }

    /// Encodes as the `if_tsresol` octet, or `None` if the exponent is
    /// above 127 (not representable in seven bits).
    #[must_use]
    pub const fn to_byte(self) -> Option<u8> {
        match self {
            Self::DecimalExponent(n) if n <= 0x7F => Some(n),
            Self::BinaryExponent(n) if n <= 0x7F => Some(n | 0x80),
            _ => None,
        }
    }

    /// Converts a count of units to nanoseconds.
    ///
    /// Resolutions finer than 1 ns are truncated toward zero. Returns
    /// [`Error::TimestampOverflow`] if the result does not fit in `u64`.
    pub fn to_nanos(self, units: u64) -> Result<u64, Error> {
        match self {
            Self::DecimalExponent(n) => {
                if n <= 9 {
                    // 10^(9-n) <= 10^9, cannot overflow u64.
                    let mul = 10u64.pow(u32::from(9 - n));
                    units.checked_mul(mul).ok_or(Error::TimestampOverflow)
                } else {
                    // 10^(n-9) > u64::MAX >= units means the quotient is 0.
                    match 10u64.checked_pow(u32::from(n - 9)) {
                        Some(div) => Ok(units / div),
                        None => Ok(0),
                    }
                }
            }
            Self::BinaryExponent(n) => {
                // units < 2^64 and 10^9 < 2^30, so the product < 2^94 fits u128.
                let scaled = u128::from(units) * u128::from(NANOS_PER_SEC);
                let ns = scaled.checked_shr(u32::from(n)).unwrap_or(0);
                u64::try_from(ns).map_err(|_| Error::TimestampOverflow)
            }
        }
    }
}

impl Default for TsResolution {
    fn default() -> Self {
        Self::MICROSECONDS
    }
}

/// Per-interface metadata kept by the parser for each Interface
/// Description Block of the current section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct InterfaceInfo {
    /// Link-layer type code (PCAP LinkType registry, e.g. 1 = Ethernet,
    /// 105 = IEEE 802.11, 127 = 802.11 radiotap).
    pub link_type: u16,
    /// Maximum captured octets per packet; 0 means no limit.
    pub snap_len: u32,
    /// Timestamp resolution (`if_tsresol`, default microseconds).
    pub ts_resolution: TsResolution,
    /// Offset in seconds added to every timestamp (`if_tsoffset`, default 0).
    pub ts_offset_s: i64,
}

impl InterfaceInfo {
    /// Placeholder value used to initialise fixed-capacity tables.
    pub(crate) const EMPTY: Self = Self {
        link_type: 0,
        snap_len: 0,
        ts_resolution: TsResolution::MICROSECONDS,
        ts_offset_s: 0,
    };

    /// Creates interface metadata (e.g. for converting timestamps of
    /// externally parsed blocks).
    #[must_use]
    pub const fn new(link_type: u16, snap_len: u32, ts_resolution: TsResolution, ts_offset_s: i64) -> Self {
        Self { link_type, snap_len, ts_resolution, ts_offset_s }
    }

    /// Converts a raw 64-bit block timestamp to nanoseconds since
    /// 1970-01-01 00:00:00 UTC, applying `if_tsresol` and `if_tsoffset`.
    ///
    /// Returns [`Error::TimestampOverflow`] if the result is negative
    /// (before 1970) or exceeds `u64` nanoseconds.
    pub fn timestamp_ns(&self, raw: u64) -> Result<u64, Error> {
        let base = self.ts_resolution.to_nanos(raw)?;
        // i64 * 10^9 and u64 + that both fit easily in i128.
        let offset_ns = i128::from(self.ts_offset_s) * i128::from(NANOS_PER_SEC);
        let total = i128::from(base) + offset_ns;
        u64::try_from(total).map_err(|_| Error::TimestampOverflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_round_trip() {
        for b in 0u8..=255 {
            assert_eq!(TsResolution::from_byte(b).to_byte(), Some(b));
        }
        assert_eq!(TsResolution::DecimalExponent(128).to_byte(), None);
        assert_eq!(TsResolution::BinaryExponent(200).to_byte(), None);
    }

    #[test]
    fn decoding_examples_from_draft() {
        // Draft 4.2: 6 = microseconds, MSB set with 10 = 1/1024 s.
        assert_eq!(TsResolution::from_byte(6), TsResolution::DecimalExponent(6));
        assert_eq!(TsResolution::from_byte(0x8A), TsResolution::BinaryExponent(10));
    }

    #[test]
    fn decimal_conversions() {
        assert_eq!(TsResolution::MICROSECONDS.to_nanos(1), Ok(1_000));
        assert_eq!(TsResolution::NANOSECONDS.to_nanos(123), Ok(123));
        assert_eq!(TsResolution::DecimalExponent(0).to_nanos(2), Ok(2_000_000_000));
        // 10^-12 s units: 1500 ps = 1 ns (truncated).
        assert_eq!(TsResolution::DecimalExponent(12).to_nanos(1_500), Ok(1));
        // Huge exponent: divisor exceeds u64, quotient is 0.
        assert_eq!(TsResolution::DecimalExponent(127).to_nanos(u64::MAX), Ok(0));
        assert_eq!(TsResolution::DecimalExponent(255).to_nanos(u64::MAX), Ok(0));
        // 10^(28-9) = 10^19 fits u64: u64::MAX / 10^19 = 1.
        assert_eq!(TsResolution::DecimalExponent(28).to_nanos(u64::MAX), Ok(1));
    }

    #[test]
    fn decimal_overflow() {
        assert_eq!(TsResolution::DecimalExponent(0).to_nanos(u64::MAX), Err(Error::TimestampOverflow));
        assert_eq!(TsResolution::MICROSECONDS.to_nanos(u64::MAX / 1_000 + 1), Err(Error::TimestampOverflow));
        assert_eq!(TsResolution::MICROSECONDS.to_nanos(u64::MAX / 1_000), Ok(u64::MAX / 1_000 * 1_000));
    }

    #[test]
    fn binary_conversions() {
        // 1024 units of 1/1024 s = 1 s.
        assert_eq!(TsResolution::BinaryExponent(10).to_nanos(1024), Ok(1_000_000_000));
        // 2^0 = 1 s units.
        assert_eq!(TsResolution::BinaryExponent(0).to_nanos(3), Ok(3_000_000_000));
        assert_eq!(TsResolution::BinaryExponent(0).to_nanos(u64::MAX), Err(Error::TimestampOverflow));
        // 2^-30 s units: (2^30 * 10^9) >> 30 = 10^9.
        assert_eq!(TsResolution::BinaryExponent(30).to_nanos(1 << 30), Ok(1_000_000_000));
        // Shifts at or beyond 128 yield 0 rather than panicking.
        assert_eq!(TsResolution::BinaryExponent(127).to_nanos(u64::MAX), Ok(0));
        assert_eq!(TsResolution::BinaryExponent(200).to_nanos(u64::MAX), Ok(0));
    }

    #[test]
    fn offset_application() {
        let info = InterfaceInfo::new(1, 0, TsResolution::NANOSECONDS, 10);
        assert_eq!(info.timestamp_ns(5), Ok(10_000_000_005));
        let neg = InterfaceInfo::new(1, 0, TsResolution::NANOSECONDS, -1);
        assert_eq!(neg.timestamp_ns(1_000_000_000), Ok(0));
        assert_eq!(neg.timestamp_ns(999_999_999), Err(Error::TimestampOverflow));
        let big = InterfaceInfo::new(1, 0, TsResolution::NANOSECONDS, i64::MAX);
        assert_eq!(big.timestamp_ns(0), Err(Error::TimestampOverflow));
        let min = InterfaceInfo::new(1, 0, TsResolution::NANOSECONDS, i64::MIN);
        assert_eq!(min.timestamp_ns(u64::MAX), Err(Error::TimestampOverflow));
    }
}
