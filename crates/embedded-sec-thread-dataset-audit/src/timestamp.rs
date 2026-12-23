//! Active and pending timestamps.

use crate::source::Value;

/// A dataset timestamp. Of two datasets, the one with the later timestamp wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp {
    /// Seconds, 48 bits. Networks may count up from a small number instead of
    /// using the time of day.
    pub seconds: u64,
    /// Fractions of a second in units of 1/32768, 15 bits.
    pub ticks: u16,
    /// Whether the time comes from an authoritative source.
    pub authoritative: bool,
}

impl Timestamp {
    pub(crate) fn from_value(value: &Value<'_>) -> Option<Self> {
        let [s5, s4, s3, s2, s1, s0, high, low] = value.array()?;
        let ticks_and_flag = u16::from_be_bytes([high, low]);
        Some(Self {
            seconds: u64::from_be_bytes([0, 0, s5, s4, s3, s2, s1, s0]),
            ticks: ticks_and_flag >> 1,
            authoritative: ticks_and_flag & 1 == 1,
        })
    }

    /// Whether all 64 bits are set, which OpenThread uses for "no timestamp"
    /// (v2026.12.0, `src/core/meshcop/timestamp.cpp:58-69`).
    #[must_use]
    pub const fn is_invalid(&self) -> bool {
        self.seconds == 0xFFFF_FFFF_FFFF && self.ticks == 0x7FFF && self.authoritative
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Source;

    fn timestamp(value: [u8; 8]) -> Timestamp {
        let [a, b, c, d, e, f, g, h] = value;
        let bytes = [14, 8, a, b, c, d, e, f, g, h];
        let tlv = Source::Bytes(&bytes).tlv(0).unwrap();
        Timestamp::from_value(&tlv.value).unwrap()
    }

    #[test]
    fn fields_do_not_overlap() {
        for (value, seconds, ticks, authoritative) in [
            ([0, 0, 0, 0, 0, 1, 0, 0], 1, 0, false),
            ([0, 0, 0, 0, 0, 0, 0, 1], 0, 0, true),
            ([0, 0, 0, 0, 0, 0, 0, 2], 0, 1, false),
            ([0, 0, 0, 0, 0, 0, 0xFF, 0xFE], 0, 0x7FFF, false),
            ([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0], 0xFFFF_FFFF_FFFF, 0, false),
            ([1, 2, 3, 4, 5, 6, 0, 0], 0x0102_0304_0506, 0, false),
        ] {
            let expected = Timestamp {
                seconds,
                ticks,
                authoritative,
            };
            assert_eq!(timestamp(value), expected);
            assert!(!expected.is_invalid());
        }
    }

    #[test]
    fn only_all_ones_is_invalid() {
        assert!(timestamp([0xFF; 8]).is_invalid());
        for bit in 0..64 {
            let value = (u64::MAX ^ (1 << bit)).to_be_bytes();
            assert!(!timestamp(value).is_invalid(), "bit {bit}");
        }
    }
}
