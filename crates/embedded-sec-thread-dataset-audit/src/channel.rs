//! Channel and channel mask.

use crate::source::Value;

/// Channel page of the 2.4 GHz band.
const PAGE_2_4_GHZ: u8 = 0;
/// First and last channel of the 2.4 GHz band.
const FIRST_CHANNEL: u16 = 11;
const LAST_CHANNEL: u16 = 26;
/// Bits 11 to 26.
const CHANNELS_2_4_GHZ: u32 = 0x07FF_F800;

/// A radio channel as stored in a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Channel {
    /// Channel page. 0 is the 2.4 GHz band.
    pub page: u8,
    /// Channel number. On page 0, 11 to 26 are valid.
    pub number: u16,
}

impl Channel {
    pub(crate) fn from_value(value: &Value<'_>) -> Option<Self> {
        let [page, high, low] = value.array()?;
        Some(Self {
            page,
            number: u16::from_be_bytes([high, low]),
        })
    }

    /// Whether the channel is on page 0, valid or not.
    #[must_use]
    pub const fn is_page_2_4_ghz(&self) -> bool {
        self.page == PAGE_2_4_GHZ
    }

    /// Whether this is one of the channels 11 to 26 on page 0.
    #[must_use]
    pub const fn is_valid_2_4_ghz(&self) -> bool {
        self.is_page_2_4_ghz() && self.number >= FIRST_CHANNEL && self.number <= LAST_CHANNEL
    }
}

/// The channels a network may use.
///
/// Only page 0 is decoded. For other pages, the crate notes that they exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelMask {
    /// Bit `k` stands for channel `k` of page 0.
    page_0: u32,
    other_pages: bool,
}

impl ChannelMask {
    /// Decodes the entries: page, mask length, mask. In the mask, channel 0 is
    /// the most significant bit of the first byte.
    ///
    /// Several entries for page 0 are combined, as OpenThread does. `None` if
    /// there is no entry, one is cut off, or a page 0 mask does not have 4
    /// bytes.
    pub(crate) fn from_value(value: &Value<'_>) -> Option<Self> {
        if value.len() == 0 {
            return None;
        }
        let mut mask = Self {
            page_0: 0,
            other_pages: false,
        };
        let mut index = 0usize;
        while index < value.len() {
            let [page, mask_len] = value.array_at(index)?;
            let start = index.checked_add(2)?;
            let end = start.checked_add(usize::from(mask_len))?;
            if end > value.len() {
                return None;
            }
            if page == PAGE_2_4_GHZ {
                if mask_len != 4 {
                    return None;
                }
                mask.page_0 |= u32::from_be_bytes(value.array_at(start)?).reverse_bits();
            } else {
                mask.other_pages = true;
            }
            index = end;
        }
        Some(mask)
    }

    /// The channels 11 to 26 of page 0. Bit `k` stands for channel `k`, which
    /// is how OpenThread prints a channel mask.
    #[must_use]
    pub const fn channels_2_4_ghz(&self) -> u32 {
        self.page_0 & CHANNELS_2_4_GHZ
    }

    /// Whether the mask has entries for pages other than 0.
    #[must_use]
    pub const fn has_other_pages(&self) -> bool {
        self.other_pages
    }

    /// Whether a channel of page 0 is in the mask. `false` for channels of
    /// other pages and for channels outside 11 to 26.
    #[must_use]
    pub const fn contains_2_4_ghz(&self, channel: Channel) -> bool {
        channel.is_valid_2_4_ghz() && (self.channels_2_4_ghz() >> channel.number) & 1 == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Source;
    use std::vec::Vec;

    fn mask(value: &[u8]) -> Option<ChannelMask> {
        let mut bytes = Vec::from([53, u8::try_from(value.len()).unwrap()]);
        bytes.extend_from_slice(value);
        let tlv = Source::Bytes(&bytes).tlv(0).unwrap();
        ChannelMask::from_value(&tlv.value)
    }

    #[test]
    fn all_channels() {
        // 0x001FFFE0 has bits 5 to 20 set. Counted from the other end, these
        // are channels 31 - 20 = 11 to 31 - 5 = 26. OpenThread prints this mask
        // as 0x07fff800 (README_DATASET.md:49, :761).
        let mask = mask(&[0, 4, 0x00, 0x1F, 0xFF, 0xE0]).unwrap();
        assert_eq!(mask.channels_2_4_ghz(), 0x07FF_F800);
        assert!(!mask.has_other_pages());
    }

    #[test]
    fn single_channels() {
        // Channel 11: byte 1, bit 7 - 3 = 4. Channel 26: byte 3, bit 7 - 2 = 5.
        for (value, expected) in [
            ([0, 4, 0x00, 0x10, 0x00, 0x00], 11),
            ([0, 4, 0x00, 0x00, 0x00, 0x20], 26),
        ] {
            let mask = mask(&value).unwrap();
            for number in 0..=u16::from(u8::MAX) {
                let channel = Channel { page: 0, number };
                assert_eq!(mask.contains_2_4_ghz(channel), number == expected);
                assert!(!mask.contains_2_4_ghz(Channel { page: 2, number }));
            }
        }
    }

    #[test]
    fn channels_outside_the_band_are_ignored() {
        // Every bit except those of 11 to 26.
        let mask = mask(&[0, 4, 0xFF, 0xE0, 0x00, 0x1F]).unwrap();
        assert_eq!(mask.channels_2_4_ghz(), 0);
        assert!(!mask.contains_2_4_ghz(Channel { page: 0, number: 10 }));
        assert!(!mask.contains_2_4_ghz(Channel { page: 0, number: 27 }));
        assert!(!mask.contains_2_4_ghz(Channel { page: 0, number: u16::MAX }));
    }

    #[test]
    fn several_entries() {
        let mask = mask(&[
            0, 4, 0x00, 0x10, 0x00, 0x00, // channel 11
            2, 1, 0xFF, // another page, any length
            0, 4, 0x00, 0x00, 0x00, 0x20, // channel 26
        ])
        .unwrap();
        assert_eq!(mask.channels_2_4_ghz(), (1 << 11) | (1 << 26));
        assert!(mask.has_other_pages());
    }

    #[test]
    fn malformed_masks() {
        let cases: [&[u8]; 6] = [
            &[],
            &[0],
            &[0, 4, 0, 0, 0],
            &[0, 3, 0, 0, 0],
            &[0, 5, 0, 0, 0, 0, 0],
            &[0, 4, 0, 0, 0, 0, 2],
        ];
        for value in cases {
            assert_eq!(mask(value), None, "{value:?}");
        }
    }

    #[test]
    fn channel_limits() {
        for (page, number, valid) in [
            (0, 10, false),
            (0, 11, true),
            (0, 26, true),
            (0, 27, false),
            (0, 0x010B, false),
            (2, 11, false),
        ] {
            assert_eq!(Channel { page, number }.is_valid_2_4_ghz(), valid);
        }
    }
}
