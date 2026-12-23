//! Bounds-checked access to the dataset, whether it was supplied as bytes or
//! as hexadecimal text.
//!
//! The text is decoded digit by digit on access, so no decoded copy of the
//! secrets is made. These types deliberately do not implement `Debug`: they
//! borrow the input.

/// Length byte that announces the extended TLV form
/// (OpenThread v2026.12.0, `src/core/common/tlvs.hpp:854`).
const EXTENDED_LENGTH: u8 = 0xFF;

/// The bytes of a dataset.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    /// The bytes themselves.
    Bytes(&'a [u8]),
    /// Two hexadecimal digits per byte.
    Hex(&'a [u8]),
}

impl<'a> Source<'a> {
    /// Number of dataset bytes.
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Hex(digits) => digits.len() / 2,
        }
    }

    /// The byte at `index`. `None` past the end or on an invalid digit.
    fn byte(self, index: usize) -> Option<u8> {
        match self {
            Self::Bytes(bytes) => bytes.get(index).copied(),
            Self::Hex(digits) => {
                let first = index.checked_mul(2)?;
                let high = hex_digit(*digits.get(first)?)?;
                let low = hex_digit(*digits.get(first.checked_add(1)?)?)?;
                Some((high << 4) | low)
            }
        }
    }

    /// Reads the TLV that starts at `offset`. `None` if it does not fit.
    pub(crate) fn tlv(self, offset: usize) -> Option<Tlv<'a>> {
        let tlv_type = self.byte(offset)?;
        let short_len = self.byte(offset.checked_add(1)?)?;
        let extended = short_len == EXTENDED_LENGTH;
        let (start, len) = if extended {
            let high = self.byte(offset.checked_add(2)?)?;
            let low = self.byte(offset.checked_add(3)?)?;
            (offset.checked_add(4)?, u16::from_be_bytes([high, low]))
        } else {
            (offset.checked_add(2)?, u16::from(short_len))
        };
        let len = usize::from(len);
        let end = start.checked_add(len)?;
        if end > self.len() {
            return None;
        }
        Some(Tlv {
            tlv_type,
            offset,
            extended,
            end,
            value: Value {
                source: self,
                start,
                len,
            },
        })
    }
}

fn hex_digit(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// One TLV whose value lies completely inside the dataset.
#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tlv_type: u8,
    /// Offset of the type byte.
    pub(crate) offset: usize,
    /// Whether the extended length form was used.
    pub(crate) extended: bool,
    /// Offset of the first byte after the value.
    pub(crate) end: usize,
    pub(crate) value: Value<'a>,
}

/// The value of a TLV.
#[derive(Clone, Copy)]
pub(crate) struct Value<'a> {
    source: Source<'a>,
    start: usize,
    len: usize,
}

impl Value<'_> {
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// The byte at `index` of the value. `None` past its end.
    pub(crate) fn byte(&self, index: usize) -> Option<u8> {
        if index >= self.len {
            return None;
        }
        self.source.byte(self.start.checked_add(index)?)
    }

    /// `N` bytes starting at `index`. `None` if the value ends earlier.
    pub(crate) fn array_at<const N: usize>(&self, index: usize) -> Option<[u8; N]> {
        let mut array = [0; N];
        for (position, slot) in array.iter_mut().enumerate() {
            *slot = self.byte(index.checked_add(position)?)?;
        }
        Some(array)
    }

    /// The whole value, if it has exactly `N` bytes.
    ///
    /// Not for secrets, because it copies them.
    pub(crate) fn array<const N: usize>(&self) -> Option<[u8; N]> {
        if self.len != N {
            return None;
        }
        self.array_at(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_bytes_read_the_same() {
        let bytes = Source::Bytes(&[0x00, 0x9F, 0xA5, 0xFF]);
        let hex = Source::Hex(b"009fA5Ff");
        assert_eq!(bytes.len(), 4);
        assert_eq!(hex.len(), 4);
        for index in 0..6 {
            assert_eq!(bytes.byte(index), hex.byte(index));
        }
        assert_eq!(hex.byte(3), Some(0xFF));
        assert_eq!(hex.byte(4), None);
        assert_eq!(hex.byte(usize::MAX), None);
    }

    #[test]
    fn invalid_digit_reads_as_none() {
        assert_eq!(Source::Hex(b"0g").byte(0), None);
        assert_eq!(Source::Hex(b"g0").byte(0), None);
    }

    #[test]
    fn short_form() {
        let source = Source::Bytes(&[9, 2, 0xAA, 0xBB, 7]);
        let tlv = source.tlv(0).unwrap();
        assert_eq!((tlv.tlv_type, tlv.offset, tlv.end), (9, 0, 4));
        assert!(!tlv.extended);
        assert_eq!(tlv.value.array::<2>(), Some([0xAA, 0xBB]));
        assert_eq!(tlv.value.array::<1>(), None);
        assert_eq!(tlv.value.array::<3>(), None);
        assert_eq!(tlv.value.array_at::<1>(1), Some([0xBB]));
        assert_eq!(tlv.value.array_at::<1>(2), None);
        // The byte after the value is not part of it.
        assert_eq!(tlv.value.byte(2), None);
        assert_eq!(tlv.value.byte(usize::MAX), None);
    }

    #[test]
    fn empty_value() {
        let tlv = Source::Bytes(&[9, 0]).tlv(0).unwrap();
        assert_eq!(tlv.end, 2);
        assert_eq!(tlv.value.len(), 0);
        assert_eq!(tlv.value.byte(0), None);
    }

    #[test]
    fn extended_form() {
        let source = Source::Bytes(&[9, 0xFF, 0, 2, 0xAA, 0xBB]);
        let tlv = source.tlv(0).unwrap();
        assert!(tlv.extended);
        assert_eq!(tlv.end, 6);
        assert_eq!(tlv.value.array::<2>(), Some([0xAA, 0xBB]));
    }

    #[test]
    fn incomplete_tlvs_are_none() {
        let cases: [&[u8]; 8] = [
            &[],
            &[9],
            &[9, 1],
            &[9, 2, 0xAA],
            &[9, 0xFF],
            &[9, 0xFF, 0],
            &[9, 0xFF, 0, 1],
            &[9, 0xFF, 1, 0, 0xAA],
        ];
        for bytes in cases {
            assert!(Source::Bytes(bytes).tlv(0).is_none(), "{bytes:?}");
        }
        assert!(Source::Bytes(&[9, 0]).tlv(usize::MAX).is_none());
    }
}
