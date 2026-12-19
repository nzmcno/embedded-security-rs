//! Bounds-checked little-endian reader shared by the RSN and WPA parsers.

use crate::error::{Field, ParseError};
use crate::suite::{SuiteList, SuiteSelector};

/// Size of one suite selector on the wire.
const SELECTOR_LEN: usize = 4;

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.rest.len()
    }

    pub(crate) fn take<const N: usize>(&mut self, field: Field) -> Result<[u8; N], ParseError> {
        let Some((head, tail)) = self.rest.split_first_chunk::<N>() else {
            return Err(ParseError::Truncated { field });
        };
        self.rest = tail;
        Ok(*head)
    }

    pub(crate) fn u16_le(&mut self, field: Field) -> Result<u16, ParseError> {
        self.take::<2>(field).map(u16::from_le_bytes)
    }

    pub(crate) fn selector(&mut self, field: Field) -> Result<SuiteSelector, ParseError> {
        self.take::<4>(field).map(SuiteSelector::from_bytes)
    }

    pub(crate) fn skip(&mut self, len: usize, field: Field) -> Result<(), ParseError> {
        match self.rest.get(len..) {
            Some(tail) => {
                self.rest = tail;
                Ok(())
            }
            None => Err(ParseError::Truncated { field }),
        }
    }
}

/// Reads `count (u16 LE)` followed by `count` selectors.
///
/// Every declared selector is mapped and contributes to the returned bit
/// mask; only the first `MAX_LISTED_SUITES` are stored. The whole list
/// length is checked before reading so that a huge count fails fast.
pub(crate) fn read_suite_list<T: Copy>(
    reader: &mut Reader<'_>,
    count_field: Field,
    list_field: Field,
    map: impl Fn(SuiteSelector) -> T,
    bit: impl Fn(T) -> u32,
) -> Result<(SuiteList<T>, u32), ParseError> {
    let count = reader.u16_le(count_field)?;
    let needed = usize::from(count)
        .checked_mul(SELECTOR_LEN)
        .ok_or(ParseError::Truncated { field: list_field })?;
    if reader.remaining() < needed {
        return Err(ParseError::Truncated { field: list_field });
    }
    let mut list = SuiteList::with_declared(count);
    let mut mask = 0u32;
    for _ in 0..count {
        let item = map(reader.selector(list_field)?);
        mask |= bit(item);
        list.push(item);
    }
    Ok((list, mask))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::CipherSuite;

    #[test]
    fn reader_little_endian_and_truncation() {
        let mut r = Reader::new(&[0x34, 0x12, 0xff]);
        assert_eq!(r.u16_le(Field::Version), Ok(0x1234));
        assert_eq!(
            r.u16_le(Field::PmkidCount),
            Err(ParseError::Truncated {
                field: Field::PmkidCount
            })
        );
        // A failed read does not consume input.
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.skip(1, Field::PmkidList), Ok(()));
        assert!(r.is_empty());
        assert_eq!(
            r.skip(1, Field::PmkidList),
            Err(ParseError::Truncated {
                field: Field::PmkidList
            })
        );
    }

    #[test]
    fn suite_list_count_checks() {
        // count 2 but only one selector present.
        let bytes = [0x02, 0x00, 0x00, 0x0f, 0xac, 0x04];
        let mut r = Reader::new(&bytes);
        let res = read_suite_list(
            &mut r,
            Field::PairwiseCount,
            Field::PairwiseList,
            CipherSuite::from_rsn_selector,
            CipherSuite::bit,
        );
        assert_eq!(
            res.map(|_| ()),
            Err(ParseError::Truncated {
                field: Field::PairwiseList
            })
        );
        // count 0xffff with no data fails fast.
        let mut r = Reader::new(&[0xff, 0xff]);
        let res = read_suite_list(
            &mut r,
            Field::AkmCount,
            Field::AkmList,
            CipherSuite::from_rsn_selector,
            CipherSuite::bit,
        );
        assert!(res.is_err());
    }
}
