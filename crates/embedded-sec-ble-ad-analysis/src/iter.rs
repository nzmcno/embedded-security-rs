//! Lazy, bounded iteration over AD structures (Core Spec Vol 3 Part C §11).

use core::fmt;
use core::iter::FusedIterator;

use crate::{AdType, ParseError};

/// One structurally complete AD structure borrowed from the payload.
///
/// `Debug` prints only the offset, type and data length, never the data
/// (advertising data may carry names, identifiers or out-of-band pairing
/// secrets). Use [`AdStructure::data`] to access the octets explicitly.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdStructure<'a> {
    offset: usize,
    ad_type: AdType,
    data: &'a [u8],
}

impl<'a> AdStructure<'a> {
    /// Offset of this structure's Length octet within the payload.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// The AD type octet.
    #[must_use]
    pub const fn ad_type(&self) -> AdType {
        self.ad_type
    }

    /// The AD data (excluding the Length and AD type octets).
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Encoded size of this structure on the wire: Length octet + AD type
    /// octet + data.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        // data.len() <= 254 because the Length octet is a u8 including the
        // AD type octet, so this cannot overflow.
        self.data.len() + 2
    }
}

impl fmt::Debug for AdStructure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdStructure")
            .field("offset", &self.offset)
            .field("ad_type", &self.ad_type)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// How iteration ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdEnd {
    /// Every octet of the payload was consumed by complete structures.
    EndOfPayload,
    /// A Length octet of zero ended the significant part early (Core Vol 3
    /// Part C §11). The remaining octets are the non-significant part.
    ZeroLength {
        /// Offset of the zero Length octet (= length of the significant part).
        offset: usize,
        /// `true` if any octet after the zero Length octet is non-zero.
        nonzero_padding: bool,
    },
    /// Iteration stopped at a structural error (also yielded as `Err`).
    Error(ParseError),
}

/// Lazy iterator over the AD structures of a payload.
///
/// Yields `Ok(AdStructure)` for each complete structure, at most one
/// `Err(ParseError)`, and then stops. Each `Ok` item consumes at least two
/// octets, so at most `payload.len() / 2 + 1` items are produced. After the
/// iterator returns `None`, [`AdIter::end`] reports why.
#[derive(Clone)]
pub struct AdIter<'a> {
    payload: &'a [u8],
    pos: usize,
    end: Option<AdEnd>,
}

/// Creates a lazy iterator over the AD structures in `payload`.
///
/// No length limit is applied here; see [`crate::analyze`] for legacy (31
/// octets) and extended (1650 octets) limit checks.
#[must_use]
pub fn iter_ad(payload: &[u8]) -> AdIter<'_> {
    AdIter {
        payload,
        pos: 0,
        end: None,
    }
}

impl fmt::Debug for AdIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdIter")
            .field("payload_len", &self.payload.len())
            .field("pos", &self.pos)
            .field("end", &self.end)
            .finish()
    }
}

impl<'a> AdIter<'a> {
    /// Why iteration ended, or `None` while items may still be produced.
    #[must_use]
    pub const fn end(&self) -> Option<AdEnd> {
        self.end
    }

    /// Offset of the next octet to be read.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    fn finish(&mut self, end: AdEnd) {
        self.end = Some(end);
    }
}

impl<'a> Iterator for AdIter<'a> {
    type Item = Result<AdStructure<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.end.is_some() {
            return None;
        }
        let Some(rest) = self.payload.get(self.pos..) else {
            self.finish(AdEnd::EndOfPayload);
            return None;
        };
        let Some((&len, after)) = rest.split_first() else {
            self.finish(AdEnd::EndOfPayload);
            return None;
        };
        let offset = self.pos;
        if len == 0 {
            let nonzero_padding = after.iter().any(|&b| b != 0);
            self.finish(AdEnd::ZeroLength {
                offset,
                nonzero_padding,
            });
            return None;
        }
        if after.is_empty() {
            let err = ParseError::Truncated { offset };
            self.finish(AdEnd::Error(err));
            return Some(Err(err));
        }
        let declared = usize::from(len);
        let Some((body, _)) = after.split_at_checked(declared) else {
            let err = ParseError::LengthOverrun {
                offset,
                declared: len,
                available: after.len(),
            };
            self.finish(AdEnd::Error(err));
            return Some(Err(err));
        };
        let Some((&ty, data)) = body.split_first() else {
            // Unreachable: `declared >= 1` and `body.len() == declared`.
            let err = ParseError::Truncated { offset };
            self.finish(AdEnd::Error(err));
            return Some(Err(err));
        };
        self.pos = offset.saturating_add(1).saturating_add(declared);
        Some(Ok(AdStructure {
            offset,
            ad_type: AdType::from_u8(ty),
            data,
        }))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.end.is_some() {
            return (0, Some(0));
        }
        let remaining = self.payload.len().saturating_sub(self.pos);
        (0, Some(remaining / 2 + 1))
    }
}

impl FusedIterator for AdIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_payload() {
        let mut it = iter_ad(&[]);
        assert!(it.next().is_none());
        assert_eq!(it.end(), Some(AdEnd::EndOfPayload));
    }

    #[test]
    fn single_zero_terminator() {
        let mut it = iter_ad(&[0x00]);
        assert!(it.next().is_none());
        assert_eq!(
            it.end(),
            Some(AdEnd::ZeroLength {
                offset: 0,
                nonzero_padding: false
            })
        );
    }

    #[test]
    fn two_structures() {
        // 02 01 06 | 03 09 41 42
        let p = [0x02, 0x01, 0x06, 0x03, 0x09, 0x41, 0x42];
        let items: std::vec::Vec<_> = iter_ad(&p).collect();
        assert_eq!(items.len(), 2);
        let a = items[0].unwrap();
        assert_eq!(a.offset(), 0);
        assert_eq!(a.ad_type(), AdType::Flags);
        assert_eq!(a.data(), &[0x06]);
        assert_eq!(a.encoded_len(), 3);
        let b = items[1].unwrap();
        assert_eq!(b.offset(), 3);
        assert_eq!(b.ad_type(), AdType::CompleteLocalName);
        assert_eq!(b.data(), b"AB");
    }

    #[test]
    fn length_one_has_empty_data() {
        let p = [0x01, 0xFF];
        let mut it = iter_ad(&p);
        let s = it.next().unwrap().unwrap();
        assert_eq!(s.ad_type(), AdType::ManufacturerSpecificData);
        assert!(s.data().is_empty());
        assert!(it.next().is_none());
        assert_eq!(it.end(), Some(AdEnd::EndOfPayload));
    }

    #[test]
    fn truncated_after_length() {
        let p = [0x02, 0x01, 0x06, 0x05];
        let mut it = iter_ad(&p);
        assert!(it.next().unwrap().is_ok());
        assert_eq!(it.next(), Some(Err(ParseError::Truncated { offset: 3 })));
        assert!(it.next().is_none());
        assert_eq!(
            it.end(),
            Some(AdEnd::Error(ParseError::Truncated { offset: 3 }))
        );
    }

    #[test]
    fn length_overrun() {
        let p = [0x05, 0x09, 0x41];
        let mut it = iter_ad(&p);
        assert_eq!(
            it.next(),
            Some(Err(ParseError::LengthOverrun {
                offset: 0,
                declared: 5,
                available: 2
            }))
        );
        assert!(it.next().is_none());
    }

    #[test]
    fn zero_padding_with_nonzero_tail() {
        let p = [0x02, 0x01, 0x06, 0x00, 0x00, 0x7F];
        let mut it = iter_ad(&p);
        assert!(it.next().unwrap().is_ok());
        assert!(it.next().is_none());
        assert_eq!(
            it.end(),
            Some(AdEnd::ZeroLength {
                offset: 3,
                nonzero_padding: true
            })
        );
    }

    #[test]
    fn max_length_octet() {
        // Length 0xFF: AD type + 254 data octets.
        let mut p = [0u8; 256];
        p[0] = 0xFF;
        p[1] = 0xFF;
        let mut it = iter_ad(&p);
        let s = it.next().unwrap().unwrap();
        assert_eq!(s.data().len(), 254);
        assert_eq!(s.encoded_len(), 256);
        assert!(it.next().is_none());
    }

    #[test]
    fn debug_does_not_print_data() {
        let p = [0x03, 0x09, b'Z', b'Q'];
        let s = iter_ad(&p).next().unwrap().unwrap();
        let text = std::format!("{s:?}");
        assert!(text.contains("data_len"));
        assert!(!text.contains("90")); // 'Z' = 0x5A = 90 decimal
    }

    #[test]
    fn size_hint_upper_bound_holds() {
        let p = [0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
        let it = iter_ad(&p);
        let (_, upper) = it.size_hint();
        let count = it.count();
        assert!(count <= upper.unwrap());
    }
}
