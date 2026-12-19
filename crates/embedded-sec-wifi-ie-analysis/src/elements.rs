//! Lazy, bounded iteration over an information-element region.
//!
//! Element format (IEEE 802.11-2020 clause 9.4.2.1, paraphrased): one
//! Element ID octet, one Length octet, then `Length` information octets.
//! When the Element ID is 255 the first information octet is the Element ID
//! Extension.

use core::fmt;
use core::iter::FusedIterator;

use crate::element_id::{ElementId, ExtElementId};
use crate::error::Error;

/// Default maximum number of elements yielded by [`Elements::new`].
///
/// A maximal 802.11 frame body cannot carry more than about 1150 empty
/// elements; real Beacons carry a few dozen.
pub const DEFAULT_MAX_ELEMENTS: u16 = 256;

/// Element ID octet value that introduces an Element ID Extension.
const EXTENSION_ID: u8 = 255;
/// Element ID octet value of the Vendor Specific element.
const VENDOR_SPECIFIC_ID: u8 = 221;
/// Size of the Element ID + Length header.
const HEADER_LEN: usize = 2;

/// Organizationally Unique Identifier taken from a Vendor Specific element.
///
/// An OUI identifies an organisation, not a device, so `Debug` is not
/// redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oui(pub [u8; 3]);

impl Oui {
    /// The three OUI octets in transmission order.
    #[must_use]
    pub const fn octets(self) -> [u8; 3] {
        self.0
    }
}

impl fmt::Display for Oui {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}")
    }
}

/// One element borrowed from the IE region.
///
/// `Debug` prints the offset, ID and body length only; body bytes (which may
/// contain an SSID) are never printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Element<'a> {
    offset: usize,
    raw_id: u8,
    body: &'a [u8],
}

impl<'a> Element<'a> {
    /// Byte offset of the element header within the IE region.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Raw Element ID octet.
    #[must_use]
    pub const fn raw_id(&self) -> u8 {
        self.raw_id
    }

    /// Typed Element ID.
    #[must_use]
    pub const fn id(&self) -> ElementId {
        ElementId::from_u8(self.raw_id)
    }

    /// Information octets (everything after the Length octet, including the
    /// Element ID Extension octet for extension elements).
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Value of the Length octet.
    #[must_use]
    pub fn body_len(&self) -> u8 {
        // The iterator only creates bodies of at most 255 octets.
        u8::try_from(self.body.len()).unwrap_or(u8::MAX)
    }

    /// Element ID Extension, if this is an extension element (ID 255) with a
    /// non-empty body.
    #[must_use]
    pub fn ext_id(&self) -> Option<ExtElementId> {
        if self.raw_id == EXTENSION_ID {
            self.body.first().map(|b| ExtElementId::from_u8(*b))
        } else {
            None
        }
    }

    /// Information octets after the Element ID Extension octet, if this is
    /// an extension element with a non-empty body.
    #[must_use]
    pub fn ext_body(&self) -> Option<&'a [u8]> {
        if self.raw_id == EXTENSION_ID {
            self.body.get(1..)
        } else {
            None
        }
    }

    /// OUI of a Vendor Specific element (ID 221) whose body holds at least
    /// three octets.
    #[must_use]
    pub fn vendor_oui(&self) -> Option<Oui> {
        if self.raw_id == VENDOR_SPECIFIC_ID {
            self.body.first_chunk::<3>().map(|o| Oui(*o))
        } else {
            None
        }
    }

    /// Octet following the OUI of a Vendor Specific element (commonly an
    /// OUI-specific type), if present.
    #[must_use]
    pub fn vendor_type(&self) -> Option<u8> {
        if self.raw_id == VENDOR_SPECIFIC_ID {
            self.body.get(3).copied()
        } else {
            None
        }
    }
}

impl fmt::Debug for Element<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Element")
            .field("offset", &self.offset)
            .field("id", &self.id())
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Lazy iterator over the elements of an IE region.
///
/// Yields `Ok(Element)` for each complete element. On the first framing
/// problem (one dangling octet, a Length beyond the input, or more than the
/// configured number of elements) it yields one `Err` and is then fused.
/// Work is bounded by the input length and the element limit.
#[derive(Clone)]
pub struct Elements<'a> {
    ies: &'a [u8],
    offset: usize,
    yielded: u16,
    limit: u16,
    done: bool,
}

impl<'a> Elements<'a> {
    /// Iterates over `ies` with [`DEFAULT_MAX_ELEMENTS`].
    #[must_use]
    pub const fn new(ies: &'a [u8]) -> Self {
        Self::with_limit(ies, DEFAULT_MAX_ELEMENTS)
    }

    /// Iterates over `ies`, yielding at most `limit` elements before
    /// reporting [`Error::ElementLimit`] if input remains.
    #[must_use]
    pub const fn with_limit(ies: &'a [u8], limit: u16) -> Self {
        Self {
            ies,
            offset: 0,
            yielded: 0,
            limit,
            done: false,
        }
    }

    /// Offset of the next unread octet (the number of octets consumed by
    /// complete elements so far).
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Number of elements yielded so far.
    #[must_use]
    pub const fn yielded(&self) -> u16 {
        self.yielded
    }

    /// Whether every input octet has been consumed by complete elements.
    #[must_use]
    pub const fn fully_consumed(&self) -> bool {
        self.offset == self.ies.len()
    }
}

impl fmt::Debug for Elements<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Elements")
            .field("len", &self.ies.len())
            .field("offset", &self.offset)
            .field("yielded", &self.yielded)
            .field("limit", &self.limit)
            .field("done", &self.done)
            .finish()
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<Element<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let start = self.offset;
        let Some(rest) = self.ies.get(start..) else {
            self.done = true;
            return None;
        };
        let Some((&raw_id, after_id)) = rest.split_first() else {
            // End of input.
            self.done = true;
            return None;
        };
        if self.yielded >= self.limit {
            self.done = true;
            return Some(Err(Error::ElementLimit { limit: self.limit }));
        }
        let id = ElementId::from_u8(raw_id);
        let Some((&declared, after_len)) = after_id.split_first() else {
            self.done = true;
            return Some(Err(Error::TruncatedHeader { offset: start, id }));
        };
        let Some(body) = after_len.get(..usize::from(declared)) else {
            self.done = true;
            // `after_len.len() < declared <= 255`, so the conversion cannot fail.
            let available = u8::try_from(after_len.len()).unwrap_or(u8::MAX);
            return Some(Err(Error::TruncatedBody {
                offset: start,
                id,
                declared,
                available,
            }));
        };
        self.offset = start
            .saturating_add(HEADER_LEN)
            .saturating_add(usize::from(declared));
        self.yielded = self.yielded.saturating_add(1);
        Some(Ok(Element {
            offset: start,
            raw_id,
            body,
        }))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.done {
            return (0, Some(0));
        }
        let remaining = self.ies.len().saturating_sub(self.offset);
        // Every element consumes at least two octets; one extra item may be
        // an error.
        let by_len = remaining.div_ceil(HEADER_LEN);
        let by_limit = usize::from(self.limit.saturating_sub(self.yielded)).saturating_add(1);
        (0, Some(by_len.min(by_limit)))
    }
}

impl FusedIterator for Elements<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_ok(ies: &[u8]) -> std::vec::Vec<(u8, usize)> {
        Elements::new(ies)
            .map(|r| {
                let e = r.unwrap();
                (e.raw_id(), e.body().len())
            })
            .collect()
    }

    #[test]
    fn empty_input_yields_nothing() {
        let mut it = Elements::new(&[]);
        assert!(it.next().is_none());
        assert!(it.next().is_none());
        assert!(it.fully_consumed());
    }

    #[test]
    fn single_zero_length_element() {
        assert_eq!(collect_ok(&[0, 0]), [(0, 0)]);
    }

    #[test]
    fn exact_fit_and_offsets() {
        // SSID "ab" (00 02 61 62) then DSSS channel 6 (03 01 06).
        let ies = [0x00, 0x02, 0x61, 0x62, 0x03, 0x01, 0x06];
        let mut it = Elements::new(&ies);
        let a = it.next().unwrap().unwrap();
        assert_eq!(a.offset(), 0);
        assert_eq!(a.id(), ElementId::Ssid);
        assert_eq!(a.body(), b"ab");
        let b = it.next().unwrap().unwrap();
        assert_eq!(b.offset(), 4);
        assert_eq!(b.id(), ElementId::DsssParameterSet);
        assert_eq!(b.body(), &[6]);
        assert!(it.next().is_none());
        assert!(it.fully_consumed());
        assert_eq!(it.yielded(), 2);
    }

    #[test]
    fn dangling_octet_is_truncated_header() {
        let mut it = Elements::new(&[0x03, 0x01, 0x06, 0x30]);
        assert!(it.next().unwrap().is_ok());
        assert_eq!(
            it.next(),
            Some(Err(Error::TruncatedHeader {
                offset: 3,
                id: ElementId::Rsn
            }))
        );
        assert!(it.next().is_none());
        assert!(!it.fully_consumed());
    }

    #[test]
    fn length_past_end_is_truncated_body() {
        // Vendor Specific declaring 5 octets, 2 present.
        let mut it = Elements::new(&[0xdd, 0x05, 0x00, 0x50]);
        assert_eq!(
            it.next(),
            Some(Err(Error::TruncatedBody {
                offset: 0,
                id: ElementId::VendorSpecific,
                declared: 5,
                available: 2
            }))
        );
        assert!(it.next().is_none());
    }

    #[test]
    fn max_length_element() {
        let mut ies = [0u8; 257];
        ies[0] = 221;
        ies[1] = 255;
        let mut it = Elements::new(&ies);
        let e = it.next().unwrap().unwrap();
        assert_eq!(e.body_len(), 255);
        assert!(it.next().is_none());
    }

    #[test]
    fn element_limit_boundaries() {
        let ies = [0u8, 0, 1, 0, 2, 0];
        // limit == count: no error.
        assert_eq!(Elements::with_limit(&ies, 3).filter(|r| r.is_err()).count(), 0);
        // limit == count - 1: two elements then an error.
        let items: std::vec::Vec<_> = Elements::with_limit(&ies, 2).collect();
        assert_eq!(items.len(), 3);
        assert_eq!(items[2], Err(Error::ElementLimit { limit: 2 }));
        // limit 0 with input: immediate error; with empty input: nothing.
        assert_eq!(
            Elements::with_limit(&ies, 0).next(),
            Some(Err(Error::ElementLimit { limit: 0 }))
        );
        assert!(Elements::with_limit(&[], 0).next().is_none());
    }

    #[test]
    fn extension_accessors() {
        // 255, len 3, ext id 35 (HE Capabilities), two payload octets.
        let ies = [0xff, 0x03, 35, 0xaa, 0xbb];
        let e = Elements::new(&ies).next().unwrap().unwrap();
        assert_eq!(e.id(), ElementId::Extension);
        assert_eq!(e.ext_id(), Some(ExtElementId::HeCapabilities));
        assert_eq!(e.ext_body(), Some(&[0xaa, 0xbb][..]));
        // Empty extension element.
        let e = Elements::new(&[0xff, 0x00]).next().unwrap().unwrap();
        assert_eq!(e.ext_id(), None);
        assert_eq!(e.ext_body(), None);
        // Non-extension element.
        let e = Elements::new(&[0x00, 0x00]).next().unwrap().unwrap();
        assert_eq!(e.ext_id(), None);
    }

    #[test]
    fn vendor_accessors() {
        // Synthetic locally chosen OUI 02:00:00, type 7.
        let e = Elements::new(&[0xdd, 0x04, 0x02, 0x00, 0x00, 0x07])
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(e.vendor_oui(), Some(Oui([0x02, 0x00, 0x00])));
        assert_eq!(e.vendor_type(), Some(7));
        let short = Elements::new(&[0xdd, 0x02, 0x02, 0x00]).next().unwrap().unwrap();
        assert_eq!(short.vendor_oui(), None);
        assert_eq!(short.vendor_type(), None);
        let not_vendor = Elements::new(&[0x00, 0x04, 1, 2, 3, 4]).next().unwrap().unwrap();
        assert_eq!(not_vendor.vendor_oui(), None);
    }

    #[test]
    fn oui_display() {
        use std::string::ToString;
        assert_eq!(Oui([0x00, 0x50, 0xf2]).to_string(), "00:50:f2");
    }

    #[test]
    fn debug_redacts_body() {
        use std::format;
        let ies = [0x00, 0x04, b'm', b'y', b'n', b'w'];
        let e = Elements::new(&ies).next().unwrap().unwrap();
        let s = format!("{e:?}");
        assert!(!s.contains("109")); // 'm' as a decimal byte
        assert!(s.contains("body_len: 4"));
        let it = format!("{:?}", Elements::new(&ies));
        assert!(!it.contains("109"));
    }

    #[test]
    fn size_hint_is_an_upper_bound() {
        let ies = [0u8, 0, 1, 0, 2, 0];
        let it = Elements::new(&ies);
        let (_, hi) = it.size_hint();
        assert!(hi.unwrap() >= 3);
    }
}
