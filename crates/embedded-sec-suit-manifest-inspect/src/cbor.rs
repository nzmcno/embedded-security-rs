//! Bounded CBOR reader (RFC 8949) that keeps what normal decoders drop:
//! offsets, longer-than-necessary heads, indefinite lengths and key order.
//!
//! [`open`] checks one byte range once, without recursion. The views below it
//! ([`Value`], [`Items`]) then read items of that range.

use crate::error::{Error, ErrorKind, Part};

/// Deepest nesting of arrays, maps and tags inside one byte string.
pub const MAX_CBOR_DEPTH: usize = 8;

/// Most entries of a map this crate decodes.
pub const MAX_MAP_ENTRIES: usize = 32;

const BREAK: u8 = 0xFF;

/// Number of occurrences and the offset of the first one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Tally {
    count: u32,
    first: usize,
}

impl Tally {
    pub(crate) fn add(&mut self, offset: usize) {
        if self.count == 0 {
            self.first = offset;
        }
        self.count = self.count.saturating_add(1);
    }

    /// Occurrences.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Offset from the start of the input of the occurrence that was read
    /// first, `None` if there is none.
    #[must_use]
    pub const fn first_offset(&self) -> Option<usize> {
        if self.count == 0 {
            None
        } else {
            Some(self.first)
        }
    }
}

/// Deviations from the deterministic encoding, over all parts that were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct EncodingNotes {
    /// Heads that are longer than necessary. Floating-point values are not
    /// judged.
    pub non_shortest: Tally,
    /// Arrays and maps of indefinite length.
    pub indefinite: Tally,
    /// Map keys that do not sort after the key before them, equal keys
    /// included. Covers every map.
    pub key_order: Tally,
    /// Repeated keys in the maps this crate decodes.
    pub duplicate_keys: Tally,
    /// Byte ranges with data after their item.
    pub trailing: Tally,
}

/// A map key, compared by value and not by encoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key<'a> {
    Uint(u64),
    /// The encoded number `n` of the integer `-1 - n`.
    Nint(u64),
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    Other(&'a [u8]),
}

impl<'a> Key<'a> {
    /// Sorts like the shortest encodings do bytewise (RFC 8949 §4.2.1).
    fn rank(self) -> (u8, usize, u64, &'a [u8]) {
        match self {
            Self::Uint(n) => (0, 0, n, &[]),
            Self::Nint(n) => (1, 0, n, &[]),
            Self::Bytes(b) => (2, b.len(), 0, b),
            Self::Text(t) => (3, t.len(), 0, t),
            Self::Other(raw) => (4, 0, 0, raw),
        }
    }
}

struct Head {
    major: u8,
    value: u64,
    indefinite: bool,
    shortest: bool,
    len: usize,
}

/// Decodes one head. `offset` is the absolute offset of `data`.
fn read_head(data: &[u8], offset: usize, part: Part) -> Result<Head, Error> {
    let truncated = Error::new(ErrorKind::Truncated, part, offset);
    let malformed = Error::new(ErrorKind::Malformed, part, offset);
    let (&first, rest) = data.split_first().ok_or(truncated)?;
    let major = first >> 5;
    let info = first & 0x1F;
    let width = match info {
        0..=23 | 31 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return Err(malformed),
    };
    let indefinite = info == 31;
    if indefinite && !matches!(major, 2..=5 | 7) {
        return Err(malformed);
    }
    let argument = rest.get(..width).ok_or(truncated)?;
    let mut value = if info < 24 { u64::from(info) } else { 0 };
    for byte in argument {
        value = (value << 8) | u64::from(*byte);
    }
    if major == 7 && info == 24 && value < 32 {
        return Err(malformed);
    }
    let shortest = major == 7
        || match info {
            24 => value >= 24,
            25 => value > 0xFF,
            26 => value > 0xFFFF,
            27 => value > 0xFFFF_FFFF,
            _ => true,
        };
    Ok(Head { major, value, indefinite, shortest, len: width + 1 })
}

#[derive(Clone, Copy)]
struct Frame<'a> {
    /// Items still to come; meaningless if `indefinite`.
    remaining: u64,
    indefinite: bool,
    map: bool,
    at_key: bool,
    key_start: usize,
    previous: Option<Key<'a>>,
}

impl Frame<'_> {
    const fn new(remaining: u64, indefinite: bool, map: bool) -> Self {
        Self { remaining, indefinite, map, at_key: true, key_start: 0, previous: None }
    }
}

/// Checks the first item in `data` and returns its length.
fn scan_item(
    data: &[u8],
    base: usize,
    part: Part,
    notes: &mut EncodingNotes,
) -> Result<usize, Error> {
    let mut stack = [Frame::new(0, false, false); MAX_CBOR_DEPTH];
    let mut depth = 0_usize;
    let mut pos = 0_usize;
    loop {
        let offset = base.saturating_add(pos);
        let fail = |kind| Err(Error::new(kind, part, offset));
        let rest = data.get(pos..).unwrap_or_default();
        let head = read_head(rest, offset, part)?;
        let start = pos;
        pos = pos.saturating_add(head.len);
        let top = depth.checked_sub(1).and_then(|i| stack.get_mut(i));

        if head.major == 7 && head.indefinite {
            // A break closes an indefinite container, never between a key and
            // its value.
            match top {
                Some(frame) if frame.indefinite && (!frame.map || frame.at_key) => {
                    depth = depth.saturating_sub(1);
                }
                _ => return fail(ErrorKind::Malformed),
            }
        } else {
            if let Some(frame) = top {
                if frame.at_key {
                    frame.key_start = start;
                }
            }
            if !head.shortest {
                notes.non_shortest.add(offset);
            }
            let opened = match head.major {
                2 | 3 => {
                    if head.indefinite {
                        return fail(ErrorKind::ChunkedString);
                    }
                    let bytes = usize::try_from(head.value)
                        .ok()
                        .and_then(|len| data.get(pos..)?.get(..len));
                    let Some(bytes) = bytes else {
                        return fail(ErrorKind::Truncated);
                    };
                    if head.major == 3 && core::str::from_utf8(bytes).is_err() {
                        return fail(ErrorKind::InvalidUtf8);
                    }
                    pos = pos.saturating_add(bytes.len());
                    None
                }
                4 => Some(Frame::new(head.value, head.indefinite, false)),
                5 => {
                    // More pairs than u64 can count twice cannot fit any input.
                    let Some(items) = head.value.checked_mul(2) else {
                        return fail(ErrorKind::Truncated);
                    };
                    Some(Frame::new(items, head.indefinite, true))
                }
                6 => Some(Frame::new(1, false, false)),
                _ => None,
            };
            if let Some(frame) = opened {
                if frame.indefinite {
                    notes.indefinite.add(offset);
                }
                if frame.indefinite || frame.remaining > 0 {
                    let Some(slot) = stack.get_mut(depth) else {
                        return fail(ErrorKind::CborDepthLimit);
                    };
                    *slot = frame;
                    depth = depth.saturating_add(1);
                    continue;
                }
            }
        }

        // An item has just ended at `pos`; close the containers it completes.
        loop {
            let Some(frame) = depth.checked_sub(1).and_then(|i| stack.get_mut(i)) else {
                return Ok(pos);
            };
            if frame.map {
                if frame.at_key {
                    let raw = data.get(frame.key_start..pos).unwrap_or_default();
                    let key = key_of(raw);
                    if frame.previous.is_some_and(|p| p.rank() >= key.rank()) {
                        notes.key_order.add(base.saturating_add(frame.key_start));
                    }
                    frame.previous = Some(key);
                }
                frame.at_key = !frame.at_key;
            }
            if frame.indefinite {
                break;
            }
            frame.remaining = frame.remaining.saturating_sub(1);
            if frame.remaining > 0 {
                break;
            }
            depth = depth.saturating_sub(1);
        }
    }
}

/// `raw` is one well-formed item.
fn key_of(raw: &[u8]) -> Key<'_> {
    let Ok(head) = read_head(raw, 0, Part::Envelope) else {
        return Key::Other(raw);
    };
    let content = raw.get(head.len..).unwrap_or_default();
    match head.major {
        0 => Key::Uint(head.value),
        1 => Key::Nint(head.value),
        2 => Key::Bytes(content),
        3 => Key::Text(content),
        _ => Key::Other(raw),
    }
}

/// Checks the item at the start of `data`, notes trailing bytes and returns a
/// view on it. `offset` is the absolute offset of `data`.
pub(crate) fn open<'a>(
    data: &'a [u8],
    offset: usize,
    part: Part,
    notes: &mut EncodingNotes,
) -> Result<Value<'a>, Error> {
    let len = scan_item(data, offset, part, notes)?;
    let (item, rest) = data.split_at_checked(len).unwrap_or((data, &[]));
    if !rest.is_empty() {
        notes.trailing.add(offset.saturating_add(len));
    }
    Ok(Value { raw: item, offset, part })
}

/// A byte string together with its encoding.
#[derive(Clone, Copy)]
pub(crate) struct Blob<'a> {
    /// Header and content. This is what a SUIT digest covers.
    pub encoded: &'a [u8],
    /// Content only.
    pub content: &'a [u8],
    /// Absolute offset of the content.
    pub content_offset: usize,
}

/// One item of a range that [`open`] accepted.
#[derive(Clone, Copy)]
pub(crate) struct Value<'a> {
    raw: &'a [u8],
    offset: usize,
    part: Part,
}

impl<'a> Value<'a> {
    pub(crate) const fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub(crate) const fn offset(self) -> usize {
        self.offset
    }

    /// An error at this item.
    pub(crate) const fn fail(self, kind: ErrorKind) -> Error {
        Error::new(kind, self.part, self.offset)
    }

    pub(crate) const fn unexpected(self, expected: &'static str) -> Error {
        self.fail(ErrorKind::UnexpectedType { expected })
    }

    fn head(self) -> Option<Head> {
        read_head(self.raw, self.offset, self.part).ok()
    }

    pub(crate) fn key(self) -> Key<'a> {
        key_of(self.raw)
    }

    pub(crate) fn uint(self) -> Option<u64> {
        match self.key() {
            Key::Uint(n) => Some(n),
            _ => None,
        }
    }

    /// Any integer, clamped to `i64`.
    pub(crate) fn int(self) -> Option<i64> {
        match self.key() {
            Key::Uint(n) => Some(i64::try_from(n).unwrap_or(i64::MAX)),
            // -1 - n, and i64::MIN if n does not fit.
            Key::Nint(n) => Some(i64::try_from(n).map_or(i64::MIN, |n| -1 - n)),
            _ => None,
        }
    }

    pub(crate) fn text(self) -> Option<&'a str> {
        match self.key() {
            Key::Text(bytes) => core::str::from_utf8(bytes).ok(),
            _ => None,
        }
    }

    pub(crate) fn blob(self) -> Option<Blob<'a>> {
        let head = self.head()?;
        if head.major != 2 {
            return None;
        }
        Some(Blob {
            encoded: self.raw,
            content: self.raw.get(head.len..)?,
            content_offset: self.offset.saturating_add(head.len),
        })
    }

    pub(crate) fn boolean(self) -> Option<bool> {
        match self.raw {
            [0xF4] => Some(false),
            [0xF5] => Some(true),
            _ => None,
        }
    }

    pub(crate) fn is_null(self) -> bool {
        self.raw == [0xF6]
    }

    /// Tag number and the tagged item.
    pub(crate) fn tag(self) -> Option<(u64, Self)> {
        let head = self.head()?;
        if head.major != 6 {
            return None;
        }
        let inner = Self {
            raw: self.raw.get(head.len..)?,
            offset: self.offset.saturating_add(head.len),
            part: self.part,
        };
        Some((head.value, inner))
    }

    pub(crate) fn array(self) -> Option<Items<'a>> {
        self.items(4)
    }

    /// Keys and values in turn.
    pub(crate) fn map(self) -> Option<Items<'a>> {
        self.items(5)
    }

    fn items(self, major: u8) -> Option<Items<'a>> {
        let head = self.head()?;
        if head.major != major {
            return None;
        }
        let factor = if major == 5 { 2 } else { 1 };
        Some(Items {
            rest: self.raw.get(head.len..)?,
            offset: self.offset.saturating_add(head.len),
            part: self.part,
            remaining: if head.indefinite {
                None
            } else {
                Some(head.value.saturating_mul(factor))
            },
        })
    }
}

/// Items of an array, or keys and values of a map.
#[derive(Clone, Copy)]
pub(crate) struct Items<'a> {
    rest: &'a [u8],
    offset: usize,
    part: Part,
    /// `None` for an indefinite length.
    remaining: Option<u64>,
}

impl<'a> Items<'a> {
    /// Next key and value of a map.
    pub(crate) fn next_entry(&mut self) -> Option<(Value<'a>, Value<'a>)> {
        Some((self.next()?, self.next()?))
    }
}

impl<'a> Iterator for Items<'a> {
    type Item = Value<'a>;

    fn next(&mut self) -> Option<Value<'a>> {
        match self.remaining {
            Some(0) => return None,
            None if self.rest.first() == Some(&BREAK) => return None,
            _ => {}
        }
        let mut ignored = EncodingNotes::default();
        let len = scan_item(self.rest, self.offset, self.part, &mut ignored).ok()?;
        let (raw, rest) = self.rest.split_at_checked(len)?;
        let value = Value { raw, offset: self.offset, part: self.part };
        self.rest = rest;
        self.offset = self.offset.saturating_add(len);
        self.remaining = self.remaining.map(|n| n.saturating_sub(1));
        Some(value)
    }
}

/// Calls `each` for the entries of a map. A repeated key is noted and skipped,
/// so the first value counts.
pub(crate) fn read_map<'a>(
    mut map: Items<'a>,
    notes: &mut EncodingNotes,
    mut each: impl FnMut(Value<'a>, Value<'a>, &mut EncodingNotes) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut seen: [Option<Key<'a>>; MAX_MAP_ENTRIES] = [None; MAX_MAP_ENTRIES];
    let mut count = 0_usize;
    while let Some((key, value)) = map.next_entry() {
        let new = key.key();
        if seen.iter().flatten().any(|old| *old == new) {
            notes.duplicate_keys.add(key.offset());
            continue;
        }
        let Some(slot) = seen.get_mut(count) else {
            return Err(key.fail(ErrorKind::MapEntryLimit));
        };
        *slot = Some(new);
        count = count.saturating_add(1);
        each(key, value, notes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn scan(data: &[u8]) -> Result<(usize, EncodingNotes), ErrorKind> {
        let mut notes = EncodingNotes::default();
        scan_item(data, 0, Part::Envelope, &mut notes)
            .map(|len| (len, notes))
            .map_err(|e| e.kind())
    }

    fn view(data: &[u8]) -> Value<'_> {
        let mut notes = EncodingNotes::default();
        open(data, 0, Part::Envelope, &mut notes).unwrap()
    }

    #[test]
    fn integers() {
        assert_eq!(view(&[0x17]).uint(), Some(23));
        assert_eq!(view(&[0x18, 0x18]).uint(), Some(24));
        assert_eq!(view(&[0x19, 0x01, 0x00]).uint(), Some(256));
        assert_eq!(view(&[0x20]).int(), Some(-1));
        assert_eq!(view(&[0x39, 0x01, 0x00]).int(), Some(-257));
        // 2^64 - 1 and -2^64 are clamped.
        let mut big = [0xFF_u8; 9];
        big[0] = 0x1B;
        assert_eq!(view(&big).int(), Some(i64::MAX));
        big[0] = 0x3B;
        assert_eq!(view(&big).int(), Some(i64::MIN));
        assert_eq!(view(&[0x41, 0x00]).int(), None);
    }

    #[test]
    fn heads_that_are_too_long_are_noted() {
        for data in [
            &[0x18, 0x17][..],
            &[0x19, 0x00, 0xFF],
            &[0x1A, 0x00, 0x00, 0xFF, 0xFF],
            &[0x1B, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
            &[0x58, 0x01, 0xAA],
        ] {
            let (len, notes) = scan(data).unwrap();
            assert_eq!(len, data.len());
            assert_eq!(notes.non_shortest.count(), 1);
            assert_eq!(notes.non_shortest.first_offset(), Some(0));
        }
        let (_, notes) = scan(&[0x1B, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap();
        assert_eq!(notes, EncodingNotes::default());
        // A half-precision float is not judged.
        let (_, notes) = scan(&[0xF9, 0x00, 0x00]).unwrap();
        assert_eq!(notes.non_shortest.count(), 0);
    }

    #[test]
    fn malformed_input() {
        assert_eq!(scan(&[]), Err(ErrorKind::Truncated));
        assert_eq!(scan(&[0x1C]), Err(ErrorKind::Malformed)); // reserved
        assert_eq!(scan(&[0x1F]), Err(ErrorKind::Malformed)); // indefinite integer
        assert_eq!(scan(&[0xFF]), Err(ErrorKind::Malformed)); // break alone
        assert_eq!(scan(&[0xF8, 0x14]), Err(ErrorKind::Malformed)); // two-byte simple < 32
        assert_eq!(scan(&[0x82, 0x01, 0xFF]), Err(ErrorKind::Malformed)); // break in definite
        assert_eq!(scan(&[0xBF, 0x01, 0xFF]), Err(ErrorKind::Malformed)); // key without value
        assert_eq!(scan(&[0xC1, 0xFF]), Err(ErrorKind::Malformed)); // tag without item
        assert_eq!(scan(&[0x5F, 0x41, 0x00, 0xFF]), Err(ErrorKind::ChunkedString));
        assert_eq!(scan(&[0x61, 0xFF]), Err(ErrorKind::InvalidUtf8));
        assert_eq!(scan(&[0x42, 0x00]), Err(ErrorKind::Truncated));
        assert_eq!(scan(&[0x19, 0x00]), Err(ErrorKind::Truncated));
        let mut huge = [0xFF_u8; 9];
        for first in [0x5B, 0x7B, 0x9B, 0xBB] {
            huge[0] = first;
            assert!(scan(&huge).is_err());
        }
    }

    #[test]
    fn nesting_limit() {
        let mut nested = vec![0x81_u8; MAX_CBOR_DEPTH];
        nested.push(0x00);
        assert_eq!(scan(&nested).unwrap().0, MAX_CBOR_DEPTH + 1);
        nested.insert(0, 0x81);
        assert_eq!(scan(&nested), Err(ErrorKind::CborDepthLimit));
        // An empty container needs no level.
        let mut empty = vec![0x81_u8; MAX_CBOR_DEPTH];
        empty.push(0x80);
        assert!(scan(&empty).is_ok());
    }

    #[test]
    fn key_order_and_equal_keys() {
        let order = |data: &[u8]| scan(data).unwrap().1.key_order.count();
        assert_eq!(order(&[0xA2, 0x01, 0x00, 0x02, 0x00]), 0);
        assert_eq!(order(&[0xA2, 0x02, 0x00, 0x01, 0x00]), 1);
        assert_eq!(order(&[0xA2, 0x01, 0x00, 0x01, 0x00]), 1);
        // 1 and the longer encoding of 1 are the same key.
        assert_eq!(order(&[0xA2, 0x01, 0x00, 0x18, 0x01, 0x00]), 1);
        // 24 (18 18) sorts before -1 (20), and "b" before "aa".
        assert_eq!(order(&[0xA2, 0x18, 0x18, 0x00, 0x20, 0x00]), 0);
        assert_eq!(order(&[0xA2, 0x61, 0x62, 0x00, 0x62, 0x61, 0x61, 0x00]), 0);
        // Nested maps are checked too, and values are not keys.
        assert_eq!(order(&[0x81, 0xA2, 0x02, 0x01, 0x01, 0x02]), 1);
        assert_eq!(order(&[0xA2, 0x01, 0x09, 0x02, 0x03]), 0);
    }

    #[test]
    fn indefinite_containers() {
        let data = [0xBF, 0x01, 0x9F, 0x05, 0x06, 0xFF, 0x02, 0x00, 0xFF];
        let (len, notes) = scan(&data).unwrap();
        assert_eq!(len, data.len());
        assert_eq!(notes.indefinite.count(), 2);
        let mut map = view(&data).map().unwrap();
        let (key, value) = map.next_entry().unwrap();
        assert_eq!(key.uint(), Some(1));
        let inner: Vec<_> = value.array().unwrap().filter_map(Value::uint).collect();
        assert_eq!(inner, [5, 6]);
        let (key, value) = map.next_entry().unwrap();
        assert_eq!((key.uint(), value.uint()), (Some(2), Some(0)));
        assert!(map.next_entry().is_none());
    }

    #[test]
    fn trailing_bytes_are_noted_with_their_offset() {
        let mut notes = EncodingNotes::default();
        let value = open(&[0x01, 0x02], 10, Part::Envelope, &mut notes).unwrap();
        assert_eq!(value.raw(), [0x01]);
        assert_eq!(notes.trailing.first_offset(), Some(11));
    }

    #[test]
    fn blob_keeps_the_header() {
        let blob = view(&[0x58, 0x02, 0xAA, 0xBB]).blob().unwrap();
        assert_eq!(blob.encoded, [0x58, 0x02, 0xAA, 0xBB]);
        assert_eq!(blob.content, [0xAA, 0xBB]);
        assert_eq!(blob.content_offset, 2);
        assert!(view(&[0x61, 0x41]).blob().is_none());
    }

    #[test]
    fn read_map_uses_the_first_value_and_has_a_limit() {
        let data = [0xA3, 0x01, 0x0A, 0x18, 0x01, 0x0B, 0x02, 0x0C];
        let mut notes = EncodingNotes::default();
        let mut got = Vec::new();
        read_map(view(&data).map().unwrap(), &mut notes, |k, v, _| {
            got.push((k.uint().unwrap(), v.uint().unwrap()));
            Ok(())
        })
        .unwrap();
        assert_eq!(got, [(1, 10), (2, 12)]);
        assert_eq!(notes.duplicate_keys.first_offset(), Some(3));

        // MAX_MAP_ENTRIES text keys fit, one more does not.
        for (extra, ok) in [(0, true), (1, false)] {
            let count = u8::try_from(MAX_MAP_ENTRIES + extra).unwrap();
            let mut data = vec![0xB8, count];
            for i in 0..count {
                data.extend([0x61, b'0' + i, 0x00]);
            }
            let map = view(&data).map().unwrap();
            let result = read_map(map, &mut EncodingNotes::default(), |_, _, _| Ok(()));
            assert_eq!(result.is_ok(), ok);
        }
    }
}
