//! Options: wire decoding (RFC 7252 §3.1), registry of known options
//! (§5.10, RFC 7641 §2, RFC 7959 §2.1 and §4, RFC 8613 §2) and properties
//! derived from the option number (§5.4.6).

use core::fmt;

use crate::Error;

/// `true` if the option is critical: odd option number (RFC 7252 §5.4.1, §5.4.6).
#[must_use]
pub const fn is_critical(number: u16) -> bool {
    number & 0x01 != 0
}

/// `true` if the option is unsafe to forward: bit 1 set (RFC 7252 §5.4.2, §5.4.6).
#[must_use]
pub const fn is_unsafe(number: u16) -> bool {
    number & 0x02 != 0
}

/// `true` if the option is NoCacheKey: `number & 0x1E == 0x1C` (RFC 7252 §5.4.6).
/// Only meaningful for safe-to-forward options, which this test implies.
#[must_use]
pub const fn is_no_cache_key(number: u16) -> bool {
    number & 0x1E == 0x1C
}

/// `true` for option numbers RFC 7252 §12.2 lists as reserved (0, 128, 132, 136, 140).
#[must_use]
pub const fn is_reserved_option_number(number: u16) -> bool {
    matches!(number, 0 | 128 | 132 | 136 | 140)
}

/// Value format of an option (RFC 7252 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueFormat {
    /// Zero-length.
    Empty,
    /// Opaque bytes.
    Opaque,
    /// Unsigned integer, big-endian, minimal length.
    Uint,
    /// UTF-8 (Net-Unicode) string.
    String,
}

/// Registry entry of a known option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct OptionDefinition {
    /// Whether the option may occur more than once.
    pub repeatable: bool,
    /// Value format.
    pub format: ValueFormat,
    /// Minimum value length in bytes.
    pub min_len: u16,
    /// Maximum value length in bytes.
    pub max_len: u16,
}

const fn def(repeatable: bool, format: ValueFormat, min_len: u16, max_len: u16) -> OptionDefinition {
    OptionDefinition {
        repeatable,
        format,
        min_len,
        max_len,
    }
}

/// Known option numbers; anything else is [`OptionKind::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OptionKind {
    /// 1, RFC 7252.
    IfMatch,
    /// 3, RFC 7252.
    UriHost,
    /// 4, RFC 7252.
    ETag,
    /// 5, RFC 7252.
    IfNoneMatch,
    /// 6, RFC 7641.
    Observe,
    /// 7, RFC 7252.
    UriPort,
    /// 8, RFC 7252.
    LocationPath,
    /// 9, RFC 8613.
    Oscore,
    /// 11, RFC 7252.
    UriPath,
    /// 12, RFC 7252.
    ContentFormat,
    /// 14, RFC 7252.
    MaxAge,
    /// 15, RFC 7252.
    UriQuery,
    /// 17, RFC 7252.
    Accept,
    /// 20, RFC 7252.
    LocationQuery,
    /// 23, RFC 7959.
    Block2,
    /// 27, RFC 7959.
    Block1,
    /// 28, RFC 7959.
    Size2,
    /// 35, RFC 7252.
    ProxyUri,
    /// 39, RFC 7252.
    ProxyScheme,
    /// 60, RFC 7252.
    Size1,
    /// Any other number.
    Unknown(u16),
}

impl OptionKind {
    /// Maps an option number.
    #[must_use]
    pub const fn from_number(number: u16) -> Self {
        match number {
            1 => Self::IfMatch,
            3 => Self::UriHost,
            4 => Self::ETag,
            5 => Self::IfNoneMatch,
            6 => Self::Observe,
            7 => Self::UriPort,
            8 => Self::LocationPath,
            9 => Self::Oscore,
            11 => Self::UriPath,
            12 => Self::ContentFormat,
            14 => Self::MaxAge,
            15 => Self::UriQuery,
            17 => Self::Accept,
            20 => Self::LocationQuery,
            23 => Self::Block2,
            27 => Self::Block1,
            28 => Self::Size2,
            35 => Self::ProxyUri,
            39 => Self::ProxyScheme,
            60 => Self::Size1,
            other => Self::Unknown(other),
        }
    }

    /// Option number.
    #[must_use]
    pub const fn number(self) -> u16 {
        match self {
            Self::IfMatch => 1,
            Self::UriHost => 3,
            Self::ETag => 4,
            Self::IfNoneMatch => 5,
            Self::Observe => 6,
            Self::UriPort => 7,
            Self::LocationPath => 8,
            Self::Oscore => 9,
            Self::UriPath => 11,
            Self::ContentFormat => 12,
            Self::MaxAge => 14,
            Self::UriQuery => 15,
            Self::Accept => 17,
            Self::LocationQuery => 20,
            Self::Block2 => 23,
            Self::Block1 => 27,
            Self::Size2 => 28,
            Self::ProxyUri => 35,
            Self::ProxyScheme => 39,
            Self::Size1 => 60,
            Self::Unknown(n) => n,
        }
    }

    /// Dense index 0..=19 of a known option (for occurrence tracking).
    #[must_use]
    pub(crate) const fn index(self) -> Option<u32> {
        let i = match self {
            Self::IfMatch => 0,
            Self::UriHost => 1,
            Self::ETag => 2,
            Self::IfNoneMatch => 3,
            Self::Observe => 4,
            Self::UriPort => 5,
            Self::LocationPath => 6,
            Self::Oscore => 7,
            Self::UriPath => 8,
            Self::ContentFormat => 9,
            Self::MaxAge => 10,
            Self::UriQuery => 11,
            Self::Accept => 12,
            Self::LocationQuery => 13,
            Self::Block2 => 14,
            Self::Block1 => 15,
            Self::Size2 => 16,
            Self::ProxyUri => 17,
            Self::ProxyScheme => 18,
            Self::Size1 => 19,
            Self::Unknown(_) => return None,
        };
        Some(i)
    }

    /// Registry entry (RFC 7252 Table 4 §5.10; RFC 7641 §2; RFC 7959 §2.1, §4;
    /// RFC 8613 §2). `None` for unknown options.
    #[must_use]
    pub const fn definition(self) -> Option<OptionDefinition> {
        use ValueFormat::{Empty, Opaque, String, Uint};
        let d = match self {
            Self::IfMatch => def(true, Opaque, 0, 8),
            Self::UriHost => def(false, String, 1, 255),
            Self::ETag => def(true, Opaque, 1, 8),
            Self::IfNoneMatch => def(false, Empty, 0, 0),
            Self::Observe => def(false, Uint, 0, 3),
            Self::UriPort => def(false, Uint, 0, 2),
            Self::LocationPath => def(true, String, 0, 255),
            Self::Oscore => def(false, Opaque, 0, 255),
            Self::UriPath => def(true, String, 0, 255),
            Self::ContentFormat => def(false, Uint, 0, 2),
            Self::MaxAge => def(false, Uint, 0, 4),
            Self::UriQuery => def(true, String, 0, 255),
            Self::Accept => def(false, Uint, 0, 2),
            Self::LocationQuery => def(true, String, 0, 255),
            Self::Block2 | Self::Block1 => def(false, Uint, 0, 3),
            Self::Size2 | Self::Size1 => def(false, Uint, 0, 4),
            Self::ProxyUri => def(false, String, 1, 1034),
            Self::ProxyScheme => def(false, String, 1, 255),
            Self::Unknown(_) => return None,
        };
        Some(d)
    }
}

/// Decodes a CoAP unsigned integer option value (big-endian, RFC 7252 §3.2).
/// `None` if longer than 4 bytes.
#[must_use]
pub fn decode_uint(value: &[u8]) -> Option<u32> {
    if value.len() > 4 {
        return None;
    }
    Some(value.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)))
}

/// Block1/Block2 option value (RFC 7959 §2.2): `NUM` (up to 20 bits), `M`
/// (more flag) and `SZX` (size exponent; 7 is reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BlockValue {
    /// Block number.
    pub num: u32,
    /// More flag.
    pub more: bool,
    /// Size exponent (0..=7).
    pub szx: u8,
}

impl BlockValue {
    /// Parses a 0..=3 byte block option value; `None` if longer.
    #[must_use]
    pub fn parse(value: &[u8]) -> Option<Self> {
        if value.len() > 3 {
            return None;
        }
        let v = decode_uint(value)?;
        Some(Self {
            num: v >> 4,
            more: v & 0x08 != 0,
            // Masked to three bits; the cast cannot truncate meaningful bits.
            szx: (v & 0x07) as u8,
        })
    }

    /// Block size `2^(SZX + 4)` bytes; `None` for the reserved SZX 7.
    #[must_use]
    pub const fn block_size(self) -> Option<u16> {
        if self.szx >= 7 {
            None
        } else {
            Some(1u16 << (self.szx + 4))
        }
    }

    /// Byte offset `NUM × size` of this block; `None` for SZX 7.
    #[must_use]
    pub fn offset(self) -> Option<u32> {
        let size = self.block_size()?;
        self.num.checked_mul(u32::from(size))
    }
}

/// One option: number plus a borrowed value.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoapOption<'a> {
    /// Option number.
    pub number: u16,
    /// Raw value bytes.
    pub value: &'a [u8],
}

impl<'a> CoapOption<'a> {
    /// Known option kind.
    #[must_use]
    pub const fn kind(&self) -> OptionKind {
        OptionKind::from_number(self.number)
    }

    /// Critical (odd number).
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        is_critical(self.number)
    }

    /// Unsafe to forward.
    #[must_use]
    pub const fn is_unsafe(&self) -> bool {
        is_unsafe(self.number)
    }

    /// NoCacheKey.
    #[must_use]
    pub const fn is_no_cache_key(&self) -> bool {
        is_no_cache_key(self.number)
    }

    /// Value as unsigned integer (`None` if longer than 4 bytes).
    #[must_use]
    pub fn uint_value(&self) -> Option<u32> {
        decode_uint(self.value)
    }

    /// Value as UTF-8 string (`None` if invalid).
    #[must_use]
    pub fn str_value(&self) -> Option<&'a str> {
        core::str::from_utf8(self.value).ok()
    }
}

/// `Debug` prints the number, kind and value length only: option values
/// (paths, queries, OSCORE parameters) may identify users or devices.
impl fmt::Debug for CoapOption<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoapOption")
            .field("number", &self.number)
            .field("kind", &self.kind())
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Reads an Option Delta or Option Length with its extended bytes (§3.1).
fn extended(nibble: u8, input: &[u8], reserved: Error) -> Result<(u32, &[u8]), Error> {
    match nibble {
        0..=12 => Ok((u32::from(nibble), input)),
        13 => {
            let (&b, rest) = input.split_first().ok_or(Error::Truncated)?;
            Ok((u32::from(b) + 13, rest))
        }
        14 => {
            let (bytes, rest) = input.split_first_chunk::<2>().ok_or(Error::Truncated)?;
            Ok((u32::from(u16::from_be_bytes(*bytes)) + 269, rest))
        }
        _ => Err(reserved),
    }
}

/// Decodes one option starting at an option header byte that is not 0xFF.
fn decode_one(input: &[u8], previous: u16) -> Result<(CoapOption<'_>, &[u8]), Error> {
    let (&first, rest) = input.split_first().ok_or(Error::Truncated)?;
    let (delta, rest) = extended(first >> 4, rest, Error::ReservedOptionDelta)?;
    let (length, rest) = extended(first & 0x0F, rest, Error::ReservedOptionLength)?;
    // previous <= 65_535 and delta <= 65_804, so the sum fits in u32.
    let number = u16::try_from(u32::from(previous) + delta).map_err(|_| Error::OptionNumberOverflow)?;
    let len = usize::try_from(length).map_err(|_| Error::Truncated)?;
    let (value, rest) = rest.split_at_checked(len).ok_or(Error::Truncated)?;
    Ok((CoapOption { number, value }, rest))
}

/// Lazy iterator over an options region. Stops silently at a payload marker
/// (0xFF) and after the first error. `Debug` shows lengths only.
#[derive(Clone)]
pub struct Options<'a> {
    rest: &'a [u8],
    previous: u16,
    done: bool,
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("remaining_len", &self.rest.len())
            .field("previous", &self.previous)
            .field("done", &self.done)
            .finish()
    }
}

impl<'a> Options<'a> {
    /// Bytes not yet consumed (starts with 0xFF if iteration stopped at a
    /// payload marker).
    pub(crate) const fn remainder(&self) -> &'a [u8] {
        self.rest
    }
}

/// Iterates the options encoded in `region` (bytes after the token).
pub fn parse_options(region: &[u8]) -> Options<'_> {
    Options {
        rest: region,
        previous: 0,
        done: false,
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<CoapOption<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.rest.first() {
            None | Some(&0xFF) => {
                self.done = true;
                None
            }
            Some(_) => match decode_one(self.rest, self.previous) {
                Ok((option, rest)) => {
                    self.rest = rest;
                    self.previous = option.number;
                    Some(Ok(option))
                }
                Err(e) => {
                    self.done = true;
                    Some(Err(e))
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn derived_properties_match_registry_table() {
        // RFC 7252 Table 4 / RFC 7641 / RFC 7959 / RFC 8613 columns C, U, N.
        // (number, critical, unsafe, no_cache_key)
        let table: [(u16, bool, bool, bool); 20] = [
            (1, true, false, false),   // If-Match
            (3, true, true, false),    // Uri-Host
            (4, false, false, false),  // ETag
            (5, true, false, false),   // If-None-Match
            (6, false, true, false),   // Observe
            (7, true, true, false),    // Uri-Port
            (8, false, false, false),  // Location-Path
            (9, true, false, false),   // OSCORE
            (11, true, true, false),   // Uri-Path
            (12, false, false, false), // Content-Format
            (14, false, true, false),  // Max-Age
            (15, true, true, false),   // Uri-Query
            (17, true, false, false),  // Accept
            (20, false, false, false), // Location-Query
            (23, true, true, false),   // Block2
            (27, true, true, false),   // Block1
            (28, false, false, true),  // Size2
            (35, true, true, false),   // Proxy-Uri
            (39, true, true, false),   // Proxy-Scheme
            (60, false, false, true),  // Size1
        ];
        for (n, c, u, nck) in table {
            assert_eq!(is_critical(n), c, "critical {n}");
            assert_eq!(is_unsafe(n), u, "unsafe {n}");
            assert_eq!(is_no_cache_key(n), nck, "nocachekey {n}");
            let kind = OptionKind::from_number(n);
            assert_ne!(kind, OptionKind::Unknown(n));
            assert_eq!(kind.number(), n);
            assert!(kind.definition().is_some());
            assert!(kind.index().is_some());
        }
        assert_eq!(OptionKind::from_number(2), OptionKind::Unknown(2));
        assert!(OptionKind::Unknown(2).definition().is_none());
    }

    #[test]
    fn indices_are_distinct_and_fit_u32_mask() {
        let mut seen = 0u32;
        for n in 0u16..=64 {
            if let Some(i) = OptionKind::from_number(n).index() {
                assert!(i < 32);
                assert_eq!(seen & (1 << i), 0, "duplicate index {i}");
                seen |= 1 << i;
            }
        }
        assert_eq!(seen.count_ones(), 20);
    }

    #[test]
    fn uint_decoding() {
        assert_eq!(decode_uint(&[]), Some(0));
        assert_eq!(decode_uint(&[0x01, 0x00]), Some(256));
        assert_eq!(decode_uint(&[0xFF, 0xFF, 0xFF, 0xFF]), Some(u32::MAX));
        assert_eq!(decode_uint(&[0, 0, 0, 0, 1]), None);
    }

    #[test]
    fn block_values() {
        // 0x16 = NUM 1, M 0, SZX 6 (1024 bytes) -> offset 1024.
        let b = BlockValue::parse(&[0x16]).unwrap();
        assert_eq!((b.num, b.more, b.szx), (1, false, 6));
        assert_eq!(b.block_size(), Some(1024));
        assert_eq!(b.offset(), Some(1024));
        // Empty value = NUM 0, M 0, SZX 0 (16 bytes).
        let b = BlockValue::parse(&[]).unwrap();
        assert_eq!(b.block_size(), Some(16));
        // 0x0F = NUM 0, M 1, SZX 7 (reserved).
        let b = BlockValue::parse(&[0x0F]).unwrap();
        assert!(b.more);
        assert_eq!(b.block_size(), None);
        assert_eq!(b.offset(), None);
        // Largest 3-byte value: NUM = 2^20 - 1, SZX 6.
        let b = BlockValue::parse(&[0xFF, 0xFF, 0xF6]).unwrap();
        assert_eq!(b.num, 0xF_FFFF);
        assert_eq!(b.offset(), Some(0xF_FFFF * 1024));
        assert!(BlockValue::parse(&[0, 0, 0, 0]).is_none());
    }

    #[test]
    fn extended_delta_and_length_encodings() {
        // 0xD1: delta 13 -> +1 byte (0x00 => 13), length 1, value 0xAA.
        let opts: Vec<_> = parse_options(&[0xD1, 0x00, 0xAA]).collect();
        assert_eq!(opts.len(), 1);
        let o = opts[0].unwrap();
        assert_eq!(o.number, 13);
        assert_eq!(o.value, &[0xAA]);
        // 0xE0: delta 14 -> +2 bytes (0x0001 => 270), length 0.
        let o = parse_options(&[0xE0, 0x00, 0x01]).next().unwrap().unwrap();
        assert_eq!(o.number, 270);
        assert!(o.value.is_empty());
        // 0x3D: delta 3 (Uri-Host), length 13 -> +1 byte (0x02 => 2 + 13 = 15 bytes).
        let mut bytes = std::vec![0x3D, 0x02];
        bytes.extend_from_slice(&[b'h'; 15]);
        let o = parse_options(&bytes).next().unwrap().unwrap();
        assert_eq!(o.number, 3);
        assert_eq!(o.value.len(), 15);
    }

    #[test]
    fn option_numbers_accumulate() {
        // Uri-Host (3) "a", then delta 8 -> Uri-Path (11) "b", then delta 0 -> Uri-Path "c".
        let region = [0x31, b'a', 0x81, b'b', 0x01, b'c'];
        let numbers: Vec<u16> = parse_options(&region).map(|o| o.unwrap().number).collect();
        assert_eq!(numbers, [3, 11, 11]);
    }

    #[test]
    fn reserved_nibbles() {
        // Delta 15 with length 0 is not the payload marker.
        assert_eq!(parse_options(&[0xF0]).next(), Some(Err(Error::ReservedOptionDelta)));
        // Length 15 with delta 1.
        assert_eq!(parse_options(&[0x1F]).next(), Some(Err(Error::ReservedOptionLength)));
        // 0xFF is the payload marker: iteration ends.
        assert_eq!(parse_options(&[0xFF, 0x01]).next(), None);
    }

    #[test]
    fn number_overflow() {
        // delta 14 with 0xFFFF => 65_804 > 65_535.
        assert_eq!(
            parse_options(&[0xE0, 0xFF, 0xFF]).next(),
            Some(Err(Error::OptionNumberOverflow))
        );
        // 0xE0 0xFD 0xDF => 0xFDDF (64_991) + 269 = 65_260; then 0xE0 0x01 0x00 =>
        // 256 + 269 = 525, and 65_260 + 525 = 65_785 > 65_535.
        let region = [0xE0, 0xFD, 0xDF, 0xE0, 0x01, 0x00];
        let items: Vec<_> = parse_options(&region).collect();
        assert_eq!(items[0].map(|o| o.number), Ok(65_260));
        assert_eq!(items[1], Err(Error::OptionNumberOverflow));
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn truncation_errors() {
        assert_eq!(parse_options(&[0xD0]).next(), Some(Err(Error::Truncated)));
        assert_eq!(parse_options(&[0xE0, 0x00]).next(), Some(Err(Error::Truncated)));
        assert_eq!(parse_options(&[0x03, 0x01]).next(), Some(Err(Error::Truncated)));
        assert_eq!(parse_options(&[0x0D]).next(), Some(Err(Error::Truncated)));
    }

    #[test]
    fn debug_hides_values() {
        let o = CoapOption {
            number: 11,
            value: b"secret-path",
        };
        let text = std::format!("{o:?}");
        assert!(!text.contains("secret"));
        assert!(text.contains("value_len: 11"));
    }
}
