//! Bounded option (TLV) validation and iteration
//! (draft-ietf-opsawg-pcapng-06, sections 3.5 and 3.5.1).

use core::fmt;

use crate::endian::{split_tlv, Endianness};
use crate::Error;

/// `opt_endofopt`: terminates an option list (length 0).
pub const OPT_ENDOFOPT: u16 = 0;
/// `opt_comment`: UTF-8 comment (not guaranteed valid UTF-8 on input).
pub const OPT_COMMENT: u16 = 1;
/// Custom option, UTF-8 string, may be copied.
pub const OPT_CUSTOM_STR_COPY: u16 = 2988;
/// Custom option, binary octets, may be copied.
pub const OPT_CUSTOM_BIN_COPY: u16 = 2989;
/// Custom option, UTF-8 string, should not be copied.
pub const OPT_CUSTOM_STR_NO_COPY: u16 = 19372;
/// Custom option, binary octets, should not be copied.
pub const OPT_CUSTOM_BIN_NO_COPY: u16 = 19373;

/// IDB option `if_tsresol` (length 1).
pub const IF_TSRESOL: u16 = 9;
/// IDB option `if_tsoffset` (length 8, signed seconds).
pub const IF_TSOFFSET: u16 = 14;
/// EPB option `epb_flags` (length 4).
pub const EPB_FLAGS: u16 = 2;

/// Minimum length of a custom option value (the Private Enterprise Number).
const CUSTOM_OPTION_MIN_LEN: usize = 4;

const fn is_custom_option(code: u16) -> bool {
    matches!(
        code,
        OPT_CUSTOM_STR_COPY | OPT_CUSTOM_BIN_COPY | OPT_CUSTOM_STR_NO_COPY | OPT_CUSTOM_BIN_NO_COPY
    )
}

/// Validates an option list and returns the number of options before
/// `opt_endofopt` (or before the end of the block if it is missing).
///
/// Rules: every TLV must fit (`TruncatedOption`); `opt_endofopt` must have
/// length 0 (`InvalidOptionLength`) and be the last octets of the block
/// (`DataAfterEndOfOptions`); custom options need at least 4 octets;
/// at most `max_options` options (`TooManyOptions`).
pub(crate) fn validate_options(bytes: &[u8], e: Endianness, max_options: u16) -> Result<u16, Error> {
    let mut rest = bytes;
    let mut count: u16 = 0;
    // Bounded: each iteration consumes at least 4 octets or returns.
    loop {
        if rest.is_empty() {
            return Ok(count);
        }
        let (code, value, tail) = split_tlv(rest, e).ok_or(Error::TruncatedOption)?;
        let len = u16::try_from(value.len()).map_err(|_| Error::TruncatedOption)?;
        if code == OPT_ENDOFOPT {
            if len != 0 {
                return Err(Error::InvalidOptionLength { code, len });
            }
            if !tail.is_empty() {
                return Err(Error::DataAfterEndOfOptions);
            }
            return Ok(count);
        }
        if is_custom_option(code) && value.len() < CUSTOM_OPTION_MIN_LEN {
            return Err(Error::InvalidOptionLength { code, len });
        }
        if count >= max_options {
            return Err(Error::TooManyOptions);
        }
        count = count.saturating_add(1);
        rest = tail;
    }
}

/// One option: code and unpadded value, borrowed from the block.
///
/// `Debug` prints the code and length only; values (comments, addresses,
/// names) may carry identifiers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PcapngOption<'a> {
    /// Option code. Meaning depends on the enclosing block type; codes with
    /// the most significant bit set are reserved for local use.
    pub code: u16,
    /// Option value without padding.
    pub value: &'a [u8],
}

impl fmt::Debug for PcapngOption<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapngOption")
            .field("code", &self.code)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// A validated option list of one block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    bytes: &'a [u8],
    endian: Endianness,
    count: u16,
}

impl<'a> Options<'a> {
    /// Validates `bytes` and wraps them.
    pub(crate) fn parse(bytes: &'a [u8], endian: Endianness, max_options: u16) -> Result<Self, Error> {
        let count = validate_options(bytes, endian, max_options)?;
        Ok(Self { bytes, endian, count })
    }

    /// Byte order of the enclosing section.
    #[must_use]
    pub const fn endianness(&self) -> Endianness {
        self.endian
    }

    /// Number of options, excluding `opt_endofopt`.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// `true` if there are no options.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates the options in order, stopping at `opt_endofopt`.
    #[must_use]
    pub fn iter(&self) -> OptionIter<'a> {
        OptionIter { rest: self.bytes, endian: self.endian }
    }

    /// Value of the first option with `code`, if present.
    #[must_use]
    pub fn first(&self, code: u16) -> Option<&'a [u8]> {
        self.iter().find(|o| o.code == code).map(|o| o.value)
    }
}

impl<'a> IntoIterator for &Options<'a> {
    type Item = PcapngOption<'a>;
    type IntoIter = OptionIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("count", &self.count)
            .field("octets", &self.bytes.len())
            .finish()
    }
}

/// Iterator over a validated option list. `Debug` prints lengths only.
#[derive(Clone)]
pub struct OptionIter<'a> {
    rest: &'a [u8],
    endian: Endianness,
}

impl fmt::Debug for OptionIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OptionIter").field("remaining_octets", &self.rest.len()).finish()
    }
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = PcapngOption<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Defensive: on any inconsistency stop (cannot happen after
        // `validate_options`).
        let Some((code, value, tail)) = split_tlv(self.rest, self.endian) else {
            self.rest = &[];
            return None;
        };
        if code == OPT_ENDOFOPT {
            self.rest = &[];
            return None;
        }
        self.rest = tail;
        Some(PcapngOption { code, value })
    }
}

impl core::iter::FusedIterator for OptionIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const LE: Endianness = Endianness::Little;

    fn opt(code: u16, value: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&code.to_le_bytes());
        v.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        v.extend_from_slice(value);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    #[test]
    fn empty_list_is_valid() {
        assert_eq!(validate_options(&[], LE, 8), Ok(0));
    }

    #[test]
    fn endofopt_only() {
        assert_eq!(validate_options(&opt(OPT_ENDOFOPT, &[]), LE, 8), Ok(0));
    }

    #[test]
    fn missing_endofopt_is_accepted() {
        let b = opt(OPT_COMMENT, b"hi");
        let o = Options::parse(&b, LE, 8).unwrap();
        assert_eq!(o.len(), 1);
        assert_eq!(o.first(OPT_COMMENT), Some(&b"hi"[..]));
    }

    #[test]
    fn unknown_codes_are_preserved_in_order() {
        let mut b = opt(0x8001, &[1, 2, 3]);
        b.extend(opt(77, &[]));
        b.extend(opt(OPT_ENDOFOPT, &[]));
        let o = Options::parse(&b, LE, 8).unwrap();
        let v: Vec<_> = o.iter().collect();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].code, 0x8001);
        assert_eq!(v[0].value, &[1, 2, 3]);
        assert_eq!(v[1].code, 77);
        assert!(v[1].value.is_empty());
        assert_eq!(o.first(1234), None);
    }

    #[test]
    fn endofopt_with_length_is_rejected() {
        let b = opt(OPT_ENDOFOPT, &[0, 0, 0, 0]);
        assert_eq!(
            validate_options(&b, LE, 8),
            Err(Error::InvalidOptionLength { code: 0, len: 4 })
        );
    }

    #[test]
    fn data_after_endofopt_is_rejected() {
        let mut b = opt(OPT_ENDOFOPT, &[]);
        b.extend(opt(OPT_COMMENT, b"x"));
        assert_eq!(validate_options(&b, LE, 8), Err(Error::DataAfterEndOfOptions));
    }

    #[test]
    fn truncated_header_and_value() {
        assert_eq!(validate_options(&[1, 0], LE, 8), Err(Error::TruncatedOption));
        // Declares 8 octets of value, provides 4.
        let b = [1, 0, 8, 0, 1, 2, 3, 4];
        assert_eq!(validate_options(&b, LE, 8), Err(Error::TruncatedOption));
    }

    #[test]
    fn custom_option_minimum_length() {
        let b = opt(OPT_CUSTOM_BIN_COPY, &[1, 2, 3]);
        assert_eq!(
            validate_options(&b, LE, 8),
            Err(Error::InvalidOptionLength { code: OPT_CUSTOM_BIN_COPY, len: 3 })
        );
        let b = opt(OPT_CUSTOM_BIN_COPY, &[0, 0, 0, 1]);
        assert_eq!(validate_options(&b, LE, 8), Ok(1));
    }

    #[test]
    fn option_count_limit_boundaries() {
        let mut b = Vec::new();
        for _ in 0..3 {
            b.extend(opt(OPT_COMMENT, b"c"));
        }
        assert_eq!(validate_options(&b, LE, 3), Ok(3));
        assert_eq!(validate_options(&b, LE, 2), Err(Error::TooManyOptions));
        assert_eq!(validate_options(&b, LE, 0), Err(Error::TooManyOptions));
        assert_eq!(validate_options(&[], LE, 0), Ok(0));
    }

    #[test]
    fn big_endian_options() {
        // code 1 len 2 "ok" + pad, end of options.
        let b = [0, 1, 0, 2, b'o', b'k', 0, 0, 0, 0, 0, 0];
        let o = Options::parse(&b, Endianness::Big, 4).unwrap();
        assert_eq!(o.first(OPT_COMMENT), Some(&b"ok"[..]));
    }

    #[test]
    fn debug_redacts_values() {
        let b = opt(OPT_COMMENT, b"secret-ish");
        let o = Options::parse(&b, LE, 4).unwrap();
        let s = std::format!("{:?} {:?}", o, o.iter().next().unwrap());
        assert!(!s.contains("115")); // 's' as a decimal byte
        assert!(s.contains("value_len"));
    }
}
