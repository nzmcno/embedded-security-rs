//! Byte patterns with nibble wildcards, the strict hex syntax, and offset
//! constraints.

use core::fmt;

use crate::ParseError;

/// One pattern position: matches a byte `b` when `b & mask == value`.
///
/// `value` is always pre-masked (`value & !mask == 0`), so equal patterns
/// compare equal.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PatternByte {
    value: u8,
    mask: u8,
}

impl PatternByte {
    /// Matches any byte (`??`).
    pub const ANY: Self = Self { value: 0, mask: 0 };

    /// Matches exactly `value`.
    #[must_use]
    pub const fn exact(value: u8) -> Self {
        Self { value, mask: 0xFF }
    }

    /// Matches bytes whose bits selected by `mask` equal those of `value`
    /// (`4?` is `masked(0x40, 0xF0)`, `?D` is `masked(0x0D, 0x0F)`).
    #[must_use]
    pub const fn masked(value: u8, mask: u8) -> Self {
        Self {
            value: value & mask,
            mask,
        }
    }

    /// Expected bits (already masked).
    #[must_use]
    pub const fn value(self) -> u8 {
        self.value
    }

    /// Bits that must match.
    #[must_use]
    pub const fn mask(self) -> u8 {
        self.mask
    }

    /// Returns `true` if `byte` matches.
    #[must_use]
    pub const fn matches(self, byte: u8) -> bool {
        byte & self.mask == self.value
    }

    /// Returns `true` for the full wildcard `??`.
    #[must_use]
    pub const fn is_any(self) -> bool {
        self.mask == 0
    }
}

/// Hex-syntax rendering: `4D`, `??`, `4?`, `?D`; other masks as `VV&MM`.
impl fmt::Display for PatternByte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.mask {
            0xFF => write!(f, "{:02X}", self.value),
            0x00 => f.write_str("??"),
            0xF0 => write!(f, "{:X}?", self.value >> 4),
            0x0F => write!(f, "?{:X}", self.value & 0x0F),
            _ => write!(f, "{:02X}&{:02X}", self.value, self.mask),
        }
    }
}

impl fmt::Debug for PatternByte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Value and mask of one pattern character: hex digit → (digit, 0xF),
/// `?` → (0, 0).
const fn nibble(c: u8) -> Option<(u8, u8)> {
    match c {
        b'?' => Some((0, 0)),
        b'0'..=b'9' => Some((c - b'0', 0xF)),
        b'a'..=b'f' => Some((c - b'a' + 10, 0xF)),
        b'A'..=b'F' => Some((c - b'A' + 10, 0xF)),
        _ => None,
    }
}

/// Parses the token starting at `text[i]` (preceded by a separator unless
/// `first`). Returns the byte and the index after the token.
///
/// Precondition: `i < text.len()`.
const fn next_token(text: &[u8], i: usize, first: bool) -> Result<(PatternByte, usize), ParseError> {
    let mut j = i;
    if !first {
        if text[j] != b' ' {
            return Err(ParseError::InvalidSeparator { index: j });
        }
        j += 1;
    }
    // j <= text.len() < isize::MAX, so j + 1 cannot overflow. Two characters
    // (j and j + 1) must remain; otherwise the token is truncated (odd digit
    // count or trailing space).
    if j + 1 >= text.len() {
        return Err(ParseError::TruncatedByte { index: j });
    }
    let (hi_v, hi_m) = match nibble(text[j]) {
        Some(n) => n,
        None => return Err(ParseError::InvalidCharacter { index: j }),
    };
    let (lo_v, lo_m) = match nibble(text[j + 1]) {
        Some(n) => n,
        None => return Err(ParseError::InvalidCharacter { index: j + 1 }),
    };
    Ok((
        PatternByte::masked((hi_v << 4) | lo_v, (hi_m << 4) | lo_m),
        j + 2,
    ))
}

/// Fixed-capacity pattern of up to `N` bytes, parsed from hex text.
///
/// Syntax (strict): one or more two-character tokens separated by exactly one
/// ASCII space; each character is a hex digit (either case) or `?`.
/// `??` = any byte, `4?` / `?D` = nibble wildcards. No leading, trailing or
/// repeated spaces, no `0x` prefix, no tabs, at least one token that is not
/// `??`. Example: `"4D 5A ?? 00"`.
///
/// [`PatternBuf::parse`] is a `const fn`, so patterns can be validated at
/// compile time:
///
/// ```rust
/// use embedded_sec_signature_match::PatternBuf;
/// const MAGIC: PatternBuf<4> = match PatternBuf::parse("4D 5A ?? 00") {
///     Ok(p) => p,
///     Err(_) => panic!("invalid pattern"),
/// };
/// assert_eq!(MAGIC.len(), 4);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PatternBuf<const N: usize> {
    bytes: [PatternByte; N],
    len: usize,
}

impl<const N: usize> PatternBuf<N> {
    /// Parses hex pattern text.
    ///
    /// # Errors
    ///
    /// See [`ParseError`]; indices are byte offsets into `text`.
    pub const fn parse(text: &str) -> Result<Self, ParseError> {
        let b = text.as_bytes();
        if b.is_empty() {
            return Err(ParseError::Empty);
        }
        let mut bytes = [PatternByte::ANY; N];
        let mut len = 0usize;
        let mut i = 0usize;
        let mut has_fixed = false;
        while i < b.len() {
            let (token, next) = match next_token(b, i, len == 0) {
                Ok(t) => t,
                Err(e) => return Err(e),
            };
            if len >= N {
                return Err(ParseError::TooLong);
            }
            bytes[len] = token;
            if !token.is_any() {
                has_fixed = true;
            }
            len += 1;
            i = next;
        }
        if !has_fixed {
            return Err(ParseError::AllWildcards);
        }
        Ok(Self { bytes, len })
    }

    /// Number of pattern bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Always `false` for a successfully parsed pattern.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The pattern bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[PatternByte] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

impl<const N: usize> fmt::Debug for PatternBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

/// Parses hex pattern text into a caller-provided buffer and returns the
/// number of bytes written. Same syntax as [`PatternBuf::parse`].
///
/// On error the buffer contents are unspecified.
///
/// # Errors
///
/// See [`ParseError`]; [`ParseError::TooLong`] if `out` is too small.
pub fn parse_hex_into(text: &str, out: &mut [PatternByte]) -> Result<usize, ParseError> {
    let b = text.as_bytes();
    if b.is_empty() {
        return Err(ParseError::Empty);
    }
    let mut len = 0usize;
    let mut i = 0usize;
    let mut has_fixed = false;
    while i < b.len() {
        let (token, next) = next_token(b, i, len == 0)?;
        let slot = out.get_mut(len).ok_or(ParseError::TooLong)?;
        *slot = token;
        has_fixed |= !token.is_any();
        len += 1;
        i = next;
    }
    if !has_fixed {
        return Err(ParseError::AllWildcards);
    }
    Ok(len)
}

/// Where a match may start, in absolute stream offsets (bytes since the
/// scanner was created).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum OffsetConstraint {
    /// No constraint.
    #[default]
    Anywhere,
    /// The match starts exactly at this offset.
    At(u64),
    /// The whole match lies in `[start, end)`.
    Within {
        /// First allowed start offset.
        start: u64,
        /// Exclusive upper bound for the match end.
        end: u64,
    },
}

impl OffsetConstraint {
    /// Inclusive range of allowed *end* offsets (exclusive match ends) for a
    /// pattern of `len >= 1` bytes, or `None` if no match is possible (e.g.
    /// `At(x)` with `x + len > u64::MAX`).
    pub(crate) const fn end_bounds(self, len: u64) -> Option<(u64, u64)> {
        match self {
            Self::Anywhere => Some((len, u64::MAX)),
            Self::At(at) => match at.checked_add(len) {
                Some(end) => Some((end, end)),
                None => None,
            },
            Self::Within { start, end } => match start.checked_add(len) {
                Some(min_end) if min_end <= end => Some((min_end, end)),
                _ => None,
            },
        }
    }
}

/// A pattern borrowed from caller data plus its offset constraint.
///
/// Construct in `static`/`const` context:
///
/// ```rust
/// use embedded_sec_signature_match::{Pattern, PatternByte};
/// static MAGIC: [PatternByte; 2] = [PatternByte::exact(0x7F), PatternByte::exact(b'S')];
/// static P: Pattern<'static> = Pattern::new(&MAGIC).at(0);
/// assert_eq!(P.bytes().len(), 2);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pattern<'r> {
    bytes: &'r [PatternByte],
    constraint: OffsetConstraint,
}

impl<'r> Pattern<'r> {
    /// Unconstrained pattern. Validation happens in
    /// [`Scanner::new`](crate::Scanner::new).
    #[must_use]
    pub const fn new(bytes: &'r [PatternByte]) -> Self {
        Self {
            bytes,
            constraint: OffsetConstraint::Anywhere,
        }
    }

    /// Requires the match to start exactly at `offset`.
    #[must_use]
    pub const fn at(self, offset: u64) -> Self {
        Self {
            constraint: OffsetConstraint::At(offset),
            ..self
        }
    }

    /// Requires the whole match to lie in `[start, end)`.
    #[must_use]
    pub const fn within(self, start: u64, end: u64) -> Self {
        Self {
            constraint: OffsetConstraint::Within { start, end },
            ..self
        }
    }

    /// Pattern bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'r [PatternByte] {
        self.bytes
    }

    /// Offset constraint.
    #[must_use]
    pub const fn constraint(&self) -> OffsetConstraint {
        self.constraint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn p(text: &str) -> Result<PatternBuf<8>, ParseError> {
        PatternBuf::<8>::parse(text)
    }

    #[test]
    fn parses_exact_and_wildcards() {
        let pat = p("4D 5a ?? 0? ?f").unwrap();
        assert_eq!(
            pat.as_slice(),
            [
                PatternByte::exact(0x4D),
                PatternByte::exact(0x5A),
                PatternByte::ANY,
                PatternByte::masked(0x00, 0xF0),
                PatternByte::masked(0x0F, 0x0F),
            ]
        );
        assert_eq!(format!("{pat:?}"), "[4D, 5A, ??, 0?, ?F]");
        assert_eq!(p("??  ").err(), Some(ParseError::TruncatedByte { index: 3 }));
    }

    #[test]
    fn single_token() {
        assert_eq!(p("00").unwrap().as_slice(), [PatternByte::exact(0)]);
        assert_eq!(p("?0").unwrap().len(), 1);
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(p(""), Err(ParseError::Empty));
        assert_eq!(p("4"), Err(ParseError::TruncatedByte { index: 0 }));
        assert_eq!(p("4D5A"), Err(ParseError::InvalidSeparator { index: 2 }));
        assert_eq!(p("4D "), Err(ParseError::TruncatedByte { index: 3 }));
        assert_eq!(p("4D 5"), Err(ParseError::TruncatedByte { index: 3 }));
        assert_eq!(p(" 4D"), Err(ParseError::InvalidCharacter { index: 0 }));
        assert_eq!(p("4D  5A"), Err(ParseError::InvalidCharacter { index: 3 }));
        assert_eq!(p("4D\t5A"), Err(ParseError::InvalidSeparator { index: 2 }));
        assert_eq!(p("0x4D"), Err(ParseError::InvalidCharacter { index: 1 }));
        assert_eq!(p("4G"), Err(ParseError::InvalidCharacter { index: 1 }));
        assert_eq!(p("?? ??"), Err(ParseError::AllWildcards));
        assert_eq!(p("\u{e9}"), Err(ParseError::InvalidCharacter { index: 0 }));
    }

    #[test]
    fn capacity_boundaries() {
        assert!(PatternBuf::<2>::parse("01 02").is_ok());
        assert_eq!(PatternBuf::<2>::parse("01 02 03"), Err(ParseError::TooLong));
        assert_eq!(PatternBuf::<0>::parse("01"), Err(ParseError::TooLong));
        let mut out = [PatternByte::ANY; 2];
        assert_eq!(parse_hex_into("01 ??", &mut out), Ok(2));
        assert_eq!(out, [PatternByte::exact(1), PatternByte::ANY]);
        assert_eq!(parse_hex_into("01 02 03", &mut out), Err(ParseError::TooLong));
        assert_eq!(parse_hex_into("?? ??", &mut out), Err(ParseError::AllWildcards));
        assert_eq!(parse_hex_into("", &mut out), Err(ParseError::Empty));
    }

    #[test]
    fn pattern_byte_semantics() {
        let hi = PatternByte::masked(0x4F, 0xF0);
        assert_eq!(hi.value(), 0x40);
        assert!(hi.matches(0x40) && hi.matches(0x4F));
        assert!(!hi.matches(0x50));
        assert!(PatternByte::ANY.matches(0xA5));
        assert!(PatternByte::ANY.is_any());
        assert_eq!(format!("{}", PatternByte::masked(0x81, 0x81)), "81&81");
        assert_eq!(PatternByte::masked(0xFF, 0x0F), PatternByte::masked(0x0F, 0x0F));
    }

    #[test]
    fn end_bounds_edges() {
        assert_eq!(OffsetConstraint::Anywhere.end_bounds(3), Some((3, u64::MAX)));
        assert_eq!(OffsetConstraint::At(10).end_bounds(3), Some((13, 13)));
        assert_eq!(OffsetConstraint::At(u64::MAX - 2).end_bounds(2), Some((u64::MAX, u64::MAX)));
        assert_eq!(OffsetConstraint::At(u64::MAX - 1).end_bounds(2), None);
        assert_eq!(
            OffsetConstraint::Within { start: 4, end: 8 }.end_bounds(4),
            Some((8, 8))
        );
        assert_eq!(OffsetConstraint::Within { start: 4, end: 7 }.end_bounds(4), None);
        assert_eq!(OffsetConstraint::Within { start: u64::MAX, end: u64::MAX }.end_bounds(1), None);
    }

    #[test]
    fn const_parse() {
        const P: PatternBuf<3> = match PatternBuf::parse("DE ?D BE") {
            Ok(p) => p,
            Err(_) => panic!("invalid"),
        };
        assert_eq!(P.len(), 3);
    }
}
