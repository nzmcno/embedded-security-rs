//! logfmt (`key=value`) line parser.
//!
//! logfmt has no formal specification. Accepted grammar (documented subset):
//!
//! ```text
//! line   = *WS pair *(1*WS pair) *WS
//! pair   = key [ "=" [ value ] ]
//! key    = 1*(byte > 0x20 except "=" / DQUOTE / DEL)
//! value  = bare / quoted
//! bare   = 1*(byte except SP / HTAB / DQUOTE)
//! quoted = DQUOTE *(escape / byte except DQUOTE and "\") DQUOTE   ; followed by WS or end
//! escape = "\" byte    ; \" \\ \n \r \t decode, others are kept literally
//! WS     = SP / HTAB
//! ```

use core::fmt;

use crate::cursor::Cursor;
use crate::limits::prepare_line;
use crate::text::{Escapes, Text};
use crate::{Limits, ParseError};

/// A validated logfmt line. `Debug` prints only the pair count.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LogfmtLine<'a> {
    raw: &'a [u8],
    pair_count: u16,
}

impl<'a> LogfmtLine<'a> {
    /// Number of pairs.
    #[must_use]
    pub const fn pair_count(&self) -> u16 {
        self.pair_count
    }

    /// Iterates over the pairs in order.
    #[must_use]
    pub fn pairs(&self) -> LogfmtPairs<'a> {
        LogfmtPairs {
            cursor: Cursor::new(self.raw),
        }
    }

    /// First pair whose key equals `key` exactly (byte comparison).
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<LogfmtPair<'a>> {
        self.pairs().find(|p| p.key == key)
    }
}

impl fmt::Debug for LogfmtLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogfmtLine")
            .field("pairs", &self.pair_count)
            .finish_non_exhaustive()
    }
}

/// One logfmt pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogfmtPair<'a> {
    /// Key bytes.
    pub key: &'a [u8],
    /// Value; `None` for a bare key without `=` (a flag), `Some` (possibly
    /// empty) otherwise. Quoted values use [`Escapes::Logfmt`].
    pub value: Option<Text<'a>>,
}

/// Iterator over the pairs of a validated [`LogfmtLine`].
#[derive(Clone)]
pub struct LogfmtPairs<'a> {
    cursor: Cursor<'a>,
}

impl<'a> Iterator for LogfmtPairs<'a> {
    type Item = LogfmtPair<'a>;

    fn next(&mut self) -> Option<LogfmtPair<'a>> {
        match next_pair(&mut self.cursor) {
            Ok(Some(pair)) => Some(pair),
            Ok(None) | Err(_) => {
                self.cursor.advance(usize::MAX);
                None
            }
        }
    }
}

impl fmt::Debug for LogfmtPairs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogfmtPairs").finish_non_exhaustive()
    }
}

const fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn is_key_byte(b: u8) -> bool {
    b > b' ' && b != b'=' && b != b'"' && b != 0x7f
}

fn next_pair<'a>(c: &mut Cursor<'a>) -> Result<Option<LogfmtPair<'a>>, ParseError> {
    c.take_while(is_ws);
    if c.is_at_end() {
        return Ok(None);
    }
    let key = c.take_while(is_key_byte);
    if key.is_empty() {
        return Err(ParseError::InvalidLogfmt);
    }
    match c.peek() {
        None => Ok(Some(LogfmtPair { key, value: None })),
        Some(b) if is_ws(b) => Ok(Some(LogfmtPair { key, value: None })),
        Some(b'=') => {
            c.bump();
            if c.eat(b'"') {
                let start = c.pos();
                // Bounded by the input length.
                loop {
                    match c.bump() {
                        None => return Err(ParseError::InvalidLogfmt),
                        Some(b'\\') => {
                            if c.bump().is_none() {
                                return Err(ParseError::InvalidLogfmt);
                            }
                        }
                        Some(b'"') => break,
                        Some(_) => {}
                    }
                }
                let raw = c.slice(start, c.pos().saturating_sub(1));
                match c.peek() {
                    None => {}
                    Some(b) if is_ws(b) => {}
                    Some(_) => return Err(ParseError::InvalidLogfmt),
                }
                Ok(Some(LogfmtPair {
                    key,
                    value: Some(Text::with_escapes(raw, Escapes::Logfmt)),
                }))
            } else {
                let value = c.take_while(|b| !is_ws(b));
                if value.contains(&b'"') {
                    return Err(ParseError::InvalidLogfmt);
                }
                Ok(Some(LogfmtPair {
                    key,
                    value: Some(Text::plain(value)),
                }))
            }
        }
        Some(_) => Err(ParseError::InvalidLogfmt),
    }
}

/// Parses and validates one logfmt line.
///
/// # Errors
///
/// [`ParseError::InvalidLogfmt`] for grammar violations (unterminated quote,
/// quote inside a bare value, missing separator after a quoted value, control
/// bytes in keys), [`ParseError::TooManyPairs`] above
/// [`Limits::max_logfmt_pairs`], [`ParseError::Empty`] for whitespace-only
/// lines.
pub fn parse_logfmt<'a>(line: &'a [u8], limits: &Limits) -> Result<LogfmtLine<'a>, ParseError> {
    let line = prepare_line(line, limits)?;
    let mut c = Cursor::new(line);
    let mut count: u16 = 0;
    while next_pair(&mut c)?.is_some() {
        count = count.saturating_add(1);
        if count > limits.max_logfmt_pairs {
            return Err(ParseError::TooManyPairs);
        }
    }
    if count == 0 {
        return Err(ParseError::Empty);
    }
    Ok(LogfmtLine {
        raw: line,
        pair_count: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const L: Limits = Limits::DEFAULT;

    #[test]
    fn basic_pairs() {
        let line = parse_logfmt(br#"level=info msg="hello \"world\"" flag n= ts=1"#, &L).unwrap();
        assert_eq!(line.pair_count(), 5);
        let pairs: Vec<LogfmtPair<'_>> = line.pairs().collect();
        assert_eq!(pairs[0].key, b"level");
        assert_eq!(pairs[0].value.map(|v| v.raw()), Some(&b"info"[..]));
        let msg: Vec<u8> = pairs[1].value.unwrap().bytes().collect();
        assert_eq!(msg, br#"hello "world""#.to_vec());
        assert_eq!(pairs[2].key, b"flag");
        assert_eq!(pairs[2].value, None);
        assert_eq!(pairs[3].value.map(|v| v.raw()), Some(&b""[..]));
        assert_eq!(line.get(b"ts").and_then(|p| p.value).map(|v| v.raw()), Some(&b"1"[..]));
        assert_eq!(line.get(b"missing"), None);
    }

    #[test]
    fn whitespace_and_tabs() {
        let line = parse_logfmt(b"  a=1\tb=2  \r\n", &L).unwrap();
        assert_eq!(line.pair_count(), 2);
    }

    #[test]
    fn malformed() {
        let bad: &[&[u8]] = &[
            b"a=\"unterminated",
            b"a=\"x\"b=1",
            b"a=b\"c",
            b"=value",
            b"\"key\"=1",
            b"a=\"x\\",
            b"k\x01=1",
        ];
        for input in bad {
            assert_eq!(parse_logfmt(input, &L).err(), Some(ParseError::InvalidLogfmt), "{input:?}");
        }
        assert_eq!(parse_logfmt(b"   ", &L).err(), Some(ParseError::Empty));
    }

    #[test]
    fn pair_limit_boundaries() {
        let limits = Limits::new(2048, 16, 64, 2);
        assert!(parse_logfmt(b"a=1 b=2", &limits).is_ok());
        assert_eq!(parse_logfmt(b"a=1 b=2 c=3", &limits).err(), Some(ParseError::TooManyPairs));
    }

    #[test]
    fn debug_hides_values() {
        let line = parse_logfmt(b"password=hunter2", &L).unwrap();
        let shown = std::format!("{line:?}");
        assert!(!shown.contains("hunter2"));
    }
}
