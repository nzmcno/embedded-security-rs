//! ESP-IDF console log line parser.
//!
//! Format as documented in Espressif's ESP-IDF Programming Guide, "Logging
//! library" → "Log Format" (checked 2026-12-19,
//! <https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/log.html>):
//!
//! ```text
//! [ESC[0;32m]I (56) boot: chip revision: v3.0[ESC[0m]
//!  colour    | |     |     user string        reset
//!            | timestamp (ms since boot, or HH:MM:SS.sss / YY-MM-DD HH:MM:SS.sss)
//!            level letter E/W/I/D/V          tag
//! ```
//!
//! Log V2 can disable the timestamp and/or the tag; both are optional here.

use crate::cursor::{strip_line_ending, Cursor};
use crate::limits::prepare_line;
use crate::text::Text;
use crate::time::RecordTime;
use crate::{Limits, ParseError, Severity};

/// Maximum accepted tag length in bytes.
pub const MAX_ESP_TAG_LEN: usize = 64;
/// Maximum accepted timestamp text length in bytes.
const MAX_TIMESTAMP_LEN: usize = 32;
/// Maximum number of SGR sequences stripped from each end of the line.
const MAX_SGR_SEQUENCES: usize = 4;
/// Maximum length of the parameter part of one SGR sequence.
const MAX_SGR_PARAMS: usize = 16;

/// A parsed ESP-IDF log line borrowing the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EspIdfRecord<'a> {
    /// Severity mapped from the level letter.
    pub severity: Severity,
    /// The level letter (`E`, `W`, `I`, `D` or `V`).
    pub level_letter: u8,
    /// Timestamp: [`RecordTime::Uptime`] for digit-only values, otherwise
    /// [`RecordTime::Unparsed`]. `None` if absent.
    pub timestamp: Option<RecordTime<'a>>,
    /// Tag, `None` if the tag was disabled (`I (5): msg`).
    pub tag: Option<&'a [u8]>,
    /// Message text (colour sequences at the line ends removed).
    pub message: Text<'a>,
    /// `true` if ANSI SGR colour sequences were stripped.
    pub had_color: bool,
}

/// Length of an SGR sequence `ESC [ (digit|;){0,16} m` at the start of `s`.
fn sgr_prefix_len(s: &[u8]) -> Option<usize> {
    if s.first() != Some(&0x1b) || s.get(1) != Some(&b'[') {
        return None;
    }
    for (i, &b) in s.iter().enumerate().skip(2).take(MAX_SGR_PARAMS + 1) {
        if b == b'm' {
            return Some(i + 1);
        }
        if !(b.is_ascii_digit() || b == b';') {
            return None;
        }
    }
    None
}

/// Length of an SGR sequence that ends exactly at the end of `s`.
fn sgr_suffix_len(s: &[u8]) -> Option<usize> {
    if s.last() != Some(&b'm') {
        return None;
    }
    let window_start = s.len().saturating_sub(MAX_SGR_PARAMS + 3);
    let window = s.get(window_start..)?;
    let esc = window.iter().rposition(|&b| b == 0x1b)?;
    let seq = window.get(esc..)?;
    if sgr_prefix_len(seq)? == seq.len() {
        Some(seq.len())
    } else {
        None
    }
}

/// Strips up to [`MAX_SGR_SEQUENCES`] SGR sequences from each end.
pub(crate) fn strip_sgr(mut s: &[u8]) -> (&[u8], bool) {
    let mut stripped = false;
    for _ in 0..MAX_SGR_SEQUENCES {
        match sgr_prefix_len(s) {
            Some(n) => {
                s = s.get(n..).unwrap_or(&[]);
                stripped = true;
            }
            None => break,
        }
    }
    for _ in 0..MAX_SGR_SEQUENCES {
        match sgr_suffix_len(s) {
            Some(n) => {
                s = s.get(..s.len().saturating_sub(n)).unwrap_or(&[]);
                stripped = true;
            }
            None => break,
        }
    }
    (s, stripped)
}

/// Cheap shape test used by [`crate::detect_format`]: optional colour, a level
/// letter, then a space, `(` or `:`.
pub(crate) fn looks_like_esp_idf(line: &[u8]) -> bool {
    let (body, _) = strip_sgr(strip_line_ending(line));
    match (body.first(), body.get(1)) {
        (Some(&letter), Some(&next)) => {
            Severity::from_esp_idf_letter(letter).is_some()
                && matches!(next, b' ' | b':')
                && (next == b':' || body.get(2) == Some(&b'(') || body.contains(&b':'))
        }
        _ => false,
    }
}

fn is_tag_byte(b: u8) -> bool {
    b >= 0x20 && b != 0x7f
}

/// Parses one ESP-IDF log line.
///
/// # Errors
///
/// [`ParseError::InvalidEspIdf`] if the level letter, timestamp or tag
/// structure does not match; [`ParseError::Empty`] / [`ParseError::LineTooLong`]
/// from the line limits.
pub fn parse_esp_idf<'a>(line: &'a [u8], limits: &Limits) -> Result<EspIdfRecord<'a>, ParseError> {
    let line = prepare_line(line, limits)?;
    let (body, had_color) = strip_sgr(line);
    let mut c = Cursor::new(body);
    let level_letter = c.bump().ok_or(ParseError::InvalidEspIdf)?;
    let severity = Severity::from_esp_idf_letter(level_letter).ok_or(ParseError::InvalidEspIdf)?;

    let mut timestamp = None;
    if c.peek() == Some(b' ') && c.peek_at(1) == Some(b'(') {
        c.advance(2);
        let ts = c.take_while(|b| b != b')' && (0x20..0x7f).contains(&b));
        if ts.is_empty() || ts.len() > MAX_TIMESTAMP_LEN || !c.eat(b')') {
            return Err(ParseError::InvalidEspIdf);
        }
        timestamp = Some(match parse_millis(ts) {
            Some(millis) => RecordTime::Uptime { text: ts, millis },
            None => RecordTime::Unparsed { text: ts },
        });
    }

    let tag = if c.eat(b':') {
        None
    } else {
        if !c.eat(b' ') {
            return Err(ParseError::InvalidEspIdf);
        }
        let rest = c.rest();
        let window = rest.get(..rest.len().min(MAX_ESP_TAG_LEN + 1)).unwrap_or(&[]);
        let mut end = None;
        for (i, &b) in window.iter().enumerate() {
            if b == b':' && matches!(rest.get(i + 1), None | Some(&b' ')) {
                end = Some(i);
                break;
            }
            if !is_tag_byte(b) {
                break;
            }
        }
        let end = end.ok_or(ParseError::InvalidEspIdf)?;
        let tag = rest.get(..end).unwrap_or(&[]);
        if tag.is_empty() {
            return Err(ParseError::InvalidEspIdf);
        }
        c.advance(end + 1);
        Some(tag)
    };
    c.eat(b' ');

    Ok(EspIdfRecord {
        severity,
        level_letter,
        timestamp,
        tag,
        message: Text::plain(c.rest()),
        had_color,
    })
}

/// Digit-only millisecond counter; `None` on non-digits or overflow.
fn parse_millis(text: &[u8]) -> Option<u64> {
    if text.is_empty() || text.len() > 20 {
        return None;
    }
    let mut value: u64 = 0;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits::DEFAULT;

    #[test]
    fn documented_example() {
        let r = parse_esp_idf(b"I (56) boot: chip revision: v3.0", &L).unwrap();
        assert_eq!(r.severity, Severity::Info);
        assert_eq!(r.level_letter, b'I');
        assert_eq!(
            r.timestamp,
            Some(RecordTime::Uptime {
                text: b"56",
                millis: 56
            })
        );
        assert_eq!(r.tag, Some(&b"boot"[..]));
        assert_eq!(r.message.raw(), b"chip revision: v3.0");
        assert!(!r.had_color);
    }

    #[test]
    fn colored_example_is_stripped() {
        let r = parse_esp_idf(b"\x1b[0;32mI (56) boot: chip revision: v3.0\x1b[0m\n", &L).unwrap();
        assert!(r.had_color);
        assert_eq!(r.tag, Some(&b"boot"[..]));
        assert_eq!(r.message.raw(), b"chip revision: v3.0");
    }

    #[test]
    fn system_time_timestamp_is_unparsed() {
        let r = parse_esp_idf(b"W (14:31:18.532) wifi: weak signal", &L).unwrap();
        assert_eq!(r.severity, Severity::Warning);
        assert_eq!(
            r.timestamp,
            Some(RecordTime::Unparsed {
                text: b"14:31:18.532"
            })
        );
        let r = parse_esp_idf(b"E (2023-08-15 14:31:18.532) app: fail", &L).unwrap();
        assert_eq!(r.timestamp.map(|t| t.text()), Some(&b"2023-08-15 14:31:18.532"[..]));
        assert_eq!(r.tag, Some(&b"app"[..]));
    }

    #[test]
    fn tagless_and_timestampless_forms() {
        let r = parse_esp_idf(b"I (56): Log message", &L).unwrap();
        assert_eq!(r.tag, None);
        assert_eq!(r.message.raw(), b"Log message");
        let r = parse_esp_idf(b"D tag: no timestamp", &L).unwrap();
        assert_eq!(r.timestamp, None);
        assert_eq!(r.tag, Some(&b"tag"[..]));
        let r = parse_esp_idf(b"V (1) t:", &L).unwrap();
        assert_eq!(r.severity, Severity::Trace);
        assert_eq!(r.message.raw(), b"");
    }

    #[test]
    fn malformed_lines() {
        let bad: &[&[u8]] = &[
            b"X (1) tag: m",
            b"I(1) tag: m",
            b"I (1 tag: m",
            b"I () tag: m",
            b"I (1) tag m",
            b"I (1) : m",
            b"I",
        ];
        for input in bad {
            assert_eq!(parse_esp_idf(input, &L).err(), Some(ParseError::InvalidEspIdf), "{input:?}");
        }
    }

    #[test]
    fn tag_length_limit() {
        let mut ok = std::vec::Vec::new();
        ok.extend_from_slice(b"I (1) ");
        ok.extend(core::iter::repeat(b't').take(MAX_ESP_TAG_LEN));
        ok.extend_from_slice(b": m");
        assert!(parse_esp_idf(&ok, &L).is_ok());
        let mut long = std::vec::Vec::new();
        long.extend_from_slice(b"I (1) ");
        long.extend(core::iter::repeat(b't').take(MAX_ESP_TAG_LEN + 1));
        long.extend_from_slice(b": m");
        assert_eq!(parse_esp_idf(&long, &L).err(), Some(ParseError::InvalidEspIdf));
    }

    #[test]
    fn millis_overflow_is_unparsed() {
        assert_eq!(parse_millis(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_millis(b"18446744073709551616"), None);
        assert_eq!(parse_millis(b""), None);
        assert_eq!(parse_millis(b"1a"), None);
    }

    #[test]
    fn sgr_stripping_bounds() {
        assert_eq!(strip_sgr(b"\x1b[m"), (&b""[..], true));
        assert_eq!(strip_sgr(b"\x1b[1;31"), (&b"\x1b[1;31"[..], false));
        assert_eq!(strip_sgr(b"abc"), (&b"abc"[..], false));
        assert_eq!(strip_sgr(b""), (&b""[..], false));
        // Embedded sequences are left for the exporter to escape.
        assert_eq!(strip_sgr(b"a\x1b[0mb"), (&b"a\x1b[0mb"[..], false));
    }

    #[test]
    fn shape_detection() {
        assert!(looks_like_esp_idf(b"I (1) t: m"));
        assert!(looks_like_esp_idf(b"\x1b[0;31mE (1) t: m\x1b[0m"));
        assert!(!looks_like_esp_idf(b"Info message"));
        assert!(!looks_like_esp_idf(b"I am here"));
    }
}
