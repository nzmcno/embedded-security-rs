//! Bounded parser for ESP-IDF `sdkconfig` files (the `KEY=value` output that
//! ESP-IDF's configuration tooling generates from Kconfig).
//!
//! Accepted line forms (after stripping the line ending and trailing ASCII whitespace):
//!
//! | Line | Result |
//! |---|---|
//! | empty | skipped |
//! | `# KEY is not set`, also with more text behind it | `KEY` = `Bool(false)` |
//! | other `#...` | skipped (comment) |
//! | `KEY=y` / `KEY=n` | `Bool(true)` / `Bool(false)` |
//! | `KEY=-?[0-9]+` without a leading zero | `Int` (or `UInt` if above `i64::MAX`) |
//! | `KEY=0x[0-9a-fA-F]+` | `UInt` |
//! | `KEY="..."` | `Str`; `\x` decodes to `x` (Kconfig string escaping) |
//! | `KEY=anything else` | `Unquoted(raw)` (e.g. `1.5`, empty) |
//! | indented assignment or indented `# KEY is not set` | error |
//!
//! Integers that overflow 64 bits are kept as `Unquoted(raw)`, and so is `010`: ESP-IDF reads
//! it as 10 but copies the text into the C header, where it is octal 8.
//!
//! An audit is wrong if it reads other values than the build. Line endings, indentation,
//! `is not set` and the block of deprecated options therefore follow Espressif's reader,
//! `esp-idf-kconfig` v3.15.0 (`esp_kconfiglib/core.py`, `_load_config`). Where that reader
//! ignores or splits a line that looks like an assignment, this parser returns an error.

use core::fmt;

use crate::value::is_valid_key;
use crate::{ConfigEntry, ConfigTable, ConfigValue, SdkconfigError, SdkconfigErrorKind};

/// Maximum `sdkconfig` line length in bytes (excluding the line ending).
pub const MAX_SDKCONFIG_LINE_LEN: usize = 512;

/// First and last line of the block in which ESP-IDF repeats values under old names
/// (`esp-idf-kconfig` v3.15.0, `esp_kconfiglib/constants.py`).
const DEPRECATED_BEGIN: &[u8] = b"# Deprecated options for backward compatibility";
const DEPRECATED_END: &[u8] = b"# End of deprecated options";

/// White space as Python's `str.strip` sees it; ESP-IDF strips the two lines above with it.
fn is_python_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

fn strip_like_python(line: &[u8]) -> &[u8] {
    match core::str::from_utf8(line) {
        Ok(text) => text.trim_matches(is_python_whitespace).as_bytes(),
        // ESP-IDF stops at text that it cannot decode.
        Err(_) => line.trim_ascii(),
    }
}

/// A double-quoted `sdkconfig` string, escapes not yet decoded.
/// `Debug` prints only the length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuotedStr<'a> {
    raw: &'a [u8],
}

impl<'a> QuotedStr<'a> {
    /// Bytes between the quotes, escapes not decoded.
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// `true` if the raw text contains a backslash.
    #[must_use]
    pub fn has_escapes(&self) -> bool {
        self.raw.contains(&b'\\')
    }

    /// Decoded bytes (`\x` → `x`).
    pub fn bytes(&self) -> impl Iterator<Item = u8> + 'a {
        Unescape { rest: self.raw }
    }

    /// Length after decoding.
    #[must_use]
    pub fn unescaped_len(&self) -> usize {
        self.bytes().count()
    }

    /// Writes the decoded bytes to `dst` and returns the number written;
    /// `None` if `dst` is too small.
    pub fn unescape_into(&self, dst: &mut [u8]) -> Option<usize> {
        let mut n = 0usize;
        for b in self.bytes() {
            *dst.get_mut(n)? = b;
            n += 1;
        }
        Some(n)
    }
}

impl fmt::Debug for QuotedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QuotedStr(len={})", self.raw.len())
    }
}

struct Unescape<'a> {
    rest: &'a [u8],
}

impl Iterator for Unescape<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (&b, tail) = self.rest.split_first()?;
        if b == b'\\' {
            if let Some((&escaped, after)) = tail.split_first() {
                self.rest = after;
                return Some(escaped);
            }
        }
        self.rest = tail;
        Some(b)
    }
}

/// Value of one `sdkconfig` line. `Debug` never prints string contents.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SdkValue<'a> {
    /// `y`, `n` or `# KEY is not set`.
    Bool(bool),
    /// Decimal integer that fits `i64`.
    Int(i64),
    /// Hex integer, or decimal above `i64::MAX`.
    UInt(u64),
    /// Double-quoted string.
    Quoted(QuotedStr<'a>),
    /// Any other unquoted value.
    Raw(&'a [u8]),
}

impl fmt::Debug for SdkValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(v) => write!(f, "Bool({v})"),
            Self::Int(v) => write!(f, "Int({v})"),
            Self::UInt(v) => write!(f, "UInt({v})"),
            Self::Quoted(q) => fmt::Debug::fmt(q, f),
            Self::Raw(r) => write!(f, "Raw(len={})", r.len()),
        }
    }
}

/// One parsed `sdkconfig` assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SdkconfigLine<'a> {
    /// Key (validated).
    pub key: &'a [u8],
    /// Value.
    pub value: SdkValue<'a>,
}

fn parse_unsigned_decimal(digits: &[u8]) -> Option<u64> {
    // A leading zero makes the number octal in the generated C header.
    if digits.is_empty() || (digits.len() > 1 && digits.first() == Some(&b'0')) {
        return None;
    }
    let mut v: u64 = 0;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_hex(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        v = v.checked_mul(16)?.checked_add(u64::from(d))?;
    }
    Some(v)
}

fn parse_number(v: &[u8]) -> Option<SdkValue<'_>> {
    if let Some(hex) = v.strip_prefix(b"0x").or_else(|| v.strip_prefix(b"0X")) {
        return parse_hex(hex).map(SdkValue::UInt);
    }
    if let Some(mag) = v.strip_prefix(b"-") {
        let m = parse_unsigned_decimal(mag)?;
        // -(m) fits i64 iff m <= 2^63.
        let neg = 0i128 - i128::from(m);
        return i64::try_from(neg).ok().map(SdkValue::Int);
    }
    let m = parse_unsigned_decimal(v)?;
    Some(match i64::try_from(m) {
        Ok(i) => SdkValue::Int(i),
        Err(_) => SdkValue::UInt(m),
    })
}

/// Key of a `# KEY is not set` line. Like ESP-IDF, accepts any text after `set`.
fn unset_key(line: &[u8]) -> Option<&[u8]> {
    let rest = line.strip_prefix(b"# ")?;
    let end = rest.iter().position(|&b| b == b' ')?;
    let (key, tail) = rest.split_at_checked(end)?;
    (tail.starts_with(b" is not set") && is_valid_key(key)).then_some(key)
}

/// Parses one `sdkconfig` line. `Ok(None)` for blank and comment lines.
///
/// A single line does not tell whether it belongs to the block of deprecated options;
/// [`parse_sdkconfig`] does.
///
/// # Errors
///
/// See [`SdkconfigErrorKind`].
pub fn parse_sdkconfig_line(line: &[u8]) -> Result<Option<SdkconfigLine<'_>>, SdkconfigErrorKind> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > MAX_SDKCONFIG_LINE_LEN {
        return Err(SdkconfigErrorKind::LineTooLong);
    }
    if line.contains(&b'\r') {
        return Err(SdkconfigErrorKind::StrayCarriageReturn);
    }
    let indented = line.first().is_some_and(u8::is_ascii_whitespace);
    let line = line.trim_ascii();
    if line.is_empty() {
        return Ok(None);
    }
    if line.first() == Some(&b'#') {
        let not_set = unset_key(line);
        if indented && not_set.is_some() {
            return Err(SdkconfigErrorKind::IndentedAssignment);
        }
        return Ok(not_set.map(|key| SdkconfigLine {
            key,
            value: SdkValue::Bool(false),
        }));
    }
    if indented {
        return Err(SdkconfigErrorKind::IndentedAssignment);
    }
    let eq = line
        .iter()
        .position(|&b| b == b'=')
        .ok_or(SdkconfigErrorKind::MissingEquals)?;
    let key = line.get(..eq).unwrap_or(&[]);
    if !is_valid_key(key) {
        return Err(SdkconfigErrorKind::InvalidKey);
    }
    let v = line.get(eq + 1..).unwrap_or(&[]);
    let value = if let Some(body) = v.strip_prefix(b"\"") {
        let mut i = 0usize;
        let mut close = None;
        // Bounded by the line length; each iteration advances i by 1 or 2.
        while let Some(&b) = body.get(i) {
            match b {
                b'\\' => i += 2,
                b'"' => {
                    close = Some(i);
                    break;
                }
                _ => i += 1,
            }
        }
        let close = close.ok_or(SdkconfigErrorKind::UnterminatedString)?;
        if body.get(close + 1..).is_some_and(|rest| !rest.is_empty()) {
            return Err(SdkconfigErrorKind::TrailingData);
        }
        SdkValue::Quoted(QuotedStr {
            raw: body.get(..close).unwrap_or(&[]),
        })
    } else if v == b"y" {
        SdkValue::Bool(true)
    } else if v == b"n" {
        SdkValue::Bool(false)
    } else {
        parse_number(v).unwrap_or(SdkValue::Raw(v))
    };
    Ok(Some(SdkconfigLine { key, value }))
}

/// Options for [`parse_sdkconfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SdkconfigOptions<'s> {
    /// Keys (exact match) whose entries are marked sensitive.
    pub sensitive_keys: &'s [&'s [u8]],
    /// Maximum number of lines (default 10 000).
    pub max_lines: u32,
}

impl<'s> SdkconfigOptions<'s> {
    /// Options with the given sensitive keys and 10 000 lines maximum.
    #[must_use]
    pub const fn new(sensitive_keys: &'s [&'s [u8]]) -> Self {
        Self {
            sensitive_keys,
            max_lines: 10_000,
        }
    }

    /// Sets [`SdkconfigOptions::max_lines`].
    #[must_use]
    pub const fn with_max_lines(self, max_lines: u32) -> Self {
        Self { max_lines, ..self }
    }
}

/// Counters from [`parse_sdkconfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SdkconfigStats {
    /// Lines read.
    pub lines: u32,
    /// Entries stored in the table.
    pub entries: u32,
    /// Blank and comment lines skipped.
    pub skipped: u32,
    /// Assignments in the block of deprecated options, stored or not.
    pub deprecated: u32,
    /// Assignments outside that block whose key already had an entry in the table. The last
    /// one wins here. ESP-IDF differs in two cases: it ignores a value that does not fit the
    /// type of the option, and a choice member stays selected after a later `is not set`.
    pub repeated: u32,
    /// Scratch bytes used for unescaped strings.
    pub scratch_used: usize,
}

/// Parses a whole `sdkconfig` text into `table`.
///
/// Quoted strings without escapes borrow `text`; strings with escapes are
/// decoded into `scratch` (consumed front to back). Keys listed in
/// `options.sensitive_keys` are marked sensitive.
///
/// The block that ESP-IDF writes under `# Deprecated options for backward compatibility`
/// repeats values under old names, and an ESP-IDF build does not read it. An assignment in it
/// is stored only if `table` has no entry with that key yet, so it never replaces a value the
/// build uses. [`SdkconfigStats::deprecated`] counts these assignments.
///
/// # Errors
///
/// [`SdkconfigError`] with the 1-based line number. Entries parsed before the
/// error remain in `table`.
pub fn parse_sdkconfig<'a, const N: usize>(
    text: &'a [u8],
    scratch: &'a mut [u8],
    options: &SdkconfigOptions<'_>,
    table: &mut ConfigTable<'a, N>,
) -> Result<SdkconfigStats, SdkconfigError> {
    let mut scratch: &'a mut [u8] = scratch;
    let mut stats = SdkconfigStats::default();
    let mut rest = text;
    let mut line_no: u32 = 0;
    let mut in_deprecated = false;
    // Bounded: every iteration consumes at least one byte of `rest`, and the
    // line count is capped by `options.max_lines`.
    while !rest.is_empty() {
        line_no = line_no.saturating_add(1);
        let err = |kind| SdkconfigError {
            line: line_no,
            kind,
        };
        if line_no > options.max_lines {
            return Err(err(SdkconfigErrorKind::TooManyLines));
        }
        let (line, tail) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (rest.get(..i).unwrap_or(&[]), rest.get(i + 1..).unwrap_or(&[])),
            None => (rest, &[][..]),
        };
        rest = tail;
        stats.lines = line_no;

        let Some(parsed) = parse_sdkconfig_line(line).map_err(err)? else {
            // Saturating: with `max_lines == u32::MAX` the line counter
            // saturates and more than u32::MAX lines could be skipped.
            stats.skipped = stats.skipped.saturating_add(1);
            match strip_like_python(line) {
                DEPRECATED_BEGIN => in_deprecated = true,
                DEPRECATED_END => in_deprecated = false,
                _ => {}
            }
            continue;
        };
        let known = table.get(parsed.key).is_some();
        if in_deprecated {
            stats.deprecated = stats.deprecated.saturating_add(1);
            if known {
                continue;
            }
        } else if known {
            stats.repeated = stats.repeated.saturating_add(1);
        }
        let value = match parsed.value {
            SdkValue::Bool(b) => ConfigValue::Bool(b),
            SdkValue::Int(i) => ConfigValue::Int(i),
            SdkValue::UInt(u) => ConfigValue::UInt(u),
            SdkValue::Raw(r) => ConfigValue::Unquoted(r),
            SdkValue::Quoted(q) if !q.has_escapes() => ConfigValue::Str(q.raw()),
            SdkValue::Quoted(q) => {
                let n = q.unescaped_len();
                let taken = core::mem::take(&mut scratch);
                let Some((dst, remaining)) = taken.split_at_mut_checked(n) else {
                    return Err(err(SdkconfigErrorKind::ScratchExhausted));
                };
                scratch = remaining;
                if q.unescape_into(dst) != Some(n) {
                    return Err(err(SdkconfigErrorKind::ScratchExhausted));
                }
                stats.scratch_used += n;
                ConfigValue::Str(dst)
            }
        };
        let sensitive = options.sensitive_keys.iter().any(|k| *k == parsed.key);
        let entry = ConfigEntry::new(parsed.key, value)
            .map_err(|_| err(SdkconfigErrorKind::InvalidKey))?
            .with_sensitive(sensitive);
        table
            .push(entry)
            .map_err(|_| err(SdkconfigErrorKind::TableFull))?;
        stats.entries += 1;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(l: &[u8]) -> Option<SdkconfigLine<'_>> {
        parse_sdkconfig_line(l).unwrap()
    }

    #[test]
    fn line_forms() {
        assert_eq!(line(b""), None);
        assert_eq!(line(b"   \r\n"), None);
        assert_eq!(line(b"# Espressif IoT Development Framework (ESP-IDF) Configuration"), None);
        let l = line(b"# CONFIG_SECURE_BOOT is not set").unwrap();
        assert_eq!((l.key, l.value), (&b"CONFIG_SECURE_BOOT"[..], SdkValue::Bool(false)));
        assert_eq!(line(b"CONFIG_A=y").map(|l| l.value), Some(SdkValue::Bool(true)));
        assert_eq!(line(b"CONFIG_A=n").map(|l| l.value), Some(SdkValue::Bool(false)));
        assert_eq!(line(b"CONFIG_A=3").map(|l| l.value), Some(SdkValue::Int(3)));
        assert_eq!(line(b"CONFIG_A=-5").map(|l| l.value), Some(SdkValue::Int(-5)));
        assert_eq!(line(b"CONFIG_A=0x1F").map(|l| l.value), Some(SdkValue::UInt(31)));
        assert_eq!(line(b"CONFIG_A=m").map(|l| l.value), Some(SdkValue::Raw(b"m")));
        assert_eq!(line(b"CONFIG_A=").map(|l| l.value), Some(SdkValue::Raw(b"")));
        assert_eq!(
            line(b"CONFIG_A=\"x\"\r\n").map(|l| l.value),
            Some(SdkValue::Quoted(QuotedStr { raw: b"x" }))
        );
    }

    #[test]
    fn integer_boundaries() {
        assert_eq!(
            line(b"K=9223372036854775807").map(|l| l.value),
            Some(SdkValue::Int(i64::MAX))
        );
        assert_eq!(
            line(b"K=9223372036854775808").map(|l| l.value),
            Some(SdkValue::UInt(9_223_372_036_854_775_808))
        );
        assert_eq!(
            line(b"K=-9223372036854775808").map(|l| l.value),
            Some(SdkValue::Int(i64::MIN))
        );
        assert_eq!(
            line(b"K=-9223372036854775809").map(|l| l.value),
            Some(SdkValue::Raw(b"-9223372036854775809"))
        );
        assert_eq!(
            line(b"K=18446744073709551616").map(|l| l.value),
            Some(SdkValue::Raw(b"18446744073709551616"))
        );
        assert_eq!(line(b"K=0xFFFFFFFFFFFFFFFF").map(|l| l.value), Some(SdkValue::UInt(u64::MAX)));
        assert_eq!(line(b"K=0x10000000000000000").map(|l| l.value), Some(SdkValue::Raw(b"0x10000000000000000")));
        assert_eq!(line(b"K=0x").map(|l| l.value), Some(SdkValue::Raw(b"0x")));
        assert_eq!(line(b"K=-").map(|l| l.value), Some(SdkValue::Raw(b"-")));
        // Octal in C.
        assert_eq!(line(b"K=010").map(|l| l.value), Some(SdkValue::Raw(b"010")));
        assert_eq!(line(b"K=-05").map(|l| l.value), Some(SdkValue::Raw(b"-05")));
        assert_eq!(line(b"K=0").map(|l| l.value), Some(SdkValue::Int(0)));
        assert_eq!(line(b"K=0x010").map(|l| l.value), Some(SdkValue::UInt(16)));
    }

    #[test]
    fn quoted_strings() {
        let l = line(br#"K="a\"b\\c""#).unwrap();
        let SdkValue::Quoted(q) = l.value else { panic!("expected quoted") };
        assert!(q.has_escapes());
        let mut buf = [0u8; 8];
        assert_eq!(q.unescape_into(&mut buf), Some(5));
        assert_eq!(&buf[..5], br#"a"b\c"#);
        let mut small = [0u8; 4];
        assert_eq!(q.unescape_into(&mut small), None);
        assert_eq!(parse_sdkconfig_line(br#"K="abc"#), Err(SdkconfigErrorKind::UnterminatedString));
        assert_eq!(parse_sdkconfig_line(br#"K="abc\""#), Err(SdkconfigErrorKind::UnterminatedString));
        assert_eq!(parse_sdkconfig_line(br#"K="a"b"#), Err(SdkconfigErrorKind::TrailingData));
        assert!(std::format!("{q:?}").contains("len="));
    }

    #[test]
    fn line_errors() {
        assert_eq!(parse_sdkconfig_line(b"NOEQUALS"), Err(SdkconfigErrorKind::MissingEquals));
        assert_eq!(parse_sdkconfig_line(b"BAD KEY=1"), Err(SdkconfigErrorKind::InvalidKey));
        assert_eq!(parse_sdkconfig_line(b"=1"), Err(SdkconfigErrorKind::InvalidKey));
        let mut long = b"K=".to_vec();
        long.resize(MAX_SDKCONFIG_LINE_LEN, b'1');
        assert!(parse_sdkconfig_line(&long).is_ok());
        long.push(b'2');
        assert_eq!(parse_sdkconfig_line(&long), Err(SdkconfigErrorKind::LineTooLong));
        // Malformed "not set" comments are just comments.
        assert_eq!(line(b"# bad key is not set"), None);
        assert_eq!(line(b"#CONFIG_A is not set"), None);
        assert_eq!(line(b"# CONFIG_A is not"), None);
    }

    #[test]
    fn lines_that_esp_idf_reads_differently() {
        use SdkconfigErrorKind::{IndentedAssignment, StrayCarriageReturn};
        // ESP-IDF ends a line at every CR and would read the second assignment.
        for text in [
            &b"# note\rCONFIG_A=y"[..],
            b"CONFIG_B=y\rCONFIG_A=y\r\n",
            b"CONFIG_B=\"x\rCONFIG_A=y\"",
            b"\rCONFIG_A=y",
            b"CONFIG_A=y\r\r\n",
        ] {
            assert_eq!(parse_sdkconfig_line(text), Err(StrayCarriageReturn));
        }
        // It ignores indented lines in sdkconfig, but reads them in sdkconfig.defaults.
        assert_eq!(parse_sdkconfig_line(b" CONFIG_A=y"), Err(IndentedAssignment));
        assert_eq!(parse_sdkconfig_line(b"\tCONFIG_A=y"), Err(IndentedAssignment));
        assert_eq!(parse_sdkconfig_line(b"  # CONFIG_A is not set"), Err(IndentedAssignment));
        assert_eq!(line(b"  # CONFIG_A is a note"), None);
        // Trailing white space does not matter.
        assert_eq!(line(b"CONFIG_A=y \t\r\n").map(|l| l.value), Some(SdkValue::Bool(true)));
        // It accepts text after "is not set".
        for text in [&b"# CONFIG_A is not set"[..], b"# CONFIG_A is not set (old board)", b"# CONFIG_A is not setx"] {
            let l = line(text).unwrap();
            assert_eq!((l.key, l.value), (&b"CONFIG_A"[..], SdkValue::Bool(false)));
        }
    }

    #[test]
    fn deprecated_block_never_replaces_a_value() {
        let text = b"\
# CONFIG_A is not set\n\
# Deprecated options for backward compatibility\n\
CONFIG_A=y\n\
CONFIG_OLD=y\n\
CONFIG_C=y\n\
# End of deprecated options\n\
# CONFIG_C is not set\n\
CONFIG_A=3\n";
        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 8> = ConfigTable::new();
        let stats = parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap();
        assert_eq!((stats.lines, stats.entries, stats.skipped, stats.deprecated), (8, 5, 2, 3));
        assert_eq!(stats.repeated, 2);
        let value = |key: &[u8]| table.get(key).map(|e| e.value());
        // The assignment after the block counts, the one inside does not.
        assert_eq!(value(b"CONFIG_A"), Some(ConfigValue::Int(3)));
        assert_eq!(value(b"CONFIG_C"), Some(ConfigValue::Bool(false)));
        // An old name that appears nowhere else stays available to rules.
        assert_eq!(value(b"CONFIG_OLD"), Some(ConfigValue::Bool(true)));

        // Without anything after the block, the value before it stays.
        let end = text.len() - b"# CONFIG_C is not set\nCONFIG_A=3\n".len();
        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 8> = ConfigTable::new();
        parse_sdkconfig(&text[..end], &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap();
        assert_eq!(table.get(b"CONFIG_A").map(|e| e.value()), Some(ConfigValue::Bool(false)));
    }

    #[test]
    fn deprecated_markers_end_with_any_python_white_space() {
        for space in ["\u{b}", "\u{1c}", "\u{1f}", "\u{85}", "\u{a0}", "\u{3000}", " \t\r"] {
            let text = std::format!(
                "# CONFIG_A is not set\n\
                 # Deprecated options for backward compatibility{space}\n\
                 CONFIG_A=y\n\
                 # End of deprecated options{space}\n\
                 CONFIG_B=y\n"
            );
            let mut scratch = [0u8; 0];
            let mut table: ConfigTable<'_, 8> = ConfigTable::new();
            let options = SdkconfigOptions::new(&[]);
            let stats = parse_sdkconfig(text.as_bytes(), &mut scratch, &options, &mut table).unwrap();
            assert_eq!((stats.entries, stats.deprecated), (2, 1));
            assert_eq!(table.get(b"CONFIG_A").map(|e| e.value()), Some(ConfigValue::Bool(false)));
        }
    }

    #[test]
    fn unquoted_text_keeps_its_own_type() {
        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 4> = ConfigTable::new();
        let text = b"CONFIG_P=Xk29fjslwoq8\nCONFIG_E=\nCONFIG_Q=\"y\"\n";
        parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap();
        let value = |key: &[u8]| table.get(key).map(|e| e.value());
        assert_eq!(value(b"CONFIG_P"), Some(ConfigValue::Unquoted(b"Xk29fjslwoq8")));
        assert_eq!(value(b"CONFIG_E"), Some(ConfigValue::Unquoted(b"")));
        assert_eq!(value(b"CONFIG_Q"), Some(ConfigValue::Str(b"y")));
    }

    #[test]
    fn whole_file_with_scratch_and_sensitivity() {
        let text = b"# comment\nCONFIG_A=y\n\nCONFIG_PASS=\"p\\\"w\"\nCONFIG_PLAIN=\"abc\"\n# CONFIG_B is not set";
        let mut scratch = [0u8; 8];
        let mut table: ConfigTable<'_, 8> = ConfigTable::new();
        let sens: &[&[u8]] = &[b"CONFIG_PASS"];
        let stats = parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(sens), &mut table).unwrap();
        assert_eq!(stats.lines, 6);
        assert_eq!(stats.entries, 4);
        assert_eq!(stats.skipped, 2);
        assert_eq!(stats.scratch_used, 3);
        let pass = table.get(b"CONFIG_PASS").unwrap();
        assert!(pass.is_sensitive());
        assert_eq!(pass.value(), ConfigValue::Str(b"p\"w"));
        assert_eq!(table.get(b"CONFIG_PLAIN").map(|e| e.value()), Some(ConfigValue::Str(b"abc")));
        assert_eq!(table.get(b"CONFIG_B").map(|e| e.value()), Some(ConfigValue::Bool(false)));
    }

    #[test]
    fn whole_file_limits() {
        let text = b"K=\"a\\\\b\"\n";
        let mut scratch = [0u8; 2];
        let mut table: ConfigTable<'_, 4> = ConfigTable::new();
        let e = parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap_err();
        assert_eq!(e, SdkconfigError { line: 1, kind: SdkconfigErrorKind::ScratchExhausted });

        let text = b"A=1\nB=2\nC=3\n";
        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 2> = ConfigTable::new();
        let e = parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap_err();
        assert_eq!(e, SdkconfigError { line: 3, kind: SdkconfigErrorKind::TableFull });
        assert_eq!(table.len(), 2);

        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 8> = ConfigTable::new();
        let e = parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(&[]).with_max_lines(2), &mut table)
            .unwrap_err();
        assert_eq!(e.kind, SdkconfigErrorKind::TooManyLines);

        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 8> = ConfigTable::new();
        let e = parse_sdkconfig(b"A=1\nnope\n", &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap_err();
        assert_eq!(e, SdkconfigError { line: 2, kind: SdkconfigErrorKind::MissingEquals });
    }
}
