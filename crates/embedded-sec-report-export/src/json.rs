//! Validated streaming JSON writer (RFC 8259).

use core::fmt::{self, Write};

use crate::scalar::{hex_digit, write_hex};
use crate::{Error, Scalar};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Object,
    Array,
}

/// Streaming, allocation-free JSON writer over any [`core::fmt::Write`] sink.
///
/// The writer tracks nesting (up to `DEPTH` open containers) and rejects calls
/// that would produce invalid JSON with a typed [`Error`] **before** writing
/// anything. Commas and colons are inserted automatically. Output is compact
/// (no whitespace).
///
/// Pass the sink by mutable reference (`JsonWriter::<_, 8>::new(&mut sink)`)
/// so it stays available if [`JsonWriter::finish`] reports an error.
///
/// ```rust
/// use embedded_sec_report_export::{JsonWriter, Scalar, SliceWriter};
///
/// let mut buf = [0u8; 64];
/// let mut sink = SliceWriter::new(&mut buf);
/// let mut j = JsonWriter::<_, 4>::new(&mut sink);
/// j.begin_object()?;
/// j.field("kind", Scalar::Str("scope-check"))?;
/// j.key("ok")?;
/// j.bool(true)?;
/// j.end_object()?;
/// j.finish()?;
/// assert_eq!(sink.as_str(), r#"{"kind":"scope-check","ok":true}"#);
/// # Ok::<(), embedded_sec_report_export::Error>(())
/// ```
pub struct JsonWriter<W, const DEPTH: usize> {
    out: W,
    stack: [Kind; DEPTH],
    depth: usize,
    /// No element has been written yet in the innermost open container.
    first: bool,
    /// Inside an object, a key was written and its value is still missing.
    key_pending: bool,
    /// A complete top-level value has been written.
    top_done: bool,
    /// The sink failed; every further call returns `Error::Write`.
    poisoned: bool,
}

impl<W: Write, const DEPTH: usize> JsonWriter<W, DEPTH> {
    /// Creates a writer with nothing written.
    pub fn new(out: W) -> Self {
        Self {
            out,
            stack: [Kind::Array; DEPTH],
            depth: 0,
            first: true,
            key_pending: false,
            top_done: false,
            poisoned: false,
        }
    }

    /// Number of currently open containers.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// `true` once exactly one complete top-level value has been written and
    /// the sink has not failed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.poisoned && self.top_done && self.depth == 0
    }

    /// Opens an object (`{`).
    ///
    /// # Errors
    ///
    /// [`Error::DepthExceeded`], [`Error::ExpectedKey`],
    /// [`Error::AlreadyComplete`] or [`Error::Write`].
    pub fn begin_object(&mut self) -> Result<(), Error> {
        self.begin(Kind::Object)
    }

    /// Closes the innermost object (`}`).
    ///
    /// # Errors
    ///
    /// [`Error::UnbalancedEnd`] if the innermost container is not an object,
    /// [`Error::KeyWithoutValue`] if a key is pending, or [`Error::Write`].
    pub fn end_object(&mut self) -> Result<(), Error> {
        self.end(Kind::Object)
    }

    /// Opens an array (`[`).
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::begin_object`].
    pub fn begin_array(&mut self) -> Result<(), Error> {
        self.begin(Kind::Array)
    }

    /// Closes the innermost array (`]`).
    ///
    /// # Errors
    ///
    /// [`Error::UnbalancedEnd`] if the innermost container is not an array, or
    /// [`Error::Write`].
    pub fn end_array(&mut self) -> Result<(), Error> {
        self.end(Kind::Array)
    }

    /// Writes an object key (escaped) followed by `:`.
    ///
    /// Duplicate keys are not detected (RFC 8259 §4 only says names
    /// "SHOULD" be unique); callers own their key sets.
    ///
    /// # Errors
    ///
    /// [`Error::KeyOutsideObject`], [`Error::KeyWithoutValue`] or [`Error::Write`].
    pub fn key(&mut self, key: &str) -> Result<(), Error> {
        self.live()?;
        if self.current() != Some(Kind::Object) {
            return Err(Error::KeyOutsideObject);
        }
        if self.key_pending {
            return Err(Error::KeyWithoutValue);
        }
        let comma = !self.first;
        self.io(|o| {
            if comma {
                o.write_char(',')?;
            }
            write_json_string(o, key)?;
            o.write_char(':')
        })?;
        self.first = false;
        self.key_pending = true;
        Ok(())
    }

    /// Writes `null`.
    ///
    /// # Errors
    ///
    /// [`Error::ExpectedKey`], [`Error::AlreadyComplete`] or [`Error::Write`].
    pub fn null(&mut self) -> Result<(), Error> {
        self.scalar_with(|o| o.write_str("null"))
    }

    /// Writes `true` or `false`.
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::null`].
    pub fn bool(&mut self, v: bool) -> Result<(), Error> {
        self.scalar_with(|o| o.write_str(if v { "true" } else { "false" }))
    }

    /// Writes an unsigned integer in decimal.
    ///
    /// Note: many JSON consumers lose precision above 2^53.
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::null`].
    pub fn u64(&mut self, v: u64) -> Result<(), Error> {
        self.scalar_with(|o| write!(o, "{v}"))
    }

    /// Writes a signed integer in decimal.
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::null`].
    pub fn i64(&mut self, v: i64) -> Result<(), Error> {
        self.scalar_with(|o| write!(o, "{v}"))
    }

    /// Writes an escaped JSON string.
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::null`].
    pub fn str(&mut self, s: &str) -> Result<(), Error> {
        self.scalar_with(|o| write_json_string(o, s))
    }

    /// Writes `bytes` as a JSON string of lowercase hexadecimal digits.
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::null`].
    pub fn hex(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.scalar_with(|o| {
            o.write_char('"')?;
            write_hex(o, bytes)?;
            o.write_char('"')
        })
    }

    /// Writes any [`Scalar`].
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::null`].
    pub fn value(&mut self, v: Scalar<'_>) -> Result<(), Error> {
        match v {
            Scalar::Null => self.null(),
            Scalar::Bool(b) => self.bool(b),
            Scalar::U64(n) => self.u64(n),
            Scalar::I64(n) => self.i64(n),
            Scalar::Str(s) => self.str(s),
            Scalar::Bytes(b) => self.hex(b),
        }
    }

    /// Writes `key` and then `value` inside an object.
    ///
    /// # Errors
    ///
    /// As [`JsonWriter::key`] and [`JsonWriter::value`].
    pub fn field(&mut self, key: &str, value: Scalar<'_>) -> Result<(), Error> {
        self.key(key)?;
        self.value(value)
    }

    /// Checks that exactly one complete top-level value was written and
    /// returns the sink.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] if the writer is poisoned, [`Error::Incomplete`] if a
    /// container is open or nothing was written. The sink is dropped in that
    /// case; pass `&mut sink` to keep access to it.
    pub fn finish(self) -> Result<W, Error> {
        if self.poisoned {
            return Err(Error::Write);
        }
        if !self.is_complete() {
            return Err(Error::Incomplete);
        }
        Ok(self.out)
    }

    /// Returns the sink without any completeness check.
    pub fn into_inner(self) -> W {
        self.out
    }

    fn current(&self) -> Option<Kind> {
        let top = self.depth.checked_sub(1)?;
        self.stack.get(top).copied()
    }

    fn live(&self) -> Result<(), Error> {
        if self.poisoned {
            Err(Error::Write)
        } else {
            Ok(())
        }
    }

    /// Runs a sink operation, poisoning the writer on failure.
    fn io<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut W) -> fmt::Result,
    {
        match f(&mut self.out) {
            Ok(()) => Ok(()),
            Err(fmt::Error) => {
                self.poisoned = true;
                Err(Error::Write)
            }
        }
    }

    /// Validates that a value may be written here; returns whether a comma
    /// must precede it. Writes nothing.
    fn prepare_value(&self) -> Result<bool, Error> {
        self.live()?;
        match self.current() {
            None if self.top_done => Err(Error::AlreadyComplete),
            None => Ok(false),
            Some(Kind::Object) if self.key_pending => Ok(false),
            Some(Kind::Object) => Err(Error::ExpectedKey),
            Some(Kind::Array) => Ok(!self.first),
        }
    }

    fn scalar_with<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut W) -> fmt::Result,
    {
        let comma = self.prepare_value()?;
        self.io(|o| {
            if comma {
                o.write_char(',')?;
            }
            f(o)
        })?;
        self.first = false;
        self.key_pending = false;
        if self.depth == 0 {
            self.top_done = true;
        }
        Ok(())
    }

    fn begin(&mut self, kind: Kind) -> Result<(), Error> {
        let comma = self.prepare_value()?;
        if self.depth >= DEPTH {
            return Err(Error::DepthExceeded);
        }
        let open = match kind {
            Kind::Object => '{',
            Kind::Array => '[',
        };
        self.io(|o| {
            if comma {
                o.write_char(',')?;
            }
            o.write_char(open)
        })?;
        match self.stack.get_mut(self.depth) {
            Some(slot) => *slot = kind,
            // Unreachable: depth < DEPTH was checked above.
            None => return Err(Error::DepthExceeded),
        }
        self.depth += 1;
        self.first = true;
        self.key_pending = false;
        Ok(())
    }

    fn end(&mut self, kind: Kind) -> Result<(), Error> {
        self.live()?;
        if self.current() != Some(kind) {
            return Err(Error::UnbalancedEnd);
        }
        if self.key_pending {
            return Err(Error::KeyWithoutValue);
        }
        let close = match kind {
            Kind::Object => '}',
            Kind::Array => ']',
        };
        self.io(|o| o.write_char(close))?;
        self.depth = self.depth.saturating_sub(1);
        self.first = false;
        self.key_pending = false;
        if self.depth == 0 {
            self.top_done = true;
        }
        Ok(())
    }
}

impl<W, const DEPTH: usize> fmt::Debug for JsonWriter<W, DEPTH> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The sink is not printed: it may hold report content.
        f.debug_struct("JsonWriter")
            .field("depth", &self.depth)
            .field("max_depth", &DEPTH)
            .field("key_pending", &self.key_pending)
            .field("top_done", &self.top_done)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

/// Writes `s` as a quoted JSON string with RFC 8259 §7 escaping.
///
/// `"` and `\` are escaped; U+0008, U+0009, U+000A, U+000C and U+000D use the
/// two-character forms `\b \t \n \f \r`; every other code point below U+0020
/// becomes `\u00XX` (lowercase hex). All other characters are copied as UTF-8.
///
/// # Errors
///
/// Propagates the sink's `fmt::Error`.
pub fn write_json_string<W: Write + ?Sized>(out: &mut W, s: &str) -> fmt::Result {
    out.write_char('"')?;
    let mut start = 0;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        let short: Option<&str> = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            b'\t' => Some("\\t"),
            b'\n' => Some("\\n"),
            0x0c => Some("\\f"),
            b'\r' => Some("\\r"),
            0x00..=0x1f => None,
            _ => continue,
        };
        // `i` indexes an ASCII byte, so both bounds are char boundaries.
        out.write_str(s.get(start..i).ok_or(fmt::Error)?)?;
        match short {
            Some(esc) => out.write_str(esc)?,
            None => {
                out.write_str("\\u00")?;
                out.write_char(hex_digit(b >> 4))?;
                out.write_char(hex_digit(b))?;
            }
        }
        start = i + 1;
    }
    out.write_str(s.get(start..).ok_or(fmt::Error)?)?;
    out.write_char('"')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceWriter;
    use std::string::String;

    fn esc(s: &str) -> String {
        let mut out = String::new();
        write_json_string(&mut out, s).unwrap();
        out
    }

    #[test]
    fn escapes_per_rfc8259() {
        assert_eq!(esc(""), "\"\"");
        assert_eq!(esc("plain"), "\"plain\"");
        assert_eq!(esc("a\"b"), "\"a\\\"b\"");
        assert_eq!(esc("a\\b"), "\"a\\\\b\"");
        assert_eq!(esc("\u{8}\u{c}\n\r\t"), "\"\\b\\f\\n\\r\\t\"");
        assert_eq!(esc("\u{0}"), "\"\\u0000\"");
        assert_eq!(esc("\u{1f}"), "\"\\u001f\"");
        assert_eq!(esc("\u{b}"), "\"\\u000b\"");
        // DEL, '/', non-ASCII are not required to be escaped.
        assert_eq!(esc("\u{7f}/é€"), "\"\u{7f}/é€\"");
        // escape at start and end
        assert_eq!(esc("\nx\n"), "\"\\nx\\n\"");
    }

    #[test]
    fn misuse_writes_nothing() {
        let mut s = String::new();
        let mut j = JsonWriter::<_, 2>::new(&mut s);
        assert_eq!(j.key("k"), Err(Error::KeyOutsideObject));
        assert_eq!(j.end_object(), Err(Error::UnbalancedEnd));
        assert_eq!(j.end_array(), Err(Error::UnbalancedEnd));
        j.begin_object().unwrap();
        assert_eq!(j.u64(1), Err(Error::ExpectedKey));
        assert_eq!(j.end_array(), Err(Error::UnbalancedEnd));
        j.key("a").unwrap();
        assert_eq!(j.key("b"), Err(Error::KeyWithoutValue));
        assert_eq!(j.end_object(), Err(Error::KeyWithoutValue));
        j.u64(1).unwrap();
        j.end_object().unwrap();
        assert_eq!(j.null(), Err(Error::AlreadyComplete));
        assert_eq!(j.begin_array(), Err(Error::AlreadyComplete));
        assert!(j.is_complete());
        j.finish().unwrap();
        assert_eq!(s, r#"{"a":1}"#);
    }

    #[test]
    fn depth_limit_is_exact() {
        let mut s = String::new();
        let mut j = JsonWriter::<_, 2>::new(&mut s);
        j.begin_array().unwrap();
        j.begin_array().unwrap();
        assert_eq!(j.begin_array(), Err(Error::DepthExceeded));
        assert_eq!(j.depth(), 2);
        j.end_array().unwrap();
        j.end_array().unwrap();
        j.finish().unwrap();
        assert_eq!(s, "[[]]");
    }

    #[test]
    fn zero_depth_allows_only_scalars() {
        let mut s = String::new();
        let mut j = JsonWriter::<_, 0>::new(&mut s);
        assert_eq!(j.begin_object(), Err(Error::DepthExceeded));
        j.i64(-3).unwrap();
        j.finish().unwrap();
        assert_eq!(s, "-3");
    }

    #[test]
    fn sink_failure_poisons() {
        let mut buf = [0u8; 4];
        let mut sink = SliceWriter::new(&mut buf);
        let mut j = JsonWriter::<_, 4>::new(&mut sink);
        j.begin_array().unwrap();
        assert_eq!(j.str("long string"), Err(Error::Write));
        assert_eq!(j.u64(1), Err(Error::Write));
        assert_eq!(j.end_array(), Err(Error::Write));
        assert_eq!(j.finish().err(), Some(Error::Write));
    }

    #[test]
    fn finish_requires_a_value() {
        let mut s = String::new();
        let j = JsonWriter::<_, 1>::new(&mut s);
        assert!(!j.is_complete());
        assert_eq!(j.finish().err(), Some(Error::Incomplete));
        let mut s2 = String::new();
        let mut j2 = JsonWriter::<_, 1>::new(&mut s2);
        j2.begin_object().unwrap();
        assert_eq!(j2.finish().err(), Some(Error::Incomplete));
    }

    #[test]
    fn debug_does_not_print_content() {
        let mut s = String::new();
        let mut j = JsonWriter::<_, 1>::new(&mut s);
        j.str("secret-ssid").unwrap();
        let d = std::format!("{j:?}");
        assert!(!d.contains("secret"));
    }
}
