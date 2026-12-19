//! JSON Lines export (RFC 8259 objects, one per line) with sensitivity-based
//! redaction. Allocation-free; writes through [`core::fmt::Write`].
//!
//! Line format:
//! `{"v":1,"seq":N,"ts":N,"kind":N[,"kind_name":".."],"outcome":"..",
//! ["actor":".."],["subject":".."],"fields":{..}[,"chain":"<64 hex>"]}`
//!
//! Values whose sensitivity is above [`ExportPolicy::max_sensitivity`] are
//! written as the string [`REDACTED`]. Integers are written as JSON numbers;
//! consumers using IEEE-754 doubles lose precision above 2^53.

use core::fmt::{self, Write};

use crate::{FieldValue, Ident, Record, Sensitivity};

/// Placeholder written instead of a redacted value.
pub const REDACTED: &str = "[redacted]";

/// Export-time redaction policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExportPolicy {
    /// Highest sensitivity exported verbatim; anything above is redacted.
    pub max_sensitivity: Sensitivity,
}

impl ExportPolicy {
    /// Export only `Public` values.
    pub const PUBLIC_ONLY: Self = Self {
        max_sensitivity: Sensitivity::Public,
    };
    /// Export `Public` and `Internal` values (default).
    pub const INTERNAL: Self = Self {
        max_sensitivity: Sensitivity::Internal,
    };
    /// Export everything, including `Sensitive` values. Use only for
    /// protected, authorized destinations.
    pub const INCLUDE_SENSITIVE: Self = Self {
        max_sensitivity: Sensitivity::Sensitive,
    };

    /// `true` if a value of `sensitivity` is exported verbatim.
    #[must_use]
    pub fn allows(&self, sensitivity: Sensitivity) -> bool {
        sensitivity <= self.max_sensitivity
    }
}

impl Default for ExportPolicy {
    fn default() -> Self {
        Self::INTERNAL
    }
}

const HEX: [u8; 16] = *b"0123456789abcdef";

fn hex_digit(nibble: u8) -> char {
    char::from(HEX.get(usize::from(nibble & 0x0F)).copied().unwrap_or(b'0'))
}

/// Writes `s` as a quoted JSON string, escaping per RFC 8259 section 7:
/// `"` and `\`, short escapes `\b \f \n \r \t`, other U+0000..=U+001F as
/// `\u00XX` (lowercase hex). Everything else is written unchanged.
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_json_string<W: Write>(w: &mut W, s: &str) -> fmt::Result {
    w.write_char('"')?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if !(b == b'"' || b == b'\\' || b < 0x20) {
            continue;
        }
        // ASCII byte positions are always char boundaries.
        w.write_str(s.get(start..i).ok_or(fmt::Error)?)?;
        match b {
            b'"' => w.write_str("\\\"")?,
            b'\\' => w.write_str("\\\\")?,
            0x08 => w.write_str("\\b")?,
            0x0C => w.write_str("\\f")?,
            b'\n' => w.write_str("\\n")?,
            b'\r' => w.write_str("\\r")?,
            b'\t' => w.write_str("\\t")?,
            _ => {
                w.write_str("\\u00")?;
                w.write_char(hex_digit(b >> 4))?;
                w.write_char(hex_digit(b))?;
            }
        }
        start = i.saturating_add(1);
    }
    w.write_str(s.get(start..).ok_or(fmt::Error)?)?;
    w.write_char('"')
}

fn write_ident<W: Write>(w: &mut W, key: &str, ident: &Ident, policy: &ExportPolicy) -> fmt::Result {
    w.write_str(",\"")?;
    w.write_str(key)?;
    w.write_str("\":")?;
    if policy.allows(ident.sensitivity()) {
        write_json_string(w, ident.as_str())
    } else {
        write_json_string(w, REDACTED)
    }
}

/// Writes one record as a JSON object (no trailing newline).
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_record<W: Write>(w: &mut W, record: &Record, policy: &ExportPolicy) -> fmt::Result {
    write!(
        w,
        "{{\"v\":{},\"seq\":{},\"ts\":{},\"kind\":{}",
        crate::binary::FORMAT_VERSION,
        record.seq(),
        record.timestamp(),
        record.kind().code()
    )?;
    if let Some(name) = record.kind().name() {
        w.write_str(",\"kind_name\":")?;
        write_json_string(w, name)?;
    }
    w.write_str(",\"outcome\":")?;
    write_json_string(w, record.outcome().as_str())?;
    if let Some(a) = record.actor() {
        write_ident(w, "actor", a, policy)?;
    }
    if let Some(s) = record.subject() {
        write_ident(w, "subject", s, policy)?;
    }
    w.write_str(",\"fields\":{")?;
    for (i, f) in record.fields().iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        write_json_string(w, f.key().as_str())?;
        w.write_char(':')?;
        if !policy.allows(f.sensitivity()) {
            write_json_string(w, REDACTED)?;
            continue;
        }
        match f.value() {
            FieldValue::U64(v) => write!(w, "{v}")?,
            FieldValue::I64(v) => write!(w, "{v}")?,
            FieldValue::Bool(v) => w.write_str(if *v { "true" } else { "false" })?,
            FieldValue::Text(t) => write_json_string(w, t.as_str())?,
        }
    }
    w.write_char('}')?;
    if let Some(h) = record.chain_hash() {
        w.write_str(",\"chain\":\"")?;
        for &b in h {
            w.write_char(hex_digit(b >> 4))?;
            w.write_char(hex_digit(b))?;
        }
        w.write_char('"')?;
    }
    w.write_char('}')
}

/// Writes records as JSON Lines (each object followed by `\n`).
///
/// Returns the number of lines written.
///
/// # Errors
///
/// Propagates writer errors; earlier lines remain in the writer.
pub fn write_json_lines<'r, W, I>(w: &mut W, records: I, policy: &ExportPolicy) -> Result<usize, fmt::Error>
where
    W: Write,
    I: IntoIterator<Item = &'r Record>,
{
    let mut n = 0usize;
    for r in records {
        write_record(w, r, policy)?;
        w.write_char('\n')?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// A [`Write`] sink over a caller-provided byte buffer. Each `write_str` is
/// all-or-nothing, so the content is always valid UTF-8.
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceWriter<'a> {
    /// Wraps an output buffer.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Bytes written so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Text written so far.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Number of bytes written.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing has been written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventKind, Field, Outcome};
    use std::string::String;

    fn esc(s: &str) -> String {
        let mut o = String::new();
        write_json_string(&mut o, s).unwrap();
        o
    }

    #[test]
    fn escaping_vectors() {
        assert_eq!(esc("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(esc("\u{0}\u{1f}\u{8}\u{c}\n\r\t"), r#""\u0000\u001f\b\f\n\r\t""#);
        assert_eq!(esc("ü\u{7f}"), "\"ü\u{7f}\"");
    }

    fn sample() -> Record {
        let mut r = Record::new(1000, EventKind::SCOPE_CHECK, Outcome::Denied)
            .with_actor(Ident::new("operator-1", Sensitivity::Internal).unwrap())
            .with_subject(Ident::new("02:00:00:00:00:01", Sensitivity::Sensitive).unwrap())
            .with_field(Field::new("bytes", FieldValue::U64(128), Sensitivity::Public).unwrap())
            .unwrap()
            .with_field(Field::new("delta", FieldValue::I64(-5), Sensitivity::Public).unwrap())
            .unwrap()
            .with_field(Field::new("ok", FieldValue::Bool(false), Sensitivity::Public).unwrap())
            .unwrap()
            .with_field(
                Field::new("ssid", FieldValue::text("lab\"net\n").unwrap(), Sensitivity::Sensitive)
                    .unwrap(),
            )
            .unwrap();
        r.set_seq(42);
        r
    }

    #[test]
    fn record_json_default_policy() {
        let mut o = String::new();
        write_record(&mut o, &sample(), &ExportPolicy::default()).unwrap();
        assert_eq!(
            o,
            "{\"v\":1,\"seq\":42,\"ts\":1000,\"kind\":4,\"kind_name\":\"scope_check\",\
             \"outcome\":\"denied\",\"actor\":\"operator-1\",\"subject\":\"[redacted]\",\
             \"fields\":{\"bytes\":128,\"delta\":-5,\"ok\":false,\"ssid\":\"[redacted]\"}}"
        );
        let v: serde_json::Value = serde_json::from_str(&o).unwrap();
        assert_eq!(v["fields"]["delta"], -5);
    }

    #[test]
    fn record_json_policies() {
        let mut o = String::new();
        write_record(&mut o, &sample(), &ExportPolicy::PUBLIC_ONLY).unwrap();
        assert!(o.contains("\"actor\":\"[redacted]\""));
        assert!(!o.contains("operator-1"));

        let mut o = String::new();
        write_record(&mut o, &sample(), &ExportPolicy::INCLUDE_SENSITIVE).unwrap();
        let v: serde_json::Value = serde_json::from_str(&o).unwrap();
        assert_eq!(v["subject"], "02:00:00:00:00:01");
        assert_eq!(v["fields"]["ssid"], "lab\"net\n");
    }

    #[test]
    fn unknown_kind_has_no_name_and_chain_is_hex() {
        let mut r = Record::new(0, EventKind(0x8001), Outcome::Info);
        r.set_chain_hash(Some([0xAB; 32]));
        let mut o = String::new();
        write_record(&mut o, &r, &ExportPolicy::default()).unwrap();
        assert!(!o.contains("kind_name"));
        let v: serde_json::Value = serde_json::from_str(&o).unwrap();
        assert_eq!(v["kind"], 0x8001);
        assert_eq!(v["chain"].as_str().unwrap(), "ab".repeat(32));
        assert_eq!(v["fields"].as_object().unwrap().len(), 0);
    }

    #[test]
    fn json_lines_counts_and_newlines() {
        let a = sample();
        let b = Record::new(1, EventKind::SHUTDOWN, Outcome::Success);
        let mut o = String::new();
        assert_eq!(write_json_lines(&mut o, [&a, &b], &ExportPolicy::default()), Ok(2));
        assert_eq!(o.matches('\n').count(), 2);
        for line in o.lines() {
            let _: serde_json::Value = serde_json::from_str(line).unwrap();
        }
    }

    #[test]
    fn slice_writer_overflow() {
        let mut buf = [0u8; 8];
        let mut w = SliceWriter::new(&mut buf);
        assert!(w.is_empty());
        assert_eq!(
            write_record(&mut w, &sample(), &ExportPolicy::default()),
            Err(fmt::Error)
        );
        assert!(w.len() <= 8);
        assert!(core::str::from_utf8(w.as_bytes()).is_ok());
    }
}
