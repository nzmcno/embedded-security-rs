//! Streaming, allocation-free JSON export (RFC 8259) with redaction applied.
//!
//! Everything is written through [`core::fmt::Write`]; nothing is buffered
//! beyond what the writer itself does. A write error leaves partial output in
//! the writer.

use core::fmt::{self, Write};

use crate::{EvidenceRef, Finding, FindingSet, Locator, RedactionMode, RedactionPolicy, Subject};

/// Schema identifier written into finding-set documents.
pub const SCHEMA: &str = "embedded-sec-audit-findings/0.1";

const HEX: [u8; 16] = *b"0123456789abcdef";

fn hex_digit(nibble: u8) -> char {
    char::from(HEX.get(usize::from(nibble & 0x0F)).copied().unwrap_or(b'0'))
}

/// Writes the body of a JSON string (no surrounding quotes) for `s`.
///
/// RFC 8259 section 7: `"` and `\` are escaped, U+0000..=U+001F use `\b`,
/// `\f`, `\n`, `\r`, `\t` where defined and `\u00XX` (lowercase hex)
/// otherwise. All other characters, including U+007F and non-ASCII, are
/// written unchanged (valid because the input is a `&str`).
fn escape_body<W: Write>(w: &mut W, s: &str) -> fmt::Result {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if !(b == b'"' || b == b'\\' || b < 0x20) {
            continue;
        }
        // `i` indexes an ASCII byte, which is always a char boundary.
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
    w.write_str(s.get(start..).ok_or(fmt::Error)?)
}

/// Writes `s` as a quoted, escaped JSON string.
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_json_string<W: Write>(w: &mut W, s: &str) -> fmt::Result {
    w.write_char('"')?;
    escape_body(w, s)?;
    w.write_char('"')
}

/// A [`Write`] adapter that JSON-escapes everything written through it.
///
/// Useful for streaming `Display` values into a JSON string body; the caller
/// writes the surrounding quotes.
pub struct JsonEscaper<'w, W: Write> {
    inner: &'w mut W,
}

impl<'w, W: Write> JsonEscaper<'w, W> {
    /// Wraps a writer.
    pub fn new(inner: &'w mut W) -> Self {
        Self { inner }
    }
}

impl<W: Write> Write for JsonEscaper<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        escape_body(self.inner, s)
    }
}

fn write_hex32<W: Write>(w: &mut W, bytes: &[u8; 32]) -> fmt::Result {
    for &b in bytes {
        w.write_char(hex_digit(b >> 4))?;
        w.write_char(hex_digit(b))?;
    }
    Ok(())
}

/// Writes a subject object with the redaction policy applied:
/// `{"kind":..,"sensitivity":..,"redaction":..[,"value":..]}`.
/// `value` is absent when the effective mode is `Omitted`.
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_subject<W: Write>(w: &mut W, subject: &Subject, policy: &RedactionPolicy) -> fmt::Result {
    let redacted = subject.redacted(policy);
    w.write_str("{\"kind\":\"")?;
    w.write_str(subject.kind().as_str())?;
    w.write_str("\",\"sensitivity\":\"")?;
    w.write_str(subject.sensitivity().as_str())?;
    w.write_str("\",\"redaction\":\"")?;
    w.write_str(redacted.mode().as_str())?;
    w.write_char('"')?;
    if redacted.mode() != RedactionMode::Omitted {
        w.write_str(",\"value\":\"")?;
        let mut esc = JsonEscaper::new(w);
        write!(esc, "{redacted}")?;
        w.write_char('"')?;
    }
    w.write_char('}')
}

/// Writes an evidence reference object:
/// `{"artifact":N,"offset":N,"length":N[,"digest":"hex"]}` or
/// `{"artifact":N,"record":N[,"digest":"hex"]}`.
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_evidence<W: Write>(w: &mut W, evidence: &EvidenceRef) -> fmt::Result {
    write!(w, "{{\"artifact\":{}", evidence.artifact())?;
    match evidence.locator() {
        Locator::ByteRange { offset, length } => {
            write!(w, ",\"offset\":{offset},\"length\":{length}")?;
        }
        Locator::Record { index } => write!(w, ",\"record\":{index}")?,
    }
    if let Some(d) = evidence.digest() {
        w.write_str(",\"digest\":\"")?;
        write_hex32(w, d)?;
        w.write_char('"')?;
    }
    w.write_char('}')
}

/// Writes one finding as a JSON object with redaction applied.
///
/// Keys: `code, severity, confidence, category, title, summary,
/// [subject], evidence`.
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_finding<W: Write>(w: &mut W, finding: &Finding, policy: &RedactionPolicy) -> fmt::Result {
    w.write_str("{\"code\":")?;
    write_json_string(w, finding.code().as_str())?;
    w.write_str(",\"severity\":\"")?;
    w.write_str(finding.severity().as_str())?;
    w.write_str("\",\"confidence\":\"")?;
    w.write_str(finding.confidence().as_str())?;
    w.write_str("\",\"category\":\"")?;
    w.write_str(finding.category().as_str())?;
    w.write_str("\",\"title\":")?;
    write_json_string(w, finding.title())?;
    w.write_str(",\"summary\":")?;
    write_json_string(w, finding.summary())?;
    if let Some(subject) = finding.subject() {
        w.write_str(",\"subject\":")?;
        write_subject(w, subject, policy)?;
    }
    w.write_str(",\"evidence\":[")?;
    for (i, e) in finding.evidence().iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        write_evidence(w, e)?;
    }
    w.write_str("]}")
}

/// Writes a finding-set document:
/// `{"schema":..,"total":N,"max_severity":..|null,"counts":{..},"rejected":N,
/// "evidence_dropped":N,"findings":[..]}`. Findings are written in the set's
/// current order; call [`FindingSet::sort`] first for report order.
///
/// # Errors
///
/// Propagates writer errors.
pub fn write_finding_set<W: Write, const N: usize>(
    w: &mut W,
    set: &FindingSet<N>,
    policy: &RedactionPolicy,
) -> fmt::Result {
    let counts = set.counts();
    w.write_str("{\"schema\":")?;
    write_json_string(w, SCHEMA)?;
    write!(w, ",\"total\":{},\"max_severity\":", set.len())?;
    match set.max_severity() {
        Some(s) => {
            w.write_char('"')?;
            w.write_str(s.as_str())?;
            w.write_char('"')?;
        }
        None => w.write_str("null")?,
    }
    write!(
        w,
        ",\"counts\":{{\"info\":{},\"low\":{},\"medium\":{},\"high\":{},\"critical\":{}}}",
        counts.info, counts.low, counts.medium, counts.high, counts.critical
    )?;
    write!(
        w,
        ",\"rejected\":{},\"evidence_dropped\":{},\"findings\":[",
        set.rejected(),
        set.evidence_dropped()
    )?;
    for (i, f) in set.iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        write_finding(w, f, policy)?;
    }
    w.write_str("]}")
}

/// A [`Write`] sink over a caller-provided byte buffer.
///
/// Each `write_str` is all-or-nothing: if the remaining space is too small
/// the call fails with [`fmt::Error`] and nothing is written, so the content
/// is always valid UTF-8.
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
    use crate::{Category, Confidence, FindingCode, Sensitivity, Severity, SubjectKind};
    use std::string::String;

    fn esc(s: &str) -> String {
        let mut out = String::new();
        write_json_string(&mut out, s).unwrap();
        out
    }

    #[test]
    fn escaping_vectors() {
        assert_eq!(esc(""), r#""""#);
        assert_eq!(esc("plain"), r#""plain""#);
        assert_eq!(esc("a\"b"), r#""a\"b""#);
        assert_eq!(esc("a\\b"), r#""a\\b""#);
        assert_eq!(esc("\n\r\t"), r#""\n\r\t""#);
        assert_eq!(esc("\u{8}\u{c}"), r#""\b\f""#);
        assert_eq!(esc("\u{0}"), r#""\u0000""#);
        assert_eq!(esc("\u{1}"), r#""\u0001""#);
        assert_eq!(esc("\u{1f}"), r#""\u001f""#);
        assert_eq!(esc("\u{b}"), r#""\u000b""#);
        // U+007F is not required to be escaped by RFC 8259.
        assert_eq!(esc("\u{7f}"), "\"\u{7f}\"");
        // Non-ASCII passes through unchanged.
        assert_eq!(esc("é€😀"), "\"é€😀\"");
        // '/' is not escaped.
        assert_eq!(esc("a/b"), r#""a/b""#);
        // Escapes at start, middle and end.
        assert_eq!(esc("\"x\""), r#""\"x\"""#);
        assert_eq!(esc("é\u{0}é"), "\"é\\u0000é\"");
    }

    #[test]
    fn escaper_adapter_streams() {
        let mut out = String::new();
        {
            let mut e = JsonEscaper::new(&mut out);
            e.write_str("a\"").unwrap();
            e.write_str("\u{2}b").unwrap();
        }
        assert_eq!(out, r#"a\"\u0002b"#);
    }

    #[test]
    fn slice_writer_bounds() {
        let mut buf = [0u8; 4];
        let mut w = SliceWriter::new(&mut buf);
        assert!(w.is_empty());
        w.write_str("ab").unwrap();
        w.write_str("cd").unwrap();
        assert_eq!(w.write_str("e"), Err(fmt::Error));
        assert_eq!(w.as_str(), "abcd");
        assert_eq!(w.len(), 4);

        let mut small = [0u8; 3];
        let mut w = SliceWriter::new(&mut small);
        w.write_str("a").unwrap();
        // "é" is two bytes and exactly fills the remaining space.
        w.write_str("é").unwrap();
        assert_eq!(w.write_str("é"), Err(fmt::Error));
        assert_eq!(w.as_str(), "aé");

        let mut empty: [u8; 0] = [];
        let mut w = SliceWriter::new(&mut empty);
        assert!(w.write_str("").is_ok());
        assert_eq!(w.write_str("x"), Err(fmt::Error));
    }

    #[test]
    fn evidence_json() {
        let mut out = String::new();
        write_evidence(&mut out, &EvidenceRef::byte_range(3, 16, 4).unwrap()).unwrap();
        assert_eq!(out, r#"{"artifact":3,"offset":16,"length":4}"#);

        let mut out = String::new();
        let mut digest = [0u8; 32];
        digest[0] = 0xAB;
        digest[31] = 0x01;
        write_evidence(&mut out, &EvidenceRef::record(1, 9).with_digest(digest)).unwrap();
        let expected = std::format!(
            "{{\"artifact\":1,\"record\":9,\"digest\":\"ab{}01\"}}",
            "00".repeat(30)
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn subject_json_modes() {
        let s = Subject::new(SubjectKind::Ssid, "lab\"net", Sensitivity::Personal).unwrap();
        let mut out = String::new();
        write_subject(&mut out, &s, &RedactionPolicy::STRICT).unwrap();
        assert_eq!(
            out,
            r#"{"kind":"ssid","sensitivity":"personal","redaction":"omitted"}"#
        );

        let full = RedactionPolicy {
            personal: RedactionMode::Full,
            ..RedactionPolicy::STRICT
        };
        let mut out = String::new();
        write_subject(&mut out, &s, &full).unwrap();
        assert_eq!(
            out,
            r#"{"kind":"ssid","sensitivity":"personal","redaction":"full","value":"lab\"net"}"#
        );

        // 7 chars, keep = min(8, 3) = 3 -> "lab" then 4 masked chars.
        let mut out = String::new();
        write_subject(&mut out, &s, &RedactionPolicy::PRIVACY_DEFAULT).unwrap();
        assert_eq!(
            out,
            r#"{"kind":"ssid","sensitivity":"personal","redaction":"masked","value":"lab****"}"#
        );
    }

    #[test]
    fn finding_json_is_valid_and_redacted() {
        let f = Finding::new(
            FindingCode::new("WIFI-SEC-001").unwrap(),
            Severity::High,
            "Open network",
        )
        .with_confidence(Confidence::High)
        .with_category(Category::Configuration)
        .with_summary("No encryption advertised\n")
        .with_subject(
            Subject::new(SubjectKind::Bssid, "02:00:00:00:00:01", Sensitivity::Personal).unwrap(),
        )
        .with_evidence(EvidenceRef::record(1, 5))
        .unwrap();
        let mut out = String::new();
        write_finding(&mut out, &f, &RedactionPolicy::PRIVACY_DEFAULT).unwrap();
        assert!(!out.contains("02:00:00:00:00:01"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["code"], "WIFI-SEC-001");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["confidence"], "high");
        assert_eq!(v["category"], "configuration");
        assert_eq!(v["summary"], "No encryption advertised\n");
        assert_eq!(v["subject"]["value"], "02:00:00:**:**:**");
        assert_eq!(v["evidence"][0]["record"], 5);
    }

    #[test]
    fn finding_set_json() {
        let mut set: FindingSet<4> = FindingSet::new();
        let mut out = String::new();
        write_finding_set(&mut out, &set, &RedactionPolicy::STRICT).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema"], SCHEMA);
        assert_eq!(v["total"], 0);
        assert!(v["max_severity"].is_null());
        assert_eq!(v["findings"].as_array().unwrap().len(), 0);

        set.insert(Finding::new(FindingCode::new("A").unwrap(), Severity::Low, "a"))
            .unwrap();
        set.insert(Finding::new(FindingCode::new("B").unwrap(), Severity::Critical, "b"))
            .unwrap();
        set.sort();
        let mut out = String::new();
        write_finding_set(&mut out, &set, &RedactionPolicy::STRICT).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["total"], 2);
        assert_eq!(v["max_severity"], "critical");
        assert_eq!(v["counts"]["critical"], 1);
        assert_eq!(v["counts"]["low"], 1);
        assert_eq!(v["findings"][0]["code"], "B");
    }

    #[test]
    fn slice_writer_too_small_reports_error() {
        let f = Finding::new(FindingCode::new("A").unwrap(), Severity::Low, "a");
        let mut buf = [0u8; 16];
        let mut w = SliceWriter::new(&mut buf);
        assert_eq!(
            write_finding(&mut w, &f, &RedactionPolicy::STRICT),
            Err(fmt::Error)
        );
        assert!(core::str::from_utf8(w.as_bytes()).is_ok());
    }
}
