//! JSON Lines export with control-character escaping and key redaction.
//!
//! One record → one JSON object (RFC 8259) followed by `\n`. Member order:
//! `format`, `severity`, `facility`, `time`, `unix_seconds` | `uptime_ms`,
//! `host`, `app`, `procid`, `msgid`, `message`, `fields`, `fields_dropped`,
//! `truncated`. Absent values are omitted.

use core::fmt::{self, Write};

use crate::record::NormalizedRecord;
use crate::time::RecordTime;

/// Replacement written instead of a redacted value.
pub const REDACTED: &str = "[REDACTED]";

/// Export policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExportPolicy<'p> {
    /// Field keys whose values are replaced by [`REDACTED`]
    /// (ASCII case-insensitive comparison).
    pub redact_keys: &'p [&'p [u8]],
    /// Maximum number of fields written; the rest are counted in
    /// `fields_dropped`.
    pub max_fields: usize,
    /// Maximum decoded bytes written per string value; longer values are cut
    /// and `"truncated":true` is added.
    pub max_text_bytes: usize,
    /// Write `host`, `app`, `procid` and `msgid` (identifiers) if `true`.
    pub include_source: bool,
}

impl<'p> ExportPolicy<'p> {
    /// Policy with the given redaction keys, 32 fields, 1024 bytes per value
    /// and source members included.
    #[must_use]
    pub const fn new(redact_keys: &'p [&'p [u8]]) -> Self {
        Self {
            redact_keys,
            max_fields: 32,
            max_text_bytes: 1024,
            include_source: true,
        }
    }

    /// Sets [`ExportPolicy::max_fields`].
    #[must_use]
    pub const fn with_max_fields(self, max_fields: usize) -> Self {
        Self { max_fields, ..self }
    }

    /// Sets [`ExportPolicy::max_text_bytes`].
    #[must_use]
    pub const fn with_max_text_bytes(self, max_text_bytes: usize) -> Self {
        Self {
            max_text_bytes,
            ..self
        }
    }

    /// Sets [`ExportPolicy::include_source`].
    #[must_use]
    pub const fn with_source(self, include_source: bool) -> Self {
        Self {
            include_source,
            ..self
        }
    }

    /// `true` if `key` matches a redaction key (ASCII case-insensitive).
    #[must_use]
    pub fn is_redacted(&self, key: &[u8]) -> bool {
        self.redact_keys.iter().any(|k| k.eq_ignore_ascii_case(key))
    }
}

/// Counters describing one export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ExportStats {
    /// Fields written.
    pub fields_written: usize,
    /// Fields omitted because of [`ExportPolicy::max_fields`].
    pub fields_dropped: usize,
    /// Field values (and logfmt messages) replaced by [`REDACTED`].
    pub values_redacted: usize,
    /// `true` if at least one string was cut at [`ExportPolicy::max_text_bytes`].
    pub truncated: bool,
}

/// Writes `record` as one JSON object followed by `\n`.
///
/// Escaping (RFC 8259 §7): `"` and `\` are backslash-escaped; `\n`, `\r`,
/// `\t` use short escapes; every other control character (C0, DEL, C1) and
/// U+2028/U+2029 is written as `\uXXXX`. Invalid UTF-8 sequences are written
/// as `\ufffd`. No raw control character (including ESC) can be emitted, so
/// the output is safe to show on a terminal; valid non-ASCII UTF-8 is kept.
///
/// # Errors
///
/// Propagates `core::fmt::Error` from `out`; output may then be partial.
pub fn write_json_line<W: Write + ?Sized>(
    record: &NormalizedRecord<'_>,
    policy: &ExportPolicy<'_>,
    out: &mut W,
) -> Result<ExportStats, fmt::Error> {
    let mut stats = ExportStats::default();
    let max = policy.max_text_bytes;

    out.write_str("{\"format\":\"")?;
    out.write_str(record.format.as_str())?;
    out.write_char('"')?;
    if let Some(severity) = record.severity {
        out.write_str(",\"severity\":\"")?;
        out.write_str(severity.as_str())?;
        out.write_char('"')?;
    }
    if let Some(facility) = record.facility {
        write!(out, ",\"facility\":{}", facility.code())?;
    }
    if let Some(time) = record.time {
        out.write_str(",\"time\":")?;
        write_json_bytes(out, time.text().iter().copied(), max, &mut stats.truncated)?;
        match time {
            RecordTime::Absolute { datetime, .. } => {
                write!(out, ",\"unix_seconds\":{}", datetime.unix_seconds())?;
            }
            RecordTime::Uptime { millis, .. } => write!(out, ",\"uptime_ms\":{millis}")?,
            RecordTime::Unparsed { .. } => {}
        }
    }
    if policy.include_source {
        let source = record.source;
        for (name, value) in [
            ("host", source.host),
            ("app", source.app),
            ("procid", source.proc_id),
            ("msgid", source.msg_id),
        ] {
            if let Some(value) = value {
                write!(out, ",\"{name}\":")?;
                write_json_bytes(out, value.iter().copied(), max, &mut stats.truncated)?;
            }
        }
    }
    if let Some(message) = record.message {
        out.write_str(",\"message\":")?;
        if record.message_key().is_some_and(|k| policy.is_redacted(k)) {
            write_redacted(out)?;
            stats.values_redacted += 1;
        } else {
            write_json_bytes(out, message.bytes(), max, &mut stats.truncated)?;
        }
    }

    out.write_str(",\"fields\":[")?;
    // Bounded by the record's validated field count (<= Limits).
    for field in record.fields() {
        if stats.fields_written >= policy.max_fields {
            stats.fields_dropped += 1;
            continue;
        }
        if stats.fields_written > 0 {
            out.write_char(',')?;
        }
        out.write_char('{')?;
        if let Some(group) = field.group {
            out.write_str("\"group\":")?;
            write_json_bytes(out, group.iter().copied(), max, &mut stats.truncated)?;
            out.write_char(',')?;
        }
        out.write_str("\"key\":")?;
        write_json_bytes(out, field.key.iter().copied(), max, &mut stats.truncated)?;
        if let Some(value) = field.value {
            out.write_str(",\"value\":")?;
            if policy.is_redacted(field.key) {
                write_redacted(out)?;
                stats.values_redacted += 1;
            } else {
                write_json_bytes(out, value.bytes(), max, &mut stats.truncated)?;
            }
        }
        out.write_char('}')?;
        stats.fields_written += 1;
    }
    out.write_char(']')?;
    if stats.fields_dropped > 0 {
        write!(out, ",\"fields_dropped\":{}", stats.fields_dropped)?;
    }
    if stats.truncated {
        out.write_str(",\"truncated\":true")?;
    }
    out.write_str("}\n")?;
    Ok(stats)
}

fn write_redacted<W: Write + ?Sized>(out: &mut W) -> fmt::Result {
    out.write_char('"')?;
    out.write_str(REDACTED)?;
    out.write_char('"')
}

/// Writes a JSON string from a byte stream, at most `max` input bytes.
fn write_json_bytes<W: Write + ?Sized, I: Iterator<Item = u8>>(
    out: &mut W,
    bytes: I,
    max: usize,
    truncated: &mut bool,
) -> fmt::Result {
    out.write_char('"')?;
    let mut decoder = Utf8Escaper::new();
    let mut written = 0usize;
    for b in bytes {
        if written >= max {
            *truncated = true;
            break;
        }
        written += 1;
        decoder.push(out, b)?;
    }
    decoder.finish(out)?;
    out.write_char('"')
}

fn write_escaped_char<W: Write + ?Sized>(out: &mut W, ch: char) -> fmt::Result {
    match ch {
        '"' => out.write_str("\\\""),
        '\\' => out.write_str("\\\\"),
        '\n' => out.write_str("\\n"),
        '\r' => out.write_str("\\r"),
        '\t' => out.write_str("\\t"),
        c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
            write!(out, "\\u{:04x}", u32::from(c))
        }
        c => out.write_char(c),
    }
}

/// Incremental UTF-8 validator that writes JSON-escaped characters and
/// replaces invalid sequences with `\ufffd`. Holds at most 4 pending bytes.
struct Utf8Escaper {
    buf: [u8; 4],
    len: usize,
    need: usize,
}

impl Utf8Escaper {
    const fn new() -> Self {
        Self {
            buf: [0; 4],
            len: 0,
            need: 0,
        }
    }

    fn push<W: Write + ?Sized>(&mut self, out: &mut W, b: u8) -> fmt::Result {
        if self.len > 0 {
            if (0x80..=0xBF).contains(&b) {
                if let Some(slot) = self.buf.get_mut(self.len) {
                    *slot = b;
                }
                self.len += 1;
                if self.len >= self.need {
                    return self.emit_pending(out);
                }
                return Ok(());
            }
            // Not a continuation byte: the pending sequence is invalid.
            self.len = 0;
            self.need = 0;
            out.write_str("\\ufffd")?;
        }
        match b {
            0x00..=0x7F => write_escaped_char(out, char::from(b)),
            0xC2..=0xDF => self.start(b, 2),
            0xE0..=0xEF => self.start(b, 3),
            0xF0..=0xF4 => self.start(b, 4),
            // Continuation byte without lead, C0/C1 overlong leads, > U+10FFFF.
            _ => out.write_str("\\ufffd"),
        }
    }

    fn start(&mut self, b: u8, need: usize) -> fmt::Result {
        self.buf = [b, 0, 0, 0];
        self.len = 1;
        self.need = need;
        Ok(())
    }

    fn emit_pending<W: Write + ?Sized>(&mut self, out: &mut W) -> fmt::Result {
        let len = self.len;
        self.len = 0;
        self.need = 0;
        let bytes = self.buf.get(..len).unwrap_or(&[]);
        match core::str::from_utf8(bytes) {
            Ok(s) => {
                for ch in s.chars() {
                    write_escaped_char(out, ch)?;
                }
                Ok(())
            }
            // Overlong 3/4-byte forms, surrogates, > U+10FFFF.
            Err(_) => out.write_str("\\ufffd"),
        }
    }

    fn finish<W: Write + ?Sized>(&mut self, out: &mut W) -> fmt::Result {
        if self.len > 0 {
            self.len = 0;
            self.need = 0;
            out.write_str("\\ufffd")
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{normalize, Limits};
    use std::string::String;

    fn json_of(bytes: &[u8]) -> String {
        let mut s = String::new();
        let mut t = false;
        write_json_bytes(&mut s, bytes.iter().copied(), usize::MAX, &mut t).unwrap();
        s
    }

    #[test]
    fn escapes_controls_and_quotes() {
        assert_eq!(json_of(b"a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(json_of(b"l1\nl2\r\t"), "\"l1\\nl2\\r\\t\"");
        assert_eq!(json_of(b"\x1b[31m"), "\"\\u001b[31m\"");
        assert_eq!(json_of(b"\x00\x7f"), "\"\\u0000\\u007f\"");
        // U+0085 (C1 control, UTF-8 C2 85) is escaped.
        assert_eq!(json_of(b"\xc2\x85"), "\"\\u0085\"");
        // U+2028 LINE SEPARATOR (E2 80 A8) is escaped.
        assert_eq!(json_of(b"\xe2\x80\xa8"), "\"\\u2028\"");
    }

    #[test]
    fn valid_utf8_passes_through() {
        // "é" = C3 A9, "€" = E2 82 AC, U+1F600 = F0 9F 98 80.
        assert_eq!(json_of("é€\u{1F600}".as_bytes()), "\"é€\u{1F600}\"");
    }

    #[test]
    fn invalid_utf8_is_replaced() {
        assert_eq!(json_of(b"\xff"), "\"\\ufffd\"");
        assert_eq!(json_of(b"\x80"), "\"\\ufffd\"");
        assert_eq!(json_of(b"\xc0\xaf"), "\"\\ufffd\\ufffd\"");
        // Truncated sequence at end.
        assert_eq!(json_of(b"a\xe2\x82"), "\"a\\ufffd\"");
        // Lead byte interrupted by ASCII: replacement then the ASCII byte.
        assert_eq!(json_of(b"\xe2A"), "\"\\ufffdA\"");
        // Surrogate U+D800 encoded as ED A0 80 is invalid UTF-8.
        assert_eq!(json_of(b"\xed\xa0\x80"), "\"\\ufffd\"");
        // Overlong E0 80 80.
        assert_eq!(json_of(b"\xe0\x80\x80"), "\"\\ufffd\"");
    }

    #[test]
    fn truncation_flag() {
        let mut s = String::new();
        let mut t = false;
        write_json_bytes(&mut s, b"abcdef".iter().copied(), 3, &mut t).unwrap();
        assert_eq!(s, "\"abc\"");
        assert!(t);
        let mut s = String::new();
        let mut t = false;
        write_json_bytes(&mut s, b"abc".iter().copied(), 3, &mut t).unwrap();
        assert!(!t);
    }

    #[test]
    fn rfc5424_export_with_redaction() {
        let rec = normalize(
            br#"<34>1 2003-10-11T22:14:15.003Z host.example.com app - ID1 [auth@32473 user="u1" password="p\"w"] login"#,
            &Limits::DEFAULT,
        )
        .unwrap();
        let keys: &[&[u8]] = &[b"PASSWORD"];
        let mut out = String::new();
        let stats = write_json_line(&rec, &ExportPolicy::new(keys), &mut out).unwrap();
        assert_eq!(stats.fields_written, 2);
        assert_eq!(stats.values_redacted, 1);
        assert!(!out.contains("p\\\"w"));
        assert_eq!(
            out,
            "{\"format\":\"rfc5424\",\"severity\":\"crit\",\"facility\":4,\
             \"time\":\"2003-10-11T22:14:15.003Z\",\"unix_seconds\":1065910455,\
             \"host\":\"host.example.com\",\"app\":\"app\",\"msgid\":\"ID1\",\
             \"message\":\"login\",\"fields\":[\
             {\"group\":\"auth@32473\",\"key\":\"user\",\"value\":\"u1\"},\
             {\"group\":\"auth@32473\",\"key\":\"password\",\"value\":\"[REDACTED]\"}]}\n"
        );
    }

    #[test]
    fn logfmt_message_redacted_when_its_key_is_listed() {
        let rec = normalize(b"msg=secret level=info", &Limits::DEFAULT).unwrap();
        let keys: &[&[u8]] = &[b"msg"];
        let mut out = String::new();
        let stats = write_json_line(&rec, &ExportPolicy::new(keys), &mut out).unwrap();
        assert!(!out.contains("secret"));
        assert_eq!(stats.values_redacted, 2); // message + field
    }

    #[test]
    fn max_fields_and_source_toggle() {
        let rec = normalize(b"a=1 b=2 c=3 host=h1", &Limits::DEFAULT).unwrap();
        let mut out = String::new();
        let policy = ExportPolicy::new(&[]).with_max_fields(1).with_source(false);
        let stats = write_json_line(&rec, &policy, &mut out).unwrap();
        assert_eq!(stats.fields_written, 1);
        assert_eq!(stats.fields_dropped, 3);
        assert!(out.contains("\"fields_dropped\":3"));
        assert!(!out.contains("\"host\""));
        assert!(out.ends_with("}\n"));
    }

    #[test]
    fn esp_uptime_and_escape_injection() {
        let rec = normalize(b"W (42) net: bad\x1b[2Jpeer", &Limits::DEFAULT).unwrap();
        let mut out = String::new();
        write_json_line(&rec, &ExportPolicy::new(&[]), &mut out).unwrap();
        assert!(out.contains("\"uptime_ms\":42"));
        assert!(out.contains("bad\\u001b[2Jpeer"));
        assert!(!out.contains('\u{1b}'));
    }

    #[test]
    fn writer_errors_propagate() {
        struct Full;
        impl Write for Full {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        let rec = normalize(b"a=1", &Limits::DEFAULT).unwrap();
        assert_eq!(write_json_line(&rec, &ExportPolicy::new(&[]), &mut Full), Err(fmt::Error));
    }
}
