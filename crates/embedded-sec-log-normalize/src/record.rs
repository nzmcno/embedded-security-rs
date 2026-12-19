//! Format-independent normalized view.

use core::fmt;

use crate::cursor::strip_line_ending;
use crate::esp_idf::looks_like_esp_idf;
use crate::limits::prepare_line;
use crate::logfmt::LogfmtPairs;
use crate::rfc3164::is_bsd_timestamp;
use crate::rfc5424::{SdElements, SdParams, StructuredData};
use crate::text::Text;
use crate::time::{parse_rfc3339, RecordTime};
use crate::{
    parse_esp_idf, parse_logfmt, parse_rfc3164, parse_rfc5424, EspIdfRecord, Facility, Limits,
    LogfmtLine, ParseError, Rfc3164Record, Rfc5424Record, Severity,
};

/// Source format of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LogFormat {
    /// RFC 5424 syslog.
    Rfc5424,
    /// RFC 3164 BSD syslog (heuristic parse).
    Rfc3164,
    /// ESP-IDF console log.
    EspIdf,
    /// logfmt `key=value`.
    Logfmt,
}

impl LogFormat {
    /// Stable lowercase name used in exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rfc5424 => "rfc5424",
            Self::Rfc3164 => "rfc3164",
            Self::EspIdf => "esp-idf",
            Self::Logfmt => "logfmt",
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who emitted the record. All members are optional and borrowed.
///
/// Hostnames and process ids can be identifiers; exporters may omit them with
/// [`crate::ExportPolicy::include_source`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Source<'a> {
    /// Host name or address.
    pub host: Option<&'a [u8]>,
    /// Application / tag / program name.
    pub app: Option<&'a [u8]>,
    /// Process id.
    pub proc_id: Option<&'a [u8]>,
    /// Message type id (RFC 5424 MSGID).
    pub msg_id: Option<&'a [u8]>,
}

/// One structured field of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Field<'a> {
    /// RFC 5424 SD-ID the parameter belongs to; `None` for logfmt.
    pub group: Option<&'a [u8]>,
    /// Field key (SD PARAM-NAME or logfmt key).
    pub key: &'a [u8],
    /// Value; `None` for a logfmt flag without `=`.
    pub value: Option<Text<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldSource<'a> {
    None,
    Sd(StructuredData<'a>),
    Logfmt(LogfmtLine<'a>),
}

/// Normalized, format-independent view of one log line.
///
/// Obtain one with [`normalize`] or `From` any of the per-format records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NormalizedRecord<'a> {
    /// Source format.
    pub format: LogFormat,
    /// Severity on the common scale, if known.
    pub severity: Option<Severity>,
    /// Syslog facility, if known.
    pub facility: Option<Facility>,
    /// Time information, if present.
    pub time: Option<RecordTime<'a>>,
    /// Emitter information.
    pub source: Source<'a>,
    /// Free-text message, if present.
    pub message: Option<Text<'a>>,
    message_key: Option<&'a [u8]>,
    fields: FieldSource<'a>,
}

impl<'a> NormalizedRecord<'a> {
    /// Structured fields (RFC 5424 SD-PARAMs or logfmt pairs) in order.
    #[must_use]
    pub fn fields(&self) -> Fields<'a> {
        let inner = match self.fields {
            FieldSource::None => FieldsInner::Empty,
            FieldSource::Sd(sd) => FieldsInner::Sd {
                elements: sd.elements(),
                current: None,
            },
            FieldSource::Logfmt(line) => FieldsInner::Logfmt(line.pairs()),
        };
        Fields { inner }
    }

    /// Number of structured fields.
    #[must_use]
    pub fn field_count(&self) -> usize {
        match self.fields {
            FieldSource::None => 0,
            FieldSource::Sd(sd) => usize::from(sd.param_count()),
            FieldSource::Logfmt(line) => usize::from(line.pair_count()),
        }
    }

    /// For logfmt records: the key the message was taken from (`msg` or
    /// `message`). Exporters redact the message if this key is redacted.
    #[must_use]
    pub const fn message_key(&self) -> Option<&'a [u8]> {
        self.message_key
    }
}

/// Iterator over the [`Field`]s of a [`NormalizedRecord`].
#[derive(Clone)]
pub struct Fields<'a> {
    inner: FieldsInner<'a>,
}

#[derive(Clone)]
enum FieldsInner<'a> {
    Empty,
    Sd {
        elements: SdElements<'a>,
        current: Option<(&'a [u8], SdParams<'a>)>,
    },
    Logfmt(LogfmtPairs<'a>),
}

impl<'a> Iterator for Fields<'a> {
    type Item = Field<'a>;

    fn next(&mut self) -> Option<Field<'a>> {
        match &mut self.inner {
            FieldsInner::Empty => None,
            FieldsInner::Logfmt(pairs) => pairs.next().map(|p| Field {
                group: None,
                key: p.key,
                value: p.value,
            }),
            FieldsInner::Sd { elements, current } => {
                // Each iteration either returns a parameter or consumes one
                // element, so the loop is bounded by the element count.
                loop {
                    if let Some((id, params)) = current {
                        if let Some(p) = params.next() {
                            return Some(Field {
                                group: Some(*id),
                                key: p.name,
                                value: Some(p.value),
                            });
                        }
                    }
                    let element = elements.next()?;
                    *current = Some((element.id(), element.params()));
                }
            }
        }
    }
}

impl fmt::Debug for Fields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fields").finish_non_exhaustive()
    }
}

impl<'a> From<Rfc5424Record<'a>> for NormalizedRecord<'a> {
    fn from(r: Rfc5424Record<'a>) -> Self {
        Self {
            format: LogFormat::Rfc5424,
            severity: Some(r.severity),
            facility: Some(r.facility),
            time: r.timestamp.map(|t| RecordTime::Absolute {
                text: t.text,
                datetime: t.datetime,
            }),
            source: Source {
                host: r.hostname,
                app: r.app_name,
                proc_id: r.proc_id,
                msg_id: r.msg_id,
            },
            message: r.message,
            message_key: None,
            fields: if r.structured_data.is_nil() {
                FieldSource::None
            } else {
                FieldSource::Sd(r.structured_data)
            },
        }
    }
}

impl<'a> From<Rfc3164Record<'a>> for NormalizedRecord<'a> {
    fn from(r: Rfc3164Record<'a>) -> Self {
        Self {
            format: LogFormat::Rfc3164,
            severity: r.severity,
            facility: r.facility,
            time: r.timestamp.map(|text| RecordTime::Unparsed { text }),
            source: Source {
                host: r.hostname,
                app: r.tag,
                proc_id: r.proc_id,
                msg_id: None,
            },
            message: Some(r.message),
            message_key: None,
            fields: FieldSource::None,
        }
    }
}

impl<'a> From<EspIdfRecord<'a>> for NormalizedRecord<'a> {
    fn from(r: EspIdfRecord<'a>) -> Self {
        Self {
            format: LogFormat::EspIdf,
            severity: Some(r.severity),
            facility: None,
            time: r.timestamp,
            source: Source {
                host: None,
                app: r.tag,
                proc_id: None,
                msg_id: None,
            },
            message: Some(r.message),
            message_key: None,
            fields: FieldSource::None,
        }
    }
}

/// Severity from a logfmt level value (decoded, at most 16 bytes).
fn severity_from_text(value: &Text<'_>) -> Option<Severity> {
    let mut buf = [0u8; 16];
    let name = value.copy_to(&mut buf)?;
    Severity::from_name(name)
}

/// Raw bytes of a value that has no escapes (usable as a plain identifier).
fn plain_value<'a>(value: Option<Text<'a>>) -> Option<&'a [u8]> {
    let v = value?;
    if v.has_escapes() {
        None
    } else {
        Some(v.raw())
    }
}

impl<'a> From<LogfmtLine<'a>> for NormalizedRecord<'a> {
    /// Maps well-known keys (first occurrence wins, keys compared exactly):
    /// `level` / `lvl` / `severity` → severity; `ts` / `time` / `timestamp` →
    /// time (RFC 3339 if parseable, otherwise unparsed text); `msg` /
    /// `message` → message; `host` / `hostname` → source host; `app` /
    /// `service` → source app. All pairs remain available via `fields()`.
    fn from(line: LogfmtLine<'a>) -> Self {
        let mut rec = Self {
            format: LogFormat::Logfmt,
            severity: None,
            facility: None,
            time: None,
            source: Source::default(),
            message: None,
            message_key: None,
            fields: FieldSource::Logfmt(line),
        };
        for pair in line.pairs() {
            match pair.key {
                b"level" | b"lvl" | b"severity" if rec.severity.is_none() => {
                    rec.severity = pair.value.as_ref().and_then(severity_from_text);
                }
                b"ts" | b"time" | b"timestamp" if rec.time.is_none() => {
                    if let Some(v) = pair.value {
                        let text = v.raw();
                        rec.time = Some(match parse_rfc3339(text) {
                            Ok(datetime) => RecordTime::Absolute { text, datetime },
                            Err(_) => RecordTime::Unparsed { text },
                        });
                    }
                }
                b"msg" | b"message" if rec.message.is_none() => {
                    if let Some(v) = pair.value {
                        rec.message = Some(v);
                        rec.message_key = Some(pair.key);
                    }
                }
                b"host" | b"hostname" if rec.source.host.is_none() => {
                    rec.source.host = plain_value(pair.value);
                }
                b"app" | b"service" if rec.source.app.is_none() => {
                    rec.source.app = plain_value(pair.value);
                }
                _ => {}
            }
        }
        rec
    }
}

/// `<` + 1..=3 digits + `>` + non-zero digit: the RFC 5424 PRI/VERSION shape.
fn looks_like_rfc5424(line: &[u8]) -> bool {
    if line.first() != Some(&b'<') {
        return false;
    }
    let digits = line
        .iter()
        .skip(1)
        .take(4)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if !(1..=3).contains(&digits) {
        return false;
    }
    line.get(digits + 1) == Some(&b'>') && matches!(line.get(digits + 2), Some(b'1'..=b'9'))
}

/// Guesses the format of a line from its shape without full parsing.
///
/// Order: RFC 5424 PRI+VERSION shape; any other `<` prefix → RFC 3164;
/// ESP-IDF level-letter shape; RFC 3164 timestamp prefix; a `=` anywhere →
/// logfmt. Returns `None` otherwise.
#[must_use]
pub fn detect_format(line: &[u8]) -> Option<LogFormat> {
    let line = strip_line_ending(line);
    if looks_like_rfc5424(line) {
        Some(LogFormat::Rfc5424)
    } else if line.first() == Some(&b'<') {
        Some(LogFormat::Rfc3164)
    } else if looks_like_esp_idf(line) {
        Some(LogFormat::EspIdf)
    } else if line.get(..15).is_some_and(is_bsd_timestamp) {
        Some(LogFormat::Rfc3164)
    } else if line.contains(&b'=') {
        Some(LogFormat::Logfmt)
    } else {
        None
    }
}

/// Detects the format and parses the line into a [`NormalizedRecord`].
///
/// If the ESP-IDF shape matches but the strict ESP-IDF parse fails, logfmt is
/// tried when the line contains `=`.
///
/// # Errors
///
/// The underlying parser's error, or [`ParseError::UnrecognizedFormat`].
pub fn normalize<'a>(line: &'a [u8], limits: &Limits) -> Result<NormalizedRecord<'a>, ParseError> {
    let trimmed = prepare_line(line, limits)?;
    match detect_format(trimmed) {
        Some(LogFormat::Rfc5424) => parse_rfc5424(line, limits).map(Into::into),
        Some(LogFormat::Rfc3164) => parse_rfc3164(line, limits).map(Into::into),
        Some(LogFormat::EspIdf) => match parse_esp_idf(line, limits) {
            Ok(r) => Ok(r.into()),
            Err(e) => {
                if trimmed.contains(&b'=') {
                    parse_logfmt(line, limits).map(Into::into)
                } else {
                    Err(e)
                }
            }
        },
        Some(LogFormat::Logfmt) => parse_logfmt(line, limits).map(Into::into),
        None => Err(ParseError::UnrecognizedFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const L: Limits = Limits::DEFAULT;

    #[test]
    fn detects_formats() {
        assert_eq!(detect_format(b"<34>1 - - - - - -"), Some(LogFormat::Rfc5424));
        assert_eq!(detect_format(b"<34>Oct 11 22:14:15 h t: m"), Some(LogFormat::Rfc3164));
        assert_eq!(detect_format(b"Oct 11 22:14:15 h t: m"), Some(LogFormat::Rfc3164));
        assert_eq!(detect_format(b"I (1) wifi: up"), Some(LogFormat::EspIdf));
        assert_eq!(detect_format(b"a=1 b=2"), Some(LogFormat::Logfmt));
        assert_eq!(detect_format(b"plain words"), None);
        assert_eq!(detect_format(b""), None);
    }

    #[test]
    fn rfc5424_fields_flatten_elements() {
        let rec = normalize(
            br#"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"][examplePriority@32473 class="high"]"#,
            &L,
        )
        .unwrap();
        assert_eq!(rec.format, LogFormat::Rfc5424);
        assert_eq!(rec.field_count(), 4);
        let fields: Vec<Field<'_>> = rec.fields().collect();
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].group, Some(&b"exampleSDID@32473"[..]));
        assert_eq!(fields[0].key, b"iut");
        assert_eq!(fields[3].group, Some(&b"examplePriority@32473"[..]));
        assert_eq!(fields[3].key, b"class");
        assert_eq!(rec.time.and_then(|t| t.unix_seconds()), Some(1_065_910_455));
        assert_eq!(rec.source.app, Some(&b"evntslog"[..]));
    }

    #[test]
    fn logfmt_well_known_keys() {
        let rec = normalize(
            b"level=WARN ts=2024-02-29T12:00:00Z msg=\"disk low\" host=node-1 app=sensor password=x",
            &L,
        )
        .unwrap();
        assert_eq!(rec.format, LogFormat::Logfmt);
        assert_eq!(rec.severity, Some(Severity::Warning));
        assert!(matches!(rec.time, Some(RecordTime::Absolute { .. })));
        assert_eq!(rec.message.map(|m| m.raw()), Some(&b"disk low"[..]));
        assert_eq!(rec.message_key(), Some(&b"msg"[..]));
        assert_eq!(rec.source.host, Some(&b"node-1"[..]));
        assert_eq!(rec.source.app, Some(&b"sensor"[..]));
        assert_eq!(rec.field_count(), 6);
        assert_eq!(rec.fields().count(), 6);
    }

    #[test]
    fn logfmt_unknown_level_and_bad_time() {
        let rec = normalize(b"level=loud ts=yesterday", &L).unwrap();
        assert_eq!(rec.severity, None);
        assert_eq!(rec.time, Some(RecordTime::Unparsed { text: b"yesterday" }));
    }

    #[test]
    fn esp_shape_falls_back_to_logfmt() {
        // Looks like ESP-IDF ("I " + ':' present) but is a logfmt line.
        let rec = normalize(b"I a=\"x:y\"", &L).unwrap();
        assert_eq!(rec.format, LogFormat::Logfmt);
    }

    #[test]
    fn esp_and_3164_conversion() {
        let rec = normalize(b"E (99) ota: verify failed", &L).unwrap();
        assert_eq!(rec.format, LogFormat::EspIdf);
        assert_eq!(rec.severity, Some(Severity::Error));
        assert_eq!(rec.source.app, Some(&b"ota"[..]));
        assert_eq!(rec.fields().count(), 0);

        let rec = normalize(b"<13>Oct 11 22:14:15 host1 prog[7]: hi", &L).unwrap();
        assert_eq!(rec.format, LogFormat::Rfc3164);
        assert_eq!(rec.source.proc_id, Some(&b"7"[..]));
        assert_eq!(rec.time.map(|t| t.text()), Some(&b"Oct 11 22:14:15"[..]));
    }

    #[test]
    fn unrecognized_and_limits() {
        assert_eq!(normalize(b"plain words", &L).err(), Some(ParseError::UnrecognizedFormat));
        assert_eq!(normalize(b"\n", &L).err(), Some(ParseError::Empty));
        // A strict RFC 5424 shape with a broken body reports the 5424 error.
        assert_eq!(
            normalize(b"<34>1 2003-13-01T00:00:00Z - - - - -", &L).err(),
            Some(ParseError::InvalidTimestamp)
        );
    }
}
