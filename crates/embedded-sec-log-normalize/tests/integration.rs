//! Integration tests through the public API only. Authored, not executed.

use embedded_sec_log_normalize::{
    days_from_civil, detect_format, normalize, parse_esp_idf, parse_logfmt, parse_rfc3164,
    parse_rfc3339, parse_rfc5424, write_json_line, ExportPolicy, Facility, LogFormat, Limits,
    NormalizedRecord, ParseError, RecordTime, Severity, REDACTED,
};

const L: Limits = Limits::DEFAULT;

fn export(rec: &NormalizedRecord<'_>, keys: &[&[u8]]) -> String {
    let mut out = String::new();
    write_json_line(rec, &ExportPolicy::new(keys), &mut out).expect("String never fails");
    out
}

#[test]
fn rfc5424_example_1_end_to_end() {
    // RFC 5424 §6.5 example 1 with the BOM as raw bytes.
    let line = b"<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \xEF\xBB\xBF'su root' failed for lonvick on /dev/pts/8\n";
    let r = parse_rfc5424(line, &L).unwrap();
    assert_eq!(r.facility, Facility::new(4).unwrap());
    assert!(r.has_bom);
    let rec = NormalizedRecord::from(r);
    assert_eq!(rec.severity, Some(Severity::Critical));
    let json = export(&rec, &[]);
    assert!(json.starts_with("{\"format\":\"rfc5424\",\"severity\":\"crit\",\"facility\":4,"));
    assert!(json.contains("\"unix_seconds\":1065910455"));
    assert!(json.contains("\"message\":\"'su root' failed for lonvick on /dev/pts/8\""));
    assert!(json.ends_with("\"fields\":[]}\n"));
}

#[test]
fn rfc5424_example_2_offset_conversion() {
    let rec = normalize(
        b"<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time to make the do-nuts.",
        &L,
    )
    .unwrap();
    assert_eq!(rec.facility.map(Facility::name), Some("local4"));
    assert_eq!(rec.severity, Some(Severity::Notice));
    assert_eq!(rec.time.and_then(|t| t.unix_seconds()), Some(1_061_727_255));
}

#[test]
fn hinnant_algorithm_matches_parse() {
    let dt = parse_rfc3339(b"2024-02-29T00:00:00Z").unwrap();
    // 2024-02-29: days_from_civil value times 86400 equals unix seconds at midnight UTC.
    assert_eq!(dt.unix_seconds(), days_from_civil(2024, 2, 29) * 86_400);
    // Consecutive days differ by exactly one across the leap day.
    assert_eq!(days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 29), 1);
    assert_eq!(days_from_civil(2023, 3, 1) - days_from_civil(2023, 2, 28), 1);
}

#[test]
fn every_format_normalizes() {
    let cases: &[(&[u8], LogFormat)] = &[
        (b"<13>1 - - - - - - hi", LogFormat::Rfc5424),
        (b"<13>Oct 11 22:14:15 h p: hi", LogFormat::Rfc3164),
        (b"\x1b[0;33mW (10) net: retry\x1b[0m", LogFormat::EspIdf),
        (b"level=debug msg=hi", LogFormat::Logfmt),
    ];
    for (line, format) in cases {
        let rec = normalize(line, &L).unwrap();
        assert_eq!(rec.format, *format);
        let json = export(&rec, &[]);
        assert!(json.ends_with("}\n"));
        assert_eq!(json.matches('\n').count(), 1, "exactly one line: {json}");
    }
}

#[test]
fn redaction_is_case_insensitive_and_covers_sd_and_logfmt() {
    let keys: &[&[u8]] = &[b"password", b"Token"];
    let rec = normalize(b"user=alice PASSWORD=hunter2 token=\"abc def\"", &L).unwrap();
    let json = export(&rec, keys);
    assert!(!json.contains("hunter2"));
    assert!(!json.contains("abc def"));
    assert_eq!(json.matches(REDACTED).count(), 2);
    assert!(json.contains("\"value\":\"alice\""));

    let rec = normalize(br#"<13>1 - - - - - [x@1 token="t0k3n"] m"#, &L).unwrap();
    let json = export(&rec, keys);
    assert!(!json.contains("t0k3n"));
}

#[test]
fn log_forging_newlines_are_escaped() {
    // An attacker-controlled value with an embedded escaped newline must not
    // produce a second JSON line.
    let rec = normalize(br#"msg="ok\nlevel=emerg forged""#, &L).unwrap();
    let json = export(&rec, &[]);
    assert_eq!(json.matches('\n').count(), 1);
    assert!(json.contains("ok\\nlevel=emerg forged"));
}

#[test]
fn esp_idf_uptime_and_tag() {
    let r = parse_esp_idf(b"I (1234) wifi: connected", &L).unwrap();
    assert_eq!(r.tag, Some(&b"wifi"[..]));
    assert_eq!(
        r.timestamp,
        Some(RecordTime::Uptime {
            text: b"1234",
            millis: 1234
        })
    );
}

#[test]
fn rfc3164_heuristic_never_fails_on_text() {
    let r = parse_rfc3164(b"kernel: oops", &L).unwrap();
    assert_eq!(r.tag, Some(&b"kernel"[..]));
    assert_eq!(r.message.raw(), b"oops");
}

#[test]
fn limits_are_enforced() {
    let tight = Limits::new(16, 1, 1, 1);
    assert_eq!(parse_logfmt(b"a=1 b=2", &tight).err(), Some(ParseError::TooManyPairs));
    assert_eq!(
        parse_rfc5424(b"<13>1 - - - - - -  long message", &tight).err(),
        Some(ParseError::LineTooLong)
    );
    // Exactly at the line limit is accepted.
    assert!(parse_logfmt(b"aaaaaaaaaaaaaa=1", &tight).is_ok());
    assert_eq!(parse_logfmt(b"aaaaaaaaaaaaaaa=1", &tight).err(), Some(ParseError::LineTooLong));
}

#[test]
fn debug_output_never_contains_values() {
    let rec = normalize(b"password=hunter2 msg=topsecret", &L).unwrap();
    let shown = format!("{rec:?}");
    assert!(!shown.contains("hunter2"));
    assert!(!shown.contains("topsecret"));
}

#[test]
fn rfc5424_unsupported_version_is_rejected_unless_allowed() {
    // RFC 5424 §6.2.2 defines only VERSION 1. The line still has the RFC 5424
    // shape, so `normalize` reports the version error instead of falling back.
    let line = b"<34>2 - host app - - - hi";
    assert_eq!(detect_format(line), Some(LogFormat::Rfc5424));
    assert_eq!(parse_rfc5424(line, &L).err(), Some(ParseError::UnsupportedVersion));
    assert_eq!(normalize(line, &L).err(), Some(ParseError::UnsupportedVersion));

    let allow = Limits::DEFAULT.with_unknown_rfc5424_version(true);
    let r = parse_rfc5424(line, &allow).unwrap();
    assert_eq!(r.version, 2);
    let rec = normalize(line, &allow).unwrap();
    assert_eq!(rec.format, LogFormat::Rfc5424);
    assert_eq!(rec.source.host, Some(&b"host"[..]));
}

#[test]
fn rfc5424_unescaped_bracket_lenient_by_default_strict_on_request() {
    let line = br#"<13>1 - - - - - [meta@32473 path="a]b"] ok"#;
    let r = parse_rfc5424(line, &L).unwrap();
    assert!(r.structured_data.has_unescaped_bracket());
    let rec = normalize(line, &L).unwrap();
    assert_eq!(rec.field_count(), 1);
    let json = export(&rec, &[]);
    assert!(json.contains("\"a]b\""), "{json}");

    let strict = Limits::DEFAULT.with_strict_sd_param_escapes(true);
    assert_eq!(
        parse_rfc5424(line, &strict).err(),
        Some(ParseError::InvalidStructuredData)
    );
    assert_eq!(normalize(line, &strict).err(), Some(ParseError::InvalidStructuredData));

    let escaped = br#"<13>1 - - - - - [meta@32473 path="a\]b"] ok"#;
    let r = parse_rfc5424(escaped, &strict).unwrap();
    assert!(!r.structured_data.has_unescaped_bracket());
}
