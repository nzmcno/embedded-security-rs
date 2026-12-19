//! Property tests: parsers and export never panic on arbitrary input.
//! Authored, not executed.

use embedded_sec_log_normalize::{
    normalize, parse_esp_idf, parse_logfmt, parse_rfc3164, parse_rfc3339, parse_rfc5424,
    write_json_line, ExportPolicy, Limits,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let l = Limits::DEFAULT;
        if let Ok(r) = parse_rfc5424(&data, &l) {
            let counted: usize = r.structured_data.elements().map(|e| e.params().count()).sum();
            prop_assert_eq!(counted, usize::from(r.structured_data.param_count()));
        }
        let strict = l
            .with_strict_sd_param_escapes(true)
            .with_unknown_rfc5424_version(true);
        if let Ok(r) = parse_rfc5424(&data, &strict) {
            prop_assert!(!r.structured_data.has_unescaped_bracket());
        }
        let _ = parse_rfc3164(&data, &l);
        let _ = parse_esp_idf(&data, &l);
        if let Ok(line) = parse_logfmt(&data, &l) {
            prop_assert_eq!(line.pairs().count(), usize::from(line.pair_count()));
        }
        let _ = parse_rfc3339(&data);
    }

    #[test]
    fn export_is_single_line_without_raw_controls(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(rec) = normalize(&data, &Limits::DEFAULT) {
            let mut out = String::new();
            let keys: &[&[u8]] = &[b"password"];
            write_json_line(&rec, &ExportPolicy::new(keys), &mut out).unwrap();
            prop_assert!(out.ends_with('\n'));
            prop_assert_eq!(out.matches('\n').count(), 1);
            prop_assert!(!out.chars().any(|c| c.is_control() && c != '\n'));
        }
    }

    #[test]
    fn logfmt_generated_lines_parse(
        pairs in proptest::collection::vec(("[a-z]{1,8}", "[a-zA-Z0-9 ]{0,12}"), 1..10)
    ) {
        let mut line = String::new();
        for (k, v) in &pairs {
            if !line.is_empty() { line.push(' '); }
            line.push_str(k);
            line.push_str("=\"");
            line.push_str(v);
            line.push('"');
        }
        let parsed = parse_logfmt(line.as_bytes(), &Limits::DEFAULT).unwrap();
        prop_assert_eq!(usize::from(parsed.pair_count()), pairs.len());
        for (pair, (k, v)) in parsed.pairs().zip(pairs.iter()) {
            prop_assert_eq!(pair.key, k.as_bytes());
            prop_assert_eq!(pair.value.map(|t| t.raw()), Some(v.as_bytes()));
        }
    }

    #[test]
    fn rfc3339_round_trip_unix_seconds(
        year in 1970u16..=9999, month in 1u8..=12, day in 1u8..=28,
        hour in 0u8..=23, minute in 0u8..=59, second in 0u8..=59,
    ) {
        let text = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
        let dt = parse_rfc3339(text.as_bytes()).unwrap();
        let expected = embedded_sec_log_normalize::days_from_civil(i32::from(year), month, day) * 86_400
            + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
        prop_assert_eq!(dt.unix_seconds(), expected);
    }
}
