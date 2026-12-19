#![no_main]

use core::fmt::{self, Write};

use embedded_sec_log_normalize::{
    normalize, parse_esp_idf, parse_logfmt, parse_rfc3164, parse_rfc3339, parse_rfc5424,
    write_json_line, ExportPolicy, Limits,
};
use libfuzzer_sys::fuzz_target;

/// Counts bytes and checks that no raw control character is ever written.
struct CheckingSink {
    len: usize,
}

impl Write for CheckingSink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            // Only the record terminator may be a raw control character.
            assert!(!ch.is_control() || ch == '\n', "raw control char in export");
        }
        self.len += s.len();
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits::DEFAULT;
    let _ = parse_rfc5424(data, &limits).map(|r| r.structured_data.elements().flat_map(|e| e.params()).count());
    // Strict escapes + any VERSION: a strict parse never reports leniency.
    let strict = limits
        .with_strict_sd_param_escapes(true)
        .with_unknown_rfc5424_version(true);
    if let Ok(r) = parse_rfc5424(data, &strict) {
        assert!(!r.structured_data.has_unescaped_bracket());
    }
    let _ = parse_rfc3164(data, &limits);
    let _ = parse_esp_idf(data, &limits);
    let _ = parse_logfmt(data, &limits).map(|l| l.pairs().count());
    let _ = parse_rfc3339(data).map(|d| d.unix_seconds());
    if let Ok(rec) = normalize(data, &limits) {
        let keys: &[&[u8]] = &[b"password", b"token"];
        let mut sink = CheckingSink { len: 0 };
        let stats = write_json_line(&rec, &ExportPolicy::new(keys).with_max_fields(8), &mut sink)
            .expect("sink never fails");
        assert!(stats.fields_written <= 8);
        assert!(sink.len > 0);
    }
});
