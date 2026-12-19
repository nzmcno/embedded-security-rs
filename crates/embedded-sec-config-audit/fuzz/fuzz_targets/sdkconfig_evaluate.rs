#![no_main]

use embedded_sec_config_audit::{
    evaluate, parse_sdkconfig, parse_sdkconfig_line, write_entry_json, write_finding_json, Check,
    ConfigTable, FindingBuffer, OnMissing, Rule, SdkconfigOptions, SecretPolicy, Severity,
};
use libfuzzer_sys::fuzz_target;

const DEFAULTS: &[&[u8]] = &[b"changeme", b"password"];
static RULES: &[Rule<'static>] = &[
    Rule::new("F1", Severity::High, b"CONFIG_A", Check::BoolMust(true), ""),
    Rule::new("F2", Severity::Low, b"CONFIG_B", Check::IntRange { min: -5, max: 5 }, ""),
    Rule::new("F3", Severity::Critical, b"CONFIG_PASS", Check::Secret(SecretPolicy::new(8, DEFAULTS)), "")
        .on_missing(OnMissing::Ignore),
    Rule::new("F4", Severity::Info, b"CONFIG_C", Check::Prefix(b"x"), ""),
];

fuzz_target!(|data: &[u8]| {
    for line in data.split(|&b| b == b'\n') {
        let _ = parse_sdkconfig_line(line);
    }
    let mut scratch = [0u8; 256];
    let mut table: ConfigTable<'_, 32> = ConfigTable::new();
    let sensitive: &[&[u8]] = &[b"CONFIG_PASS"];
    let _ = parse_sdkconfig(data, &mut scratch, &SdkconfigOptions::new(sensitive), &mut table);
    assert!(table.len() <= 32);
    let mut findings: FindingBuffer<'static, 8> = FindingBuffer::new();
    let summary = evaluate(table.entries(), RULES, &mut findings);
    assert_eq!(summary.rules_evaluated, RULES.len());
    let mut out = String::new();
    for f in findings.as_slice() {
        write_finding_json(f, &mut out).expect("String never fails");
    }
    for e in table.entries() {
        out.clear();
        write_entry_json(e, &mut out).expect("String never fails");
        if e.is_sensitive() {
            assert!(out.ends_with("\"[REDACTED]\"}"));
        }
    }
});
