//! Integration tests through the public API. Authored, not executed.

use embedded_sec_config_audit::{
    evaluate, parse_sdkconfig, validate_rules, write_entry_json, write_finding_json, Check,
    ConfigEntry, ConfigTable, ConfigValue, FindingBuffer, FindingKind, OnMissing, Rule,
    SdkconfigOptions, SecretPolicy, Severity,
};

const DEFAULT_PASSWORDS: &[&[u8]] = &[b"changeme", b"password", b"admin"];

static RULES: &[Rule<'static>] = &[
    Rule::new("SB", Severity::High, b"CONFIG_SECURE_BOOT", Check::BoolMust(true), "secure boot"),
    Rule::new("FE", Severity::High, b"CONFIG_SECURE_FLASH_ENC_ENABLED", Check::BoolMust(true), "flash encryption"),
    Rule::new("JTAG", Severity::Critical, b"CONFIG_SECURE_BOOT_ALLOW_JTAG", Check::BoolMust(false), "jtag")
        .on_missing(OnMissing::Ignore),
    Rule::new("LOG", Severity::Low, b"CONFIG_BOOTLOADER_LOG_LEVEL", Check::IntRange { min: 0, max: 2 }, "log"),
    Rule::new("PW", Severity::Critical, b"CONFIG_EXAMPLE_WIFI_PASSWORD", Check::Secret(SecretPolicy::new(12, DEFAULT_PASSWORDS)), "wifi password")
        .on_missing(OnMissing::Ignore),
    Rule::new("URL", Severity::Medium, b"CONFIG_EXAMPLE_OTA_URL", Check::Prefix(b"https://"), "ota url")
        .on_missing(OnMissing::Ignore),
];

const SDKCONFIG: &[u8] = b"\
# Synthetic sdkconfig for tests\n\
CONFIG_SECURE_BOOT=y\n\
# CONFIG_SECURE_FLASH_ENC_ENABLED is not set\n\
CONFIG_SECURE_BOOT_ALLOW_JTAG=y\n\
CONFIG_BOOTLOADER_LOG_LEVEL_INFO=y\n\
CONFIG_BOOTLOADER_LOG_LEVEL=3\n\
CONFIG_EXAMPLE_WIFI_PASSWORD=\"changeme\"\n\
CONFIG_EXAMPLE_OTA_URL=\"https://ota.example.com/fw.bin\"\n";

#[test]
fn rules_are_valid() {
    assert_eq!(validate_rules(RULES), Ok(()));
}

#[test]
fn end_to_end_sdkconfig_audit() {
    let mut scratch = [0u8; 64];
    let mut table: ConfigTable<'_, 16> = ConfigTable::new();
    let sensitive: &[&[u8]] = &[b"CONFIG_EXAMPLE_WIFI_PASSWORD"];
    let stats = parse_sdkconfig(SDKCONFIG, &mut scratch, &SdkconfigOptions::new(sensitive), &mut table).unwrap();
    assert_eq!(stats.entries, 7);
    assert_eq!(stats.skipped, 1);

    let mut findings: FindingBuffer<'static, 8> = FindingBuffer::new();
    let summary = evaluate(table.entries(), RULES, &mut findings);
    assert_eq!(summary.rules_evaluated, 6);
    assert_eq!(summary.violations, 4);
    assert_eq!(summary.passed, 2);

    let got: Vec<(&str, FindingKind)> = findings.as_slice().iter().map(|f| (f.rule_id, f.kind)).collect();
    assert_eq!(
        got,
        [
            ("FE", FindingKind::BoolMismatch),
            ("JTAG", FindingKind::BoolMismatch),
            ("LOG", FindingKind::OutOfRange),
            ("PW", FindingKind::SecretKnownDefault),
        ]
    );
    assert_eq!(findings.max_severity(), Some(Severity::Critical));

    // No export or Debug output contains the secret value.
    let mut out = String::new();
    for f in findings.as_slice() {
        write_finding_json(f, &mut out).unwrap();
        out.push('\n');
    }
    for e in table.entries() {
        write_entry_json(e, &mut out).unwrap();
        out.push('\n');
    }
    out.push_str(&format!("{findings:?} {table:?}"));
    assert!(!out.contains("changeme"));
}

#[test]
fn programmatic_config_without_sdkconfig() {
    let cfg = [
        ConfigEntry::new(b"net.tls.min_version", ConfigValue::Str(b"1.0")).unwrap(),
        ConfigEntry::new(b"net.port", ConfigValue::UInt(23)).unwrap(),
        ConfigEntry::new(b"admin.token", ConfigValue::Bytes(&[])).unwrap().sensitive(),
    ];
    static VERSIONS: &[&[u8]] = &[b"1.2", b"1.3"];
    let rules = [
        Rule::new("TLS", Severity::High, b"net.tls.min_version", Check::OneOf(VERSIONS), ""),
        Rule::new("TELNET", Severity::High, b"net.port", Check::NotEquals(ConfigValue::Int(23)), ""),
        Rule::new("TOKEN", Severity::Critical, b"admin.token", Check::Secret(SecretPolicy::new(16, &[])), ""),
        Rule::new("DBG", Severity::Medium, b"debug.shell", Check::Forbidden, ""),
    ];
    let mut sink: FindingBuffer<'_, 2> = FindingBuffer::new();
    let s = evaluate(&cfg, &rules, &mut sink);
    assert_eq!(s.violations, 3);
    assert_eq!(s.passed, 1);
    assert_eq!(sink.len(), 2);
    assert_eq!(sink.dropped(), 1);
    assert_eq!(sink.as_slice()[1].kind, FindingKind::EqualToForbidden);
}
