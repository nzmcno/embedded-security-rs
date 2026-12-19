//! ILLUSTRATIVE ESP-IDF `sdkconfig` security rule set, expressed as data.
//!
//! Option names were checked on 2026-12-19 against Espressif's public Kconfig
//! references:
//! - ESP-IDF v5.3, ESP32-S3:
//!   https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32s3/api-reference/kconfig.html
//! - ESP-IDF stable (v6.1.1 at the time), ESP32-S3:
//!   https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/kconfig-reference.html
//!
//! Version notes:
//! - `CONFIG_ESP_SYSTEM_MEMPROT_FEATURE` exists in v5.3 but not under that name
//!   in v6.1.1 (renamed to `CONFIG_ESP_SYSTEM_MEMPROT*`). Adjust per IDF version.
//! - The numeric value of `CONFIG_BOOTLOADER_LOG_LEVEL` (0 = none, 1 = error,
//!   2 = warn, 3 = info, 4 = debug, 5 = verbose) was checked by reviewer-22 on
//!   2026-12-19 against `components/bootloader/Kconfig.projbuild` of the
//!   ESP-IDF `release/v5.3` branch (`config BOOTLOADER_LOG_LEVEL int`,
//!   `default N if BOOTLOADER_LOG_LEVEL_*`). Re-check for other IDF versions.
//! - `CONFIG_EXAMPLE_WIFI_PASSWORD` is an application-level key used by ESP-IDF
//!   example projects; treat it as a placeholder for your own secret keys.
//!
//! This is not a complete hardening baseline and not Espressif guidance. Review
//! Espressif's security documentation for your chip and IDF version.
//! Authored, not executed.

use embedded_sec_config_audit::{
    evaluate, parse_sdkconfig, validate_rules, write_finding_json, Check, ConfigTable,
    FindingBuffer, OnMissing, Rule, SdkconfigOptions, SecretPolicy, Severity,
};

/// Placeholder passwords that must never ship (synthetic examples).
const KNOWN_DEFAULT_PASSWORDS: &[&[u8]] = &[b"changeme", b"password", b"12345678", b"admin", b"myssid"];

/// Illustrative rule set.
static ESP_IDF_RULES: &[Rule<'static>] = &[
    Rule::new("ESP-SEC-001", Severity::High, b"CONFIG_SECURE_BOOT",
        Check::BoolMust(true), "Hardware secure boot is enabled"),
    Rule::new("ESP-SEC-002", Severity::High, b"CONFIG_SECURE_FLASH_ENC_ENABLED",
        Check::BoolMust(true), "Flash encryption is enabled"),
    Rule::new("ESP-SEC-003", Severity::High, b"CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE",
        Check::BoolMust(true), "Flash encryption uses release mode"),
    Rule::new("ESP-SEC-004", Severity::Critical, b"CONFIG_SECURE_BOOT_ALLOW_JTAG",
        Check::BoolMust(false), "JTAG is not left enabled when secure boot / flash encryption is on")
        .on_missing(OnMissing::Ignore),
    Rule::new("ESP-SEC-005", Severity::High, b"CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_ENC",
        Check::BoolMust(false), "UART bootloader cannot use flash encryption hardware")
        .on_missing(OnMissing::Ignore),
    Rule::new("ESP-SEC-006", Severity::Medium, b"CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_CACHE",
        Check::BoolMust(false), "UART bootloader flash cache access is disabled")
        .on_missing(OnMissing::Ignore),
    Rule::new("ESP-SEC-007", Severity::High, b"CONFIG_SECURE_BOOT_INSECURE",
        Check::BoolMust(false), "Insecure secure-boot options are not allowed")
        .on_missing(OnMissing::Ignore),
    Rule::new("ESP-SEC-008", Severity::Medium, b"CONFIG_SECURE_INSECURE_ALLOW_DL_MODE",
        Check::BoolMust(false), "ROM download mode is not left fully enabled")
        .on_missing(OnMissing::Ignore),
    Rule::new("ESP-SEC-009", Severity::Medium, b"CONFIG_ESP_SYSTEM_MEMPROT_FEATURE",
        Check::BoolMust(true), "Memory protection is enabled (IDF v5.x name)"),
    Rule::new("ESP-SEC-010", Severity::Low, b"CONFIG_BOOTLOADER_LOG_LEVEL",
        Check::IntRange { min: 0, max: 2 }, "Bootloader log level is at most warning (IDF v5.3 mapping)")
        .on_missing(OnMissing::Ignore),
    Rule::new("ESP-SEC-011", Severity::Medium, b"CONFIG_ESP_SYSTEM_PANIC_GDBSTUB",
        Check::BoolMust(false), "Panic handler does not start GDBStub")
        .on_missing(OnMissing::Ignore),
    Rule::new("APP-SEC-001", Severity::Critical, b"CONFIG_EXAMPLE_WIFI_PASSWORD",
        Check::Secret(SecretPolicy::new(12, KNOWN_DEFAULT_PASSWORDS)),
        "Wi-Fi password is set, long enough and not a known default")
        .on_missing(OnMissing::Ignore),
];

/// Synthetic sdkconfig excerpt (no real project, no real credentials).
const SDKCONFIG: &[u8] = b"\
# Synthetic example configuration\n\
CONFIG_SECURE_BOOT=y\n\
CONFIG_SECURE_BOOT_V2_ENABLED=y\n\
# CONFIG_SECURE_FLASH_ENC_ENABLED is not set\n\
CONFIG_SECURE_BOOT_ALLOW_JTAG=y\n\
CONFIG_BOOTLOADER_LOG_LEVEL_INFO=y\n\
CONFIG_BOOTLOADER_LOG_LEVEL=3\n\
CONFIG_ESP_SYSTEM_MEMPROT_FEATURE=y\n\
CONFIG_EXAMPLE_WIFI_PASSWORD=\"changeme\"\n";

fn main() {
    if let Err(e) = validate_rules(ESP_IDF_RULES) {
        eprintln!("invalid rule set: {e}");
        return;
    }
    let mut scratch = [0u8; 256];
    let mut table: ConfigTable<'_, 64> = ConfigTable::new();
    let sensitive: &[&[u8]] = &[b"CONFIG_EXAMPLE_WIFI_PASSWORD"];
    match parse_sdkconfig(SDKCONFIG, &mut scratch, &SdkconfigOptions::new(sensitive), &mut table) {
        Ok(stats) => println!("parsed {} entries from {} lines", stats.entries, stats.lines),
        Err(e) => {
            eprintln!("{e}");
            return;
        }
    }
    let mut findings: FindingBuffer<'static, 32> = FindingBuffer::new();
    let summary = evaluate(table.entries(), ESP_IDF_RULES, &mut findings);
    println!(
        "rules: {} passed: {} violations: {} not applicable: {}",
        summary.rules_evaluated, summary.passed, summary.violations, summary.not_applicable
    );
    for finding in findings.as_slice() {
        let mut line = String::new();
        if write_finding_json(finding, &mut line).is_ok() {
            println!("{line}");
        }
    }
}
