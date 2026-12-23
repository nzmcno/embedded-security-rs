//! Synthetic log builders. Every line is written from a cited ESP-IDF v6.1.1 format string
//! or documented ROM line form with invented values; nothing comes from a device capture.
#![allow(dead_code)] // each test binary uses a different subset

use embedded_sec_boot_log_posture::{
    AnalyzerConfig, BootLogAnalyzer, CaptureStart, Confidence, Fact, FactRecord, Finding,
    FindingCode, Stage,
};

pub type Analyzer = BootLogAnalyzer<64>;

pub const SB_ALREADY: &str = "secure boot v2 is already enabled, continuing..";
pub const FE_LEFT_0: &str = "flash encryption is enabled (0 plaintext flashes left)";
pub const FE_LEFT_1: &str = "flash encryption is enabled (1 plaintext flashes left)";

/// `L (ms) tag: message` plus LF.
pub fn log(level: char, tag: &str, message: &str) -> String {
    format!("{level} (42) {tag}: {message}\n")
}

pub fn info(tag: &str, message: &str) -> String {
    log('I', tag, message)
}

/// ROM output (7 lines) with the given reset code and boot-mode text.
pub fn rom_with(code: u8, mode: &str) -> String {
    format!(
        "ESP-ROM:esp32s3-20200102\n\
         Build:Jan  2 2020\n\
         rst:0x{code:x} (NAME),boot:0x8 ({mode})\n\
         SPIWP:0xee\n\
         mode:DIO, clock div:1\n\
         load:0x3fc00000,len:0x100\n\
         entry 0x40300000\n"
    )
}

pub fn rom() -> String {
    rom_with(1, "SPI_FAST_FLASH_BOOT")
}

/// `%2d %-16s %-16s %02x %02x %08x %08x`
pub fn partition(
    index: u8,
    label: &str,
    usage: &str,
    kind: u8,
    subtype: u8,
    offset: u32,
    size: u32,
) -> String {
    let row = format!(
        "{index:2} {label:<16} {usage:<16} {kind:02x} {subtype:02x} {offset:08x} {size:08x}"
    );
    info("boot", &row)
}

/// Bootloader output (6 lines) up to and including the application load.
pub fn bootloader() -> String {
    let mut out = info("boot", "ESP-IDF v9.8.7 2nd stage bootloader");
    out += &info("boot", "chip revision: v0.2");
    out += &info("boot", "Partition Table:");
    out += &partition(0, "nvs", "WiFi data", 1, 2, 0x9000, 0x6000);
    out += &partition(1, "factory", "factory app", 0, 0, 0x1_0000, 0x10_0000);
    out += &info("boot", "Loaded app from partition at offset 0x10000");
    out
}

/// Security messages of a bootloader with both protections on.
pub fn protected() -> String {
    let mut out = info("secure_boot_v2", "enabling secure boot v2...");
    out += &info("secure_boot_v2", SB_ALREADY);
    out += &info("boot", "Checking flash encryption...");
    out += &info("flash_encrypt", FE_LEFT_0);
    out
}

/// Application start-up up to `app_main`.
pub fn app() -> String {
    let mut out = info("cpu_start", "Multicore app");
    out += &info("app_init", "Application information:");
    out += &info("app_init", "Project name:     demo");
    out += &info("app_init", "App version:      1.2.3");
    out += &info("app_init", "ESP-IDF:          v9.8.7");
    out += &info("main_task", "Calling app_main()");
    out
}

/// A complete boot with both protections reported.
pub fn protected_boot() -> String {
    rom() + &bootloader() + &protected() + &app()
}

/// Analyzer for a capture that began before reset.
pub fn trusted(text: &str) -> Analyzer {
    let config = AnalyzerConfig::new().with_capture_start(CaptureStart::BeforeReset);
    let mut analyzer = Analyzer::new(config);
    analyzer.push_log(text.as_bytes());
    analyzer
}

/// Analyzer with default settings.
pub fn untrusted(text: &str) -> Analyzer {
    let mut analyzer = Analyzer::default();
    analyzer.push_log(text.as_bytes());
    analyzer
}

pub fn find<const N: usize>(analyzer: &BootLogAnalyzer<N>, fact: Fact) -> Option<FactRecord> {
    analyzer.facts().find(|r| r.fact == fact).copied()
}

/// Stage and confidence of a fact that must be present.
pub fn origin(analyzer: &Analyzer, fact: Fact) -> (Stage, Confidence) {
    let record = find(analyzer, fact).unwrap_or_else(|| panic!("missing fact {fact:?}"));
    (record.stage, record.confidence)
}

pub fn finding(analyzer: &Analyzer, code: FindingCode) -> Option<Finding> {
    analyzer.report().get(code).copied()
}

pub fn codes(analyzer: &Analyzer) -> Vec<FindingCode> {
    analyzer.report().iter().map(|f| f.code).collect()
}
