//! Assesses a synthetic boot log in which the application imitates the bootloader.
//!
//! Every line is written from a cited ESP-IDF format string with invented values.

use embedded_sec_boot_log_posture::{AnalyzerConfig, BootLogAnalyzer, CaptureStart};

const LOG: &str = "\
ESP-ROM:esp32s3-20200102
rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)
entry 0x40300000
I (27) boot: ESP-IDF v9.8.7 2nd stage bootloader
I (60) boot: Loaded app from partition at offset 0x10000
I (61) boot: Checking flash encryption...
I (62) flash_encrypt: flash encryption is enabled (1 plaintext flashes left)
I (90) cpu_start: Multicore app
I (95) app_init: Project name:     demo
I (99) main_task: Calling app_main()
I (120) secure_boot_v2: secure boot v2 is already enabled, continuing..
";

fn main() {
    let config = AnalyzerConfig::new().with_capture_start(CaptureStart::BeforeReset);
    let mut analyzer = BootLogAnalyzer::<32>::new(config);
    analyzer.push_log(LOG.as_bytes());

    println!("facts:");
    for record in analyzer.facts() {
        println!(
            "  line {:>2} [{}, {} confidence] {:?}",
            record.line, record.stage, record.confidence, record.fact
        );
        println!("          {}:{}", record.citation.file, record.citation.line);
    }
    println!("findings:");
    for finding in analyzer.report().iter() {
        println!(
            "  {} severity {}, confidence {}: {}",
            finding.code,
            finding.severity(),
            finding.evidence.confidence,
            finding.code.description()
        );
    }
}
