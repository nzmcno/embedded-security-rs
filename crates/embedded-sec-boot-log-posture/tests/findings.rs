//! Every finding on and off, "not reported" semantics, capacity and line statistics.

mod common;

use common::*;
use embedded_sec_boot_log_posture::{
    AnalyzerConfig, BootLogAnalyzer, Confidence, FindingCode as Code, Severity, Stage, MAX_LINE,
};

/// A boot whose hand-off contains `message`, followed by the application.
fn boot_with(tag: &str, message: &str) -> String {
    rom() + &bootloader() + &protected() + &info(tag, message) + &app()
}

#[test]
fn protected_boot_has_no_findings() {
    assert!(codes(&trusted(&protected_boot())).is_empty());
}

#[test]
fn absence_is_reported_as_not_reported() {
    let analyzer = trusted(&(rom() + &bootloader() + &app()));
    assert_eq!(
        codes(&analyzer),
        [Code::SecureBootNotReported, Code::FlashEncryptionNotReported]
    );
    let absent = finding(&analyzer, Code::SecureBootNotReported).expect("finding");
    assert_eq!(absent.evidence.confidence, Confidence::Medium);
    assert_eq!(absent.evidence.stage, Stage::AppMain);
    assert_eq!((absent.evidence.boot, absent.evidence.line), (1, 1));
    assert_eq!(absent.severity(), Severity::Medium);
}

#[test]
fn absence_is_low_when_log_levels_may_hide_it() {
    // No Info-level bootloader output at all.
    let silent = trusted(&(rom() + &app()));
    // Only a warning from the bootloader.
    let warning = trusted(&(rom() + &log('W', "boot", "something") + &app()));
    // The capture ends before the application, so messages may still follow.
    let early = trusted(&(rom() + &bootloader()));
    // The only boot never left the ROM.
    let rom_only = trusted(&rom());
    for analyzer in [&silent, &warning, &early, &rom_only] {
        for code in [Code::SecureBootNotReported, Code::FlashEncryptionNotReported] {
            let absent = finding(analyzer, code).expect("finding");
            assert_eq!(absent.evidence.confidence, Confidence::Low);
        }
    }
}

#[test]
fn absence_is_counted_per_boot() {
    let bare = rom() + &bootloader() + &app();
    let analyzer = trusted(&(bare.clone() + &protected_boot() + &bare));
    let absent = finding(&analyzer, Code::SecureBootNotReported).expect("finding");
    assert_eq!((absent.count, absent.evidence.boot), (2, 1));
    // A capture that ends in the ROM output of a later boot adds nothing.
    let analyzer = trusted(&(protected_boot() + &rom()));
    assert!(finding(&analyzer, Code::SecureBootNotReported).is_none());
    // Once anything else printed in that boot, it is judged too.
    let analyzer = trusted(&(protected_boot() + &rom() + &info("boot", "something")));
    let absent = finding(&analyzer, Code::SecureBootNotReported).expect("finding");
    assert_eq!((absent.count, absent.evidence.boot), (1, 2));
    assert_eq!(absent.evidence.confidence, Confidence::Low);
}

#[test]
fn failed_enabling_after_completed_is_reported_off() {
    // ESP-IDF prints "completed" before it returns the error of the eFuse write.
    let text = rom()
        + &bootloader()
        + &info("secure_boot_v2", SB_ALREADY)
        + &info("boot", "Checking flash encryption...")
        + &info("flash_encrypt", "Flash encryption completed")
        + &log('E', "boot", "Enabling of Flash encryption failed (-1)");
    assert_eq!(codes(&trusted(&text)), [Code::FlashEncryptionReportedOff]);
}

#[test]
fn report_can_be_taken_repeatedly() {
    let mut analyzer = trusted(&(rom() + &bootloader()));
    assert!(finding(&analyzer, Code::SecureBootNotReported).is_some());
    assert_eq!(analyzer.report(), analyzer.report());
    analyzer.push_log((protected() + &app()).as_bytes());
    assert!(codes(&analyzer).is_empty());
}

#[test]
#[rustfmt::skip]
fn message_findings() {
    let cases = [
        (Code::SecureBootReportedOff, "secure_boot_v2", "Secure boot V2 is not enabled yet and eFuse digest keys are not set"),
        (Code::SecureBootReportedOff, "secure_boot_v2", "secure boot is not enabled, and SECURE_BOOT_REQUIRE_ALREADY_ENABLED is set, refusing to boot."),
        (Code::SecureBootReportedOff, "boot", "Secure Boot v2 failed (257)"),
        (Code::SecureBootReportedOff, "secure_boot", "Mismatch in secure boot settings: the app config is enabled but eFuse not"),
        (Code::FlashEncryptionReportedOff, "boot", "flash encryption is not enabled, and SECURE_FLASH_REQUIRE_ALREADY_ENABLED is set, refusing to boot."),
        (Code::FlashEncryptionReportedOff, "flash_encrypt", "Flash Encryption cannot be enabled (CRYPT_CNT (0) is write protected)"),
        (Code::FlashEncryptionReportedOff, "flash_encrypt", "Flash encryption eFuse bit was not enabled in bootloader but CONFIG_SECURE_FLASH_ENC_ENABLED is on"),
        (Code::FlashEncryptionReportedOff, "boot", "Enabling of Flash encryption failed (-1)"),
        (Code::FlashEncryptionDevelopment, "flash_encrypt", FE_LEFT_1),
        (Code::FlashEncryptionDevelopment, "flash_encrypt", "Flash encryption mode is DEVELOPMENT (not secure)"),
        (Code::FlashEncryptionDevelopment, "flash_encrypt", "Flash encryption error: app is set for RELEASE, but efuses are DEVELOPMENT (device is not secure). See Flash Encryption docs to transition."),
        (Code::VirtualEfuses, "flash_encrypt", "Flash encryption not really completed. Must disable virtual efuses"),
        (Code::SignatureRejected, "esp_image", "Secure boot signature verification failed"),
        (Code::SignatureRejected, "secure_boot_v2", "Secure Boot V2 verification failed."),
        (Code::ControlLeftOpen, "secure_boot", "Not disabling JTAG - SECURITY COMPROMISED"),
        (Code::BootSelectionAnomaly, "boot", "ota data partition invalid, falling back to factory"),
        (Code::BootSelectionAnomaly, "boot", "Detect a condition of the factory reset"),
        (Code::BootSelectionAnomaly, "esp_ota_ops", "Rollback to previously worked partition."),
    ];
    for (code, tag, message) in cases {
        assert_eq!(codes(&trusted(&boot_with(tag, message))), [code], "{message}");
    }
}

#[test]
fn messages_that_raise_nothing() {
    for (tag, message) in [
        ("flash_encrypt", "Flash encryption mode is RELEASE"),
        ("secure_boot_v2", "Signature verified successfully!"),
        ("boot", "otadata[0..1] in initial state"),
        ("boot", "Defaulting to factory image"),
        ("boot", "Secure version (from eFuse) = 3"),
        ("secure_boot", "unrelated"),
    ] {
        assert!(codes(&trusted(&boot_with(tag, message))).is_empty(), "{message}");
    }
}

#[test]
fn development_mode_reported_by_the_app_is_low_and_by_the_bootloader_medium() {
    let app_line = "Flash encryption mode is DEVELOPMENT (not secure)";
    let from_app = trusted(&boot_with("flash_encrypt", app_line));
    let from_bootloader = trusted(&boot_with("flash_encrypt", FE_LEFT_1));
    let confidence = |analyzer: &Analyzer| {
        finding(analyzer, Code::FlashEncryptionDevelopment)
            .expect("finding")
            .evidence
            .confidence
    };
    assert_eq!(confidence(&from_app), Confidence::Low);
    assert_eq!(confidence(&from_bootloader), Confidence::Medium);
}

#[test]
fn reset_reason_and_download_mode() {
    let watchdog = trusted(&(rom_with(7, "SPI_FAST_FLASH_BOOT") + &bootloader() + &protected()));
    assert_eq!(codes(&watchdog), [Code::AbnormalReset]);
    let found = finding(&watchdog, Code::AbnormalReset).expect("finding");
    assert_eq!((found.evidence.line, found.evidence.confidence), (3, Confidence::High));

    let download = trusted(&rom_with(1, "DOWNLOAD(USB/UART0)"));
    assert!(finding(&download, Code::DownloadMode).is_some());
    assert!(finding(&download, Code::AbnormalReset).is_none());
    let waiting = trusted("ESP-ROM:esp32s3-20200102\nwaiting for download\n");
    assert!(finding(&waiting, Code::DownloadMode).is_some());
}

#[test]
fn panic_is_reported() {
    let text = protected_boot() + "Guru Meditation Error: Core  1 panic'ed (Synthetic). \r\n";
    assert_eq!(codes(&trusted(&text)), [Code::PanicReported]);
}

#[test]
fn repeated_resets_window_boundaries() {
    // Each ROM block has 7 lines and starts with the boot start: lines 1, 8 and 15.
    let three = rom() + &rom() + &rom();
    let run = |boots, lines, text: &str| {
        let mut analyzer =
            Analyzer::new(AnalyzerConfig::new().with_repeated_resets(boots, lines));
        analyzer.push_log(text.as_bytes());
        finding(&analyzer, Code::RepeatedResets)
    };
    assert!(run(3, 13, &three).is_none());
    let found = run(3, 14, &three).expect("window covers three starts");
    assert_eq!((found.count, found.evidence.line, found.evidence.boot), (1, 15, 3));
    assert!(run(4, 1_000, &three).is_none());
    assert_eq!(run(2, 7, &three).expect("two starts").count, 2);
    assert!(run(2, 6, &three).is_none());
    // Largest history.
    let eight = rom().repeat(8);
    assert_eq!(run(8, 49, &eight).expect("eight starts").count, 1);
    assert!(run(8, 48, &eight).is_none());
}

#[test]
fn default_repeated_resets_rule() {
    let text = rom() + &rom() + &rom();
    assert!(finding(&untrusted(&text), Code::RepeatedResets).is_some());
    let filler = "\n".repeat(200);
    let spread = rom() + &filler + &rom() + &rom();
    assert!(finding(&untrusted(&spread), Code::RepeatedResets).is_none());
}

#[test]
fn no_boot_observed() {
    for text in ["", "\n\n", "hello\n"] {
        assert_eq!(codes(&untrusted(text)), [Code::NoBootObserved], "{text:?}");
    }
}

#[test]
fn ansi_and_crlf_change_nothing_but_statistics() {
    let plain = trusted(&protected_boot());
    let coloured: String = protected_boot()
        .lines()
        .map(|line| format!("\x1b[0;32m{line}\x1b[0m\r\n"))
        .collect();
    let coloured = trusted(&coloured);
    assert!(plain.facts().eq(coloured.facts()));
    assert_eq!(plain.report(), coloured.report());
    assert_eq!(plain.stats().with_escapes, 0);
    assert_eq!(coloured.stats().with_escapes, coloured.stats().total);
}

#[test]
fn truncated_lines_move_the_stage_but_give_no_fact() {
    let mut analyzer = Analyzer::default();
    analyzer.push_log(rom().as_bytes());
    let before = analyzer.facts().count();
    analyzer.push_truncated_line(b"I (42) boot: Loaded app from partition at offset 0x1");
    assert_eq!(analyzer.facts().count(), before);
    assert_eq!(analyzer.stage(), Stage::Handoff);
    assert_eq!(analyzer.stats().truncated, 1);
    let degraded = finding(&analyzer, Code::CaptureDegraded).expect("finding");
    assert_eq!((degraded.count, degraded.evidence.line), (1, 8));
}

#[test]
fn overlong_and_garbage_lines() {
    let mut analyzer = Analyzer::default();
    analyzer.push_line(&[b'a'; MAX_LINE]);
    assert_eq!(analyzer.stats().truncated, 0);
    analyzer.push_line(&[b'a'; MAX_LINE + 1]);
    assert_eq!(analyzer.stats().truncated, 1);
    analyzer.push_line(&[0xFF; 40]);
    analyzer.push_line(b"\xf0\x80\x01rst:0x1");
    assert_eq!(analyzer.stats().noisy, 2);
    assert_eq!(analyzer.stats().plain, 2);
    assert_eq!(analyzer.boots(), 0);
    let degraded = finding(&analyzer, Code::CaptureDegraded).expect("finding");
    assert_eq!((degraded.count, degraded.evidence.line), (3, 2));
}

#[test]
fn garbage_does_not_count_as_application_output() {
    let mut bytes = (rom() + &bootloader()).into_bytes();
    bytes.extend_from_slice(b"\xff\xfe\xfd\xfc\n");
    bytes.extend_from_slice(protected().as_bytes());
    let mut analyzer = Analyzer::default();
    analyzer.push_log(&bytes);
    assert_eq!(analyzer.stage(), Stage::Handoff);
    assert!(finding(&analyzer, Code::BootloaderClaimAfterAppStart).is_none());
}

#[test]
fn line_statistics() {
    let text = rom() + "\n" + &bootloader() + "  \r\n" + "free text\n";
    let stats = *untrusted(&text).stats();
    assert_eq!(stats.total, 7 + 1 + 6 + 1 + 1);
    assert_eq!((stats.blank, stats.log, stats.plain, stats.noisy), (2, 6, 8, 0));
    // ROM id and reset; banner, revision, two rows, load.
    assert_eq!(stats.recognised, 2 + 5);
    assert_eq!(stats.facts_dropped, 0);
}

#[test]
fn full_fact_store_drops_facts_but_not_findings() {
    let text = boot_with("flash_encrypt", FE_LEFT_1);
    let mut small = BootLogAnalyzer::<2>::default();
    small.push_log(text.as_bytes());
    assert_eq!(small.facts().count(), 2);
    assert_eq!(small.stats().facts_dropped + 2, small.stats().recognised);
    assert!(small.report().get(Code::FlashEncryptionDevelopment).is_some());
    assert!(small.report().get(Code::CaptureDegraded).is_some());

    let mut none = BootLogAnalyzer::<0>::default();
    none.push_log(text.as_bytes());
    assert_eq!(none.facts().count(), 0);
    assert!(none.report().get(Code::FlashEncryptionDevelopment).is_some());
}

#[test]
fn repeated_facts_share_one_slot() {
    let once = untrusted(&protected_boot());
    let thrice = untrusted(&protected_boot().repeat(3));
    assert_eq!(once.facts().count(), thrice.facts().count());
    assert!(thrice.facts().all(|r| r.occurrences == 3 && r.boot == 1));
}
