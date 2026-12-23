//! Boot stages, confidence and imitation of bootloader output.

mod common;

use common::*;
use embedded_sec_boot_log_posture::{
    AnalyzerConfig, BootMode, Confidence, Fact, FindingCode, FlashEncryptionMessage as Fe,
    ResetReason, SecureBootMessage as Sb, Stage, Text,
};

const ENABLED: Fact = Fact::SecureBoot(Sb::AlreadyEnabled);

fn normal_reset() -> Fact {
    Fact::Reset {
        reason: ResetReason::PowerOn,
        boot_mode: BootMode::SpiFastFlash,
        strapping: 8,
    }
}

fn banner() -> Fact {
    Fact::BootloaderIdfVersion {
        version: Text::new(b"v9.8.7"),
    }
}

#[test]
fn clean_boot_passes_through_every_stage() {
    let mut analyzer = Analyzer::default();
    assert_eq!((analyzer.stage(), analyzer.boots()), (Stage::Unknown, 0));
    analyzer.push_log(rom().as_bytes());
    assert_eq!((analyzer.stage(), analyzer.boots()), (Stage::Rom, 1));
    let boot = bootloader();
    let last = boot.trim_end().rfind('\n').expect("several lines");
    analyzer.push_log(boot[..last].as_bytes());
    assert_eq!(analyzer.stage(), Stage::Bootloader);
    analyzer.push_log(boot[last + 1..].as_bytes());
    assert_eq!(analyzer.stage(), Stage::Handoff);
    analyzer.push_log(protected().as_bytes());
    assert_eq!(analyzer.stage(), Stage::Handoff);
    analyzer.push_log(info("cpu_start", "Multicore app").as_bytes());
    assert_eq!(analyzer.stage(), Stage::AppStartup);
    analyzer.push_log(info("main_task", "Calling app_main()").as_bytes());
    assert_eq!((analyzer.stage(), analyzer.boots()), (Stage::AppMain, 1));
}

#[test]
fn confidence_with_a_capture_from_reset() {
    let analyzer = trusted(&protected_boot());
    let demo = Fact::AppProjectName { name: Text::new(b"demo") };
    assert_eq!(origin(&analyzer, normal_reset()), (Stage::Rom, Confidence::High));
    assert_eq!(origin(&analyzer, banner()), (Stage::Bootloader, Confidence::Medium));
    // A security claim is never High.
    assert_eq!(origin(&analyzer, ENABLED), (Stage::Handoff, Confidence::Medium));
    assert_eq!(origin(&analyzer, demo), (Stage::AppStartup, Confidence::Medium));
}

#[test]
fn confidence_without_a_known_start() {
    let analyzer = untrusted(&protected_boot());
    assert_eq!(origin(&analyzer, normal_reset()), (Stage::Rom, Confidence::Medium));
    // Readable text before the first boot contradicts the caller's statement.
    let analyzer = trusted(&(String::from("hello\n") + &rom()));
    assert_eq!(origin(&analyzer, normal_reset()), (Stage::Rom, Confidence::Medium));
    // Blank lines and power-on noise do not.
    let mut noisy = b"\n\xff\xfe\x00\xf0\n".to_vec();
    noisy.extend_from_slice(rom().as_bytes());
    let config = AnalyzerConfig::new()
        .with_capture_start(embedded_sec_boot_log_posture::CaptureStart::BeforeReset);
    let mut analyzer = Analyzer::new(config);
    analyzer.push_log(&noisy);
    assert_eq!(origin(&analyzer, normal_reset()), (Stage::Rom, Confidence::High));
}

#[test]
fn spoofed_secure_boot_line_from_the_app_is_low_and_flagged() {
    let text = rom() + &bootloader() + &app() + &info("secure_boot_v2", SB_ALREADY);
    let analyzer = trusted(&text);
    assert_eq!(origin(&analyzer, ENABLED), (Stage::AppMain, Confidence::Low));
    let flagged = finding(&analyzer, FindingCode::BootloaderClaimAfterAppStart).expect("flag");
    assert_eq!(flagged.count, 1);
    assert_eq!(flagged.evidence.line, 7 + 6 + 6 + 1);
    // The imitation does not clear "not reported".
    assert!(finding(&analyzer, FindingCode::SecureBootNotReported).is_some());
}

#[test]
fn spoof_during_app_startup_is_low_too() {
    let text = rom()
        + &bootloader()
        + &info("cpu_start", "Multicore app")
        + &info("flash_encrypt", FE_LEFT_0);
    let analyzer = trusted(&text);
    let fact = Fact::FlashEncryption(Fe::Enabled { plaintext_flashes_left: 0 });
    assert_eq!(origin(&analyzer, fact), (Stage::AppStartup, Confidence::Low));
    assert!(finding(&analyzer, FindingCode::BootloaderClaimAfterAppStart).is_some());
    assert!(finding(&analyzer, FindingCode::FlashEncryptionNotReported).is_some());
}

#[test]
fn genuine_position_is_not_flagged() {
    let analyzer = trusted(&protected_boot());
    assert!(finding(&analyzer, FindingCode::BootloaderClaimAfterAppStart).is_none());
}

#[test]
fn free_text_after_the_bootloader_counts_as_application_output() {
    let text = rom() + &bootloader() + "hello from the app\n" + &info("secure_boot_v2", SB_ALREADY);
    let analyzer = trusted(&text);
    assert_eq!(origin(&analyzer, ENABLED), (Stage::AppStartup, Confidence::Low));
    // Bootloader logging off: free text right after the ROM's entry line.
    let analyzer = trusted(&(rom() + "hello\n"));
    assert_eq!(analyzer.stage(), Stage::AppStartup);
    // Free text before the entry line is still ROM output.
    let analyzer = trusted("ESP-ROM:esp32s3-20200102\nsome rom text\n");
    assert_eq!(analyzer.stage(), Stage::Rom);
}

#[test]
fn faked_reboot_is_capped_and_the_genuine_boot_is_still_judged() {
    let text = rom() + &bootloader() + &app() + &protected_boot();
    let analyzer = trusted(&text);
    assert_eq!(analyzer.boots(), 2);
    assert_eq!(origin(&analyzer, ENABLED), (Stage::Handoff, Confidence::Medium));
    let absent = finding(&analyzer, FindingCode::SecureBootNotReported).expect("first boot");
    assert_eq!((absent.count, absent.evidence.boot, absent.evidence.line), (1, 1, 1));
}

#[test]
fn bootloader_banner_alone_after_the_app_is_low() {
    // Same text as a second boot whose ROM output is disabled, or as a cheap imitation.
    let text = protected_boot() + &bootloader() + &protected();
    let analyzer = trusted(&text);
    assert_eq!(analyzer.boots(), 2);
    let lows = analyzer
        .facts()
        .filter(|r| r.boot == 2)
        .map(|r| r.confidence)
        .collect::<Vec<_>>();
    assert!(!lows.is_empty());
    assert!(lows.iter().all(|c| *c == Confidence::Low));
    let absent = finding(&analyzer, FindingCode::SecureBootNotReported).expect("second boot");
    assert_eq!((absent.evidence.boot, absent.evidence.confidence), (2, Confidence::Low));
}

#[test]
fn capture_that_starts_in_the_middle_stays_unknown() {
    let analyzer = untrusted(&(protected() + &app()));
    assert_eq!((analyzer.stage(), analyzer.boots()), (Stage::Unknown, 0));
    assert_eq!(origin(&analyzer, ENABLED), (Stage::Unknown, Confidence::Low));
    assert!(analyzer.facts().all(|r| r.boot == 0));
}

#[test]
fn boots_interrupted_at_different_stages() {
    // Boot 1 resets inside the bootloader, boot 2 in the ROM, boot 3 runs, boot 4 follows
    // application output that has no line end of its own.
    let text = rom()
        + &info("boot", "ESP-IDF v9.8.7 2nd stage bootloader")
        + "ESP-ROM:esp32s3-20200102\n"
        + "rst:0x9 (NAME),boot:0x8 (SPI_FAST_FLASH_BOOT)\n"
        + &rom_with(3, "SPI_FAST_FLASH_BOOT")
        + &bootloader()
        + &app()
        + "counter = 12ESP-ROM:esp32s3-20200102\n"
        + "rst:0xc (NAME),boot:0x8 (SPI_FAST_FLASH_BOOT)\n";
    let analyzer = trusted(&text);
    assert_eq!(analyzer.boots(), 4);
    let boots: Vec<_> = analyzer
        .facts()
        .filter_map(|r| match r.fact {
            Fact::Reset { reason, .. } => Some((r.boot, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        boots,
        [
            (1, ResetReason::PowerOn),
            (2, ResetReason::RtcWatchdogSystem),
            (3, ResetReason::SoftwareSystem),
            (4, ResetReason::SoftwareCpu),
        ]
    );
}

#[test]
fn second_reset_line_without_rom_banner_starts_a_boot() {
    let reset = "rst:0x1 (NAME),boot:0x8 (SPI_FAST_FLASH_BOOT)\n";
    let analyzer = untrusted(&(String::from(reset) + reset));
    assert_eq!(analyzer.boots(), 2);
    let record = find(&analyzer, normal_reset()).expect("fact");
    assert_eq!((record.occurrences, record.boot, record.line), (2, 1, 1));
}

#[test]
fn unsourced_pattern_is_capped() {
    let analyzer = trusted("ESP-ROM:esp32s3-20200102\nwaiting for download\n");
    assert_eq!(
        origin(&analyzer, Fact::RomWaitingForDownload),
        (Stage::Rom, Confidence::Medium)
    );
}
