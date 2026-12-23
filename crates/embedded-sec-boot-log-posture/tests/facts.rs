//! Every fact on and off, through the public API.

mod common;

use common::*;
use embedded_sec_boot_log_posture::{
    citations, Basis, BootMode, Emitter, Fact, FlashEncryptionMessage as Fe, OtaMessage as Ota,
    PartitionSlot, ResetReason, SecureBootMessage as Sb, SecurityControl as Control, Text,
};

/// Facts of a single line, regardless of stage.
fn facts_of(line: &str) -> Vec<Fact> {
    untrusted(line).facts().map(|r| r.fact).collect()
}

const VIRTUAL: &str = "eFuse virtual mode is enabled. If Secure boot or Flash encryption is enabled then it does not provide any security. FOR TESTING ONLY!";
const FE_REFUSED: &str = "flash encryption is not enabled, and SECURE_FLASH_REQUIRE_ALREADY_ENABLED is set, refusing to boot.";

#[rustfmt::skip]
fn tagged_cases() -> Vec<(&'static str, &'static str, Fact)> {
    vec![
        ("boot", "ESP-IDF v9.8.7-rc1 2nd stage bootloader", Fact::BootloaderIdfVersion { version: Text::new(b"v9.8.7-rc1") }),
        ("boot", "chip revision: v1.20", Fact::ChipRevision { major: 1, minor: Some(20) }),
        ("boot", "chip revision: 3", Fact::ChipRevision { major: 3, minor: None }),
        ("boot", "Loaded app from partition at offset 0x120000", Fact::AppPartitionLoaded { offset: 0x12_0000, fast_boot: false }),
        ("boot", "Fast booting app from partition at offset 0x10000", Fact::AppPartitionLoaded { offset: 0x1_0000, fast_boot: true }),
        ("secure_boot_v2", "enabling secure boot v2...", Fact::SecureBoot(Sb::EnableStepStarted)),
        ("secure_boot_v2", SB_ALREADY, Fact::SecureBoot(Sb::AlreadyEnabled)),
        ("secure_boot_v2", "secure boot is not enabled, and SECURE_BOOT_REQUIRE_ALREADY_ENABLED is set, refusing to boot.", Fact::SecureBoot(Sb::RefusedNotEnabled)),
        ("secure_boot_v2", "Secure boot permanently enabled", Fact::SecureBoot(Sb::PermanentlyEnabled)),
        ("boot", "Secure boot permanently enabled", Fact::SecureBoot(Sb::PermanentlyEnabled)),
        ("boot", "Secure Boot v2 failed (-1)", Fact::SecureBoot(Sb::EnableFailed)),
        ("secure_boot_v2", "Secure boot V2 is not enabled yet and eFuse digest keys are not set", Fact::SecureBoot(Sb::NotYetEnabled)),
        ("secure_boot_v2", "Signature verified successfully!", Fact::SecureBoot(Sb::SignatureAccepted)),
        ("secure_boot_v2", "Secure Boot V2 verification failed.", Fact::SecureBoot(Sb::SignatureRejected)),
        ("esp_image", "Verifying image signature...", Fact::SecureBoot(Sb::SignatureCheckStarted)),
        ("esp_image", "Secure boot signature verification failed", Fact::SecureBoot(Sb::SignatureRejected)),
        ("secure_boot", "Mismatch in secure boot settings: the app config is enabled but eFuse not", Fact::SecureBoot(Sb::AppConfigWithoutEfuse)),
        ("boot", "Checking flash encryption...", Fact::FlashEncryption(Fe::CheckStarted)),
        ("flash_encrypt", FE_LEFT_1, Fact::FlashEncryption(Fe::Enabled { plaintext_flashes_left: 1 })),
        ("flash_encrypt", "Setting CRYPT_CNT for permanent encryption", Fact::FlashEncryption(Fe::SettingPermanent)),
        ("flash_encrypt", "Flash encryption completed", Fact::FlashEncryption(Fe::Completed)),
        ("boot", "Resetting with flash encryption enabled...", Fact::FlashEncryption(Fe::ResettingToApply)),
        ("boot", FE_REFUSED, Fact::FlashEncryption(Fe::RefusedNotEnabled)),
        ("flash_encrypt", FE_REFUSED, Fact::FlashEncryption(Fe::RefusedNotEnabled)),
        ("flash_encrypt", "Flash Encryption cannot be enabled (CRYPT_CNT (2) is write protected)", Fact::FlashEncryption(Fe::CannotEnable)),
        ("boot", "Initialization of Flash Encryption key failed (-1)", Fact::FlashEncryption(Fe::EnableFailed)),
        ("boot", "Encryption flash contents failed (257)", Fact::FlashEncryption(Fe::EnableFailed)),
        ("boot", "Enabling of Flash encryption failed (-1)", Fact::FlashEncryption(Fe::EnableFailed)),
        ("flash_encrypt", "Flash encryption eFuse bit was not enabled in bootloader but CONFIG_SECURE_FLASH_ENC_ENABLED is on", Fact::FlashEncryption(Fe::AppConfigWithoutEfuse)),
        ("flash_encrypt", "Flash encryption mode is DEVELOPMENT (not secure)", Fact::FlashEncryption(Fe::ModeDevelopment)),
        ("flash_encrypt", "Flash encryption mode is RELEASE", Fact::FlashEncryption(Fe::ModeRelease)),
        ("flash_encrypt", "Flash encryption error: app is set for RELEASE, but efuses are DEVELOPMENT (device is not secure). See Flash Encryption docs to transition.", Fact::FlashEncryption(Fe::ReleaseAppOnDevelopmentEfuses)),
        ("flash_encrypt", "Not disabling UART bootloader encryption", Fact::ControlLeftOpen(Control::DownloadModeEncryption)),
        ("flash_encrypt", "Not disabling UART bootloader cache - SECURITY COMPROMISED", Fact::ControlLeftOpen(Control::DownloadModeCache)),
        ("flash_encrypt", "Not disabling JTAG - SECURITY COMPROMISED", Fact::ControlLeftOpen(Control::Jtag)),
        ("secure_boot", "Not disabling JTAG - SECURITY COMPROMISED", Fact::ControlLeftOpen(Control::Jtag)),
        ("secure_boot", "UART ROM Download mode kept enabled - SECURITY COMPROMISED", Fact::ControlLeftOpen(Control::RomDownloadMode)),
        ("secure_boot", "Allowing read disabling of additional efuses - SECURITY COMPROMISED", Fact::ControlLeftOpen(Control::EfuseReadProtection)),
        ("secure_boot_v2", "Unused key digest slot (2) left un-revoked due to the config SECURE_BOOT_ALLOW_UNUSED_DIGEST_SLOTS", Fact::ControlLeftOpen(Control::UnusedDigestSlot)),
        ("secure_boot", "Unused SECURE_BOOT_DIGEST1 should be revoked. It will not be fixed due to the config", Fact::ControlLeftOpen(Control::UnusedDigestSlot)),
        ("boot.esp32s3", VIRTUAL, Fact::VirtualEfuses),
        ("efuse_init", VIRTUAL, Fact::VirtualEfuses),
        ("flash_encrypt", "Flash encryption not really completed. Must disable virtual efuses", Fact::VirtualEfuses),
        ("boot", "Enabled a check secure version of app for anti rollback", Fact::Ota(Ota::AntiRollbackChecked)),
        ("boot", "Secure version (from eFuse) = 7", Fact::Ota(Ota::EfuseSecureVersion { version: 7 })),
        ("boot", "otadata[0..1] in initial state", Fact::Ota(Ota::OtadataInitial)),
        ("boot", "ota data partition invalid, falling back to factory", Fact::Ota(Ota::OtadataInvalidUsingFactory)),
        ("boot", "ota data partition invalid and no factory, will try all partitions", Fact::Ota(Ota::OtadataInvalidNoFactory)),
        ("boot", "Defaulting to factory image", Fact::Ota(Ota::DefaultingToFactory)),
        ("boot", "No factory image, trying OTA 0", Fact::Ota(Ota::TryingOta0)),
        ("boot", "Factory app partition is not bootable", Fact::Ota(Ota::NotBootable { slot: PartitionSlot::Factory })),
        ("boot", "Factory test app partition is not bootable", Fact::Ota(Ota::NotBootable { slot: PartitionSlot::Test })),
        ("boot", "OTA app partition slot 15 is not bootable", Fact::Ota(Ota::NotBootable { slot: PartitionSlot::Ota(15) })),
        ("boot", "No bootable app partitions in the partition table", Fact::Ota(Ota::NoBootableApp)),
        ("boot", "Detect a condition of the factory reset", Fact::Ota(Ota::FactoryResetTriggered)),
        ("boot", "Detect a boot condition of the test firmware", Fact::Ota(Ota::TestAppTriggered)),
        ("esp_ota_ops", "Running app has not confirmed state (ESP_OTA_IMG_PENDING_VERIFY)", Fact::Ota(Ota::PendingVerify)),
        ("esp_ota_ops", "Rollback to previously worked partition.", Fact::Ota(Ota::RolledBack)),
        ("esp_ota_ops", "Rollback is not possible, do not have any suitable apps in slots", Fact::Ota(Ota::RollbackImpossible)),
        ("esp_ota_ops", "This a new partition can not be booted due to a secure version is lower than stored in efuse. Partition will be erased.", Fact::Ota(Ota::SecureVersionTooLow)),
        ("app_init", "Project name:     demo app", Fact::AppProjectName { name: Text::new(b"demo app") }),
        ("app_init", "App version:      1.2.3", Fact::AppVersion { version: Text::new(b"1.2.3") }),
        ("app_init", "Secure version:   4294967295", Fact::AppSecureVersion { version: u32::MAX }),
        ("app_init", "Compile time:     Jan  2 2020 03:04:05", Fact::AppCompileTime { time: Text::new(b"Jan  2 2020 03:04:05") }),
        ("app_init", "ELF file SHA256:  00112233aabbccdd...", Fact::AppElfSha256Prefix { hex: Text::new(b"00112233aabbccdd") }),
        ("app_init", "ESP-IDF:          v9.8.7", Fact::AppIdfVersion { version: Text::new(b"v9.8.7") }),
        ("efuse_init", "Chip rev:         v0.2", Fact::ChipRevision { major: 0, minor: Some(2) }),
        ("cpu_start", "Project name:     old", Fact::AppProjectName { name: Text::new(b"old") }),
        ("cpu_start", "App version:      old", Fact::AppVersion { version: Text::new(b"old") }),
        ("cpu_start", "Compile time:     old", Fact::AppCompileTime { time: Text::new(b"old") }),
        ("cpu_start", "ELF file SHA256:  0123...", Fact::AppElfSha256Prefix { hex: Text::new(b"0123") }),
        ("cpu_start", "ESP-IDF:          old", Fact::AppIdfVersion { version: Text::new(b"old") }),
    ]
}

#[test]
fn every_tagged_message_is_recognised_only_as_printed() {
    for (tag, message, fact) in tagged_cases() {
        assert_eq!(facts_of(&info(tag, message)), [fact], "{tag}: {message}");
        // Another tag, no prefix, or leading extra text is not the message.
        assert!(facts_of(&info("my_app", message)).is_empty(), "{message}");
        assert!(facts_of(&format!("{message}\n")).is_empty(), "{message}");
        assert!(facts_of(&info(tag, &format!("x {message}"))).is_empty(), "{message}");
    }
}

#[test]
fn table_covers_every_tagged_pattern() {
    // Four patterns have no log prefix; the partition row has its own test.
    assert_eq!(tagged_cases().len() + 5, citations().count());
}

#[test]
fn every_level_and_prefix_form_is_accepted() {
    let expected = [Fact::SecureBoot(Sb::AlreadyEnabled)];
    for prefix in ["I (42) ", "W (42) ", "D (  42) ", "I ", "I (00:00:01.234) "] {
        let line = format!("{prefix}secure_boot_v2: {SB_ALREADY}");
        assert_eq!(facts_of(&line), expected, "{prefix}");
    }
}

#[test]
fn rom_facts() {
    let analyzer = untrusted("ESP-ROM:esp32s3-20200102\n");
    let id = Text::new(b"esp32s3-20200102");
    assert!(find(&analyzer, Fact::RomIdentity { id }).is_some());
    assert!(facts_of("ESP-ROM:\n").is_empty());

    for (mode, boot_mode) in [
        ("SPI_FAST_FLASH_BOOT", BootMode::SpiFastFlash),
        ("DOWNLOAD(USB/UART0)", BootMode::Download),
        ("ATE_BOOT", BootMode::Other),
    ] {
        let line = format!("rst:0xf (BROWN),boot:0x2b ({mode})");
        let reason = ResetReason::BrownOut;
        assert_eq!(
            facts_of(&line),
            [Fact::Reset { reason, boot_mode, strapping: 0x2B }]
        );
    }
    assert_eq!(facts_of("waiting for download\n"), [Fact::RomWaitingForDownload]);
    assert_eq!(
        facts_of("Guru Meditation Error: Core  0 panic'ed (Synthetic). \r\n"),
        [Fact::Panic { core: 0 }]
    );
}

#[test]
fn partition_rows() {
    let analyzer = untrusted(&partition(7, "ota_0", "OTA app", 0, 0x10, 0x11_0000, 0x10_0000));
    let rows: Vec<_> = analyzer.facts().collect();
    assert_eq!(rows.len(), 1);
    let Fact::Partition(row) = rows[0].fact else {
        panic!("not a partition row: {:?}", rows[0].fact);
    };
    assert_eq!((row.index, row.kind, row.subtype), (7, 0, 0x10));
    assert_eq!((row.offset, row.size), (0x11_0000, 0x10_0000));
    assert_eq!(row.label.as_str(), "ota_0");
    let header = "## Label            Usage          Type ST Offset   Length";
    assert!(facts_of(&info("boot", header)).is_empty());
}

#[test]
fn cut_or_out_of_range_values_yield_nothing() {
    for (tag, message) in [
        ("flash_encrypt", "flash encryption is enabled (1 plaintext"),
        ("flash_encrypt", "flash encryption is enabled (256 plaintext flashes left)"),
        ("flash_encrypt", "flash encryption is enabled (-1 plaintext flashes left)"),
        ("boot", "ESP-IDF  2nd stage bootloader x"),
        ("boot", "chip revision: v0."),
        ("boot", "chip revision: v65536.0"),
        ("boot", "Loaded app from partition at offset 0x"),
        ("boot", "Loaded app from partition at offset 0x123456789"),
        ("boot", "Secure version (from eFuse) = 4294967296"),
        ("app_init", "ELF file SHA256:  00112233aabbccdde..."),
        ("app_init", "ELF file SHA256:  xyz..."),
        ("app_init", "ELF file SHA256:  0123"),
        ("app_init", "Project name:     "),
    ] {
        assert!(facts_of(&info(tag, message)).is_empty(), "{message}");
    }
}

#[test]
fn stored_text_is_bounded_and_sanitized() {
    let analyzer = untrusted(&info("app_init", &format!("Project name:     {}", "n".repeat(40))));
    let record = *analyzer.facts().next().expect("fact");
    let Fact::AppProjectName { name } = record.fact else {
        panic!("unexpected fact {:?}", record.fact);
    };
    assert_eq!(name.as_str(), "n".repeat(32));
    assert!(name.is_truncated());

    let mut analyzer = Analyzer::default();
    analyzer.push_line(b"I (1) app_init: App version:      1\x07.\xff2");
    let version = Text::new(b"1?.?2");
    assert!(find(&analyzer, Fact::AppVersion { version }).is_some());
}

#[test]
fn records_carry_line_boot_and_citation() {
    let analyzer = trusted(&protected_boot());
    let record = find(&analyzer, Fact::SecureBoot(Sb::AlreadyEnabled)).expect("fact");
    // 7 ROM lines, 6 bootloader lines, then the second security line.
    assert_eq!((record.boot, record.line, record.occurrences), (1, 15, 1));
    assert_eq!(record.citation.format, SB_ALREADY);
    assert_eq!(
        record.citation.file,
        "components/bootloader_support/src/secure_boot_v2/secure_boot.c"
    );
    assert_eq!(record.citation.line, 367);
    assert_eq!(record.citation.emitter, Emitter::Bootloader);
    assert_eq!(record.citation.basis, Basis::Source);
}
