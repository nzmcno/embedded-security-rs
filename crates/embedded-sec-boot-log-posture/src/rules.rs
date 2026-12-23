//! Message patterns, each with the place it was taken from.
//!
//! ESP-IDF paths and lines refer to tag v6.1.1 (Apache-2.0). `PRIx32` and `PRIu32` in the
//! source are written `x` and `u` here, the constant suffix `" is not bootable"` is written
//! out, and the crash line, which the source prints in pieces, is joined. Everything else in
//! a format string is verbatim.

use crate::fact::{
    BootMode, Fact, FlashEncryptionMessage as Fe, OtaMessage as Ota, PartitionRow,
    PartitionSlot, ResetReason, SecureBootMessage as Sb, SecurityControl as Control,
};
use crate::prefix::LogLine;
use crate::scan::{field, fixed_hex, last_token, take_dec, take_hex, whole_dec, whole_hex};
use crate::text::Text;

/// What a pattern is based on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Basis {
    /// The format string was read in ESP-IDF source.
    Source,
    /// The line form was read in a log printed in Espressif documentation. Used for ROM
    /// output (no public source) and for messages of older ESP-IDF versions.
    Documentation,
    /// No source was found; the form is an assumption about observed output.
    ObservedAssumption,
}

/// Which image contains the message, according to the ESP-IDF v6.1.1 build files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Emitter {
    /// Chip ROM.
    Rom,
    /// Only the second-stage bootloader.
    Bootloader,
    /// Only the application image.
    Application,
    /// Compiled into the bootloader and the application.
    Either,
}

/// Origin of a message pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Citation {
    /// Path in the ESP-IDF v6.1.1 tree, or `"none"` for an assumption.
    pub file: &'static str,
    /// Line in `file` (0 for an assumption).
    pub line: u16,
    /// Format string, or the general form of a documented line.
    pub format: &'static str,
    /// Image that prints it.
    pub emitter: Emitter,
    /// Kind of evidence.
    pub basis: Basis,
}

#[derive(Clone, Copy)]
enum Shape {
    /// The message equals the format string.
    Exact(Fact),
    /// The message has parameters.
    Parse(fn(&[u8]) -> Option<Fact>),
}

struct Rule {
    /// Log tag; `None` for lines without a log prefix.
    tag: Option<&'static str>,
    shape: Shape,
    citation: Citation,
}

/// A recognised message.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Hit {
    pub(crate) fact: Fact,
    pub(crate) citation: &'static Citation,
}

const INIT: &str = "components/bootloader_support/src/bootloader_init.c";
const UTILITY: &str = "components/bootloader_support/src/bootloader_utility.c";
const START: &str = "components/bootloader/subproject/main/bootloader_start.c";
const SOC: &str = "components/bootloader_support/src/esp32s3/bootloader_esp32s3.c";
const IMAGE: &str = "components/bootloader_support/src/esp_image_format.c";
const FE_BOOT: &str = "components/bootloader_support/src/flash_encryption/flash_encrypt.c";
const FE_COMMON: &str = "components/bootloader_support/src/flash_encrypt.c";
const FE_FEATURES: &str =
    "components/bootloader_support/src/esp32s3/flash_encryption_secure_features.c";
const SB_FEATURES: &str =
    "components/bootloader_support/src/esp32s3/secure_boot_secure_features.c";
const SB_COMMON: &str = "components/bootloader_support/src/secure_boot.c";
const SB_V2: &str = "components/bootloader_support/src/secure_boot_v2/secure_boot.c";
const SB_VERIFY: &str =
    "components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_bootloader.c";
const APP_DESC: &str = "components/esp_app_format/esp_app_desc.c";
const EFUSE_INIT: &str = "components/efuse/src/esp_efuse_startup.c";
const OTA_OPS: &str = "components/app_update/esp_ota_ops.c";
const PANIC: &str = "components/esp_system/panic.c";
const DOC_LOG: &str = "docs/en/security/esp32s3_log.inc";

const VIRTUAL_EFUSES: &str = "eFuse virtual mode is enabled. If Secure boot or Flash encryption is enabled then it does not provide any security. FOR TESTING ONLY!";
const FE_REFUSED: &str = "flash encryption is not enabled, and SECURE_FLASH_REQUIRE_ALREADY_ENABLED is set, refusing to boot.";

const fn exact(
    tag: &'static str,
    format: &'static str,
    file: &'static str,
    line: u16,
    emitter: Emitter,
    fact: Fact,
) -> Rule {
    Rule {
        tag: Some(tag),
        shape: Shape::Exact(fact),
        citation: Citation {
            file,
            line,
            format,
            emitter,
            basis: Basis::Source,
        },
    }
}

const fn parsed(
    tag: &'static str,
    format: &'static str,
    file: &'static str,
    line: u16,
    emitter: Emitter,
    parse: fn(&[u8]) -> Option<Fact>,
) -> Rule {
    Rule {
        tag: Some(tag),
        shape: Shape::Parse(parse),
        citation: Citation {
            file,
            line,
            format,
            emitter,
            basis: Basis::Source,
        },
    }
}

/// Same rule, but known from a log printed in the documentation.
const fn documented(rule: Rule) -> Rule {
    Rule {
        tag: rule.tag,
        shape: rule.shape,
        citation: Citation {
            file: rule.citation.file,
            line: rule.citation.line,
            format: rule.citation.format,
            emitter: rule.citation.emitter,
            basis: Basis::Documentation,
        },
    }
}

const fn plain(
    format: &'static str,
    file: &'static str,
    line: u16,
    emitter: Emitter,
    basis: Basis,
    shape: Shape,
) -> Rule {
    Rule {
        tag: None,
        shape,
        citation: Citation {
            file,
            line,
            format,
            emitter,
            basis,
        },
    }
}

#[rustfmt::skip]
static RULES: &[Rule] = &[
    // ROM and panic handler: no log prefix.
    plain("ESP-ROM:%s", DOC_LOG, 6, Emitter::Rom, Basis::Documentation, Shape::Parse(rom_identity)),
    plain("rst:0x%x (%s),boot:0x%x (%s)", DOC_LOG, 8, Emitter::Rom, Basis::Documentation, Shape::Parse(reset)),
    plain("waiting for download", "none", 0, Emitter::Rom, Basis::ObservedAssumption, Shape::Exact(Fact::RomWaitingForDownload)),
    plain("Guru Meditation Error: Core %d panic'ed (%s). ", PANIC, 361, Emitter::Application, Basis::Source, Shape::Parse(panic_core)),

    // Bootloader identity, partition table, application load.
    parsed("boot", "ESP-IDF %s 2nd stage bootloader", INIT, 124, Emitter::Bootloader, bootloader_version),
    parsed("boot", "chip revision: v%d.%d", INIT, 61, Emitter::Bootloader, chip_revision),
    documented(parsed("boot", "chip revision: %d", DOC_LOG, 17, Emitter::Bootloader, chip_revision_number)),
    parsed("boot", "%2d %-16s %-16s %02x %02x %08x %08x", UTILITY, 261, Emitter::Bootloader, partition_row),
    parsed("boot", "Loaded app from partition at offset 0x%x", UTILITY, 477, Emitter::Bootloader, app_loaded),
    parsed("boot", "Fast booting app from partition at offset 0x%x", UTILITY, 521, Emitter::Bootloader, app_fast_booted),

    // Secure Boot.
    exact("secure_boot_v2", "enabling secure boot v2...", SB_V2, 364, Emitter::Bootloader, Fact::SecureBoot(Sb::EnableStepStarted)),
    exact("secure_boot_v2", "secure boot v2 is already enabled, continuing..", SB_V2, 367, Emitter::Bootloader, Fact::SecureBoot(Sb::AlreadyEnabled)),
    exact("secure_boot_v2", "secure boot is not enabled, and SECURE_BOOT_REQUIRE_ALREADY_ENABLED is set, refusing to boot.", SB_V2, 372, Emitter::Bootloader, Fact::SecureBoot(Sb::RefusedNotEnabled)),
    exact("secure_boot_v2", "Secure boot permanently enabled", SB_V2, 405, Emitter::Bootloader, Fact::SecureBoot(Sb::PermanentlyEnabled)),
    exact("boot", "Secure boot permanently enabled", UTILITY, 742, Emitter::Bootloader, Fact::SecureBoot(Sb::PermanentlyEnabled)),
    parsed("boot", "Secure Boot v2 failed (%d)", UTILITY, 692, Emitter::Bootloader, secure_boot_failed),
    exact("secure_boot_v2", "Secure boot V2 is not enabled yet and eFuse digest keys are not set", SB_VERIFY, 132, Emitter::Bootloader, Fact::SecureBoot(Sb::NotYetEnabled)),
    exact("secure_boot_v2", "Signature verified successfully!", SB_VERIFY, 195, Emitter::Bootloader, Fact::SecureBoot(Sb::SignatureAccepted)),
    exact("secure_boot_v2", "Secure Boot V2 verification failed.", SB_VERIFY, 192, Emitter::Either, Fact::SecureBoot(Sb::SignatureRejected)),
    exact("esp_image", "Verifying image signature...", IMAGE, 1131, Emitter::Either, Fact::SecureBoot(Sb::SignatureCheckStarted)),
    exact("esp_image", "Secure boot signature verification failed", IMAGE, 1095, Emitter::Either, Fact::SecureBoot(Sb::SignatureRejected)),
    exact("secure_boot", "Mismatch in secure boot settings: the app config is enabled but eFuse not", SB_COMMON, 186, Emitter::Application, Fact::SecureBoot(Sb::AppConfigWithoutEfuse)),

    // Flash encryption.
    exact("boot", "Checking flash encryption...", UTILITY, 715, Emitter::Bootloader, Fact::FlashEncryption(Fe::CheckStarted)),
    parsed("flash_encrypt", "flash encryption is enabled (%d plaintext flashes left)", FE_BOOT, 96, Emitter::Bootloader, flash_encryption_enabled),
    exact("flash_encrypt", "Setting CRYPT_CNT for permanent encryption", FE_BOOT, 518, Emitter::Bootloader, Fact::FlashEncryption(Fe::SettingPermanent)),
    exact("flash_encrypt", "Flash encryption completed", FE_BOOT, 535, Emitter::Bootloader, Fact::FlashEncryption(Fe::Completed)),
    exact("boot", "Resetting with flash encryption enabled...", UTILITY, 781, Emitter::Bootloader, Fact::FlashEncryption(Fe::ResettingToApply)),
    exact("boot", FE_REFUSED, UTILITY, 719, Emitter::Bootloader, Fact::FlashEncryption(Fe::RefusedNotEnabled)),
    exact("flash_encrypt", FE_REFUSED, FE_BOOT, 129, Emitter::Bootloader, Fact::FlashEncryption(Fe::RefusedNotEnabled)),
    parsed("flash_encrypt", "Flash Encryption cannot be enabled (CRYPT_CNT (%d) is write protected)", FE_BOOT, 76, Emitter::Bootloader, flash_encryption_blocked),
    parsed("boot", "Initialization of Flash Encryption key failed (%d)", UTILITY, 729, Emitter::Bootloader, flash_encryption_key_failed),
    parsed("boot", "Encryption flash contents failed (%d)", UTILITY, 749, Emitter::Bootloader, flash_encryption_contents_failed),
    parsed("boot", "Enabling of Flash encryption failed (%d)", UTILITY, 755, Emitter::Bootloader, flash_encryption_enable_failed),
    exact("flash_encrypt", "Flash encryption eFuse bit was not enabled in bootloader but CONFIG_SECURE_FLASH_ENC_ENABLED is on", FE_COMMON, 40, Emitter::Application, Fact::FlashEncryption(Fe::AppConfigWithoutEfuse)),
    exact("flash_encrypt", "Flash encryption mode is DEVELOPMENT (not secure)", FE_COMMON, 74, Emitter::Application, Fact::FlashEncryption(Fe::ModeDevelopment)),
    exact("flash_encrypt", "Flash encryption mode is RELEASE", FE_COMMON, 77, Emitter::Application, Fact::FlashEncryption(Fe::ModeRelease)),
    exact("flash_encrypt", "Flash encryption error: app is set for RELEASE, but efuses are DEVELOPMENT (device is not secure). See Flash Encryption docs to transition.", FE_COMMON, 72, Emitter::Application, Fact::FlashEncryption(Fe::ReleaseAppOnDevelopmentEfuses)),

    // Skipped hardening steps and emulated eFuses.
    exact("flash_encrypt", "Not disabling UART bootloader encryption", FE_FEATURES, 23, Emitter::Bootloader, Fact::ControlLeftOpen(Control::DownloadModeEncryption)),
    exact("flash_encrypt", "Not disabling UART bootloader cache - SECURITY COMPROMISED", FE_FEATURES, 31, Emitter::Bootloader, Fact::ControlLeftOpen(Control::DownloadModeCache)),
    exact("flash_encrypt", "Not disabling JTAG - SECURITY COMPROMISED", FE_FEATURES, 39, Emitter::Bootloader, Fact::ControlLeftOpen(Control::Jtag)),
    exact("secure_boot", "Not disabling JTAG - SECURITY COMPROMISED", SB_FEATURES, 44, Emitter::Either, Fact::ControlLeftOpen(Control::Jtag)),
    exact("secure_boot", "UART ROM Download mode kept enabled - SECURITY COMPROMISED", SB_FEATURES, 35, Emitter::Either, Fact::ControlLeftOpen(Control::RomDownloadMode)),
    exact("secure_boot", "Allowing read disabling of additional efuses - SECURITY COMPROMISED", SB_FEATURES, 65, Emitter::Either, Fact::ControlLeftOpen(Control::EfuseReadProtection)),
    parsed("secure_boot_v2", "Unused key digest slot (%d) left un-revoked due to the config SECURE_BOOT_ALLOW_UNUSED_DIGEST_SLOTS", SB_V2, 354, Emitter::Bootloader, digest_slot_not_revoked),
    parsed("secure_boot", "Unused SECURE_BOOT_DIGEST%d should be revoked. It will not be fixed due to the config", SB_COMMON, 141, Emitter::Application, digest_slot_not_fixed),
    exact("boot.esp32s3", VIRTUAL_EFUSES, SOC, 165, Emitter::Bootloader, Fact::VirtualEfuses),
    exact("efuse_init", VIRTUAL_EFUSES, EFUSE_INIT, 61, Emitter::Application, Fact::VirtualEfuses),
    exact("flash_encrypt", "Flash encryption not really completed. Must disable virtual efuses", FE_BOOT, 538, Emitter::Bootloader, Fact::VirtualEfuses),

    // Boot selection, OTA and rollback.
    exact("boot", "Enabled a check secure version of app for anti rollback", UTILITY, 425, Emitter::Bootloader, Fact::Ota(Ota::AntiRollbackChecked)),
    parsed("boot", "Secure version (from eFuse) = %u", UTILITY, 426, Emitter::Bootloader, efuse_secure_version),
    exact("boot", "otadata[0..1] in initial state", UTILITY, 430, Emitter::Bootloader, Fact::Ota(Ota::OtadataInitial)),
    exact("boot", "ota data partition invalid, falling back to factory", UTILITY, 457, Emitter::Bootloader, Fact::Ota(Ota::OtadataInvalidUsingFactory)),
    exact("boot", "ota data partition invalid and no factory, will try all partitions", UTILITY, 460, Emitter::Bootloader, Fact::Ota(Ota::OtadataInvalidNoFactory)),
    exact("boot", "Defaulting to factory image", UTILITY, 409, Emitter::Bootloader, Fact::Ota(Ota::DefaultingToFactory)),
    exact("boot", "No factory image, trying OTA 0", UTILITY, 412, Emitter::Bootloader, Fact::Ota(Ota::TryingOta0)),
    exact("boot", "Factory app partition is not bootable", UTILITY, 295, Emitter::Bootloader, Fact::Ota(Ota::NotBootable { slot: PartitionSlot::Factory })),
    exact("boot", "Factory test app partition is not bootable", UTILITY, 298, Emitter::Bootloader, Fact::Ota(Ota::NotBootable { slot: PartitionSlot::Test })),
    parsed("boot", "OTA app partition slot %d is not bootable", UTILITY, 301, Emitter::Bootloader, ota_slot_not_bootable),
    exact("boot", "No bootable app partitions in the partition table", UTILITY, 623, Emitter::Bootloader, Fact::Ota(Ota::NoBootableApp)),
    exact("boot", "Detect a condition of the factory reset", START, 98, Emitter::Bootloader, Fact::Ota(Ota::FactoryResetTriggered)),
    exact("boot", "Detect a boot condition of the test firmware", START, 121, Emitter::Bootloader, Fact::Ota(Ota::TestAppTriggered)),
    exact("esp_ota_ops", "Running app has not confirmed state (ESP_OTA_IMG_PENDING_VERIFY)", OTA_OPS, 182, Emitter::Application, Fact::Ota(Ota::PendingVerify)),
    exact("esp_ota_ops", "Rollback to previously worked partition.", OTA_OPS, 1210, Emitter::Application, Fact::Ota(Ota::RolledBack)),
    exact("esp_ota_ops", "Rollback is not possible, do not have any suitable apps in slots", OTA_OPS, 1201, Emitter::Application, Fact::Ota(Ota::RollbackImpossible)),
    exact("esp_ota_ops", "This a new partition can not be booted due to a secure version is lower than stored in efuse. Partition will be erased.", OTA_OPS, 834, Emitter::Application, Fact::Ota(Ota::SecureVersionTooLow)),

    // Application description.
    parsed("app_init", "Project name:     %s", APP_DESC, 134, Emitter::Application, project_name),
    parsed("app_init", "App version:      %s", APP_DESC, 137, Emitter::Application, app_version),
    parsed("app_init", "Secure version:   %u", APP_DESC, 140, Emitter::Application, app_secure_version),
    parsed("app_init", "Compile time:     %s %s", APP_DESC, 143, Emitter::Application, compile_time),
    parsed("app_init", "ELF file SHA256:  %s...", APP_DESC, 147, Emitter::Application, elf_sha256),
    parsed("app_init", "ESP-IDF:          %s", APP_DESC, 148, Emitter::Application, app_idf_version),
    parsed("efuse_init", "Chip rev:         v%d.%d", EFUSE_INIT, 53, Emitter::Application, app_chip_revision),
    // The same block under the tag older ESP-IDF versions used.
    documented(parsed("cpu_start", "Project name:     %s", DOC_LOG, 110, Emitter::Application, project_name)),
    documented(parsed("cpu_start", "App version:      %s", DOC_LOG, 111, Emitter::Application, app_version)),
    documented(parsed("cpu_start", "Compile time:     %s %s", DOC_LOG, 112, Emitter::Application, compile_time)),
    documented(parsed("cpu_start", "ELF file SHA256:  %s...", DOC_LOG, 113, Emitter::Application, elf_sha256)),
    documented(parsed("cpu_start", "ESP-IDF:          %s", DOC_LOG, 114, Emitter::Application, app_idf_version)),
];

/// Tags used by code that runs in the second-stage bootloader. Some are also used by the
/// application, so they never prove that the bootloader is running.
///
/// From the `ESP_LOG_ATTR_TAG` lines under `components/bootloader_support`,
/// `components/bootloader/subproject/main` and `components/efuse/src`.
const BOOTLOADER_TAGS: [&str; 12] = [
    "boot",
    "boot.esp32s3",
    "boot_comm",
    "bootloader_flash",
    "bootloader_mmap",
    "efuse",
    "esp_image",
    "flash_encrypt",
    "flash_parts",
    "qio_mode",
    "secure_boot",
    "secure_boot_v2",
];

/// `true` when the bootloader uses `tag`.
pub(crate) fn is_bootloader_tag(tag: &[u8]) -> bool {
    BOOTLOADER_TAGS.iter().any(|t| t.as_bytes() == tag)
}

/// Every citation behind the pattern table, for audit reports.
pub fn citations() -> impl Iterator<Item = &'static Citation> {
    RULES.iter().map(|rule| &rule.citation)
}

/// Recognises a cleaned line.
pub(crate) fn lookup(text: &[u8], log: Option<&LogLine<'_>>) -> Option<Hit> {
    let (tag, message) = match log {
        Some(line) => (Some(line.tag), line.message),
        None => (None, text),
    };
    RULES.iter().find_map(|rule| {
        if rule.tag.map(str::as_bytes) != tag {
            return None;
        }
        let fact = match rule.shape {
            Shape::Exact(fact) if message == rule.citation.format.as_bytes() => fact,
            Shape::Exact(_) => return None,
            Shape::Parse(parse) => parse(message)?,
        };
        Some(Hit {
            fact,
            citation: &rule.citation,
        })
    })
}

fn rom_identity(line: &[u8]) -> Option<Fact> {
    let id = field(line, b"ESP-ROM:")?;
    Some(Fact::RomIdentity { id: Text::new(id) })
}

fn reset(line: &[u8]) -> Option<Fact> {
    let (code, rest) = take_hex(line.strip_prefix(b"rst:0x")?)?;
    let rest = rest.strip_prefix(b" (")?;
    let close = rest.iter().position(|b| *b == b')')?;
    let rest = rest.get(close..)?.strip_prefix(b"),boot:0x")?;
    let (strapping, rest) = take_hex(rest)?;
    let mode = rest.strip_prefix(b" (")?.strip_suffix(b")")?;
    let boot_mode = if mode == b"SPI_FAST_FLASH_BOOT" {
        BootMode::SpiFastFlash
    } else if mode.starts_with(b"DOWNLOAD") {
        BootMode::Download
    } else {
        BootMode::Other
    };
    Some(Fact::Reset {
        reason: ResetReason::from_code(u8::try_from(code).ok()?),
        boot_mode,
        strapping,
    })
}

fn panic_core(line: &[u8]) -> Option<Fact> {
    // The core number is padded to two columns.
    let rest = line
        .strip_prefix(b"Guru Meditation Error: Core ")?
        .trim_ascii_start();
    let (core, rest) = take_dec(rest)?;
    rest.strip_prefix(b" panic'ed (")?;
    Some(Fact::Panic {
        core: u8::try_from(core).ok()?,
    })
}

fn bootloader_version(message: &[u8]) -> Option<Fact> {
    let version = message
        .strip_prefix(b"ESP-IDF ")?
        .strip_suffix(b" 2nd stage bootloader")?;
    if version.is_empty() {
        return None;
    }
    Some(Fact::BootloaderIdfVersion {
        version: Text::new(version),
    })
}

/// `v<major>.<minor>` and nothing else.
fn revision(value: &[u8]) -> Option<Fact> {
    let (major, rest) = take_dec(value.strip_prefix(b"v")?)?;
    let minor = whole_dec(rest.strip_prefix(b".")?)?;
    Some(Fact::ChipRevision {
        major: u16::try_from(major).ok()?,
        minor: Some(u16::try_from(minor).ok()?),
    })
}

fn chip_revision(message: &[u8]) -> Option<Fact> {
    revision(field(message, b"chip revision:")?)
}

fn app_chip_revision(message: &[u8]) -> Option<Fact> {
    revision(field(message, b"Chip rev:")?)
}

fn chip_revision_number(message: &[u8]) -> Option<Fact> {
    let major = whole_dec(field(message, b"chip revision:")?)?;
    Some(Fact::ChipRevision {
        major: u16::try_from(major).ok()?,
        minor: None,
    })
}

fn partition_row(message: &[u8]) -> Option<Fact> {
    const LABEL: usize = 16;
    let (index, rest) = take_dec(message.trim_ascii_start())?;
    let rest = rest.strip_prefix(b" ")?;
    let (rest, size) = last_token(rest)?;
    let (rest, offset) = last_token(rest)?;
    let (rest, subtype) = last_token(rest)?;
    let (rest, kind) = last_token(rest)?;
    // What is left is the padded label, one space and the padded usage text.
    let (label, usage) = rest.split_at_checked(LABEL)?;
    if usage.strip_prefix(b" ")?.trim_ascii().is_empty() {
        return None;
    }
    Some(Fact::Partition(PartitionRow {
        index: u8::try_from(index).ok()?,
        label: Text::new(label.trim_ascii_end()),
        kind: u8::try_from(fixed_hex(kind, 2)?).ok()?,
        subtype: u8::try_from(fixed_hex(subtype, 2)?).ok()?,
        offset: fixed_hex(offset, 8)?,
        size: fixed_hex(size, 8)?,
    }))
}

fn app_loaded(message: &[u8]) -> Option<Fact> {
    let offset = message.strip_prefix(b"Loaded app from partition at offset 0x")?;
    Some(Fact::AppPartitionLoaded {
        offset: whole_hex(offset)?,
        fast_boot: false,
    })
}

fn app_fast_booted(message: &[u8]) -> Option<Fact> {
    let offset = message.strip_prefix(b"Fast booting app from partition at offset 0x")?;
    Some(Fact::AppPartitionLoaded {
        offset: whole_hex(offset)?,
        fast_boot: true,
    })
}

/// `<start>(<error code>)`, the code possibly negative. Returns `fact` on a match.
fn failure(message: &[u8], start: &[u8], fact: Fact) -> Option<Fact> {
    let code = message
        .strip_prefix(start)?
        .strip_prefix(b" (")?
        .strip_suffix(b")")?;
    whole_dec(code.strip_prefix(b"-").unwrap_or(code))?;
    Some(fact)
}

fn secure_boot_failed(message: &[u8]) -> Option<Fact> {
    let fact = Fact::SecureBoot(Sb::EnableFailed);
    failure(message, b"Secure Boot v2 failed", fact)
}

fn flash_encryption_key_failed(message: &[u8]) -> Option<Fact> {
    let fact = Fact::FlashEncryption(Fe::EnableFailed);
    failure(message, b"Initialization of Flash Encryption key failed", fact)
}

fn flash_encryption_contents_failed(message: &[u8]) -> Option<Fact> {
    let fact = Fact::FlashEncryption(Fe::EnableFailed);
    failure(message, b"Encryption flash contents failed", fact)
}

fn flash_encryption_enable_failed(message: &[u8]) -> Option<Fact> {
    let fact = Fact::FlashEncryption(Fe::EnableFailed);
    failure(message, b"Enabling of Flash encryption failed", fact)
}

fn flash_encryption_enabled(message: &[u8]) -> Option<Fact> {
    let left = message
        .strip_prefix(b"flash encryption is enabled (")?
        .strip_suffix(b" plaintext flashes left)")?;
    Some(Fact::FlashEncryption(Fe::Enabled {
        plaintext_flashes_left: u8::try_from(whole_dec(left)?).ok()?,
    }))
}

fn flash_encryption_blocked(message: &[u8]) -> Option<Fact> {
    let count = message
        .strip_prefix(b"Flash Encryption cannot be enabled (CRYPT_CNT (")?
        .strip_suffix(b") is write protected)")?;
    whole_dec(count)?;
    Some(Fact::FlashEncryption(Fe::CannotEnable))
}

/// Printed by the bootloader when it enables Secure Boot.
fn digest_slot_not_revoked(message: &[u8]) -> Option<Fact> {
    let slot = message
        .strip_prefix(b"Unused key digest slot (")?
        .strip_suffix(b") left un-revoked due to the config SECURE_BOOT_ALLOW_UNUSED_DIGEST_SLOTS")?;
    whole_dec(slot)?;
    Some(Fact::ControlLeftOpen(Control::UnusedDigestSlot))
}

/// Printed by the application at every start.
fn digest_slot_not_fixed(message: &[u8]) -> Option<Fact> {
    let slot = message
        .strip_prefix(b"Unused SECURE_BOOT_DIGEST")?
        .strip_suffix(b" should be revoked. It will not be fixed due to the config")?;
    whole_dec(slot)?;
    Some(Fact::ControlLeftOpen(Control::UnusedDigestSlot))
}

fn efuse_secure_version(message: &[u8]) -> Option<Fact> {
    let version = message.strip_prefix(b"Secure version (from eFuse) = ")?;
    Some(Fact::Ota(Ota::EfuseSecureVersion {
        version: whole_dec(version)?,
    }))
}

fn ota_slot_not_bootable(message: &[u8]) -> Option<Fact> {
    let slot = message
        .strip_prefix(b"OTA app partition slot ")?
        .strip_suffix(b" is not bootable")?;
    Some(Fact::Ota(Ota::NotBootable {
        slot: PartitionSlot::Ota(u8::try_from(whole_dec(slot)?).ok()?),
    }))
}

fn project_name(message: &[u8]) -> Option<Fact> {
    let name = Text::new(field(message, b"Project name:")?);
    Some(Fact::AppProjectName { name })
}

fn app_version(message: &[u8]) -> Option<Fact> {
    let version = Text::new(field(message, b"App version:")?);
    Some(Fact::AppVersion { version })
}

fn app_secure_version(message: &[u8]) -> Option<Fact> {
    let version = whole_dec(field(message, b"Secure version:")?)?;
    Some(Fact::AppSecureVersion { version })
}

fn compile_time(message: &[u8]) -> Option<Fact> {
    let time = Text::new(field(message, b"Compile time:")?);
    Some(Fact::AppCompileTime { time })
}

fn elf_sha256(message: &[u8]) -> Option<Fact> {
    let hex = field(message, b"ELF file SHA256:")?.strip_suffix(b"...")?;
    if hex.is_empty() || hex.len() > 16 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    Some(Fact::AppElfSha256Prefix {
        hex: Text::new(hex),
    })
}

fn app_idf_version(message: &[u8]) -> Option<Fact> {
    let version = Text::new(field(message, b"ESP-IDF:")?);
    Some(Fact::AppIdfVersion { version })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clean::MAX_LINE;

    #[test]
    fn exact_rules_match_their_own_format() {
        for rule in RULES {
            let Shape::Exact(fact) = rule.shape else {
                continue;
            };
            let message = rule.citation.format.as_bytes();
            let line = LogLine {
                is_info: true,
                tag: rule.tag.unwrap_or("").as_bytes(),
                message,
            };
            let hit = lookup(message, rule.tag.map(|_| &line)).expect("rule matches itself");
            assert_eq!(hit.fact, fact);
            assert_eq!(hit.citation, &rule.citation);
        }
    }

    #[test]
    fn citations_are_complete() {
        assert_eq!(citations().count(), RULES.len());
        let mut assumptions = 0;
        for citation in citations() {
            assert!(!citation.format.is_empty());
            // Room for the prefix, or the line would always be cut.
            assert!(citation.format.len() + 48 <= MAX_LINE);
            if citation.basis == Basis::ObservedAssumption {
                assumptions += 1;
                assert_eq!((citation.file, citation.line), ("none", 0));
            } else {
                assert!(citation.line > 0);
                assert!(
                    citation.file.starts_with("components/") || citation.file.starts_with("docs/")
                );
            }
        }
        assert_eq!(assumptions, 1);
    }

    #[test]
    fn reset_line_forms() {
        assert_eq!(
            reset(b"rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)"),
            Some(Fact::Reset {
                reason: ResetReason::PowerOn,
                boot_mode: BootMode::SpiFastFlash,
                strapping: 8,
            })
        );
        assert_eq!(
            reset(b"rst:0x15 (USB_UART_CHIP_RESET),boot:0x0 (DOWNLOAD(USB/UART0))"),
            Some(Fact::Reset {
                reason: ResetReason::UsbUart,
                boot_mode: BootMode::Download,
                strapping: 0,
            })
        );
        for bad in [
            &b"rst:0x"[..],
            b"rst:0x1",
            b"rst:0x1 (POWERON)",
            b"rst:0x1 (POWERON),boot:0x8",
            b"rst:0x1 (POWERON),boot:0x8 (SPI_FAST",
            b"rst:0x100 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)",
        ] {
            assert_eq!(reset(bad), None);
        }
    }

    #[test]
    fn partition_row_columns() {
        // "%2d %-16s %-16s %02x %02x %08x %08x" with a 16-character label and with a usage
        // text longer than its column.
        let full = partition_row(b" 3 abcdefghijklmnop Unknown data     01 ff 00010000 00001000");
        let Some(Fact::Partition(row)) = full else {
            panic!("row not recognised");
        };
        assert_eq!(row.label.as_str(), "abcdefghijklmnop");
        assert_eq!((row.index, row.kind, row.subtype), (3, 1, 0xFF));
        assert_eq!((row.offset, row.size), (0x1_0000, 0x1000));

        let long = b"12 ptable           primary partition_table 03 00 00008000 00001000";
        let Some(Fact::Partition(row)) = partition_row(long) else {
            panic!("row not recognised");
        };
        assert_eq!((row.index, row.label.as_str()), (12, "ptable"));

        for bad in [
            &b"## Label            Usage          Type ST Offset   Length"[..],
            b" 0 nvs              WiFi data        01 02 0000a000 0000600",
            b" 0 nvs              WiFi data        1 02 0000a000 00006000",
            b" 0 nvs WiFi data 01 02 0000a000 00006000",
            b" 0 nvs                               01 02 0000a000 00006000",
            b"256 nvs              WiFi data        01 02 0000a000 00006000",
        ] {
            assert_eq!(partition_row(bad), None);
        }
    }

    #[test]
    fn panic_core_padding() {
        assert_eq!(
            panic_core(b"Guru Meditation Error: Core  1 panic'ed (LoadProhibited). text"),
            Some(Fact::Panic { core: 1 })
        );
        assert_eq!(panic_core(b"Guru Meditation Error: Core"), None);
    }

    #[test]
    fn bootloader_tags() {
        assert!(is_bootloader_tag(b"boot") && is_bootloader_tag(b"secure_boot_v2"));
        assert!(!is_bootloader_tag(b"cpu_start") && !is_bootloader_tag(b"bootx"));
        assert!(!is_bootloader_tag(b""));
    }
}
