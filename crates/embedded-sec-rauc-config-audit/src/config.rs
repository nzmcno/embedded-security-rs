//! Findings about `system.conf`.

use crate::document::{Document, Report, Settings, State};
use crate::finding::{Finding, FindingKind, Severity};
use crate::key::{FileKind, Key, Section};
use crate::path::{place, Place};
use crate::slots;
use crate::text::Value;
use crate::version::{is_older, RaucVersion};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Loader {
    Barebox,
    Grub,
    Uboot,
    Efi,
    Custom,
    Noop,
}

pub(crate) fn audit(text: &[u8], version: Option<RaucVersion>, report: &mut Report<'_>) {
    let Some(document) = Document::read(text, FileKind::System, version, report) else {
        return;
    };
    document.require(Key::Compatible, 0, report);
    trust(&document, version, report);
    formats(&document, version, report);
    let loader = boot_loader(&document, report);
    system(&document, report);
    let needs_bootname = loader.is_some_and(|loader| loader != Loader::Noop);
    slots::audit(&document, needs_bootname, report);
    services(&document, version, report);
    artifacts(&document, version, report);
    logs(&document, report);
    paths(&document, report);
}

/// Who can sign, and for how long.
fn trust(document: &Document<'_>, version: Option<RaucVersion>, report: &mut Report<'_>) {
    let directory = document.text(Key::KeyringDirectory);
    if document.text(Key::KeyringPath).is_missing() && directory.is_missing() {
        report(Finding::new(Severity::High, FindingKind::KeyringMissing, 0));
    }
    if let State::Set(line, _) = directory {
        report(Finding::new(Severity::Info, FindingKind::KeyringDirectory, line));
    }

    let purpose = document.text(Key::CheckPurpose);
    let is_limited = match purpose {
        State::Missing => false,
        State::Invalid => true,
        State::Set(line, value) => is_limiting_purpose(value, line, version, report),
    };
    // Evaluated in any case, because it has findings of its own.
    let has_names = signer_names(document, report);
    if !is_limited && !has_names {
        let kind = FindingKind::SignersNotLimited;
        report(Finding::new(Severity::Low, kind, purpose.line()));
    }

    match document.flag(Key::CheckCrl) {
        State::Set(line, true) => {
            report(Finding::new(Severity::Info, FindingKind::RevocationListNeeded, line));
        }
        State::Invalid => {}
        off => {
            let kind = FindingKind::RevocationNotChecked;
            report(Finding::new(Severity::Medium, kind, off.line()));
        }
    }
    if let State::Set(line, true) = document.flag(Key::UseBundleSigningTime) {
        report(Finding::new(Severity::Medium, FindingKind::SigningTimeUsed, line));
    }
    if let State::Set(line, true) = document.flag(Key::AllowPartialChain) {
        report(Finding::new(Severity::Low, FindingKind::PartialChain, line));
    }

    let minimum = document.text(Key::MinBundleVersion);
    match minimum.value().map(Value::sem_ver) {
        Some(Some(version)) if version.is_usable_minimum() && !version.is_zero() => {}
        Some(Some(version)) if version.is_usable_minimum() => {
            let kind = FindingKind::OlderBundles;
            report(Finding::new(Severity::Medium, kind, minimum.line()));
        }
        Some(_) => invalid(Key::MinBundleVersion, minimum.line(), report),
        None if minimum.is_missing() => {
            report(Finding::new(Severity::Medium, FindingKind::OlderBundles, 0));
        }
        None => {}
    }
}

fn invalid(key: Key, line: u32, report: &mut Report<'_>) {
    report(Finding::new(Severity::High, FindingKind::ValueInvalid(key), line));
}

/// `false` if the purpose lets any certificate pass and nothing was reported.
fn is_limiting_purpose(
    purpose: Value<'_>,
    line: u32,
    version: Option<RaucVersion>,
    report: &mut Report<'_>,
) -> bool {
    // OpenSSL lets certificates without an extended key usage pass as `smimesign`.
    if purpose.is("smimesign") {
        return false;
    }
    let is_signing =
        purpose.is("codesign") || (purpose.is("codesign-rauc") && !is_older(version, 12));
    if is_signing {
        return true;
    }
    let is_known = purpose.is_one_of(&[
        // Checks nothing, not even what OpenSSL checks without the key.
        "any",
        "sslclient",
        "sslserver",
        "nssslserver",
        "smimeencrypt",
        "crlsign",
        "ocsphelper",
        "timestampsign",
    ]);
    report(if is_known {
        Finding::new(Severity::Medium, FindingKind::PurposeUnsuitable, line)
    } else {
        Finding::new(Severity::High, FindingKind::PurposeUnknown, line)
    });
    true
}

/// `true` if there is a list of names, even one that cannot be read.
fn signer_names(document: &Document<'_>, report: &mut Report<'_>) -> bool {
    let State::Set(line, list) = document.list(Key::AllowedSignerCns) else {
        return document.find(Key::AllowedSignerCns).is_some();
    };
    if list.items().next().is_none() {
        report(Finding::new(Severity::High, FindingKind::SignerListEmpty, line));
        return true;
    }
    let mut unusual: u32 = 0;
    for item in list.items() {
        let first = item.unescaped().next();
        let last = item.unescaped().last();
        let is_space = |byte: Option<u8>| byte.map_or(true, |byte| byte.is_ascii_whitespace());
        if is_space(first) || is_space(last) || item.unescaped().any(|byte| byte == b'*') {
            unusual = unusual.saturating_add(1);
        }
    }
    if unusual > 0 {
        let finding = Finding::new(Severity::Medium, FindingKind::SignerEntryUnusual, line);
        report(finding.counted(unusual));
    }
    true
}

/// Formats of bundles, as bits.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Formats(u8);

impl Formats {
    const NONE: Self = Self(0);
    const PLAIN: Self = Self(1);
    const VERITY: Self = Self(2);
    const CRYPT: Self = Self(4);

    /// All that the version has. An unknown version has all.
    fn default_of(version: Option<RaucVersion>) -> Self {
        if is_older(version, 5) {
            Self::PLAIN
        } else if is_older(version, 7) {
            Self::PLAIN.with(Self::VERITY)
        } else {
            Self::PLAIN.with(Self::VERITY).with(Self::CRYPT)
        }
    }

    const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Reads `bundle-formats`: names that replace the default, or names with `+`
    /// and `-` that change it, separated by spaces.
    fn parse(value: Value<'_>, version: Option<RaucVersion>) -> Option<Self> {
        let default = Self::default_of(version);
        let mut formats = default;
        let mut is_set = false;
        let mut is_changed = false;
        // The longest word is `+verity`.
        let mut word = [0u8; 7];
        let mut len: usize = 0;
        for byte in value.unescaped().chain([b' ']) {
            if byte != b' ' {
                *word.get_mut(len)? = byte;
                len += 1;
                continue;
            }
            let text = word.get(..len)?;
            len = 0;
            let (sign, name) = match text {
                [] => continue,
                [sign @ (b'+' | b'-'), name @ ..] => (Some(*sign), name),
                name => (None, name),
            };
            let format = match name {
                b"plain" => Self::PLAIN,
                b"verity" => Self::VERITY,
                b"crypt" => Self::CRYPT,
                _ => return None,
            };
            if !default.has(format) {
                return None;
            }
            if sign.is_some() {
                is_changed = true;
            } else if !is_set {
                is_set = true;
                formats = Self::NONE;
            }
            formats = if sign == Some(b'-') {
                formats.without(format)
            } else {
                formats.with(format)
            };
        }
        let is_mixed = is_set && is_changed;
        (!is_mixed && formats != Self::NONE).then_some(formats)
    }
}

/// How serious it is to accept, or to be, a plain bundle.
pub(crate) fn plain_severity(version: Option<RaucVersion>) -> Severity {
    // 1.15.2 repaired the check of large plain bundles (CVE-2026-34155).
    match version {
        Some(version) if version >= RaucVersion::new(1, 15, 2) => Severity::Medium,
        _ => Severity::High,
    }
}

fn formats(document: &Document<'_>, version: Option<RaucVersion>, report: &mut Report<'_>) {
    let setting = document.text(Key::BundleFormats);
    let formats = match setting {
        State::Missing => Some(Formats::default_of(version)),
        State::Invalid => None,
        State::Set(line, value) => {
            let formats = Formats::parse(value, version);
            if formats.is_none() {
                invalid(Key::BundleFormats, line, report);
            }
            formats
        }
    };
    let key = document.text(Key::EncryptionKey);
    if let State::Set(line, _) = key {
        report(Finding::new(Severity::Info, FindingKind::DecryptionKeyNamed, line));
    }
    let Some(formats) = formats else {
        return;
    };
    let line = setting.line();
    if formats.has(Formats::PLAIN) {
        report(Finding::new(plain_severity(version), FindingKind::PlainAllowed, line));
    }
    if formats == Formats::CRYPT && key.is_missing() {
        report(Finding::new(Severity::High, FindingKind::DecryptionKeyMissing, line));
    }
    let can_stream = formats.has(Formats::VERITY.with(Formats::CRYPT));
    if can_stream && !is_older(version, 7) {
        report(Finding::new(Severity::Info, FindingKind::Streaming, 0));
    }
}

fn boot_loader(document: &Document<'_>, report: &mut Report<'_>) -> Option<Loader> {
    document.require(Key::Bootloader, 0, report);
    let State::Set(line, value) = document.text(Key::Bootloader) else {
        return None;
    };
    let names = [
        ("barebox", Loader::Barebox),
        ("grub", Loader::Grub),
        ("uboot", Loader::Uboot),
        ("efi", Loader::Efi),
        ("custom", Loader::Custom),
        ("noop", Loader::Noop),
    ];
    let Some((_, loader)) = names.into_iter().find(|(name, _)| value.is(name)) else {
        invalid(Key::Bootloader, line, report);
        return None;
    };
    match loader {
        Loader::Noop => {
            report(Finding::new(Severity::Medium, FindingKind::BootloaderNoop, line));
        }
        Loader::Custom => {
            report(Finding::new(Severity::Low, FindingKind::BootloaderCustom, line));
            document.require(Key::BootloaderCustomBackend, line, report);
        }
        _ => {}
    }
    for (key, needed) in [
        (Key::BareboxStatename, Loader::Barebox),
        (Key::BareboxDtbpath, Loader::Barebox),
        (Key::Grubenv, Loader::Grub),
        (Key::EfiUseBootnext, Loader::Efi),
        (Key::BootloaderCustomBackend, Loader::Custom),
    ] {
        if loader != needed {
            document.refuse(key, line, report);
        }
    }
    if !matches!(loader, Loader::Barebox | Loader::Uboot) {
        for key in [Key::BootAttempts, Key::BootAttemptsPrimary] {
            if document.number(key).value().is_some_and(|number| number > 0) {
                document.refuse(key, line, report);
            }
        }
    }
    if let (Loader::Efi, State::Set(line, false)) = (loader, document.flag(Key::EfiUseBootnext)) {
        report(Finding::new(Severity::Low, FindingKind::BootNextOff, line));
    }
    Some(loader)
}

/// The other keys of the group `system`.
fn system(document: &Document<'_>, report: &mut Report<'_>) {
    if let State::Set(line, false) = document.flag(Key::ActivateInstalled) {
        report(Finding::new(Severity::Info, FindingKind::ActivationManual, line));
    }
    if let State::Set(line, true) = document.flag(Key::PreventLateFallback) {
        report(Finding::new(Severity::Info, FindingKind::LateFallbackPrevented, line));
    }

    let has_dtb = document.flag(Key::VariantDtb).value() == Some(true);
    let dtb = has_dtb.then(|| document.flag(Key::VariantDtb).line());
    let [file, name] = [Key::VariantFile, Key::VariantName].map(|key| {
        let setting = document.text(key);
        setting.value().map(|_| setting.line())
    });
    let mut lines = [dtb, file, name].into_iter().flatten();
    if let (Some(first), Some(second)) = (lines.next(), lines.next()) {
        let finding = Finding::new(Severity::High, FindingKind::VariantConflict, second);
        report(finding.related_to(first));
    }

    let directory = document.text(Key::DataDirectory);
    let (is_per_slot, line) = match document.text(Key::Statusfile) {
        State::Missing => (directory.is_missing(), 0),
        State::Invalid => (false, 0),
        State::Set(line, value) => (value.is("per-slot"), line),
    };
    if is_per_slot && directory.is_missing() {
        report(Finding::new(Severity::Low, FindingKind::StatusPerSlot, line));
    } else if is_per_slot {
        let finding = Finding::new(Severity::High, FindingKind::StatusConflict, line);
        report(finding.related_to(directory.line()));
    }
}

/// Handlers, streaming and automatic installation.
fn services(document: &Document<'_>, version: Option<RaucVersion>, report: &mut Report<'_>) {
    for key in [
        Key::SystemInfoHandler,
        Key::PreInstallHandler,
        Key::PostInstallHandler,
        Key::BootloaderCustomBackend,
    ] {
        if let State::Set(line, _) = document.text(key) {
            report(Finding::new(Severity::Info, FindingKind::HandlerRuns(key), line));
        }
    }
    if let State::Set(line, _) = document.text(Key::AutoinstallPath) {
        report(Finding::new(Severity::Low, FindingKind::Autoinstall, line));
    }

    if let State::Set(line, user) = document.text(Key::SandboxUser) {
        if user.is("root") {
            report(Finding::new(Severity::Medium, FindingKind::SandboxRoot, line));
        }
    }
    let certificate = document.text(Key::TlsCert);
    let key = document.text(Key::TlsKey);
    if let (State::Set(line, _), State::Missing) | (State::Missing, State::Set(line, _)) =
        (certificate, key)
    {
        let kind = FindingKind::ClientCertificateIncomplete;
        report(Finding::new(Severity::Low, kind, line));
    }
    if let State::Set(line, list) = document.list(Key::SendHeaders) {
        let is_known = |item: Value<'_>| {
            let names = ["boot-id", "transaction-id", "machine-id", "serial", "variant", "uptime"];
            item.is_one_of(&names) || (item.is("system-version") && !is_older(version, 15))
        };
        if !list.items().all(is_known) {
            invalid(Key::SendHeaders, line, report);
        }
        if list.items().any(|item| item.is_one_of(&["machine-id", "serial"])) {
            report(Finding::new(Severity::Low, FindingKind::HeadersIdentify, line));
        }
    }
}

fn artifacts(document: &Document<'_>, version: Option<RaucVersion>, report: &mut Report<'_>) {
    let mut first_line = 0;
    let mut count: u32 = 0;
    for repository in document.named(Section::Artifacts) {
        if count == 0 {
            first_line = repository.line;
        }
        count = count.saturating_add(1);
        repository.require(Key::ArtifactsPath, repository.line, report);
        repository.require(Key::ArtifactsType, repository.line, report);
        if let State::Set(line, value) = repository.text(Key::ArtifactsType) {
            let is_known = value.is_one_of(&["files", "trees"])
                || (value.is("composefs") && !is_older(version, 14));
            if !is_known {
                invalid(Key::ArtifactsType, line, report);
            }
        }
        if !repository.text(Key::ArtifactsParentClass).is_missing() {
            repository.refuse(Key::ArtifactsParentClass, 0, report);
        }
        let name = repository.name.strip_prefix(b"artifacts.");
        let slot = document
            .named(Section::Slot)
            .find(|slot| Some(slots::class_of(slot.name)) == name);
        if let Some(slot) = slot {
            let kind = FindingKind::ArtifactsNameTaken;
            let finding = Finding::new(Severity::High, kind, repository.line);
            report(finding.related_to(slot.line));
        }
    }
    if count > 0 {
        let finding = Finding::new(Severity::Info, FindingKind::ArtifactsShared, first_line);
        report(finding.counted(count));
    }
}

fn logs(document: &Document<'_>, report: &mut Report<'_>) {
    for log in document.named(Section::Log) {
        log.require(Key::LogFilename, log.line, report);
        if let State::Set(line, value) = log.text(Key::LogFilename) {
            if !value.0.starts_with(b"/") && document.text(Key::DataDirectory).is_missing() {
                invalid(Key::LogFilename, line, report);
            }
        }
        if let State::Set(line, value) = log.text(Key::LogFormat) {
            if !value.is_one_of(&["readable", "short", "json", "json-pretty"]) {
                invalid(Key::LogFormat, line, report);
            }
        }
        if let State::Set(line, number) = log.number(Key::LogMaxFiles) {
            if !(1..=1000).contains(&number) {
                invalid(Key::LogMaxFiles, line, report);
            }
        }
    }
}

/// Keys with a path: the severity if every user can write there, and whether an
/// unusual place matters.
const PATHS: [(Key, Severity, bool); 15] = [
    (Key::KeyringPath, Severity::High, true),
    (Key::KeyringDirectory, Severity::High, true),
    (Key::SystemInfoHandler, Severity::High, true),
    (Key::PreInstallHandler, Severity::High, true),
    (Key::PostInstallHandler, Severity::High, true),
    (Key::BootloaderCustomBackend, Severity::High, true),
    (Key::VariantFile, Severity::Medium, false),
    (Key::Grubenv, Severity::Medium, false),
    (Key::DataDirectory, Severity::Medium, false),
    (Key::Statusfile, Severity::Medium, false),
    (Key::AutoinstallPath, Severity::Medium, false),
    (Key::EncryptionKey, Severity::Medium, false),
    (Key::TlsKey, Severity::Medium, false),
    (Key::TlsCa, Severity::Medium, false),
    (Key::Mountprefix, Severity::Medium, false),
];

fn paths(document: &Document<'_>, report: &mut Report<'_>) {
    for (key, severity, is_program_or_anchor) in PATHS {
        let State::Set(line, value) = document.text(key) else {
            continue;
        };
        if value.0.starts_with(b"pkcs11:") {
            continue;
        }
        match place(value) {
            Place::Temporary => {
                report(Finding::new(severity, FindingKind::PathTemporary(key), line));
            }
            Place::Unclear => {
                report(Finding::new(Severity::Low, FindingKind::PathUnclear(key), line));
            }
            Place::Other if is_program_or_anchor => {
                report(Finding::new(Severity::Low, FindingKind::PathUnusual(key), line));
            }
            Place::Relative | Place::System | Place::Other => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn formats(value: &str, version: Option<RaucVersion>) -> Option<u8> {
        Formats::parse(Value(value.as_bytes()), version).map(|formats| formats.0)
    }

    #[test]
    fn bundle_formats() {
        for (value, expected) in [
            ("verity", Some(2)),
            ("verity crypt", Some(6)),
            (" plain  verity ", Some(3)),
            ("-plain", Some(6)),
            ("-plain -verity", Some(4)),
            ("+verity", Some(7)),
            (r"verity\scrypt", Some(6)),
            ("-plain -verity -crypt", None),
            ("plain -verity", None),
            ("+crypt verity", None),
            ("verity;crypt", None),
            ("verity\tcrypt", None),
            ("Verity", None),
            ("verityy", None),
            ("+verityy", None),
            ("--plain", None),
            ("+", None),
            (" ", Some(7)),
        ] {
            assert_eq!(formats(value, None), expected, "{value:?}");
        }
    }

    #[test]
    fn formats_of_older_versions() {
        let version = |minor| Some(RaucVersion::new(1, minor, 0));
        assert_eq!(formats("-plain", version(6)), Some(2));
        assert_eq!(formats("crypt", version(6)), None);
        assert_eq!(formats("crypt", version(7)), Some(4));
        assert_eq!(Formats::default_of(version(4)).0, 1);
        assert_eq!(Formats::default_of(version(5)).0, 3);
        assert_eq!(Formats::default_of(version(7)).0, 7);
    }

    #[test]
    fn severity_of_plain() {
        assert_eq!(plain_severity(None), Severity::High);
        assert_eq!(plain_severity(Some(RaucVersion::new(1, 15, 1))), Severity::High);
        assert_eq!(plain_severity(Some(RaucVersion::new(1, 15, 2))), Severity::Medium);
        assert_eq!(plain_severity(Some(RaucVersion::new(1, 16, 0))), Severity::Medium);
    }
}
