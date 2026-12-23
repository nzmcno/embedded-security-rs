//! Findings about a bundle manifest.

use crate::config::plain_severity;
use crate::document::{Document, Named, Report, Settings, State};
use crate::finding::{Finding, FindingKind, Severity};
use crate::key::{FileKind, Key, Section};
use crate::slots::class_of;
use crate::version::{is_older, RaucVersion};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Plain,
    Verity,
    Crypt,
}

pub(crate) fn audit(text: &[u8], version: Option<RaucVersion>, report: &mut Report<'_>) {
    let Some(document) = Document::read(text, FileKind::Manifest, version, report) else {
        return;
    };
    update(&document, report);
    let format = format(&document, version, report);
    programs(&document, report);
    for image in document.named(Section::Image) {
        check_image(image, format, report);
    }
}

fn update(document: &Document<'_>, report: &mut Report<'_>) {
    document.require(Key::UpdateCompatible, 0, report);
    match document.text(Key::UpdateVersion) {
        State::Missing => {
            report(Finding::new(Severity::Low, FindingKind::BundleVersionMissing, 0));
        }
        State::Set(line, value) if value.sem_ver().is_none() => {
            report(Finding::new(Severity::Low, FindingKind::BundleVersionInvalid, line));
        }
        _ => {}
    }
    if let State::Set(line, value) = document.text(Key::MinRaucVersion) {
        // RAUC refuses versions up to 1.13, because they do not know the key.
        let is_valid = value.sem_ver().is_some_and(|version| version.core > [1, 13, 0]);
        if !is_valid {
            let kind = FindingKind::ValueInvalid(Key::MinRaucVersion);
            report(Finding::new(Severity::High, kind, line));
        }
    }
}

/// `None` if the format cannot be read.
fn format(
    document: &Document<'_>,
    version: Option<RaucVersion>,
    report: &mut Report<'_>,
) -> Option<Format> {
    if let State::Set(line, value) = document.raw(Key::CryptKey) {
        if !value.is_empty() {
            report(Finding::new(Severity::Medium, FindingKind::CryptKeyInText, line));
        }
    }
    let setting = document.text(Key::BundleFormat);
    let format = match setting {
        State::Missing => Format::Plain,
        State::Invalid => return None,
        State::Set(_, value) if value.is("plain") => Format::Plain,
        State::Set(_, value) if value.is("verity") => Format::Verity,
        State::Set(_, value) if value.is("crypt") && !is_older(version, 7) => Format::Crypt,
        State::Set(line, _) => {
            let kind = FindingKind::ValueInvalid(Key::BundleFormat);
            report(Finding::new(Severity::High, kind, line));
            return None;
        }
    };
    if format == Format::Plain {
        let severity = plain_severity(version);
        report(Finding::new(severity, FindingKind::PlainBundle, setting.line()));
        for key in [Key::VerityHash, Key::VeritySalt, Key::VeritySize] {
            document.refuse(key, setting.line(), report);
        }
    }
    if format != Format::Crypt {
        document.refuse(Key::CryptKey, setting.line(), report);
    }
    Some(format)
}

/// Programs from the bundle that RAUC starts.
fn programs(document: &Document<'_>, report: &mut Report<'_>) {
    let handler = document.text(Key::HandlerFilename);
    if let State::Set(line, _) = handler {
        report(Finding::new(Severity::Low, FindingKind::BundleHandler, line));
    }
    if let State::Set(line, _) = document.text(Key::HandlerArgs) {
        document.require(Key::HandlerFilename, line, report);
    }

    let mut first_hook = 0;
    if let State::Set(line, list) = document.list(Key::HooksHooks) {
        if list.items().any(|item| !item.is("install-check")) {
            let kind = FindingKind::ValueInvalid(Key::HooksHooks);
            report(Finding::new(Severity::High, kind, line));
        }
        if list.items().any(|item| item.is("install-check")) {
            first_hook = line;
            report(Finding::new(Severity::Low, FindingKind::InstallCheckHook, line));
        }
    }
    let mut slot_line = 0;
    let mut slot_count: u32 = 0;
    for image in document.named(Section::Image) {
        let State::Set(line, list) = image.list(Key::ImageHooks) else {
            continue;
        };
        if list.items().next().is_some() {
            if slot_count == 0 {
                slot_line = line;
            }
            slot_count = slot_count.saturating_add(1);
        }
    }
    if slot_count > 0 {
        let finding = Finding::new(Severity::Info, FindingKind::SlotHooks, slot_line);
        report(finding.counted(slot_count));
    }
    if first_hook == 0 {
        first_hook = slot_line;
    }
    if first_hook > 0 {
        document.require(Key::HooksFilename, first_hook, report);
    }
}

fn check_image(image: &Named<'_>, format: Option<Format>, report: &mut Report<'_>) {
    let mut has_install_hook = false;
    match image.list(Key::ImageHooks) {
        State::Set(line, list) => {
            has_install_hook = list.items().any(|item| item.is("install"));
            let names = ["pre-install", "install", "post-install"];
            if list.items().any(|item| !item.is_one_of(&names)) {
                let kind = FindingKind::ValueInvalid(Key::ImageHooks);
                report(Finding::new(Severity::High, kind, line));
            }
        }
        State::Missing => {}
        // It may be the hook that needs no file.
        State::Invalid => has_install_hook = true,
    }

    // `image.<class>/<artifact>` for an artifact, with a variant behind a dot.
    let is_artifact = class_of(image.name).contains(&b'/');
    let mut is_empty = false;
    if is_artifact {
        image.refuse(Key::ImageType, image.line, report);
    } else if let State::Set(line, value) = image.text(Key::ImageType) {
        is_empty = value.is("emptyfs");
        if is_empty {
            image.refuse(Key::ImageFilename, line, report);
        }
    }
    if !is_empty && !has_install_hook {
        image.require(Key::ImageFilename, image.line, report);
    }
    if let State::Set(line, value) = image.text(Key::ImageFilename) {
        // `rauc bundle` refuses it.
        if value.0.contains(&b'/') {
            let kind = FindingKind::ValueInvalid(Key::ImageFilename);
            report(Finding::new(Severity::High, kind, line));
        }
    }

    let is_converted = [Key::ImageConvert, Key::ImageConverted]
        .into_iter()
        .any(|key| image.find(key).is_some());
    if format == Some(Format::Plain) && (is_artifact || is_converted) {
        let kind = FindingKind::ImageNeedsVerity;
        report(Finding::new(Severity::High, kind, image.line));
    }
}
