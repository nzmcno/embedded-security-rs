//! Findings about `mender.conf`, apart from the servers.

use crate::context::{Context, Dialect, Program, Version};
use crate::document::Value;
use crate::finding::{File, Finding, FindingKind, Place, Severity};
use crate::key::{Key, Plain};
use crate::path::{self, Purpose};
use crate::settings::{finding_with, Settings};
use crate::text::Text;
use crate::{servers, Source};

const MINUTE: i64 = 60;
const DAY: i64 = 24 * 60 * MINUTE;

pub(crate) fn audit<'a>(
    main: Source<'a>,
    fallback: Source<'a>,
    version: Option<Version>,
    report: &mut dyn FnMut(Finding),
) {
    let context = Context {
        program: Program::Client,
        version,
    };
    let settings = Settings::read(context, main, fallback, report);
    verify_keys(&settings, report);
    servers::audit(&settings, report);
    files(&settings, report);
    intervals(&settings, report);
    others(&settings, report);
}

/// `ArtifactVerifyKey` and `ArtifactVerifyKeys`.
fn verify_keys(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let single_key = Key::ArtifactVerifyKey;
    let list_key = Key::ArtifactVerifyKeys;
    let conflict = settings.conflict(single_key, list_key, false);
    if let Some((single, list)) = conflict {
        let kind = FindingKind::VerifyKeysConflict;
        report(finding_with(Severity::High, kind, single, list));
    } else {
        single_key_in_both_files(settings, report);
    }

    let list = settings.list(list_key);
    // Without a conflict, a list in the main file replaces the single key.
    let single = settings
        .text(single_key)
        .filter(|_| conflict.is_some() || list.is_none());
    let mut has_key = false;
    let mut judge = |key, path: Text<'_>, place| {
        has_key = true;
        if path.is_empty() {
            report(Finding::new(
                Severity::High,
                FindingKind::VerifyKeyEmpty,
                place,
            ));
        }
        path::check(key, path, Purpose::Trust, place, report);
    };
    if let Some((path, place)) = single {
        judge(single_key, path, place);
    }
    if let Some((Value::List(paths), list_place)) = list {
        for (path, line) in paths.texts() {
            judge(list_key, path, Place { line, ..list_place });
        }
    }

    if has_key {
        let version = settings.context.version;
        let is_affected = version.map_or(true, |version| {
            (Version::new(4, 0, 0)..Version::new(5, 0, 4)).contains(&version)
        });
        if is_affected {
            let kind = FindingKind::SignatureBypass;
            report(Finding::new(Severity::Medium, kind, Place::NOWHERE));
        }
    } else {
        // A list without strings, or nothing at all.
        let place = list.map_or(Place::NOWHERE, |(_, place)| place);
        if settings.is_undamaged(place) {
            report(Finding::new(Severity::High, FindingKind::Unsigned, place));
        }
    }
}

/// Version 3.5 refuses the single key in both files. Others take that of the main
/// file.
fn single_key_in_both_files(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let place_in = |file| match settings.value_in(file, Key::ArtifactVerifyKey)? {
        (Value::Plain(Plain::Text(text)), place) if !text.is_empty() => Some(place),
        _ => None,
    };
    let is_before_3_5 = settings.context.may_be_before(3, 5, 0);
    let severity = match settings.dialect() {
        Dialect::Go if !is_before_3_5 => Severity::High,
        Dialect::Unknown => Severity::Medium,
        Dialect::Go | Dialect::Cpp => return,
    };
    if place_in(File::Fallback).is_some() {
        if let Some(place) = place_in(File::Main) {
            let kind = FindingKind::VerifyKeysConflict;
            report(Finding::new(severity, kind, place));
        }
    }
}

/// Paths other than those of keys for signatures, and the certificate of the
/// device.
fn files(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    for (key, purpose) in [
        (Key::HttpsClientCertificate, Purpose::Relied),
        (Key::HttpsClientKey, Purpose::Trust),
        (Key::SecurityAuthPrivateKey, Purpose::Trust),
        // A wrong type lets the device accept software for another one.
        (Key::DeviceTypeFile, Purpose::Relied),
        (Key::UpdateLogPath, Purpose::Log),
    ] {
        if let Some((path, place)) = settings.filled_text(key) {
            path::check(key, path, purpose, place, report);
        }
    }
    let certificate = settings.filled_text(Key::HttpsClientCertificate);
    let key = settings.filled_text(Key::HttpsClientKey);
    let only_one = match (certificate, key) {
        (Some((_, place)), None) | (None, Some((_, place))) => Some(place),
        _ => None,
    };
    if let Some(place) = only_one.filter(|_| settings.is_complete()) {
        let kind = FindingKind::ClientCertIncomplete;
        report(Finding::new(Severity::Medium, kind, place));
    }
    let partitions = settings
        .filled_text(Key::RootfsPartA)
        .zip(settings.filled_text(Key::RootfsPartB));
    if let Some(((a, a_place), (b, b_place))) = partitions {
        if a.has_same_chars(b) {
            let kind = FindingKind::SamePartitions;
            report(finding_with(Severity::High, kind, b_place, a_place));
        }
    }
}

fn intervals(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let is_go = settings.dialect() == Dialect::Go;
    for key in [
        Key::UpdatePollInterval,
        Key::InventoryPollInterval,
        Key::RetryPollInterval,
    ] {
        let is_retry = key == Key::RetryPollInterval;
        let (seconds, place) = match settings.number(key) {
            Some(given) => given,
            None if is_retry && has_no_retry_default(settings) => (0, Place::NOWHERE),
            None => continue,
        };
        let (severity, kind) = if seconds == 0 && is_go {
            // The default.
            continue;
        } else if seconds <= 0 && !is_retry {
            // Without an end. Retries stop after a few times.
            (Severity::Medium, FindingKind::PollTooOften(key))
        } else if seconds < MINUTE {
            (Severity::Low, FindingKind::PollTooOften(key))
        } else if key == Key::InventoryPollInterval || seconds <= DAY {
            continue;
        } else if seconds <= 7 * DAY {
            (Severity::Low, FindingKind::PollRare(key))
        } else {
            (Severity::Medium, FindingKind::PollRare(key))
        };
        report(Finding::new(severity, kind, place));
    }
    // Up to 3.5, zero stands for the default.
    if !is_go {
        for key in [Key::StateScriptTimeout, Key::ModuleTimeout] {
            if let Some((seconds, place)) = settings.number(key) {
                if seconds <= 0 {
                    let kind = FindingKind::TimeoutZero(key);
                    report(Finding::new(Severity::Medium, kind, place));
                }
            }
        }
    }
}

/// Some versions retry without a pause if `RetryPollIntervalSeconds` is missing.
/// Before 5.0.0 the client did not use it to ask for updates, or had a default.
fn has_no_retry_default(settings: &Settings<'_>) -> bool {
    let is_affected = settings.context.version.map_or(true, |version| {
        (Version::new(5, 0, 0)..Version::new(5, 0, 5)).contains(&version)
            || version == Version::new(5, 1, 0)
    });
    is_affected && settings.is_complete()
}

/// Settings with a fixed set of values.
fn others(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    if let Some((level, place)) = settings.filled_text(Key::DaemonLogLevel) {
        let known = ["fatal", "error", "warning", "info", "debug", "trace"];
        let is_go = settings.dialect() == Dialect::Go;
        let is_known = if is_go {
            let is = |name: &&str| level.is_ignoring_case(name);
            known.iter().any(is) || ["warn", "panic"].iter().any(is)
        } else {
            known.iter().any(|name| level.is(name))
        };
        if !is_known {
            // Up to 3.5 the client goes on with its default. Newer ones stop.
            let severity = if is_go { Severity::Low } else { Severity::High };
            let kind = FindingKind::ValueUnknown(Key::DaemonLogLevel);
            report(Finding::new(severity, kind, place));
        } else if level.is_ignoring_case("debug") || level.is_ignoring_case("trace") {
            report(Finding::new(Severity::Low, FindingKind::LogVerbose, place));
        }
    }
    // Checked while a file is read, so a value in the main file does not help.
    for file in [File::Main, File::Fallback] {
        let tier = settings.value_in(file, Key::DeviceTier);
        if let Some((Value::Plain(Plain::Text(tier)), place)) = tier {
            if !["standard", "system", "micro"].iter().any(|name| tier.is(name)) {
                let kind = FindingKind::ValueUnknown(Key::DeviceTier);
                report(Finding::new(Severity::High, kind, place));
            }
        }
    }
    if let Some((count, place)) = settings.number(Key::RetryDownloadCount) {
        if !(1..=10_000).contains(&count) {
            let kind = FindingKind::ValueUnknown(Key::RetryDownloadCount);
            report(Finding::new(Severity::Medium, kind, place));
        }
    }
}
