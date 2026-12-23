//! Findings about `mender-connect.conf`: terminal, file transfer, port
//! forwarding.

use crate::context::{Context, Program, Version};
use crate::finding::{Finding, FindingKind, Place, Severity};
use crate::key::Key;
use crate::path::{self, Directory, Purpose};
use crate::settings::Settings;
use crate::{servers, Source};

/// Limits for a session that are longer than this are reported.
const LONG_INACTIVITY: i64 = 60 * 60;
const LONG_SESSION: i64 = 24 * 60 * 60;

pub(crate) fn audit<'a>(
    main: Source<'a>,
    fallback: Source<'a>,
    version: Option<Version>,
    report: &mut dyn FnMut(Finding),
) {
    let context = Context {
        program: Program::Connect,
        version,
    };
    let settings = Settings::read(context, main, fallback, report);
    servers::audit(&settings, report);
    terminal(&settings, report);
    // Version 1.0 has only the terminal.
    if version.map_or(true, |version| version >= Version::new(1, 1, 0)) {
        file_transfer(&settings, report);
        port_forwarding(&settings, report);
    }
}

/// Whether something is on that has a setting to turn it off, and where the text
/// says so. `None` if it is off or unknown.
fn place_if_on(settings: &Settings<'_>, disable: Key) -> Option<Place> {
    match settings.flag(disable) {
        Some((is_off, place)) => (!is_off).then_some(place),
        None => settings.is_complete().then_some(Place::NOWHERE),
    }
}

fn terminal(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let user = settings.text(Key::User);
    let is_user_missing = match user {
        Some((user, _)) => user.is_empty(),
        None => settings.is_complete(),
    };
    if is_user_missing {
        // The program wants a user even if the terminal is off.
        let place = user.map_or(Place::NOWHERE, |(_, place)| place);
        report(Finding::new(
            Severity::Medium,
            FindingKind::UserMissing,
            place,
        ));
    }
    if let Some((command, place)) = settings.filled_text(Key::ShellCommand) {
        path::check(Key::ShellCommand, command, Purpose::Trust, place, report);
    }
    if matches!(settings.flag(Key::TerminalDisable), Some((true, _))) {
        return;
    }
    match user {
        // Reported also if it is not known whether the terminal is on.
        Some((name, place)) if name.is("root") => {
            report(Finding::new(
                Severity::High,
                FindingKind::TerminalRoot,
                place,
            ));
        }
        _ => {
            if let Some(place) = place_if_on(settings, Key::TerminalDisable) {
                report(Finding::new(Severity::Info, FindingKind::TerminalOn, place));
            }
        }
    }
    sessions(settings, report);
}

fn sessions(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let limit = |key| settings.number(key).filter(|(seconds, _)| *seconds > 0);
    let after = limit(Key::SessionsExpireAfter);
    let after_idle = limit(Key::SessionsExpireAfterIdle);
    let stop_expired = settings.flag(Key::SessionsStopExpired);
    // Since 3.0 sessions end by default, and there is a limit if none is given.
    let lacks_defaults = settings.context.may_be_before(3, 0, 0) && settings.is_complete();
    let is_endless = match stop_expired {
        Some((false, _)) => true,
        Some((true, _)) => lacks_defaults && after.is_none() && after_idle.is_none(),
        None => lacks_defaults,
    };
    if is_endless {
        let place = stop_expired.map_or(Place::NOWHERE, |(_, place)| place);
        let kind = FindingKind::SessionNoLimit;
        report(Finding::new(Severity::Medium, kind, place));
        return;
    }
    if let (Some((_, place)), Some(_)) = (after, after_idle) {
        let kind = FindingKind::SessionIdleOnly;
        report(Finding::new(Severity::Low, kind, place));
    }
    // The limit that counts.
    let (key, limit, longest) = match after_idle {
        Some(limit) => (Key::SessionsExpireAfterIdle, Some(limit), LONG_INACTIVITY),
        None => (Key::SessionsExpireAfter, after, LONG_SESSION),
    };
    if let Some((seconds, place)) = limit {
        if seconds > longest {
            let kind = FindingKind::SessionLong(key);
            report(Finding::new(Severity::Low, kind, place));
        }
    }
}

fn file_transfer(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    if matches!(settings.flag(Key::FileTransferDisable), Some((true, _))) {
        return;
    }
    match settings.flag(Key::LimitsEnabled) {
        Some((true, place)) => limits(settings, place, report),
        Some((false, place)) => {
            let kind = FindingKind::FilesNoLimits;
            report(Finding::new(Severity::High, kind, place));
        }
        None if settings.is_complete() => {
            let kind = FindingKind::FilesNoLimits;
            report(Finding::new(Severity::High, kind, Place::NOWHERE));
        }
        None => {}
    }
}

/// What the limits allow. `enabled` is the place that turns them on.
fn limits(settings: &Settings<'_>, enabled: Place, report: &mut dyn FnMut(Finding)) {
    let mut add = |severity, kind, place| report(Finding::new(severity, kind, place));
    match settings.text(Key::LimitsChroot) {
        Some((path, place)) => {
            let key = Key::LimitsChroot;
            let directory = path::directory(path);
            if path.is_empty() || directory == Directory::Root {
                add(Severity::High, FindingKind::FilesRootOpen, place);
            } else {
                match directory {
                    Directory::Relative | Directory::Unclear => {
                        add(Severity::Medium, FindingKind::PathUnclear(key), place);
                    }
                    Directory::Temporary => {
                        add(Severity::Low, FindingKind::PathTemporary(key), place);
                    }
                    Directory::System => {
                        add(Severity::Medium, FindingKind::FilesSystemPlace, place);
                    }
                    Directory::Root | Directory::Shared | Directory::Other => {}
                }
                if settings.context.may_be_before(3, 1, 1) {
                    add(Severity::Medium, FindingKind::ChrootCheckOld, place);
                }
            }
        }
        None if settings.is_complete() => {
            add(Severity::High, FindingKind::FilesRootOpen, enabled);
        }
        None => {}
    }
    for (key, severity, kind) in [
        (
            Key::LimitsAllowOverwrite,
            Severity::Low,
            FindingKind::FilesOverwrite,
        ),
        (
            Key::LimitsFollowSymLinks,
            Severity::Low,
            FindingKind::FilesLinks,
        ),
        (
            Key::LimitsAllowSuid,
            Severity::Medium,
            FindingKind::FilesSuid,
        ),
    ] {
        if let Some((true, place)) = settings.flag(key) {
            add(severity, kind, place);
        }
    }
    for key in [Key::LimitsPreserveMode, Key::LimitsPreserveOwner] {
        if let Some((false, place)) = settings.flag(key) {
            add(Severity::Low, FindingKind::SettingNoEffect(key), place);
        }
    }
    let kind = FindingKind::FilesNoSizeLimit;
    match settings.number(Key::LimitsMaxFileSize) {
        Some((0, place)) => add(Severity::Low, kind, place),
        None if settings.is_complete() => add(Severity::Low, kind, enabled),
        _ => {}
    }
}

fn port_forwarding(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    if let Some(place) = place_if_on(settings, Key::PortForwardDisable) {
        let kind = FindingKind::PortForwardOn;
        report(Finding::new(Severity::Medium, kind, place));
    }
}
