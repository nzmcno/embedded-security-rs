//! Rights, parsing, limits and logs of the server itself.

use crate::condition::Field;
use crate::config::{finding, Answer, Config, GLOBAL};
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::options::Opt;
use crate::policy::{Policy, Version};
use crate::text::Str;

pub(crate) fn audit(config: &Config<'_>, policy: &Policy<'_>, report: &mut dyn Report) {
    if policy.is_older_than(Version::new(1, 4, 45)) {
        report.add(Finding::new(Severity::Low, FindingKind::VersionOld));
    }
    match config.text(Opt::Username, GLOBAL) {
        Answer::Unset => {
            let finding = Finding::new(Severity::Medium, FindingKind::RunsAsRoot);
            report.add(finding.option(Opt::Username.name()));
        }
        Answer::Is(name, place) if name.is_blank() || name.is("root") || name.is("0") => {
            let kind = FindingKind::RunsAsRoot;
            report.add(finding(Severity::Medium, kind, Opt::Username, place));
        }
        _ => {}
    }
    version_shown(config, report);
    parsing(config, policy, report);
    request_size(config, report);
    logs(config, report);
    for setting in config.settings_of(Opt::CoreFilesOn) {
        if setting.value.flag() == Some(true) {
            let kind = FindingKind::CoreFiles;
            report.add(finding(
                Severity::Low,
                kind,
                Opt::CoreFilesOn,
                setting.place,
            ));
        }
    }
}

fn version_shown(config: &Config<'_>, report: &mut dyn Report) {
    let option = Opt::Tag;
    let kind = FindingKind::VersionShown;
    if config.own(option, GLOBAL).is_none() {
        report.add(Finding::new(Severity::Low, kind).option(option.name()));
    }
    for setting in config.settings_of(option) {
        if setting.value.text().is_some_and(names_version) {
            report.add(finding(Severity::Low, kind, option, setting.place));
        }
    }
}

/// Whether a name such as `lighttpd/1.4` has a number after it.
fn names_version(tag: Str<'_>) -> bool {
    tag.has("lighttpd") && tag.raw().iter().any(u8::is_ascii_digit)
}

fn parsing(config: &Config<'_>, policy: &Policy<'_>, report: &mut dyn Report) {
    for option in [Opt::HeaderStrict, Opt::HostStrict] {
        for setting in config.settings_of(option) {
            if setting.value.flag() == Some(false) {
                let kind = FindingKind::ParsingRelaxed;
                report.add(finding(Severity::Medium, kind, option, setting.place));
            }
        }
    }

    let option = Opt::Parseopts;
    let mut normalizes = None;
    for (entry, place) in config.entries(option, GLOBAL) {
        let (Some(key), Some(is_on)) = (entry.key(), entry.value.flag()) else {
            // lighttpd does not start with anything else.
            if !entry.value.needs_evaluation() {
                let kind = FindingKind::ValueMalformed;
                report.add(finding(Severity::Medium, kind, option, place));
            }
            continue;
        };
        let is_relaxed = match key.raw() {
            b"header-strict"
            | b"host-strict"
            | b"url-ctrls-reject"
            | b"url-path-dotseg-remove" => !is_on,
            b"method-get-body" => is_on,
            b"url-normalize" => {
                normalizes = Some((is_on, place));
                false
            }
            _ => false,
        };
        if is_relaxed {
            let kind = FindingKind::ParsingRelaxed;
            report.add(finding(Severity::Medium, kind, option, place));
        }
    }

    // Conditions and password rules compare the URL.
    let compares = config
        .conditions()
        .any(|(_, context)| context.field == Field::Url)
        || [Opt::AuthRequire, Opt::AccessDeny]
            .into_iter()
            .any(|option| config.settings_of(option).next().is_some());
    let kind = FindingKind::UrlNotNormalized;
    match normalizes {
        Some((true, _)) => {}
        Some((false, place)) => report.add(finding(Severity::Medium, kind, option, place)),
        // Off by default before 1.4.54.
        None if compares && policy.may_be_before(54) => {
            report.add(Finding::new(Severity::Medium, kind).option(option.name()));
        }
        None => {}
    }
}

fn request_size(config: &Config<'_>, report: &mut dyn Report) {
    let option = Opt::MaxRequestSize;
    let kind = FindingKind::RequestSizeUnlimited;
    if config.own(option, GLOBAL).is_none() {
        report.add(Finding::new(Severity::Low, kind).option(option.name()));
    }
    for setting in config.settings_of(option) {
        if setting.value.number() == Some(0) {
            report.add(finding(Severity::Low, kind, option, setting.place));
        }
    }
}

fn logs(config: &Config<'_>, report: &mut dyn Report) {
    for (option, severity) in [
        // Headers hold passwords and cookies.
        (Opt::DebugRequest, Severity::Medium),
        (Opt::DebugRequestOnError, Severity::Medium),
        (Opt::DebugResponse, Severity::Medium),
        (Opt::DebugHandling, Severity::Low),
    ] {
        for setting in config.settings_of(option) {
            if setting.value.flag() == Some(true) {
                let kind = FindingKind::DebugLog;
                report.add(finding(severity, kind, option, setting.place));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags() {
        for (tag, is_shown) in [
            ("lighttpd/1.4.85", true),
            ("Lighttpd 1", true),
            ("lighttpd", false),
            ("web", false),
            ("", false),
        ] {
            assert_eq!(names_version(Str::new(tag.as_bytes())), is_shown, "{tag}");
        }
    }
}
