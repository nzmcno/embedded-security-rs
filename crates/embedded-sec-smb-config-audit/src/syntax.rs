//! Judges the text line by line.

use crate::commands;
use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::policy::Policy;
use crate::reader::{status, Added, Line, Setting, Shares, Status, Values, Walk};
use crate::settings::{find, Form, Found, Key};
use crate::text::{has_comment, is_doubtful, is_misleading, Content, Text};
use crate::values;

/// The bit that lets every local user write.
const OTHERS_WRITE: u32 = 0o002;
/// The setuid and the setgid bit.
const SET_ID: u32 = 0o6000;

/// What is reported once for all lines.
struct Tallies {
    nul: Tally,
    carriage_return: Tally,
    misleading: Tally,
    unclear: Tally,
    joined: Tally,
    repeated_section: Tally,
    before_section: Tally,
    of_samba: Tally,
    not_everywhere: Tally,
    modules: Tally,
    vfs: Tally,
    too_many: Tally,
}

/// Judges all lines and returns the shares.
pub(crate) fn check<'a>(
    text: &'a [u8],
    policy: &Policy<'_>,
    global: &Values<'_>,
    report: &mut dyn Report,
) -> Shares<'a> {
    let mut shares = Shares::new();
    let mut has_settings = false;
    let mut has_global = false;
    let mut tallies = Tallies {
        nul: Tally::NONE,
        carriage_return: Tally::NONE,
        misleading: Tally::NONE,
        unclear: Tally::NONE,
        joined: Tally::NONE,
        repeated_section: Tally::NONE,
        before_section: Tally::NONE,
        of_samba: Tally::NONE,
        not_everywhere: Tally::NONE,
        modules: Tally::NONE,
        vfs: Tally::NONE,
        too_many: Tally::NONE,
    };

    for line in Walk::new(text, policy.is_samba()) {
        let number = line.number;
        if line.raw.contains(&0) {
            tallies.nul.add(number);
        }
        if line.raw.ends_with(b"\r") {
            tallies.carriage_return.add(number);
        }
        if is_misleading(line.raw) {
            tallies.misleading.add(number);
        }
        if !matches!(line.content, Content::Nothing) && is_doubtful(line.raw) {
            tallies.joined.add(number);
        }
        match line.content {
            Content::Nothing => {}
            Content::Unclear => tallies.unclear.add(number),
            Content::Section { name, is_clean } => {
                // In ksmbd, these are names of shares.
                let is_almost_global = !policy.is_samba()
                    && line.section.is_share()
                    && (name.is_name("global") || name.is_name("globals"));
                if !is_clean || is_almost_global {
                    report.add(
                        Finding::new(Severity::High, FindingKind::SectionUnclear).at(Some(number)),
                    );
                }
                if !line.section.is_share() {
                    if has_global {
                        tallies.repeated_section.add(number);
                    }
                    has_global = true;
                } else {
                    match shares.add(name, number, policy.is_samba()) {
                        Added::New => {}
                        Added::Again => tallies.repeated_section.add(number),
                        Added::Full => tallies.too_many.add(number),
                    }
                }
            }
            Content::Setting { name, value } => {
                has_settings = true;
                if !line.has_section {
                    tallies.before_section.add(number);
                }
                check_setting(&line, name, value, policy, global, &mut tallies, report);
            }
        }
    }

    if !has_settings {
        report.add(Finding::new(Severity::Low, FindingKind::NoSettings));
    }
    // Both programs take sections with the same name as one. Only the manual page of
    // ksmbd says so.
    let repeated = if policy.is_samba() {
        Severity::Low
    } else {
        Severity::Info
    };
    for (tally, severity, kind) in [
        (tallies.nul, Severity::High, FindingKind::NulByte),
        (tallies.too_many, Severity::High, FindingKind::TooManyShares),
        (tallies.misleading, Severity::Medium, FindingKind::MisleadingCharacter),
        (tallies.unclear, Severity::Medium, FindingKind::LineUnclear),
        (tallies.joined, Severity::Medium, FindingKind::LineJoined),
        (tallies.before_section, Severity::Medium, FindingKind::BeforeSection),
        (tallies.repeated_section, repeated, FindingKind::SectionRepeated),
        (tallies.carriage_return, Severity::Low, FindingKind::CarriageReturn),
        (tallies.of_samba, Severity::Info, FindingKind::NameOfSamba),
        (tallies.not_everywhere, Severity::Info, FindingKind::NameNotEverywhere),
        (tallies.modules, Severity::Info, FindingKind::ModuleOption),
        (tallies.vfs, Severity::Info, FindingKind::Modules),
    ] {
        tally.report(severity, kind, report);
    }
    if shares.iter().next().is_none() {
        report.add(Finding::new(Severity::Info, FindingKind::NoShares));
    }
    shares
}

fn check_setting(
    line: &Line<'_>,
    name: Text<'_>,
    value: Text<'_>,
    policy: &Policy<'_>,
    global: &Values<'_>,
    tallies: &mut Tallies,
    report: &mut dyn Report,
) {
    let number = line.number;
    let entry = match find(name, policy.program()) {
        Found::Judged(entry) => entry,
        Found::Known => return,
        Found::Module => return tallies.modules.add(number),
        Found::SambaOnly(None) => return tallies.of_samba.add(number),
        Found::SambaOnly(Some(name)) => {
            let finding = Finding::new(Severity::Medium, FindingKind::NameOfSamba);
            return report.add(finding.at(Some(number)).setting(name));
        }
        Found::Removed(since) => {
            let exists = policy.version().is_some_and(|version| version < since);
            let severity = if exists {
                Severity::Info
            } else {
                Severity::Medium
            };
            let finding = Finding::new(severity, FindingKind::NameRemoved);
            return report.add(finding.at(Some(number)));
        }
        Found::Unknown => {
            let finding = Finding::new(Severity::Medium, FindingKind::NameUnknown);
            return report.add(finding.at(Some(number)));
        }
    };
    let setting = Setting {
        line: number,
        entry,
        value,
    };
    if !policy.is_samba() && !name.is_written(entry.name) {
        return report.add(setting.finding(Severity::Medium, FindingKind::NameSpelling));
    }
    match status(entry, line.section, policy) {
        Status::Works => {}
        Status::TooNew => {
            return report.add(setting.finding(Severity::Medium, FindingKind::NameTooNew));
        }
        Status::Misplaced => {
            return report.add(setting.finding(Severity::Medium, FindingKind::WrongSection));
        }
    }
    if entry.since.is_some() && policy.version().is_none() {
        tallies.not_everywhere.add(number);
    }
    // ksmbd skips a setting without a value.
    let is_skipped = !policy.is_samba() && value.is_empty();
    let has_semicolons = entry.key != Key::Interfaces;
    if policy.is_samba() && !entry.form.is_command() && has_comment(value, has_semicolons) {
        report.add(setting.finding(Severity::Medium, FindingKind::CommentInValue));
    } else if !is_skipped && !values::is_valid(entry.form, value, policy) {
        report.add(setting.finding(Severity::Medium, FindingKind::ValueUnclear));
    }
    if entry.form.is_command() {
        commands::check(&setting, global, policy, report);
    } else {
        check_content(&setting, tallies, report);
    }
}

/// Judges values that do not depend on others.
fn check_content(setting: &Setting<'_>, tallies: &mut Tallies, report: &mut dyn Report) {
    let value = setting.value;
    if value.is_empty() {
        return;
    }
    match setting.entry.key {
        Key::Include | Key::ConfigFile | Key::Copy => {
            report.add(setting.finding(Severity::High, FindingKind::NotSeen));
            if commands::is_chosen_by_client(value) {
                report.add(setting.finding(Severity::Medium, FindingKind::IncludeByClient));
            }
        }
        Key::ConfigBackend if !value.is("file") => {
            report.add(setting.finding(Severity::High, FindingKind::NotSeen));
        }
        Key::RegistryShares if setting.flag() != Some(false) => {
            report.add(setting.finding(Severity::High, FindingKind::NotSeen));
        }
        Key::VfsObjects => tallies.vfs.add(setting.line),
        _ => {}
    }
    if setting.entry.form == Form::Octal {
        let mode = value.octal().unwrap_or(0);
        if mode & OTHERS_WRITE != 0 {
            report.add(setting.finding(Severity::Low, FindingKind::WorldWritable));
        }
        if mode & SET_ID != 0 && setting.entry.key == Key::ForceCreateMode {
            report.add(setting.finding(Severity::Medium, FindingKind::SetId));
        }
    }
}
