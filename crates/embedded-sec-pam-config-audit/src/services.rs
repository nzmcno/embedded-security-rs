//! Which texts are services, and what decides if one has no lines of a type.

use crate::files::{Directory, Files, Set};
use crate::finding::{Finding, FindingKind, Place, Report, Severity, Stack};
use crate::judge::{Caller, Judge};
use crate::policy::{Policy, Version};
use crate::stack::{self, Service};
use crate::text::{Rules, Word};

/// Services of `pam.conf` that are judged.
const MAX_SERVICES: usize = 64;

/// The service that decides for all others.
const OTHER: &str = "other";

/// Programs that a user starts and that run as root then.
const STARTED_BY_USERS: [&str; 24] = [
    "chage",
    "chfn",
    "chgpasswd",
    "chpasswd",
    "chsh",
    "config-util",
    "groupadd",
    "groupdel",
    "groupmems",
    "groupmod",
    "ksu",
    "newgrp",
    "newusers",
    "passwd",
    "runuser",
    "runuser-l",
    "su",
    "su-l",
    "sudo",
    "sudo-i",
    "useradd",
    "userdel",
    "usermod",
    "vlock",
];

/// Programs that the system starts as root, whoever wants to log in.
const STARTED_BY_THE_SYSTEM: [&str; 23] = [
    "cockpit",
    "cups",
    "dovecot",
    "ftp",
    "ftpd",
    "gdm-password",
    "httpd",
    "imap",
    "lightdm",
    "login",
    "pop",
    "pop3",
    "ppp",
    "proftpd",
    "remote",
    "rexec",
    "rlogin",
    "rsh",
    "samba",
    "sddm",
    "smtp",
    "sshd",
    "vsftpd",
];

/// Services of login screens for the screen itself and for an automatic login. The
/// packages bring them along with `pam_permit`.
const LOGIN_SCREENS: [&str; 6] = [
    "gdm-autologin",
    "gdm-launch-environment",
    "lightdm-autologin",
    "lightdm-greeter",
    "sddm-autologin",
    "sddm-greeter",
];

fn caller(name: &[u8]) -> Caller {
    let is_in = |names: &[&str]| {
        names
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
    };
    if is_in(&STARTED_BY_USERS) {
        Caller::User
    } else if is_in(&STARTED_BY_THE_SYSTEM) {
        Caller::System
    } else if is_in(&LOGIN_SCREENS) {
        Caller::Screen
    } else {
        Caller::Unknown
    }
}

fn is_other(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(OTHER.as_bytes())
}

/// Judges all services. `included` has the texts that others include.
pub(crate) fn audit(
    files: &mut Files<'_>,
    included: &[Set; 4],
    policy: &Policy,
    report: &mut dyn Report,
) {
    let mut has_service = false;
    let mut has_directory = false;
    let mut conf = None;
    for file in 0..files.len() {
        if files.text(file).is_none() || files.is_overridden(file) {
            continue;
        }
        if files.is_conf(file) {
            conf = Some(file);
        } else {
            has_service = true;
            has_directory |= files.directory(file) != Directory::Elsewhere;
        }
    }
    // Texts that were read as a part of a service, for each type.
    let mut opened = [Set::default(); 4];
    let has_other = match conf {
        Some(file) if has_directory => {
            let place = Place { file, line: 1 };
            report.add(Finding::new(Severity::Medium, FindingKind::ConfIgnored).at(place));
            directory(files, included, &mut opened, policy, report)
        }
        Some(file) => {
            let has_other = single_file(files, file, &mut opened, policy, report);
            // Texts in other places, which `pam.conf` can include by their full path.
            directory(files, included, &mut opened, policy, report);
            has_other
        }
        None if has_service => directory(files, included, &mut opened, policy, report),
        // Nothing could be judged. There are findings that say so.
        None => return,
    };
    if !has_other {
        let severity = if policy.has_all_files() {
            Severity::Low
        } else {
            Severity::Medium
        };
        report.add(Finding::new(severity, FindingKind::OtherMissing));
    }
}

/// Judges the texts of the directories, each one as a service. Returns whether there is
/// a service `other`.
fn directory(
    files: &mut Files<'_>,
    included: &[Set; 4],
    opened: &mut [Set; 4],
    policy: &Policy,
    report: &mut dyn Report,
) -> bool {
    let mut candidates = Set::default();
    for file in 0..files.len() {
        if files.text(file).is_none() || files.is_conf(file) || files.is_overridden(file) {
            continue;
        }
        let is_included = included.iter().any(|set| set.contains(file));
        if !place_and_name(files, file, is_included, policy, report) {
            continue;
        }
        candidates.insert(file);
        let service = service(files, file);
        // A text that others include is judged as a part of them, unless it is known to
        // be a service, too.
        let is_known = is_known(service.name);
        let mut lines = [0; 4];
        for ((stack, opened), (included, lines)) in Stack::ALL
            .into_iter()
            .zip(opened.iter_mut())
            .zip(included.iter().zip(&mut lines))
        {
            if is_known || !included.contains(file) {
                *lines = judge(files, &service, stack, policy, opened, report);
            }
        }
        if !is_included {
            missing(&service, lines, report);
        }
    }
    // Texts that include each other, or that others include for other types only.
    for file in 0..files.len() {
        if !candidates.contains(file) {
            continue;
        }
        let service = service(files, file);
        for ((stack, opened), included) in
            Stack::ALL.into_iter().zip(opened.iter_mut()).zip(included)
        {
            if !opened.contains(file) {
                judge(files, &service, stack, policy, opened, report);
            } else if included.contains(file) && !is_known(service.name) {
                alone(files, &service, stack, policy, report);
            }
        }
    }
    files.service(OTHER.as_bytes()).is_some()
}

/// Whether the crate knows that programs use this name.
fn is_known(name: &[u8]) -> bool {
    is_other(name) || caller(name) != Caller::Unknown
}

/// Keeps only whether a stack lets somebody in, and whether it was judged.
#[derive(Default)]
struct Verdict {
    is_open: bool,
    is_cut: bool,
}

impl Report for Verdict {
    fn add(&mut self, finding: Finding) {
        match finding.kind {
            FindingKind::StackOpen => self.is_open = true,
            FindingKind::StackCondition | FindingKind::StackError => {
                self.is_open |= finding.severity == Severity::High;
            }
            FindingKind::LimitReached => self.is_cut = true,
            _ => {}
        }
    }
}

/// Judges an included text as if it were a service. Linux-PAM would take it as one, if a
/// program asked for its name. All problems of its lines have been reported already.
fn alone<'a>(
    files: &mut Files<'a>,
    service: &Service<'a>,
    stack: Stack,
    policy: &Policy,
    report: &mut dyn Report,
) {
    let is_service = matches!(stack, Stack::Auth | Stack::Account)
        && files.directory(service.file) != Directory::Elsewhere
        && !has_capitals(service.name);
    if !is_service {
        return;
    }
    let mut verdict = Verdict::default();
    judge(files, service, stack, policy, &mut Set::default(), &mut verdict);
    for (is_found, severity, kind) in [
        (verdict.is_open, Severity::Low, FindingKind::IncludedOpen),
        (verdict.is_cut, Severity::High, FindingKind::LimitReached),
    ] {
        if is_found {
            report.add(Finding::new(severity, kind).at(service.place()).stack(stack));
        }
    }
}

fn has_capitals(name: &[u8]) -> bool {
    name.iter().any(u8::is_ascii_uppercase)
}

fn service<'a>(files: &Files<'a>, file: usize) -> Service<'a> {
    Service {
        name: files.name(file),
        file,
        line: 1,
        field: None,
    }
}

/// Returns whether Linux-PAM can use this text as a service.
fn place_and_name(
    files: &Files<'_>,
    file: usize,
    is_included: bool,
    policy: &Policy,
    report: &mut dyn Report,
) -> bool {
    let place = Place { file, line: 1 };
    let directory = files.directory(file);
    let is_unsure = match directory {
        Directory::Etc | Directory::Elsewhere => false,
        Directory::UsrLib => policy.may_be_before(Version::new(1, 2, 0)),
        // The directory is chosen when Linux-PAM is built.
        Directory::Vendor => true,
    };
    if is_unsure {
        report.add(Finding::new(Severity::Low, FindingKind::FileVendor).at(place));
    }
    if is_included {
        return true;
    }
    if directory == Directory::Elsewhere {
        report.add(Finding::new(Severity::Medium, FindingKind::FilePlace).at(place));
    }
    let has_capitals = has_capitals(files.name(file));
    if has_capitals {
        report.add(Finding::new(Severity::Medium, FindingKind::FileName).at(place));
    }
    !has_capitals
}

/// Judges the services of `pam.conf`. Returns whether there is a service `other`.
fn single_file(
    files: &mut Files<'_>,
    file: usize,
    opened: &mut [Set; 4],
    policy: &Policy,
    report: &mut dyn Report,
) -> bool {
    let mut services: [Option<Service<'_>>; MAX_SERVICES] = [None; MAX_SERVICES];
    let mut len = 0;
    let rules = files.text(file).map(Rules::new);
    for rule in rules.into_iter().flatten() {
        let Some(field) = rule.words().next() else {
            continue;
        };
        let is_known = services
            .iter()
            .flatten()
            .filter_map(|service| service.field)
            .any(|known: Word<'_>| known.same_ignoring_case(&field));
        if is_known {
            continue;
        }
        let Some(slot) = services.get_mut(len) else {
            let place = Place {
                file,
                line: rule.line,
            };
            report.add(Finding::new(Severity::High, FindingKind::LimitReached).at(place));
            break;
        };
        *slot = Some(Service {
            name: field.raw(),
            file,
            line: rule.line,
            field: Some(field),
        });
        len += 1;
    }
    let mut has_other = false;
    for service in services.iter().flatten() {
        has_other |= is_other(service.name);
        let mut lines = [0; 4];
        for ((stack, opened), lines) in Stack::ALL
            .into_iter()
            .zip(opened.iter_mut())
            .zip(&mut lines)
        {
            *lines = judge(files, service, stack, policy, opened, report);
        }
        missing(service, lines, report);
    }
    has_other
}

/// Judges one type of one service. Returns the number of its lines, which is more than
/// 0 if it is not known.
fn judge<'a>(
    files: &mut Files<'a>,
    service: &Service<'a>,
    stack: Stack,
    policy: &Policy,
    opened: &mut Set,
    report: &mut dyn Report,
) -> usize {
    let entries = stack::read(files, service, stack, policy, opened, report);
    if entries.is_cut {
        report.add(
            Finding::new(Severity::High, FindingKind::LimitReached)
                .at(service.place())
                .stack(stack),
        );
        return usize::MAX;
    }
    if entries.is_refused {
        // The line without an end has a finding of its own.
        return usize::MAX;
    }
    let entries = entries.as_slice();
    if matches!(stack, Stack::Auth | Stack::Account) {
        Judge {
            entries,
            stack,
            service: service.place(),
            caller: caller(service.name),
            is_other: is_other(service.name),
        }
        .audit(report);
    }
    entries.len()
}

/// Types without lines, for which `other` decides.
fn missing(service: &Service<'_>, lines: [usize; 4], report: &mut dyn Report) {
    if is_other(service.name) {
        // Linux-PAM refuses then.
        return;
    }
    let [auth, account, _, session] = lines.map(|lines| lines > 0);
    let mut add = |severity, stack| {
        report.add(
            Finding::new(severity, FindingKind::StackMissing)
                .at(service.place())
                .stack(stack),
        );
    };
    if auth {
        if !account {
            add(Severity::Low, Stack::Account);
        }
        if !session {
            add(Severity::Info, Stack::Session);
        }
    } else if account || session {
        add(Severity::Info, Stack::Auth);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callers() {
        assert!(caller(b"su") == Caller::User && caller(b"SU") == Caller::User);
        assert!(caller(b"sshd") == Caller::System);
        assert!(caller(b"gdm-autologin") == Caller::Screen);
        assert!(caller(b"vendor") == Caller::Unknown && caller(b"") == Caller::Unknown);
        assert!(is_other(b"Other") && !is_other(b"others"));
    }

    #[test]
    fn names_are_sorted_and_in_one_list() {
        for names in [
            &STARTED_BY_USERS[..],
            &STARTED_BY_THE_SYSTEM[..],
            &LOGIN_SCREENS[..],
        ] {
            assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
        }
        assert!(!STARTED_BY_USERS
            .iter()
            .any(|name| STARTED_BY_THE_SYSTEM.contains(name)));
        assert!(!LOGIN_SCREENS
            .iter()
            .any(|name| STARTED_BY_THE_SYSTEM.contains(name) || STARTED_BY_USERS.contains(name)));
    }
}
