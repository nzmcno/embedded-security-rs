//! Judges each share together with the defaults from `[global]`.

use crate::commands::{goes_up, is_chosen_by_client};
use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::hosts::{self, GlobalHosts};
use crate::policy::Policy;
use crate::reader::{collect, Section, Setting, Shares, Values};
use crate::server::{is_root, lets_guests_in};
use crate::settings::Key;
use crate::text::Text;
use crate::values::{is_off, requires_encryption};

/// Directories that hold passwords, programs of the system or its state.
const CRITICAL: &[&str] = &[
    "etc", "dev", "proc", "sys", "root", "boot", "overlay", "rom",
];
/// Directories of the system.
const SYSTEM: &[&str] = &["usr", "bin", "sbin", "lib", "lib64", "run"];
/// Directories that are too broad as a whole. A directory below them is fine.
const BROAD: &[&str] = &["var", "home", "tmp", "opt"];
/// Directories of the system below `/var`.
const VAR: &[&str] = &["lib", "log", "run", "etc", "cache"];

/// What is the same for all shares.
struct Context<'a, 'p> {
    policy: &'a Policy<'p>,
    global: &'a Values<'a>,
    hosts: GlobalHosts,
    /// Whether `map to guest` lets clients in as guests.
    lets_guests_in: bool,
}

/// What is reported once for all shares.
struct Tallies {
    any_user: Tally,
    not_encrypted: Tally,
}

/// The settings of one share.
struct Share<'a> {
    own: Values<'a>,
    global: &'a Values<'a>,
    header: u32,
    is_homes: bool,
    is_printer: bool,
}

impl<'a> Share<'a> {
    fn get(&self, key: Key) -> Option<Setting<'a>> {
        self.own.get(key).or_else(|| self.global.get(key))
    }

    /// An empty value in the share switches off the one from `[global]`.
    fn filled(&self, key: Key) -> Option<Setting<'a>> {
        self.get(key).filter(|setting| !setting.value.is_empty())
    }

    fn flag(&self, key: Key, default: bool, worse: bool) -> bool {
        self.get(key)
            .map_or(default, |setting| setting.flag().unwrap_or(worse))
    }

    fn add(
        &self,
        setting: Setting<'_>,
        severity: Severity,
        kind: FindingKind,
        report: &mut dyn Report,
    ) {
        report.add(setting.finding(severity, kind).share(self.header));
    }
}

pub(crate) fn check(
    text: &[u8],
    policy: &Policy<'_>,
    global: &Values<'_>,
    shares: &Shares<'_>,
    hosts: GlobalHosts,
    report: &mut dyn Report,
) {
    let context = Context {
        policy,
        global,
        hosts,
        lets_guests_in: lets_guests_in(policy, global),
    };
    let mut tallies = Tallies {
        any_user: Tally::NONE,
        not_encrypted: Tally::NONE,
    };
    let is_samba = policy.is_samba();
    for (name, header) in shares.iter() {
        let own = collect(text, policy, Section::Share(name), Some(header), report);
        let mut share = Share {
            own,
            global,
            header,
            is_homes: is_samba && name.is_name("homes"),
            is_printer: false,
        };
        share.is_printer =
            is_samba && (name.is_name("printers") || share.flag(Key::Printable, false, false));
        // The connection for lists and printers; it has no files.
        let is_ipc = name.is_name("ipc$");
        check_share(&context, &share, is_ipc, &mut tallies, report);
    }
    tallies
        .any_user
        .report(Severity::Info, FindingKind::AnyUser, report);
    tallies
        .not_encrypted
        .report(Severity::Low, FindingKind::EncryptionOptional, report);
}

fn check_share(
    context: &Context<'_, '_>,
    share: &Share<'_>,
    is_ipc: bool,
    tallies: &mut Tallies,
    report: &mut dyn Report,
) {
    if !share.flag(Key::Available, true, true) || !share.flag(Key::Valid, true, true) {
        let finding = Finding::new(Severity::Info, FindingKind::ShareOff);
        return report.add(finding.at(Some(share.header)));
    }
    let has_host_limit = hosts::check_share(
        &share.own,
        context.global,
        context.hosts,
        share.header,
        report,
    );
    let is_writable = is_writable(context.policy, share, report);
    let has_guests = check_guests(context, share, is_writable, has_host_limit, report);
    check_users(share, has_guests, tallies, report);
    check_encryption(context, share, tallies, report);
    if !share.is_printer && !is_ipc {
        check_links(context, share, is_writable, report);
    }
    if !is_ipc {
        check_path(share, report);
    }
    if let Some(script) = share.filled(Key::MagicScript) {
        let severity = if is_writable {
            Severity::High
        } else {
            Severity::Medium
        };
        share.add(script, severity, FindingKind::MagicScript, report);
    }
}

/// Whether some users can write. Unclear values count as writable.
fn is_writable(policy: &Policy<'_>, share: &Share<'_>, report: &mut dyn Report) -> bool {
    if policy.is_samba() {
        return !share.flag(Key::ReadOnly, true, false);
    }
    // ksmbd has four settings instead of one with synonyms. The order is documented,
    // and versions up to 3.5.2 did not keep to it.
    let read_only = |values: &Values<'_>| {
        let mut first = None;
        let mut conflict = None;
        for key in [Key::ReadOnly, Key::Writable, Key::Writeable, Key::WriteOk] {
            let Some(setting) = values.get(key) else {
                continue;
            };
            let is_read_only = setting.flag().unwrap_or(false);
            match first {
                None => first = Some((is_read_only, setting.line)),
                Some((other, line)) if other != is_read_only => {
                    conflict = conflict.or(Some((setting.line, line)));
                }
                Some(_) => {}
            }
        }
        (first, conflict)
    };
    let (own, conflict) = read_only(&share.own);
    let (inherited, inherited_conflict) = read_only(share.global);
    let conflict = if own.is_some() {
        conflict
    } else {
        inherited_conflict
    };
    if let Some((line, related)) = conflict {
        let finding = Finding::new(Severity::Medium, FindingKind::ReadWriteConflict)
            .at(Some(line))
            .share(share.header)
            .related(Some(related));
        report.add(finding);
        if policy.may_be_before(3, 5, 3) {
            return true;
        }
    }
    !own.or(inherited).map_or(true, |(is_read_only, _)| is_read_only)
}

/// Judges access without a password. Returns whether there may be some.
fn check_guests(
    context: &Context<'_, '_>,
    share: &Share<'_>,
    is_writable: bool,
    has_host_limit: bool,
    report: &mut dyn Report,
) -> bool {
    let guest_ok = share.get(Key::GuestOk);
    let is_open = share.flag(Key::GuestOk, false, true);
    if share.flag(Key::GuestOnly, false, false) && !is_open {
        if let Some(only) = share.own.get(Key::GuestOnly) {
            share.add(only, Severity::Low, FindingKind::NoEffect, report);
        }
    }
    let Some(guest_ok) = guest_ok.filter(|_| is_open) else {
        return false;
    };

    let account = share
        .filled(Key::GuestAccount)
        .map_or(Text::new(b"nobody"), |setting| setting.value);
    // The account in `[global]` is judged once for the server.
    if let Some(own) = share.own.filled(Key::GuestAccount) {
        if is_root(own.value) {
            share.add(own, Severity::High, FindingKind::GuestRoot, report);
        }
    }
    let lists_guest = |key| {
        share
            .filled(key)
            .is_some_and(|list| list.value.words().any(|user| user.matches(account)))
    };
    let is_restricted = lists_guest(Key::InvalidUsers)
        || share.filled(Key::ValidUsers).is_some_and(|users| {
            !lists_guest(Key::ValidUsers) && !fits_every_user(users.value, share.is_homes)
        });
    let is_writable = is_writable || lists_guest(Key::WriteList);

    let (severity, kind) = if is_restricted {
        let severity = if is_writable {
            Severity::Medium
        } else {
            Severity::Low
        };
        (severity, FindingKind::GuestRestricted)
    } else if !context.lets_guests_in {
        let severity = if is_writable {
            Severity::Medium
        } else {
            Severity::Low
        };
        (severity, FindingKind::GuestUnmapped)
    } else if share.is_homes {
        (Severity::High, FindingKind::GuestHomes)
    } else if share.is_printer {
        (Severity::Low, FindingKind::GuestPrint)
    } else if is_writable {
        (Severity::High, FindingKind::GuestWrite)
    } else {
        (Severity::Medium, FindingKind::GuestRead)
    };
    let severity = if has_host_limit {
        severity.lower()
    } else {
        severity
    };
    share.add(guest_ok, severity, kind, report);
    true
}

/// Whether a list of users has a substitution that is the connecting user or one of
/// its groups. In `[homes]`, `%S` is the owner; elsewhere it is the share.
fn fits_every_user(list: Text<'_>, is_homes: bool) -> bool {
    list.words().any(|user| {
        user.substitutions()
            .any(|letter| b"uUgG".contains(&letter) || (letter == b'S' && !is_homes))
    })
}

/// Judges who can connect and with which rights.
fn check_users(
    share: &Share<'_>,
    has_guests: bool,
    tallies: &mut Tallies,
    report: &mut dyn Report,
) {
    match share.filled(Key::ValidUsers) {
        Some(users) if fits_every_user(users.value, share.is_homes) => {
            share.add(users, Severity::Medium, FindingKind::UsersUnlimited, report);
        }
        Some(_) => {}
        None if share.is_homes => {
            let finding = Finding::new(Severity::Low, FindingKind::HomesOpen);
            report.add(finding.at(Some(share.header)));
        }
        None if has_guests => {}
        None => tallies.any_user.add(share.header),
    }

    let with_guests = |severity| {
        if has_guests {
            Severity::High
        } else {
            severity
        }
    };
    if let Some(user) = share.filled(Key::ForceUser).filter(|user| is_root(user.value)) {
        let severity = with_guests(Severity::Medium);
        share.add(user, severity, FindingKind::ForceRoot, report);
    }
    if let Some(group) = share.filled(Key::ForceGroup).filter(|group| is_root(group.value)) {
        share.add(group, Severity::Low, FindingKind::ForceRoot, report);
    }
    if let Some(admins) = share.filled(Key::AdminUsers) {
        let severity = with_guests(Severity::Medium);
        share.add(admins, severity, FindingKind::AdminUsers, report);
    }
}

fn check_encryption(
    context: &Context<'_, '_>,
    share: &Share<'_>,
    tallies: &mut Tallies,
    report: &mut dyn Report,
) {
    let is_samba = context.policy.is_samba();
    let global = context.global.get(Key::Encrypt);
    if global.is_some_and(|setting| requires_encryption(setting.value, is_samba)) {
        return;
    }
    let own = share
        .own
        .get(Key::Encrypt)
        .filter(|setting| requires_encryption(setting.value, is_samba));
    match (own, global) {
        (Some(own), Some(global)) if is_off(global.value) => {
            let finding = own.finding(Severity::Medium, FindingKind::EncryptionConflict);
            report.add(finding.share(share.header).related(Some(global.line)));
        }
        (Some(_), _) => {}
        (None, _) => tallies.not_encrypted.add(share.header),
    }
}

/// Judges symbolic links that lead out of the share.
fn check_links(
    context: &Context<'_, '_>,
    share: &Share<'_>,
    is_writable: bool,
    report: &mut dyn Report,
) {
    let is_insecure = context
        .global
        .flag(Key::AllowInsecureWideLinks, false, true);
    if !context.policy.is_samba() {
        let follow = share
            .get(Key::FollowSymlinks)
            .filter(|setting| setting.flag() != Some(false));
        if let Some(follow) = follow.filter(|_| is_insecure) {
            // They are opened for reading only.
            share.add(follow, Severity::Medium, FindingKind::LinksOutside, report);
        }
        return;
    }
    let Some(wide) = share
        .get(Key::WideLinks)
        .filter(|setting| setting.flag() != Some(false))
    else {
        return;
    };
    if !share.flag(Key::FollowSymlinks, true, true) {
        return;
    }
    let has_extensions = context.global.flag(Key::UnixExtensions, true, false);
    if has_extensions && !is_insecure {
        share.add(wide, Severity::Low, FindingKind::NoEffect, report);
    } else if is_writable {
        share.add(wide, Severity::High, FindingKind::LinksOutside, report);
    } else {
        share.add(wide, Severity::Medium, FindingKind::LinksOutside, report);
    }
}

fn check_path(share: &Share<'_>, report: &mut dyn Report) {
    let Some(path) = share.filled(Key::Path) else {
        // Homes come from the list of users, printers use a spool directory.
        if !share.is_homes && !share.is_printer {
            let finding = Finding::new(Severity::Low, FindingKind::PathMissing);
            report.add(finding.at(Some(share.header)));
        }
        return;
    };
    // The root directory is put in front of the path.
    let root = share
        .global
        .filled(Key::RootDirectory)
        .map_or(Text::EMPTY, |setting| setting.value);
    if !path.value.starts_with("/") || path.value.starts_with("/%") {
        share.add(path, Severity::Medium, FindingKind::PathUnclear, report);
    } else if let Some(severity) = system_directory(root, path.value) {
        // Printers write their jobs to a directory like /tmp.
        if !share.is_printer || severity == Severity::High {
            share.add(path, severity, FindingKind::PathSystem, report);
        }
    }
    if is_chosen_by_client(path.value) {
        share.add(path, Severity::Low, FindingKind::PathByClient, report);
    }
}

/// How serious it is to share this directory.
fn system_directory(root: Text<'_>, path: Text<'_>) -> Option<Severity> {
    if goes_up(root) || goes_up(path) {
        return Some(Severity::High);
    }
    let mut parts = root.components().chain(path.components());
    let Some(first) = parts.next() else {
        return Some(Severity::High);
    };
    let second = parts.next();
    let is_in = |part: Text<'_>, names: &[&str]| names.iter().any(|name| part.is_exactly(name));
    if is_in(first, CRITICAL) {
        return Some(Severity::High);
    }
    let is_var = first.is_exactly("var") && second.is_some_and(|second| is_in(second, VAR));
    let is_broad = is_in(first, BROAD) && second.is_none();
    (is_in(first, SYSTEM) || is_var || is_broad).then_some(Severity::Medium)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn directories() {
        let judge = |root, path| system_directory(text(root), text(path));
        for path in ["/", "//./", "/etc", "/etc/samba", "/srv/../etc", "/overlay/upper", "/dev"] {
            assert_eq!(judge("", path), Some(Severity::High), "{path}");
        }
        for path in ["/usr/share", "/var/log/samba", "/var", "/home/", "/opt", "/tmp"] {
            assert_eq!(judge("", path), Some(Severity::Medium), "{path}");
        }
        for path in ["/srv", "/mnt/usb", "/home/a", "/var/spool/samba", "/data", "/etcetera"] {
            assert_eq!(judge("", path), None, "{path}");
        }
        assert_eq!(judge("/srv/files", "/"), None);
        assert_eq!(judge("/srv/files", "/etc"), None);
        assert_eq!(judge("/", "/etc"), Some(Severity::High));
    }

    #[test]
    fn users() {
        assert!(fits_every_user(text("alice, %U"), true));
        assert!(fits_every_user(text("EXAMPLE\\%S"), false));
        assert!(!fits_every_user(text("%S"), true));
        assert!(!fits_every_user(text("alice @staff %D"), false));
    }
}
