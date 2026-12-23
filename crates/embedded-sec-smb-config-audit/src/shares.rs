//! Judges each share together with the defaults from `[global]`.

use crate::commands::{goes_up, is_chosen_by_client};
use crate::finding::{Finding, FindingKind, Findings, Report, Severity, Tally};
use crate::hosts;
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
    /// Whether the lists of `[global]` keep hosts out.
    has_host_limit: bool,
    /// Whether `map to guest` lets clients with an unknown name in as guests.
    lets_guests_in: bool,
}

/// What is reported once for all shares.
struct Tallies {
    begins_early: Tally,
    any_user: Tally,
    not_encrypted: Tally,
}

/// Names and groups, besides the guest account, that a guest usually has.
const GUESTS: &[&str] = &["nobody", "nogroup", "guest", "guests", "everyone", "s-1-1-0"];

/// The settings of one share.
struct Share<'a> {
    own: Values<'a>,
    /// The settings of `[global]` that count for this share.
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
    has_host_limit: bool,
    report: &mut dyn Report,
) {
    let context = Context {
        policy,
        global,
        has_host_limit,
        lets_guests_in: lets_guests_in(policy, global),
    };
    let mut tallies = Tallies {
        begins_early: Tally::NONE,
        any_user: Tally::NONE,
        not_encrypted: Tally::NONE,
    };
    let is_samba = policy.is_samba();
    for (name, header) in shares.iter() {
        let own = collect(text, policy, Section::Share(name), Some(header), None, report);
        // Samba copies the defaults when a share begins. ksmbd adds them at the end.
        let before_share;
        let defaults = if is_samba && global.has_later_defaults(header, &own) {
            tallies.begins_early.add(header);
            // What is wrong in `[global]` was reported before.
            let mut nothing = Findings::<0>::new();
            let until = Some(header);
            before_share = collect(text, policy, Section::Global, None, until, &mut nothing)
                .with_server_settings(global);
            &before_share
        } else {
            global
        };
        let is_named = |word: &[u8]| name.is_same_share(Text::new(word), is_samba);
        let mut share = Share {
            own,
            global: defaults,
            header,
            is_homes: is_samba && is_named(b"homes"),
            is_printer: false,
        };
        share.is_printer =
            is_samba && (is_named(b"printers") || share.flag(Key::Printable, false, false));
        // The connection for lists and printers; it has no files.
        let is_ipc = is_named(b"ipc$");
        check_share(&context, &share, is_ipc, &mut tallies, report);
    }
    tallies
        .begins_early
        .report(Severity::Medium, FindingKind::GlobalLate, report);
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
        share.global,
        context.has_host_limit,
        share.header,
        report,
    );
    let is_writable = is_writable(context.policy, share, report);
    let has_guests = check_guests(context, share, is_writable, has_host_limit, report);
    check_users(context, share, has_guests, tallies, report);
    check_encryption(context, share, tallies, report);
    if !share.is_printer && !is_ipc {
        check_links(context, share, is_writable, report);
    }
    if !is_ipc {
        check_path(context, share, report);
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
    // and versions up to 3.5.2 did not keep to it. Each one that the share does not
    // set comes from `[global]`, so `read only` there wins against `writable` here.
    let mut first = None;
    let mut conflict = None;
    for key in [Key::ReadOnly, Key::Writable, Key::Writeable, Key::WriteOk] {
        let Some(setting) = share.get(key) else {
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
    !first.map_or(true, |(is_read_only, _)| is_read_only)
}

/// Judges access without a password. Returns whether there may be some.
fn check_guests(
    context: &Context<'_, '_>,
    share: &Share<'_>,
    is_writable: bool,
    has_host_limit: bool,
    report: &mut dyn Report,
) -> bool {
    // The manual page of Samba says that `guest only` does nothing without
    // `guest ok`. The server lets everybody in all the same.
    let opened_by = [Key::GuestOk, Key::GuestOnly]
        .into_iter()
        .filter_map(|key| share.get(key))
        .find(|setting| setting.flag() != Some(false));
    let Some(opened_by) = opened_by else {
        return false;
    };
    let is_samba = context.policy.is_samba();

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
            .is_some_and(|list| list.value.words().any(|user| is_guest(user, account)))
    };
    // ksmbd does not look at any list of users for a guest. In Samba, `invalid users`
    // with the guest account does not count here, since a client without a name may
    // not be that account.
    let is_restricted = is_samba
        && share.filled(Key::ValidUsers).is_some_and(|users| {
            !lists_guest(Key::ValidUsers) && !fits_every_user(users.value)
        });
    let is_writable = is_writable || (is_samba && lists_guest(Key::WriteList));

    let (severity, kind) = if is_restricted {
        let severity = if is_writable {
            Severity::Medium
        } else {
            Severity::Low
        };
        (severity, FindingKind::GuestRestricted)
    } else if share.is_homes {
        (Severity::High, FindingKind::GuestHomes)
    } else if share.is_printer {
        (Severity::Low, FindingKind::GuestPrint)
    } else if is_writable {
        (Severity::High, FindingKind::GuestWrite)
    } else {
        (Severity::Medium, FindingKind::GuestRead)
    };
    // Without `map to guest`, clients without a name still get in, so this is no less
    // serious.
    let kind = if is_restricted || context.lets_guests_in {
        kind
    } else {
        FindingKind::GuestUnmapped
    };
    let severity = if has_host_limit {
        severity.lower()
    } else {
        severity
    };
    share.add(opened_by, severity, kind, report);
    true
}

/// The name of a user or group in lower case, without the domain and without the
/// signs in front of a group.
fn plain_name(name: Text<'_>) -> impl Iterator<Item = u8> + '_ {
    name.without_domain()
        .bytes()
        .skip_while(|byte| matches!(byte, b'@' | b'+' | b'&'))
        .map(|byte| byte.to_ascii_lowercase())
}

/// Whether an entry of a list of users is the guest account or probably one of its
/// groups.
fn is_guest(user: Text<'_>, account: Text<'_>) -> bool {
    plain_name(user).eq(plain_name(account))
        || GUESTS.iter().any(|guest| plain_name(user).eq(guest.bytes()))
}

/// Whether a list of users has a substitution that is the connecting user or one of
/// its groups. `%S` is the name of the share, in `[homes]` that of the owner.
fn fits_every_user(list: Text<'_>) -> bool {
    list.substitutions().any(|letter| b"uUgG".contains(&letter))
}

/// Judges who can connect and with which rights.
fn check_users(
    context: &Context<'_, '_>,
    share: &Share<'_>,
    has_guests: bool,
    tallies: &mut Tallies,
    report: &mut dyn Report,
) {
    match share.filled(Key::ValidUsers) {
        // ksmbd has no substitutions.
        Some(users) if context.policy.is_samba() && fits_every_user(users.value) => {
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

fn check_path(context: &Context<'_, '_>, share: &Share<'_>, report: &mut dyn Report) {
    let Some(path) = share.filled(Key::Path) else {
        // Homes come from the list of users, printers use a spool directory.
        if !share.is_homes && !share.is_printer {
            let finding = Finding::new(Severity::Low, FindingKind::PathMissing);
            report.add(finding.at(Some(share.header)));
        }
        return;
    };
    // The root directory is put in front of the path.
    let root = context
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
        assert!(fits_every_user(text("alice, %U")));
        assert!(!fits_every_user(text("%S")));
        assert!(!fits_every_user(text("alice @staff %D")));
    }

    #[test]
    fn guests() {
        let account = text("EXAMPLE\\visitor");
        for name in ["visitor", "Visitor", "@visitor", "\"+&nogroup\"", "Everyone", "S-1-1-0"] {
            assert!(is_guest(text(name), account), "{name}");
        }
        for name in ["", "alice", "@staff", "nobody2"] {
            assert!(!is_guest(text(name), account), "{name}");
        }
    }
}
