//! Judges each module, then the whole daemon.

use crate::commands;
use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::hosts::{is_loopback, Hosts, Limit};
use crate::options::{opens_new_files, Options};
use crate::place::{is_below, is_split, Place};
use crate::policy::{Fixes, Policy, Reach, Version};
use crate::reader::{path, Module, Visitor};
use crate::secrets::SecretsText;
use crate::settings::{number, Key, Settings};
use crate::text::Text;
use crate::users::{rules, Users};
use crate::MAX_MODULES;

/// Who can do what in a module.
#[derive(Clone, Copy)]
pub(crate) struct Access {
    /// The setting that closes the module for everybody.
    closed_by: Option<Key>,
    /// `None` if there is no login.
    pub(crate) users: Option<Users>,
    pub(crate) can_read: bool,
    pub(crate) can_write: bool,
    limit: Limit,
    pub(crate) is_root: bool,
}

impl Access {
    /// `is_old` means that the version may split user names at blanks.
    pub(crate) fn new(settings: &Settings<'_>, is_old: bool) -> Self {
        let is_read_only = settings.flag(Key::ReadOnly, true, false);
        let can_read = !settings.flag(Key::WriteOnly, false, false);
        let users = settings
            .text(Key::AuthUsers)
            .and_then(|list| Users::read(list, is_read_only, is_old));
        let can_write = users.map_or(!is_read_only, |users| users.can_write);
        let hosts = |key| settings.text(key).map(Hosts::read);
        let limit = Limit::new(hosts(Key::HostsAllow), hosts(Key::HostsDeny));
        let is_off = settings
            .text(Key::MaxConnections)
            .and_then(number)
            .is_some_and(|count| count < 0);
        let closed_by = if is_off {
            Some(Key::MaxConnections)
        } else if limit == Limit::Nobody {
            Some(Key::HostsDeny)
        } else if users.is_some_and(|users| !users.is_open) {
            Some(Key::AuthUsers)
        } else if !can_read && !can_write {
            Some(Key::WriteOnly)
        } else {
            None
        };
        Self {
            closed_by,
            users,
            can_read,
            can_write,
            limit,
            is_root: settings.text(Key::Uid).is_some_and(is_root),
        }
    }

    /// Somebody can use the module.
    pub(crate) const fn is_open(&self) -> bool {
        self.closed_by.is_none()
    }

    /// No login is needed.
    pub(crate) const fn is_anonymous(&self) -> bool {
        self.users.is_none()
    }
}

/// Whether a user or group is root.
fn is_root(name: Text<'_>) -> bool {
    name.is("root") || name.bytes().all(|byte| byte == b'0')
}

/// What other modules need to know about a module.
#[derive(Clone, Copy)]
pub(crate) struct Summary<'a> {
    name: Text<'a>,
    /// `None` if there is no clear path or nobody can use the module.
    pub(crate) path: Option<Text<'a>>,
    pub(crate) can_write: bool,
    is_root: bool,
}

/// The result of the first reading.
pub(crate) struct Survey<'a> {
    modules: [Option<Summary<'a>>; MAX_MODULES],
    len: usize,
    is_old: bool,
    /// A proxy in front of the daemon states the addresses of the clients.
    pub(crate) has_proxy: bool,
    /// The daemon listens for this machine only, and no proxy is known.
    is_local: bool,
}

impl<'a> Survey<'a> {
    /// `is_old` is that of [`Access::new`].
    pub(crate) const fn new(is_old: bool) -> Self {
        Self {
            modules: [None; MAX_MODULES],
            len: 0,
            is_old,
            has_proxy: false,
            is_local: false,
        }
    }

    pub(crate) fn modules(&self) -> impl Iterator<Item = &Summary<'a>> + '_ {
        self.modules.iter().flatten()
    }
}

impl<'a> Visitor<'a> for Survey<'a> {
    fn module(&mut self, module: &Module<'a>) {
        let access = Access::new(&module.settings, self.is_old);
        if let Some(slot) = self.modules.get_mut(self.len) {
            *slot = Some(Summary {
                name: module.name,
                path: path(&module.settings, Key::Path).filter(|_| access.is_open()),
                can_write: access.can_write,
                is_root: access.is_root,
            });
            self.len = self.len.saturating_add(1);
        }
    }

    fn end(&mut self, globals: &Settings<'a>, _modules: u32) {
        self.has_proxy = globals.flag(Key::ProxyProtocol, false, true);
        self.is_local = !self.has_proxy && globals.text(Key::Address).is_some_and(is_loopback);
    }
}

/// The second reading, which judges.
pub(crate) struct Judge<'a, 's, R> {
    policy: &'s Policy<'s>,
    secrets: &'s [SecretsText<'s>],
    survey: &'s Survey<'a>,
    report: &'s mut R,
    listed: Tally,
    not_logged: Tally,
    not_limited: Tally,
    not_encrypted: Tally,
    digest: Tally,
}

/// A module that is being judged.
pub(crate) struct Subject<'m, 'a> {
    pub(crate) module: &'m Module<'a>,
    pub(crate) access: Access,
}

impl Subject<'_, '_> {
    /// A finding at the line of a setting, or at the header if it is missing.
    pub(crate) fn finding(&self, severity: Severity, kind: FindingKind, key: Key) -> Finding {
        let line = self
            .module
            .settings
            .get(key)
            .map_or(self.module.line, |setting| setting.line);
        Finding::new(severity, kind)
            .module(self.module.number)
            .at(line)
            .key(key)
    }
}

impl<'a, 's, R: Report> Judge<'a, 's, R> {
    pub(crate) fn new(
        policy: &'s Policy<'s>,
        secrets: &'s [SecretsText<'s>],
        survey: &'s Survey<'a>,
        report: &'s mut R,
    ) -> Self {
        Self {
            policy,
            secrets,
            survey,
            report,
            listed: Tally::NONE,
            not_logged: Tally::NONE,
            not_limited: Tally::NONE,
            not_encrypted: Tally::NONE,
            digest: Tally::NONE,
        }
    }

    fn is_hardened(&self) -> bool {
        self.policy.version().is_some_and(Version::is_hardened)
    }

    /// Only programs on this machine reach the module.
    fn is_local(&self, access: &Access) -> bool {
        self.survey.is_local || access.limit == Limit::Loopback
    }

    fn is_before(&self, major: u8, minor: u8, patch: u8) -> Option<bool> {
        self.policy
            .version()
            .map(|version| version.is_before(major, minor, patch))
    }

    fn identity(&mut self, module: &Module<'a>, subject: &Subject<'_, 'a>) {
        let above = usize::try_from(module.number)
            .unwrap_or(usize::MAX)
            .saturating_sub(1);
        let is_repeated = self
            .survey
            .modules()
            .take(above)
            .any(|other| other.name.same_module(module.name));
        if is_repeated {
            self.report.add(
                Finding::new(Severity::Medium, FindingKind::ModuleRepeated)
                    .module(module.number)
                    .at(module.line),
            );
        }
        if module.settings.text(Key::Path).is_none() {
            let severity = if self.is_before(3, 0, 8) == Some(false) {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.report
                .add(subject.finding(severity, FindingKind::NoPath, Key::Path));
        }
    }

    /// Who gets in, and to what.
    fn openness(&mut self, subject: &Subject<'_, 'a>, is_public: bool) {
        let access = &subject.access;
        // Clients of a tunnel that ends on this machine have its own address.
        let is_narrow = access.limit == Limit::Listed
            || (self.is_local(access) && self.policy.reach() != Reach::Tunnel);
        let is_anonymous = access.is_anonymous();
        if access.can_write && is_anonymous {
            let severity = if is_narrow {
                Severity::Medium
            } else {
                Severity::High
            };
            self.report
                .add(subject.finding(severity, FindingKind::OpenWrite, Key::ReadOnly));
        }
        let place = path(&subject.module.settings, Key::Path).map(Place::of);
        let is_private = matches!(place, Some(Place::Root | Place::Private));
        if access.can_read && is_anonymous {
            let severity = if is_public && !is_private {
                Severity::Info
            } else if is_narrow {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.report
                .add(subject.finding(severity, FindingKind::OpenRead, Key::AuthUsers));
        }
        if is_private || (place == Some(Place::Programs) && access.can_write) {
            let severity = if is_anonymous {
                if is_narrow && !access.can_write {
                    Severity::Medium
                } else {
                    Severity::High
                }
            } else if access.can_write || place == Some(Place::Root) {
                Severity::Medium
            } else {
                Severity::Low
            };
            self.report
                .add(subject.finding(severity, FindingKind::PathSensitive, Key::Path));
        }
    }

    fn hosts(&mut self, subject: &Subject<'_, 'a>, is_public: bool) {
        let access = &subject.access;
        let severity = if is_public {
            Severity::Info
        } else {
            Severity::Medium
        };
        let found = match access.limit {
            Limit::Everybody if is_public || self.survey.is_local => None,
            Limit::Everybody => {
                let severity = if access.can_write || access.is_anonymous() {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                Some((severity, FindingKind::NoHostLimit, Key::HostsAllow))
            }
            Limit::DenyOnly => Some((severity, FindingKind::HostsDenyOnly, Key::HostsDeny)),
            Limit::Gap => Some((severity, FindingKind::HostsGap, Key::HostsDeny)),
            Limit::Wide => Some((severity, FindingKind::HostsWide, Key::HostsAllow)),
            Limit::Nobody | Limit::Listed | Limit::Loopback => None,
        };
        if let Some((severity, kind, key)) = found {
            self.report.add(subject.finding(severity, kind, key));
        }
        for (key, severity) in [
            (Key::HostsAllow, Severity::Low),
            (Key::HostsDeny, Severity::Medium),
        ] {
            let list = subject.module.settings.text(key).map(Hosts::read);
            // With `*` in the list, its names change nothing.
            if list.is_some_and(|list| list.has_names && !list.is_everybody()) {
                self.report
                    .add(subject.finding(severity, FindingKind::HostsByName, key));
            }
        }
    }

    /// User, chroot and links.
    fn confinement(&mut self, subject: &Subject<'_, 'a>) {
        let settings = &subject.module.settings;
        let can_write = subject.access.can_write;
        let either = |writable, readable| if can_write { writable } else { readable };
        if subject.access.is_root {
            let severity = either(Severity::High, Severity::Medium);
            self.report
                .add(subject.finding(severity, FindingKind::RunsAsRoot, Key::Uid));
        } else if settings
            .text(Key::Gid)
            .is_some_and(|groups| groups.entries().any(is_root))
        {
            let severity = either(Severity::Medium, Severity::Low);
            self.report
                .add(subject.finding(severity, FindingKind::GroupRoot, Key::Gid));
        }

        let path = settings.text(Key::Path);
        // There is nothing outside of the root.
        if path.map(Place::of) != Some(Place::Root) {
            let is_split = path.is_some_and(is_split);
            // `None` if the daemon tries it and goes on without it.
            let chroot = if settings.get(Key::UseChroot).is_some() {
                Some(settings.flag(Key::UseChroot, true, false))
            } else if is_split || self.is_before(3, 2, 7) == Some(true) {
                Some(true)
            } else {
                None
            };
            if chroot == Some(false) {
                let severity = either(Severity::Medium, Severity::Low);
                self.report
                    .add(subject.finding(severity, FindingKind::ChrootOff, Key::UseChroot));
            } else if chroot.is_none() {
                self.report.add(subject.finding(
                    Severity::Info,
                    FindingKind::ChrootMayFail,
                    Key::UseChroot,
                ));
            }
            let is_needed = chroot != Some(true) || is_split;
            if is_needed && !settings.flag(Key::MungeSymlinks, true, false) {
                let severity = if !can_write {
                    Severity::Low
                } else if self.is_hardened() || chroot.is_none() {
                    Severity::Medium
                } else {
                    Severity::High
                };
                self.report.add(subject.finding(
                    severity,
                    FindingKind::LinksNotMunged,
                    Key::MungeSymlinks,
                ));
            }
        }
        if settings.flag(Key::InsecureLinks, false, true) {
            let severity = either(Severity::High, Severity::Medium);
            self.report
                .add(subject.finding(severity, FindingKind::InsecureLinks, Key::InsecureLinks));
        }
    }

    fn login(&mut self, subject: &Subject<'_, 'a>, users: Users) {
        for (is_found, severity, kind) in [
            (users.is_wildcard, Severity::Low, FindingKind::UsersWildcard),
            (users.is_override, Severity::Low, FindingKind::UsersCanWrite),
            (
                users.is_unreached,
                Severity::Medium,
                FindingKind::UserRuleUnreached,
            ),
            (users.is_split, Severity::Medium, FindingKind::UserRuleSplit),
        ] {
            if is_found {
                self.report
                    .add(subject.finding(severity, kind, Key::AuthUsers));
            }
        }
        let settings = &subject.module.settings;
        if self.policy.reach() != Reach::Tunnel {
            let severity = match settings.text(Key::AuthDigest) {
                Some(digest) if digest.is_word("sha1") => Some(Severity::Low),
                Some(digest) if digest.is_word("md5") || digest.is_word("md4") => {
                    Some(Severity::Medium)
                }
                // Another name lets nobody in and is reported as unclear. An unknown
                // version may not have the setting.
                Some(_) => self.policy.version().is_none().then_some(Severity::Low),
                None => Some(match self.is_before(3, 2, 7) {
                    Some(true) => Severity::Medium,
                    Some(false) => Severity::Info,
                    None => Severity::Low,
                }),
            };
            if let Some(severity) = severity {
                self.digest
                    .add(subject.finding(severity, FindingKind::LoginDigest, Key::AuthDigest));
            }
        }

        let Some(file) = settings.text(Key::SecretsFile) else {
            self.report.add(subject.finding(
                Severity::Low,
                FindingKind::LoginWithoutSecrets,
                Key::SecretsFile,
            ));
            return;
        };
        let is_checked = settings.flag(Key::StrictModes, true, false);
        if !is_checked {
            self.report.add(subject.finding(
                Severity::Medium,
                FindingKind::SecretsNotChecked,
                Key::StrictModes,
            ));
        }
        self.secrets_place(subject, is_checked);
        self.secrets_text(subject, file);
    }

    fn secrets_place(&mut self, subject: &Subject<'_, 'a>, is_checked: bool) {
        let Some(file) = path(&subject.module.settings, Key::SecretsFile) else {
            return;
        };
        if Place::of(file) == Place::Open {
            self.report.add(subject.finding(
                Severity::Medium,
                FindingKind::SecretsInOpenPlace,
                Key::SecretsFile,
            ));
        }
        let severity = self
            .survey
            .modules()
            .filter(|other| other.path.is_some_and(|folder| is_below(file, folder)))
            .map(|other| {
                if other.can_write || other.is_root || !is_checked {
                    Severity::High
                } else {
                    Severity::Medium
                }
            })
            .max();
        if let Some(severity) = severity {
            self.report.add(subject.finding(
                severity,
                FindingKind::SecretsInModule,
                Key::SecretsFile,
            ));
        }
    }

    /// Compares the users with the text of the secrets file.
    fn secrets_text(&mut self, subject: &Subject<'_, 'a>, file: Text<'a>) {
        let Some(secrets) = self.secrets.iter().find(|secrets| secrets.is_at(file)) else {
            self.report.add(subject.finding(
                Severity::Info,
                FindingKind::SecretsNotSeen,
                Key::SecretsFile,
            ));
            return;
        };
        let Some(users) = subject.module.settings.text(Key::AuthUsers) else {
            return;
        };
        let missing = rules(users)
            .filter(|rule| rule.is_one_user() && rule.access != crate::users::Access::Deny)
            .filter(|rule| secrets.has_user(rule.name) == Some(false))
            .count();
        if missing > 0 {
            let finding =
                subject.finding(Severity::Low, FindingKind::UserWithoutSecret, Key::AuthUsers);
            self.report
                .add(finding.times(u32::try_from(missing).unwrap_or(u32::MAX)));
        }
    }

    /// What clients can do besides reading and writing files.
    fn abilities(&mut self, subject: &Subject<'_, 'a>, is_public: bool) {
        let settings = &subject.module.settings;
        let access = &subject.access;
        let options = Options::read(settings.text(Key::RefuseOptions));
        if access.can_write && options.delete {
            self.report.add(subject.finding(
                Severity::Low,
                FindingKind::DeleteAllowed,
                Key::RefuseOptions,
            ));
        }
        if options.write_devices || options.copy_devices {
            let is_high = (options.write_devices && access.can_write)
                || (options.copy_devices && access.can_read && access.is_root);
            let severity = if is_high {
                Severity::High
            } else {
                Severity::Medium
            };
            self.report.add(subject.finding(
                severity,
                FindingKind::DevicesAllowed,
                Key::RefuseOptions,
            ));
        }
        let filter = [Key::Filter, Key::Exclude, Key::ExcludeFrom]
            .into_iter()
            .find(|key| settings.text(*key).is_some());
        if let Some(key) = filter.filter(|_| access.can_read) {
            let severity = if is_public {
                Severity::Info
            } else {
                Severity::Low
            };
            self.report
                .add(subject.finding(severity, FindingKind::FilterNotProtection, key));
        }
        let modes = settings.text(Key::IncomingChmod);
        if access.can_write && modes.and_then(opens_new_files) == Some(true) {
            self.report.add(subject.finding(
                Severity::Medium,
                FindingKind::IncomingMode,
                Key::IncomingChmod,
            ));
        }
    }

    /// Counts what is reported once for the whole text.
    fn count(&mut self, subject: &Subject<'_, 'a>, is_public: bool) {
        let settings = &subject.module.settings;
        if !is_public && settings.flag(Key::List, true, true) {
            self.listed
                .add(subject.finding(Severity::Info, FindingKind::Listed, Key::List));
        }
        if subject.access.can_write && !settings.flag(Key::TransferLogging, false, false) {
            self.not_logged.add(subject.finding(
                Severity::Info,
                FindingKind::NotLogged,
                Key::TransferLogging,
            ));
        }
        let limit = settings.text(Key::MaxConnections).and_then(number);
        if limit.unwrap_or(0) == 0 {
            self.not_limited.add(subject.finding(
                Severity::Low,
                FindingKind::NoConnectionLimit,
                Key::MaxConnections,
            ));
        }
        let severity = match self.policy.reach() {
            Reach::Unknown | Reach::OtherNetworks => Some(Severity::Medium),
            Reach::LocalNetwork => Some(Severity::Low),
            Reach::Tunnel => None,
        };
        let is_local = self.is_local(&subject.access);
        if let Some(severity) = severity.filter(|_| !is_public && !is_local) {
            self.not_encrypted.add(
                Finding::new(severity, FindingKind::NotEncrypted)
                    .module(subject.module.number)
                    .at(subject.module.line),
            );
        }
    }

    fn version(&mut self) {
        let found = match self.policy.version().map(Version::fixes) {
            None => Some((Severity::Low, FindingKind::VersionUnknown)),
            Some(Fixes::Few) => Some((Severity::High, FindingKind::VersionVulnerable)),
            Some(Fixes::AllButOne) => Some((Severity::Medium, FindingKind::VersionVulnerable)),
            Some(Fixes::All) => None,
        };
        if let Some((severity, kind)) = found {
            self.report.add(Finding::new(severity, kind));
        }
    }

    fn proxy(&mut self, globals: &Settings<'a>) {
        if !globals.flag(Key::ProxyProtocol, false, true) {
            return;
        }
        let is_hardened = self.is_hardened();
        let hosts = globals.text(Key::ProxyProtocolHosts).map(Hosts::read);
        let found = match hosts {
            None if is_hardened => Some((Severity::Low, FindingKind::ProxyWithoutHosts)),
            Some(hosts) if !hosts.is_wide() => {
                // An older version does not know the list.
                (!is_hardened).then_some((Severity::Medium, FindingKind::ProxyProtocol))
            }
            _ => Some((Severity::High, FindingKind::ProxyProtocol)),
        };
        if let Some((severity, kind)) = found {
            let mut finding = Finding::new(severity, kind).key(Key::ProxyProtocol);
            finding.line = globals.get(Key::ProxyProtocol).map(|setting| setting.line);
            self.report.add(finding);
        }
    }
}

impl<'a, R: Report> Visitor<'a> for Judge<'a, '_, R> {
    fn remark(&mut self, finding: Finding) {
        self.report.add(finding);
    }

    fn module(&mut self, module: &Module<'a>) {
        let subject = Subject {
            module,
            access: Access::new(&module.settings, !self.is_hardened()),
        };
        self.identity(module, &subject);
        if let Some(key) = subject.access.closed_by {
            self.report
                .add(subject.finding(Severity::Info, FindingKind::ModuleOff, key));
            return;
        }
        let is_public = self.policy.is_public(module.name) && !subject.access.can_write;
        self.openness(&subject, is_public);
        self.hosts(&subject, is_public);
        self.confinement(&subject);
        if let Some(users) = subject.access.users {
            self.login(&subject, users);
        }
        commands::judge(&subject, self.survey, self.is_hardened(), self.report);
        self.abilities(&subject, is_public);
        self.count(&subject, is_public);
    }

    fn end(&mut self, globals: &Settings<'a>, modules: u32) {
        if modules == 0 {
            self.report
                .add(Finding::new(Severity::Info, FindingKind::NoModule));
        }
        let unused = self
            .policy
            .public()
            .iter()
            .filter(|name| !self.survey.modules().any(|module| module.name.is(name)))
            .count();
        if unused > 0 {
            self.report.add(
                Finding::new(Severity::Low, FindingKind::PublicNameUnused)
                    .times(u32::try_from(unused).unwrap_or(u32::MAX)),
            );
        }
        self.version();
        self.proxy(globals);
        for tally in [
            self.not_encrypted,
            self.digest,
            self.not_limited,
            self.not_logged,
            self.listed,
        ] {
            tally.report(self.report);
        }
    }
}
