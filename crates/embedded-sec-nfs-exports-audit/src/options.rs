//! Lists of options, and what counts in the end.

use crate::client::decimal;
use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::input::{Setup, Version};
use crate::item::Item;
use crate::text::is_blank;

/// First versions of nfs-utils, from the change logs.
const FIRST_NO_SUBTREE: Version = Version::new(1, 1, 0);
const FIRST_SYNC: Version = Version::new(1, 0, 1);
const FIRST_PNFS: Version = Version::new(1, 3, 3);
const FIRST_LABEL: Version = Version::new(2, 1, 1);
const FIRST_TLS: Version = Version::new(2, 6, 3);
const FIRST_REEXPORT: Version = Version::new(2, 6, 3);
pub(crate) const FIRST_SIGNED: Version = Version::new(2, 9, 1);
const FIRST_IO_MODE: Version = Version::new(3, 2, 1);

/// How a client proves who its user is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavour {
    Sys,
    Krb5,
    Krb5i,
    Krb5p,
    None,
    /// Not known. Judged like `sys`.
    Other,
}

impl Flavour {
    pub(crate) const ALL: [Self; 6] = [
        Self::Sys,
        Self::Krb5,
        Self::Krb5i,
        Self::Krb5p,
        Self::None,
        Self::Other,
    ];

    pub(crate) fn parse(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"sys" => Self::Sys,
            b"krb5" => Self::Krb5,
            b"krb5i" => Self::Krb5i,
            b"krb5p" => Self::Krb5p,
            b"none" | b"null" => Self::None,
            _ => return None,
        })
    }

    /// Kerberos proves the user.
    pub(crate) const fn is_strong(self) -> bool {
        matches!(self, Self::Krb5 | Self::Krb5i | Self::Krb5p)
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// Two options that exclude each other.
#[derive(Clone, Copy)]
struct Switch {
    /// The one that protects less is on.
    weak: bool,
    /// Set in the list that is being read.
    seen: bool,
}

impl Switch {
    const fn new(weak: bool) -> Self {
        Self { weak, seen: false }
    }

    /// `true` if it contradicts an earlier option of the same list. The weaker one counts
    /// then, since the manual does not say which.
    fn set(&mut self, weak: bool) -> bool {
        let contradicts = self.seen && self.weak != weak;
        self.weak = weak || contradicts;
        self.seen = true;
        contradicts
    }
}

/// The options that can differ between flavours.
#[derive(Clone, Copy)]
struct Switches {
    write: Switch,
    root: Switch,
    users: Switch,
}

impl Switches {
    fn of(&mut self, right: Right) -> &mut Switch {
        match right {
            Right::Write => &mut self.write,
            Right::Root => &mut self.root,
            Right::Users => &mut self.users,
        }
    }
}

/// What clients may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rights {
    pub(crate) write: bool,
    /// Root of the client stays root.
    pub(crate) root: bool,
    /// Users keep their numbers. `false` with `all_squash`.
    pub(crate) users: bool,
}

#[derive(Clone, Copy)]
enum Right {
    Write,
    Root,
    Users,
}

/// What must be mounted for the share to exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mountpoint {
    NotStated,
    /// The shared directory itself.
    Itself,
    Another,
}

/// What TLS proves if it is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tls {
    NotRequired,
    /// Encrypted, for every client.
    AnyClient,
    /// Clients with a certificate only.
    KnownClient,
}

const TLS_NONE: u8 = 1;
const TLS_ANY: u8 = 2;
const TLS_KNOWN: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Flag,
    Value,
    Either,
}

/// The options of a client, or the defaults of a line.
#[derive(Clone, Copy)]
pub(crate) struct Options {
    /// From before the first `sec`.
    base: Switches,
    flavours: [Switches; 6],
    /// Flavours that are allowed, as bits.
    present: u8,
    /// Flavours of the last `sec`.
    current: u8,
    /// Flavours of this list.
    listed: u8,
    asynchronous: Switch,
    is_sync_stated: bool,
    high_ports: Switch,
    no_subtree: Switch,
    open_locks: Switch,
    crossmnt: Switch,
    pnfs: Switch,
    labels: Switch,
    unsigned: Switch,
    anonymous_user: Switch,
    anonymous_group: Switch,
    tls: u8,
    is_tls_seen: bool,
    mountpoint: Mountpoint,
    is_root_of_all: bool,
    refer: Option<Item>,
}

const fn form(item: Item) -> Form {
    match item {
        Item::Mountpoint | Item::Mp => Form::Either,
        Item::Fsid
        | Item::Anonuid
        | Item::Anongid
        | Item::Sec
        | Item::Xprtsec
        | Item::Refer
        | Item::Replicas
        | Item::Reexport
        | Item::ReadIo
        | Item::WriteIo => Form::Value,
        _ => Form::Flag,
    }
}

/// Options are written in lower case. `RW` is none.
fn option(name: &[u8]) -> Option<Item> {
    Some(match name {
        b"ro" => Item::Ro,
        b"rw" => Item::Rw,
        b"sync" => Item::Sync,
        b"async" => Item::Async,
        b"root_squash" => Item::RootSquash,
        b"no_root_squash" => Item::NoRootSquash,
        b"all_squash" => Item::AllSquash,
        b"no_all_squash" => Item::NoAllSquash,
        b"secure" => Item::Secure,
        b"insecure" => Item::Insecure,
        b"subtree_check" => Item::SubtreeCheck,
        b"no_subtree_check" => Item::NoSubtreeCheck,
        b"wdelay" => Item::Wdelay,
        b"no_wdelay" => Item::NoWdelay,
        b"hide" => Item::Hide,
        b"nohide" => Item::Nohide,
        b"crossmnt" => Item::Crossmnt,
        b"nocrossmnt" => Item::Nocrossmnt,
        b"secure_locks" => Item::SecureLocks,
        b"insecure_locks" => Item::InsecureLocks,
        b"auth_nlm" => Item::AuthNlm,
        b"no_auth_nlm" => Item::NoAuthNlm,
        b"acl" => Item::Acl,
        b"no_acl" => Item::NoAcl,
        b"nordirplus" => Item::Nordirplus,
        b"pnfs" => Item::Pnfs,
        b"no_pnfs" => Item::NoPnfs,
        b"security_label" => Item::SecurityLabel,
        b"sign_fh" => Item::SignFh,
        b"no_sign_fh" => Item::NoSignFh,
        b"mountpoint" => Item::Mountpoint,
        b"mp" => Item::Mp,
        b"fsid" => Item::Fsid,
        b"anonuid" => Item::Anonuid,
        b"anongid" => Item::Anongid,
        b"sec" => Item::Sec,
        b"xprtsec" => Item::Xprtsec,
        b"refer" => Item::Refer,
        b"replicas" => Item::Replicas,
        b"reexport" => Item::Reexport,
        b"read_io" => Item::ReadIo,
        b"write_io" => Item::WriteIo,
        _ => return None,
    })
}

const fn first_version(item: Item) -> Option<Version> {
    match item {
        Item::Pnfs | Item::NoPnfs => Some(FIRST_PNFS),
        Item::SecurityLabel => Some(FIRST_LABEL),
        Item::Xprtsec => Some(FIRST_TLS),
        Item::Reexport => Some(FIRST_REEXPORT),
        Item::SignFh | Item::NoSignFh => Some(FIRST_SIGNED),
        Item::ReadIo | Item::WriteIo => Some(FIRST_IO_MODE),
        _ => None,
    }
}

/// An option at its first `=`.
fn split_value(option: &[u8]) -> (&[u8], Option<&[u8]>) {
    match option.iter().position(|byte| *byte == b'=') {
        Some(sign) => (
            option.get(..sign).unwrap_or_default(),
            Some(option.get(sign.saturating_add(1)..).unwrap_or_default()),
        ),
        None => (option, None),
    }
}

/// Whether a word in the place of a client is a list of options without brackets.
pub(crate) fn looks_like_options(word: &[u8]) -> bool {
    word.contains(&b',') || word.contains(&b'=') || option(word).is_some()
}

/// Whether a number of a user or group is, or may become, that of root. `None` for what
/// is no number of 32 bits.
fn is_root(value: &[u8]) -> Option<bool> {
    decimal(value).map(|number| number == 0)
}

/// Whether a wrong value may be read as zero: in another spelling, after an overflow, or
/// since it does not begin with a number, like the name of a user. What programs do with
/// such a value is not documented.
fn may_be_root(value: &[u8]) -> bool {
    let digits = value
        .strip_prefix(b"-")
        .or(value.strip_prefix(b"+"))
        .unwrap_or(value);
    digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .fold(0_u32, |number, digit| {
            number
                .wrapping_mul(10)
                .wrapping_add(u32::from(digit.wrapping_sub(b'0')))
        })
        == 0
}

impl Options {
    /// The defaults of nfs-utils. An unknown version counts as 1.1.0 or newer here; what
    /// was different before is reported by the caller.
    pub(crate) fn new(setup: &Setup<'_>) -> Self {
        let is_before = |first: Version| setup.version.is_some_and(|version| version < first);
        let base = Switches {
            write: Switch::new(false),
            root: Switch::new(false),
            users: Switch::new(true),
        };
        Self {
            base,
            flavours: [base; 6],
            present: 0,
            current: 0,
            listed: 0,
            asynchronous: Switch::new(is_before(FIRST_SYNC)),
            is_sync_stated: false,
            high_ports: Switch::new(false),
            no_subtree: Switch::new(!is_before(FIRST_NO_SUBTREE)),
            open_locks: Switch::new(false),
            crossmnt: Switch::new(false),
            pnfs: Switch::new(false),
            labels: Switch::new(false),
            unsigned: Switch::new(true),
            anonymous_user: Switch::new(false),
            anonymous_group: Switch::new(false),
            tls: TLS_NONE | TLS_ANY | TLS_KNOWN,
            is_tls_seen: false,
            mountpoint: Mountpoint::NotStated,
            is_root_of_all: false,
            refer: None,
        }
    }

    /// Contradictions count only within one list. A client may change the defaults.
    fn begin_list(&mut self) {
        self.listed = 0;
        self.current = 0;
        self.is_tls_seen = false;
        for switches in core::iter::once(&mut self.base).chain(&mut self.flavours) {
            switches.write.seen = false;
            switches.root.seen = false;
            switches.users.seen = false;
        }
        for switch in [
            &mut self.asynchronous,
            &mut self.high_ports,
            &mut self.no_subtree,
            &mut self.open_locks,
            &mut self.crossmnt,
            &mut self.pnfs,
            &mut self.labels,
            &mut self.unsigned,
            &mut self.anonymous_user,
            &mut self.anonymous_group,
        ] {
            switch.seen = false;
        }
    }

    /// Reads a list on top of what is known.
    pub(crate) fn read(
        &mut self,
        list: &[u8],
        setup: &Setup<'_>,
        place: Place,
        report: &mut Report<'_>,
    ) {
        self.begin_list();
        let is_space = |byte: u8| is_blank(byte) || byte == b'\n';
        let has_space = list.iter().any(|byte| is_space(*byte));
        let mut end = 0_usize;
        for option_text in list.split(|byte| *byte == b',' || is_space(*byte)) {
            end = end.saturating_add(option_text.len());
            let next = list.get(end);
            end = end.saturating_add(1);
            // The backslash of a continued line is no part of the option.
            let option_text = match next {
                Some(b'\n' | b'\r') => option_text.strip_suffix(b"\\").unwrap_or(option_text),
                _ => option_text,
            };
            if !option_text.is_empty() {
                self.apply(option_text, setup, place, report);
            } else if !has_space {
                report(Finding::new(Severity::Low, FindingKind::OptionEmpty).at(place));
            }
        }
    }

    fn apply(
        &mut self,
        text: &[u8],
        setup: &Setup<'_>,
        place: Place,
        report: &mut Report<'_>,
    ) {
        let (name, value) = split_value(text);
        let Some(item) = option(name) else {
            report(Finding::new(Severity::Medium, FindingKind::OptionUnknown).at(place));
            return;
        };
        if let Some(first) = first_version(item) {
            let kind = FindingKind::OptionVersion(item);
            match setup.version {
                Some(version) if version < first => {
                    report(Finding::new(Severity::Medium, kind).at(place));
                }
                // Only these protect, so only they are missed in an old version.
                None if matches!(item, Item::Xprtsec | Item::SignFh) => {
                    report(Finding::new(Severity::Info, kind).at(place));
                }
                _ => {}
            }
        }
        let is_value_right = match form(item) {
            Form::Flag => value.is_none(),
            Form::Value => value.is_some_and(|value| !value.is_empty()),
            Form::Either => value.map_or(true, |value| !value.is_empty()),
        };
        let outcome = match form(item) {
            Form::Flag => Outcome {
                is_value_right,
                contradicts: self.set_flag(item, is_value_right),
            },
            _ => self.set_value(item, value.unwrap_or_default(), is_value_right),
        };
        if !outcome.is_value_right {
            report(Finding::new(Severity::Medium, FindingKind::OptionValue(item)).at(place));
        }
        if outcome.contradicts {
            report(Finding::new(Severity::Medium, FindingKind::OptionContradiction(item)).at(place));
        }
    }

    /// `true` if it contradicts an earlier option. An option that protects does not count
    /// if it has a value, as in `ro=host`.
    fn set_flag(&mut self, item: Item, is_right: bool) -> bool {
        let (switch, weak) = match item {
            Item::Rw => return self.set_right(Right::Write, true),
            Item::Ro if is_right => return self.set_right(Right::Write, false),
            Item::NoRootSquash => return self.set_right(Right::Root, true),
            Item::RootSquash if is_right => return self.set_right(Right::Root, false),
            Item::NoAllSquash => return self.set_right(Right::Users, true),
            Item::AllSquash if is_right => return self.set_right(Right::Users, false),
            Item::Async => (&mut self.asynchronous, true),
            Item::Sync => (&mut self.asynchronous, false),
            Item::Insecure => (&mut self.high_ports, true),
            Item::Secure => (&mut self.high_ports, false),
            Item::NoSubtreeCheck => (&mut self.no_subtree, true),
            Item::SubtreeCheck => (&mut self.no_subtree, false),
            Item::InsecureLocks | Item::NoAuthNlm => (&mut self.open_locks, true),
            Item::SecureLocks | Item::AuthNlm => (&mut self.open_locks, false),
            Item::Crossmnt => (&mut self.crossmnt, true),
            Item::Nocrossmnt => (&mut self.crossmnt, false),
            Item::Pnfs => (&mut self.pnfs, true),
            Item::NoPnfs => (&mut self.pnfs, false),
            Item::SecurityLabel => (&mut self.labels, true),
            Item::NoSignFh => (&mut self.unsigned, true),
            Item::SignFh => (&mut self.unsigned, false),
            // Known, but without a judgement.
            _ => return false,
        };
        if !weak && !is_right {
            return false;
        }
        let contradicts = switch.set(weak);
        if matches!(item, Item::Sync | Item::Async) {
            self.is_sync_stated = true;
        }
        contradicts
    }

    fn set_right(&mut self, right: Right, weak: bool) -> bool {
        let mut contradicts = false;
        if self.current == 0 {
            // Before the first `sec` of this list. Flavours of the defaults change too, but
            // not in every version (Red Hat bug 1359042). So an option that protects does
            // not count for them if they had the weaker one.
            for (flavour, switches) in Flavour::ALL.iter().zip(&mut self.flavours) {
                let switch = switches.of(right);
                if !weak && switch.weak && self.present & flavour.bit() != 0 {
                    contradicts = true;
                } else {
                    switch.set(weak);
                }
            }
            contradicts |= self.base.of(right).set(weak);
            return contradicts;
        }
        for (flavour, switches) in Flavour::ALL.iter().zip(&mut self.flavours) {
            if self.current & flavour.bit() != 0 {
                contradicts |= switches.of(right).set(weak);
            }
        }
        contradicts
    }

    fn set_value(&mut self, item: Item, value: &[u8], is_filled: bool) -> Outcome {
        let mut outcome = Outcome {
            is_value_right: is_filled,
            contradicts: false,
        };
        match item {
            // Without a value, both let everything through.
            Item::Sec => return self.set_flavours(value),
            Item::Xprtsec => return self.set_tls(value),
            Item::Anonuid | Item::Anongid => {
                // No value is no number either.
                let number = is_root(value);
                outcome.is_value_right = number.is_some();
                let weak = number.unwrap_or_else(|| may_be_root(value));
                let switch = if item == Item::Anonuid {
                    &mut self.anonymous_user
                } else {
                    &mut self.anonymous_group
                };
                outcome.contradicts = switch.set(weak);
            }
            _ if !is_filled => {}
            Item::Fsid => {
                self.is_root_of_all = value == b"root" || value.iter().all(|byte| *byte == b'0');
            }
            Item::Mountpoint | Item::Mp => {
                self.mountpoint = if value.is_empty() {
                    Mountpoint::Itself
                } else {
                    Mountpoint::Another
                };
            }
            Item::Refer | Item::Replicas => {
                outcome.is_value_right = value.contains(&b'@');
                self.refer = Some(item);
            }
            Item::Reexport => {
                outcome.is_value_right = matches!(value, b"auto-fsidnum" | b"predefined-fsidnum");
            }
            Item::ReadIo | Item::WriteIo => {
                outcome.is_value_right = matches!(value, b"buffered" | b"dontcache" | b"direct");
            }
            _ => {}
        }
        outcome
    }

    fn set_flavours(&mut self, value: &[u8]) -> Outcome {
        let mut outcome = Outcome {
            is_value_right: true,
            contradicts: false,
        };
        self.current = 0;
        for name in value.split(|byte| *byte == b':') {
            let flavour = Flavour::parse(name).unwrap_or_else(|| {
                outcome.is_value_right = false;
                Flavour::Other
            });
            if self.listed & flavour.bit() != 0 {
                // Twice in one list. What was said before stays, and more is added.
                outcome.contradicts = true;
            } else {
                for (known, switches) in Flavour::ALL.iter().zip(&mut self.flavours) {
                    if *known == flavour {
                        // A flavour of the defaults keeps its rights. Whether it does is
                        // not documented, and they may be the weaker ones.
                        if self.present & flavour.bit() == 0 {
                            *switches = self.base;
                        }
                        // An option behind `sec` may differ from one before the first.
                        switches.write.seen = false;
                        switches.root.seen = false;
                        switches.users.seen = false;
                    }
                }
            }
            self.current |= flavour.bit();
        }
        self.listed |= self.current;
        self.present |= self.current;
        outcome
    }

    fn set_tls(&mut self, value: &[u8]) -> Outcome {
        let mut outcome = Outcome {
            is_value_right: true,
            contradicts: self.is_tls_seen,
        };
        let mut allowed = 0;
        for policy in value.split(|byte| *byte == b':') {
            allowed |= match policy {
                b"none" => TLS_NONE,
                b"tls" => TLS_ANY,
                b"mtls" => TLS_KNOWN,
                _ => {
                    outcome.is_value_right = false;
                    TLS_NONE
                }
            };
        }
        self.tls = if self.is_tls_seen {
            self.tls | allowed
        } else {
            allowed
        };
        self.is_tls_seen = true;
        outcome
    }

    /// The flavours that are allowed, each with its rights.
    pub(crate) fn rights(&self) -> impl Iterator<Item = (Flavour, Rights)> + Clone + '_ {
        let (present, is_default) = if self.present == 0 {
            (Flavour::Sys.bit(), true)
        } else {
            (self.present, false)
        };
        Flavour::ALL
            .into_iter()
            .zip(&self.flavours)
            .filter(move |(flavour, _)| present & flavour.bit() != 0)
            .map(move |(flavour, switches)| {
                let switches = if is_default { &self.base } else { switches };
                let rights = Rights {
                    write: switches.write.weak,
                    root: switches.root.weak,
                    users: switches.users.weak,
                };
                (flavour, rights)
            })
    }

    /// For the old clients `gss/...`, which stand for a flavour.
    pub(crate) fn allow_only(&mut self, flavour: Flavour) {
        if self.present == 0 {
            self.present = flavour.bit();
            self.flavours = [self.base; 6];
        }
    }

    pub(crate) fn has_flavours(&self) -> bool {
        self.present != 0
    }

    pub(crate) fn tls(&self, setup: &Setup<'_>) -> Tls {
        if self.tls & TLS_NONE != 0 || setup.may_be_older(FIRST_TLS) {
            Tls::NotRequired
        } else if self.tls & TLS_ANY != 0 {
            Tls::AnyClient
        } else {
            Tls::KnownClient
        }
    }

    pub(crate) const fn is_asynchronous(&self) -> bool {
        self.asynchronous.weak
    }

    pub(crate) const fn is_sync_stated(&self) -> bool {
        self.is_sync_stated
    }

    pub(crate) const fn allows_high_ports(&self) -> bool {
        self.high_ports.weak
    }

    pub(crate) const fn checks_subtree(&self) -> bool {
        !self.no_subtree.weak
    }

    pub(crate) const fn has_open_locks(&self) -> bool {
        self.open_locks.weak
    }

    pub(crate) const fn has_crossmnt(&self) -> bool {
        self.crossmnt.weak
    }

    pub(crate) const fn has_pnfs(&self) -> bool {
        self.pnfs.weak
    }

    pub(crate) const fn has_labels(&self) -> bool {
        self.labels.weak
    }

    pub(crate) const fn is_signed(&self) -> bool {
        !self.unsigned.weak
    }

    pub(crate) const fn is_anonymous_user_root(&self) -> bool {
        self.anonymous_user.weak
    }

    pub(crate) const fn is_anonymous_group_root(&self) -> bool {
        self.anonymous_group.weak
    }

    pub(crate) const fn mountpoint(&self) -> Mountpoint {
        self.mountpoint
    }

    pub(crate) const fn is_root_of_all(&self) -> bool {
        self.is_root_of_all
    }

    pub(crate) const fn refer(&self) -> Option<Item> {
        self.refer
    }
}

struct Outcome {
    is_value_right: bool,
    contradicts: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};
    use std::vec::Vec;

    const NEW: Setup<'static> = Setup::new().with_version(Version::new(2, 8, 3));

    /// Reads lists on top of each other. The second value has the findings.
    fn read(lists: &[&str], setup: &Setup<'_>) -> (Options, String) {
        let mut options = Options::new(setup);
        let mut findings = Vec::new();
        for list in lists {
            options.read(list.as_bytes(), setup, Place::new(0, 1), &mut |finding| {
                findings.push(finding);
            });
        }
        let texts: Vec<String> = findings
            .iter()
            .map(|finding| {
                let item = finding.kind.item().map_or("-", Item::name);
                std::format!("{} {item}", &finding.kind.code()[4..])
            })
            .collect();
        (options, texts.join(", "))
    }

    /// Each flavour with w (write), r (root) and u (users keep their numbers).
    fn rights(lists: &[&str]) -> String {
        read(lists, &NEW)
            .0
            .rights()
            .map(|(flavour, rights)| {
                std::format!(
                    "{flavour:?}:{}{}{}",
                    if rights.write { "w" } else { "" },
                    if rights.root { "r" } else { "" },
                    if rights.users { "u" } else { "" }
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn findings(list: &str) -> String {
        read(&[list], &NEW).1
    }

    #[test]
    fn defaults() {
        let (options, _) = read(&[], &NEW);
        assert_eq!(rights(&[]), "Sys:u");
        assert!(!options.is_asynchronous() && !options.is_sync_stated());
        assert!(!options.checks_subtree() && !options.allows_high_ports());
        assert_eq!(options.tls(&NEW), Tls::NotRequired);
        assert_eq!(options.mountpoint(), Mountpoint::NotStated);

        let old = Setup::new().with_version(Version::new(1, 0, 0));
        let (options, _) = read(&[], &old);
        assert!(options.is_asynchronous() && options.checks_subtree());
        let (options, _) = read(&[], &Setup::new());
        assert!(!options.is_asynchronous() && !options.checks_subtree());
    }

    #[test]
    fn rights_of_flavours() {
        assert_eq!(rights(&["rw,no_root_squash"]), "Sys:wru");
        assert_eq!(rights(&["all_squash"]), "Sys:");
        // What stands before the first `sec` holds for all.
        assert_eq!(rights(&["rw,sec=krb5p:krb5"]), "Krb5:wu Krb5p:wu");
        assert_eq!(rights(&["sec=krb5p,rw,sec=sys,ro"]), "Sys:u Krb5p:wu");
        assert_eq!(rights(&["sec=krb5p,rw,sec=sys"]), "Sys:u Krb5p:wu");
        assert_eq!(rights(&["ro,sec=krb5p,rw,sec=sys"]), "Sys:u Krb5p:wu");
        assert_eq!(rights(&["sec=sys,rw,no_root_squash,sec=none"]), "Sys:wru None:u");
        // A client changes the defaults of its line.
        assert_eq!(rights(&["rw,no_root_squash", "ro"]), "Sys:ru");
        assert_eq!(rights(&["ro,sec=krb5", "rw"]), "Krb5:wu");
        assert_eq!(rights(&["ro,sec=krb5:sys", "rw"]), "Sys:wu Krb5:wu");
        assert_eq!(rights(&["sec=sys,rw", "sec=krb5p,ro"]), "Sys:wu Krb5p:u");
        assert_eq!(rights(&["sec=sys,rw", "sec=sys"]), "Sys:wu");
        assert_eq!(rights(&["sec=sys,rw", "sec=sys,ro"]), "Sys:u");
        assert_eq!(findings("ro,sec=krb5p,rw,sec=sys,root_squash"), "");
    }

    #[test]
    fn contradictions_count_as_the_weaker_option() {
        for (list, expected, item) in [
            ("rw,ro", "Sys:wu", "ro"),
            ("ro,rw", "Sys:wu", "rw"),
            ("root_squash,no_root_squash", "Sys:ru", "no_root_squash"),
            ("no_root_squash,root_squash", "Sys:ru", "root_squash"),
            ("all_squash,no_all_squash", "Sys:u", "no_all_squash"),
            ("sec=sys,rw,sec=sys,ro", "Sys:wu", ""),
        ] {
            assert_eq!(rights(&[list]), expected, "{list}");
            if !item.is_empty() {
                assert_eq!(findings(list), std::format!("OPTION-CONTRADICTION {item}"));
            }
        }
        assert_eq!(
            findings("sec=sys,rw,sec=sys,ro"),
            "OPTION-CONTRADICTION sec, OPTION-CONTRADICTION ro"
        );
        assert_eq!(findings("async,sync"), "OPTION-CONTRADICTION sync");
        assert!(read(&["async,sync"], &NEW).0.is_asynchronous());
        assert_eq!(findings("insecure_locks,auth_nlm"), "OPTION-CONTRADICTION auth_nlm");
        assert_eq!(findings("rw,rw,sync,sync"), "");
        // Two lists do not contradict each other.
        assert_eq!(read(&["async,rw", "sync,ro"], &NEW).1, "");
    }

    /// `sec` in the defaults: some versions then ignore these options of the client.
    #[test]
    fn restrictions_behind_a_flavour_of_the_defaults() {
        for (defaults, list, expected, items) in [
            ("sec=sys,rw", "ro", "Sys:wu", "OPTION-CONTRADICTION ro"),
            ("rw,sec=sys", "ro", "Sys:wu", "OPTION-CONTRADICTION ro"),
            ("sec=sys,rw", "ro,sec=sys", "Sys:wu", "OPTION-CONTRADICTION ro"),
            (
                "sec=sys,no_root_squash",
                "root_squash",
                "Sys:ru",
                "OPTION-CONTRADICTION root_squash",
            ),
            (
                "sec=sys,ro",
                "all_squash",
                "Sys:u",
                "OPTION-CONTRADICTION all_squash",
            ),
            // Nothing to take back, or stated for the flavour.
            ("sec=sys,ro", "ro,root_squash", "Sys:u", ""),
            ("sec=sys,rw", "sec=sys,ro", "Sys:u", ""),
            ("sec=sys,rw", "ro,sec=krb5p", "Sys:wu Krb5p:u", "OPTION-CONTRADICTION ro"),
            ("rw", "ro", "Sys:u", ""),
        ] {
            assert_eq!(rights(&[defaults, list]), expected, "{defaults} {list}");
            assert_eq!(read(&[defaults, list], &NEW).1, items, "{defaults} {list}");
        }
    }

    #[test]
    fn values() {
        for list in [
            "anonuid=65534,anongid=100",
            "fsid=0",
            "fsid=root",
            "fsid=5",
            "mp",
            "mountpoint=/srv",
            "refer=/a@host",
            "reexport=auto-fsidnum",
            "sec=sys:krb5:krb5i:krb5p",
            "sec=none",
            "xprtsec=tls:mtls",
            "wdelay,no_wdelay,hide,nohide,acl,no_acl,nordirplus",
        ] {
            assert_eq!(findings(list), "", "{list}");
        }
        for (list, item) in [
            ("anonuid", "anonuid"),
            ("anonuid=", "anonuid"),
            ("anonuid=nobody", "anonuid"),
            ("anongid=-2", "anongid"),
            ("anonuid=4294967296", "anonuid"),
            ("fsid", "fsid"),
            ("mp=", "mp"),
            ("refer=/a", "refer"),
            ("replicas=", "replicas"),
            ("reexport=yes", "reexport"),
            ("sec", "sec"),
            ("sec=", "sec"),
            ("sec=krb5p:", "sec"),
            ("sec=KRB5", "sec"),
            ("xprtsec=on", "xprtsec"),
            ("rw=host", "rw"),
            ("ro=", "ro"),
        ] {
            assert_eq!(findings(list), std::format!("OPTION-VALUE {item}"), "{list}");
        }
    }

    #[test]
    fn options_with_a_wrong_value() {
        // What opens the share counts, what protects it does not.
        assert_eq!(rights(&["rw=host"]), "Sys:wu");
        assert_eq!(rights(&["rw", "ro=host"]), "Sys:wu");
        assert_eq!(rights(&["all_squash=yes"]), "Sys:u");
        assert_eq!(rights(&["sec="]), "Other:u");
        assert_eq!(rights(&["sec=krb5p:x"]), "Krb5p:u Other:u");
        assert!(read(&["async", "sync=1"], &NEW).0.is_asynchronous());
    }

    #[test]
    fn unknown_and_empty() {
        for list in ["RW", "Ro", "no-root-squash", "maproot", "rw;sync", "\\162w"] {
            assert_eq!(findings(list), "OPTION-UNKNOWN -", "{list}");
        }
        assert_eq!(findings(""), "OPTION-EMPTY -");
        assert_eq!(findings("rw,"), "OPTION-EMPTY -");
        assert_eq!(findings("rw,,sync"), "OPTION-EMPTY -");
        // Blanks are reported by the reader.
        assert_eq!(findings("rw, sync"), "");
        assert_eq!(rights(&["ro,\\\n  rw"]), "Sys:wu");
        assert_eq!(findings("rw,\\\n sync"), "");
        assert_eq!(findings("rw\\\n,sync"), "");
        assert_eq!(findings("rw\\,sync"), "OPTION-UNKNOWN -");
    }

    #[test]
    fn the_anonymous_user() {
        for (value, expected) in [
            ("0", true),
            ("00", true),
            ("+0", true),
            ("-0", true),
            ("0x0", true),
            ("4294967296", true),
            // Not numbers. A program may read them as 0.
            ("nobody", true),
            ("0x10", true),
            ("0nobody", true),
            ("", true),
            ("65534", false),
            ("4294967294", false),
            ("1", false),
            ("1nobody", false),
            ("-2", false),
        ] {
            let list = std::format!("anonuid={value},anongid=1");
            let (options, _) = read(&[&list], &NEW);
            assert_eq!(options.is_anonymous_user_root(), expected, "{value}");
            assert!(!options.is_anonymous_group_root());
        }
    }

    #[test]
    fn required_tls() {
        for (list, expected) in [
            ("xprtsec=mtls", Tls::KnownClient),
            ("xprtsec=tls:mtls", Tls::AnyClient),
            ("xprtsec=tls", Tls::AnyClient),
            ("xprtsec=none:tls:mtls", Tls::NotRequired),
            ("xprtsec=", Tls::NotRequired),
            ("xprtsec=mtls:x", Tls::NotRequired),
            ("xprtsec=mtls,xprtsec=tls", Tls::AnyClient),
        ] {
            // The client changes the defaults of its line.
            let (options, _) = read(&["xprtsec=none", list], &NEW);
            assert_eq!(options.tls(&NEW), expected, "{list}");
            assert_eq!(options.tls(&Setup::new()), Tls::NotRequired);
        }
        assert_eq!(findings("xprtsec=mtls,xprtsec=mtls"), "OPTION-CONTRADICTION xprtsec");
    }

    #[test]
    fn versions() {
        let findings = |list: &str, version: Option<Version>| {
            let setup = match version {
                Some(version) => Setup::new().with_version(version),
                None => Setup::new(),
            };
            read(&[list], &setup).1
        };
        let tls = "OPTION-VERSION xprtsec".to_string();
        assert_eq!(findings("xprtsec=mtls", None), tls);
        assert_eq!(findings("xprtsec=mtls", Some(Version::new(2, 6, 2))), tls);
        assert_eq!(findings("xprtsec=mtls", Some(Version::new(2, 6, 3))), "");
        assert_eq!(
            findings("sign_fh", Some(Version::new(2, 8, 3))),
            "OPTION-VERSION sign_fh"
        );
        assert_eq!(findings("sign_fh", Some(Version::new(2, 9, 1))), "");
        // Opens something, so an unknown version changes nothing.
        assert_eq!(findings("pnfs,security_label", None), "");
        assert_eq!(
            findings("read_io=direct", Some(Version::new(3, 1, 1))),
            "OPTION-VERSION read_io"
        );
    }

    #[test]
    fn options_as_clients() {
        for word in ["rw", "rw,sync", "sec=krb5", "no_root_squash"] {
            assert!(looks_like_options(word.as_bytes()), "{word}");
        }
        for word in ["host", "10.0.0.0/8", "*", ""] {
            assert!(!looks_like_options(word.as_bytes()), "{word}");
        }
    }
}
