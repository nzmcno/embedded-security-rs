//! Logins, refused paths, and what they protect.

use crate::condition::{is_narrow_network, Field};
use crate::config::{finding, Answer, Config, GLOBAL};
use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::listen::{at_most_low_inside, Sockets};
use crate::options::{Module, Opt};
use crate::policy::Reach;
use crate::text::{self, Str};
use crate::value::{Entry, Value};

/// Entries of a list that are compared with each other.
const MAX_COMPARED: usize = 64;

/// What is served, by which module, where it stands, and at which URL.
#[derive(Clone, Copy)]
pub(crate) struct Service<'a> {
    pub(crate) module: Module,
    pub(crate) context: u8,
    /// Start of the URL. Empty if it can be any.
    pub(crate) start: &'a [u8],
    /// Whether this is the whole URL.
    pub(crate) is_exact: bool,
}

/// Decides whether something is protected.
pub(crate) struct Guard<'c, 'a> {
    config: &'c Config<'a>,
    sockets: &'c Sockets,
}

/// How far a service is open.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exposure {
    /// To programs on this machine only.
    None,
    /// Behind a password, a limit to addresses, or a client certificate.
    Guarded,
    /// To the inner network.
    Inside,
    Open,
}

impl Exposure {
    /// The severity of something that would have `severity` if it were open to all.
    pub(crate) fn severity(self, severity: Severity) -> Option<Severity> {
        match self {
            Self::None => None,
            Self::Guarded | Self::Inside => Some(severity.min(Severity::Low)),
            Self::Open => Some(severity),
        }
    }
}

impl<'c, 'a> Guard<'c, 'a> {
    pub(crate) const fn new(config: &'c Config<'a>, sockets: &'c Sockets) -> Self {
        Self { config, sockets }
    }

    pub(crate) fn exposure(&self, service: &Service<'_>) -> Exposure {
        let reach = self.sockets.reach(self.config, service.context);
        if reach == Reach::Local {
            Exposure::None
        } else if self.limits_address(service)
            || self.needs_password(service)
            || self.needs_certificate()
        {
            Exposure::Guarded
        } else if reach == Reach::Inside {
            Exposure::Inside
        } else {
            Exposure::Open
        }
    }

    /// Whether every request for the service meets the condition.
    pub(crate) fn covers(&self, context: u8, service: &Service<'_>) -> bool {
        self.config.chain(context).all(|(id, outer)| {
            outer.covers(service.start, service.is_exact)
                || self.config.chain(service.context).any(|(own, inner)| {
                    // The conditions of two blocks for one address are met together,
                    // unless an `else` stands before the other block.
                    let is_same_socket = outer.is_socket()
                        && !outer.is_chained
                        && inner.is_socket()
                        && self.sockets.opener(own) == self.sockets.opener(id);
                    own == id || is_same_socket
                })
        })
    }

    /// Whether no request for the service meets the condition.
    fn is_apart(&self, context: u8, service: &Service<'_>) -> bool {
        let start = self.config.url_start(context);
        !start.starts_with(service.start) && !service.start.starts_with(start)
    }

    /// Whether the condition is for other paths than the service. `false` if in doubt.
    pub(crate) fn has_other_paths(&self, context: u8, service: &Service<'_>) -> bool {
        self.is_apart(context, service) || self.excludes(context, service.context, Field::Url)
    }

    /// Whether two conditions are for different host names or sockets. `false` if in
    /// doubt. Both can still serve the same files.
    pub(crate) fn is_other_site(&self, first: u8, second: u8) -> bool {
        self.sockets.are_apart(self.config, first, second)
            || self.excludes(first, second, Field::Host)
    }

    /// Whether no request meets both conditions, because of what they say about `field`.
    fn excludes(&self, first: u8, second: u8, field: Field) -> bool {
        self.config
            .chain(first)
            .filter(|(_, outer)| outer.field == field)
            .any(|(_, outer)| {
                self.config
                    .chain(second)
                    .any(|(_, other)| outer.is_apart_from(other))
            })
    }

    fn limits_address(&self, service: &Service<'_>) -> bool {
        let config = self.config;
        if config.trusts_everyone {
            return false;
        }
        if config
            .chain(service.context)
            .any(|(_, outer)| outer.limits_address())
        {
            return true;
        }
        if !config.is_loaded(Module::Access)
            || config.answers_before(service.module, Module::Access)
        {
            return false;
        }
        // `$HTTP["remoteip"] != "…" { url.access-deny = ("") }`, and nothing after it
        // that could replace the list.
        let mut refusing = None;
        for (id, context) in config.conditions() {
            let is_holder = config.own(Opt::AccessDeny, id).is_some()
                || config.own(Opt::AccessAllow, id).is_some();
            if !is_holder || self.is_apart(id, service) {
                continue;
            }
            let is_refused = context.is_everybody_else()
                && self.covers(context.parent, service)
                && refuses_all(config, id);
            refusing = is_refused.then_some(id);
        }
        let Some(refusing) = refusing else {
            return false;
        };
        // The two lists are replaced one by one. With `url.access-allow` from another
        // condition, lighttpd does not look at `url.access-deny`. An empty list in the
        // refusing condition takes the place of all before it.
        let empties = config.own(Opt::AccessAllow, refusing).is_some();
        !config
            .holders(Opt::AccessAllow)
            .filter(|holder| !empties || *holder > refusing)
            .any(|holder| {
                !self.is_apart(holder, service) && !config.is_empty(Opt::AccessAllow, holder)
            })
    }

    fn needs_password(&self, service: &Service<'_>) -> bool {
        let config = self.config;
        if !config.is_loaded(Module::Auth) || config.answers_before(service.module, Module::Auth) {
            return false;
        }
        // The last condition that is met decides. If it is open whether one is met,
        // both answers have to be a password.
        let mut needs = false;
        for holder in config.holders(Opt::AuthRequire) {
            if self.is_apart(holder, service) {
                continue;
            }
            let has_rule = config
                .entries(Opt::AuthRequire, holder)
                .any(|(entry, _)| is_rule_for(entry, service.start));
            needs = has_rule && (needs || self.covers(holder, service));
        }
        needs
    }

    /// Whether TLS clients without a certificate are refused everywhere.
    fn needs_certificate(&self) -> bool {
        let config = self.config;
        config.is_on(Opt::SslVerify, GLOBAL, false) == Some(true)
            && config.is_on(Opt::SslEnforce, GLOBAL, true) == Some(true)
            && [Opt::SslVerify, Opt::SslEnforce]
                .into_iter()
                .all(|option| config.holders(option).all(|holder| holder == GLOBAL))
            && self
                .sockets
                .iter()
                .all(|socket| !socket.may_be_plain() || socket.reach == Reach::Local)
    }
}

/// Whether a password rule holds for every URL with this start.
fn is_rule_for(entry: Entry<'_>, start: &[u8]) -> bool {
    let has_method = entry
        .value
        .get("method")
        .and_then(Value::text)
        .is_some_and(|method| !method.is_blank());
    has_method
        && entry.key().is_some_and(|path| {
            // Every path begins with a slash.
            matches!(path.raw(), b"" | b"/") || Str::new(start).starts_with(path)
        })
}

/// Whether every path is refused in a context for certain.
fn refuses_all(config: &Config<'_>, context: u8) -> bool {
    config.is_empty(Opt::AccessAllow, context) && denies_all(config, context)
}

/// Whether `url.access-deny` names every path in a context.
fn denies_all(config: &Config<'_>, context: u8) -> bool {
    config
        .entries(Opt::AccessDeny, context)
        .any(|(entry, _)| entry.value.text().is_some_and(Str::is_blank))
}

/// Whether every client may be trusted as a proxy. Each way in which `mod_extforward`
/// learns the address can change the scheme, too: `X-Forwarded-Proto` next to any
/// header with addresses, `proto` in `Forwarded`, and version 2 of the PROXY protocol.
pub(crate) fn trusts_everyone(config: &Config<'_>) -> bool {
    config.may_be_loaded(Module::Extforward)
        && config
            .settings_of(Opt::Forwarder)
            .any(|setting| setting.value.entries().any(is_everyone))
}

/// Whether an entry of `extforward.forwarder` means every client.
fn is_everyone(entry: Entry<'_>) -> bool {
    let is_trusted = entry
        .value
        .text()
        .map_or(true, |value| !value.is_blank() && !value.is("untrusted"));
    is_trusted
        && entry
            .key()
            .is_some_and(|key| key.is("all") || is_narrow_network(key.raw()) == Some(false))
}

pub(crate) fn audit(config: &Config<'_>, sockets: &Sockets, report: &mut dyn Report) {
    forwarded(config, report);
    let widest = sockets.widest();
    // Rules that a later statement replaces do not count.
    let first_rule = config
        .holders(Opt::AuthRequire)
        .find_map(|holder| config.entries(Opt::AuthRequire, holder).next());
    match first_rule {
        Some((_, rule)) => {
            rules(config, report);
            rule_lists(config, widest, report);
            readable_passwords(config, sockets, report);
            backends(config, rule, report);
        }
        None if widest > Reach::Local => {
            report.add(Finding::new(Severity::Info, FindingKind::AuthNone));
        }
        None => {}
    }
    secrets(config, report);
    refused(config, widest, report);
    client_chosen(config, report);
}

fn forwarded(config: &Config<'_>, report: &mut dyn Report) {
    if !config.may_be_loaded(Module::Extforward) {
        return;
    }
    let has_address = config
        .conditions()
        .any(|(_, context)| context.field == Field::RemoteIp);
    let severity = if has_address {
        Severity::High
    } else {
        Severity::Medium
    };
    for setting in config.settings_of(Opt::Forwarder) {
        if let Some(entry) = setting.value.entries().find(|entry| is_everyone(*entry)) {
            let place = Place {
                line: entry.line(),
                ..setting.place
            };
            let kind = FindingKind::AllProxiesTrusted;
            report.add(finding(severity, kind, Opt::Forwarder, place));
        }
    }
}

/// Judges every password rule on its own.
fn rules(config: &Config<'_>, report: &mut dyn Report) {
    const FIELDS: [&str; 7] = [
        "method",
        "realm",
        "require",
        "algorithm",
        "nonce_secret",
        "nonce-secret",
        "userhash",
    ];
    let option = Opt::AuthRequire;
    for setting in config.settings_of(option) {
        for entry in setting.value.entries() {
            if !entry.value.is_list() && entry.value.needs_evaluation() {
                // A variable has a finding already.
                continue;
            }
            let place = Place {
                line: entry.line(),
                ..setting.place
            };
            let mut add = |severity, kind| report.add(finding(severity, kind, option, place));
            let method = entry.value.get("method");
            let is_method = |name: &str| {
                method
                    .and_then(Value::text)
                    .is_some_and(|method| method.is(name))
            };
            let is_known = is_method("basic") || is_method("digest") || is_method("extern");
            // A variable has a finding of its own.
            let is_missing = |name: &str| match entry.value.get(name) {
                Some(value) => value.text().is_some_and(Str::is_blank),
                None => true,
            };
            let has_other = entry.value.entries().any(|field| {
                !field
                    .key()
                    .is_some_and(|key| FIELDS.iter().any(|known| key.is(known)))
            });
            let is_unknown_method = method.and_then(Value::text).is_some() && !is_known;
            if !entry.has_key()
                || has_other
                || is_unknown_method
                || is_missing("method")
                || is_missing("realm")
                || is_missing("require")
            {
                add(Severity::Medium, FindingKind::AuthIncomplete);
            }
            if is_method("extern") {
                add(Severity::Info, FindingKind::AuthExtern);
            }
            let uses_md5 = match entry.value.get("algorithm") {
                Some(value) => value.text().is_some_and(|list| list.has("md5")),
                None => true,
            };
            if is_method("digest") && uses_md5 {
                add(Severity::Low, FindingKind::DigestMd5);
            }
            let has_secret = ["nonce_secret", "nonce-secret"].into_iter().any(|name| {
                entry
                    .value
                    .get(name)
                    .and_then(Value::text)
                    .is_some_and(|secret| !secret.is_blank())
            });
            if has_secret {
                add(Severity::Medium, FindingKind::SecretInText);
            }
        }
    }
}

/// Judges the rules that hold together in a context.
fn rule_lists(config: &Config<'_>, widest: Reach, report: &mut dyn Report) {
    let option = Opt::AuthRequire;
    let mut conditional = Tally::NONE;
    for holder in config.holders(option) {
        let Some(own) = config.own(option, holder) else {
            continue;
        };
        let place = own.place;
        let further = config.entries(option, holder).nth(MAX_COMPARED);
        if let Some((_, place)) = further {
            report.add(finding(
                Severity::High,
                FindingKind::LimitReached,
                option,
                place,
            ));
        }

        covered_rules(config, holder, report);

        if holder == GLOBAL {
            continue;
        }
        let is_empty = compared(config, option, holder).next().is_none();
        if !is_empty {
            conditional.add(place);
        }
        let parent = config.context(holder).parent;
        let lost = compared(config, option, parent).find(|(outer, _)| {
            !compared(config, option, holder).any(|(entry, _)| has_same_key(entry, *outer))
        });
        if let Some((_, outer)) = lost {
            // An unreadable value has a finding of its own.
            let (severity, kind) = if is_empty && own.value.is_list() {
                (
                    at_most_low_inside(Severity::High, widest),
                    FindingKind::AuthRemoved,
                )
            } else {
                (Severity::Medium, FindingKind::AuthReplaced)
            };
            report.add(finding(severity, kind, option, place).related(Some(outer)));
        }
    }
    conditional.report(Severity::Low, FindingKind::AuthConditional, report);
}

/// Finds rules after one for a shorter path, which lighttpd uses instead.
fn covered_rules(config: &Config<'_>, holder: u8, report: &mut dyn Report) {
    let option = Opt::AuthRequire;
    let mut index = 0;
    for setting in config.parts(option, holder) {
        for entry in setting.value.entries() {
            if index == MAX_COMPARED {
                return;
            }
            let path = entry.key();
            let earlier = compared(config, option, holder)
                .take(index)
                .find(|(earlier, _)| {
                    let key = earlier.key();
                    key.is_some_and(|key| path.is_some_and(|path| path.starts_with(key)))
                });
            index += 1;
            // Copies in other conditions are reported where they stand.
            if let (Some((_, earlier)), true) = (earlier, setting.context == holder) {
                let place = Place {
                    line: entry.line(),
                    ..setting.place
                };
                let kind = FindingKind::AuthOrder;
                report
                    .add(finding(Severity::Medium, kind, option, place).related(Some(earlier)));
            }
        }
    }
}

/// The first entries of a list, for comparisons of all with all.
fn compared<'s, 'a>(
    config: &'s Config<'a>,
    option: Opt,
    context: u8,
) -> impl Iterator<Item = (Entry<'a>, Place)> + 's {
    config.entries(option, context).take(MAX_COMPARED)
}

fn has_same_key(first: Entry<'_>, second: Entry<'_>) -> bool {
    match (first.key(), second.key()) {
        (Some(first), Some(second)) => first.raw() == second.raw(),
        // Not known, so not the same for certain.
        _ => false,
    }
}

/// Finds passwords that are sent without TLS.
fn readable_passwords(config: &Config<'_>, sockets: &Sockets, report: &mut dyn Report) {
    let option = Opt::AuthRequire;
    for holder in config.holders(option) {
        if config.is_https_only(holder) {
            continue;
        }
        let basic = config.entries(option, holder).find(|(entry, _)| {
            entry
                .value
                .get("method")
                .and_then(Value::text)
                .is_some_and(|method| method.is("basic"))
        });
        let Some((_, place)) = basic else {
            continue;
        };
        // `mod_auth` asks before `mod_redirect` answers.
        let is_first = match (
            config.position(Module::Auth),
            config.position(Module::Redirect),
        ) {
            (Some(auth), Some(redirect)) => auth < redirect,
            _ => false,
        };
        let open = sockets
            .of(config, holder)
            .filter(|socket| socket.may_be_plain() && socket.reach > Reach::Local)
            .filter(|socket| !socket.redirects || is_first)
            // One without a redirect first.
            .max_by_key(|socket| (!socket.redirects, socket.reach));
        if let Some(socket) = open {
            let severity = if socket.reach <= Reach::Inside {
                Severity::Medium
            } else {
                Severity::High
            };
            let kind = if socket.redirects {
                FindingKind::BasicBeforeRedirect
            } else {
                FindingKind::BasicPlain
            };
            report.add(finding(severity, kind, option, place).related(socket.place));
        }
    }
}

fn backends(config: &Config<'_>, rule: Place, report: &mut dyn Report) {
    report.add(finding(
        Severity::Info,
        FindingKind::NoAttemptLimit,
        Opt::AuthRequire,
        rule,
    ));
    if config.settings_of(Opt::AuthBackend).next().is_none() {
        report.add(finding(
            Severity::Medium,
            FindingKind::AuthBackendMissing,
            Opt::AuthRequire,
            rule,
        ));
    }
    for setting in config.settings_of(Opt::AuthBackend) {
        if setting.value.text().is_some_and(|name| name.is("plain")) {
            report.add(finding(
                Severity::Medium,
                FindingKind::PasswordsReadable,
                Opt::AuthBackend,
                setting.place,
            ));
        }
    }
    for holder in config.holders(Opt::LdapHost) {
        let Answer::Is(hosts, place) = config.text(Opt::LdapHost, holder) else {
            continue;
        };
        let has_tls = config.is_on(Opt::LdapStarttls, holder, false) == Some(true);
        let is_plain = hosts
            .raw()
            .split(|byte| matches!(byte, b' ' | b','))
            .filter(|host| !host.is_empty())
            .any(is_remote_without_tls);
        if is_plain && !has_tls {
            report.add(finding(
                Severity::Medium,
                FindingKind::LdapPlain,
                Opt::LdapHost,
                place,
            ));
        }
    }
    for setting in config.settings_of(Opt::LdapEmptyPassword) {
        if setting.value.flag() == Some(true) {
            report.add(finding(
                Severity::High,
                FindingKind::LdapEmptyPassword,
                Opt::LdapEmptyPassword,
                setting.place,
            ));
        }
    }
}

/// Judges one LDAP server.
fn is_remote_without_tls(url: &[u8]) -> bool {
    let has_scheme = |scheme: &[u8]| {
        url.get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    };
    if has_scheme(b"ldaps://") || has_scheme(b"ldapi://") {
        return false;
    }
    let rest = if has_scheme(b"ldap://") {
        url.get(7..).unwrap_or_default()
    } else {
        url
    };
    let host = if rest.starts_with(b"[") {
        rest.split_inclusive(|byte| *byte == b']').next()
    } else {
        rest.split(|byte| matches!(byte, b':' | b'/')).next()
    };
    let host = host.unwrap_or_default();
    let is_local = host.eq_ignore_ascii_case(b"localhost")
        || text::address(host).is_some_and(|address| address.is_loopback());
    !is_local
}

fn secrets(config: &Config<'_>, report: &mut dyn Report) {
    for setting in config.settings_of(Opt::LdapPassword) {
        // Also one that is put together.
        if !setting.value.text().is_some_and(Str::is_blank) {
            report.add(finding(
                Severity::Medium,
                FindingKind::SecretInText,
                Opt::LdapPassword,
                setting.place,
            ));
        }
    }
}

/// Judges `url.access-deny` and `url.access-allow`.
fn refused(config: &Config<'_>, widest: Reach, report: &mut dyn Report) {
    let option = Opt::AccessDeny;
    let has_list = [option, Opt::AccessAllow].into_iter().any(|option| {
        config
            .holders(option)
            .any(|holder| config.entries(option, holder).next().is_some())
    });
    if !has_list && widest > Reach::Local {
        let finding = Finding::new(Severity::Low, FindingKind::AccessNone);
        report.add(finding.option(option.name()));
    }

    for (holder, _) in config.conditions() {
        let Some(own) = config.own(option, holder) else {
            continue;
        };
        let is_allowed = config.entries(Opt::AccessAllow, holder).next().is_some();
        if denies_all(config, holder) && !is_allowed {
            continue;
        }
        let parent = config.context(holder).parent;
        let lost = compared(config, option, parent).find(|(outer, _)| {
            !compared(config, option, holder).any(|(entry, _)| has_same_value(entry, *outer))
        });
        if let Some((_, outer)) = lost {
            let kind = FindingKind::AccessReplaced;
            report
                .add(finding(Severity::Medium, kind, option, own.place).related(Some(outer)));
        }
    }

    let contexts = core::iter::once(GLOBAL).chain(config.conditions().map(|(id, _)| id));
    for context in contexts {
        let own = config
            .own(option, context)
            .or(config.own(Opt::AccessAllow, context));
        let allowed = config.entries(Opt::AccessAllow, context).next();
        let denied = config.entries(option, context).next();
        if let (Some(own), Some((_, allowed)), Some(_)) = (own, allowed, denied) {
            let kind = FindingKind::AllowHidesDeny;
            report
                .add(finding(Severity::Medium, kind, option, own.place).related(Some(allowed)));
        }
    }
}

fn has_same_value(first: Entry<'_>, second: Entry<'_>) -> bool {
    match (first.value.text(), second.value.text()) {
        (Some(first), Some(second)) => first.raw() == second.raw(),
        _ => false,
    }
}

/// Finds protections in conditions on something that the client sends.
fn client_chosen(config: &Config<'_>, report: &mut dyn Report) {
    let mut tally = Tally::NONE;
    for option in [Opt::AuthRequire, Opt::AccessDeny] {
        for holder in config.holders(option) {
            let is_chosen = config.chain(holder).any(|(_, outer)| {
                let is_scheme = config.trusts_everyone && outer.field == Field::Scheme;
                (outer.is_client_chosen() || is_scheme) && !outer.is_always_met()
            });
            let has_entries = config.entries(option, holder).next().is_some();
            if let (true, true, Some(own)) = (is_chosen, has_entries, config.own(option, holder)) {
                tally.add(own.place);
            }
        }
    }
    tally.report(Severity::Medium, FindingKind::ClientChosen, report);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldap_servers() {
        for (url, is_plain) in [
            ("ldap.example.org", true),
            ("ldap://192.0.2.1:389/", true),
            ("LDAPS://ldap.example.org", false),
            ("localhost", false),
            ("ldap://127.0.0.1:389", false),
            ("ldap://[::1]:389", false),
            ("ldap://[2001:db8::1]", true),
            ("localhost.example.org", true),
        ] {
            assert_eq!(is_remote_without_tls(url.as_bytes()), is_plain, "{url}");
        }
    }
}
