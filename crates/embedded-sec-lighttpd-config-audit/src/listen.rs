//! Sockets: who reaches them, and whether they use TLS.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::condition::{Context, ALL_PATHS};
use crate::config::{Answer, Config, GLOBAL, MAX_CONTEXTS};
use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::handlers;
use crate::options::{Module, Opt};
use crate::policy::{Policy, Reach};
use crate::text::{self, Str};

/// A socket that lighttpd opens.
#[derive(Clone, Copy)]
pub(crate) struct Socket {
    /// The block that opens it, or the part outside all conditions.
    pub(crate) context: u8,
    pub(crate) reach: Reach,
    /// `None` if it cannot be told.
    pub(crate) tls: Option<bool>,
    pub(crate) place: Option<Place>,
    /// All requests without TLS that reach `mod_redirect` are led to HTTPS.
    pub(crate) redirects: bool,
    /// A module before `mod_redirect` can answer requests without TLS.
    answers_first: bool,
    /// The address is known, so that another known one is another socket.
    is_known: bool,
}

impl Socket {
    /// Whether requests without TLS are possible.
    pub(crate) fn may_be_plain(&self) -> bool {
        self.tls != Some(true)
    }

    pub(crate) fn may_have_tls(&self) -> bool {
        self.tls != Some(false)
    }
}

/// All sockets, at most one for each condition.
pub(crate) struct Sockets {
    list: [Option<Socket>; MAX_CONTEXTS],
    openers: Openers,
}

/// For each block with a socket, the first block with the same address. lighttpd opens
/// the socket there, with the TLS settings of that block. The conditions of both are met.
struct Openers([u8; MAX_CONTEXTS]);

impl Openers {
    fn of(&self, block: u8) -> u8 {
        self.0.get(usize::from(block)).copied().unwrap_or(block)
    }
}

/// What stands before the port.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    /// A Unix socket, or `localhost`.
    Local,
    Address(IpAddr),
    /// A name, or something malformed.
    Unclear,
}

impl Host {
    /// `any` is the address for an empty host.
    fn new(raw: &[u8], any: IpAddr) -> Self {
        match raw {
            b"" => Self::Address(any),
            // IPv4, also with `server.use-ipv6`.
            b"*" => Self::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            b"[]" => Self::Address(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            _ if raw.eq_ignore_ascii_case(b"localhost") => Self::Local,
            _ => text::address(raw).map_or(Self::Unclear, Self::Address),
        }
    }

    fn reach(self, policy: &Policy<'_>) -> Reach {
        match self {
            Self::Local => Reach::Local,
            Self::Address(address) => policy.reach(address),
            Self::Unclear => policy.behind_firewall(Reach::Unknown),
        }
    }
}

/// Whether a socket is a file, not an address.
fn is_unix(raw: &[u8]) -> bool {
    matches!(raw.first(), Some(b'/' | b'\\'))
}

/// Splits `host:port`. Without a port, it is the main one. The port is `None` if it is
/// malformed.
fn split(raw: &[u8], any: IpAddr, main_port: Option<u64>) -> (Host, Option<u64>) {
    if is_unix(raw) {
        return (Host::Local, None);
    }
    // The colons in `[::1]` belong to the address.
    let is_bare_v6 = raw.starts_with(b"[") && raw.ends_with(b"]");
    match raw.iter().rposition(|byte| *byte == b':') {
        Some(colon) if !is_bare_v6 => {
            let (host, port) = raw.split_at(colon);
            let port = port.get(1..).unwrap_or_default();
            (Host::new(host, any), text::number(port))
        }
        _ => (Host::new(raw, any), main_port),
    }
}

impl Sockets {
    pub(crate) fn read(config: &Config<'_>, policy: &Policy<'_>) -> Self {
        let mut list = [None; MAX_CONTEXTS];
        // With `Unclear`, the same: all addresses.
        let any = |context| match config.is_on(Opt::UseIpv6, context, false) {
            Some(true) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        // Options of modules that are not there have no effect.
        let has_tls = config.adds_modules || config.may_be_loaded(Module::Tls);
        let main_tls = match config.is_on(Opt::SslEngine, GLOBAL, false) {
            Some(true) if !has_tls => Some(false),
            is_on => is_on,
        };

        let bind = config.text(Opt::Bind, GLOBAL);
        let port = config.number(Opt::Port, GLOBAL);
        let main_port = match port {
            // 0 means the default, too.
            Answer::Unset | Answer::Is(0, _) => {
                Some(if main_tls == Some(true) { 443 } else { 80 })
            }
            Answer::Is(port, _) => Some(port),
            Answer::Unclear(_) => None,
        };
        let main_host = match bind {
            Answer::Unset => Host::new(b"", any(GLOBAL)),
            // An open socket that lighttpd gets from the program that starts it.
            Answer::Is(value, _) if value.is("/dev/stdin") => Host::Unclear,
            Answer::Is(value, _) if is_unix(value.raw()) => Host::Local,
            Answer::Is(value, _) => Host::new(value.raw(), any(GLOBAL)),
            Answer::Unclear(_) => Host::Unclear,
        };
        let address = |id, context: &Context<'_>| match context.value {
            Some(value) => split(value.raw(), any(id), main_port),
            None => (Host::Unclear, None),
        };
        let is_known = |(host, port): (Host, Option<u64>)| {
            matches!(host, Host::Address(_)) && port.is_some()
        };

        let blocks = || config.conditions().filter(|(_, context)| context.is_socket());
        let mut openers = Openers([GLOBAL; MAX_CONTEXTS]);
        for (id, context) in blocks() {
            let own = address(id, context);
            let first = blocks()
                .take_while(|(other, _)| *other < id)
                .find(|(other, context)| is_known(own) && address(*other, *context) == own);
            if let Some(slot) = openers.0.get_mut(usize::from(id)) {
                *slot = first.map_or(id, |(first, _)| first);
            }
        }

        let mut is_replaced = false;
        for (id, context) in blocks() {
            if openers.of(id) != id {
                continue;
            }
            let own = address(id, context);
            let (host, _) = own;
            if is_known(own) && own == (main_host, main_port) {
                is_replaced = true;
            }
            let tls = match config.own(Opt::SslEngine, id) {
                Some(_) => match config.is_on(Opt::SslEngine, id, false) {
                    Some(true) if !has_tls => Some(false),
                    is_on => is_on,
                },
                // Since 1.4.65, the value outside holds here, too.
                None if main_tls == Some(false) => Some(false),
                None if policy.may_be_before(65) => None,
                None => main_tls,
            };
            if let Some(slot) = list.get_mut(usize::from(id)) {
                *slot = Some(Socket {
                    context: id,
                    reach: host.reach(policy),
                    tls,
                    place: Some(context.place),
                    redirects: redirects(config, &openers, id),
                    answers_first: answers_before_redirect(config, &openers, id),
                    is_known: is_known(own)
                        || context.value.is_some_and(|value| is_unix(value.raw())),
                });
            }
        }
        if !is_replaced {
            list[0] = Some(Socket {
                context: GLOBAL,
                reach: main_host.reach(policy),
                tls: main_tls,
                place: bind.place().or(port.place()),
                redirects: redirects(config, &openers, GLOBAL),
                answers_first: answers_before_redirect(config, &openers, GLOBAL),
                is_known: is_known((main_host, main_port)),
            });
        }
        Self { list, openers }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Socket> + '_ {
        self.list.iter().flatten()
    }

    /// The sockets whose requests can meet the condition.
    pub(crate) fn of<'s>(
        &'s self,
        config: &'s Config<'_>,
        context: u8,
    ) -> impl Iterator<Item = &'s Socket> + 's {
        let own = self.block(config, context);
        self.iter()
            .filter(move |socket| own.map_or(true, |own| socket.context == own))
    }

    /// The block that opens the socket of a condition. `None` if the condition is not in
    /// such a block.
    fn block(&self, config: &Config<'_>, context: u8) -> Option<u8> {
        config
            .chain(context)
            .find(|(_, outer)| outer.is_socket())
            .map(|(id, _)| self.opener(id))
    }

    /// The block that opens the socket for which `block` stands.
    pub(crate) fn opener(&self, block: u8) -> u8 {
        self.openers.of(block)
    }

    /// Whether two conditions are for different sockets for certain.
    pub(crate) fn are_apart(&self, config: &Config<'_>, first: u8, second: u8) -> bool {
        let is_known = |block: u8| {
            self.iter()
                .any(|socket| socket.context == block && socket.is_known)
        };
        match (self.block(config, first), self.block(config, second)) {
            (Some(first), Some(second)) => first != second && is_known(first) && is_known(second),
            _ => false,
        }
    }

    /// Who can reach what stands in a condition, apart from other conditions.
    pub(crate) fn reach(&self, config: &Config<'_>, context: u8) -> Reach {
        self.of(config, context)
            .map(|socket| socket.reach)
            .max()
            .unwrap_or(Reach::Local)
    }

    pub(crate) fn widest(&self) -> Reach {
        self.iter()
            .map(|socket| socket.reach)
            .max()
            .unwrap_or(Reach::Local)
    }
}

/// Whether every request without TLS on a socket gets a redirect to HTTPS.
fn redirects(config: &Config<'_>, openers: &Openers, socket: u8) -> bool {
    if !config.is_loaded(Module::Redirect) {
        return false;
    }
    // The last condition that is met counts. Those that never meet a request without
    // TLS on this socket do not matter.
    let mut result = false;
    for holder in config.holders(Opt::RedirectUrl) {
        let is_met = |(id, outer): (u8, &Context<'_>)| {
            config.is_every_http(outer)
                || outer.is_always_met()
                || (outer.is_socket() && !outer.is_chained && openers.of(id) == socket)
        };
        if is_elsewhere(config, openers, holder, socket) {
            continue;
        }
        result = config.chain(holder).all(is_met) && leads_to_https(config, holder);
    }
    result
}

/// Whether a condition is never met by a request without TLS on the socket.
fn is_elsewhere(config: &Config<'_>, openers: &Openers, context: u8, socket: u8) -> bool {
    config.is_https_only(context)
        || config
            .chain(context)
            .any(|(id, outer)| outer.is_socket() && openers.of(id) != socket)
}

/// Whether a module that comes before `mod_redirect` in the list can answer requests
/// without TLS on a socket, so that the redirect never sees them.
fn answers_before_redirect(config: &Config<'_>, openers: &Openers, socket: u8) -> bool {
    let is_before = |module| config.answers_before(module, Module::Redirect);
    // By default, these two look for a file, which comes later.
    let has_fastcgi = is_before(Module::Fastcgi)
        && handlers::skips_local_check(config, Opt::FastcgiServer);
    let has_scgi =
        is_before(Module::Scgi) && handlers::skips_local_check(config, Opt::ScgiServer);
    let has_service = config.settings().any(|setting| {
        let is_service = match setting.option {
            Opt::ProxyServer
            | Opt::StatusUrl
            | Opt::StatusConfigUrl
            | Opt::StatusStatisticsUrl => true,
            Opt::FastcgiServer => has_fastcgi,
            Opt::ScgiServer => has_scgi,
            _ => return false,
        };
        let is_empty = if setting.value.is_list() {
            setting.value.entries().next().is_none()
        } else {
            setting.value.text().is_some_and(Str::is_blank)
        };
        is_service
            && !is_empty
            && is_before(setting.option.module())
            && !is_elsewhere(config, openers, setting.context, socket)
    });
    // The conditions of the options of these modules are not kept.
    has_service
        || [Module::Ajp13, Module::Magnet, Module::Wstunnel]
            .into_iter()
            .any(|module| is_before(module) && config.module_use(module).is_some())
}

/// Whether the first redirects of the list lead to HTTPS, up to one for all paths.
fn leads_to_https(config: &Config<'_>, context: u8) -> bool {
    for (entry, _) in config.entries(Opt::RedirectUrl, context) {
        let is_https = entry
            .value
            .text()
            .is_some_and(|target| target.starts_with(Str::new(b"https://")));
        if !is_https {
            return false;
        }
        if entry.key().is_some_and(|key| ALL_PATHS.contains(&key.raw())) {
            return true;
        }
    }
    false
}

pub(crate) fn audit(config: &Config<'_>, sockets: &Sockets, report: &mut dyn Report) {
    if let Answer::Is(true, place) | Answer::Unclear(place) =
        config.flag(Opt::SocketActivation, GLOBAL)
    {
        let kind = FindingKind::SocketActivation;
        let finding = Finding::new(Severity::Low, kind).at(place);
        report.add(finding.option(Opt::SocketActivation.name()));
    }

    let mut add = |severity, kind, socket: &Socket| {
        let mut finding = Finding::new(severity, kind);
        finding.place = socket.place;
        report.add(finding);
    };
    for socket in sockets.iter() {
        match socket.reach {
            Reach::Outside => add(Severity::Low, FindingKind::ListenOutside, socket),
            Reach::Unknown => add(Severity::Medium, FindingKind::AddressUnknown, socket),
            Reach::Local | Reach::Inside => {}
        }
        if socket.reach == Reach::Local {
            continue;
        }
        match socket.tls {
            Some(true) => {}
            _ if socket.redirects && !socket.answers_first => {
                add(Severity::Info, FindingKind::PlainRedirect, socket);
            }
            Some(false) => add(
                at_most_low_inside(Severity::Medium, socket.reach),
                FindingKind::PlainHttp,
                socket,
            ),
            None => add(Severity::Medium, FindingKind::TlsUnclear, socket),
        }
    }
}

/// The severity for something that can be reached from the inner network only.
pub(crate) fn at_most_low_inside(severity: Severity, reach: Reach) -> Severity {
    if reach <= Reach::Inside {
        severity.min(Severity::Low)
    } else {
        severity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let main = Some(8080);
        for (raw, host, port) in [
            (":443", Host::Address(any), Some(443)),
            ("*:443", Host::Address(any), Some(443)),
            ("", Host::Address(any), main),
            ("0.0.0.0:80", Host::Address(any), Some(80)),
            ("192.0.2.1:80", Host::Address(v4), Some(80)),
            ("192.0.2.1", Host::Address(v4), main),
            ("[::]:443", Host::Address(any6), Some(443)),
            ("[]:443", Host::Address(any6), Some(443)),
            ("[::]", Host::Address(any6), main),
            ("localhost:80", Host::Local, Some(80)),
            ("/run/web.sock", Host::Local, None),
            ("printer:80", Host::Unclear, Some(80)),
            // Not the main port.
            ("192.0.2.1:x", Host::Address(v4), None),
            (":443x", Host::Address(any), None),
        ] {
            assert!(split(raw.as_bytes(), any, main) == (host, port), "{raw}");
        }
        // With `server.use-ipv6`.
        assert!(split(b":443", any6, main) == (Host::Address(any6), Some(443)));
        assert!(split(b"*:443", any6, main) == (Host::Address(any), Some(443)));
    }
}
