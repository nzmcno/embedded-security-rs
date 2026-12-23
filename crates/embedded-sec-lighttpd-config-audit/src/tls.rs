//! TLS versions, ciphers, certificates and Strict-Transport-Security.

use crate::config::{finding, Config, GLOBAL};
use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::listen::{at_most_low_inside, Socket, Sockets};
use crate::options::{Module, Opt};
use crate::policy::{Policy, Reach};
use crate::text::{self, Str};
use crate::value::{Entry, Value};

/// 365 days, as `embedded-sec-http-policy` asks for.
const MIN_MAX_AGE: u64 = 31_536_000;

pub(crate) fn audit(
    config: &Config<'_>,
    policy: &Policy<'_>,
    sockets: &Sockets,
    report: &mut dyn Report,
) {
    for socket in sockets.iter().filter(|socket| socket.may_have_tls()) {
        let place = config
            .first_part(Opt::SslEngine, socket.context)
            .or(socket.place);
        if config.first_part(Opt::SslPemfile, socket.context).is_none() {
            let mut finding = Finding::new(Severity::Medium, FindingKind::CertificateMissing);
            finding.place = place;
            report.add(finding.option(Opt::SslPemfile.name()));
        }
        own_certificate(config, socket, report);
        lowest_version(config, policy, socket, place, report);
        replaced(config, socket, report);
    }
    for option in [Opt::SslV2, Opt::SslV3] {
        for setting in config.settings_of(option) {
            if setting.value.flag() == Some(true) {
                report.add(finding(
                    Severity::High,
                    FindingKind::TlsOld,
                    option,
                    setting.place,
                ));
            }
        }
    }
    for setting in config.settings_of(Opt::SslCipherList) {
        if let Some(list) = setting.value.text() {
            ciphers(list, Opt::SslCipherList, setting.place, report);
        }
    }
    for setting in config.settings_of(Opt::SslConfCmd) {
        commands(setting.value, setting.place, report);
    }
    client_certificates(config, report);
    if sockets
        .iter()
        .any(|socket| socket.may_have_tls() && socket.reach > Reach::Local)
    {
        strict_transport(config, sockets, report);
    }
}

/// Finds a block with TLS settings of its own that has only the certificate from outside.
/// lighttpd takes that over if `ssl.engine` stands alone, and does not start otherwise.
fn own_certificate(config: &Config<'_>, socket: &Socket, report: &mut dyn Report) {
    let own = |option| config.own(option, socket.context);
    let Some(outer) = config.first_part(Opt::SslPemfile, socket.context) else {
        return;
    };
    // With only the options for certificates of clients, lighttpd does not look.
    let sets_up_tls = [Opt::SslEngine, Opt::SslConfCmd, Opt::SslCipherList]
        .into_iter()
        .any(|option| own(option).is_some());
    let is_affected = socket.context != GLOBAL
        && socket.tls == Some(true)
        && sets_up_tls
        && own(Opt::SslPemfile).is_none();
    if !is_affected {
        return;
    }
    let further = [
        Opt::SslPrivkey,
        Opt::SslConfCmd,
        Opt::SslCipherList,
        Opt::SslV2,
        Opt::SslV3,
        Opt::SslVerify,
        Opt::SslEnforce,
        Opt::SslAcme,
    ]
    .into_iter()
    .find_map(own);
    if let Some(further) = further {
        let kind = FindingKind::CertificateMissing;
        report.add(
            finding(Severity::Medium, kind, Opt::SslPemfile, further.place).related(Some(outer)),
        );
    }
}

/// The value of a key in all commands for a socket.
fn command<'a>(config: &Config<'a>, context: u8, key: &str) -> Option<(Entry<'a>, Place)> {
    config
        .entries(Opt::SslConfCmd, context)
        .find(|(entry, _)| entry.key().is_some_and(|name| name.is_ignoring_case(key)))
}

/// What a name of a version means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Old,
    Current,
    Unknown,
}

fn protocol(name: &[u8]) -> Protocol {
    let is_any = |names: &[&str]| {
        names
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
    };
    if is_any(&["None", "SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"]) {
        Protocol::Old
    } else if is_any(&["TLSv1.2", "TLSv1.3"]) {
        Protocol::Current
    } else {
        Protocol::Unknown
    }
}

fn lowest_version(
    config: &Config<'_>,
    policy: &Policy<'_>,
    socket: &Socket,
    engine: Option<Place>,
    report: &mut dyn Report,
) {
    let mut add = |severity, kind, place| {
        let mut finding = Finding::new(severity, kind);
        finding.place = place;
        report.add(finding.option(Opt::SslConfCmd.name()));
    };
    if let Some((entry, place)) = command(config, socket.context, "MaxProtocol") {
        // The highest version. If that is old, all of them are.
        let is_old = entry
            .value
            .text()
            .is_some_and(|name| !name.is("None") && protocol(name.raw()) == Protocol::Old);
        if is_old {
            add(Severity::High, FindingKind::TlsOld, Some(place));
        }
    }
    if let Some((entry, place)) = command(config, socket.context, "MinProtocol") {
        match entry.value.text().map(|name| protocol(name.raw())) {
            Some(Protocol::Old) => add(Severity::High, FindingKind::TlsOld, Some(place)),
            Some(Protocol::Current) => {}
            // Not readable, so nobody knows what is the lowest.
            Some(Protocol::Unknown) | None => {
                add(Severity::Medium, FindingKind::TlsMinimumUnset, Some(place));
            }
        }
        return;
    }
    let list = command(config, socket.context, "Protocol");
    if let Some((entry, place)) = list {
        add(Severity::Low, FindingKind::TlsProtocolList, Some(place));
        if entry.value.text().is_some_and(allows_old) {
            add(Severity::High, FindingKind::TlsOld, Some(place));
            return;
        }
        // Without `-ALL` or `ALL`, the list only changes the default.
        if entry.value.text().is_some_and(|list| list.has("all")) {
            return;
        }
    }
    if policy.may_be_before(56) {
        let place = list.map(|(_, place)| place).or(engine);
        add(Severity::Medium, FindingKind::TlsMinimumUnset, place);
    }
}

/// Whether a list such as `-ALL, TLSv1.2` switches an old version on.
fn allows_old(list: Str<'_>) -> bool {
    // SSL 3, TLS 1.0 and TLS 1.1.
    const OLD: [&[&str]; 3] = [&["SSLv3"], &["TLSv1", "TLSv1.0"], &["TLSv1.1"]];
    let mut allowed = [false; 3];
    for word in list.words() {
        let (is_on, name) = match word.split_first() {
            Some((b'-' | b'!', name)) => (false, name),
            Some((b'+', name)) => (true, name),
            _ => (true, word),
        };
        for (allowed, names) in allowed.iter_mut().zip(OLD) {
            let is_meant = name.eq_ignore_ascii_case(b"ALL")
                || names
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known.as_bytes()));
            if is_meant {
                *allowed = is_on;
            }
        }
    }
    allowed.contains(&true)
}

/// Commands of a block replace all commands outside of it.
fn replaced(config: &Config<'_>, socket: &Socket, report: &mut dyn Report) {
    let Some(own) = config.own(Opt::SslConfCmd, socket.context) else {
        return;
    };
    if socket.context == GLOBAL {
        return;
    }
    let lost = ["MinProtocol", "Protocol", "CipherString"]
        .into_iter()
        .filter(|key| command(config, socket.context, key).is_none())
        .find_map(|key| command(config, GLOBAL, key));
    if let Some((_, outer)) = lost {
        let kind = FindingKind::TlsReplaced;
        report.add(
            finding(Severity::Medium, kind, Opt::SslConfCmd, own.place).related(Some(outer)),
        );
    }
}

/// Judges commands that count wherever they stand.
fn commands(value: Value<'_>, place: Place, report: &mut dyn Report) {
    let option = Opt::SslConfCmd;
    if let Some(list) = value.get("CipherString").and_then(Value::text) {
        ciphers(list, option, place, report);
    }
    // Compression reveals secrets by the length of a message, and the old form of
    // renegotiation lets others put text in front of a request.
    let has_weak_option = value
        .get("Options")
        .and_then(Value::text)
        .is_some_and(|list| {
            list.words().any(|word| {
                let name = word.strip_prefix(b"+").unwrap_or(word);
                name.eq_ignore_ascii_case(b"Compression")
                    || name.eq_ignore_ascii_case(b"UnsafeLegacyRenegotiation")
            })
        });
    let has_no_level = value.get("SecurityLevel").and_then(Value::number) == Some(0);
    if has_weak_option || has_no_level {
        report.add(finding(
            Severity::Medium,
            FindingKind::TlsOptions,
            option,
            place,
        ));
    }
}

/// Names of ciphers without encryption, without a certificate, and for export, each
/// with the words that take them out.
const UNSAFE_CIPHERS: [(&[&str], &[&str]); 3] = [
    (&["NULL", "eNULL", "COMPLEMENTOFALL"], &["NULL", "eNULL"]),
    (&["aNULL", "ADH", "AECDH", "COMPLEMENTOFDEFAULT"], &["aNULL"]),
    (&["EXP", "EXPORT", "EXPORT40", "EXPORT56"], &["EXP", "EXPORT"]),
];

/// Judges a list of OpenSSL cipher names. lighttpd itself takes out
/// [`UNSAFE_CIPHERS`] in `CipherString`, but not in `ssl.cipher-list`.
fn ciphers(list: Str<'_>, option: Opt, place: Place, report: &mut dyn Report) {
    if list.has("@seclevel=0") {
        report.add(finding(
            Severity::Medium,
            FindingKind::TlsOptions,
            option,
            place,
        ));
    }
    let bans = |name: &str| {
        list.words().any(|word| {
            word.strip_prefix(b"!")
                .is_some_and(|word| word.eq_ignore_ascii_case(name.as_bytes()))
        })
    };
    let worst = list
        .words()
        .filter(|word| !matches!(word.first(), Some(b'!' | b'-')))
        .filter_map(|word| {
            // `RC4-SHA` and `kRSA+RC4` name RC4.
            let has = |name: &str| {
                word.split(|byte| matches!(byte, b'-' | b'+' | b'_' | b'@'))
                    .any(|part| part.eq_ignore_ascii_case(name.as_bytes()))
            };
            let is_triple = has("3DES") || has("CBC3");
            let is_unsafe = option == Opt::SslCipherList
                && UNSAFE_CIPHERS.iter().any(|(names, words)| {
                    names.iter().any(|name| has(name)) && !words.iter().any(|word| bans(word))
                });
            let is_weak = is_unsafe
                || (has("RC4") && !bans("RC4"))
                || has("RC2")
                || (has("DES") && !is_triple && !bans("DES"))
                || (has("MD5") && !bans("MD5"))
                || (has("LOW") && !bans("LOW"))
                || (has("MEDIUM") && !bans("RC4"))
                || (has("ALL") && !bans("RC4") && !bans("MEDIUM"));
            if is_weak {
                Some(Severity::High)
            } else if is_triple && !bans("3DES") {
                Some(Severity::Medium)
            } else {
                None
            }
        })
        .max();
    if let Some(severity) = worst {
        report.add(finding(severity, FindingKind::WeakCiphers, option, place));
    }
}

fn client_certificates(config: &Config<'_>, report: &mut dyn Report) {
    let contexts = core::iter::once(GLOBAL).chain(config.conditions().map(|(id, _)| id));
    for context in contexts {
        let own = config
            .own(Opt::SslEnforce, context)
            .or(config.own(Opt::SslVerify, context));
        let Some(own) = own else {
            continue;
        };
        let asks = config.is_on(Opt::SslVerify, context, false) != Some(false);
        if asks && config.is_on(Opt::SslEnforce, context, true) == Some(false) {
            let kind = FindingKind::ClientCertificateOptional;
            report.add(finding(Severity::Medium, kind, own.option, own.place));
        }
    }
}

const HEADERS: [Opt; 2] = [Opt::HeaderAdd, Opt::HeaderSet];

/// Strict-Transport-Security in a list of headers.
fn strict_header<'a>(
    config: &Config<'a>,
    option: Opt,
    context: u8,
) -> Option<(Entry<'a>, Place)> {
    config.entries(option, context).find(|(entry, _)| {
        entry
            .key()
            .is_some_and(|name| name.is_ignoring_case("Strict-Transport-Security"))
    })
}

fn strict_transport(config: &Config<'_>, sockets: &Sockets, report: &mut dyn Report) {
    let is_loaded = config.is_loaded(Module::Setenv);
    for option in HEADERS {
        let mut earlier = None;
        for holder in config.holders(option) {
            let own = config.own(option, holder);
            if let Some((_, place)) = strict_header(config, option, holder) {
                earlier = earlier.or(Some(place));
            } else if let (Some(own), Some(earlier)) = (own, earlier) {
                // Also if every client is trusted as a proxy: one that lies about the
                // scheme loses only its own header.
                let is_plain = config
                    .chain(holder)
                    .any(|(_, outer)| outer.is_every_http());
                if !is_plain {
                    let kind = FindingKind::HstsLost;
                    let lost = finding(Severity::Medium, kind, option, own.place);
                    report.add(lost.related(Some(earlier)));
                }
            }
        }
        for setting in config.settings_of(option) {
            let header = setting
                .value
                .entries()
                .find(|entry| {
                    entry
                        .key()
                        .is_some_and(|name| name.is_ignoring_case("Strict-Transport-Security"))
                });
            let Some(header) = header else {
                continue;
            };
            let severity = match header.value.text().and_then(max_age) {
                Some(age) if age >= MIN_MAX_AGE => continue,
                Some(_) => Severity::Medium,
                None => Severity::High,
            };
            let place = Place {
                line: header.line(),
                ..setting.place
            };
            report.add(finding(severity, FindingKind::HstsWeak, option, place));
        }
    }

    // A program behind lighttpd could set the header, which the text does not show.
    let has_programs = [
        (Module::Cgi, Opt::CgiAssign),
        (Module::Fastcgi, Opt::FastcgiServer),
        (Module::Proxy, Opt::ProxyServer),
        (Module::Scgi, Opt::ScgiServer),
    ]
    .into_iter()
    .any(|(module, option)| {
        config.may_be_loaded(module) && config.settings_of(option).next().is_some()
    });
    let severity = if has_programs {
        Severity::Medium
    } else {
        Severity::High
    };
    let missing = sockets
        .iter()
        .filter(|socket| socket.may_have_tls() && socket.reach > Reach::Local)
        .find(|socket| !is_loaded || !has_strict_header(config, sockets, socket.context));
    if let Some(socket) = missing {
        let severity = at_most_low_inside(severity, socket.reach);
        let mut finding = Finding::new(severity, FindingKind::HstsMissing);
        finding.place = config
            .first_part(Opt::SslEngine, socket.context)
            .or(socket.place);
        report.add(finding);
    }
}

/// Whether all responses over TLS on a socket get the header, apart from those of
/// conditions that replace the list.
fn has_strict_header(config: &Config<'_>, sockets: &Sockets, socket: u8) -> bool {
    HEADERS.into_iter().any(|option| {
        strict_header(config, option, socket).is_some()
            || config.holders(option).any(|holder| {
                let is_for_all = config.chain(holder).all(|(id, outer)| {
                    let is_met = outer.is_https_only()
                        || (outer.is_socket() && sockets.opener(id) == socket);
                    (is_met && !outer.is_chained) || outer.is_always_met()
                });
                is_for_all && strict_header(config, option, holder).is_some()
            })
    })
}

/// The number of seconds in `max-age=…`. `None` if it is missing or malformed.
fn max_age(header: Str<'_>) -> Option<u64> {
    // The value can stand in quotes, which are escaped here.
    header
        .raw()
        .split(|byte| *byte == b';')
        .map(<[u8]>::trim_ascii)
        .find_map(|directive| {
            let equals = directive.iter().position(|byte| *byte == b'=')?;
            let (name, value) = directive.split_at(equals);
            name.trim_ascii_end()
                .eq_ignore_ascii_case(b"max-age")
                .then(|| value.get(1..).unwrap_or_default().trim_ascii())
        })
        .and_then(|digits| {
            let inner = digits
                .strip_prefix(b"\\\"")
                .and_then(|rest| rest.strip_suffix(b"\\\""));
            text::number(inner.unwrap_or(digits))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;

    const PLACE: Place = Place { file: 0, line: 1 };

    #[test]
    fn cipher_lists() {
        for (list, severity) in [
            ("HIGH", None),
            ("EECDH+AESGCM:EDH+AESGCM", None),
            ("ECDHE-RSA-AES128-GCM-SHA256", None),
            ("HIGH:!RC4:!MD5", None),
            ("ECDHE-RSA-RC4-SHA", Some(Severity::High)),
            ("rc4-md5:!RC4:!MD5", None),
            ("DES-CBC-SHA", Some(Severity::High)),
            ("DES-CBC3-SHA", Some(Severity::Medium)),
            ("DES-CBC3-SHA:!3DES", None),
            ("ALL", Some(Severity::High)),
            ("ALL:!RC4", None),
            ("ALL:-RC4", Some(Severity::High)),
            ("HIGH:MEDIUM", Some(Severity::High)),
            ("HIGH:aNULL", Some(Severity::High)),
            ("HIGH:!aNULL", None),
            ("NULL-SHA", Some(Severity::High)),
            ("NULL-SHA:!eNULL", None),
            ("EXP", Some(Severity::High)),
        ] {
            let mut findings = Findings::<4>::new();
            ciphers(Str::new(list.as_bytes()), Opt::SslCipherList, PLACE, &mut findings);
            assert_eq!(findings.highest_severity(), severity, "{list}");
        }
    }

    #[test]
    fn protocol_lists() {
        for (list, is_old) in [
            ("-ALL, TLSv1.2", false),
            ("ALL, -SSLv3", true),
            ("ALL, -SSLv3, -TLSv1, -TLSv1.1", false),
            ("-ALL,+TLSv1", true),
            ("TLSv1.2", false),
            ("", false),
        ] {
            assert_eq!(allows_old(Str::new(list.as_bytes())), is_old, "{list}");
        }
        assert!(protocol(b"tlsv1.1") == Protocol::Old);
        assert!(protocol(b"TLSv1.3") == Protocol::Current);
        assert!(protocol(b"TLSv1.4") == Protocol::Unknown);
    }

    #[test]
    fn ages() {
        for (header, age) in [
            ("max-age=63072000; includeSubDomains", Some(63_072_000)),
            ("includeSubDomains ; Max-Age = 1", Some(1)),
            ("max-age=\\\"5\\\"", Some(5)),
            ("max-age", None),
            ("max-age=1d", None),
            ("", None),
        ] {
            assert_eq!(max_age(Str::new(header.as_bytes())), age, "{header}");
        }
    }
}
