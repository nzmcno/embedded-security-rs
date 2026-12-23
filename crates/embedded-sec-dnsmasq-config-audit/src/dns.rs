//! What DNS answers: rebinding, DNSSEC, upstream servers, fixed answers.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::Policy;
use crate::reader::{named, settings, Seen, Setting};
use crate::text::Word;

/// Tag of the key that signs the root zone since 2026-10-11 (KSK-2024, IANA).
const ROOT_KEY: u32 = 38_696;

/// Tags of all root keys that IANA has published. An anchor with another one lets
/// its owner sign everything.
const ROOT_KEYS: [u32; 3] = [19_036, 20_326, ROOT_KEY];

/// Smallest cache that DNSSEC allows, the default size.
const DNSSEC_CACHE: u32 = 150;

/// Top-level domains that are recognised besides those with two letters.
const TOP_LEVEL: [&str; 12] = [
    "app", "biz", "cloud", "com", "dev", "edu", "gov", "info", "net", "online", "org", "xyz",
];

pub(crate) fn audit(files: &[&[u8]], policy: &Policy<'_>, seen: &Seen, report: &mut dyn Report) {
    rebinding(files, seen, report);
    dnssec(files, policy, seen, report);
    upstream(files, seen, report);
    client_names(files, seen, report);
}

fn rebinding(files: &[&[u8]], seen: &Seen, report: &mut dyn Report) {
    if !seen.has("stop-dns-rebind") {
        report.add(
            Finding::new(Severity::Medium, FindingKind::RebindOff).option("stop-dns-rebind"),
        );
        return;
    }
    let kind = FindingKind::RebindLocalhost;
    seen.report("rebind-localhost-ok", Severity::Low, kind, report);
    for setting in named(files, "rebind-domain-ok") {
        // Either one domain or several between slashes.
        let severity = if setting.value.split(b'/').any(is_broad) {
            Severity::Medium
        } else {
            Severity::Info
        };
        report.add(setting.finding(severity, FindingKind::RebindDomain));
    }
}

fn dnssec(files: &[&[u8]], policy: &Policy<'_>, seen: &Seen, report: &mut dyn Report) {
    if !seen.has("dnssec") {
        if seen.has("proxy-dnssec") {
            let kind = FindingKind::DnssecProxy;
            seen.report("proxy-dnssec", Severity::Medium, kind, report);
        } else {
            report.add(Finding::new(Severity::Info, FindingKind::DnssecOff).option("dnssec"));
        }
        return;
    }
    for (option, severity, kind) in [
        ("proxy-dnssec", Severity::Low, FindingKind::DnssecProxy),
        (
            "dnssec-no-timecheck",
            Severity::Low,
            FindingKind::DnssecNoTimecheck,
        ),
        ("dnssec-debug", Severity::Medium, FindingKind::DnssecDebug),
    ] {
        seen.report(option, severity, kind, report);
    }
    for setting in named(files, "cache-size") {
        if setting.value.number().is_some_and(|size| size < DNSSEC_CACHE) {
            report.add(setting.finding(Severity::Medium, FindingKind::DnssecCache));
        }
    }
    anchors(files, seen, report);

    for setting in named(files, "dnssec-check-unsigned") {
        if setting.value.is("no") {
            report.add(setting.finding(Severity::Medium, FindingKind::DnssecUnsigned));
        } else if !setting.value.is_empty() {
            report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
        }
    }
    if !seen.has("dnssec-check-unsigned") && policy.may_be_before(80) {
        report.add(
            Finding::new(Severity::Medium, FindingKind::DnssecUnsigned)
                .option("dnssec-check-unsigned"),
        );
    }
}

enum Anchor {
    /// Key tag of a digest that can match a key.
    Digest(u32),
    /// Only a domain: no DNSSEC below it.
    Negative,
    Malformed,
}

fn read_anchor(setting: &Setting<'_>) -> Anchor {
    // After the domain; empty parts count, unlike in `items`.
    let mut parts = setting.value.split(b',').skip(1).peekable();
    if let Some(class) = parts.peek() {
        if ["IN", "CH", "HS"].iter().any(|name| class.is(name)) {
            parts.next();
        }
    }
    let Some(tag) = parts.next() else {
        return Anchor::Negative;
    };
    let algorithm = parts.next().and_then(Word::number);
    let digest_type = parts.next().and_then(Word::number);
    let (Some(tag), Some(_), Some(digest_type), Some(digest)) =
        (tag.number(), algorithm, digest_type, parts.next())
    else {
        return Anchor::Malformed;
    };
    let mut digits = 0_usize;
    let mut is_hex = true;
    // The digest may be written in groups.
    for byte in digest.bytes().filter(|byte| *byte != b' ') {
        digits = digits.saturating_add(1);
        is_hex &= byte.is_ascii_hexdigit();
    }
    // SHA-1, SHA-256 and SHA-384. The lengths of other types are not known here.
    let is_complete = match digest_type {
        1 => digits == 40,
        2 => digits == 64,
        4 => digits == 96,
        _ => digits > 0,
    };
    if is_hex && is_complete && parts.next().is_none() {
        Anchor::Digest(tag)
    } else {
        Anchor::Malformed
    }
}

fn anchors(files: &[&[u8]], seen: &Seen, report: &mut dyn Report) {
    let mut root = None;
    let mut has_root_key = false;
    for setting in named(files, "trust-anchor") {
        let (domain, _) = setting.value.cut(b',');
        let is_root = domain.is(".") || domain.is_empty();
        match read_anchor(&setting) {
            // An anchor for another domain says nothing about all the others.
            Anchor::Digest(_) if !is_root => {}
            Anchor::Digest(tag) => {
                root = root.or(Some(setting.place));
                has_root_key |= tag == ROOT_KEY;
                if !ROOT_KEYS.contains(&tag) {
                    report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
                }
            }
            Anchor::Negative => {
                let severity = if is_root || is_broad(domain) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                report.add(setting.finding(severity, FindingKind::TrustAnchorNegative));
            }
            Anchor::Malformed => {
                report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
            }
        }
    }
    if root.is_none() {
        report.add(
            Finding::new(Severity::Medium, FindingKind::TrustAnchorMissing)
                .at(seen.place("dnssec"))
                .option("trust-anchor")
                .related(seen.any(&["conf-file", "conf-dir", "conf-script"])),
        );
    }
    if root.is_some() && !has_root_key {
        report.add(
            Finding::new(Severity::Medium, FindingKind::TrustAnchorOld)
                .at(root)
                .option("trust-anchor"),
        );
    }
}

/// Lines of the same kind, reported once.
struct Tallies {
    server_all: Tally,
    server_names: Tally,
    answers: Tally,
    blocked: Tally,
}

fn upstream(files: &[&[u8]], seen: &Seen, report: &mut dyn Report) {
    let mut tallies = Tallies {
        server_all: Tally::NONE,
        server_names: Tally::NONE,
        answers: Tally::NONE,
        blocked: Tally::NONE,
    };
    for setting in settings(files) {
        match setting.name() {
            "server" | "local" => server(&setting, &mut tallies, report),
            "rev-server" => {
                if let Some(target) = setting.value.split(b',').nth(1) {
                    tallies.server_names.add(setting.place);
                    server_address(&setting, target, report);
                }
            }
            "address" => address(&setting, &mut tallies, report),
            "host-record" | "dynamic-host" | "cname" | "synth-domain" | "alias" => {
                tallies.answers.add(setting.place);
            }
            "query-port" => {
                report.add(setting.finding(Severity::Medium, FindingKind::FixedQueryPort));
            }
            "add-subnet" => {
                let names_client = setting.items().any(|item| {
                    let (address, length) = item.cut(b'/');
                    length.unwrap_or(address).number() != Some(0)
                });
                if names_client {
                    report.add(setting.finding(Severity::Low, FindingKind::ClientIdentity));
                }
            }
            "add-mac" | "add-cpe-id" | "umbrella" => {
                report.add(setting.finding(Severity::Low, FindingKind::ClientIdentity));
            }
            "enable-dbus" | "enable-ubus" => {
                report.add(setting.finding(Severity::Low, FindingKind::RuntimeControl));
            }
            _ => {}
        }
    }
    let info = Severity::Info;
    tallies.server_all.report(info, FindingKind::ServerForAll, report);
    tallies.server_names.report(info, FindingKind::ServerForNames, report);
    tallies.answers.report(info, FindingKind::AnswersFixed, report);
    tallies.blocked.report(info, FindingKind::NamesBlocked, report);

    resolv_conf(seen, tallies.server_all.first(), report);
    seen.report("all-servers", info, FindingKind::AllServers, report);
    if let Some(place) = seen.place("strict-order") {
        // Both together contradict each other.
        let all_servers = seen.place("all-servers");
        let severity = if all_servers.is_some() {
            Severity::Low
        } else {
            info
        };
        report.add(
            Finding::new(severity, FindingKind::StrictOrder)
                .at(Some(place))
                .option("strict-order")
                .related(all_servers),
        );
    }
    for option in ["domain-needed", "bogus-priv"] {
        if !seen.has(option) {
            report.add(Finding::new(info, FindingKind::QueriesLeak).option(option));
        }
    }
}

/// Says where the servers for ordinary names come from.
fn resolv_conf(seen: &Seen, server: Option<Place>, report: &mut dyn Report) {
    if !seen.has("no-resolv") {
        let finding = if server.is_some() {
            Finding::new(Severity::Low, FindingKind::ResolvConfUsed)
                .option("no-resolv")
                .related(server)
        } else {
            Finding::new(Severity::Info, FindingKind::UpstreamNotSeen)
                .at(seen.place("resolv-file"))
                .option("resolv-file")
        };
        report.add(finding);
    } else if server.is_none() {
        report.add(Finding::new(Severity::Info, FindingKind::NoUpstream).option("server"));
    }
}

/// The domains of `/domain/domain/target`, and the target. `None` without two
/// slashes.
fn domains_and_target(value: Word<'_>) -> Option<(Domains, Word<'_>)> {
    let count = value.split(b'/').count();
    if count < 3 {
        return None;
    }
    let last = count.saturating_sub(1);
    let mut domains = Domains { are_broad: false };
    let mut target = Word::EMPTY;
    // The part before the first slash is empty.
    for (index, part) in value.split(b'/').enumerate().skip(1) {
        if index == last {
            target = part;
        } else {
            domains.are_broad |= is_broad(part);
        }
    }
    Some((domains, target))
}

struct Domains {
    /// One of them means all names or a whole top-level domain.
    are_broad: bool,
}

fn server(setting: &Setting<'_>, tallies: &mut Tallies, report: &mut dyn Report) {
    let value = setting.value;
    if value.bytes().next() != Some(b'/') {
        tallies.server_all.add(setting.place);
        server_address(setting, value, report);
        return;
    }
    let Some((domains, target)) = domains_and_target(value) else {
        report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
        return;
    };
    if target.is_empty() {
        // These names are not sent anywhere.
        if domains.are_broad {
            report.add(setting.finding(Severity::Medium, FindingKind::AnswersForAll));
        }
    } else if !target.is("#") {
        if domains.are_broad {
            tallies.server_all.add(setting.place);
        } else {
            tallies.server_names.add(setting.place);
        }
        server_address(setting, target, report);
    }
}

/// Judges `address#port@interface@source#port`.
fn server_address(setting: &Setting<'_>, target: Word<'_>, report: &mut dyn Report) {
    let mut parts = target.split(b'@');
    let host = parts.next().unwrap_or(Word::EMPTY);
    if parts.any(|source| source.cut(b'#').1.is_some()) {
        report.add(setting.finding(Severity::Medium, FindingKind::FixedQueryPort));
    }
    let (host, _) = host.cut(b'#');
    let (host, _) = host.cut(b'%');
    if host.is_empty() {
        report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
    } else if host.address().is_none() {
        report.add(setting.finding(Severity::Low, FindingKind::ServerByName));
    }
}

fn address(setting: &Setting<'_>, tallies: &mut Tallies, report: &mut dyn Report) {
    let parts = match setting.value.bytes().next() {
        Some(b'/') => domains_and_target(setting.value),
        _ => None,
    };
    let Some((domains, target)) = parts else {
        report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
        return;
    };
    let is_blocked = if target.is_empty() || target.is("#") {
        true
    } else if let Some(address) = target.address() {
        address.is_unspecified() || address.is_loopback()
    } else {
        report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
        return;
    };
    if domains.are_broad {
        report.add(setting.finding(Severity::Medium, FindingKind::AnswersForAll));
    } else if is_blocked {
        tallies.blocked.add(setting.place);
    } else {
        tallies.answers.add(setting.place);
    }
}

/// Whether a domain in a `server` or `address` line means all names or those of a
/// whole public top-level domain. Single names such as `router` do not.
fn is_broad(domain: Word<'_>) -> bool {
    // Longer than each entry of `TOP_LEVEL`.
    let mut label = [0_u8; 8];
    let mut len = 0_usize;
    let mut last_special = 0_u8;
    let mut has_ended = false;
    for byte in domain.bytes() {
        match byte {
            b'*' | b'.' | b'#' if len == 0 => last_special = byte,
            b'.' => has_ended = true,
            // A second label.
            _ if has_ended => return false,
            _ => {
                if let Some(slot) = label.get_mut(len) {
                    *slot = byte.to_ascii_lowercase();
                }
                len = len.saturating_add(1);
            }
        }
    }
    let label = label.get(..len).unwrap_or_default();
    if len == 0 {
        // `*`, `#` or `.`. Empty means names without a dot.
        last_special != 0
    } else {
        // `*com` also means every name that ends in these letters.
        last_special == b'*'
            || (len == 2 && label.iter().all(u8::is_ascii_lowercase))
            || TOP_LEVEL.iter().any(|name| name.as_bytes() == label)
    }
}

/// Names that DHCP clients bring along. The changelog of 2.80 names `wpad`
/// (VU#598349).
fn client_names(files: &[&[u8]], seen: &Seen, report: &mut dyn Report) {
    let Some(range) = seen.place("dhcp-range") else {
        return;
    };
    let mut severity = Severity::Low;
    for setting in named(files, "dhcp-ignore-names") {
        if setting.value.is_empty() {
            return;
        }
        // Only for some clients; tags are not evaluated.
        severity = Severity::Info;
    }
    report.add(
        Finding::new(severity, FindingKind::ClientNames)
            .at(Some(range))
            .option("dhcp-ignore-names"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broad_domains() {
        for broad in ["#", "*", ".", "*.", "com", ".com", "*.com", "COM.", "*com", "de", "*m"] {
            assert!(is_broad(Word::new(broad.as_bytes())), "{broad}");
        }
        for narrow in [
            "", "router", "example.com", "*.example.com", ".example.com", "home.arpa", "lan",
            "a", "commercial", "10",
        ] {
            assert!(!is_broad(Word::new(narrow.as_bytes())), "{narrow}");
        }
    }

    #[test]
    fn targets() {
        let read = |text: &str| {
            domains_and_target(Word::new(text.as_bytes()))
                .map(|(domains, target)| (domains.are_broad, target.bytes().count()))
        };
        assert_eq!(read("/a.example/192.0.2.1"), Some((false, 9)));
        assert_eq!(read("/a.example/#/"), Some((true, 0)));
        assert_eq!(read("//"), Some((false, 0)));
        assert_eq!(read("/a.example"), None);
        assert_eq!(read("192.0.2.1"), None);
    }
}
