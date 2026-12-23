//! Addresses of sources, and the sources of one package manager together.

use crate::finding::{FindingKind, Place, Report, Severity};
use crate::place::{spot, Spot};
use crate::text::{contains, split_once};

/// How packages arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Http,
    Https,
    /// ftp or rsh.
    OldNetwork,
    Ssh,
    /// `file:`, `copy:` or a path.
    File,
    Disc,
    Unknown,
}

/// An address that could be read.
#[derive(Clone, Copy)]
pub(crate) struct Address<'a> {
    way: Way,
    /// The address is that of a list of mirrors.
    is_mirror_list: bool,
    /// Host with login and port, empty for local places.
    host: &'a [u8],
    path: &'a [u8],
}

impl<'a> Address<'a> {
    /// A path on the device.
    pub(crate) const fn local(path: &'a [u8]) -> Self {
        Self {
            way: Way::File,
            is_mirror_list: false,
            host: b"",
            path,
        }
    }

    pub(crate) fn parse(text: &'a [u8]) -> Option<Self> {
        let (mut scheme, rest) = split_once(text, b':')?;
        let is_scheme = scheme.first()?.is_ascii_alphabetic()
            && scheme
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(byte));
        if !is_scheme {
            return None;
        }
        let mut is_mirror_list = false;
        while let Some((prefix, inner)) = split_once(scheme, b'+') {
            if prefix.eq_ignore_ascii_case(b"mirror") {
                is_mirror_list = true;
            } else if !prefix.eq_ignore_ascii_case(b"tor") {
                break;
            }
            scheme = inner;
        }
        let is = |name: &str| scheme.eq_ignore_ascii_case(name.as_bytes());
        let way = if is("mirror") {
            is_mirror_list = true;
            Way::Http
        } else if is("http") || is("tor") {
            Way::Http
        } else if is("https") {
            Way::Https
        } else if is("ftp") || is("rsh") {
            Way::OldNetwork
        } else if is("ssh") {
            Way::Ssh
        } else if is("file") || is("copy") {
            Way::File
        } else if is("cdrom") {
            Way::Disc
        } else {
            Way::Unknown
        };
        let (host, path) = match rest.strip_prefix(b"//") {
            Some(rest) => {
                let end = rest
                    .iter()
                    .position(|byte| b"/?#".contains(byte))
                    .unwrap_or(rest.len());
                rest.split_at_checked(end)?
            }
            None => (&b""[..], rest),
        };
        let is_complete = match way {
            Way::Http | Way::Https | Way::OldNetwork | Way::Ssh => !host.is_empty(),
            Way::File => path.starts_with(b"/"),
            Way::Disc | Way::Unknown => true,
        };
        is_complete.then_some(Self {
            way,
            is_mirror_list,
            host,
            path,
        })
    }

    /// Host and port.
    fn server(&self) -> &'a [u8] {
        self.host
            .rsplit(|byte| *byte == b'@')
            .next()
            .unwrap_or_default()
    }

    fn login(&self) -> Option<&'a [u8]> {
        let at = self.host.iter().rposition(|byte| *byte == b'@')?;
        self.host.get(..at)
    }

    /// Whether others on the way can read along. Hidden services of Tor are encrypted up
    /// to the server.
    fn is_plain(&self) -> bool {
        let is_onion = self
            .server()
            .split(|byte| *byte == b':')
            .next()
            .is_some_and(|name| {
                name.len()
                    .checked_sub(6)
                    .and_then(|start| name.get(start..))
                    .is_some_and(|end| end.eq_ignore_ascii_case(b".onion"))
            });
        matches!(self.way, Way::Http | Way::OldNetwork) && !is_onion
    }

    pub(crate) const fn is_tls(&self) -> bool {
        matches!(self.way, Way::Https)
    }

    /// How serious it is if nothing checks the packages.
    pub(crate) fn exposure(&self) -> Severity {
        match self.way {
            _ if self.is_mirror_list => Severity::High,
            Way::File => match spot(self.path) {
                Spot::Usual => Severity::Low,
                Spot::User => Severity::Medium,
                Spot::Writable => Severity::High,
            },
            Way::Disc => Severity::Medium,
            Way::Http | Way::Https | Way::OldNetwork | Way::Ssh | Way::Unknown => Severity::High,
        }
    }

    /// The same for the same place, whatever the scheme, login and last `/` are.
    pub(crate) fn hash(&self) -> u64 {
        let mut path = self.path;
        while let [rest @ .., b'/'] = path {
            path = rest;
        }
        let host = self.server().iter().map(u8::to_ascii_lowercase);
        hash(host.chain(path.iter().copied()))
    }

    /// Findings about how packages arrive.
    pub(crate) fn judge_way(&self, line: u32, report: &mut Report<'_>) {
        if self.is_plain() {
            report.add_once(line, Severity::Low, FindingKind::PlainTransport);
        }
        if self.is_mirror_list {
            report.add(line, Severity::Info, FindingKind::MirrorList);
        } else if matches!(self.way, Way::File | Way::Disc) {
            report.add(line, Severity::Info, FindingKind::LocalSource);
        }
    }
}

/// Reads an address and reports what is wrong with its text.
pub(crate) fn read<'a>(text: &'a [u8], line: u32, report: &mut Report<'_>) -> Option<Address<'a>> {
    judge_login(text, line, report);
    let address = Address::parse(text);
    match address {
        None => report.add(line, Severity::Medium, FindingKind::LineBroken),
        Some(address) if address.way == Way::Unknown => {
            report.add(line, Severity::Medium, FindingKind::ValueUnclear);
        }
        Some(_) => {}
    }
    address
}

/// Reports a password or a name before the host, also in addresses that cannot be read.
pub(crate) fn judge_login(text: &[u8], line: u32, report: &mut Report<'_>) {
    let address = Address::parse(text);
    let is_ssh = address.is_some_and(|address| address.way == Way::Ssh);
    let login = match address {
        Some(address) if !address.host.is_empty() => {
            // A `/` in the password ends the host too early.
            let is_cut = address.path.contains(&b'@')
                && split_once(address.host, b':')
                    .is_some_and(|(_, port)| !port.iter().all(u8::is_ascii_digit));
            address.login().or(is_cut.then_some(address.host))
        }
        Some(address) if matches!(address.way, Way::File | Way::Disc) => None,
        _ => text
            .iter()
            .rposition(|byte| *byte == b'@')
            .and_then(|at| text.get(..at)),
    };
    let Some(login) = login else {
        return;
    };
    let login = login.strip_prefix(b"//").unwrap_or(login);
    let has_password = split_once(login, b':').is_some_and(|(_, password)| !password.is_empty());
    if has_password {
        report.add(line, Severity::Medium, FindingKind::Credentials);
    } else if !login.is_empty() && !is_ssh && contains(text, b"://") {
        // Services often take a token as the name.
        report.add(line, Severity::Low, FindingKind::Credentials);
    }
}

const PRIME: u64 = 0x0100_0000_01B3;

/// FNV-1a. Not made against collisions on purpose; those only add a finding.
pub(crate) fn hash(bytes: impl IntoIterator<Item = u8>) -> u64 {
    bytes.into_iter().fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(PRIME)
    })
}

/// One value for two hashes in this order.
pub(crate) const fn combine(first: u64, second: u64) -> u64 {
    (first.rotate_left(17) ^ second).wrapping_mul(PRIME)
}

/// Sources that are compared with each other.
const MAX_SOURCES: usize = 64;

#[derive(Debug, Clone, Copy)]
struct Seen {
    hash: u64,
    is_unchecked: bool,
    place: Place,
}

/// The sources in use of one package manager.
pub(crate) struct Sources {
    seen: [Option<Seen>; MAX_SOURCES],
    is_full: bool,
    worst: Option<Severity>,
    has_unchecked_tls: bool,
    has_disc: bool,
}

impl Sources {
    pub(crate) const fn new() -> Self {
        Self {
            seen: [None; MAX_SOURCES],
            is_full: false,
            worst: None,
            has_unchecked_tls: false,
            has_disc: false,
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.worst.is_none()
    }

    /// Whether a source counts as trusted without a check and is fetched with https.
    pub(crate) const fn has_unchecked_tls(&self) -> bool {
        self.has_unchecked_tls
    }

    /// Notes how serious a missing check would be for a source.
    pub(crate) fn note(&mut self, exposure: Severity, is_unchecked_tls: bool) {
        self.worst = self.worst.max(Some(exposure));
        self.has_unchecked_tls |= is_unchecked_tls;
    }

    /// Whether a source is a disc.
    pub(crate) const fn has_disc(&self) -> bool {
        self.has_disc
    }

    pub(crate) fn note_disc(&mut self, address: &Address<'_>) {
        self.has_disc |= matches!(address.way, Way::Disc);
    }

    /// Notes which source it is, and reports if it was seen with another check.
    pub(crate) fn compare(
        &mut self,
        hash: u64,
        is_unchecked: bool,
        line: u32,
        report: &mut Report<'_>,
    ) {
        let place = report.place(line);
        let mut same = self.seen.iter().flatten().filter(|seen| seen.hash == hash);
        let is_repeated = same
            .clone()
            .any(|seen| seen.is_unchecked == is_unchecked);
        if let Some(other) = same.find(|seen| seen.is_unchecked != is_unchecked) {
            report.add_at(
                place,
                Severity::Medium,
                FindingKind::ContradictingSources,
                Some(other.place),
            );
        }
        if is_repeated {
            return;
        }
        match self.seen.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(Seen {
                    hash,
                    is_unchecked,
                    place,
                });
            }
            None => self.is_full = true,
        }
    }

    /// The severity of a missing check for all sources, but not more than `most`.
    pub(crate) fn limit(&self, most: Severity, is_complete: bool) -> Severity {
        let worst = match self.worst {
            Some(worst) => worst,
            // Packages can still be installed by hand.
            None if is_complete => Severity::Low,
            None => Severity::High,
        };
        worst.min(most)
    }

    /// What can only be said after all sources.
    pub(crate) fn finish(&self, is_complete: bool, report: &mut Report<'_>) {
        if self.is_full {
            report.add_at(
                Place::EVERYWHERE,
                Severity::Info,
                FindingKind::TooManySources,
                None,
            );
        }
        if self.is_empty() && is_complete {
            report.add_at(
                Place::EVERYWHERE,
                Severity::Low,
                FindingKind::NoSource,
                None,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exposure(text: &str) -> Option<Severity> {
        Address::parse(text.as_bytes()).map(|address| address.exposure())
    }

    #[test]
    fn exposures() {
        for (text, expected) in [
            ("https://example.org/a", Some(Severity::High)),
            ("HTTP://example.org", Some(Severity::High)),
            ("mirror+file:/etc/mirrors", Some(Severity::High)),
            ("file:/srv/packages", Some(Severity::Low)),
            ("file:///srv/packages", Some(Severity::Low)),
            ("copy:/media/usb", Some(Severity::Medium)),
            ("file:///tmp/packages", Some(Severity::High)),
            ("cdrom:[Disc 1]/", Some(Severity::Medium)),
            ("s3://bucket", Some(Severity::High)),
            ("http:/example.org", None),
            ("http://", None),
            ("file:srv", None),
            ("/srv", None),
            (":a", None),
            ("", None),
        ] {
            assert_eq!(exposure(text), expected, "{text}");
        }
    }

    #[test]
    fn plain_or_not() {
        for (text, expected) in [
            ("http://example.org", true),
            ("tor+http://example.org", true),
            ("tor+http://example.onion/a", false),
            ("http://user@example.onion:80/a", false),
            ("https://example.org", false),
            ("mirror+https://example.org", false),
            ("mirror://example.org/list", true),
            ("ftp://example.org", true),
            ("ssh://example.org", false),
        ] {
            let address = Address::parse(text.as_bytes()).unwrap();
            assert_eq!(address.is_plain(), expected, "{text}");
        }
    }

    #[test]
    fn same_place() {
        let hash = |text: &str| Address::parse(text.as_bytes()).unwrap().hash();
        assert_eq!(hash("http://example.org/a/"), hash("https://u@EXAMPLE.org/a"));
        assert_ne!(hash("http://example.org/a"), hash("http://example.org/b"));
        assert_ne!(combine(1, 2), combine(2, 1));
    }

    #[test]
    fn logins() {
        let judge = |text: &str| {
            let mut found = None;
            let mut sink = |finding: crate::finding::Finding| found = Some(finding.severity);
            judge_login(text.as_bytes(), 1, &mut Report::new(&mut sink));
            found
        };
        for (text, expected) in [
            ("https://user:pass@example.org/a", Some(Severity::Medium)),
            ("https://user:pa@ss@example.org/a", Some(Severity::Medium)),
            ("user:pass@example.org", Some(Severity::Medium)),
            ("https://user:pa/ss@example.org/a", Some(Severity::Medium)),
            ("http:///user:pass@example.org", Some(Severity::Medium)),
            ("file:/srv/a@b", None),
            ("https://token@example.org/a", Some(Severity::Low)),
            ("https://user:@example.org/a", Some(Severity::Low)),
            ("ssh://user@example.org/a", None),
            ("https://example.org:8080/a@b", None),
            ("https://example.org", None),
        ] {
            assert_eq!(judge(text), expected, "{text}");
        }
    }
}
