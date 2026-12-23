//! `nfs.conf`: which versions, protocols and addresses the server offers.

use core::net::IpAddr;

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::input::{Setup, Version};
use crate::item::Item;
use crate::text::{is_blank, line_number};

/// Version 2 cannot be switched on from here on.
const FIRST_WITHOUT_V2: Version = Version::new(2, 6, 1);
/// UDP is off from here on, if nothing is stated.
const FIRST_WITHOUT_UDP: Version = Version::new(2, 2, 1);
/// `rootdir` has an effect from here on.
pub(crate) const FIRST_ROOTDIR: Version = Version::new(2, 4, 1);
/// `nfsdctl` starts the server from the first one on. Up to the second one, `vers4=n`
/// turned off versions 4.1 and 4.2 there even if they were switched on.
const FIRST_NFSDCTL: Version = Version::new(2, 8, 1);
const FIRST_MINOR_WINS: Version = Version::new(2, 8, 3);
/// `rootdir` is read again for every share. This limit keeps the work small.
const MAX_ROOTDIR: usize = 256;

/// Names of settings by section, as the manuals list them. `debug` belongs to all.
static SECTIONS: [(&str, &[&str]); 15] = [
    ("general", &["pipefs-directory"]),
    ("exports", &["rootdir"]),
    (
        "exportd",
        &[
            "manage-gids",
            "threads",
            "cache-use-ipaddr",
            "ttl",
            "state-directory-path",
            "no-netlink",
        ],
    ),
    ("exportfs", &[]),
    (
        "nfsd",
        &[
            "threads",
            "min-threads",
            "host",
            "scope",
            "port",
            "grace-time",
            "lease-time",
            "udp",
            "tcp",
            "vers2",
            "vers3",
            "vers4",
            "vers4.0",
            "vers4.1",
            "vers4.2",
            "rdma",
            "rdma-port",
            "fh-key-file",
        ],
    ),
    (
        "mountd",
        &[
            "manage-gids",
            "descriptors",
            "port",
            "threads",
            "reverse-lookup",
            "cache-use-ipaddr",
            "ttl",
            "state-directory-path",
            "ha-callout",
            "no-netlink",
        ],
    ),
    (
        "statd",
        &[
            "port",
            "outgoing-port",
            "name",
            "state-directory-path",
            "ha-callout",
        ],
    ),
    ("lockd", &["port", "udp-port"]),
    (
        "sm-notify",
        &["retry-time", "outgoing-port", "outgoing-addr"],
    ),
    (
        "gssd",
        &[
            "verbosity",
            "rpc-verbosity",
            "use-memcache",
            "use-machine-creds",
            "use-gss-proxy",
            "avoid-dns",
            "limit-to-legacy-enctypes",
            "allowed-enctypes",
            "context-timeout",
            "rpc-timeout",
            "keytab-file",
            "cred-cache-directory",
            "preferred-realm",
            "set-home",
            "upcall-timeout",
            "cancel-timed-out-upcalls",
        ],
    ),
    ("svcgssd", &["principal"]),
    ("nfsrahead", &["nfs", "nfsv4", "default"]),
    ("nfsdcld", &["storagedir"]),
    ("nfsdcltrack", &["storagedir"]),
    // Has names of the owner's choice.
    (ENVIRONMENT, &[]),
];
const ENVIRONMENT: &str = "environment";

/// The settings that are judged: section, name, item.
const JUDGED: [(&str, &str, Item); 11] = [
    ("exports", "rootdir", Item::Rootdir),
    ("nfsd", "host", Item::Host),
    ("nfsd", "udp", Item::Udp),
    ("nfsd", "rdma", Item::Rdma),
    ("nfsd", "vers2", Item::Vers2),
    ("nfsd", "vers3", Item::Vers3),
    ("nfsd", "vers4", Item::Vers4),
    ("nfsd", "vers4.1", Item::Vers41),
    ("nfsd", "vers4.2", Item::Vers42),
    ("nfsd", "fh-key-file", Item::FhKeyFile),
    ("gssd", "avoid-dns", Item::AvoidDns),
];

#[derive(Clone, Copy)]
enum Section {
    /// Before the first one.
    Nowhere,
    Unknown,
    Known(&'static str, &'static [&'static str]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value<'a> {
    Text(&'a [u8]),
    /// Not a valid value, or one from a variable.
    Unclear,
}

#[derive(Clone, Copy)]
struct Setting<'a> {
    value: Value<'a>,
    place: Place,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Unset,
    On,
    Off,
    Unclear,
}

pub(crate) struct Conf<'a> {
    is_supplied: bool,
    settings: [Option<Setting<'a>>; JUDGED.len()],
}

fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

fn boolean(value: &[u8]) -> Option<bool> {
    let is_one_of = |words: &[&str]| {
        words
            .iter()
            .any(|word| value.eq_ignore_ascii_case(word.as_bytes()))
    };
    if is_one_of(&["true", "t", "yes", "y", "on", "1"]) {
        Some(true)
    } else if is_one_of(&["false", "f", "no", "n", "off", "0"]) {
        Some(false)
    } else {
        None
    }
}

fn read_section(line: &[u8], place: Place, report: &mut Report<'_>) -> Section {
    let Some(end) = line.iter().position(|byte| *byte == b']') else {
        report(Finding::new(Severity::Medium, FindingKind::ConfLine).at(place));
        return Section::Unknown;
    };
    let inner = line.get(1..end).unwrap_or_default();
    let name = trim(inner);
    let known = SECTIONS
        .iter()
        .find(|(section, _)| name.eq_ignore_ascii_case(section.as_bytes()));
    // With a blank inside or text behind it, a program may not recognise the section.
    if name.len() != inner.len() || end.saturating_add(1) != line.len() {
        report(Finding::new(Severity::Medium, FindingKind::ConfSection).at(place));
    } else if known.is_none() {
        report(Finding::new(Severity::Low, FindingKind::ConfSection).at(place));
    }
    known.map_or(Section::Unknown, |(section, names)| {
        Section::Known(*section, *names)
    })
}

/// The value without quotes and without a comment behind it. `None` if it is not clear,
/// which is reported.
fn read_value<'a>(value: &'a [u8], place: Place, report: &mut Report<'_>) -> Option<&'a [u8]> {
    let begins_comment = |text: &[u8]| matches!(text.first(), Some(b'#' | b';'));
    let mut has_comment = false;
    let result = match value.split_first() {
        Some((&quote, rest)) if matches!(quote, b'"' | b'\'') => rest
            .iter()
            .position(|byte| *byte == quote)
            .and_then(|end| {
                let behind = trim(rest.get(end.saturating_add(1)..).unwrap_or_default());
                has_comment = begins_comment(behind);
                if behind.is_empty() || has_comment {
                    rest.get(..end)
                } else {
                    None
                }
            }),
        _ if begins_comment(value) => {
            has_comment = true;
            value.get(..0)
        }
        _ => {
            let comment = value
                .windows(2)
                .position(|pair| matches!(pair, [blank, b'#' | b';'] if is_blank(*blank)));
            has_comment = comment.is_some();
            let value = trim(value.get(..comment.unwrap_or(value.len())).unwrap_or(value));
            // The manual knows no continued lines here.
            (!value.ends_with(b"\\")).then_some(value)
        }
    };
    if has_comment {
        report(Finding::new(Severity::Low, FindingKind::ConfComment).at(place));
    }
    if result.is_none() {
        report(Finding::new(Severity::Medium, FindingKind::ConfLine).at(place));
    }
    result
}

/// Checks the value of a setting that is judged.
fn check_value<'a>(
    item: Item,
    value: Option<&'a [u8]>,
    place: Place,
    report: &mut Report<'_>,
) -> Value<'a> {
    let Some(value) = value else {
        return Value::Unclear;
    };
    if value.starts_with(b"$") {
        report(Finding::new(Severity::Medium, FindingKind::ConfVariable).at(place));
        return Value::Unclear;
    }
    let is_valid = match item {
        // A file, a list of addresses, a port or its name.
        Item::FhKeyFile | Item::Host | Item::Rdma => true,
        Item::Rootdir => value.starts_with(b"/") && value.len() <= MAX_ROOTDIR,
        _ => boolean(value).is_some(),
    };
    if is_valid {
        Value::Text(value)
    } else {
        report(Finding::new(Severity::Medium, FindingKind::ConfValue(item)).at(place));
        Value::Unclear
    }
}

/// Whether an entry of `host` stands for all addresses, in any spelling.
fn is_every_address(host: &[u8]) -> bool {
    let host = host
        .strip_prefix(b"[")
        .and_then(|host| host.strip_suffix(b"]"))
        .unwrap_or(host);
    matches!(host, b"" | b"*" | b"0")
        || core::str::from_utf8(host)
            .ok()
            .and_then(|text| text.parse::<IpAddr>().ok())
            .is_some_and(|address| address.is_unspecified())
}

impl<'a> Conf<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            is_supplied: false,
            settings: [None; JUDGED.len()],
        }
    }

    /// Reads a file on top of the earlier ones.
    pub(crate) fn read(&mut self, file: usize, text: &'a [u8], report: &mut Report<'_>) {
        self.is_supplied = true;
        let mut section = Section::Nowhere;
        for (index, line) in text.split(|byte| *byte == b'\n').enumerate() {
            let place = Place::new(file, line_number(index));
            let line = trim(line);
            match line.first() {
                None | Some(b'#' | b';') => {}
                Some(b'[') => section = read_section(line, place, report),
                Some(_) => self.read_setting(section, line, place, report),
            }
        }
    }

    fn read_setting(
        &mut self,
        section: Section,
        line: &'a [u8],
        place: Place,
        report: &mut Report<'_>,
    ) {
        let medium = |kind: FindingKind| Finding::new(Severity::Medium, kind).at(place);
        let Some(sign) = line.iter().position(|byte| *byte == b'=') else {
            report(medium(FindingKind::ConfLine));
            return;
        };
        let name = trim(line.get(..sign).unwrap_or_default());
        let value = trim(line.get(sign.saturating_add(1)..).unwrap_or_default());
        if name.eq_ignore_ascii_case(b"include") {
            report(medium(FindingKind::Include));
            return;
        }
        let (section, names) = match section {
            Section::Nowhere => {
                report(medium(FindingKind::ConfOutside));
                return;
            }
            Section::Unknown | Section::Known(ENVIRONMENT, _) => return,
            Section::Known(section, names) => (section, names),
        };
        if !names
            .iter()
            .chain(&["debug"])
            .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
        {
            report(medium(FindingKind::ConfName));
            return;
        }
        let value = read_value(value, place, report);
        if value.is_some_and(<[u8]>::is_empty) {
            report(Finding::new(Severity::Low, FindingKind::ConfEmpty).at(place));
            return;
        }
        for ((judged_section, judged_name, item), slot) in JUDGED.iter().zip(&mut self.settings) {
            if *judged_section != section || !name.eq_ignore_ascii_case(judged_name.as_bytes()) {
                continue;
            }
            let value = check_value(*item, value, place, report);
            if let Some(earlier) = slot {
                if earlier.place.file == place.file && earlier.value != value {
                    report(medium(FindingKind::ConfRepeated(*item)).related_to(earlier.place));
                }
            }
            *slot = Some(Setting { value, place });
        }
    }

    fn setting(&self, item: Item) -> Option<Setting<'a>> {
        JUDGED
            .iter()
            .zip(&self.settings)
            .find(|((_, _, judged), _)| *judged == item)
            .and_then(|(_, setting)| *setting)
    }

    fn state(&self, item: Item) -> State {
        match self.setting(item).map(|setting| setting.value) {
            None => State::Unset,
            Some(Value::Unclear) => State::Unclear,
            Some(Value::Text(value)) => {
                if boolean(value) == Some(false) {
                    State::Off
                } else {
                    State::On
                }
            }
        }
    }

    pub(crate) const fn is_supplied(&self) -> bool {
        self.is_supplied
    }

    /// The directory that is put in front of all paths.
    pub(crate) fn rootdir(&self) -> Option<&'a [u8]> {
        match self.setting(Item::Rootdir)?.value {
            Value::Text(path) => Some(path),
            Value::Unclear => None,
        }
    }

    /// Whether a file with the key for signed handles is named.
    pub(crate) fn has_key(&self) -> bool {
        matches!(
            self.setting(Item::FhKeyFile),
            Some(Setting {
                value: Value::Text(_),
                ..
            })
        )
    }

    fn listens_everywhere(&self) -> bool {
        match self.setting(Item::Host).map(|setting| setting.value) {
            Some(Value::Text(hosts)) => hosts
                .split(|byte| *byte == b',')
                .any(|host| is_every_address(trim(host))),
            _ => true,
        }
    }

    /// Judges what is in force after all files.
    pub(crate) fn judge(&self, setup: &Setup<'_>, report: &mut Report<'_>) {
        if !self.is_supplied {
            report(Finding::new(Severity::Info, FindingKind::NoConf));
            return;
        }
        let mut judged = |severity: Severity, kind: FindingKind, item: Item| {
            let place = self.setting(item).map(|setting| setting.place);
            report(Finding {
                place,
                ..Finding::new(severity, kind)
            });
        };
        let is_on = |item: Item| matches!(self.state(item), State::On | State::Unclear);

        if is_on(Item::Vers2) {
            let severity = if setup.may_be_older(FIRST_WITHOUT_V2) {
                Severity::Medium
            } else {
                Severity::Info
            };
            judged(severity, FindingKind::Version2, Item::Vers2);
        }
        if self.state(Item::Vers3) != State::Off {
            judged(Severity::Low, FindingKind::Version3, Item::Vers3);
        }
        let has_minor = is_on(Item::Vers41) || is_on(Item::Vers42);
        let may_be_overruled = setup.version.map_or(true, |version| {
            (FIRST_NFSDCTL..FIRST_MINOR_WINS).contains(&version)
        });
        if self.state(Item::Vers4) == State::Off && (!has_minor || may_be_overruled) {
            judged(Severity::Low, FindingKind::Version4Off, Item::Vers4);
        }
        if is_on(Item::Udp) {
            judged(Severity::Low, FindingKind::Udp, Item::Udp);
        } else if self.state(Item::Udp) == State::Unset && setup.may_be_older(FIRST_WITHOUT_UDP) {
            let severity = if setup.version.is_some() {
                Severity::Low
            } else {
                Severity::Info
            };
            judged(severity, FindingKind::Udp, Item::Udp);
        }
        if is_on(Item::Rdma) {
            judged(Severity::Info, FindingKind::Rdma, Item::Rdma);
        }
        if self.listens_everywhere() {
            judged(Severity::Info, FindingKind::EveryAddress, Item::Host);
        }
        if self.rootdir().is_some() {
            // An old version shares the directories without it.
            let severity = if setup.version.is_some_and(|version| version < FIRST_ROOTDIR) {
                Severity::Medium
            } else {
                Severity::Info
            };
            judged(severity, FindingKind::Rootdir, Item::Rootdir);
        }
        if matches!(self.state(Item::AvoidDns), State::Off | State::Unclear) {
            judged(Severity::Low, FindingKind::GssdDns, Item::AvoidDns);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blanks() {
        assert_eq!(trim(b" \t a b \r"), b"a b");
        assert_eq!(trim(b"  "), b"");
        assert_eq!(trim(b""), b"");
    }

    #[test]
    fn booleans() {
        for word in ["true", "T", "Yes", "y", "ON", "1"] {
            assert_eq!(boolean(word.as_bytes()), Some(true), "{word}");
        }
        for word in ["false", "f", "NO", "n", "off", "0"] {
            assert_eq!(boolean(word.as_bytes()), Some(false), "{word}");
        }
        for word in ["", "2", "enable", "yess"] {
            assert_eq!(boolean(word.as_bytes()), None, "{word}");
        }
    }

    #[test]
    fn all_addresses_in_several_spellings() {
        for host in ["", "*", "0", "0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0", "[::]"] {
            assert!(is_every_address(host.as_bytes()), "{host}");
        }
        for host in ["10.0.0.1", "::1", "[fd00::1]", "nas", "00", "["] {
            assert!(!is_every_address(host.as_bytes()), "{host}");
        }
    }

    #[test]
    fn every_judged_setting_is_in_its_section() {
        for (section, name, _) in JUDGED {
            assert!(
                SECTIONS
                    .iter()
                    .any(|(known, names)| *known == section && names.contains(&name)),
                "{section} {name}"
            );
        }
    }

    #[test]
    fn a_later_file_wins() {
        let mut conf = Conf::new();
        conf.read(0, b"[exports]\nrootdir=/a\n[nfsd]\nfh-key-file=/k", &mut |_| {});
        assert_eq!(conf.rootdir(), Some(&b"/a"[..]));
        assert!(conf.has_key());
        conf.read(1, b"[Exports]\n RootDir = \"/b c\" \n", &mut |_| {});
        assert_eq!(conf.rootdir(), Some(&b"/b c"[..]));
        conf.read(2, b"[exports]\nrootdir=$DIR\n[nfsd]\nfh-key-file=", &mut |_| {});
        assert_eq!(conf.rootdir(), None);
        assert!(conf.has_key());
    }
}
