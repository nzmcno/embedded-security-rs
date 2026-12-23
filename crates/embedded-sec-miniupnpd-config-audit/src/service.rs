//! Judges the settings: protocols, for whom programs can open ports, interfaces,
//! addresses, leases, paths and what the router says about itself.

use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::lines::Line;
use crate::names::Name;
use crate::net::{self, Net};
use crate::setup::{Setup, Version};
use crate::text::{is_blank, number, Pieces};

/// A setting whose name the version knows.
#[derive(Clone, Copy)]
struct Setting<'a> {
    name: Name,
    value: &'a [u8],
    line: u32,
}

impl Setting<'_> {
    fn finding(self, severity: Severity, kind: FindingKind) -> Finding {
        Finding::new(severity, kind)
            .at(Some(self.line))
            .setting(self.name.text())
    }
}

/// Finds settings by reading the text again each time, so nothing has to be stored.
#[derive(Clone, Copy)]
struct Settings<'a> {
    text: &'a [u8],
    version: Option<Version>,
}

impl<'a> Settings<'a> {
    /// All lines with this name. None if the version does not know it.
    fn all(self, name: Name) -> impl Iterator<Item = Setting<'a>> + 'a {
        let text = if name.exists_in(self.version) {
            self.text
        } else {
            &[]
        };
        Pieces::new(text).filter_map(move |piece| match Line::of(piece.text) {
            Line::Setting { name: found, value } if found == name.text().as_bytes() => {
                Some(Setting {
                    name,
                    value,
                    line: piece.line,
                })
            }
            _ => None,
        })
    }

    /// The last line with this name. It counts for most settings.
    fn last(self, name: Name) -> Option<Setting<'a>> {
        self.all(name).last()
    }

    /// The first line with this name and value. One is enough for most switches.
    fn with(self, name: Name, value: &[u8]) -> Option<Setting<'a>> {
        self.all(name).find(|setting| setting.value == value)
    }
}

/// Reports on all settings. Returns whether programs can open ports only for their
/// own device. `false` if this is not sure.
pub(crate) fn check(text: &[u8], setup: &Setup<'_>, report: &mut dyn Report) -> bool {
    let settings = Settings {
        text,
        version: setup.version(),
    };
    repeated(settings, report);

    let upnp_off = settings
        .all(Name::EnableUpnp)
        .find(|setting| setting.value != b"yes");
    let has_upnp = upnp_off.is_none();
    let has_pmp = settings
        .all(Name::EnableNatpmp)
        .chain(settings.all(Name::EnablePcpPmp))
        .any(|setting| setting.value == b"yes" || number(setting.value).value != 0);
    match upnp_off {
        Some(setting) if !has_pmp => {
            report.add(setting.finding(Severity::Info, FindingKind::NothingEnabled));
        }
        None if has_pmp => {
            report.add(Finding::new(Severity::Info, FindingKind::ProtocolsBoth));
        }
        _ => {}
    }
    old_versions(setup, has_upnp, has_pmp, report);
    let is_own_upnp = !has_upnp || secure_mode(settings, report);
    let is_own_pmp = third_party(settings, has_pmp, report);

    let can_be_ignored = setup.may_be_before(2, 2, 0);
    let has_ipv6 = can_be_ignored || settings.with(Name::Ipv6Disable, b"yes").is_none();
    if has_ipv6 && (has_upnp || has_pmp) {
        report.add(Finding::new(Severity::Info, FindingKind::Ipv6NoRules));
    }

    interfaces(settings, setup, report);
    outer_address(settings, report);
    lifetimes(settings, setup, report);
    if has_upnp {
        cleaning(settings, report);
    }
    paths(settings, report);
    identity(settings, has_upnp, report);

    is_own_upnp && is_own_pmp
}

/// Two values for one name. Two lines with the same value are harmless.
fn repeated(settings: Settings<'_>, report: &mut dyn Report) {
    for name in Name::ALL {
        // These add up.
        if matches!(name, Name::ListeningIp | Name::Ipv6ListeningIp) {
            continue;
        }
        let mut lines = settings.all(*name);
        let Some(first) = lines.next() else {
            continue;
        };
        if let Some(other) = lines.find(|setting| setting.value != first.value) {
            let finding = other.finding(Severity::Low, FindingKind::ValueRepeated);
            report.add(finding.related(Some(first.line)));
        }
    }
}

fn old_versions(setup: &Setup<'_>, has_upnp: bool, has_pmp: bool, report: &mut dyn Report) {
    if setup.version().is_none() {
        report.add(Finding::new(Severity::Info, FindingKind::VersionUnknown));
        return;
    }
    // The change log of 2.3.11 names a heap overflow in the UPnP code for IPv6.
    if has_upnp && setup.may_be_before(2, 3, 11) {
        let severity = if setup.may_be_before(2, 0, 0) {
            Severity::High
        } else {
            Severity::Medium
        };
        report.add(Finding::new(severity, FindingKind::VersionUpnp));
    }
    if has_pmp && setup.may_be_before(2, 2, 0) {
        report.add(Finding::new(Severity::Medium, FindingKind::VersionPcp));
    }
}

/// Whether `secure_mode` is surely on.
fn secure_mode(settings: Settings<'_>, report: &mut dyn Report) -> bool {
    let yes = settings.with(Name::SecureMode, b"yes");
    let no = settings.with(Name::SecureMode, b"no");
    let is_on = match settings.version {
        // On, unless a line switches it off. No later line brings it back.
        Some(version) if version >= Version::new(2, 3, 4) => no.is_none(),
        // Off, unless a line switches it on.
        Some(_) => yes.is_some(),
        None => yes.is_some() && no.is_none(),
    };
    if !is_on {
        let finding = Finding::new(Severity::High, FindingKind::SecureModeOff)
            .setting(Name::SecureMode.text())
            .at(no.map(|setting| setting.line));
        report.add(finding);
    }
    is_on
}

/// Whether PCP is surely limited to the own device.
fn third_party(settings: Settings<'_>, has_pmp: bool, report: &mut dyn Report) -> bool {
    let Some(setting) = settings.with(Name::PcpAllowThirdparty, b"yes") else {
        return true;
    };
    let severity = if has_pmp {
        Severity::High
    } else {
        Severity::Low
    };
    report.add(setting.finding(severity, FindingKind::ThirdParty));
    !has_pmp
}

/// The parts of a value between blanks.
fn words(value: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    value
        .split(|byte| is_blank(*byte))
        .filter(|word| !word.is_empty())
}

/// The part before a byte, or everything.
fn before(text: &[u8], end: u8) -> &[u8] {
    match text.iter().position(|byte| *byte == end) {
        Some(at) => text.get(..at).unwrap_or(text),
        None => text,
    }
}

/// The interface without the mask and without the number of an alias.
fn device(word: &[u8]) -> &[u8] {
    before(before(word, b'/'), b':')
}

fn interfaces(settings: Settings<'_>, setup: &Setup<'_>, report: &mut dyn Report) {
    let is_set = |setting: &Setting<'_>| !setting.value.is_empty();
    for name in [Name::ExtIfname, Name::ListeningIp] {
        if !settings.all(name).any(|setting| is_set(&setting)) {
            let finding = Finding::new(Severity::Info, FindingKind::InterfaceMissing);
            report.add(finding.setting(name.text()));
        }
    }
    let outer = [
        settings.last(Name::ExtIfname).filter(is_set),
        settings.last(Name::ExtIfname6).filter(is_set),
    ];
    let mut several = Tally::NONE;
    for listening in settings.all(Name::ListeningIp) {
        several.add(listening.line);
        let same = outer.iter().flatten().find(|outer| {
            words(listening.value).any(|word| device(word) == device(outer.value))
        });
        if let Some(outer) = same {
            let finding = listening.finding(Severity::High, FindingKind::SameInterface);
            report.add(finding.related(Some(outer.line)));
        }
        if let Some((severity, kind)) = listening_problem(listening.value, setup) {
            report.add(listening.finding(severity, kind));
        }
        if net::short_address(place(listening.value).0).is_some() {
            report.add(listening.finding(Severity::Low, FindingKind::ListenAddress));
        }
    }
    if settings.all(Name::ListeningIp).nth(1).is_some() {
        several.report(Severity::Low, FindingKind::ListenSeveral, report);
    }
}

/// The start of `listening_ip`: a name or an address, and everything behind a `/`.
fn place(value: &[u8]) -> (&[u8], Option<&[u8]>) {
    let is_of_place = |byte: &&u8| **byte != b'/' && !is_blank(**byte);
    let size = value.iter().take_while(is_of_place).count();
    // Not more than the value has.
    let (place, rest) = value.split_at(size);
    (place, rest.strip_prefix(b"/"))
}

/// The program takes everything that begins with a digit for an address.
fn is_address(text: &[u8]) -> bool {
    text.first().is_some_and(u8::is_ascii_digit)
}

fn listening_problem(value: &[u8], setup: &Setup<'_>) -> Option<(Severity, FindingKind)> {
    const INVALID: Option<(Severity, FindingKind)> =
        Some((Severity::Medium, FindingKind::ListenInvalid));

    let (place, mask) = place(value);
    let mask = match mask {
        Some(text) => match net::loose_mask(text) {
            Some(mask) => Some(mask),
            None => return INVALID,
        },
        None => None,
    };
    // With an empty mask, everybody counts as a device at home.
    if mask == Some(0) {
        return Some((Severity::High, FindingKind::ListenWide));
    }
    if !is_address(place) {
        // The program keeps 15 characters. No private range is larger than /8.
        return if place.is_empty() || place.len() > 15 {
            INVALID
        } else if mask.is_some_and(|mask| mask.count_ones() < 8) {
            Some((Severity::Medium, FindingKind::ListenWide))
        } else {
            None
        };
    }
    let Some(address) = net::short_address(place) else {
        return INVALID;
    };
    if !Net::new(address.value, u32::MAX).is_reserved() {
        // Refused since 2.2.2.
        let severity = if setup.may_be_before(2, 2, 2) {
            Severity::High
        } else {
            Severity::Medium
        };
        return Some((severity, FindingKind::ListenPublic));
    }
    let net = Net::new(address.value, mask.unwrap_or(0xFFFF_FF00));
    (!net.is_reserved()).then_some((Severity::Medium, FindingKind::ListenWide))
}

fn outer_address(settings: Settings<'_>, report: &mut dyn Report) {
    let private = settings.with(Name::ExtAllowPrivateIpv4, b"yes");
    if let Some(setting) = private {
        report.add(setting.finding(Severity::Info, FindingKind::PrivateOuter));
    }
    let ext_ip = settings.last(Name::ExtIp);
    if let Some(setting) = ext_ip {
        // Leading zeros are wrong here.
        let address = net::address(setting.value).filter(|address| !address.has_leading_zero);
        let kind = match address {
            None => Some(FindingKind::ExtIpInvalid),
            Some(address) => {
                let is_reserved = Net::new(address.value, u32::MAX).is_reserved();
                (is_reserved && private.is_none()).then_some(FindingKind::ExtIpPrivate)
            }
        };
        if let Some(kind) = kind {
            report.add(setting.finding(Severity::Medium, kind));
        }
    }

    let stun = settings
        .all(Name::ExtPerformStun)
        .find(|setting| setting.value == b"yes" || setting.value == b"allow-filtered");
    let Some(stun) = stun else {
        return;
    };
    report.add(stun.finding(Severity::Info, FindingKind::Stun));
    let host = settings.last(Name::ExtStunHost);
    if !host.is_some_and(|host| !host.value.is_empty()) {
        report.add(stun.finding(Severity::Medium, FindingKind::StunHostMissing));
    }
    if let Some(ext_ip) = ext_ip {
        let finding = stun.finding(Severity::Medium, FindingKind::ExtIpStun);
        report.add(finding.related(Some(ext_ip.line)));
    }
}

fn lifetimes(settings: Settings<'_>, setup: &Setup<'_>, report: &mut dyn Report) {
    let min = settings.last(Name::MinLifetime);
    let max = settings.last(Name::MaxLifetime);
    let value = |setting: Option<Setting<'_>>, default: i64| match setting {
        // The program has no sign here, so a negative number becomes a huge one.
        Some(setting) => match number(setting.value).value {
            ..=-1 => i64::MAX,
            value => value,
        },
        None => default,
    };
    let shortest = value(min, 120);
    let longest = value(max, 86400).min(86400);
    // Up to 2.3.4, 120 was the highest value, since then it is the lowest.
    let is_old = setup.may_be_before(2, 3, 5);
    let is_new = setup.version().is_none() || !is_old;
    let is_wrong =
        (is_old && shortest.min(120) >= longest) || (is_new && shortest.max(120) >= longest);
    if !is_wrong {
        return;
    }
    // The defaults are in order, so there is at least one line.
    if let Some(setting) = min.or(max) {
        let other = max.map(|max| max.line).filter(|line| *line != setting.line);
        let finding = setting.finding(Severity::Medium, FindingKind::LifetimeOrder);
        report.add(finding.related(other));
    }
}

fn cleaning(settings: Settings<'_>, report: &mut dyn Report) {
    let setting = settings.last(Name::CleanRulesetInterval);
    if !setting.is_some_and(|setting| number(setting.value).value > 0) {
        let finding = Finding::new(Severity::Low, FindingKind::CleanOff)
            .setting(Name::CleanRulesetInterval.text())
            .at(setting.map(|setting| setting.line));
        report.add(finding);
    }
}

fn paths(settings: Settings<'_>, report: &mut dyn Report) {
    for name in [Name::LeaseFile, Name::LeaseFile6, Name::MinissdpdSocket] {
        let Some(setting) = settings.last(name) else {
            continue;
        };
        if setting.value.is_empty() {
            continue;
        }
        if !setting.value.starts_with(b"/") {
            report.add(setting.finding(Severity::Low, FindingKind::PathRelative));
        } else if let Some(severity) = temporary(setting.value) {
            report.add(setting.finding(severity, FindingKind::PathTemporary));
        }
    }
}

/// Medium directly in a directory for everybody, Low below it.
fn temporary(path: &[u8]) -> Option<Severity> {
    let mut start: [&[u8]; 2] = [&[], &[]];
    let mut depth = 0_usize;
    for part in path.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => depth = depth.saturating_sub(1),
            _ => {
                if let Some(slot) = start.get_mut(depth) {
                    *slot = part;
                }
                depth = depth.saturating_add(1);
            }
        }
    }
    let [first, second] = start;
    let directory = if first == b"tmp" {
        1
    } else if (first == b"var" && second == b"tmp") || (first == b"dev" && second == b"shm") {
        2
    } else {
        return None;
    };
    if depth < directory {
        // The path leads back, for example /var/tmp/..
        None
    } else if depth <= directory + 1 {
        Some(Severity::Medium)
    } else {
        Some(Severity::Low)
    }
}

/// What the router tells every device at home about itself.
fn identity(settings: Settings<'_>, has_upnp: bool, report: &mut dyn Report) {
    for name in [Name::PresentationUrl, Name::ManufacturerUrl, Name::ModelUrl] {
        if let Some(setting) = settings.all(name).find(|setting| has_login(setting.value)) {
            report.add(setting.finding(Severity::Medium, FindingKind::UrlCredentials));
        }
    }
    if !has_upnp {
        return;
    }
    match settings.last(Name::Uuid) {
        None => {
            let finding = Finding::new(Severity::Low, FindingKind::UuidExample);
            report.add(finding.setting(Name::Uuid.text()));
        }
        Some(setting) if !is_uuid(setting.value) => {
            report.add(setting.finding(Severity::Low, FindingKind::UuidForm));
        }
        Some(setting) if setting.value.iter().all(|byte| matches!(byte, b'0' | b'-')) => {
            report.add(setting.finding(Severity::Low, FindingKind::UuidExample));
        }
        Some(_) => {}
    }
    let mut details = Tally::NONE;
    for name in [
        Name::Serial,
        Name::ModelNumber,
        Name::FriendlyName,
        Name::ManufacturerName,
        Name::ManufacturerUrl,
        Name::ModelName,
        Name::ModelDescription,
        Name::ModelUrl,
        Name::PresentationUrl,
    ] {
        if let Some(setting) = settings.last(name) {
            if !setting.value.is_empty() {
                details.add(setting.line);
            }
        }
    }
    details.report(Severity::Info, FindingKind::DeviceData, report);
}

/// 32 hexadecimal digits in groups of 8, 4, 4, 4 and 12.
fn is_uuid(value: &[u8]) -> bool {
    value.len() == 36
        && value.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Whether an address has a name or a password before the host.
fn has_login(url: &[u8]) -> bool {
    let start = url.windows(3).position(|window| window == b"://");
    let rest = start.and_then(|at| url.get(at + 3..)).unwrap_or(url);
    rest.iter()
        .take_while(|byte| !matches!(byte, b'/' | b'?' | b'#'))
        .any(|byte| *byte == b'@')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_by_name() {
        let settings = Settings {
            text: b"port=1\n#port=2\nport = 3\nPort=4\nlog_level=info\n",
            version: Some(Version::new(2, 3, 12)),
        };
        assert_eq!(settings.all(Name::Port).count(), 2);
        assert!(settings.last(Name::Port).is_some_and(|port| port.value == b"3" && port.line == 3));
        assert!(settings.with(Name::Port, b"1").is_some());
        assert!(settings.with(Name::Port, b"2").is_none());
        // The version does not know this one.
        assert!(settings.last(Name::LogLevel).is_none());
    }

    #[test]
    fn listening() {
        let setup = Setup::unknown().with_version(Version::new(2, 3, 14));
        let problem = |value: &str| listening_problem(value.as_bytes(), &setup);
        for value in [
            "br-lan",
            "br-lan eth1 eth2",
            "br-lan/24",
            "br-lan/24x",
            "10.1",
            "192.168.1.1",
            "10.0.0.1/8",
            "127.0.0.1",
        ] {
            assert_eq!(problem(value), None, "{value}");
        }
        let invalid = Some((Severity::Medium, FindingKind::ListenInvalid));
        for value in [
            "",
            "192.168.1.1/33",
            "br-lan/-1",
            "192.168.1.256",
            "3g-wan",
            "interface-for-lan",
        ] {
            assert_eq!(problem(value), invalid, "{value}");
        }
        for (value, severity) in [
            ("192.168.1.1/0", Severity::High),
            ("br-lan/0.0.0.0", Severity::High),
            // Without a number, the mask is empty.
            ("192.168.1.1/", Severity::High),
            ("br-lan/ eth1", Severity::High),
            ("br-lan/x", Severity::High),
            ("192.168.1.1/8", Severity::Medium),
            ("br-lan/7", Severity::Medium),
        ] {
            assert_eq!(problem(value), Some((severity, FindingKind::ListenWide)), "{value}");
        }
        let public = Some((Severity::Medium, FindingKind::ListenPublic));
        assert_eq!(problem("1.2.3.4/24"), public);
        let unknown = listening_problem(b"1.2.3.4", &Setup::unknown());
        assert_eq!(unknown, Some((Severity::High, FindingKind::ListenPublic)));
    }

    #[test]
    fn devices() {
        assert_eq!(device(b"eth0:1/24"), b"eth0");
        assert_eq!(device(b"eth0.2"), b"eth0.2");
        assert!(is_address(b"1.2.3.999") && is_address(b"3g") && !is_address(b"eth0.1.2.3"));
        assert_eq!(place(b"eth0/24 eth1"), (&b"eth0"[..], Some(&b"24 eth1"[..])));
        assert_eq!(place(b"eth0 eth1/24"), (&b"eth0"[..], None));
    }

    #[test]
    fn temporary_paths() {
        for path in ["/tmp/a", "//tmp/./a", "/var/lib/../tmp/a", "/dev/shm/a", "/tmp"] {
            assert_eq!(temporary(path.as_bytes()), Some(Severity::Medium), "{path}");
        }
        assert_eq!(temporary(b"/tmp/service/a"), Some(Severity::Low));
        assert_eq!(temporary(b"/var/tmp/service/a"), Some(Severity::Low));
        for path in ["/var/lib/a", "/tmp/../var/lib/a", "/var/run/tmp", "/tmpfile", "/"] {
            assert_eq!(temporary(path.as_bytes()), None, "{path}");
        }
    }

    #[test]
    fn uuids_and_urls() {
        assert!(is_uuid(b"0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5b"));
        assert!(!is_uuid(b"0f3a5c1e-7b2d-4e6f-8a9b-0c1d2e3f4a5"));
        assert!(!is_uuid(b"0f3a5c1e77b2d-4e6f-8a9b-0c1d2e3f4a5b"));
        assert!(has_login(b"http://a:b@router/") && has_login(b"https://a@router"));
        assert!(!has_login(b"http://router/?mail=a@b") && !has_login(b""));
    }
}
