//! Puts all together: names, single entries, and what they mean as a whole.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::input::{Attribute, ConnectionProfile, Key, Password, Setup, Variable};
use crate::item::{Fact, Item, Kind};
use crate::name::{self, sounds_secret, Name};
use crate::rules::{is_given, Rules, Uses};
use crate::secret::{flaws, is_identity, Format};
use crate::side::{Entry, Level, Side, Version};
use crate::slots::{Slot, Slots};
use crate::value::{boolean, has_login, scheme, Scheme, Tunnel};

/// Most keys and most variables that are read.
const MAX_SETTINGS: usize = 4096;

/// Settings that every complete answer of OCPP 1.6 has.
const KEYS_TO_EXPECT: [Item; 5] = [
    Item::KnownOffline,
    Item::PreAuthorize,
    Item::RemoteStart,
    Item::StopOnInvalid,
    Item::MessageAttempts,
];

/// Settings that every complete report of OCPP 2.x has.
const VARIABLES_TO_EXPECT: [Item; 10] = [
    Item::CertificateEntries,
    Item::KnownOffline,
    Item::PreAuthorize,
    Item::RemoteStart,
    Item::StopOnInvalid,
    Item::StopOnUnplug,
    Item::FileTransfer,
    Item::MessageAttempts,
    Item::ProfilePriority,
    Item::TimeSource,
];

/// Switches that are compared between the versions.
const FLAGS_TO_COMPARE: [Item; 11] = [
    Item::ProfileDowngrade,
    Item::TlsWildcards,
    Item::RootCheck,
    Item::UnknownOffline,
    Item::KnownOffline,
    Item::PreAuthorize,
    Item::RemoteStart,
    Item::StopOnInvalid,
    Item::StopOnUnplug,
    Item::PlugAndCharge,
    Item::ContractOffline,
];

/// What remains of one list after it was judged.
struct Summary {
    side: Side,
    uses: Uses,
    /// The weakest security profile that may be used.
    profile: Option<(Level, Place)>,
}

/// Judges the keys of OCPP 1.6, the settings of OCPP 2.x, or both.
pub(crate) fn audit(
    keys: Option<&[Key<'_>]>,
    variables: Option<(&[Variable<'_>], &[ConnectionProfile<'_>])>,
    setup: &Setup<'_>,
    report: &mut Report<'_>,
) {
    let old = match keys {
        Some(keys) => audit_keys(keys, setup, report),
        None => None,
    };
    let new = match variables {
        Some((variables, profiles)) => audit_variables(variables, profiles, setup, report),
        None => None,
    };
    if let (Some(old), Some(new)) = (&old, &new) {
        compare(old, new, report);
    }
    if old.is_none() && new.is_none() {
        return;
    }
    let needs_certificate = [&old, &new]
        .into_iter()
        .flatten()
        .any(|summary| summary.uses.certificate);
    judge_facts(setup, needs_certificate, report);
}

fn audit_keys(
    keys: &[Key<'_>],
    setup: &Setup<'_>,
    report: &mut Report<'_>,
) -> Option<Summary> {
    let whole = Version::V1.whole();
    if keys.is_empty() {
        report(Finding::new(Severity::High, FindingKind::NoSettings, whole));
        return None;
    }
    if keys.len() > MAX_SETTINGS {
        report(Finding::new(
            Severity::High,
            FindingKind::TooManySettings,
            Place::Key(MAX_SETTINGS),
        ));
    }
    let keys = keys.get(..MAX_SETTINGS).unwrap_or(keys);
    judge_names_of_keys(keys, report);

    let entries = || {
        keys.iter()
            .enumerate()
            .filter_map(|(index, key)| Entry::from_key(index, key))
    };
    let side = Side::new(entries());
    let level = side.profile.map(|(level, _)| level);
    let mut uses = Uses::default();
    uses.add(level);
    let rules = Rules {
        version: Version::V1,
        side: &side,
        uses,
        setup,
    };
    for entry in entries() {
        rules.judge(&entry, report);
    }

    let scheme = setup.address.map(scheme);
    judge_profile(
        level,
        side.profile.map_or(whole, |(_, place)| place),
        scheme == Some(Scheme::Tls),
        setup.private_network,
        report,
    );
    judge_address(level, scheme, Place::Setup, report);
    judge_login(setup, report);
    expect(&side, whole, &KEYS_TO_EXPECT, Severity::Low, report);
    // Optional in OCPP 1.6.
    expect(&side, whole, &[Item::FileTransfer], Severity::Info, report);
    judge_organization(&rules, report);
    judge_password(&rules, setup.identity.into_iter(), report);
    let profile = side.profile;
    Some(Summary {
        side,
        uses,
        profile,
    })
}

fn audit_variables(
    variables: &[Variable<'_>],
    profiles: &[ConnectionProfile<'_>],
    setup: &Setup<'_>,
    report: &mut Report<'_>,
) -> Option<Summary> {
    let whole = Version::V2.whole();
    if variables.is_empty() && profiles.is_empty() {
        report(Finding::new(Severity::High, FindingKind::NoSettings, whole));
        return None;
    }
    if variables.len() > MAX_SETTINGS {
        report(Finding::new(
            Severity::High,
            FindingKind::TooManySettings,
            Place::Variable(MAX_SETTINGS),
        ));
    }
    let variables = variables.get(..MAX_SETTINGS).unwrap_or(variables);
    judge_names_of_variables(variables, report);

    let entries = || {
        variables
            .iter()
            .enumerate()
            .filter_map(|(index, variable)| Entry::from_variable(index, variable))
    };
    let side = Side::new(entries());
    let slots = Slots::new(profiles, entries(), &side.priority);
    if let Some(place) = slots.overflow {
        report(Finding::new(
            Severity::High,
            FindingKind::TooManyProfiles,
            place,
        ));
    }

    let mut uses = Uses::default();
    if side.profile.is_some() || slots.used().next().is_none() {
        uses.add(side.profile.map(|(level, _)| level));
    }
    for slot in slots.used() {
        uses.add(Some(slot.known_level()));
    }
    let rules = Rules {
        version: Version::V2,
        side: &side,
        uses,
        setup,
    };
    for entry in entries() {
        rules.judge(&entry, report);
    }

    judge_security_profile(&side, &slots, setup, report);
    judge_order(&side, &slots, report);
    expect(&side, whole, &VARIABLES_TO_EXPECT, Severity::Low, report);
    judge_organization(&rules, report);
    if rules.uses_cache() && side.first(Item::CacheLifeTime).is_none() {
        report(Finding::new(
            rules.money(Severity::Low),
            FindingKind::CacheLifetime,
            side.first(Item::Cache).unwrap_or(whole),
        ));
    }
    let identities = setup.identity.into_iter().chain(
        entries()
            .filter(|entry| matches!(entry.item, Item::Identity | Item::SlotIdentity))
            .filter_map(|entry| entry.value()),
    );
    judge_password(&rules, identities, report);
    for slot in slots.iter() {
        judge_slot(slot, setup, report);
    }
    judge_fallback(&slots, report);

    let weakest_slot = slots
        .used()
        .map(|slot| (slot.known_level(), slot.place))
        .min_by_key(|(level, _)| *level);
    let profile = [side.profile, weakest_slot]
        .into_iter()
        .flatten()
        .min_by_key(|(level, _)| *level);
    Some(Summary {
        side,
        uses,
        profile,
    })
}

/// The first place of something, and how often it occurs.
#[derive(Default)]
struct Counter {
    first: Option<Place>,
    count: u32,
}

impl Counter {
    fn add(&mut self, place: Place) {
        self.first.get_or_insert(place);
        self.count = self.count.saturating_add(1);
    }

    fn tell(&self, severity: Severity, kind: FindingKind, report: &mut Report<'_>) {
        if let Some(place) = self.first {
            report(Finding::new(severity, kind, place).counted(self.count));
        }
    }
}

/// Settings outside of the standard.
#[derive(Default)]
struct Vendor {
    all: Counter,
    on: Counter,
}

impl Vendor {
    fn add(&mut self, value: Option<&str>, place: Place) {
        self.all.add(place);
        let is_on = value.is_some_and(|value| {
            ["true", "on", "yes", "enabled"]
                .iter()
                .any(|word| word.eq_ignore_ascii_case(value.trim_ascii()))
        });
        if is_on {
            self.on.add(place);
        }
    }

    fn tell(&self, report: &mut Report<'_>) {
        self.all
            .tell(Severity::Info, FindingKind::VendorSettings, report);
        self.on.tell(Severity::Info, FindingKind::VendorOn, report);
    }
}

fn judge_names_of_keys(keys: &[Key<'_>], report: &mut Report<'_>) {
    let mut first = [None; Item::COUNT];
    let mut vendor = Vendor::default();
    for (index, key) in keys.iter().enumerate() {
        let place = Place::Key(index);
        let name = name::of_key(key.name);
        match name {
            Name::Judged(item) if key.known => {
                if let Some(first) = first.get_mut(item as usize) {
                    repeated(item, *first.get_or_insert(place), place, report);
                }
            }
            // The station does not know them.
            Name::Vendor if key.known => vendor.add(key.value, place),
            _ => {}
        }
        judge_name(name, key.name, key.value, place, report);
    }
    vendor.tell(report);
}

fn judge_names_of_variables(variables: &[Variable<'_>], report: &mut Report<'_>) {
    let mut first = [None; Item::COUNT];
    let mut vendor = Vendor::default();
    for (index, variable) in variables.iter().enumerate() {
        let place = Place::Variable(index);
        let name = name::of_variable(variable.component, variable.name);
        match name {
            Name::Judged(item) if variable.attribute != Attribute::Actual => {
                report(Finding::new(
                    Severity::Info,
                    FindingKind::NotActual(item),
                    place,
                ));
                if item.kind() == Kind::Secret && is_given(variable.value) {
                    report(Finding::new(
                        Severity::Medium,
                        FindingKind::SecretReadable(item),
                        place,
                    ));
                }
            }
            Name::Judged(item) => {
                if let Some(first) = first.get_mut(item as usize) {
                    let first = *first.get_or_insert(index);
                    let is_same = variables
                        .get(first)
                        .is_some_and(|other| has_same_address(variable, other));
                    if is_same {
                        repeated(item, Place::Variable(first), place, report);
                    }
                }
                if item == Item::Customization && variable.value.and_then(boolean) == Some(true) {
                    vendor.on.add(place);
                }
            }
            Name::Vendor => vendor.add(variable.value, place),
            _ => {}
        }
        judge_name(name, variable.name, variable.value, place, report);
    }
    vendor.tell(report);
}

/// Two entries are only repeated if they are about the same thing. The first entry is
/// compared with every later one, the later ones not with each other.
fn repeated(item: Item, first: Place, place: Place, report: &mut Report<'_>) {
    if first != place {
        report(
            Finding::new(Severity::Medium, FindingKind::Repeated(item), place).related_to(first),
        );
    }
}

fn has_same_address(a: &Variable<'_>, b: &Variable<'_>) -> bool {
    let is_same = |a: Option<&str>, b: Option<&str>| match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    };
    is_same(a.component_instance, b.component_instance)
        && is_same(a.instance, b.instance)
        && a.evse == b.evse
        && a.connector == b.connector
}

/// Names that are wrong, or that belong to a secret which this crate does not know.
fn judge_name(
    name: Name,
    text: &str,
    value: Option<&str>,
    place: Place,
    report: &mut Report<'_>,
) {
    let is_secret = match name {
        Name::Similar(item) => {
            report(Finding::new(
                Severity::Medium,
                FindingKind::NameSimilar(item),
                place,
            ));
            item.kind() == Kind::Secret || sounds_secret(text)
        }
        Name::Invalid => {
            report(Finding::new(
                Severity::Medium,
                FindingKind::NameInvalid,
                place,
            ));
            false
        }
        Name::Vendor | Name::NotJudged => sounds_secret(text),
        Name::Judged(_) => false,
    };
    // Shorter values are rather a length or a number of attempts.
    let is_text = value.is_some_and(|value| value.len() >= 4 && boolean(value).is_none());
    if is_secret && is_text && is_given(value) {
        report(Finding::new(
            Severity::Medium,
            FindingKind::VendorSecret,
            place,
        ));
    }
}

/// What somebody in the network can do with this security profile.
fn judge_profile(
    level: Option<Level>,
    place: Place,
    has_tls_address: bool,
    is_private: bool,
    report: &mut Report<'_>,
) {
    let high_unless = |is_lowered| {
        if is_lowered {
            Severity::Medium
        } else {
            Severity::High
        }
    };
    let (severity, kind) = match level {
        None => (high_unless(has_tls_address), FindingKind::ProfileMissing),
        Some(Level::Unclear) => (Severity::High, FindingKind::ProfileUnclear),
        Some(Level::None) => (high_unless(has_tls_address), FindingKind::ProfileNone),
        Some(Level::Basic) => (
            high_unless(has_tls_address || is_private),
            FindingKind::ProfileBasic,
        ),
        Some(Level::Tls | Level::Certificates) => return,
    };
    report(Finding::new(severity, kind, place));
}

/// Whether the address fits the security profile. A missing or unclear profile has a
/// finding of its own.
fn judge_address(
    level: Option<Level>,
    scheme: Option<Scheme>,
    place: Place,
    report: &mut Report<'_>,
) {
    let (severity, kind) = match (scheme, level) {
        (None, _) => (Severity::Info, FindingKind::AddressMissing),
        (Some(Scheme::Unclear), _) => (Severity::Medium, FindingKind::AddressUnclear),
        (Some(Scheme::Plain), Some(Level::Tls | Level::Certificates)) => {
            (Severity::High, FindingKind::AddressPlain)
        }
        (Some(Scheme::Tls), Some(Level::None | Level::Basic)) => {
            (Severity::Medium, FindingKind::AddressTls)
        }
        _ => return,
    };
    report(Finding::new(severity, kind, place));
}

fn judge_login(setup: &Setup<'_>, report: &mut Report<'_>) {
    if setup.address.is_some_and(has_login) {
        report(Finding::new(
            Severity::Medium,
            FindingKind::AddressLogin,
            Place::Setup,
        ));
    }
}

/// `SecurityCtrlr.SecurityProfile`, next to the connection profiles that may be used.
fn judge_security_profile(
    side: &Side,
    slots: &Slots,
    setup: &Setup<'_>,
    report: &mut Report<'_>,
) {
    let whole = Version::V2.whole();
    let scheme = if slots.is_empty() {
        setup.address.map(scheme)
    } else {
        None
    };
    let has_used_slot = slots.used().next().is_some();
    let level = side.profile.map(|(level, _)| level);
    let place = side.profile.map_or(whole, |(_, place)| place);
    let has_level = |slot: &Slot| Some(slot.known_level()) == level;
    let is_told_by_slot = slots.used().any(has_level);

    if level.is_none() && has_used_slot {
        expect(
            side,
            whole,
            &[Item::SecurityProfile],
            Severity::Low,
            report,
        );
    } else if !is_told_by_slot {
        judge_profile(
            level,
            place,
            scheme == Some(Scheme::Tls),
            setup.private_network,
            report,
        );
    }

    let active = side
        .active
        .and_then(|number| slots.iter().find(|slot| slot.number == Some(number)));
    let is_contradiction = match active {
        Some(slot) => !has_level(slot),
        None => has_used_slot && !is_told_by_slot,
    };
    if level.is_some() && is_contradiction {
        report(Finding::new(
            Severity::Medium,
            FindingKind::ProfileContradiction,
            place,
        ));
    }

    if slots.is_empty() {
        report(Finding::new(
            Severity::Low,
            FindingKind::NoConnectionProfiles,
            whole,
        ));
        if scheme.is_some() {
            judge_address(level, scheme, Place::Setup, report);
            judge_login(setup, report);
        }
    }
}

/// Slots that the order names and nobody supplied.
fn judge_order(side: &Side, slots: &Slots, report: &mut Report<'_>) {
    if slots.is_empty() {
        return;
    }
    let mut missing = Counter::default();
    if let Some(place) = side.first(Item::ProfilePriority) {
        for number in side.priority.names() {
            if !slots.has_number(*number) {
                missing.add(place);
            }
        }
    }
    missing.tell(Severity::Medium, FindingKind::SlotMissing, report);
}

fn judge_slot(slot: &Slot, setup: &Setup<'_>, report: &mut Report<'_>) {
    if !slot.is_used {
        report(Finding::new(
            Severity::Info,
            FindingKind::SlotSpare,
            slot.place,
        ));
        return;
    }
    let level = slot.level.map(|(level, _)| level);
    let scheme = slot.scheme.map(|(scheme, _)| scheme);
    judge_profile(
        level,
        slot.level.map_or(slot.place, |(_, place)| place),
        scheme == Some(Scheme::Tls),
        setup.private_network || slot.has_encrypted_vpn(),
        report,
    );
    judge_address(
        level,
        scheme,
        slot.scheme.map_or(slot.place, |(_, place)| place),
        report,
    );
    if let Some(place) = slot.login {
        report(Finding::new(
            Severity::Medium,
            FindingKind::AddressLogin,
            place,
        ));
    }
    let Some((tunnel, place)) = slot.tunnel else {
        return;
    };
    if slot.vpn_on == Some(false) {
        return;
    }
    match tunnel {
        Tunnel::Weak => {
            // With TLS inside, the VPN matters less.
            let severity = if slot.known_level() >= Level::Tls {
                Severity::Low
            } else {
                Severity::Medium
            };
            report(Finding::new(severity, FindingKind::VpnWeak, place));
        }
        Tunnel::Unclear => report(Finding::new(
            Severity::Medium,
            FindingKind::Value(Item::VpnType),
            place,
        )),
        Tunnel::Encrypted => {}
    }
}

/// Whoever blocks a strong connection gets the weaker one.
fn judge_fallback(slots: &Slots, report: &mut Report<'_>) {
    let levels = || slots.used().map(|slot| (slot.known_level(), slot.place));
    let weakest = levels().min_by_key(|(level, _)| *level);
    let strongest = levels().max_by_key(|(level, _)| *level);
    if let (Some((weak, place)), Some((strong, related))) = (weakest, strongest) {
        if weak < strong {
            let severity = if weak < Level::Tls && strong >= Level::Tls {
                Severity::High
            } else {
                Severity::Low
            };
            report(
                Finding::new(severity, FindingKind::FallbackWeaker, place).related_to(related),
            );
        }
    }
}

fn expect(
    side: &Side,
    whole: Place,
    items: &[Item],
    severity: Severity,
    report: &mut Report<'_>,
) {
    for item in items {
        if side.first(*item).is_none() {
            report(Finding::new(severity, FindingKind::Missing(*item), whole));
        }
    }
}

fn judge_organization(rules: &Rules<'_>, report: &mut Report<'_>) {
    if rules.uses.certificate && !rules.side.has_organization {
        report(Finding::new(
            Severity::Low,
            FindingKind::OrganizationMissing,
            rules
                .side
                .first(Item::Organization)
                .unwrap_or(rules.version.whole()),
        ));
    }
}

fn judge_password<'i>(
    rules: &Rules<'_>,
    mut identities: impl Iterator<Item = &'i str>,
    report: &mut Report<'_>,
) {
    if !rules.uses.password {
        return;
    }
    let place = rules
        .side
        .first(Item::Password)
        .unwrap_or(rules.version.whole());
    let (password, format) = match rules.version {
        Version::V1 => (rules.setup.authorization_key, Format::Digits),
        Version::V2 => (rules.setup.basic_auth_password, Format::Text),
    };
    let mut tell = |severity, kind| report(Finding::new(severity, kind, place));
    let password = match password {
        Password::Unstated => {
            tell(Severity::Info, FindingKind::Unstated(Fact::Password));
            return;
        }
        Password::Absent | Password::Stated("") => {
            tell(Severity::High, FindingKind::PasswordMissing);
            return;
        }
        Password::Stated(password) => password,
    };
    let flaws = flaws(password, format);
    if flaws.short {
        tell(Severity::High, FindingKind::PasswordShort);
    }
    if flaws.format {
        tell(Severity::Medium, FindingKind::PasswordFormat);
    }
    if flaws.simple {
        tell(Severity::High, FindingKind::PasswordSimple);
    }
    if identities.any(|identity| is_identity(password, format, identity)) {
        tell(Severity::High, FindingKind::PasswordIdentity);
    }
}

/// What no setting shows.
fn judge_facts(setup: &Setup<'_>, needs_certificate: bool, report: &mut Report<'_>) {
    let mut judge = |stated: Option<bool>, fact: Fact, severity: Severity, kind: FindingKind| {
        let (severity, kind) = match stated {
            None => (Severity::Info, FindingKind::Unstated(fact)),
            Some(false) => (severity, kind),
            Some(true) => return,
        };
        report(Finding::new(severity, kind, Place::Setup));
    };
    if needs_certificate {
        judge(
            setup.station_certificate,
            Fact::StationCertificate,
            Severity::Medium,
            FindingKind::NoCertificate,
        );
    }
    judge(
        setup.signed_firmware,
        Fact::SignedFirmware,
        Severity::High,
        FindingKind::FirmwareUnsigned,
    );
    judge(
        setup.security_events,
        Fact::SecurityEvents,
        Severity::Low,
        FindingKind::NoSecurityEvents,
    );
}

/// A station that speaks both versions is as weak as the weaker one.
fn compare(old: &Summary, new: &Summary, report: &mut Report<'_>) {
    let mut differ = |severity, item, place, related| {
        let kind = FindingKind::VersionsDiffer(item);
        report(Finding::new(severity, kind, place).related_to(related));
    };
    if let (Some((old, place)), Some((new, related))) = (old.profile, new.profile) {
        if old != new {
            differ(Severity::Medium, Item::SecurityProfile, place, related);
        }
    }
    for item in FLAGS_TO_COMPARE {
        let (Some(place), Some(related)) = (old.side.first(item), new.side.first(item)) else {
            continue;
        };
        if old.side.flag(item) != new.side.flag(item) {
            differ(Severity::Low, item, place, related);
        }
    }
    let item = Item::EnergyOnInvalid;
    if let (Some(place), Some(related)) = (old.side.first(item), new.side.first(item)) {
        if old.side.energy != new.side.energy {
            differ(Severity::Low, item, place, related);
        }
    }
}
