//! Judges one entry after the other.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::input::{Password, Setup};
use crate::item::{Item, Kind};
use crate::secret::same;
use crate::side::{Entry, Level, Priority, Side, Version};
use crate::value::members;

/// Energy up to this many watt hours lets a car drive away. A rule of thumb.
const MODEST_ENERGY: i32 = 10_000;

/// 30 days in seconds. A rule of thumb.
const LONG_LIFE: i32 = 30 * 24 * 60 * 60;

/// What the security profiles in use need.
#[derive(Clone, Copy, Default)]
pub(crate) struct Uses {
    pub(crate) tls: bool,
    pub(crate) password: bool,
    pub(crate) certificate: bool,
}

impl Uses {
    /// If the profile is missing or unclear, both TLS and a password are possible.
    pub(crate) fn add(&mut self, level: Option<Level>) {
        let level = level.unwrap_or(Level::Unclear);
        self.tls |= matches!(level, Level::Unclear | Level::Tls | Level::Certificates);
        self.password |= matches!(level, Level::Unclear | Level::Basic | Level::Tls);
        self.certificate |= level == Level::Certificates;
    }
}

/// Everything that a rule can depend on.
pub(crate) struct Rules<'r> {
    pub(crate) version: Version,
    pub(crate) side: &'r Side,
    pub(crate) uses: Uses,
    pub(crate) setup: &'r Setup<'r>,
}

impl Rules<'_> {
    pub(crate) fn judge(&self, entry: &Entry<'_>, report: &mut Report<'_>) {
        let (item, place) = (entry.item, entry.place);
        if item.kind() == Kind::Secret {
            self.judge_secret(entry, report);
            return;
        }
        if entry.is_too_long() {
            report(Finding::new(
                Severity::High,
                FindingKind::ValueTooLong(item),
                place,
            ));
        } else if !is_readable(entry) {
            report(Finding::new(
                Severity::Medium,
                FindingKind::Value(item),
                place,
            ));
        }
        let found = match item.kind() {
            Kind::Flag(weak) if entry.boolean().unwrap_or(weak) == weak => self.weak_flag(item),
            Kind::Number => self.number(entry),
            Kind::List => self.list(entry),
            Kind::Text if item == Item::MasterPass => entry
                .value()
                .filter(|group| !group.trim().is_empty())
                .map(|_| (Severity::Info, FindingKind::MasterPass)),
            Kind::Flag(_) | Kind::Text | Kind::Secret => None,
        };
        if let Some((severity, kind)) = found {
            report(Finding::new(severity, kind, place));
        }
    }

    /// Charging at the cost of others does not matter where charging is free.
    pub(crate) fn money(&self, severity: Severity) -> Severity {
        if self.setup.free_charging {
            Severity::Info
        } else {
            severity
        }
    }

    /// A switch has its weaker value.
    fn weak_flag(&self, item: Item) -> Option<(Severity, FindingKind)> {
        let found = match item {
            Item::ProfileDowngrade => (Severity::Low, FindingKind::DowngradeAllowed),
            Item::TlsWildcards if self.uses.tls => {
                (Severity::Medium, FindingKind::WildcardAccepted)
            }
            Item::TlsWildcards => (Severity::Info, FindingKind::WildcardAccepted),
            Item::RootCheck if self.uses.tls => (Severity::Info, FindingKind::RootCheckOff),
            Item::Authorization => (self.money(Severity::High), FindingKind::AuthorizationOff),
            Item::UnknownOffline => (self.money(Severity::Medium), FindingKind::UnknownOffline),
            Item::RemoteStart => (Severity::Info, FindingKind::RemoteStartUnchecked),
            Item::RemoteAuthorizationOff => (
                self.money(Severity::Low),
                FindingKind::OnlyLocalAuthorization,
            ),
            Item::StopOnUnplug => (
                self.money(Severity::Medium),
                FindingKind::TransactionAfterUnplug,
            ),
            Item::BeforeAccepted => (
                self.money(Severity::Low),
                FindingKind::ChargingBeforeAccepted,
            ),
            Item::ContractOffline => match self.side.flag(Item::PlugAndCharge) {
                Some(true) => (self.money(Severity::Low), FindingKind::ContractOffline),
                Some(false) => return None,
                None => (Severity::Info, FindingKind::ContractOffline),
            },
            Item::Monitoring => (Severity::Info, FindingKind::MonitoringOff),
            _ => return None,
        };
        Some(found)
    }

    fn number(&self, entry: &Entry<'_>) -> Option<(Severity, FindingKind)> {
        let number = entry.natural();
        match entry.item {
            Item::CertificateEntries if number == Some(0) && self.uses.tls => {
                Some((Severity::Medium, FindingKind::NoRoot))
            }
            Item::CacheLifeTime
                if self.uses_cache()
                    && !number.is_some_and(|seconds| (1..=LONG_LIFE).contains(&seconds)) =>
            {
                Some((self.money(Severity::Low), FindingKind::CacheLifetime))
            }
            Item::EnergyOnInvalid if number != Some(0) => {
                let severity = if self.side.flag(Item::StopOnInvalid) == Some(true) {
                    // The limit has no effect now.
                    Severity::Info
                } else if number.is_some_and(|energy| energy <= MODEST_ENERGY) {
                    self.money(Severity::Low)
                } else {
                    self.money(Severity::Medium)
                };
                Some((severity, FindingKind::EnergyOnInvalid))
            }
            Item::MessageAttempts if number == Some(0) => {
                Some((self.money(Severity::Low), FindingKind::NoRepeats))
            }
            Item::PingInterval if number == Some(0) => Some((Severity::Info, FindingKind::PingOff)),
            _ => None,
        }
    }

    /// Whether cards of the cache can start a transaction.
    pub(crate) fn uses_cache(&self) -> bool {
        let is_on = |item| self.side.flag(item) == Some(true);
        is_on(Item::Cache) && (is_on(Item::KnownOffline) || is_on(Item::PreAuthorize))
    }

    fn list(&self, entry: &Entry<'_>) -> Option<(Severity, FindingKind)> {
        let has = |names: &[&str]| {
            members(entry.value().unwrap_or_default())
                .any(|member| names.iter().any(|name| name.eq_ignore_ascii_case(member)))
        };
        match entry.item {
            Item::FileTransfer if has(&PLAIN_TRANSFER) || !is_readable(entry) => {
                let severity = if has(&SAFE_TRANSFER) {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                Some((severity, FindingKind::PlainTransfer))
            }
            Item::TimeSource if self.uses.tls && !has(&OTHER_CLOCKS) => {
                Some((Severity::Low, FindingKind::ClockOnlyCentral))
            }
            _ => None,
        }
    }

    fn judge_secret(&self, entry: &Entry<'_>, report: &mut Report<'_>) {
        let item = entry.item;
        let stated = match (item, self.version) {
            (Item::Password, Version::V1) => self.setup.authorization_key,
            (Item::Password | Item::SlotPassword, _) => self.setup.basic_auth_password,
            _ => Password::Unstated,
        };
        let is_real = match (stated, entry.raw) {
            (Password::Stated(password), Some(given)) => {
                same(password.as_bytes(), given.as_bytes())
            }
            _ => false,
        };
        if is_given(entry.raw) || entry.readable {
            let severity = if is_real && is_given(entry.raw) {
                Severity::High
            } else {
                Severity::Medium
            };
            report(Finding::new(
                severity,
                FindingKind::SecretReadable(item),
                entry.place,
            ));
        }
        if entry.fixed && matches!(item, Item::Password | Item::SlotPassword) {
            report(Finding::new(
                Severity::Low,
                FindingKind::PasswordFixed,
                entry.place,
            ));
        }
    }
}

const PLAIN_TRANSFER: [&str; 2] = ["FTP", "HTTP"];
const SAFE_TRANSFER: [&str; 3] = ["FTPS", "HTTPS", "SFTP"];
const CENTRAL_CLOCK: [&str; 1] = ["Heartbeat"];
const OTHER_CLOCKS: [&str; 5] = [
    "NTP",
    "GPS",
    "RealTimeClock",
    "MobileNetwork",
    "RadioTimeTransmitter",
];

/// Whether the value has the form that the setting needs. Security profiles have a finding
/// of their own.
fn is_readable(entry: &Entry<'_>) -> bool {
    match entry.item.kind() {
        Kind::Flag(_) => entry.boolean().is_some(),
        Kind::Number => {
            matches!(
                entry.item,
                Item::SecurityProfile | Item::SlotSecurityProfile
            ) || entry.natural().is_some_and(|number| {
                // Nothing says what a life time of 0 means.
                number > 0 || entry.item != Item::CacheLifeTime
            })
        }
        Kind::List => entry.value().is_some_and(|value| match entry.item {
            Item::FileTransfer => is_made_of(value, &PLAIN_TRANSFER, &SAFE_TRANSFER),
            Item::TimeSource => {
                members(value).next().is_some() && is_made_of(value, &CENTRAL_CLOCK, &OTHER_CLOCKS)
            }
            Item::ProfilePriority => {
                let mut priority = Priority::new();
                priority.add(Some(value));
                priority.is_clear()
            }
            _ => true,
        }),
        Kind::Text | Kind::Secret => true,
    }
}

/// Whether every member of a list has one of these names.
fn is_made_of(value: &str, some: &[&str], others: &[&str]) -> bool {
    members(value).all(|member| {
        some.iter()
            .chain(others)
            .any(|name| name.eq_ignore_ascii_case(member))
    })
}

/// Whether there is a value and not only a mask of stars.
pub(crate) fn is_given(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.bytes().any(|byte| byte != b'*' && byte != b' '))
}
