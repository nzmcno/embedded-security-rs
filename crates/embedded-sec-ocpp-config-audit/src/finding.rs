//! Results of an audit.

use core::fmt;

use crate::item::{Fact, Item};

/// Receives the findings of an audit.
pub(crate) type Report<'r> = dyn FnMut(Finding) + 'r;

/// How serious a finding is, from least to most. The judgement is this crate's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or a limit of this audit.
    Info,
    /// A little weaker than necessary, or a detail to check.
    Low,
    /// Clearly weaker than necessary, a way to charge at the cost of others, or not clear.
    Medium,
    /// Somebody in the network can act as the central system or the station, somebody can
    /// replace the firmware, everybody charges without a card, or a part of the input was
    /// not evaluated.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found. No variant carries text or a value from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// No setting was supplied. Nothing was evaluated.
    NoSettings,
    /// More settings than this crate reads. The rest was not evaluated.
    TooManySettings,
    /// More connection profiles than this crate reads. The rest was not evaluated.
    TooManyProfiles,
    /// The value is longer than OCPP allows and was not evaluated.
    ValueTooLong(Item),
    /// The name is empty, too long or has characters that names do not have.
    NameInvalid,
    /// The name is nearly the one of a setting that this crate judges.
    NameSimilar(Item),
    /// The same setting twice.
    Repeated(Item),
    /// Only `Actual` values are judged.
    NotActual(Item),
    /// The value is missing or cannot be read.
    Value(Item),
    /// The setting was not supplied.
    Missing(Item),
    /// The caller did not state something that no setting shows.
    Unstated(Fact),
    /// Settings that are not in the standard.
    VendorSettings,
    /// Some of them switch something on.
    VendorOn,
    /// A setting outside of the standard seems to give out a secret.
    VendorSecret,

    /// No security profile was supplied.
    ProfileMissing,
    /// The security profile cannot be read, or is none that this crate knows.
    ProfileUnclear,
    /// Security profile 0.
    ProfileNone,
    /// Security profile 1.
    ProfileBasic,
    /// The setting and the connection profiles disagree.
    ProfileContradiction,
    /// A lower security profile can be set.
    DowngradeAllowed,
    /// One of the connection profiles in use is weaker than another one.
    FallbackWeaker,
    /// No connection profile was supplied.
    NoConnectionProfiles,
    /// The order names a connection profile that was not supplied.
    SlotMissing,
    /// The order does not name this connection profile.
    SlotSpare,
    /// The address of the central system was not supplied.
    AddressMissing,
    /// The address begins neither with `ws://` nor with `wss://`.
    AddressUnclear,
    /// `ws://` with a security profile that needs TLS.
    AddressPlain,
    /// `wss://` with a security profile that has no TLS.
    AddressTls,
    /// The address contains a user name or a password.
    AddressLogin,
    /// A VPN that does not protect.
    VpnWeak,

    /// The station has no password, but its security profile needs one.
    PasswordMissing,
    /// The password is shorter than OCPP allows.
    PasswordShort,
    /// The password is too long or has characters that are not allowed.
    PasswordFormat,
    /// The password follows a simple pattern.
    PasswordSimple,
    /// The password is the identity of the station, or little more.
    PasswordIdentity,
    /// The station gives out a secret, or says that it can be read.
    SecretReadable(Item),
    /// The password cannot be changed through OCPP.
    PasswordFixed,

    /// Security profile 3 without a certificate of the station.
    NoCertificate,
    /// TLS, but no certificate is installed.
    NoRoot,
    /// No name of the organisation for new certificates.
    OrganizationMissing,
    /// Certificates with wildcards are accepted.
    WildcardAccepted,
    /// No additional check of new root certificates.
    RootCheckOff,
    /// The clock depends on the connection that needs it.
    ClockOnlyCentral,

    /// Charging without authorisation.
    AuthorizationOff,
    /// Unknown cards may charge while the station is offline.
    UnknownOffline,
    /// Cards stay in the cache for a long time or without a limit.
    CacheLifetime,
    /// A refused card still gets energy.
    EnergyOnInvalid,
    /// The transaction continues when the cable is pulled out of the car.
    TransactionAfterUnplug,
    /// Remote starts are not checked again.
    RemoteStartUnchecked,
    /// The central system is not asked about cards.
    OnlyLocalAuthorization,
    /// Charging before the central system has accepted the station.
    ChargingBeforeAccepted,
    /// A group of cards can stop every transaction.
    MasterPass,
    /// Contract certificates are accepted offline.
    ContractOffline,

    /// Files can be transferred without protection.
    PlainTransfer,
    /// New firmware is installed without a check of its signature.
    FirmwareUnsigned,
    /// The station reports no security events.
    NoSecurityEvents,
    /// Monitoring is off.
    MonitoringOff,
    /// Messages about transactions are not repeated.
    NoRepeats,
    /// The station does not test the connection.
    PingOff,
    /// The settings of OCPP 1.6 and 2.x differ.
    VersionsDiffer(Item),
}

impl FindingKind {
    /// Code and message.
    const fn texts(self) -> (&'static str, &'static str) {
        match self {
            Self::NoSettings => (
                "OCPP-NO-SETTINGS",
                "no setting was supplied, nothing was evaluated",
            ),
            Self::TooManySettings => (
                "OCPP-TOO-MANY-SETTINGS",
                "too many settings, this one and the rest were not evaluated",
            ),
            Self::TooManyProfiles => (
                "OCPP-TOO-MANY-PROFILES",
                "too many connection profiles, this one and others were not evaluated",
            ),
            Self::ValueTooLong(_) => (
                "OCPP-VALUE-TOO-LONG",
                "the value is longer than OCPP allows and was not evaluated",
            ),
            Self::NameInvalid => ("OCPP-NAME-INVALID", "not a valid name, not judged"),
            Self::NameSimilar(_) => (
                "OCPP-NAME-SIMILAR",
                "the name is nearly this one, but another; not judged",
            ),
            Self::Repeated(_) => (
                "OCPP-REPEATED",
                "the same setting was supplied before; both were judged",
            ),
            Self::NotActual(_) => (
                "OCPP-NOT-ACTUAL",
                "a target or a limit, not the value in use; not judged",
            ),
            Self::Value(_) => (
                "OCPP-VALUE",
                "the value is missing or cannot be read, judged as the weaker one",
            ),
            Self::Missing(_) => ("OCPP-MISSING", "was not supplied and not judged"),
            Self::Unstated(_) => (
                "OCPP-UNSTATED",
                "no setting shows this and the caller did not state it; not judged",
            ),
            Self::VendorSettings => (
                "OCPP-VENDOR",
                "settings outside of the standard, not judged",
            ),
            Self::VendorOn => (
                "OCPP-VENDOR-ON",
                "settings outside of the standard that switch something on",
            ),
            Self::VendorSecret => (
                "OCPP-VENDOR-SECRET",
                "by its name a secret, and the station gives out a value",
            ),
            Self::ProfileMissing => (
                "OCPP-PROFILE-MISSING",
                "no security profile: in OCPP 1.6 this means no protection, in 2.x it has to be there",
            ),
            Self::ProfileUnclear => (
                "OCPP-PROFILE-UNCLEAR",
                "the security profile cannot be read or is not known, judged like no protection",
            ),
            Self::ProfileNone => (
                "OCPP-PROFILE-0",
                "security profile 0: neither side proves itself, nothing is encrypted",
            ),
            Self::ProfileBasic => (
                "OCPP-PROFILE-1",
                "security profile 1: the password is sent in the clear, and the central system does not prove itself",
            ),
            Self::ProfileContradiction => (
                "OCPP-PROFILE-CONTRADICTION",
                "the security profile is another one than in the connection profiles in use",
            ),
            Self::DowngradeAllowed => (
                "OCPP-DOWNGRADE",
                "the central system may go back from security profile 3 to 2",
            ),
            Self::FallbackWeaker => (
                "OCPP-FALLBACK",
                "weaker than another connection profile in use; who blocks the better one gets this one",
            ),
            Self::NoConnectionProfiles => (
                "OCPP-NO-CONNECTION-PROFILES",
                "no connection profile was supplied; addresses and fallbacks were not judged",
            ),
            Self::SlotMissing => (
                "OCPP-SLOT-MISSING",
                "the order names connection profiles that were not supplied and not judged",
            ),
            Self::SlotSpare => (
                "OCPP-SLOT-SPARE",
                "the order does not name this connection profile, it was not judged",
            ),
            Self::AddressMissing => (
                "OCPP-ADDRESS-MISSING",
                "the address of the central system was not supplied and not judged",
            ),
            Self::AddressUnclear => (
                "OCPP-ADDRESS-UNCLEAR",
                "the address of the central system begins neither with ws:// nor with wss://",
            ),
            Self::AddressPlain => (
                "OCPP-ADDRESS-PLAIN",
                "the address has no TLS, but the security profile needs it",
            ),
            Self::AddressTls => (
                "OCPP-ADDRESS-TLS",
                "the address has TLS, but the security profile does not ask for a check of the certificate",
            ),
            Self::AddressLogin => (
                "OCPP-ADDRESS-LOGIN",
                "the address contains a login, which reports and logs then show",
            ),
            Self::VpnWeak => (
                "OCPP-VPN-WEAK",
                "PPTP is broken and L2TP alone does not encrypt, the VPN was not counted as protection",
            ),
            Self::PasswordMissing => (
                "OCPP-PASSWORD-MISSING",
                "the station has no password, but its security profile needs one",
            ),
            Self::PasswordShort => (
                "OCPP-PASSWORD-SHORT",
                "the password is shorter than 16 bytes, which are 32 hexadecimal digits in OCPP 1.6",
            ),
            Self::PasswordFormat => (
                "OCPP-PASSWORD-FORMAT",
                "the password is too long or has characters that this version does not allow",
            ),
            Self::PasswordSimple => (
                "OCPP-PASSWORD-SIMPLE",
                "the password repeats itself, counts up or has few different characters",
            ),
            Self::PasswordIdentity => (
                "OCPP-PASSWORD-IDENTITY",
                "the password is the identity of the station or little more",
            ),
            Self::SecretReadable(_) => (
                "OCPP-SECRET-READABLE",
                "the station gives out a value or says that it can be read; it may be a placeholder",
            ),
            Self::PasswordFixed => (
                "OCPP-PASSWORD-FIXED",
                "the password cannot be changed through OCPP",
            ),
            Self::NoCertificate => (
                "OCPP-NO-CERTIFICATE",
                "security profile 3, but the station has no certificate of its own",
            ),
            Self::NoRoot => (
                "OCPP-NO-ROOT",
                "TLS, but no certificate is installed to check the central system with",
            ),
            Self::OrganizationMissing => (
                "OCPP-ORGANIZATION",
                "no name of the organisation, which a new certificate of the station needs",
            ),
            Self::WildcardAccepted => (
                "OCPP-WILDCARD",
                "the central system may use a certificate with a wildcard",
            ),
            Self::RootCheckOff => (
                "OCPP-ROOT-CHECK",
                "a new root certificate does not have to be signed by the old one",
            ),
            Self::ClockOnlyCentral => (
                "OCPP-CLOCK",
                "the clock comes only from the central system, whose certificate needs a correct clock",
            ),
            Self::AuthorizationOff => (
                "OCPP-AUTH-OFF",
                "authorisation is off, everybody can charge",
            ),
            Self::UnknownOffline => (
                "OCPP-UNKNOWN-OFFLINE",
                "every unknown card can charge while the station is offline",
            ),
            Self::CacheLifetime => (
                "OCPP-CACHE-LIFETIME",
                "cards stay in the cache without a limit or for more than 30 days",
            ),
            Self::EnergyOnInvalid => (
                "OCPP-INVALID-ENERGY",
                "a refused card gets energy up to this limit if the transaction is not stopped",
            ),
            Self::TransactionAfterUnplug => (
                "OCPP-UNPLUGGED",
                "the transaction continues without the car, another one can charge at its cost",
            ),
            Self::RemoteStartUnchecked => (
                "OCPP-REMOTE-START",
                "remote starts are not checked again, the central system has to do it",
            ),
            Self::OnlyLocalAuthorization => (
                "OCPP-ONLY-LOCAL",
                "the central system is not asked about cards, a blocked card may still work",
            ),
            Self::ChargingBeforeAccepted => (
                "OCPP-BEFORE-ACCEPTED",
                "charging is possible before the central system has accepted the station",
            ),
            Self::MasterPass => (
                "OCPP-MASTER-PASS",
                "the cards of one group can stop every transaction",
            ),
            Self::ContractOffline => (
                "OCPP-CONTRACT-OFFLINE",
                "contract certificates of cars are accepted offline, also revoked ones",
            ),
            Self::PlainTransfer => (
                "OCPP-PLAIN-TRANSFER",
                "FTP or HTTP is possible for firmware and logs; use addresses with HTTPS",
            ),
            Self::FirmwareUnsigned => (
                "OCPP-FIRMWARE-UNSIGNED",
                "new firmware is installed without a check of its signature",
            ),
            Self::NoSecurityEvents => (
                "OCPP-NO-EVENTS",
                "the central system does not learn of security events",
            ),
            Self::MonitoringOff => (
                "OCPP-MONITORING-OFF",
                "monitoring is off, the central system does not learn of unusual values",
            ),
            Self::NoRepeats => (
                "OCPP-NO-REPEATS",
                "messages about transactions are not repeated, energy may stay unpaid",
            ),
            Self::PingOff => (
                "OCPP-PING-OFF",
                "the station does not test the connection and notices late that it is offline",
            ),
            Self::VersionsDiffer(_) => (
                "OCPP-VERSIONS-DIFFER",
                "the settings for OCPP 1.6 and 2.x differ, the weaker one counts when it is used",
            ),
        }
    }

    /// Stable code, for example `OCPP-PROFILE-1`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.texts().0
    }

    /// The setting that the finding is about, for the kinds that name one.
    #[must_use]
    pub const fn item(self) -> Option<Item> {
        match self {
            Self::ValueTooLong(item)
            | Self::NameSimilar(item)
            | Self::Repeated(item)
            | Self::NotActual(item)
            | Self::Value(item)
            | Self::Missing(item)
            | Self::SecretReadable(item)
            | Self::VersionsDiffer(item) => Some(item),
            _ => None,
        }
    }
}

impl fmt::Display for FindingKind {
    /// The message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.texts().1)
    }
}

/// A place in the input. Every index counts from 0 in the slice of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Place {
    /// All keys of OCPP 1.6 together, for example if one is missing.
    Keys,
    /// One key.
    Key(usize),
    /// All variables of OCPP 2.x together.
    Variables,
    /// One variable.
    Variable(usize),
    /// One connection profile.
    Profile(usize),
    /// What the caller stated in `Setup`.
    Setup,
}

impl fmt::Display for Place {
    /// For example `key 3`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keys => f.write_str("keys"),
            Self::Key(index) => write!(f, "key {index}"),
            Self::Variables => f.write_str("variables"),
            Self::Variable(index) => write!(f, "variable {index}"),
            Self::Profile(index) => write!(f, "connection profile {index}"),
            Self::Setup => f.write_str("setup"),
        }
    }
}

/// One finding. Contains no text and no value from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What it is.
    pub kind: FindingKind,
    /// Where it is.
    pub place: Place,
    /// Another place that belongs to it, for example the stronger connection profile.
    pub related: Option<Place>,
    /// How often it occurs, if only the first place is reported.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, place: Place) -> Self {
        Self {
            severity,
            kind,
            place,
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn related_to(mut self, place: Place) -> Self {
        self.related = Some(place);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] OCPP-VALUE: key 4: LocalPreAuthorize: the value is missing or
    /// cannot be read, judged as the weaker one`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}: ", self.severity, self.kind.code(), self.place)?;
        if let Some(item) = self.kind.item() {
            let old = matches!(self.place, Place::Keys | Place::Key(_));
            match (item.key(), item.variable()) {
                (Some(key), None) => write!(f, "{key}: ")?,
                (Some(key), Some(_)) if old => write!(f, "{key}: ")?,
                (_, Some((component, variable))) => write!(f, "{component}.{variable}: ")?,
                (None, None) => {}
            }
        }
        if let FindingKind::Unstated(fact) = self.kind {
            write!(f, "{}: ", fact.name())?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still influence
/// [`highest_severity`](Self::highest_severity). First come those about the keys, then
/// those about the variables, the connection profiles, and what the caller stated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored. Look at [`dropped`](Self::dropped) as
    /// well.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was found, stored or dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        let value = FindingKind::Value(Item::PreAuthorize);
        assert_eq!(value.item(), Some(Item::PreAuthorize));
        assert_eq!(
            Finding::new(Severity::Medium, value, Place::Key(4)).to_string(),
            "[medium] OCPP-VALUE: key 4: LocalPreAuthorize: the value is missing or cannot be \
             read, judged as the weaker one"
        );
        assert_eq!(
            Finding::new(Severity::Low, FindingKind::Missing(Item::PreAuthorize), Place::Variables)
                .to_string(),
            "[low] OCPP-MISSING: variables: AuthCtrlr.LocalPreAuthorize: was not supplied and \
             not judged"
        );
        assert_eq!(
            Finding::new(Severity::High, FindingKind::FallbackWeaker, Place::Profile(1))
                .related_to(Place::Profile(0))
                .to_string(),
            "[high] OCPP-FALLBACK: connection profile 1: weaker than another connection profile \
             in use; who blocks the better one gets this one (see connection profile 0)"
        );
        assert_eq!(
            Finding::new(Severity::Info, FindingKind::VendorSettings, Place::Key(7))
                .counted(3)
                .to_string(),
            "[info] OCPP-VENDOR: key 7: settings outside of the standard, not judged (3 places)"
        );
        assert_eq!(
            Finding::new(
                Severity::Info,
                FindingKind::Unstated(Fact::SignedFirmware),
                Place::Setup
            )
            .to_string(),
            "[info] OCPP-UNSTATED: setup: signed firmware: no setting shows this and the caller \
             did not state it; not judged"
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let high = Finding::new(Severity::High, FindingKind::NoSettings, Place::Keys);
        let info = Finding::new(Severity::Info, FindingKind::PingOff, Place::Key(0));

        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(high);
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(info);
        one.push(high);
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::PingOff));
        assert!(!one.contains(FindingKind::NoSettings));
        assert_eq!(one.highest_severity(), Some(Severity::High));
    }
}
