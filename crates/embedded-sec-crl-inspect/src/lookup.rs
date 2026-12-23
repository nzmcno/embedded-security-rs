//! Revocation lookup whose answer carries its own caveats.
//!
//! A CRL that does not list a certificate is weak evidence: the CRL may be
//! forged, stale, a delta, limited in scope, or from another issuer. The types
//! here make it hard to overlook that. There is deliberately no function that
//! returns a `bool`, and [`Lookup::NotListed`] exists only for a lookup with no
//! caveat left.

use core::fmt;

use crate::crl::{Crl, CrlVersion};
use crate::entry::RevokedEntry;
use crate::extension::CrlReason;
use crate::integer::Integer;
use crate::name::EntryIssuer;
use crate::time::{is_future, is_past};

/// One reason why a lookup answer may not reflect the certificate's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Caveat {
    /// Nobody told this crate that the CRL signature was verified. Anyone
    /// could have written this CRL.
    SignatureNotVerified,
    /// nextUpdate has passed: later revocations are missing.
    Stale,
    /// nextUpdate is absent, so staleness cannot be judged.
    NextUpdateMissing,
    /// thisUpdate lies in the future: wrong clock or wrong CRL.
    ThisUpdateInFuture,
    /// nextUpdate is earlier than thisUpdate.
    InconsistentTimes,
    /// The query had no current time; freshness was not checked.
    TimeNotChecked,
    /// The CRL issuer is not the certificate issuer (byte comparison) and
    /// the CRL is not indirect: it says nothing about this certificate.
    IssuerMismatch,
    /// The query had no certificate issuer; the CRL may belong to another CA.
    IssuerNotChecked,
    /// Delta CRL: only changes since a base CRL are listed (RFC 5280 §5.2.4).
    DeltaCrl,
    /// An issuing distribution point limits the scope. Whether the
    /// certificate falls inside it was not evaluated (RFC 5280 §5.2.5).
    ScopedByIdp,
    /// Indirect CRL. Whether the certificate names this CRL issuer in its
    /// cRLDistributionPoints was not evaluated (RFC 5280 §6.3.3 (b)).
    IndirectCrl,
    /// A critical extension was not processed; RFC 5280 §5.2 and §5.3 forbid
    /// using this CRL to determine the status of certificates.
    UnsupportedCriticalExtension,
    /// The version field has a value RFC 5280 does not define.
    UnknownVersion,
    /// The two signature algorithm fields differ (RFC 5280 §5.1.1.2).
    SignatureAlgorithmMismatch,
    /// certificateIssuer entries appear in a CRL that is not marked indirect,
    /// so entries cannot be attributed reliably.
    CertificateIssuerOutsideIndirect,
    /// The serial **is** listed, but the entry could not be tied to the
    /// queried issuer. Treat this as a possible revocation.
    SerialListedElsewhere,
    /// More than one entry matched the query.
    MultipleEntries,
    /// removeFromCRL was used in a CRL that is not a delta CRL.
    RemoveFromCrlInBase,
    /// An entry has the octets of the queried serial but the opposite sign,
    /// for example `80` (-128) against `00 80` (128). Issuers that forget the
    /// leading `00` produce such serials, so the entry may well mean the
    /// queried certificate. Treat this as a possible revocation.
    SerialSignMismatch,
}

impl Caveat {
    const ALL: &'static [Self] = &[
        Self::SignatureNotVerified,
        Self::Stale,
        Self::NextUpdateMissing,
        Self::ThisUpdateInFuture,
        Self::InconsistentTimes,
        Self::TimeNotChecked,
        Self::IssuerMismatch,
        Self::IssuerNotChecked,
        Self::DeltaCrl,
        Self::ScopedByIdp,
        Self::IndirectCrl,
        Self::UnsupportedCriticalExtension,
        Self::UnknownVersion,
        Self::SignatureAlgorithmMismatch,
        Self::CertificateIssuerOutsideIndirect,
        Self::SerialListedElsewhere,
        Self::MultipleEntries,
        Self::RemoveFromCrlInBase,
        Self::SerialSignMismatch,
    ];

    const fn bit(self) -> u32 {
        1u32 << (self as u32)
    }

    /// Short, stable, lowercase description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::SignatureNotVerified => "crl signature not verified",
            Self::Stale => "crl is past its nextupdate time",
            Self::NextUpdateMissing => "crl has no nextupdate",
            Self::ThisUpdateInFuture => "crl thisupdate is in the future",
            Self::InconsistentTimes => "crl nextupdate precedes thisupdate",
            Self::TimeNotChecked => "crl freshness not checked",
            Self::IssuerMismatch => "crl issuer differs from certificate issuer",
            Self::IssuerNotChecked => "certificate issuer not checked",
            Self::DeltaCrl => "delta crl lists changes only",
            Self::ScopedByIdp => "crl scope limited by issuing distribution point",
            Self::IndirectCrl => "indirect crl",
            Self::UnsupportedCriticalExtension => "critical extension not processed",
            Self::UnknownVersion => "unknown crl version",
            Self::SignatureAlgorithmMismatch => "crl signature algorithm fields differ",
            Self::CertificateIssuerOutsideIndirect => {
                "certificateissuer entry in a crl not marked indirect"
            }
            Self::SerialListedElsewhere => "serial listed under an issuer that was not matched",
            Self::MultipleEntries => "more than one entry matched",
            Self::RemoveFromCrlInBase => "removefromcrl entry in a crl that is not a delta",
            Self::SerialSignMismatch => "serial listed with the same octets but the opposite sign",
        }
    }
}

impl fmt::Display for Caveat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

/// A set of [`Caveat`]s.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Caveats(u32);

impl Caveats {
    /// `true` if `caveat` is in the set.
    #[must_use]
    pub const fn contains(self, caveat: Caveat) -> bool {
        self.0 & caveat.bit() != 0
    }

    /// `true` if there is no caveat.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The set minus one caveat that the caller has resolved by other means,
    /// for example [`Caveat::ScopedByIdp`] after matching the certificate's
    /// cRLDistributionPoints against the CRL's scope.
    ///
    /// Clearing [`Caveat::IndirectCrl`] also relies on the CRL issuer to name
    /// certificate issuers in the certificate's own encoding (RFC 5280
    /// §5.3.3): entries under a different directoryName are not reported.
    #[must_use]
    pub const fn without(self, resolved: Caveat) -> Self {
        Self(self.0 & !resolved.bit())
    }

    /// The caveats in declaration order.
    pub fn iter(self) -> impl Iterator<Item = Caveat> {
        Caveat::ALL
            .iter()
            .copied()
            .filter(move |caveat| self.contains(*caveat))
    }

    fn insert_if(&mut self, condition: bool, caveat: Caveat) {
        if condition {
            self.0 |= caveat.bit();
        }
    }
}

impl fmt::Debug for Caveats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// What to look up, and what the caller already knows.
///
/// ```rust,ignore
/// let query = LookupQuery::new(
///     Integer::from_der_content(cert_serial)?, // INTEGER content octets
///     cert_issuer_der,                         // complete DER Name
///     now_unix,
/// );
/// ```
///
/// `Debug` hides the serial and the issuer name.
#[derive(Clone, Copy)]
pub struct LookupQuery<'q> {
    serial: Integer<'q>,
    certificate_issuer: Option<&'q [u8]>,
    now: Option<i64>,
    clock_skew_secs: u32,
    signature_verified: bool,
}

impl<'q> LookupQuery<'q> {
    /// A full query.
    ///
    /// `certificate_issuer_der` is the issuer field of the certificate as a
    /// complete DER `Name`, including its `30 len` header. A wrong value here
    /// can only lead to [`Lookup::Inconclusive`].
    #[must_use]
    pub const fn new(serial: Integer<'q>, certificate_issuer_der: &'q [u8], now: i64) -> Self {
        Self {
            serial,
            certificate_issuer: Some(certificate_issuer_der),
            now: Some(now),
            clock_skew_secs: 0,
            signature_verified: false,
        }
    }

    /// A query for a bare serial number, without issuer or clock.
    ///
    /// It can find an entry but never ends in [`Lookup::NotListed`].
    #[must_use]
    pub const fn serial_only(serial: Integer<'q>) -> Self {
        Self {
            serial,
            certificate_issuer: None,
            now: None,
            clock_skew_secs: 0,
            signature_verified: false,
        }
    }

    /// Tolerated clock error in seconds for both freshness checks.
    #[must_use]
    pub const fn with_clock_skew(mut self, seconds: u32) -> Self {
        self.clock_skew_secs = seconds;
        self
    }

    /// Declares that the **caller** has verified
    /// [`Crl::signature_value`](crate::Crl::signature_value) over
    /// [`Crl::tbs_der`](crate::Crl::tbs_der) of this very CRL, with the key of
    /// an issuer it trusts for CRL signing (RFC 5280 §6.3.3 (f) and (g)). As
    /// amended by RFC 10007 §4, step (f) requires a version 3 certificate of
    /// the CRL issuer to have a key usage extension with the cRLSign bit set.
    ///
    /// This crate cannot check that claim. It only removes
    /// [`Caveat::SignatureNotVerified`].
    #[must_use]
    pub const fn signature_verified_by_caller(mut self) -> Self {
        self.signature_verified = true;
        self
    }
}

impl fmt::Debug for LookupQuery<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupQuery")
            .field("has_issuer", &self.certificate_issuer.is_some())
            .field("now", &self.now)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .field("signature_verified", &self.signature_verified)
            .finish_non_exhaustive()
    }
}

/// Answer to a [`LookupQuery`].
///
/// Only [`Lookup::NotListed`] speaks for the certificate. Treat every other
/// variant, including ones added later, as "not known to be good".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a revocation answer that is ignored protects nobody"]
#[non_exhaustive]
pub enum Lookup<'a> {
    /// The CRL lists the certificate as revoked or on hold.
    ///
    /// The caveats say how far to trust that. Failing closed (treating the
    /// certificate as revoked) is the safe reading even when some are set.
    Listed {
        /// The matching entry.
        entry: RevokedEntry<'a>,
        /// Reasons to doubt the CRL.
        caveats: Caveats,
    },
    /// The entry carries removeFromCRL: a delta CRL lifts an earlier hold, or
    /// drops an expired certificate. The certificate is not revoked by this
    /// entry, but only the base CRL combined with this delta gives its status.
    RemovedFromCrl {
        /// The matching entry.
        entry: RevokedEntry<'a>,
        /// Reasons to doubt the CRL.
        caveats: Caveats,
    },
    /// No entry matches and no caveat applies: the caller vouched for the
    /// signature, and the CRL is current, complete, unscoped and from the
    /// certificate's issuer.
    ///
    /// If [`CrlExtensions::has_freshest_crl`](crate::CrlExtensions) is set, a
    /// delta CRL may already list newer revocations (RFC 5280 §5.2.6).
    NotListed,
    /// No entry matches, but that **does not mean the certificate is good**.
    /// The caveats (never empty) say why.
    Inconclusive {
        /// Why the absence of an entry proves nothing.
        caveats: Caveats,
    },
}

impl<'a> Lookup<'a> {
    /// The caveats; empty for [`Lookup::NotListed`].
    #[must_use]
    pub const fn caveats(&self) -> Caveats {
        match self {
            Self::Listed { caveats, .. }
            | Self::RemovedFromCrl { caveats, .. }
            | Self::Inconclusive { caveats } => *caveats,
            Self::NotListed => Caveats(0),
        }
    }

    /// The matching entry, if there is one.
    #[must_use]
    pub const fn entry(&self) -> Option<&RevokedEntry<'a>> {
        match self {
            Self::Listed { entry, .. } | Self::RemovedFromCrl { entry, .. } => Some(entry),
            Self::NotListed | Self::Inconclusive { .. } => None,
        }
    }
}

/// How an entry with the queried serial relates to the queried issuer.
#[derive(Clone, Copy)]
enum Attribution {
    Match,
    OtherIssuer,
    Ambiguous,
}

impl<'a> Crl<'a> {
    /// Looks up a certificate by issuer and serial.
    ///
    /// Every entry is visited, so the work is linear in the CRL size. If
    /// several entries match, one that revokes wins over removeFromCRL, and
    /// among those the first in CRL order is returned.
    ///
    /// In indirect CRLs each entry is attributed to its certificate issuer
    /// with the inheritance rule of RFC 5280 §5.3.3. Issuer names are compared
    /// byte by byte, which that section makes sufficient for
    /// certificateIssuer; where encodings differ anyway the answer is
    /// [`Lookup::Inconclusive`], never a false "not listed".
    ///
    /// Serials are compared as integers. An entry that differs only by a
    /// forgotten sign octet is not a match, but it sets
    /// [`Caveat::SerialSignMismatch`].
    pub fn lookup(&self, query: &LookupQuery<'_>) -> Lookup<'a> {
        let mut caveats = self.caveats_for(query);
        let mut found: Option<RevokedEntry<'a>> = None;
        let misread_query = query.serial.without_sign_octet();
        // Evaluated once per certificateIssuer extension: comparing a long
        // name again for every entry that inherits it would not be linear.
        let mut attribution: Option<Attribution> = None;
        for entry in self.revoked() {
            if entry.has_certificate_issuer {
                attribution = None;
            }
            let same_serial = entry.serial == query.serial;
            let same_octets = misread_query == Some(entry.serial)
                || (query.serial.is_negative()
                    && entry.serial.without_sign_octet() == Some(query.serial));
            if !same_serial && !same_octets {
                continue;
            }
            let relation = *attribution
                .get_or_insert_with(|| self.attribute(&entry, query.certificate_issuer));
            match relation {
                Attribution::OtherIssuer => {}
                _ if !same_serial => caveats.insert_if(true, Caveat::SerialSignMismatch),
                Attribution::Ambiguous => {
                    caveats.insert_if(true, Caveat::SerialListedElsewhere);
                }
                Attribution::Match => {
                    caveats.insert_if(found.is_some(), Caveat::MultipleEntries);
                    let replace = match &found {
                        None => true,
                        Some(kept) => lifts(kept) && !lifts(&entry),
                    };
                    if replace {
                        found = Some(entry);
                    }
                }
            }
        }
        match found {
            Some(entry) if lifts(&entry) => {
                caveats.insert_if(!self.is_delta(), Caveat::RemoveFromCrlInBase);
                Lookup::RemovedFromCrl { entry, caveats }
            }
            Some(entry) => Lookup::Listed { entry, caveats },
            None if caveats.is_empty() => Lookup::NotListed,
            None => Lookup::Inconclusive { caveats },
        }
    }

    /// Caveats that hold for the CRL as a whole.
    fn caveats_for(&self, query: &LookupQuery<'_>) -> Caveats {
        let mut c = Caveats::default();
        c.insert_if(!query.signature_verified, Caveat::SignatureNotVerified);

        let this_update = self.this_update().unix_seconds;
        let next_update = self.next_update().map(|t| t.unix_seconds);
        c.insert_if(next_update.is_none(), Caveat::NextUpdateMissing);
        c.insert_if(
            next_update.is_some_and(|next| next < this_update),
            Caveat::InconsistentTimes,
        );
        match query.now {
            Some(now) => {
                let skew = query.clock_skew_secs;
                c.insert_if(
                    next_update.is_some_and(|next| is_past(next, now, skew)),
                    Caveat::Stale,
                );
                c.insert_if(is_future(this_update, now, skew), Caveat::ThisUpdateInFuture);
            }
            None => c.insert_if(true, Caveat::TimeNotChecked),
        }

        let indirect = self.is_indirect();
        match query.certificate_issuer {
            Some(issuer) => c.insert_if(
                !indirect && issuer != self.issuer_der(),
                Caveat::IssuerMismatch,
            ),
            None => c.insert_if(true, Caveat::IssuerNotChecked),
        }
        c.insert_if(indirect, Caveat::IndirectCrl);
        c.insert_if(
            !indirect && self.entry_stats().certificate_issuer > 0,
            Caveat::CertificateIssuerOutsideIndirect,
        );
        c.insert_if(
            self.extensions().issuing_distribution_point.is_some(),
            Caveat::ScopedByIdp,
        );
        c.insert_if(self.is_delta(), Caveat::DeltaCrl);
        c.insert_if(
            self.first_unprocessed_critical_extension().is_some(),
            Caveat::UnsupportedCriticalExtension,
        );
        c.insert_if(
            matches!(self.version(), CrlVersion::Unknown(_)),
            Caveat::UnknownVersion,
        );
        c.insert_if(
            !self.signature_algorithms_match(),
            Caveat::SignatureAlgorithmMismatch,
        );
        c
    }

    fn attribute(&self, entry: &RevokedEntry<'_>, queried_issuer: Option<&[u8]>) -> Attribution {
        let Some(queried) = queried_issuer else {
            // Nothing to compare; `IssuerNotChecked` is already set.
            return Attribution::Match;
        };
        match entry.issuer {
            EntryIssuer::CrlIssuer if queried == self.issuer_der() => Attribution::Match,
            // Could be the same name in another encoding (RFC 5280 §7.1).
            EntryIssuer::CrlIssuer => Attribution::Ambiguous,
            EntryIssuer::Named(names) => {
                let mut any_name = false;
                for name in names.directory_names() {
                    if name == queried {
                        return Attribution::Match;
                    }
                    any_name = true;
                }
                if any_name && self.is_indirect() {
                    // §5.3.3 requires the certificate's own DN encoding here,
                    // so a different name is a different issuer.
                    Attribution::OtherIssuer
                } else {
                    Attribution::Ambiguous
                }
            }
        }
    }
}

/// `true` if the entry lifts a listing instead of revoking.
fn lifts(entry: &RevokedEntry<'_>) -> bool {
    entry.reason == Some(CrlReason::RemoveFromCrl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    #[test]
    fn caveat_bits_are_distinct_and_all_listed() {
        let mut seen = 0u32;
        for caveat in Caveat::ALL {
            assert_eq!(seen & caveat.bit(), 0);
            seen |= caveat.bit();
            assert_eq!(caveat.description(), caveat.description().to_lowercase());
        }
        // Declaration order without gaps: bits 0..=18.
        assert_eq!(Caveat::ALL.len(), 19);
        assert_eq!(seen, (1 << 19) - 1);
    }

    #[test]
    fn caveat_set_operations() {
        let mut set = Caveats::default();
        assert!(set.is_empty());
        set.insert_if(false, Caveat::Stale);
        assert!(set.is_empty());
        set.insert_if(true, Caveat::DeltaCrl);
        set.insert_if(true, Caveat::Stale);
        assert!(set.contains(Caveat::Stale));
        assert!(!set.contains(Caveat::ScopedByIdp));
        assert_eq!(
            set.iter().collect::<Vec<_>>(),
            [Caveat::Stale, Caveat::DeltaCrl]
        );
        assert_eq!(format!("{set:?}"), "{Stale, DeltaCrl}");
        let rest = set.without(Caveat::Stale);
        assert!(!rest.contains(Caveat::Stale));
        assert!(rest.contains(Caveat::DeltaCrl));
        assert!(rest.without(Caveat::DeltaCrl).is_empty());
    }
}
