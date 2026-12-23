//! Revoked entries (RFC 5280 §5.1.2.6, §5.3).

use core::fmt;
use core::iter::FusedIterator;

use crate::der::{Reader, TAG_INTEGER, TAG_SEQUENCE};
use crate::extension::{CrlReason, EntryExtensions};
use crate::integer::{is_minimal, Integer};
use crate::name::EntryIssuer;
use crate::oid::Oid;
use crate::time::{parse_time, CrlTime};
use crate::Error;

/// One element of `revokedCertificates`.
///
/// An entry identifies a certificate by **issuer and serial**, and it does not
/// always mean "revoked": see [`CrlReason::RemoveFromCrl`]. Prefer
/// [`crate::Crl::lookup`] over scanning entries by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevokedEntry<'a> {
    /// Certificate serial number, canonicalised.
    pub serial: Integer<'a>,
    /// `false` if the serial was not minimally encoded (X.690 §8.3.2).
    pub serial_is_minimal: bool,
    /// When the CA processed the revocation.
    pub revocation_date: CrlTime,
    /// reasonCode extension; `None` if absent.
    pub reason: Option<CrlReason>,
    /// invalidityDate extension as Unix seconds; `None` if absent.
    pub invalidity_date: Option<i64>,
    /// The certificate issuer this entry belongs to, with the inheritance
    /// rule of RFC 5280 §5.3.3 already applied.
    pub issuer: EntryIssuer<'a>,
    /// The certificateIssuer extension is present on this very entry.
    pub has_certificate_issuer: bool,
    /// The entry has a crlEntryExtensions field.
    pub has_extensions: bool,
    /// First critical entry extension this crate does not recognise.
    pub unprocessed_critical: Option<Oid<'a>>,
    /// A recognised entry extension has a critical flag that violates RFC 5280.
    pub wrong_criticality: bool,
}

/// Iterator over the revoked entries of a parsed CRL, in CRL order.
#[derive(Clone)]
pub struct RevokedEntries<'a> {
    reader: Reader<'a>,
    /// Issuer that applies to an entry without a certificateIssuer extension.
    inherited_issuer: EntryIssuer<'a>,
}

impl<'a> RevokedEntries<'a> {
    pub(crate) const fn new(content: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(content),
            inherited_issuer: EntryIssuer::CrlIssuer,
        }
    }

    /// Number of octets not decoded yet.
    pub(crate) const fn remaining(&self) -> usize {
        self.reader.remaining()
    }

    /// Decodes the next entry; `Ok(None)` at the end.
    pub(crate) fn try_next(&mut self) -> Result<Option<RevokedEntry<'a>>, Error> {
        if self.reader.is_empty() {
            return Ok(None);
        }
        let mut r = Reader::new(self.reader.read_expected(TAG_SEQUENCE)?);
        let serial_content = r.read_expected(TAG_INTEGER)?;
        let serial = Integer::from_der_content(serial_content)?;
        let date = r.read_any()?;
        let revocation_date = parse_time(date.tag, date.value)?;
        let list = r.read_optional(TAG_SEQUENCE)?;
        r.finish()?;

        let extensions = match list {
            Some(content) => EntryExtensions::parse(content)?,
            None => EntryExtensions::default(),
        };
        if let Some(names) = extensions.certificate_issuer {
            self.inherited_issuer = EntryIssuer::Named(names);
        }
        Ok(Some(RevokedEntry {
            serial,
            serial_is_minimal: is_minimal(serial_content),
            revocation_date,
            reason: extensions.reason,
            invalidity_date: extensions.invalidity_date,
            issuer: self.inherited_issuer,
            has_certificate_issuer: extensions.certificate_issuer.is_some(),
            has_extensions: list.is_some(),
            unprocessed_critical: extensions.unprocessed_critical,
            wrong_criticality: extensions.wrong_criticality,
        }))
    }
}

impl<'a> Iterator for RevokedEntries<'a> {
    type Item = RevokedEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.try_next() {
            Ok(entry) => entry,
            Err(_) => {
                // Unreachable for a parsed CRL: `parse_crl` decoded every
                // entry with this same code. Stop instead of panicking.
                self.reader = Reader::new(&[]);
                None
            }
        }
    }
}

impl FusedIterator for RevokedEntries<'_> {}

impl fmt::Debug for RevokedEntries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokedEntries").finish_non_exhaustive()
    }
}

/// Counters collected while parsing the revoked entries. All saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct EntryStats {
    /// Number of entries.
    pub count: u32,
    /// Entries with a crlEntryExtensions field.
    pub with_extensions: u32,
    /// Entries with an unrecognised critical extension.
    pub unprocessed_critical: u32,
    /// Entries with a recognised extension whose critical flag is wrong.
    pub wrong_criticality: u32,
    /// Entries carrying a certificateIssuer extension.
    pub certificate_issuer: u32,
    /// Entries with reason removeFromCRL.
    pub remove_from_crl: u32,
    /// Entries whose reasonCode is not assigned by RFC 5280.
    pub unknown_reason: u32,
    /// Entries whose serial is not minimally encoded.
    pub non_minimal_serial: u32,
    /// Entries whose revocationDate uses the wrong time type for its year.
    pub time_encoding: u32,
}

impl EntryStats {
    pub(crate) fn record(&mut self, entry: &RevokedEntry<'_>) {
        fn bump(counter: &mut u32, condition: bool) {
            *counter = counter.saturating_add(u32::from(condition));
        }
        bump(&mut self.count, true);
        bump(&mut self.with_extensions, entry.has_extensions);
        bump(
            &mut self.unprocessed_critical,
            entry.unprocessed_critical.is_some(),
        );
        bump(&mut self.wrong_criticality, entry.wrong_criticality);
        bump(&mut self.certificate_issuer, entry.has_certificate_issuer);
        bump(
            &mut self.remove_from_crl,
            entry.reason == Some(CrlReason::RemoveFromCrl),
        );
        bump(
            &mut self.unknown_reason,
            matches!(entry.reason, Some(CrlReason::Unknown(_))),
        );
        bump(&mut self.non_minimal_serial, !entry.serial_is_minimal);
        bump(
            &mut self.time_encoding,
            !entry.revocation_date.follows_encoding_rule(),
        );
    }
}
