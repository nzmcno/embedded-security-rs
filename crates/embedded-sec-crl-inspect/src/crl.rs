//! CertificateList walker (RFC 5280 §5.1).
//!
//! ```text
//! CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue BIT STRING }
//! TBSCertList     ::= SEQUENCE { version INTEGER OPTIONAL (v2 = 1), signature, issuer Name,
//!                                thisUpdate Time, nextUpdate Time OPTIONAL,
//!                                revokedCertificates SEQUENCE OF … OPTIONAL,
//!                                crlExtensions [0] EXPLICIT Extensions OPTIONAL }
//! ```
//! (structure summarised from RFC 5280 §5.1; not a verbatim copy.)

use core::fmt;

use crate::der::{
    split_bit_string, Reader, Tlv, TAG_BIT_STRING, TAG_CONTEXT_0_CONSTRUCTED, TAG_GENERALIZED_TIME,
    TAG_INTEGER, TAG_OID, TAG_SEQUENCE, TAG_UTC_TIME,
};
use crate::entry::{EntryStats, RevokedEntries};
use crate::extension::CrlExtensions;
use crate::integer::Integer;
use crate::name::{validate_name, EntryIssuer};
use crate::oid::{Oid, SignatureAlgorithm};
use crate::time::{parse_time, CrlTime};
use crate::Error;

/// CRL version (RFC 5280 §5.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrlVersion {
    /// The version field is absent.
    V1,
    /// The version field is present with value 1.
    V2,
    /// The version field is present with a value RFC 5280 does not allow
    /// (including an explicit 0 for v1).
    Unknown(u8),
}

impl CrlVersion {
    fn from_der_content(content: &[u8]) -> Result<Self, Error> {
        let raw = Integer::from_der_content(content)?
            .to_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or(Error::InvalidVersion)?;
        Ok(match raw {
            1 => Self::V2,
            other => Self::Unknown(other),
        })
    }
}

/// Result of [`Crl::find_duplicate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DuplicateCheck {
    /// Every (issuer, serial) pair is unique.
    Unique,
    /// Two entries name the same certificate. Zero-based entry positions.
    Duplicate {
        /// Position of the earlier entry.
        first: u32,
        /// Position of the later entry.
        second: u32,
    },
    /// The work budget ran out before an answer was found.
    BudgetExhausted,
}

/// A structurally valid CRL, borrowing the DER input.
///
/// Parsing proves nothing about authenticity: **the signature is not
/// verified**. Ask revocation questions through [`Crl::lookup`], which
/// carries that fact along with every other reason to distrust the answer.
#[derive(Clone, Copy)]
pub struct Crl<'a> {
    raw: &'a [u8],
    tbs: &'a [u8],
    signature: &'a [u8],
    algorithm: AlgorithmIdentifier<'a>,
    algorithms_match: bool,
    version: CrlVersion,
    issuer: &'a [u8],
    this_update: CrlTime,
    next_update: Option<CrlTime>,
    revoked: &'a [u8],
    has_extensions: bool,
    extensions: CrlExtensions<'a>,
    stats: EntryStats,
    /// Serials strictly increase, so no two entries can be equal.
    strictly_ascending: bool,
    first_unprocessed_critical: Option<Oid<'a>>,
}

#[derive(Clone, Copy)]
struct AlgorithmIdentifier<'a> {
    oid: &'a [u8],
    raw: &'a [u8],
}

fn read_algorithm_identifier<'a>(r: &mut Reader<'a>) -> Result<AlgorithmIdentifier<'a>, Error> {
    let seq = r.read_tlv(TAG_SEQUENCE)?;
    let mut inner = Reader::new(seq.value);
    let oid = inner.read_expected(TAG_OID)?;
    if !inner.is_empty() {
        // Parameters: any single element, not interpreted.
        inner.read_any()?;
    }
    inner.finish()?;
    Ok(AlgorithmIdentifier { oid, raw: seq.raw })
}

fn read_time(r: &mut Reader<'_>) -> Result<CrlTime, Error> {
    let Tlv { tag, value, .. } = r.read_any()?;
    parse_time(tag, value)
}

/// Decodes one DER `CertificateList`, including every revoked entry.
///
/// The input must be exactly one CRL; trailing bytes are rejected. Hygiene
/// problems (stale, duplicate serials, ...) are not errors; see
/// [`crate::assess()`]. **The signature is not verified.**
///
/// # Errors
///
/// The first structural problem found. The function never panics and its work
/// is linear in the input length.
pub fn parse_crl(der: &[u8]) -> Result<Crl<'_>, Error> {
    let mut outer = Reader::new(der);
    let list = outer.read_tlv(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut r = Reader::new(list.value);
    let tbs = r.read_tlv(TAG_SEQUENCE)?;
    let algorithm = read_algorithm_identifier(&mut r)?;
    let (unused_bits, signature) = split_bit_string(r.read_expected(TAG_BIT_STRING)?)?;
    if unused_bits != 0 {
        // No supported signature format has a partial octet. Dropping the
        // count silently would hand callers a different value than signed.
        return Err(Error::InvalidBitString);
    }
    r.finish()?;

    let mut t = Reader::new(tbs.value);
    let version = match t.read_optional(TAG_INTEGER)? {
        Some(content) => CrlVersion::from_der_content(content)?,
        None => CrlVersion::V1,
    };
    let tbs_algorithm = read_algorithm_identifier(&mut t)?;
    let issuer = t.read_tlv(TAG_SEQUENCE)?;
    validate_name(issuer.value)?;
    let this_update = read_time(&mut t)?;
    let next_update = match t.peek_tag() {
        Some(TAG_UTC_TIME | TAG_GENERALIZED_TIME) => Some(read_time(&mut t)?),
        _ => None,
    };
    let revoked = t.read_optional(TAG_SEQUENCE)?.unwrap_or(&[]);
    let explicit = t.read_optional(TAG_CONTEXT_0_CONSTRUCTED)?;
    t.finish()?;

    let extensions = match explicit {
        Some(content) => {
            let mut e = Reader::new(content);
            let list = e.read_expected(TAG_SEQUENCE)?;
            e.finish()?;
            CrlExtensions::parse(list)?
        }
        None => CrlExtensions::default(),
    };

    let mut stats = EntryStats::default();
    let mut strictly_ascending = true;
    let mut previous: Option<Integer<'_>> = None;
    let mut first_unprocessed_critical = extensions.first_unprocessed_critical;
    let mut entries = RevokedEntries::new(revoked);
    while let Some(entry) = entries.try_next()? {
        stats.record(&entry);
        if previous.is_some_and(|p| p >= entry.serial) {
            strictly_ascending = false;
        }
        previous = Some(entry.serial);
        if first_unprocessed_critical.is_none() {
            first_unprocessed_critical = entry.unprocessed_critical;
        }
    }

    Ok(Crl {
        raw: list.raw,
        tbs: tbs.raw,
        signature,
        algorithm,
        algorithms_match: algorithm.raw == tbs_algorithm.raw,
        version,
        issuer: issuer.raw,
        this_update,
        next_update,
        revoked,
        has_extensions: explicit.is_some(),
        extensions,
        stats,
        strictly_ascending,
        first_unprocessed_critical,
    })
}

impl<'a> Crl<'a> {
    /// The complete input.
    #[must_use]
    pub const fn raw_der(&self) -> &'a [u8] {
        self.raw
    }

    /// The complete `tbsCertList` element: the bytes the signature covers.
    #[must_use]
    pub const fn tbs_der(&self) -> &'a [u8] {
        self.tbs
    }

    /// Signature octets (BIT STRING without the unused-bits octet). Not
    /// verified by this crate.
    #[must_use]
    pub const fn signature_value(&self) -> &'a [u8] {
        self.signature
    }

    /// Classified outer signatureAlgorithm.
    #[must_use]
    pub fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::from_oid(self.algorithm.oid)
    }

    /// OID of the outer signatureAlgorithm.
    #[must_use]
    pub const fn signature_algorithm_oid(&self) -> Oid<'a> {
        Oid(self.algorithm.oid)
    }

    /// Complete DER AlgorithmIdentifier (outer), including parameters, as a
    /// signature verifier needs it.
    #[must_use]
    pub const fn signature_algorithm_der(&self) -> &'a [u8] {
        self.algorithm.raw
    }

    /// `true` if the outer signatureAlgorithm and the signed `signature`
    /// field are byte-identical (required by RFC 5280 §5.1.1.2).
    #[must_use]
    pub const fn signature_algorithms_match(&self) -> bool {
        self.algorithms_match
    }

    /// CRL version.
    #[must_use]
    pub const fn version(&self) -> CrlVersion {
        self.version
    }

    /// Complete DER `Name` of the CRL issuer.
    #[must_use]
    pub const fn issuer_der(&self) -> &'a [u8] {
        self.issuer
    }

    /// thisUpdate.
    #[must_use]
    pub const fn this_update(&self) -> CrlTime {
        self.this_update
    }

    /// nextUpdate, if present.
    #[must_use]
    pub const fn next_update(&self) -> Option<CrlTime> {
        self.next_update
    }

    /// `true` if the crlExtensions field is present.
    #[must_use]
    pub const fn has_extensions(&self) -> bool {
        self.has_extensions
    }

    /// Decoded CRL extensions (all empty if the field is absent).
    #[must_use]
    pub const fn extensions(&self) -> &CrlExtensions<'a> {
        &self.extensions
    }

    /// `true` if this is a delta CRL: it lists only changes since a base CRL.
    #[must_use]
    pub const fn is_delta(&self) -> bool {
        self.extensions.delta_base_crl_number.is_some()
    }

    /// `true` if the issuing distribution point asserts indirectCRL.
    #[must_use]
    pub const fn is_indirect(&self) -> bool {
        match &self.extensions.issuing_distribution_point {
            Some(idp) => idp.indirect_crl,
            None => false,
        }
    }

    /// Iterates over the revoked entries in CRL order.
    ///
    /// Yields exactly `entry_stats().count` entries (for counts below
    /// `u32::MAX`).
    #[must_use]
    pub const fn revoked(&self) -> RevokedEntries<'a> {
        RevokedEntries::new(self.revoked)
    }

    /// Counters over all revoked entries.
    #[must_use]
    pub const fn entry_stats(&self) -> &EntryStats {
        &self.stats
    }

    /// First critical extension, on the CRL or on an entry, that this crate
    /// does not process. RFC 5280 §5.2 and §5.3 then forbid using the CRL to
    /// determine the status of any certificate.
    #[must_use]
    pub const fn first_unprocessed_critical_extension(&self) -> Option<Oid<'a>> {
        self.first_unprocessed_critical
    }

    /// Looks for two entries that name the same certificate.
    ///
    /// Immediate for CRLs sorted by serial. Otherwise entries are compared
    /// pairwise. Each comparison decodes the later entry again and spends one
    /// unit of `budget`, plus one per 64 octets of that entry and, when serials
    /// are equal, of issuer name.
    #[must_use]
    pub fn find_duplicate(&self, budget: u32) -> DuplicateCheck {
        if self.strictly_ascending {
            return DuplicateCheck::Unique;
        }
        let mut budget = budget;
        let mut outer = self.revoked();
        let mut first: u32 = 0;
        while let Some(a) = outer.next() {
            let mut second = first;
            let mut inner = outer.clone();
            let mut before = inner.remaining();
            while let Some(b) = inner.next() {
                second = second.saturating_add(1);
                let after = inner.remaining();
                let entry_octets = before.saturating_sub(after);
                before = after;
                if !spend(&mut budget, blocks(entry_octets).saturating_add(1)) {
                    return DuplicateCheck::BudgetExhausted;
                }
                if a.serial != b.serial {
                    continue;
                }
                let issuer = self.issuer_key(&a.issuer);
                if !spend(&mut budget, blocks(issuer.len())) {
                    return DuplicateCheck::BudgetExhausted;
                }
                if issuer == self.issuer_key(&b.issuer) {
                    return DuplicateCheck::Duplicate { first, second };
                }
            }
            first = first.saturating_add(1);
        }
        DuplicateCheck::Unique
    }

    /// Octets that identify the issuer of an entry: its distinguished name or,
    /// if it has none, all its names. The two forms are never equal, because a
    /// `Name` starts with `30` and a GeneralName with a context tag.
    fn issuer_key(&self, issuer: &EntryIssuer<'a>) -> &'a [u8] {
        match issuer {
            EntryIssuer::CrlIssuer => self.issuer,
            EntryIssuer::Named(names) => names
                .directory_names()
                .next()
                .unwrap_or_else(|| names.content()),
        }
    }
}

/// Number of full 64-octet blocks in `octets` octets.
fn blocks(octets: usize) -> u32 {
    u32::try_from(octets / 64).unwrap_or(u32::MAX)
}

/// Takes `amount` from `budget`; `false` if it does not cover it.
fn spend(budget: &mut u32, amount: u32) -> bool {
    match budget.checked_sub(amount) {
        Some(rest) => {
            *budget = rest;
            true
        }
        None => false,
    }
}

impl fmt::Debug for Crl<'_> {
    /// Metadata only: no names, serials or raw bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crl")
            .field("octets", &self.raw.len())
            .field("version", &self.version)
            .field("signature_algorithm", &self.signature_algorithm())
            .field("this_update", &self.this_update)
            .field("next_update", &self.next_update)
            .field("entries", &self.stats.count)
            .field("is_delta", &self.is_delta())
            .field("is_indirect", &self.is_indirect())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_values() {
        assert_eq!(CrlVersion::from_der_content(&[1]), Ok(CrlVersion::V2));
        assert_eq!(CrlVersion::from_der_content(&[0, 1]), Ok(CrlVersion::V2));
        assert_eq!(CrlVersion::from_der_content(&[0]), Ok(CrlVersion::Unknown(0)));
        assert_eq!(CrlVersion::from_der_content(&[0, 0xFF]), Ok(CrlVersion::Unknown(255)));
        assert_eq!(CrlVersion::from_der_content(&[1, 0]), Err(Error::InvalidVersion));
        assert_eq!(CrlVersion::from_der_content(&[0xFF]), Err(Error::InvalidVersion));
        assert_eq!(CrlVersion::from_der_content(&[]), Err(Error::InvalidInteger));
    }

    #[test]
    fn budget_arithmetic() {
        assert_eq!(blocks(63), 0);
        assert_eq!(blocks(128), 2);
        let mut budget = 2;
        assert!(spend(&mut budget, 2));
        assert_eq!(budget, 0);
        assert!(spend(&mut budget, 0));
        assert!(!spend(&mut budget, 1));
        assert_eq!(budget, 0);
    }
}
