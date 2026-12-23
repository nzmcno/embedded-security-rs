//! CRL and CRL entry extensions (RFC 5280 §5.2 and §5.3).

use crate::der::{
    parse_boolean, split_bit_string, Reader, TAG_BOOLEAN, TAG_CONTEXT_0_CONSTRUCTED,
    TAG_CONTEXT_0_PRIMITIVE, TAG_CONTEXT_1_CONSTRUCTED, TAG_CONTEXT_1_PRIMITIVE,
    TAG_CONTEXT_2_PRIMITIVE, TAG_CONTEXT_3_PRIMITIVE, TAG_CONTEXT_4_PRIMITIVE,
    TAG_CONTEXT_5_PRIMITIVE, TAG_ENUMERATED, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING,
    TAG_OID, TAG_SEQUENCE,
};
use crate::integer::Integer;
use crate::name::GeneralNames;
use crate::oid::{
    Oid, EXT_AUTHORITY_INFO_ACCESS, EXT_AUTHORITY_KEY_IDENTIFIER, EXT_CERTIFICATE_ISSUER,
    EXT_CRL_NUMBER, EXT_DELTA_CRL_INDICATOR, EXT_FRESHEST_CRL, EXT_INVALIDITY_DATE,
    EXT_ISSUER_ALT_NAME, EXT_ISSUING_DISTRIBUTION_POINT, EXT_REASON_CODE,
};
use crate::time::parse_generalized_time;
use crate::Error;

/// Maximum number of extensions accepted in one Extensions block.
pub const MAX_EXTENSIONS: u32 = 64;

/// Why a certificate was revoked: CRLReason (RFC 5280 §5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrlReason {
    /// unspecified (0).
    Unspecified,
    /// keyCompromise (1).
    KeyCompromise,
    /// cACompromise (2).
    CaCompromise,
    /// affiliationChanged (3).
    AffiliationChanged,
    /// superseded (4).
    Superseded,
    /// cessationOfOperation (5).
    CessationOfOperation,
    /// certificateHold (6): a revocation that may later be lifted.
    CertificateHold,
    /// removeFromCRL (8): the entry *lifts* an earlier listing. Only valid in
    /// delta CRLs.
    RemoveFromCrl,
    /// privilegeWithdrawn (9).
    PrivilegeWithdrawn,
    /// aACompromise (10).
    AaCompromise,
    /// A value RFC 5280 does not assign (7, or above 10).
    Unknown(u8),
}

impl CrlReason {
    /// Maps an ENUMERATED value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Unspecified,
            1 => Self::KeyCompromise,
            2 => Self::CaCompromise,
            3 => Self::AffiliationChanged,
            4 => Self::Superseded,
            5 => Self::CessationOfOperation,
            6 => Self::CertificateHold,
            8 => Self::RemoveFromCrl,
            9 => Self::PrivilegeWithdrawn,
            10 => Self::AaCompromise,
            other => Self::Unknown(other),
        }
    }

    /// The ENUMERATED value.
    #[must_use]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::KeyCompromise => 1,
            Self::CaCompromise => 2,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
            Self::CertificateHold => 6,
            Self::RemoveFromCrl => 8,
            Self::PrivilegeWithdrawn => 9,
            Self::AaCompromise => 10,
            Self::Unknown(raw) => raw,
        }
    }
}

/// The ReasonFlags BIT STRING of an issuing distribution point (RFC 5280
/// §4.2.1.13).
///
/// The bit numbers differ from the CRLReason values: privilegeWithdrawn is
/// bit 7 and aACompromise is bit 8. Use [`ReasonFlags::contains`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReasonFlags(u16);

impl ReasonFlags {
    /// Reads BIT STRING content; bit 0 is the most significant bit of the
    /// first data octet. Bits above 8 are ignored.
    fn from_bit_string(content: &[u8]) -> Result<Self, Error> {
        let (_, data) = split_bit_string(content)?;
        let mut bits: u16 = 0;
        for number in 0u8..=8 {
            let octet = data.get(usize::from(number / 8)).copied().unwrap_or(0);
            if octet & (0x80 >> (number % 8)) != 0 {
                bits |= 1 << number;
            }
        }
        Ok(Self(bits))
    }

    /// The flags as an integer: bit `n` of the result is ReasonFlags bit `n`.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// `true` if the CRL covers `reason`. Reasons without a flag
    /// (unspecified, removeFromCRL, unknown values) are never contained.
    #[must_use]
    pub const fn contains(self, reason: CrlReason) -> bool {
        let number = match reason {
            CrlReason::KeyCompromise => 1,
            CrlReason::CaCompromise => 2,
            CrlReason::AffiliationChanged => 3,
            CrlReason::Superseded => 4,
            CrlReason::CessationOfOperation => 5,
            CrlReason::CertificateHold => 6,
            CrlReason::PrivilegeWithdrawn => 7,
            CrlReason::AaCompromise => 8,
            CrlReason::Unspecified | CrlReason::RemoveFromCrl | CrlReason::Unknown(_) => {
                return false
            }
        };
        self.0 & (1u16 << number) != 0
    }
}

/// Issuing Distribution Point (RFC 5280 §5.2.5): the scope of the CRL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct IssuingDistributionPoint<'a> {
    /// Raw DER of the DistributionPointName: tag `A0` (fullName) or `A1`
    /// (nameRelativeToCRLIssuer). To be compared with the certificate's own
    /// cRLDistributionPoints by the caller.
    pub distribution_point: Option<&'a [u8]>,
    /// Covers end-entity certificates only.
    pub only_contains_user_certs: bool,
    /// Covers CA certificates only.
    pub only_contains_ca_certs: bool,
    /// Covers only these revocation reasons.
    pub only_some_reasons: Option<ReasonFlags>,
    /// Entries may belong to issuers other than the CRL issuer.
    pub indirect_crl: bool,
    /// Covers attribute certificates only.
    pub only_contains_attribute_certs: bool,
}

impl<'a> IssuingDistributionPoint<'a> {
    fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let mut r = sequence(value)?;
        let distribution_point = match r.read_optional(TAG_CONTEXT_0_CONSTRUCTED)? {
            // DistributionPointName is a CHOICE, so [0] is EXPLICIT.
            Some(explicit) => {
                let mut choice = Reader::new(explicit);
                let name = choice.read_any()?;
                choice.finish()?;
                if name.tag != TAG_CONTEXT_0_CONSTRUCTED && name.tag != TAG_CONTEXT_1_CONSTRUCTED {
                    return Err(Error::InvalidExtension);
                }
                Some(name.raw)
            }
            None => None,
        };
        let only_contains_user_certs = read_default_false(&mut r, TAG_CONTEXT_1_PRIMITIVE)?;
        let only_contains_ca_certs = read_default_false(&mut r, TAG_CONTEXT_2_PRIMITIVE)?;
        let only_some_reasons = match r.read_optional(TAG_CONTEXT_3_PRIMITIVE)? {
            Some(content) => Some(ReasonFlags::from_bit_string(content)?),
            None => None,
        };
        let indirect_crl = read_default_false(&mut r, TAG_CONTEXT_4_PRIMITIVE)?;
        let only_contains_attribute_certs = read_default_false(&mut r, TAG_CONTEXT_5_PRIMITIVE)?;
        r.finish()?;
        Ok(Self {
            distribution_point,
            only_contains_user_certs,
            only_contains_ca_certs,
            only_some_reasons,
            indirect_crl,
            only_contains_attribute_certs,
        })
    }

    /// `true` if more than one of the three `onlyContains…Certs` flags is
    /// set, which RFC 5280 §5.2.5 forbids.
    #[must_use]
    pub const fn has_conflicting_scope(&self) -> bool {
        (self.only_contains_user_certs && self.only_contains_ca_certs)
            || (self.only_contains_user_certs && self.only_contains_attribute_certs)
            || (self.only_contains_ca_certs && self.only_contains_attribute_certs)
    }
}

/// Authority Key Identifier (RFC 5280 §4.2.1.1, §5.2.1): which key signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct AuthorityKeyIdentifier<'a> {
    /// keyIdentifier octets.
    pub key_identifier: Option<&'a [u8]>,
    /// authorityCertIssuer names.
    pub authority_cert_issuer: Option<GeneralNames<'a>>,
    /// authorityCertSerialNumber.
    pub authority_cert_serial: Option<Integer<'a>>,
}

impl<'a> AuthorityKeyIdentifier<'a> {
    fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let mut r = sequence(value)?;
        let key_identifier = r.read_optional(TAG_CONTEXT_0_PRIMITIVE)?;
        let authority_cert_issuer = match r.read_optional(TAG_CONTEXT_1_CONSTRUCTED)? {
            Some(content) => Some(GeneralNames::from_content(content)?),
            None => None,
        };
        let authority_cert_serial = match r.read_optional(TAG_CONTEXT_2_PRIMITIVE)? {
            Some(content) => Some(Integer::from_der_content(content)?),
            None => None,
        };
        r.finish()?;
        Ok(Self {
            key_identifier,
            authority_cert_issuer,
            authority_cert_serial,
        })
    }
}

/// Decoded CRL extensions (RFC 5280 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CrlExtensions<'a> {
    /// Number of extensions in the block.
    pub count: u32,
    /// CRL Number (§5.2.3).
    pub crl_number: Option<Integer<'a>>,
    /// BaseCRLNumber from the Delta CRL Indicator (§5.2.4). Present means
    /// this CRL is a delta CRL.
    pub delta_base_crl_number: Option<Integer<'a>>,
    /// Issuing Distribution Point (§5.2.5).
    pub issuing_distribution_point: Option<IssuingDistributionPoint<'a>>,
    /// Authority Key Identifier (§5.2.1).
    pub authority_key_identifier: Option<AuthorityKeyIdentifier<'a>>,
    /// A Freshest CRL extension (§5.2.6) says delta CRLs exist for this CRL.
    /// The extension value is not decoded.
    pub has_freshest_crl: bool,
    /// Critical extensions this crate does not process: unrecognised ones,
    /// and issuerAltName, freshestCRL or authorityInfoAccess marked critical.
    pub unprocessed_critical: u32,
    /// OID of the first of those extensions.
    pub first_unprocessed_critical: Option<Oid<'a>>,
    /// Recognised extensions whose critical flag violates RFC 5280.
    pub wrong_criticality: u32,
}

/// CRL extensions named by RFC 5280 §5.2.
#[derive(Clone, Copy)]
enum KnownCrlExtension {
    AuthorityKeyIdentifier,
    IssuerAltName,
    CrlNumber,
    DeltaCrlIndicator,
    IssuingDistributionPoint,
    FreshestCrl,
    AuthorityInfoAccess,
}

impl KnownCrlExtension {
    fn from_oid(oid: &[u8]) -> Option<Self> {
        match oid {
            EXT_AUTHORITY_KEY_IDENTIFIER => Some(Self::AuthorityKeyIdentifier),
            EXT_ISSUER_ALT_NAME => Some(Self::IssuerAltName),
            EXT_CRL_NUMBER => Some(Self::CrlNumber),
            EXT_DELTA_CRL_INDICATOR => Some(Self::DeltaCrlIndicator),
            EXT_ISSUING_DISTRIBUTION_POINT => Some(Self::IssuingDistributionPoint),
            EXT_FRESHEST_CRL => Some(Self::FreshestCrl),
            EXT_AUTHORITY_INFO_ACCESS => Some(Self::AuthorityInfoAccess),
            _ => None,
        }
    }

    /// The critical flag RFC 5280 requires, or `None` where it only advises.
    const fn required_criticality(self) -> Option<bool> {
        match self {
            Self::AuthorityKeyIdentifier
            | Self::CrlNumber
            | Self::FreshestCrl
            | Self::AuthorityInfoAccess => Some(false),
            Self::DeltaCrlIndicator | Self::IssuingDistributionPoint => Some(true),
            Self::IssuerAltName => None,
        }
    }
}

impl<'a> CrlExtensions<'a> {
    /// Parses the content of an Extensions SEQUENCE.
    pub(crate) fn parse(list: &'a [u8]) -> Result<Self, Error> {
        let mut out = Self::default();
        let mut seen: u8 = 0;
        let mut reader = ExtensionReader::new(list);
        while let Some(ext) = reader.next_extension()? {
            out.count = out.count.saturating_add(1);
            let Some(known) = KnownCrlExtension::from_oid(ext.oid) else {
                if ext.critical {
                    out.note_unprocessed(ext.oid);
                }
                continue;
            };
            let bit = 1u8 << (known as u8);
            if seen & bit != 0 {
                return Err(Error::DuplicateExtension);
            }
            seen |= bit;
            if known
                .required_criticality()
                .is_some_and(|required| required != ext.critical)
            {
                out.wrong_criticality = out.wrong_criticality.saturating_add(1);
            }
            match known {
                KnownCrlExtension::AuthorityKeyIdentifier => {
                    out.authority_key_identifier = Some(
                        AuthorityKeyIdentifier::parse(ext.value).map_err(extension_error)?,
                    );
                }
                KnownCrlExtension::CrlNumber => {
                    out.crl_number = Some(parse_crl_number(ext.value).map_err(extension_error)?);
                }
                KnownCrlExtension::DeltaCrlIndicator => {
                    out.delta_base_crl_number =
                        Some(parse_crl_number(ext.value).map_err(extension_error)?);
                }
                KnownCrlExtension::IssuingDistributionPoint => {
                    out.issuing_distribution_point = Some(
                        IssuingDistributionPoint::parse(ext.value).map_err(extension_error)?,
                    );
                }
                KnownCrlExtension::FreshestCrl
                | KnownCrlExtension::IssuerAltName
                | KnownCrlExtension::AuthorityInfoAccess => {
                    if matches!(known, KnownCrlExtension::FreshestCrl) {
                        out.has_freshest_crl = true;
                    }
                    if ext.critical {
                        out.note_unprocessed(ext.oid);
                    }
                }
            }
        }
        Ok(out)
    }

    fn note_unprocessed(&mut self, oid: &'a [u8]) {
        self.unprocessed_critical = self.unprocessed_critical.saturating_add(1);
        if self.first_unprocessed_critical.is_none() {
            self.first_unprocessed_critical = Some(Oid(oid));
        }
    }
}

/// Decoded extensions of one revoked entry (RFC 5280 §5.3).
#[derive(Clone, Copy, Default)]
pub(crate) struct EntryExtensions<'a> {
    pub(crate) reason: Option<CrlReason>,
    pub(crate) invalidity_date: Option<i64>,
    pub(crate) certificate_issuer: Option<GeneralNames<'a>>,
    pub(crate) unprocessed_critical: Option<Oid<'a>>,
    pub(crate) wrong_criticality: bool,
}

impl<'a> EntryExtensions<'a> {
    /// Parses the content of an Extensions SEQUENCE.
    pub(crate) fn parse(list: &'a [u8]) -> Result<Self, Error> {
        let mut out = Self::default();
        let mut reader = ExtensionReader::new(list);
        while let Some(ext) = reader.next_extension()? {
            match ext.oid {
                EXT_REASON_CODE => {
                    if out.reason.is_some() {
                        return Err(Error::DuplicateExtension);
                    }
                    out.reason = Some(parse_reason(ext.value).map_err(extension_error)?);
                    out.wrong_criticality |= ext.critical;
                }
                EXT_INVALIDITY_DATE => {
                    if out.invalidity_date.is_some() {
                        return Err(Error::DuplicateExtension);
                    }
                    out.invalidity_date =
                        Some(parse_invalidity_date(ext.value).map_err(extension_error)?);
                    out.wrong_criticality |= ext.critical;
                }
                EXT_CERTIFICATE_ISSUER => {
                    if out.certificate_issuer.is_some() {
                        return Err(Error::DuplicateExtension);
                    }
                    out.certificate_issuer =
                        Some(parse_certificate_issuer(ext.value).map_err(extension_error)?);
                    // §5.3.3: this one must be critical.
                    out.wrong_criticality |= !ext.critical;
                }
                other => {
                    if ext.critical && out.unprocessed_critical.is_none() {
                        out.unprocessed_critical = Some(Oid(other));
                    }
                }
            }
        }
        Ok(out)
    }
}

/// One `Extension ::= SEQUENCE { extnID, critical DEFAULT FALSE, extnValue }`.
struct RawExtension<'a> {
    oid: &'a [u8],
    critical: bool,
    value: &'a [u8],
}

struct ExtensionReader<'a> {
    reader: Reader<'a>,
    remaining: u32,
}

impl<'a> ExtensionReader<'a> {
    const fn new(list: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(list),
            remaining: MAX_EXTENSIONS,
        }
    }

    fn next_extension(&mut self) -> Result<Option<RawExtension<'a>>, Error> {
        if self.reader.is_empty() {
            return Ok(None);
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::LimitExceeded)?;
        let mut r = Reader::new(self.reader.read_expected(TAG_SEQUENCE)?);
        let oid = r.read_expected(TAG_OID)?;
        let critical = read_default_false(&mut r, TAG_BOOLEAN)?;
        let value = r.read_expected(TAG_OCTET_STRING)?;
        r.finish()?;
        Ok(Some(RawExtension {
            oid,
            critical,
            value,
        }))
    }
}

/// Problems inside an extension value are reported as one error kind; work
/// limits keep their own.
fn extension_error(error: Error) -> Error {
    match error {
        Error::LimitExceeded => Error::LimitExceeded,
        _ => Error::InvalidExtension,
    }
}

/// Opens an extension value that must be exactly one SEQUENCE.
fn sequence(value: &[u8]) -> Result<Reader<'_>, Error> {
    let mut outer = Reader::new(value);
    let content = outer.read_expected(TAG_SEQUENCE)?;
    outer.finish()?;
    Ok(Reader::new(content))
}

/// Reads `BOOLEAN DEFAULT FALSE` carried under `tag`.
fn read_default_false(r: &mut Reader<'_>, tag: u8) -> Result<bool, Error> {
    match r.read_optional(tag)? {
        Some(content) => parse_boolean(content),
        None => Ok(false),
    }
}

/// `CRLNumber ::= INTEGER (0..MAX)`; also BaseCRLNumber.
fn parse_crl_number(value: &[u8]) -> Result<Integer<'_>, Error> {
    let mut r = Reader::new(value);
    let number = Integer::from_der_content(r.read_expected(TAG_INTEGER)?)?;
    r.finish()?;
    if number.is_negative() {
        return Err(Error::InvalidInteger);
    }
    Ok(number)
}

fn parse_reason(value: &[u8]) -> Result<CrlReason, Error> {
    let mut r = Reader::new(value);
    let content = r.read_expected(TAG_ENUMERATED)?;
    r.finish()?;
    match content {
        // One octet with the sign bit clear: 0..=127.
        [raw] if raw & 0x80 == 0 => Ok(CrlReason::from_raw(*raw)),
        _ => Err(Error::InvalidExtension),
    }
}

/// `InvalidityDate ::= GeneralizedTime`; UTCTime is not allowed here.
fn parse_invalidity_date(value: &[u8]) -> Result<i64, Error> {
    let mut r = Reader::new(value);
    let content = r.read_expected(TAG_GENERALIZED_TIME)?;
    r.finish()?;
    parse_generalized_time(content)
}

fn parse_certificate_issuer(value: &[u8]) -> Result<GeneralNames<'_>, Error> {
    let mut r = Reader::new(value);
    let content = r.read_expected(TAG_SEQUENCE)?;
    r.finish()?;
    GeneralNames::from_content(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_round_trip() {
        for raw in 0..=u8::MAX {
            assert_eq!(CrlReason::from_raw(raw).to_raw(), raw);
        }
        assert_eq!(CrlReason::from_raw(7), CrlReason::Unknown(7));
        assert_eq!(CrlReason::from_raw(11), CrlReason::Unknown(11));
    }

    #[test]
    fn reason_encoding() {
        assert_eq!(parse_reason(&[0x0A, 0x01, 0x01]), Ok(CrlReason::KeyCompromise));
        // INTEGER instead of ENUMERATED.
        assert!(parse_reason(&[0x02, 0x01, 0x01]).is_err());
        // Empty, two octets, negative, trailing data.
        assert!(parse_reason(&[0x0A, 0x00]).is_err());
        assert!(parse_reason(&[0x0A, 0x02, 0x00, 0x01]).is_err());
        assert!(parse_reason(&[0x0A, 0x01, 0x80]).is_err());
        assert!(parse_reason(&[0x0A, 0x01, 0x01, 0x00]).is_err());
    }

    #[test]
    fn reason_flags_use_their_own_numbering() {
        // 7 unused bits; 0x40 = bit 1 (keyCompromise), 0x80 of octet 2 = bit 8
        // (aACompromise).
        let flags = ReasonFlags::from_bit_string(&[0x07, 0x40, 0x80]).unwrap();
        assert_eq!(flags.bits(), 0b1_0000_0010);
        assert!(flags.contains(CrlReason::KeyCompromise));
        assert!(flags.contains(CrlReason::AaCompromise));
        assert!(!flags.contains(CrlReason::CaCompromise));
        assert!(!flags.contains(CrlReason::PrivilegeWithdrawn));
        // 0x01 = bit 7 (privilegeWithdrawn, whose CRLReason value is 9).
        let flags = ReasonFlags::from_bit_string(&[0x00, 0x01]).unwrap();
        assert!(flags.contains(CrlReason::PrivilegeWithdrawn));
        assert!(!flags.contains(CrlReason::Unknown(7)));
        assert!(!flags.contains(CrlReason::Unspecified));
        assert!(!flags.contains(CrlReason::RemoveFromCrl));
        // An empty flag set is valid DER.
        assert_eq!(ReasonFlags::from_bit_string(&[0x00]), Ok(ReasonFlags(0)));
        assert_eq!(ReasonFlags::from_bit_string(&[]), Err(Error::InvalidBitString));
    }

    #[test]
    fn issuing_distribution_point_fields() {
        let value = [
            0x30, 0x11, // SEQUENCE, 7 + 3 + 4 + 3 = 17 octets
            0xA0, 0x05, // [0] distributionPoint
            0xA0, 0x03, 0x86, 0x01, 0x75, // fullName { URI "u" }
            0x81, 0x01, 0xFF, // [1] onlyContainsUserCerts TRUE
            0x83, 0x02, 0x06, 0x40, // [3] onlySomeReasons { keyCompromise }
            0x84, 0x01, 0xFF, // [4] indirectCRL TRUE
        ];
        let idp = IssuingDistributionPoint::parse(&value).unwrap();
        assert_eq!(idp.distribution_point, Some(&[0xA0, 0x03, 0x86, 0x01, 0x75][..]));
        assert!(idp.only_contains_user_certs);
        assert!(!idp.only_contains_ca_certs);
        assert!(idp.indirect_crl);
        assert!(!idp.only_contains_attribute_certs);
        assert!(idp
            .only_some_reasons
            .is_some_and(|flags| flags.contains(CrlReason::KeyCompromise)));
        assert!(!idp.has_conflicting_scope());
    }

    #[test]
    fn issuing_distribution_point_rejects_bad_fields() {
        // Fields out of order: [2] before [1].
        assert!(IssuingDistributionPoint::parse(&[
            0x30, 0x06, 0x82, 0x01, 0xFF, 0x81, 0x01, 0xFF
        ])
        .is_err());
        // DistributionPointName with a tag that is neither [0] nor [1].
        assert!(IssuingDistributionPoint::parse(&[0x30, 0x04, 0xA0, 0x02, 0xA2, 0x00]).is_err());
        // Two names inside the explicit tag.
        assert!(IssuingDistributionPoint::parse(&[
            0x30, 0x06, 0xA0, 0x04, 0xA0, 0x00, 0xA0, 0x00
        ])
        .is_err());
        // Unknown trailing field [6].
        assert!(IssuingDistributionPoint::parse(&[0x30, 0x03, 0x86, 0x01, 0xFF]).is_err());
        // Empty SEQUENCE: forbidden for issuers, but decodable.
        assert_eq!(
            IssuingDistributionPoint::parse(&[0x30, 0x00]),
            Ok(IssuingDistributionPoint::default())
        );
    }

    #[test]
    fn conflicting_scope() {
        let mut idp = IssuingDistributionPoint {
            only_contains_ca_certs: true,
            ..IssuingDistributionPoint::default()
        };
        assert!(!idp.has_conflicting_scope());
        idp.only_contains_attribute_certs = true;
        assert!(idp.has_conflicting_scope());
        idp.only_contains_ca_certs = false;
        assert!(!idp.has_conflicting_scope());
        idp.only_contains_user_certs = true;
        assert!(idp.has_conflicting_scope());
    }

    #[test]
    fn authority_key_identifier_forms() {
        let aki = AuthorityKeyIdentifier::parse(&[0x30, 0x04, 0x80, 0x02, 0xAA, 0xBB]).unwrap();
        assert_eq!(aki.key_identifier, Some(&[0xAA, 0xBB][..]));
        assert!(aki.authority_cert_issuer.is_none());
        assert!(aki.authority_cert_serial.is_none());
        // Issuer and serial form: [1] { dNSName "a" }, [2] 5.
        let aki = AuthorityKeyIdentifier::parse(&[
            0x30, 0x08, 0xA1, 0x03, 0x82, 0x01, 0x61, 0x82, 0x01, 0x05,
        ])
        .unwrap();
        assert!(aki.key_identifier.is_none());
        assert!(aki.authority_cert_issuer.is_some());
        assert_eq!(aki.authority_cert_serial.and_then(|s| s.to_u64()), Some(5));
    }

    #[test]
    fn crl_number_rules() {
        assert_eq!(
            parse_crl_number(&[0x02, 0x01, 0x07]).map(|n| n.to_u64()),
            Ok(Some(7))
        );
        // INTEGER (0..MAX): -1 is out of range.
        assert_eq!(parse_crl_number(&[0x02, 0x01, 0xFF]), Err(Error::InvalidInteger));
        assert_eq!(parse_crl_number(&[0x02, 0x00]), Err(Error::InvalidInteger));
        assert_eq!(
            parse_crl_number(&[0x02, 0x01, 0x07, 0x00]),
            Err(Error::TrailingData)
        );
    }

    #[test]
    fn invalidity_date_must_be_generalized_time() {
        // 0x18 0x0F + 15 characters.
        let mut value = [0u8; 17];
        value[0] = 0x18;
        value[1] = 0x0F;
        value[2..].copy_from_slice(b"19700101000001Z");
        assert_eq!(parse_invalidity_date(&value), Ok(1));
        value[0] = 0x17;
        assert!(parse_invalidity_date(&value).is_err());
    }
}
