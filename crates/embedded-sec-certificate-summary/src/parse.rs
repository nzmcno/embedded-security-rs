//! Certificate walker: RFC 5280 §4.1 structure over the bounded DER reader.
//!
//! ```text
//! Certificate     ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }
//! TBSCertificate  ::= SEQUENCE { version [0] EXPLICIT DEFAULT v1, serialNumber INTEGER,
//!                                signature AlgorithmIdentifier, issuer Name, validity Validity,
//!                                subject Name, subjectPublicKeyInfo, issuerUniqueID [1] OPTIONAL,
//!                                subjectUniqueID [2] OPTIONAL, extensions [3] EXPLICIT OPTIONAL }
//! ```
//! (structure summarised from RFC 5280 §4.1; not a verbatim copy of the module.)

use crate::bounded::BoundedBytes;
use crate::der::{
    parse_boolean, parse_unsigned, split_bit_string, Reader, Tlv, TAG_BIT_STRING, TAG_BOOLEAN,
    TAG_CONTEXT_0_CONSTRUCTED, TAG_CONTEXT_1_CONSTRUCTED, TAG_CONTEXT_1_PRIMITIVE,
    TAG_CONTEXT_2_CONSTRUCTED, TAG_CONTEXT_2_PRIMITIVE, TAG_CONTEXT_3_CONSTRUCTED,
    TAG_IA5_STRING, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_PRINTABLE_STRING, TAG_SEQUENCE,
    TAG_SET, TAG_TELETEX_STRING, TAG_UTF8_STRING, TAG_VISIBLE_STRING,
};
use crate::oid::{
    NamedCurve, PublicKeyAlgorithm, SignatureAlgorithm, AT_COMMON_NAME, EKU_ANY, EKU_CLIENT_AUTH,
    EKU_CODE_SIGNING, EKU_EMAIL_PROTECTION, EKU_OCSP_SIGNING, EKU_SERVER_AUTH, EKU_TIME_STAMPING,
    EXT_BASIC_CONSTRAINTS, EXT_EXTENDED_KEY_USAGE, EXT_KEY_USAGE, EXT_SUBJECT_ALT_NAME,
};
use crate::summary::{
    BasicConstraints, CertificateSummary, CertificateVersion, ExtendedKeyUsage, KeyUsage,
    NameSummary, PublicKeySummary, SubjectAltNames, Validity, MAX_EKU_ENTRIES, MAX_EXTENSIONS,
    MAX_NAME_ATTRIBUTES, MAX_SAN_ENTRIES,
};
use crate::time::parse_time;
use crate::Error;

/// GeneralName `[1] rfc822Name` (IMPLICIT IA5String).
const GN_RFC822_NAME: u8 = 0x81;
/// GeneralName `[2] dNSName` (IMPLICIT IA5String).
const GN_DNS_NAME: u8 = 0x82;
/// GeneralName `[6] uniformResourceIdentifier` (IMPLICIT IA5String).
const GN_URI: u8 = 0x86;
/// GeneralName `[7] iPAddress` (IMPLICIT OCTET STRING).
const GN_IP_ADDRESS: u8 = 0x87;

/// A decoded AlgorithmIdentifier (RFC 5280 §4.1.1.2).
#[derive(Debug, Clone, Copy)]
struct AlgorithmIdentifier<'a> {
    oid: &'a [u8],
    params: Option<Tlv<'a>>,
    raw: &'a [u8],
}

fn read_algorithm_identifier<'a>(r: &mut Reader<'a>) -> Result<AlgorithmIdentifier<'a>, Error> {
    let seq = r.read_tlv(TAG_SEQUENCE)?;
    let mut inner = Reader::new(seq.value);
    let oid = inner.read_expected(TAG_OID)?;
    let params = if inner.is_empty() {
        None
    } else {
        Some(inner.read_any()?)
    };
    inner.finish()?;
    Ok(AlgorithmIdentifier {
        oid,
        params,
        raw: seq.raw,
    })
}

/// Saturating `usize` → `u16` conversion for counters.
fn count_u16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// Parses one DER-encoded X.509 certificate into a fixed-size summary.
///
/// The whole input must be exactly one `Certificate`; trailing bytes are
/// rejected. No signature is verified and no chain is built.
///
/// # Errors
///
/// Returns an [`Error`] describing the first structural problem found. The
/// function never panics and performs work bounded by the input length and
/// the `MAX_*` constants.
pub fn parse_certificate(der: &[u8]) -> Result<CertificateSummary, Error> {
    let mut outer = Reader::new(der);
    let cert = outer.read_tlv(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut cert_reader = Reader::new(cert.value);
    let tbs = cert_reader.read_tlv(TAG_SEQUENCE)?;
    let outer_alg = read_algorithm_identifier(&mut cert_reader)?;
    let signature_value = cert_reader.read_expected(TAG_BIT_STRING)?;
    split_bit_string(signature_value)?;
    cert_reader.finish()?;

    let mut t = Reader::new(tbs.value);
    let version = match t.read_optional(TAG_CONTEXT_0_CONSTRUCTED)? {
        Some(explicit) => {
            let mut vr = Reader::new(explicit);
            let content = vr.read_expected(TAG_INTEGER)?;
            vr.finish()?;
            let raw = parse_unsigned(content).map_err(|_| Error::InvalidVersion)?;
            let raw = u8::try_from(raw).map_err(|_| Error::InvalidVersion)?;
            CertificateVersion::from_raw(raw)
        }
        None => CertificateVersion::V1,
    };
    let serial = t.read_expected(TAG_INTEGER)?;
    if serial.is_empty() {
        return Err(Error::InvalidInteger);
    }
    let inner_alg = read_algorithm_identifier(&mut t)?;
    let issuer = t.read_tlv(TAG_SEQUENCE)?;
    let validity = t.read_expected(TAG_SEQUENCE)?;
    let subject = t.read_tlv(TAG_SEQUENCE)?;
    let spki = t.read_expected(TAG_SEQUENCE)?;
    if matches!(
        t.peek_tag(),
        Some(TAG_CONTEXT_1_PRIMITIVE | TAG_CONTEXT_1_CONSTRUCTED)
    ) {
        t.read_any()?;
    }
    if matches!(
        t.peek_tag(),
        Some(TAG_CONTEXT_2_PRIMITIVE | TAG_CONTEXT_2_CONSTRUCTED)
    ) {
        t.read_any()?;
    }
    let extensions = t.read_optional(TAG_CONTEXT_3_CONSTRUCTED)?;
    t.finish()?;

    let mut summary = CertificateSummary {
        version,
        serial: BoundedBytes::from_slice(serial),
        signature_algorithm: SignatureAlgorithm::from_oid(outer_alg.oid),
        signature_algorithm_oid: BoundedBytes::from_slice(outer_alg.oid),
        signature_algorithms_match: outer_alg.raw == inner_alg.raw,
        issuer: summarize_name(issuer)?,
        subject: summarize_name(subject)?,
        validity: parse_validity(validity)?,
        public_key: summarize_public_key(spki)?,
        basic_constraints: None,
        key_usage: None,
        extended_key_usage: None,
        subject_alt_names: None,
        self_issued: issuer.raw == subject.raw,
        extension_count: 0,
        uninterpreted_critical_extensions: 0,
        fingerprint_sha256: None,
    };

    if let Some(explicit) = extensions {
        parse_extensions(explicit, &mut summary)?;
    }

    #[cfg(feature = "fingerprint")]
    {
        summary.fingerprint_sha256 = Some(crate::sha256_fingerprint(cert.raw));
    }

    Ok(summary)
}

fn parse_validity(content: &[u8]) -> Result<Validity, Error> {
    let mut r = Reader::new(content);
    let nb = r.read_any()?;
    let na = r.read_any()?;
    r.finish()?;
    Ok(Validity {
        not_before: parse_time(nb.tag, nb.value)?,
        not_after: parse_time(na.tag, na.value)?,
    })
}

const fn is_copied_string_tag(tag: u8) -> bool {
    matches!(
        tag,
        TAG_UTF8_STRING
            | TAG_PRINTABLE_STRING
            | TAG_TELETEX_STRING
            | TAG_IA5_STRING
            | TAG_VISIBLE_STRING
    )
}

/// Walks `Name ::= SEQUENCE OF SET OF AttributeTypeAndValue` (RFC 5280 §4.1.2.4).
fn summarize_name(name: Tlv<'_>) -> Result<NameSummary, Error> {
    let mut common_name = None;
    let mut attributes: usize = 0;
    let mut rdns = Reader::new(name.value);
    while !rdns.is_empty() {
        let set = rdns.read_expected(TAG_SET)?;
        let mut atvs = Reader::new(set);
        while !atvs.is_empty() {
            attributes = attributes.saturating_add(1);
            if attributes > MAX_NAME_ATTRIBUTES {
                return Err(Error::LimitExceeded);
            }
            let atv = atvs.read_expected(TAG_SEQUENCE)?;
            let mut ar = Reader::new(atv);
            let oid = ar.read_expected(TAG_OID)?;
            let value = ar.read_any()?;
            ar.finish()?;
            if oid == AT_COMMON_NAME && is_copied_string_tag(value.tag) {
                common_name = Some(BoundedBytes::from_slice(value.value));
            }
        }
    }
    Ok(NameSummary {
        raw: BoundedBytes::from_slice(name.raw),
        common_name,
        attribute_count: count_u16(attributes),
    })
}

/// Parses `SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }`.
fn summarize_public_key(spki: &[u8]) -> Result<PublicKeySummary, Error> {
    let mut r = Reader::new(spki);
    let alg = read_algorithm_identifier(&mut r)?;
    let key_bit_string = r.read_expected(TAG_BIT_STRING)?;
    r.finish()?;
    let (unused, key) = split_bit_string(key_bit_string)?;

    let algorithm = PublicKeyAlgorithm::from_oid(alg.oid);
    let mut curve = None;
    let key_bits = match algorithm {
        PublicKeyAlgorithm::Rsa | PublicKeyAlgorithm::RsaPss => {
            if unused != 0 {
                return Err(Error::InvalidBitString);
            }
            Some(rsa_modulus_bits(key)?)
        }
        PublicKeyAlgorithm::Ec => match alg.params {
            Some(p) if p.tag == TAG_OID => {
                let c = NamedCurve::from_oid(p.value);
                curve = Some(c);
                c.bits()
            }
            // implicitlyCA (NULL) or specifiedCurve: size not derived.
            _ => None,
        },
        PublicKeyAlgorithm::Ed25519 => Some(256),
        PublicKeyAlgorithm::Ed448 => Some(448),
        PublicKeyAlgorithm::Unknown => None,
    };

    Ok(PublicKeySummary {
        algorithm,
        algorithm_oid: BoundedBytes::from_slice(alg.oid),
        curve,
        key_bits,
    })
}

/// Bit length of the modulus in `RSAPublicKey ::= SEQUENCE { modulus INTEGER,
/// publicExponent INTEGER }` (RFC 3279 §2.3.1).
fn rsa_modulus_bits(key: &[u8]) -> Result<u32, Error> {
    let mut r = Reader::new(key);
    let seq = r.read_expected(TAG_SEQUENCE)?;
    r.finish()?;
    let mut kr = Reader::new(seq);
    let modulus = kr.read_expected(TAG_INTEGER)?;
    let exponent = kr.read_expected(TAG_INTEGER)?;
    kr.finish()?;
    if exponent.is_empty() {
        return Err(Error::InvalidInteger);
    }
    match modulus.first() {
        None => return Err(Error::InvalidInteger),
        Some(b) if b & 0x80 != 0 => return Err(Error::InvalidInteger),
        Some(_) => {}
    }
    let Some(start) = modulus.iter().position(|&b| b != 0) else {
        return Ok(0);
    };
    let significant = modulus.get(start..).unwrap_or(&[]);
    let Some(&first) = significant.first() else {
        return Ok(0);
    };
    let len = u32::try_from(significant.len()).map_err(|_| Error::InvalidInteger)?;
    // len >= 1; bits = 8 * (len - 1) + (8 - leading zeros of the first octet).
    len.saturating_sub(1)
        .checked_mul(8)
        .and_then(|b| b.checked_add(8 - first.leading_zeros()))
        .ok_or(Error::InvalidInteger)
}

/// Walks `extensions [3] EXPLICIT SEQUENCE OF Extension` (RFC 5280 §4.2).
fn parse_extensions(explicit: &[u8], summary: &mut CertificateSummary) -> Result<(), Error> {
    let mut outer = Reader::new(explicit);
    let list = outer.read_expected(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut r = Reader::new(list);
    let mut count: usize = 0;
    while !r.is_empty() {
        count = count.saturating_add(1);
        if count > MAX_EXTENSIONS {
            return Err(Error::LimitExceeded);
        }
        let ext = r.read_expected(TAG_SEQUENCE)?;
        let mut er = Reader::new(ext);
        let oid = er.read_expected(TAG_OID)?;
        let critical = match er.read_optional(TAG_BOOLEAN)? {
            Some(b) => parse_boolean(b)?,
            None => false,
        };
        let value = er.read_expected(TAG_OCTET_STRING)?;
        er.finish()?;

        match oid {
            EXT_BASIC_CONSTRAINTS => {
                if summary.basic_constraints.is_some() {
                    return Err(Error::DuplicateExtension);
                }
                summary.basic_constraints = Some(parse_basic_constraints(value, critical)?);
            }
            EXT_KEY_USAGE => {
                if summary.key_usage.is_some() {
                    return Err(Error::DuplicateExtension);
                }
                summary.key_usage = Some(parse_key_usage(value, critical)?);
            }
            EXT_EXTENDED_KEY_USAGE => {
                if summary.extended_key_usage.is_some() {
                    return Err(Error::DuplicateExtension);
                }
                summary.extended_key_usage = Some(parse_extended_key_usage(value, critical)?);
            }
            EXT_SUBJECT_ALT_NAME => {
                if summary.subject_alt_names.is_some() {
                    return Err(Error::DuplicateExtension);
                }
                summary.subject_alt_names = Some(parse_subject_alt_names(value, critical)?);
            }
            _ => {
                if critical {
                    summary.uninterpreted_critical_extensions =
                        summary.uninterpreted_critical_extensions.saturating_add(1);
                }
            }
        }
    }
    summary.extension_count = count_u16(count);
    Ok(())
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }`.
fn parse_basic_constraints(value: &[u8], critical: bool) -> Result<BasicConstraints, Error> {
    let mut r = Reader::new(value);
    let seq = r.read_expected(TAG_SEQUENCE)?;
    r.finish()?;
    let mut s = Reader::new(seq);
    let ca = match s.read_optional(TAG_BOOLEAN)? {
        Some(b) => parse_boolean(b)?,
        None => false,
    };
    let path_len = match s.read_optional(TAG_INTEGER)? {
        Some(i) => Some(u32::try_from(parse_unsigned(i)?).map_err(|_| Error::InvalidInteger)?),
        None => None,
    };
    s.finish()?;
    Ok(BasicConstraints {
        ca,
        path_len,
        critical,
    })
}

/// `KeyUsage ::= BIT STRING`; named bit 0 is the most significant bit of the
/// first data octet (X.690 §8.6.2.4). Bits beyond 15 are ignored.
fn parse_key_usage(value: &[u8], critical: bool) -> Result<KeyUsage, Error> {
    let mut r = Reader::new(value);
    let content = r.read_expected(TAG_BIT_STRING)?;
    r.finish()?;
    let (_unused, data) = split_bit_string(content)?;
    let mut bits: u16 = 0;
    for (byte_index, &byte) in data.iter().take(2).enumerate() {
        for bit in 0..8u32 {
            if byte & (0x80u8 >> bit) != 0 {
                // byte_index <= 1, so index <= 15 and the shift is in range.
                let index = if byte_index == 0 { bit } else { 8 + bit };
                bits |= 1u16 << index;
            }
        }
    }
    Ok(KeyUsage { bits, critical })
}

/// `ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId`.
fn parse_extended_key_usage(value: &[u8], critical: bool) -> Result<ExtendedKeyUsage, Error> {
    let mut r = Reader::new(value);
    let seq = r.read_expected(TAG_SEQUENCE)?;
    r.finish()?;
    let mut eku = ExtendedKeyUsage {
        critical,
        ..ExtendedKeyUsage::default()
    };
    let mut s = Reader::new(seq);
    let mut n: usize = 0;
    while !s.is_empty() {
        n = n.saturating_add(1);
        if n > MAX_EKU_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        match s.read_expected(TAG_OID)? {
            EKU_SERVER_AUTH => eku.server_auth = true,
            EKU_CLIENT_AUTH => eku.client_auth = true,
            EKU_CODE_SIGNING => eku.code_signing = true,
            EKU_EMAIL_PROTECTION => eku.email_protection = true,
            EKU_TIME_STAMPING => eku.time_stamping = true,
            EKU_OCSP_SIGNING => eku.ocsp_signing = true,
            EKU_ANY => eku.any = true,
            _ => eku.other_count = eku.other_count.saturating_add(1),
        }
    }
    Ok(eku)
}

/// `SubjectAltName ::= GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName`.
fn parse_subject_alt_names(value: &[u8], critical: bool) -> Result<SubjectAltNames, Error> {
    let mut r = Reader::new(value);
    let seq = r.read_expected(TAG_SEQUENCE)?;
    r.finish()?;
    let mut san = SubjectAltNames::new(critical);
    let mut s = Reader::new(seq);
    let mut n: usize = 0;
    while !s.is_empty() {
        n = n.saturating_add(1);
        if n > MAX_SAN_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        let name = s.read_any()?;
        match name.tag {
            GN_DNS_NAME => san.push_dns(name.value),
            GN_RFC822_NAME => san.email_count = san.email_count.saturating_add(1),
            GN_URI => san.uri_count = san.uri_count.saturating_add(1),
            GN_IP_ADDRESS => san.ip_count = san.ip_count.saturating_add(1),
            _ => san.other_count = san.other_count.saturating_add(1),
        }
    }
    san.total = count_u16(n);
    Ok(san)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_modulus_bit_lengths() {
        // SEQUENCE { INTEGER 0x00 0x80 0x00 (16 significant bits after sign octet), INTEGER 3 }
        let key = [0x30, 0x08, 0x02, 0x03, 0x00, 0x80, 0x00, 0x02, 0x01, 0x03];
        assert_eq!(rsa_modulus_bits(&key), Ok(16));
        // modulus 0x01 → 1 bit.
        let key = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03];
        assert_eq!(rsa_modulus_bits(&key), Ok(1));
        // modulus 0x00 → 0 bits (degenerate, reported as such).
        let key = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x03];
        assert_eq!(rsa_modulus_bits(&key), Ok(0));
        // negative modulus rejected.
        let key = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x03];
        assert_eq!(rsa_modulus_bits(&key), Err(Error::InvalidInteger));
        // empty exponent rejected.
        let key = [0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00];
        assert_eq!(rsa_modulus_bits(&key), Err(Error::InvalidInteger));
    }

    #[test]
    fn key_usage_bits() {
        // BIT STRING, 1 unused bit, 0x86 = 1000_0110: bits 0, 5, 6
        // (digitalSignature, keyCertSign, cRLSign).
        let value = [0x03, 0x02, 0x01, 0x86];
        let ku = parse_key_usage(&value, true).unwrap();
        assert_eq!(
            ku.bits,
            KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN
        );
        assert!(ku.critical);
        // Two data octets: 0x00 0x80 → bit 8 (decipherOnly).
        let value = [0x03, 0x03, 0x07, 0x00, 0x80];
        assert_eq!(parse_key_usage(&value, false).unwrap().bits, KeyUsage::DECIPHER_ONLY);
    }

    #[test]
    fn basic_constraints_forms() {
        // Empty SEQUENCE → cA false, no pathLen.
        let bc = parse_basic_constraints(&[0x30, 0x00], false).unwrap();
        assert!(!bc.ca);
        assert_eq!(bc.path_len, None);
        // cA TRUE, pathLen 0.
        let bc = parse_basic_constraints(&[0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00], true)
            .unwrap();
        assert!(bc.ca);
        assert_eq!(bc.path_len, Some(0));
        // Negative pathLen rejected.
        assert_eq!(
            parse_basic_constraints(&[0x30, 0x03, 0x02, 0x01, 0xFF], false),
            Err(Error::InvalidInteger)
        );
        // Trailing garbage after SEQUENCE rejected.
        assert_eq!(
            parse_basic_constraints(&[0x30, 0x00, 0x00], false),
            Err(Error::TrailingData)
        );
    }

    #[test]
    fn eku_flags() {
        let mut value = std::vec![0x30, 0x0A, 0x06, 0x08];
        value.extend_from_slice(EKU_SERVER_AUTH);
        let eku = parse_extended_key_usage(&value, false).unwrap();
        assert!(eku.server_auth);
        assert!(!eku.client_auth);
        assert_eq!(eku.other_count, 0);
    }

    #[test]
    fn san_counts_by_type() {
        // SEQUENCE { [2] "a.test", [7] 4 octets, [1] "x@y", [6] "u:" , [8] OID-ish }
        let value = [
            0x30, 0x17, //
            0x82, 0x06, b'a', b'.', b't', b'e', b's', b't', //
            0x87, 0x04, 192, 0, 2, 1, //
            0x81, 0x03, b'x', b'@', b'y', //
            0x86, 0x02, b'u', b':', //
        ];
        // Length check: 8 + 6 + 5 + 4 = 23 = 0x17.
        let san = parse_subject_alt_names(&value, false).unwrap();
        assert_eq!(san.total, 4);
        assert_eq!(san.dns_count, 1);
        assert_eq!(san.ip_count, 1);
        assert_eq!(san.email_count, 1);
        assert_eq!(san.uri_count, 1);
        assert_eq!(san.dns_names()[0].as_slice(), b"a.test");
    }
}
