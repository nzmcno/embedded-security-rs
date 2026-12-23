//! Synthetic CRL fixtures. Everything here is invented: names, serials, key
//! identifier and signature octets. Nothing is signed.
#![allow(dead_code)]

/// 2026-01-01T00:00:00Z. 1970..2026 is 56 years with 14 leap days
/// (1972, 1976, …, 2024): 56 * 365 + 14 = 20_454 days, * 86_400.
pub const THIS_UPDATE: i64 = 1_767_225_600;
/// 2026-02-01T00:00:00Z: 31 days (2_678_400 s) later.
pub const NEXT_UPDATE: i64 = 1_769_904_000;
/// 2026-01-15T00:00:00Z: thisUpdate + 14 days, inside the validity window.
pub const NOW: i64 = THIS_UPDATE + 14 * 86_400;
/// 2025-12-01T00:00:00Z: thisUpdate - 31 days.
pub const REVOKED_AT_1: i64 = THIS_UPDATE - 31 * 86_400;
/// 2025-12-15T12:00:00Z: thisUpdate - 17 days + 12 hours.
pub const REVOKED_AT_2: i64 = THIS_UPDATE - 17 * 86_400 + 43_200;

/// A complete, clean v2 CRL written out by hand.
#[rustfmt::skip]
pub static HAND_BUILT: [u8; 184] = [
    0x30, 0x81, 0xB5,                         // CertificateList, 162 + 12 + 7 = 181
      0x30, 0x81, 0x9F,                       // TBSCertList, 159 octets
        0x02, 0x01, 0x01,                     // version 1 = v2                  [0..3)
        0x30, 0x0A,                           // signature                       [3..15)
          0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, // ecdsa-with-SHA256
        0x30, 0x16,                           // issuer Name, 22                 [15..39)
          0x31, 0x14,                         //   RDN, 20
            0x30, 0x12,                       //   attribute, 5 + 13 = 18
              0x06, 0x03, 0x55, 0x04, 0x03,   //   2.5.4.3 commonName
              0x0C, 0x0B,                     //   UTF8String, 11
                b'C', b'R', b'L', b' ', b'T', b'e', b's', b't', b' ', b'C', b'A',
        0x17, 0x0D,                           // thisUpdate UTCTime              [39..54)
          b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        0x17, 0x0D,                           // nextUpdate UTCTime              [54..69)
          b'2', b'6', b'0', b'2', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        0x30, 0x37,                           // revokedCertificates, 34 + 21 = 55 [69..126)
          0x30, 0x20,                         //   entry 0, 3 + 15 + 14 = 32
            0x02, 0x01, 0x05,                 //     serial 5
            0x17, 0x0D,                       //     revocationDate
              b'2', b'5', b'1', b'2', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
            0x30, 0x0C,                       //     crlEntryExtensions
              0x30, 0x0A,                     //       Extension, 5 + 5 = 10
                0x06, 0x03, 0x55, 0x1D, 0x15, //         2.5.29.21 reasonCode
                0x04, 0x03, 0x0A, 0x01, 0x01, //         ENUMERATED 1 keyCompromise
          0x30, 0x13,                         //   entry 1, 4 + 15 = 19
            0x02, 0x02, 0x00, 0x80,           //     serial 128 (sign octet needed)
            0x17, 0x0D,                       //     revocationDate
              b'2', b'5', b'1', b'2', b'1', b'5', b'1', b'2', b'0', b'0', b'0', b'0', b'Z',
        0xA0, 0x1F,                           // crlExtensions [0], 31           [126..159)
          0x30, 0x1D,                         //   Extensions, 17 + 12 = 29
            0x30, 0x0F,                       //     Extension, 5 + 10 = 15
              0x06, 0x03, 0x55, 0x1D, 0x23,   //       2.5.29.35 authorityKeyIdentifier
              0x04, 0x08,                     //       OCTET STRING, 8
                0x30, 0x06, 0x80, 0x04, 0x11, 0x22, 0x33, 0x44, // [0] keyIdentifier
            0x30, 0x0A,                       //     Extension, 5 + 5 = 10
              0x06, 0x03, 0x55, 0x1D, 0x14,   //       2.5.29.20 cRLNumber
              0x04, 0x03, 0x02, 0x01, 0x07,   //       INTEGER 7
      0x30, 0x0A,                             // signatureAlgorithm, 12
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
      0x03, 0x05, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, // signatureValue (dummy), 7
];

/// Offset of the TBSCertList content in [`HAND_BUILT`].
pub const TBS_CONTENT_START: usize = 6;
/// Length of the TBSCertList content in [`HAND_BUILT`].
pub const TBS_CONTENT_LEN: usize = 159;

pub const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
pub const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
pub const OID_SHA1_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
pub const OID_RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
pub const OID_MD5_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
pub const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
pub const OID_AKI: &[u8] = &[0x55, 0x1D, 0x23];
pub const OID_ISSUER_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x12];
pub const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
pub const OID_DELTA: &[u8] = &[0x55, 0x1D, 0x1B];
pub const OID_IDP: &[u8] = &[0x55, 0x1D, 0x1C];
pub const OID_FRESHEST: &[u8] = &[0x55, 0x1D, 0x2E];
pub const OID_REASON: &[u8] = &[0x55, 0x1D, 0x15];
pub const OID_INVALIDITY: &[u8] = &[0x55, 0x1D, 0x18];
pub const OID_CERT_ISSUER: &[u8] = &[0x55, 0x1D, 0x1D];
/// 2.999.1, from the arc reserved for examples: 2*40 + 999 = 1079 = 0x88 0x37.
pub const OID_PRIVATE: &[u8] = &[0x88, 0x37, 0x01];

pub const TRUE: [u8; 3] = [0x01, 0x01, 0xFF];

/// DER length octets for `len`.
pub fn len_bytes(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = (len as u32).to_be_bytes();
    let skip = bytes.iter().position(|&b| b != 0).unwrap_or(3);
    let mut out = vec![0x80 | (4 - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(len_bytes(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn alg(oid: &[u8]) -> Vec<u8> {
    tlv(0x30, &tlv(0x06, oid))
}

/// Name with one CN in the string type `tag` (0x0C UTF8String, 0x13 PrintableString).
pub fn name_as(tag: u8, cn: &str) -> Vec<u8> {
    let attribute = tlv(
        0x30,
        &[tlv(0x06, OID_CN), tlv(tag, cn.as_bytes())].concat(),
    );
    tlv(0x30, &tlv(0x31, &attribute))
}

pub fn name(cn: &str) -> Vec<u8> {
    name_as(0x0C, cn)
}

/// The CRL issuer used by every fixture unless a test changes it.
pub fn crl_issuer() -> Vec<u8> {
    name("CRL Test CA")
}

pub fn utc(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

pub fn gen_time(s: &str) -> Vec<u8> {
    tlv(0x18, s.as_bytes())
}

pub fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut content = tlv(0x06, oid);
    if critical {
        content.extend_from_slice(&TRUE);
    }
    content.extend(tlv(0x04, value));
    tlv(0x30, &content)
}

pub fn reason(code: u8) -> Vec<u8> {
    extension(OID_REASON, false, &[0x0A, 0x01, code])
}

/// Critical certificateIssuer entry extension with one directoryName.
pub fn certificate_issuer(name_der: &[u8]) -> Vec<u8> {
    extension(OID_CERT_ISSUER, true, &tlv(0x30, &tlv(0xA4, name_der)))
}

/// A revoked entry from raw parts; `serial` is DER INTEGER content.
pub fn entry_with(serial: &[u8], date: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    let mut content = tlv(0x02, serial);
    content.extend_from_slice(date);
    if !extensions.is_empty() {
        content.extend(tlv(0x30, &extensions.concat()));
    }
    tlv(0x30, &content)
}

pub fn entry(serial: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    entry_with(serial, &utc("251201000000Z"), extensions)
}

pub fn aki() -> Vec<u8> {
    extension(
        OID_AKI,
        false,
        &[0x30, 0x06, 0x80, 0x04, 0x11, 0x22, 0x33, 0x44],
    )
}

pub fn crl_number(n: u8) -> Vec<u8> {
    extension(OID_CRL_NUMBER, false, &[0x02, 0x01, n])
}

pub fn delta_indicator(base: u8) -> Vec<u8> {
    extension(OID_DELTA, true, &[0x02, 0x01, base])
}

/// Critical issuing distribution point with the given field elements.
pub fn idp(fields: &[u8]) -> Vec<u8> {
    extension(OID_IDP, true, &tlv(0x30, fields))
}

/// `[4] indirectCRL TRUE`.
pub const IDP_INDIRECT: [u8; 3] = [0x84, 0x01, 0xFF];

/// Builder for a synthetic CRL.
#[derive(Clone)]
pub struct CrlSpec {
    /// Content octets of the version INTEGER.
    pub version: Option<Vec<u8>>,
    pub tbs_algorithm: Vec<u8>,
    pub outer_algorithm: Vec<u8>,
    pub issuer: Vec<u8>,
    pub this_update: Vec<u8>,
    pub next_update: Option<Vec<u8>>,
    /// Encoded entries; empty means the field is absent.
    pub revoked: Vec<Vec<u8>>,
    /// Encoded extensions; empty means the field is absent.
    pub extensions: Vec<Vec<u8>>,
}

impl CrlSpec {
    /// The same CRL as [`HAND_BUILT`].
    pub fn clean() -> Self {
        Self {
            version: Some(vec![1]),
            tbs_algorithm: alg(OID_ECDSA_SHA256),
            outer_algorithm: alg(OID_ECDSA_SHA256),
            issuer: crl_issuer(),
            this_update: utc("260101000000Z"),
            next_update: Some(utc("260201000000Z")),
            revoked: vec![
                entry(&[0x05], &[reason(1)]),
                entry_with(&[0x00, 0x80], &utc("251215120000Z"), &[]),
            ],
            extensions: vec![aki(), crl_number(7)],
        }
    }

    pub fn with_entries(entries: Vec<Vec<u8>>) -> Self {
        Self {
            revoked: entries,
            ..Self::clean()
        }
    }

    /// The clean CRL plus one more CRL extension.
    pub fn with_extension(extension: Vec<u8>) -> Self {
        let mut spec = Self::clean();
        spec.extensions.push(extension);
        spec
    }

    pub fn tbs_content(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(version) = &self.version {
            out.extend(tlv(0x02, version));
        }
        out.extend_from_slice(&self.tbs_algorithm);
        out.extend_from_slice(&self.issuer);
        out.extend_from_slice(&self.this_update);
        if let Some(next_update) = &self.next_update {
            out.extend_from_slice(next_update);
        }
        if !self.revoked.is_empty() {
            out.extend(tlv(0x30, &self.revoked.concat()));
        }
        if !self.extensions.is_empty() {
            out.extend(tlv(0xA0, &tlv(0x30, &self.extensions.concat())));
        }
        out
    }

    pub fn build(&self) -> Vec<u8> {
        wrap(&self.tbs_content(), &self.outer_algorithm)
    }
}

/// Wraps TBSCertList content into a CertificateList with a dummy signature.
pub fn wrap(tbs_content: &[u8], outer_algorithm: &[u8]) -> Vec<u8> {
    let mut content = tlv(0x30, tbs_content);
    content.extend_from_slice(outer_algorithm);
    content.extend(tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC, 0xDD]));
    tlv(0x30, &content)
}
