//! Test-only DER writer used to build synthetic certificates.
//!
//! Every certificate produced here is synthetic: invented names under the
//! reserved `.test` TLD (RFC 2606), invented serials and a dummy signature
//! value. Nothing is signed and nothing is a real certificate.
#![allow(dead_code)]

pub const NULL: [u8; 2] = [0x05, 0x00];

// OID content octets (hand-derived; see src/oid.rs module docs).
pub const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
pub const OID_SHA1_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
pub const OID_SHA256_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
pub const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
pub const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
pub const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
pub const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
pub const OID_O: &[u8] = &[0x55, 0x04, 0x0A];
pub const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
pub const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
pub const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
/// 2.5.29.32 certificatePolicies (not interpreted by the crate).
pub const OID_CERT_POLICIES: &[u8] = &[0x55, 0x1D, 0x20];
pub const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub const OID_KP_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// DER length octets for `len` (short or minimal long form).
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

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

pub fn utc(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

pub fn gen_time(s: &str) -> Vec<u8> {
    tlv(0x18, s.as_bytes())
}

/// AlgorithmIdentifier with optional parameters TLV.
pub fn alg(oid_content: &[u8], params: Option<&[u8]>) -> Vec<u8> {
    match params {
        Some(p) => seq(&[&oid(oid_content), p]),
        None => seq(&[&oid(oid_content)]),
    }
}

/// Name with a single CN (UTF8String).
pub fn name_cn(cn: &[u8]) -> Vec<u8> {
    let atv = seq(&[&oid(OID_CN), &tlv(0x0C, cn)]);
    seq(&[&tlv(0x31, &atv)])
}

/// Name with O then CN, each in its own RDN.
pub fn name_o_cn(o: &[u8], cn: &[u8]) -> Vec<u8> {
    let o_atv = seq(&[&oid(OID_O), &tlv(0x13, o)]);
    let cn_atv = seq(&[&oid(OID_CN), &tlv(0x13, cn)]);
    seq(&[&tlv(0x31, &o_atv), &tlv(0x31, &cn_atv)])
}

/// SubjectPublicKeyInfo for an RSA key whose modulus has exactly `bits`
/// bits (`bits` must be a multiple of 8): content `00 80 00 .. 00`.
pub fn rsa_spki(bits: usize) -> Vec<u8> {
    let mut modulus = vec![0x00, 0x80];
    modulus.extend(std::iter::repeat(0u8).take(bits / 8 - 1));
    let rsa_key = seq(&[&tlv(0x02, &modulus), &tlv(0x02, &[0x01, 0x00, 0x01])]);
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(&rsa_key);
    seq(&[&alg(OID_RSA, Some(&NULL)), &tlv(0x03, &bit_string)])
}

/// SubjectPublicKeyInfo for an EC key on the named curve `curve`.
pub fn ec_spki(curve: &[u8]) -> Vec<u8> {
    let mut point = vec![0x00, 0x04];
    point.extend(std::iter::repeat(0x11u8).take(64));
    seq(&[&alg(OID_EC_PUBLIC_KEY, Some(&oid(curve))), &tlv(0x03, &point)])
}

/// SubjectPublicKeyInfo for an Ed25519 key (RFC 8410: no parameters).
pub fn ed25519_spki() -> Vec<u8> {
    let mut key = vec![0x00];
    key.extend(std::iter::repeat(0x22u8).take(32));
    seq(&[&alg(OID_ED25519, None), &tlv(0x03, &key)])
}

/// One Extension; `critical` is encoded only when true (DER DEFAULT rule).
pub fn extension(oid_content: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(oid_content), &[0x01, 0x01, 0xFF], &tlv(0x04, value)])
    } else {
        seq(&[&oid(oid_content), &tlv(0x04, value)])
    }
}

pub fn basic_constraints(ca: bool, path_len: Option<u8>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if ca {
        parts.push(vec![0x01, 0x01, 0xFF]);
    }
    if let Some(p) = path_len {
        parts.push(tlv(0x02, &[p]));
    }
    tlv(0x30, &parts.concat())
}

pub fn san_dns(names: &[&[u8]]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = names.iter().map(|n| tlv(0x82, n)).collect();
    tlv(0x30, &entries.concat())
}

/// Builder for a synthetic certificate.
#[derive(Clone)]
pub struct CertSpec {
    pub version: Option<Vec<u8>>,
    pub serial: Vec<u8>,
    pub tbs_sig_oid: Vec<u8>,
    pub outer_sig_oid: Vec<u8>,
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub not_before: Vec<u8>,
    pub not_after: Vec<u8>,
    pub spki: Vec<u8>,
    pub extensions: Vec<Vec<u8>>,
}

impl CertSpec {
    /// v3, RSA-2048, SHA-256 with RSA, issuer "Synthetic Test CA",
    /// subject "example.test", 2025-01-01 → 2026-01-01, SAN + BC + KU + EKU.
    pub fn leaf() -> Self {
        let eku = seq(&[&oid(OID_KP_SERVER_AUTH), &oid(OID_KP_CLIENT_AUTH)]);
        Self {
            version: Some(vec![0x02]),
            serial: vec![0x01, 0x02, 0x03, 0x04],
            tbs_sig_oid: OID_SHA256_RSA.to_vec(),
            outer_sig_oid: OID_SHA256_RSA.to_vec(),
            issuer: name_o_cn(b"Synthetic Org", b"Synthetic Test CA"),
            subject: name_cn(b"example.test"),
            not_before: utc("250101000000Z"),
            not_after: utc("260101000000Z"),
            spki: rsa_spki(2048),
            extensions: vec![
                extension(OID_BASIC_CONSTRAINTS, true, &basic_constraints(false, None)),
                // keyUsage: 5 unused bits, 0xA0 = digitalSignature | keyEncipherment.
                extension(OID_KEY_USAGE, true, &[0x03, 0x02, 0x05, 0xA0]),
                extension(OID_EXT_KEY_USAGE, false, &eku),
                extension(OID_SAN, false, &san_dns(&[b"example.test", b"www.example.test"])),
            ],
        }
    }

    pub fn tbs(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        if let Some(v) = &self.version {
            parts.push(tlv(0xA0, &tlv(0x02, v)));
        }
        parts.push(tlv(0x02, &self.serial));
        parts.push(alg(&self.tbs_sig_oid, Some(&NULL)));
        parts.push(self.issuer.clone());
        parts.push(seq(&[&self.not_before, &self.not_after]));
        parts.push(self.subject.clone());
        parts.push(self.spki.clone());
        if !self.extensions.is_empty() {
            parts.push(tlv(0xA3, &tlv(0x30, &self.extensions.concat())));
        }
        tlv(0x30, &parts.concat())
    }

    pub fn build(&self) -> Vec<u8> {
        let tbs = self.tbs();
        let outer_alg = alg(&self.outer_sig_oid, Some(&NULL));
        // Dummy signature value: nothing is signed.
        let signature = tlv(0x03, &[0x00, 0xAA, 0xBB, 0xCC, 0xDD]);
        tlv(0x30, &[tbs, outer_alg, signature].concat())
    }
}
