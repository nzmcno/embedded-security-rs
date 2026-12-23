//! Policy evaluation producing findings.

use crate::cipher::{
    classify_cipher_suite, BulkCipher, CipherSuiteInfo, IanaRecommendation, KeyExchange,
    MacAlgorithm,
};
use crate::facts::{
    CertificateContext, CertificateFacts, ChainPosition, NegotiatedParams, PublicKeyInfo,
    SignatureAlgorithm,
};
use crate::finding::{FindingKind, Findings};
use crate::group::{classify_named_group, GroupFamily};
use crate::hostname::{hostname_matches, validate_reference_hostname, ReferenceKind};
use crate::policy::TlsPolicy;
use crate::protocol::ProtocolVersion;
use crate::sigscheme::{classify_signature_scheme, SchemeHash};

/// Maximum number of presented DNS names compared against the reference
/// hostname (bounds work for hostile certificates with huge SAN lists).
pub const MAX_DNS_NAMES_CHECKED: usize = 256;

/// Maximum ALPN protocol identifier length (RFC 7301 §3.1).
const MAX_ALPN_LEN: usize = 255;

/// Evaluates negotiated session parameters and appends findings to `out`.
///
/// Never fails; unknown code points produce `Info` findings.
pub fn evaluate_session<const N: usize>(
    params: &NegotiatedParams<'_>,
    policy: &TlsPolicy,
    out: &mut Findings<N>,
) {
    let protocol = ProtocolVersion::from_wire(params.protocol_version);
    match protocol.rank() {
        None => {
            out.push(FindingKind::UnknownProtocol(params.protocol_version));
        }
        Some(rank) => {
            if protocol.is_deprecated() {
                out.push(FindingKind::DeprecatedProtocol(protocol));
            } else if let Some(min) = policy.min_protocol.rank() {
                if rank < min {
                    out.push(FindingKind::BelowMinimumProtocol(protocol));
                }
            }
        }
    }

    evaluate_cipher_suite(
        &classify_cipher_suite(params.cipher_suite),
        protocol,
        policy,
        out,
    );

    if let Some(group) = params.named_group {
        evaluate_named_group(group, policy, out);
    }

    if let Some(scheme) = params.signature_scheme {
        let info = classify_signature_scheme(scheme);
        if info.hash == SchemeHash::Unknown {
            out.push(FindingKind::UnknownSignatureScheme(scheme));
        } else if info.hash.is_weak() {
            out.push(FindingKind::WeakSignatureScheme(scheme));
        }
    }

    match params.alpn {
        Some(id) if id.is_empty() || id.len() > MAX_ALPN_LEN => {
            out.push(FindingKind::MalformedAlpn);
        }
        Some(_) => {}
        None => {
            if policy.require_alpn {
                out.push(FindingKind::AlpnMissing);
            }
        }
    }

    if policy.require_sni && !params.sni_present {
        out.push(FindingKind::SniMissing);
    }
}

/// Appends findings for one classified cipher suite negotiated under
/// `protocol`.
pub fn evaluate_cipher_suite<const N: usize>(
    suite: &CipherSuiteInfo,
    protocol: ProtocolVersion,
    policy: &TlsPolicy,
    out: &mut Findings<N>,
) {
    let code = suite.code;
    match suite.key_exchange {
        KeyExchange::Unknown => {
            out.push(FindingKind::UnknownCipherSuite(code));
            return;
        }
        KeyExchange::Signaling => {
            out.push(FindingKind::SignalingCipherSuite(code));
            return;
        }
        _ => {}
    }

    if let Some(rank) = protocol.rank() {
        let protocol_is_13 = rank >= 5;
        let suite_is_13 = suite.key_exchange == KeyExchange::Tls13;
        if protocol_is_13 != suite_is_13 {
            out.push(FindingKind::ProtocolCipherMismatch {
                protocol,
                cipher_suite: code,
            });
        }
    }

    if suite.cipher == BulkCipher::Null {
        out.push(FindingKind::NullCipher(code));
    }
    if suite.export {
        out.push(FindingKind::ExportCipher(code));
    }
    match suite.cipher {
        BulkCipher::Rc4 => {
            out.push(FindingKind::Rc4Cipher(code));
        }
        BulkCipher::Des => {
            out.push(FindingKind::DesCipher(code));
        }
        BulkCipher::TripleDes => {
            out.push(FindingKind::TripleDesCipher(code));
        }
        BulkCipher::Rc2 | BulkCipher::Idea => {
            out.push(FindingKind::ObsoleteCipher(code));
        }
        _ => {}
    }
    if suite.key_exchange == KeyExchange::Anonymous {
        out.push(FindingKind::AnonymousKeyExchange(code));
    }
    if suite.mac == MacAlgorithm::Md5 {
        out.push(FindingKind::Md5Mac(code));
    }
    if policy.flag_cbc_sha1
        && suite.cipher == BulkCipher::AesCbc
        && suite.mac == MacAlgorithm::Sha1
    {
        out.push(FindingKind::CbcWithSha1(code));
    }
    if policy.flag_no_forward_secrecy
        && matches!(
            suite.key_exchange,
            KeyExchange::Rsa | KeyExchange::EcdhStatic | KeyExchange::Psk
        )
    {
        out.push(FindingKind::NoForwardSecrecy(code));
    }
    if policy.flag_not_recommended && suite.iana != IanaRecommendation::Recommended {
        out.push(FindingKind::NotRecommendedCipherSuite(code));
    }
}

fn evaluate_named_group<const N: usize>(code: u16, policy: &TlsPolicy, out: &mut Findings<N>) {
    let info = classify_named_group(code);
    let minimum = match info.family {
        GroupFamily::Unknown => {
            out.push(FindingKind::UnknownNamedGroup(code));
            return;
        }
        GroupFamily::Ffdhe => policy.min_dh_bits,
        _ => policy.min_ec_bits,
    };
    let weak = match info.size_bits {
        Some(bits) if u32::from(bits) < minimum => {
            out.push(FindingKind::WeakNamedGroup { group: code, bits });
            true
        }
        _ => false,
    };
    if !weak && info.iana == IanaRecommendation::Discouraged {
        out.push(FindingKind::DiscouragedNamedGroup(code));
    }
}

/// Evaluates one certificate's metadata and appends findings to `out`.
///
/// Validity, key size and signature checks apply to every position, except
/// that the signature hash of a self-issued root is not assessed (its
/// signature is not relied upon). SAN, hostname, self-issued and CA-flag
/// checks apply to the leaf only. Nothing is cryptographically verified.
pub fn evaluate_certificate<const N: usize>(
    cert: &CertificateFacts<'_>,
    ctx: &CertificateContext<'_>,
    policy: &TlsPolicy,
    out: &mut Findings<N>,
) {
    let is_leaf = ctx.position == ChainPosition::Leaf;

    // Validity window (RFC 5280 §4.1.2.5: both bounds inclusive).
    if cert.not_after < cert.not_before {
        out.push(FindingKind::InvalidValidityPeriod);
    } else {
        let skew = i64::from(policy.clock_skew_secs);
        if ctx.now_unix > cert.not_after.saturating_add(skew) {
            out.push(FindingKind::Expired {
                not_after: cert.not_after,
                now: ctx.now_unix,
            });
        }
        if ctx.now_unix < cert.not_before.saturating_sub(skew) {
            out.push(FindingKind::NotYetValid {
                not_before: cert.not_before,
                now: ctx.now_unix,
            });
        }
        if is_leaf {
            if let Some(max_secs) = policy.max_leaf_validity_secs {
                // not_after >= not_before here; i128 avoids overflow for
                // extreme inputs.
                let diff = i128::from(cert.not_after) - i128::from(cert.not_before);
                let period_secs = u64::try_from(diff).unwrap_or(u64::MAX);
                if period_secs > max_secs {
                    out.push(FindingKind::ValidityTooLong {
                        period_secs,
                        max_secs,
                    });
                }
            }
        }
    }

    // Key strength.
    match cert.public_key {
        PublicKeyInfo::Rsa { bits } if bits < policy.min_rsa_bits => {
            out.push(FindingKind::ShortRsaKey {
                bits,
                min: policy.min_rsa_bits,
            });
        }
        PublicKeyInfo::Ec { bits } if bits < policy.min_ec_bits => {
            out.push(FindingKind::WeakEcKey {
                bits,
                min: policy.min_ec_bits,
            });
        }
        PublicKeyInfo::Unknown => {
            out.push(FindingKind::UnknownKeyAlgorithm);
        }
        _ => {}
    }

    // Signature algorithm (not meaningful for a self-issued trust anchor).
    let trust_anchor = ctx.position == ChainPosition::Root && cert.self_issued;
    if !trust_anchor {
        if cert.signature_algorithm == SignatureAlgorithm::Unknown {
            out.push(FindingKind::UnknownSignatureAlgorithm);
        } else if cert.signature_algorithm.has_weak_hash() {
            out.push(FindingKind::WeakSignatureHash(cert.signature_algorithm));
        } else if cert.signature_algorithm == SignatureAlgorithm::RsaPss {
            out.push(FindingKind::SignatureHashNotEvaluated);
        }
    }

    if !is_leaf {
        return;
    }

    if cert.is_ca {
        out.push(FindingKind::CaCertificateAsLeaf);
    }
    if cert.self_issued && !policy.allow_self_issued_leaf {
        out.push(FindingKind::SelfIssuedLeaf);
    }
    if policy.require_san && !cert.san_present {
        out.push(FindingKind::MissingSubjectAltName);
    }

    if let Some(host) = ctx.expected_hostname {
        match validate_reference_hostname(host) {
            Err(_) => {
                out.push(FindingKind::InvalidReferenceHostname);
            }
            Ok(ReferenceKind::IpLiteral) => {
                out.push(FindingKind::IpIdentityNotChecked);
            }
            Ok(ReferenceKind::DnsName) => {
                if !hostname_matches_certificate(cert, host, policy) {
                    if cert.dns_names_complete {
                        out.push(FindingKind::HostnameMismatch);
                    } else {
                        out.push(FindingKind::HostnameCheckInconclusive);
                    }
                }
            }
        }
    }
}

/// DNS-ID matching against SAN names, with optional CN-ID fallback only when
/// no SAN extension is present (RFC 6125 §6.4.4).
fn hostname_matches_certificate(
    cert: &CertificateFacts<'_>,
    host: &str,
    policy: &TlsPolicy,
) -> bool {
    if cert.san_present {
        return cert
            .dns_names
            .iter()
            .take(MAX_DNS_NAMES_CHECKED)
            .any(|pattern| hostname_matches(pattern, host));
    }
    if policy.allow_common_name_fallback {
        return cert.common_name.is_some_and(|cn| hostname_matches(cn, host));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatch_detection_for_tls13_suite_on_tls12() {
        let mut out = Findings::<8>::new();
        let policy = TlsPolicy::recommended();
        evaluate_cipher_suite(
            &classify_cipher_suite(0x1301),
            ProtocolVersion::Tls12,
            &policy,
            &mut out,
        );
        assert!(out.contains(&FindingKind::ProtocolCipherMismatch {
            protocol: ProtocolVersion::Tls12,
            cipher_suite: 0x1301
        }));
    }

    #[test]
    fn unknown_protocol_skips_mismatch_check() {
        let mut out = Findings::<8>::new();
        evaluate_cipher_suite(
            &classify_cipher_suite(0x1301),
            ProtocolVersion::Unknown(0x7F1C),
            &TlsPolicy::recommended(),
            &mut out,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn ffdhe_uses_dh_minimum() {
        let mut policy = TlsPolicy::recommended();
        let mut out = Findings::<4>::new();
        evaluate_named_group(0x0100, &policy, &mut out); // ffdhe2048
        assert!(out.is_empty());
        policy.min_dh_bits = 3072;
        evaluate_named_group(0x0100, &policy, &mut out);
        assert!(out.contains(&FindingKind::WeakNamedGroup {
            group: 0x0100,
            bits: 2048
        }));
    }

    #[test]
    fn weak_group_not_double_reported_as_discouraged() {
        let mut out = Findings::<4>::new();
        evaluate_named_group(19, &TlsPolicy::recommended(), &mut out); // secp192r1, IANA D
        assert_eq!(out.len(), 1);
        assert!(out.contains(&FindingKind::WeakNamedGroup { group: 19, bits: 192 }));
    }

    #[test]
    fn discouraged_but_large_enough_group() {
        let mut policy = TlsPolicy::recommended();
        policy.min_ec_bits = 160;
        let mut out = Findings::<4>::new();
        evaluate_named_group(19, &policy, &mut out);
        assert!(out.contains(&FindingKind::DiscouragedNamedGroup(19)));
    }
}
