//! Judges proposals such as `aes256gcm16-prfsha384-ecp384`.
//!
//! The levels follow RFC 8247 for IKE, RFC 8221 for ESP and AH, and RFC 9395. Where
//! they allow something for old peers only, the finding is Low or Info.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::text;

/// What the proposal is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Ike,
    Esp,
    Ah,
}

/// Meaning of one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Cipher,
    /// 64-bit blocks.
    SmallBlock,
    /// DES with 56-bit keys.
    Broken,
    Null,
    /// Encryption and integrity in one.
    Combined,
    /// The same with an integrity value of 64 bits.
    CombinedShort,
    /// Integrity by AES-GMAC. For ESP, it stands for no encryption.
    Gmac,
    Integrity,
    IntegrityMd5,
    IntegritySha1,
    Prf,
    PrfMd5,
    PrfSha1,
    Group,
    GroupOld,
    GroupWeak,
    GroupBroken,
    /// The key exchange may be left out.
    NoGroup,
    /// Additional key exchanges and extended sequence numbers.
    Other,
    Unknown,
}

fn word(word: &[u8]) -> Word {
    // An additional key exchange (RFC 9370) cannot make the result weaker.
    if let [b'k', b'e', b'1'..=b'7', b'_', rest @ ..] = word {
        return match plain_word(rest) {
            Word::Group
            | Word::GroupOld
            | Word::GroupWeak
            | Word::GroupBroken
            | Word::NoGroup => Word::Other,
            _ => Word::Unknown,
        };
    }
    plain_word(word)
}

fn plain_word(word: &[u8]) -> Word {
    match word {
        b"null" => Word::Null,
        b"des" => Word::Broken,
        b"3des" | b"cast128" | b"blowfish" | b"blowfish128" | b"blowfish192" | b"blowfish256" => {
            Word::SmallBlock
        }
        b"chacha20poly1305" => Word::Combined,
        b"md5" | b"md5_128" => Word::IntegrityMd5,
        b"sha" | b"sha1" | b"sha1_160" => Word::IntegritySha1,
        b"aesxcbc" | b"aescmac" | b"sha256" | b"sha2_256" | b"sha256_96" | b"sha2_256_96"
        | b"sha384" | b"sha2_384" | b"sha512" | b"sha2_512" => Word::Integrity,
        b"prfmd5" => Word::PrfMd5,
        b"prfsha1" => Word::PrfSha1,
        b"prfaesxcbc" | b"prfaescmac" | b"prfsha256" | b"prfsha384" | b"prfsha512" => Word::Prf,
        b"modp512" | b"modp768" => Word::GroupBroken,
        b"modp1024" | b"modp1024s160" => Word::GroupWeak,
        b"modp1536" | b"modp2048s224" | b"modp2048s256" | b"ecp192" => Word::GroupOld,
        b"modp2048" | b"modp3072" | b"modp4096" | b"modp6144" | b"modp8192" | b"ecp224"
        | b"ecp256" | b"ecp384" | b"ecp521" | b"ecp224bp" | b"ecp256bp" | b"ecp384bp"
        | b"ecp512bp" | b"curve25519" | b"x25519" | b"curve448" | b"x448" | b"mlkem512"
        | b"mlkem768" | b"mlkem1024" => Word::Group,
        b"none" | b"modpnone" => Word::NoGroup,
        b"esn" | b"noesn" => Word::Other,
        _ => block_cipher(word),
    }
}

/// AES and Camellia with an optional key size and mode.
fn block_cipher(word: &[u8]) -> Word {
    let (is_aes, rest) = if let Some(rest) = word.strip_prefix(b"aes") {
        (true, rest)
    } else if let Some(rest) = word.strip_prefix(b"camellia") {
        (false, rest)
    } else {
        return Word::Unknown;
    };
    let mode = match rest {
        [] => return Word::Cipher,
        [b'1', b'2', b'8', mode @ ..]
        | [b'1', b'9', b'2', mode @ ..]
        | [b'2', b'5', b'6', mode @ ..] => mode,
        _ => return Word::Unknown,
    };
    let tag = match mode {
        b"" | b"ctr" => return Word::Cipher,
        b"gmac" if is_aes => return Word::Gmac,
        [b'g', b'c', b'm', tag @ ..] if is_aes => tag,
        [b'c', b'c', b'm', tag @ ..] => tag,
        _ => return Word::Unknown,
    };
    match tag {
        b"8" | b"64" => Word::CombinedShort,
        b"12" | b"16" | b"96" | b"128" => Word::Combined,
        _ => Word::Unknown,
    }
}

/// What a setting with proposals can be reported for, once each.
const FAULTS: [(FindingKind, Severity); 14] = [
    (FindingKind::NoEncryption, Severity::High),
    (FindingKind::NoIntegrity, Severity::High),
    (FindingKind::CipherBroken, Severity::High),
    (FindingKind::GroupBroken, Severity::High),
    (FindingKind::CipherSmallBlock, Severity::Medium),
    (FindingKind::GroupWeak, Severity::Medium),
    (FindingKind::AlgorithmUnknown, Severity::Medium),
    (FindingKind::ProposalIncomplete, Severity::Medium),
    (FindingKind::GroupOld, Severity::Low),
    (FindingKind::Md5, Severity::Low),
    (FindingKind::NoForwardSecrecy, Severity::Low),
    (FindingKind::Sha1, Severity::Info),
    (FindingKind::ShortTag, Severity::Info),
    // Never added here; the caller knows the version.
    (FindingKind::ProposalDefault, Severity::Info),
];

struct Faults([bool; FAULTS.len()]);

impl Faults {
    fn add(&mut self, kind: FindingKind) {
        for (is_there, (known, _)) in self.0.iter_mut().zip(&FAULTS) {
            *is_there |= *known == kind;
        }
    }

    fn has(&self, kind: FindingKind) -> bool {
        self.0
            .iter()
            .zip(&FAULTS)
            .any(|(is_there, (known, _))| *is_there && *known == kind)
    }
}

/// Parts of one proposal.
#[derive(Default)]
struct Parts {
    cipher: bool,
    null: bool,
    combined: bool,
    integrity: bool,
    prf: bool,
    group: bool,
    no_group: bool,
    unknown: bool,
}

/// Reports everything that the peer may choose from a list of proposals. Returns
/// whether the word `default` is one of them, which only `swanctl.conf` knows.
pub(crate) fn judge(
    proposals: &[u8],
    protocol: Protocol,
    knows_default: bool,
    place: Place,
    option: &'static str,
    report: &mut dyn Report,
) -> bool {
    let mut faults = Faults([false; FAULTS.len()]);
    for proposal in text::list(proposals) {
        if knows_default && proposal == b"default" {
            faults.add(FindingKind::ProposalDefault);
            // No version requires a key exchange for each new key by default.
            if protocol != Protocol::Ike {
                faults.add(FindingKind::NoForwardSecrecy);
            }
        } else {
            judge_one(proposal, protocol, &mut faults);
        }
    }
    let has_default = faults.has(FindingKind::ProposalDefault);
    for (is_there, (kind, severity)) in faults.0.into_iter().zip(FAULTS) {
        if is_there && kind != FindingKind::ProposalDefault {
            report.add(Finding::new(severity, kind).at(place).option(option));
        }
    }
    has_default
}

fn judge_one(proposal: &[u8], protocol: Protocol, faults: &mut Faults) {
    let mut has = Parts::default();
    for part in proposal.split(|byte| *byte == b'-') {
        match word(text::trim(part)) {
            Word::Cipher => has.cipher = true,
            Word::SmallBlock => {
                has.cipher = true;
                faults.add(FindingKind::CipherSmallBlock);
            }
            Word::Broken => {
                has.cipher = true;
                faults.add(FindingKind::CipherBroken);
            }
            Word::Null => has.null = true,
            Word::Combined => has.combined = true,
            Word::CombinedShort => {
                has.combined = true;
                faults.add(FindingKind::ShortTag);
            }
            Word::Gmac => {
                has.integrity = true;
                has.null |= protocol != Protocol::Ah;
            }
            Word::Integrity => has.integrity = true,
            Word::IntegrityMd5 => {
                has.integrity = true;
                faults.add(FindingKind::Md5);
            }
            Word::IntegritySha1 => {
                has.integrity = true;
                faults.add(FindingKind::Sha1);
            }
            Word::Prf => has.prf = true,
            Word::PrfMd5 => {
                has.prf = true;
                faults.add(FindingKind::Md5);
            }
            Word::PrfSha1 => {
                has.prf = true;
                faults.add(FindingKind::Sha1);
            }
            Word::Group => has.group = true,
            Word::GroupOld => {
                has.group = true;
                faults.add(FindingKind::GroupOld);
            }
            Word::GroupWeak => {
                has.group = true;
                faults.add(FindingKind::GroupWeak);
            }
            Word::GroupBroken => {
                has.group = true;
                faults.add(FindingKind::GroupBroken);
            }
            Word::NoGroup => has.no_group = true,
            Word::Other => {}
            Word::Unknown => {
                has.unknown = true;
                faults.add(FindingKind::AlgorithmUnknown);
            }
        }
    }

    let is_classic = has.cipher || has.null;
    let is_encrypted = is_classic || has.combined;
    let is_mixed = is_classic && has.combined;
    if protocol == Protocol::Ah || has.null {
        faults.add(FindingKind::NoEncryption);
    }
    if protocol != Protocol::Ike && (has.no_group || !has.group) {
        faults.add(FindingKind::NoForwardSecrecy);
    }
    // The unknown word may be what is missing.
    if has.unknown {
        return;
    }
    let is_incomplete = match protocol {
        Protocol::Ike => {
            !is_encrypted
                || is_mixed
                || has.no_group
                || !has.group
                || is_classic && !has.integrity
                || has.combined && !has.prf && !has.integrity
        }
        Protocol::Esp => !is_encrypted || is_mixed || has.prf,
        Protocol::Ah => is_encrypted || !has.integrity || has.prf,
    };
    if is_incomplete {
        faults.add(FindingKind::ProposalIncomplete);
    }
    if protocol == Protocol::Esp && is_classic && !has.integrity {
        faults.add(FindingKind::NoIntegrity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::vec::Vec;

    #[track_caller]
    fn check(protocol: Protocol, proposals: &str, codes: &[&str]) {
        let place = Place { file: 0, line: 1 };
        let mut findings = Findings::<16>::new();
        judge(proposals.as_bytes(), protocol, true, place, "ike", &mut findings);
        let found: Vec<_> = findings.iter().map(|finding| finding.kind.code()).collect();
        assert_eq!(found, codes, "{proposals}");
    }

    #[test]
    fn words() {
        for (text, meaning) in [
            ("aes", Word::Cipher),
            ("aes192", Word::Cipher),
            ("aes256ctr", Word::Cipher),
            ("camellia128", Word::Cipher),
            ("camellia256ccm16", Word::Combined),
            ("aes128gcm96", Word::Combined),
            ("aes128ccm64", Word::CombinedShort),
            ("aes256gmac", Word::Gmac),
            ("ke1_mlkem768", Word::Other),
            ("ke7_none", Word::Other),
            ("ke1_modp1024", Word::Other),
            ("ke1_aes128", Word::Unknown),
            ("ke8_mlkem768", Word::Unknown),
            ("ke1_ke2_x25519", Word::Unknown),
            ("aes512", Word::Unknown),
            ("aesctr", Word::Unknown),
            ("aes128gcm", Word::Unknown),
            ("aes128gcm10", Word::Unknown),
            ("camellia128gcm16", Word::Unknown),
            ("camellia128gmac", Word::Unknown),
            ("AES128", Word::Unknown),
            ("aes128!", Word::Unknown),
            ("", Word::Unknown),
        ] {
            assert_eq!(word(text.as_bytes()), meaning, "{text}");
        }
    }

    #[test]
    fn proposals_for_ike() {
        let ike = Protocol::Ike;
        for good in [
            "aes256gcm16-prfsha384-ecp384",
            "aes256-sha256-modp3072",
            "aes256-aes128-sha384-sha256-ecp384-x25519, chacha20poly1305-prfsha256-curve25519",
            "aes256gcm16-sha384-ecp384",
            "aes256gcm16-prfsha384-x25519-ke1_mlkem768",
            "default",
        ] {
            check(ike, good, &[]);
        }
        check(ike, "aes256-sha256-modp3072,3des-sha1-modp1024", &[
            "IPS-CIPHER-SMALL-BLOCK",
            "IPS-GROUP-WEAK",
            "IPS-SHA1",
        ]);
        check(ike, "des-md5-modp768", &["IPS-CIPHER-BROKEN", "IPS-GROUP-BROKEN", "IPS-MD5"]);
        check(ike, "aes128-sha256-prfmd5-modp1536", &["IPS-GROUP-OLD", "IPS-MD5"]);
        for incomplete in [
            "aes256gcm16-ecp384",
            "aes256-sha256",
            "aes256-prfsha256-ecp384",
            "sha256-ecp384",
            "aes256-aes256gcm16-sha256-ecp384",
            "aes256-sha256-ecp384-none",
        ] {
            check(ike, incomplete, &["IPS-PROPOSAL-INCOMPLETE"]);
        }
        check(ike, "null-sha256-ecp384", &["IPS-NO-ENCRYPTION"]);
        check(ike, "aes256-sha257-ecp384", &["IPS-ALGORITHM-UNKNOWN"]);
        check(ike, "aes256-sha256-ecp384,", &["IPS-ALGORITHM-UNKNOWN"]);
    }

    #[test]
    fn proposals_for_traffic() {
        let esp = Protocol::Esp;
        for good in ["aes256gcm16-ecp384", "aes256-sha256-modp3072-esn-noesn"] {
            check(esp, good, &[]);
        }
        check(esp, "default", &["IPS-NO-PFS"]);
        check(esp, "aes256gcm16", &["IPS-NO-PFS"]);
        check(esp, "aes256gcm16-ecp384-none", &["IPS-NO-PFS"]);
        check(esp, "aes256-ecp384", &["IPS-NO-INTEGRITY"]);
        check(esp, "null-sha256-ecp384", &["IPS-NO-ENCRYPTION"]);
        check(esp, "aes128gmac-ecp384", &["IPS-NO-ENCRYPTION"]);
        check(esp, "null-ecp384", &["IPS-NO-ENCRYPTION", "IPS-NO-INTEGRITY"]);
        check(esp, "aes256gcm16-prfsha256-ecp384", &["IPS-PROPOSAL-INCOMPLETE"]);
        check(esp, "ecp384", &["IPS-PROPOSAL-INCOMPLETE"]);
        check(esp, "aes128gcm8-ecp384", &["IPS-SHORT-TAG"]);

        let ah = Protocol::Ah;
        check(ah, "sha256-ecp384", &["IPS-NO-ENCRYPTION"]);
        check(ah, "aes128gmac-ecp384", &["IPS-NO-ENCRYPTION"]);
        check(ah, "aes128-sha256-ecp384", &["IPS-NO-ENCRYPTION", "IPS-PROPOSAL-INCOMPLETE"]);
    }

    #[test]
    fn default_is_a_word_of_one_format() {
        let place = Place { file: 0, line: 1 };
        let mut findings = Findings::<4>::new();
        let with = b"aes256-sha256-ecp384, default";
        assert!(judge(with, Protocol::Ike, true, place, "ike", &mut findings));
        assert!(findings.is_empty());
        assert!(!judge(with, Protocol::Ike, false, place, "ike", &mut findings));
        assert_eq!(findings.contains(FindingKind::AlgorithmUnknown), Some(true));
    }
}
