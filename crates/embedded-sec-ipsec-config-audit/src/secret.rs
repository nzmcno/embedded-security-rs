//! Judges secrets by their length and by whether they are printed in public
//! documentation. Nothing is tried or guessed.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};

/// What a secret is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// Pre-shared key for IKE. Who takes part in one attempt can test guesses at
    /// leisure.
    Shared,
    /// Post-quantum pre-shared key (RFC 8784).
    PostQuantum,
    /// Password of a user.
    Password,
    /// Hash of a password, which always has the same length.
    Hash,
    /// Password of a key file or a smart card.
    Unlock,
}

/// Bytes and characters that a secret should have. A random character of the usual
/// 64 stands for 6 bits: 22 of them for 128 bits, 43 for 256.
const fn recommended(purpose: Purpose) -> Option<(usize, usize, Severity)> {
    match purpose {
        Purpose::Shared => Some((16, 22, Severity::Medium)),
        Purpose::PostQuantum => Some((32, 43, Severity::Low)),
        Purpose::Password => Some((12, 12, Severity::Low)),
        Purpose::Hash | Purpose::Unlock => None,
    }
}

/// Fingerprints of the secrets that the manual pages and docs.strongswan.org print as
/// examples (read on 2026-12-23), without `0x` and `0s`, hexadecimal digits in lower
/// case. Fingerprints are enough to recognise them.
const PUBLISHED: [u64; 18] = [
    0x0481_7549_9CAC_8376,
    0x06F1_193E_63CE_F629,
    0x264B_7814_2EAA_DE21,
    0x3F64_4C53_C2ED_76D6,
    0x3FFA_97E3_7E23_2A82,
    0x5E54_475F_B517_DFFC,
    0x6080_C144_D9F2_14E2,
    0x64D7_06AB_8C11_512B,
    0x6616_08A8_CCF6_2F00,
    0x94C5_2677_CC71_273F,
    0xA325_4933_9E63_C1FE,
    0xAC77_953C_DAB4_E2AC,
    0xC343_4A02_372D_DC1C,
    0xC5D5_485A_4F1D_0DE7,
    0xC6E9_796A_975A_07F3,
    0xC7D3_307A_C85A_A734,
    0xD23E_1EB2_CE87_6F45,
    0xDF25_3045_9916_9382,
];

/// 64-bit FNV-1a. It is not a cryptographic hash and protects nothing here: the texts
/// behind the list are public.
fn fingerprint(bytes: impl Iterator<Item = u8>) -> u64 {
    bytes.fold(0xCBF2_9CE4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// Reports a secret, and counts it in `in_text`.
pub(crate) fn judge(
    secret: &[u8],
    purpose: Purpose,
    place: Place,
    option: &'static str,
    in_text: &mut Tally,
    report: &mut dyn Report,
) {
    if secret.is_empty() {
        let severity = match purpose {
            Purpose::Shared | Purpose::PostQuantum => Severity::High,
            Purpose::Password | Purpose::Hash => Severity::Medium,
            // The file has no password.
            Purpose::Unlock => return,
        };
        report.add(
            Finding::new(severity, FindingKind::SecretEmpty)
                .at(place)
                .option(option),
        );
        return;
    }
    in_text.add_line(place);
    let Some((severity, kind)) = weakness(secret, purpose, &PUBLISHED) else {
        return;
    };
    report.add(Finding::new(severity, kind).at(place).option(option));
}

fn weakness(
    secret: &[u8],
    purpose: Purpose,
    published: &[u64],
) -> Option<(Severity, FindingKind)> {
    if purpose == Purpose::Unlock {
        return None;
    }
    let malformed = Some((Severity::Medium, FindingKind::SecretMalformed));
    let is_known = |fingerprint| published.contains(&fingerprint);
    // Number of bytes for encoded secrets, else number of characters.
    let (bytes, characters) = match secret {
        [b'0', b'x', digits @ ..] => {
            if is_known(fingerprint(digits.iter().map(u8::to_ascii_lowercase))) {
                return Some((Severity::High, FindingKind::SecretPublished));
            }
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
                return malformed;
            }
            (Some(digits.len() / 2), 0)
        }
        [b'0', b's', encoded @ ..] => {
            if is_known(fingerprint(encoded.iter().copied())) {
                return Some((Severity::High, FindingKind::SecretPublished));
            }
            let Some(length) = base64_length(encoded) else {
                return malformed;
            };
            (Some(length), 0)
        }
        _ => {
            if is_known(fingerprint(secret.iter().copied())) {
                return Some((Severity::High, FindingKind::SecretPublished));
            }
            (None, characters(secret))
        }
    };
    let (enough_bytes, enough_characters, severity) = recommended(purpose)?;
    let is_short = bytes.map_or(characters < enough_characters, |bytes| bytes < enough_bytes);
    is_short.then_some((severity, FindingKind::SecretShort))
}

/// Number of bytes behind Base64. `None` if it is empty or cannot be decoded.
fn base64_length(encoded: &[u8]) -> Option<usize> {
    let end = encoded
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(encoded.len());
    let (digits, padding) = encoded.split_at_checked(end)?;
    let is_valid = !digits.is_empty()
        && digits.len() % 4 != 1
        && digits
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        && matches!(padding, b"" | b"=" | b"==");
    // Written so that it cannot overflow.
    is_valid.then_some(digits.len() / 4 * 3 + (digits.len() % 4).saturating_sub(1))
}

/// Number of characters. A backslash with the byte after it counts as one, and so
/// does a character of several bytes.
fn characters(secret: &[u8]) -> usize {
    let mut is_escaped = false;
    let mut count = 0;
    for byte in secret {
        if is_escaped {
            is_escaped = false;
            continue;
        }
        is_escaped = *byte == b'\\';
        if byte & 0xC0 != 0x80 {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_fingerprints() {
        // The start value, and the published value for one letter.
        assert_eq!(fingerprint([].into_iter()), 0xCBF2_9CE4_8422_2325);
        assert_eq!(fingerprint([b'a'].into_iter()), 0xAF63_DC4C_8601_EC8C);
        assert!(PUBLISHED.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn lengths() {
        let is_short = |text: &str, purpose| {
            weakness(text.as_bytes(), purpose, &[]).map(|(_, kind)| kind)
        };
        let short = Some(FindingKind::SecretShort);
        let malformed = Some(FindingKind::SecretMalformed);
        for (text, purpose, expected) in [
            ("a23456789012345678901", Purpose::Shared, short),
            ("a234567890123456789012", Purpose::Shared, None),
            ("a2345678901234567890\\\"", Purpose::Shared, short),
            ("0x0123456789abcdef0123456789ABCD", Purpose::Shared, short),
            ("0x0123456789abcdef0123456789ABCDEF", Purpose::Shared, None),
            ("0x0123456789abcdef0123456789ABCDEF", Purpose::PostQuantum, short),
            ("0x", Purpose::Shared, malformed),
            ("0x0g", Purpose::Shared, malformed),
            // 20 digits stand for 15 bytes, 22 for 16.
            ("0sAAAAAAAAAAAAAAAAAAAA", Purpose::Shared, short),
            ("0sAAAAAAAAAAAAAAAAAAAAAA==", Purpose::Shared, None),
            ("0sAAAAA", Purpose::Shared, malformed),
            ("0s", Purpose::Shared, malformed),
            ("0sAA=A", Purpose::Shared, malformed),
            ("12345678901", Purpose::Password, short),
            ("123456789012", Purpose::Password, None),
            ("1", Purpose::Hash, None),
            ("1", Purpose::Unlock, None),
        ] {
            assert_eq!(is_short(text, purpose), expected, "{text}");
        }
    }

    #[test]
    fn published_secrets() {
        let list = [fingerprint(b"abcdef01".iter().copied())];
        let is_known = |text: &str| {
            let found = weakness(text.as_bytes(), Purpose::Shared, &list);
            found == Some((Severity::High, FindingKind::SecretPublished))
        };
        assert!(is_known("abcdef01") && is_known("0xABCDEF01") && is_known("0sabcdef01"));
        assert!(!is_known("ABCDEF01") && !is_known("abcdef0") && !is_known("0sABCDEF01"));
    }

    #[test]
    fn empty_secrets() {
        let place = Place { file: 0, line: 1 };
        for (purpose, count) in [
            (Purpose::Shared, 1),
            (Purpose::Password, 1),
            (Purpose::Unlock, 0),
        ] {
            let mut findings = crate::finding::Findings::<2>::new();
            let mut in_text = Tally::NONE;
            judge(b"", purpose, place, "secret", &mut in_text, &mut findings);
            assert_eq!(findings.len(), count);
        }
    }
}
