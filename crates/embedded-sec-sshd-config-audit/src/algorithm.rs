//! Lists of algorithms.
//!
//! The ratings follow `embedded-sec-ssh-policy`, which names a source for each.
//! `docs/design.md` lists the differences.

use crate::keyword::Keyword;
use crate::text::{Bytes, Parts, Token};
use crate::OpenSshVersion;

/// Which names a list holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    KeyExchange,
    Cipher,
    Mac,
    /// Host keys, user keys and signatures of certificates.
    Key,
}

/// From worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Rating {
    /// Discouraged by an RFC, or below a stated minimum strength.
    Weak,
    /// No longer enabled by default, or discouraged.
    Legacy,
    Unknown,
    Acceptable,
}

use Rating::{Acceptable, Legacy, Weak};

type Table = &'static [(&'static str, Rating)];

const KEY_EXCHANGE: Table = &[
    ("diffie-hellman-group1-sha1", Weak),
    ("diffie-hellman-group-exchange-sha1", Weak),
    ("rsa1024-sha1", Weak),
    ("diffie-hellman-group14-sha1", Legacy),
    ("sntrup4591761x25519-sha512@tinyssh.org", Legacy),
    ("diffie-hellman-group14-sha256", Acceptable),
    ("diffie-hellman-group16-sha512", Acceptable),
    ("diffie-hellman-group18-sha512", Acceptable),
    ("diffie-hellman-group-exchange-sha256", Acceptable),
    ("ecdh-sha2-nistp256", Acceptable),
    ("ecdh-sha2-nistp384", Acceptable),
    ("ecdh-sha2-nistp521", Acceptable),
    ("curve25519-sha256", Acceptable),
    ("curve25519-sha256@libssh.org", Acceptable),
    ("sntrup761x25519-sha512", Acceptable),
    ("sntrup761x25519-sha512@openssh.com", Acceptable),
    ("mlkem768x25519-sha256", Acceptable),
    ("mlkem768nistp256-sha256", Acceptable),
];

const CIPHERS: Table = &[
    ("none", Weak),
    ("3des-cbc", Weak),
    ("blowfish-cbc", Weak),
    ("cast128-cbc", Weak),
    ("arcfour", Weak),
    ("arcfour128", Weak),
    ("arcfour256", Weak),
    ("aes128-cbc", Legacy),
    ("aes192-cbc", Legacy),
    ("aes256-cbc", Legacy),
    ("rijndael-cbc@lysator.liu.se", Legacy),
    ("aes128-ctr", Acceptable),
    ("aes192-ctr", Acceptable),
    ("aes256-ctr", Acceptable),
    ("aes128-gcm@openssh.com", Acceptable),
    ("aes256-gcm@openssh.com", Acceptable),
    ("chacha20-poly1305@openssh.com", Acceptable),
];

const MACS: Table = &[
    ("none", Weak),
    ("hmac-md5", Legacy),
    ("hmac-md5-96", Legacy),
    ("hmac-sha1-96", Legacy),
    ("hmac-ripemd160", Legacy),
    ("hmac-ripemd160@openssh.com", Legacy),
    ("hmac-sha2-256-96", Legacy),
    ("hmac-sha2-512-96", Legacy),
    ("hmac-md5-etm@openssh.com", Legacy),
    ("hmac-md5-96-etm@openssh.com", Legacy),
    ("hmac-sha1-96-etm@openssh.com", Legacy),
    ("hmac-ripemd160-etm@openssh.com", Legacy),
    ("hmac-sha1", Acceptable),
    ("hmac-sha1-etm@openssh.com", Acceptable),
    ("hmac-sha2-256", Acceptable),
    ("hmac-sha2-256-etm@openssh.com", Acceptable),
    ("hmac-sha2-512", Acceptable),
    ("hmac-sha2-512-etm@openssh.com", Acceptable),
    ("umac-64@openssh.com", Acceptable),
    ("umac-64-etm@openssh.com", Acceptable),
    ("umac-128@openssh.com", Acceptable),
    ("umac-128-etm@openssh.com", Acceptable),
];

const KEYS: Table = &[
    ("ssh-rsa", Weak),
    ("ssh-dss", Weak),
    ("ssh-rsa-cert-v01@openssh.com", Weak),
    ("ssh-dss-cert-v01@openssh.com", Weak),
    ("ssh-rsa-cert-v00@openssh.com", Weak),
    ("ssh-dss-cert-v00@openssh.com", Weak),
    ("ssh-ed25519", Acceptable),
    ("ssh-ed25519-cert-v01@openssh.com", Acceptable),
    ("rsa-sha2-256", Acceptable),
    ("rsa-sha2-256-cert-v01@openssh.com", Acceptable),
    ("rsa-sha2-512", Acceptable),
    ("rsa-sha2-512-cert-v01@openssh.com", Acceptable),
    ("ecdsa-sha2-nistp256", Acceptable),
    ("ecdsa-sha2-nistp256-cert-v01@openssh.com", Acceptable),
    ("ecdsa-sha2-nistp384", Acceptable),
    ("ecdsa-sha2-nistp384-cert-v01@openssh.com", Acceptable),
    ("ecdsa-sha2-nistp521", Acceptable),
    ("ecdsa-sha2-nistp521-cert-v01@openssh.com", Acceptable),
    ("sk-ssh-ed25519@openssh.com", Acceptable),
    ("sk-ssh-ed25519-cert-v01@openssh.com", Acceptable),
    ("sk-ecdsa-sha2-nistp256@openssh.com", Acceptable),
    ("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", Acceptable),
    ("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", Acceptable),
    ("webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", Acceptable),
    ("ssh-mldsa44-ed25519", Acceptable),
    ("ssh-mldsa44-ed25519-cert", Acceptable),
];

/// The list that a keyword sets.
pub(crate) const fn family(keyword: Keyword) -> Option<Family> {
    Some(match keyword {
        Keyword::KexAlgorithms => Family::KeyExchange,
        Keyword::Ciphers => Family::Cipher,
        Keyword::Macs => Family::Mac,
        Keyword::HostKeyAlgorithms
        | Keyword::PubkeyAcceptedAlgorithms
        | Keyword::HostbasedAcceptedAlgorithms
        | Keyword::CaSignatureAlgorithms => Family::Key,
        _ => return None,
    })
}

const fn table(family: Family) -> Table {
    match family {
        Family::KeyExchange => KEY_EXCHANGE,
        Family::Cipher => CIPHERS,
        Family::Mac => MACS,
        Family::Key => KEYS,
    }
}

fn rate(family: Family, name: &str) -> Rating {
    let known = table(family).iter().find(|(known, _)| *known == name);
    if let Some((_, rating)) = known {
        return *rating;
    }
    // Names of RFC 4462 end with a mechanism. Only patched versions have them.
    if family == Family::KeyExchange && name.starts_with("gss-") && name.contains("-sha1-") {
        return Weak;
    }
    Rating::Unknown
}

/// The worst rating among the known names that a pattern matches.
fn rate_pattern(family: Family, pattern: &str) -> Rating {
    table(family)
        .iter()
        .filter(|(name, _)| matches(pattern.as_bytes(), name.as_bytes()))
        .map(|(_, rating)| *rating)
        .min()
        .unwrap_or(Rating::Unknown)
}

/// Compares a text with a pattern of `*` and `?`.
fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut at, mut position) = (0, 0);
    // Where to go on if the rest does not fit: after the last `*`, one byte
    // further in the text.
    let mut retry = None;
    while let Some(byte) = text.get(position) {
        match pattern.get(at) {
            Some(b'*') => {
                at += 1;
                retry = Some((at, position));
            }
            Some(expected) if *expected == b'?' || expected == byte => {
                at += 1;
                position += 1;
            }
            _ => {
                let Some((star, start)) = retry else {
                    return false;
                };
                at = star;
                position = start + 1;
                retry = Some((star, position));
            }
        }
    }
    let rest = pattern.get(at..).unwrap_or_default();
    rest.iter().all(|byte| *byte == b'*')
}

/// How a list relates to the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prefix {
    /// `+` or `^`: more names, the default stays.
    Add,
    /// `-`: patterns that are removed from the default.
    Remove,
}

/// What a list contains.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ListCheck {
    pub weak: u32,
    pub legacy: u32,
    pub unknown: u32,
    pub has_gap: bool,
    pub is_invalid: bool,
    pub uses_default: bool,
}

fn split_prefix<'a>(token: &Token<'a>) -> (Option<Prefix>, Bytes<'a>, OpenSshVersion) {
    let mut names = token.bytes();
    let (prefix, since) = match names.clone().next() {
        Some(b'+') => (Some(Prefix::Add), (7, 0)),
        Some(b'^') => (Some(Prefix::Add), (8, 1)),
        Some(b'-') => (Some(Prefix::Remove), (7, 5)),
        _ => (None, (0, 0)),
    };
    if prefix.is_some() {
        names.next();
    }
    (prefix, names, OpenSshVersion::new(since.0, since.1))
}

pub(crate) fn check(
    family: Family,
    token: &Token<'_>,
    version: Option<OpenSshVersion>,
) -> ListCheck {
    let (prefix, names, since) = split_prefix(token);
    let mut check = ListCheck {
        uses_default: prefix.is_some(),
        is_invalid: version.is_some_and(|version| version < since),
        ..ListCheck::default()
    };
    if prefix == Some(Prefix::Remove) {
        // sshd accepts any patterns here.
        return check;
    }
    check.is_invalid |= match names.clone().next() {
        None => true,
        // sshd stops at the empty entry and has found no cipher or MAC.
        Some(b',') => matches!(family, Family::Cipher | Family::Mac),
        Some(_) => false,
    };
    for name in Parts::new(names) {
        let rating = match name.as_str() {
            None => Rating::Unknown,
            Some("") => {
                check.has_gap = true;
                continue;
            }
            Some(name) if name.starts_with('!') => {
                check.is_invalid = true;
                continue;
            }
            Some(name) if name.contains(['*', '?']) => {
                // Only lists of key algorithms take patterns.
                check.is_invalid |= family != Family::Key;
                rate_pattern(family, name)
            }
            Some(name) => rate(family, name),
        };
        let count = match rating {
            Rating::Weak => &mut check.weak,
            Rating::Legacy => &mut check.legacy,
            Rating::Unknown => &mut check.unknown,
            Rating::Acceptable => continue,
        };
        *count = count.saturating_add(1);
    }
    check
}

/// `true` if a list with `-` removes this name. A pattern with `!` keeps it.
fn removes(patterns: Parts<'_>, name: &str) -> bool {
    let mut is_removed = false;
    for pattern in patterns {
        // No name is as long as a pattern that does not fit.
        let Some(pattern) = pattern.as_str() else {
            continue;
        };
        if let Some(pattern) = pattern.strip_prefix('!') {
            if matches(pattern.as_bytes(), name.as_bytes()) {
                return false;
            }
        } else if matches(pattern.as_bytes(), name.as_bytes()) {
            is_removed = true;
        }
    }
    is_removed
}

/// Weak and legacy names in the default of an upstream version from 6.0 on.
///
/// Not every one: with a `-` in front, versions from 7.5 on are the only ones
/// that matter, and for those the names are complete.
fn poor_defaults(keyword: Keyword, version: OpenSshVersion) -> &'static [&'static str] {
    let is_before = |major, minor| version < OpenSshVersion::new(major, minor);
    match keyword {
        Keyword::Ciphers if is_before(6, 7) => &["arcfour", "3des-cbc", "aes128-cbc"],
        Keyword::Macs if is_before(6, 7) => &["hmac-md5", "hmac-sha1-96"],
        Keyword::KexAlgorithms if is_before(6, 7) => &[
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group14-sha1",
        ],
        Keyword::KexAlgorithms if is_before(8, 2) => &["diffie-hellman-group14-sha1"],
        Keyword::HostKeyAlgorithms
        | Keyword::PubkeyAcceptedAlgorithms
        | Keyword::HostbasedAcceptedAlgorithms
            if is_before(7, 0) =>
        {
            &["ssh-rsa", "ssh-dss"]
        }
        Keyword::HostKeyAlgorithms
        | Keyword::PubkeyAcceptedAlgorithms
        | Keyword::HostbasedAcceptedAlgorithms
            if is_before(8, 8) =>
        {
            &["ssh-rsa", "ssh-rsa-cert-v01@openssh.com"]
        }
        Keyword::CaSignatureAlgorithms if is_before(8, 2) => &["ssh-rsa"],
        _ => &[],
    }
}

/// The worst rating among weak and legacy names of the default that remain in
/// use. `list` is the value of the keyword, if there is one.
pub(crate) fn worst_default(
    keyword: Keyword,
    version: OpenSshVersion,
    list: Option<&Token<'_>>,
) -> Option<Rating> {
    let family = family(keyword)?;
    let removed = list.and_then(|token| match split_prefix(token) {
        (Some(Prefix::Remove), patterns, _) => Some(Parts::new(patterns)),
        _ => None,
    });
    poor_defaults(keyword, version)
        .iter()
        .filter(|name| !removed.clone().is_some_and(|patterns| removes(patterns, name)))
        .map(|name| rate(family, name))
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Tokens;

    fn check_text(family: Family, list: &str) -> ListCheck {
        check(family, &token(list), None)
    }

    fn token(list: &str) -> Token<'_> {
        Tokens::new(list.as_bytes()).next().unwrap()
    }

    fn counts(family: Family, list: &str) -> (u32, u32, u32) {
        let check = check_text(family, list);
        assert!(!check.is_invalid && !check.has_gap, "{list}");
        (check.weak, check.legacy, check.unknown)
    }

    #[test]
    fn patterns() {
        for (pattern, text) in [
            ("", ""),
            ("*", ""),
            ("*", "abc"),
            ("a*c", "abbc"),
            ("a*c", "acac"),
            ("?b*", "ab"),
            ("*a*b*", "xxaxxb"),
            ("**", "a"),
        ] {
            assert!(matches(pattern.as_bytes(), text.as_bytes()), "{pattern} {text}");
        }
        for (pattern, text) in [("", "a"), ("?", ""), ("a*c", "ab"), ("ab", "abc"), ("*a?", "a")] {
            assert!(!matches(pattern.as_bytes(), text.as_bytes()), "{pattern} {text}");
        }
    }

    #[test]
    fn ratings() {
        use Family::{Cipher, Key, KeyExchange, Mac};
        assert_eq!(counts(Cipher, "aes256-ctr,3des-cbc,aes128-cbc,new"), (1, 1, 1));
        assert_eq!(counts(Cipher, "+aes128-cbc"), (0, 1, 0));
        // The names are compared exactly, as in sshd.
        assert_eq!(counts(Cipher, "AES256-CTR"), (0, 0, 1));
        assert_eq!(counts(Mac, "hmac-sha1,hmac-md5"), (0, 1, 0));
        assert_eq!(counts(KeyExchange, "curve25519-sha256"), (0, 0, 0));
        // Registered, but never part of OpenSSH, so sshd refuses them.
        let names = "diffie-hellman-group15-sha512,mlkem1024nistp384-sha384";
        assert_eq!(counts(KeyExchange, names), (0, 0, 2));
        assert_eq!(counts(KeyExchange, "gss-group14-sha1-x,gss-group16-sha512-x"), (1, 0, 1));
        assert_eq!(counts(Key, "ssh-ed25519,ssh-rsa"), (1, 0, 0));
        assert_eq!(counts(Key, "*"), (1, 0, 0));
        assert_eq!(counts(Key, "^ssh-r?a,rsa-sha2-*,other*"), (1, 0, 1));
        assert_eq!(counts(Cipher, "-3des-cbc,*"), (0, 0, 0));
    }

    #[test]
    fn forms_that_sshd_refuses() {
        for list in ["+", "^", "aes*", "!aes256-ctr", "+!aes256-ctr", ",aes256-ctr"] {
            assert!(check_text(Family::Cipher, list).is_invalid, "{list}");
        }
        assert!(!check_text(Family::KeyExchange, ",curve25519-sha256").is_invalid);
        assert!(check_text(Family::Key, "ssh-ed25519,!ssh-rsa").is_invalid);
        assert!(check_text(Family::Cipher, "aes256-ctr,,3des-cbc").has_gap);
        assert_eq!(check_text(Family::Cipher, "aes256-ctr,,3des-cbc").weak, 1);
        assert!(check_text(Family::Cipher, "aes256-ctr,").has_gap);

        let is_invalid = |list, major, minor| {
            let version = OpenSshVersion::new(major, minor);
            check(Family::Cipher, &token(list), Some(version)).is_invalid
        };
        assert!(is_invalid("+aes256-cbc", 6, 9) && !is_invalid("+aes256-cbc", 7, 0));
        assert!(is_invalid("-aes256-cbc", 7, 4) && !is_invalid("-aes256-cbc", 7, 5));
        assert!(is_invalid("^aes256-cbc", 8, 0) && !is_invalid("^aes256-cbc", 8, 1));
        assert!(!is_invalid("aes256-cbc", 6, 0));
    }

    #[test]
    fn defaults() {
        let worst = |keyword, major, minor, list: Option<&str>| {
            let version = OpenSshVersion::new(major, minor);
            worst_default(keyword, version, list.map(token).as_ref())
        };
        assert_eq!(worst(Keyword::Ciphers, 6, 6, None), Some(Weak));
        assert_eq!(worst(Keyword::Ciphers, 6, 7, None), None);
        assert_eq!(worst(Keyword::Macs, 6, 6, None), Some(Legacy));
        assert_eq!(worst(Keyword::KexAlgorithms, 6, 6, None), Some(Weak));
        assert_eq!(worst(Keyword::KexAlgorithms, 8, 1, None), Some(Legacy));
        assert_eq!(worst(Keyword::KexAlgorithms, 8, 2, None), None);
        assert_eq!(worst(Keyword::HostKeyAlgorithms, 8, 7, None), Some(Weak));
        assert_eq!(worst(Keyword::HostKeyAlgorithms, 8, 8, None), None);
        assert_eq!(worst(Keyword::CaSignatureAlgorithms, 8, 1, None), Some(Weak));
        assert_eq!(worst(Keyword::Port, 6, 0, None), None);

        let keys = |list| worst(Keyword::PubkeyAcceptedAlgorithms, 8, 0, Some(list));
        assert_eq!(keys("+ssh-dss"), Some(Weak));
        assert_eq!(keys("-ssh-rsa"), Some(Weak)); // The certificate stays.
        assert_eq!(keys("-ssh-rsa*"), None);
        assert_eq!(keys("-*,!ssh-rsa"), Some(Weak));
    }
}
