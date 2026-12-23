//! Judges single values: ciphers, digests, TLS versions, addresses, paths, and the
//! headers of private keys.

use crate::text::Word;

/// How a cipher of the data channel is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cipher {
    /// No encryption.
    Off,
    /// Blocks of 64 bits.
    SmallBlocks,
    /// Blocks of 128 bits, or ChaCha20-Poly1305.
    Sound,
    Unknown,
}

/// OpenVPN accepts names of ciphers in any letter case, `none` only in lower case. Here
/// `NONE` counts as well.
pub(crate) fn cipher(name: Word<'_>) -> Cipher {
    let starts = |prefixes: &[&str]| prefixes.iter().any(|text| name.starts_with_any_case(text));
    if name.is_any_case("none") {
        Cipher::Off
    } else if starts(&[
        "bf-", "blowfish", "des-", "des3", "desx", "cast", "rc2-", "rc5-", "idea-", "gost89",
    ]) {
        Cipher::SmallBlocks
    } else if starts(&["aes-", "camellia-", "aria-", "seed-", "sm4-"])
        || name.is_any_case("chacha20-poly1305")
    {
        Cipher::Sound
    } else {
        Cipher::Unknown
    }
}

/// How a digest for packets is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Digest {
    /// No authentication.
    Off,
    Old,
    /// SHA-1 is among them. It is the default of OpenVPN, and as HMAC it has no known
    /// practical weakness.
    Sound,
    Unknown,
}

pub(crate) fn digest(name: Word<'_>) -> Digest {
    let starts = |prefixes: &[&str]| prefixes.iter().any(|text| name.starts_with_any_case(text));
    if name.is_any_case("none") {
        Digest::Off
    } else if starts(&["md4", "md5", "mdc2", "rsa-md4", "rsa-md5", "rsa-mdc2"]) {
        Digest::Old
    } else if starts(&["sha", "rsa-sha", "blake2", "sm3", "ripemd", "rmd160", "whirlpool"]) {
        Digest::Sound
    } else {
        Digest::Unknown
    }
}

/// Whether a TLS version is outdated. `None` if OpenVPN does not know it.
pub(crate) fn tls_is_old(version: Word<'_>) -> Option<bool> {
    if version.is("1.0") || version.is("1.1") {
        Some(true)
    } else if version.is("1.2") || version.is("1.3") {
        Some(false)
    } else {
        None
    }
}

/// Whether a list of TLS ciphers allows ciphers that protect badly or not at all.
/// Exclusions such as `!MD5` do not count as allowed.
pub(crate) fn tls_list_is_weak(list: Word<'_>) -> bool {
    const WEAK: [&str; 15] = [
        "null",
        "anon",
        "adh",
        "aecdh",
        "exp",
        "low",
        "rc4",
        "rc2",
        "des",
        "md5",
        "idea",
        "seclevel=0",
        "complementof",
        // Suites of TLS 1.3 without encryption, such as TLS_SHA256_SHA256.
        "tls_sha",
        "tls-sha",
    ];
    list.parts(b':')
        .filter(|item| !item.starts_with("!") && !item.starts_with("-"))
        .any(|item| {
            item.is_any_case("all") || WEAK.iter().any(|weak| item.contains_any_case(weak))
        })
}

/// `X.Y.Z` as `X * 10000 + Y * 100 + Z`, as OpenVPN counts versions. Whatever follows the
/// third number is ignored there as well.
pub(crate) fn version(word: Word<'_>) -> Option<u32> {
    let mut parts = word.as_str()?.splitn(3, '.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let rest = parts.next()?;
    let end = rest.find(|digit: char| !digit.is_ascii_digit());
    let patch: u32 = rest.get(..end.unwrap_or(rest.len()))?.parse().ok()?;
    major
        .checked_mul(10_000)?
        .checked_add(minor.checked_mul(100)?)?
        .checked_add(patch)
}

/// Whether an address is only on the device itself.
pub(crate) fn is_loopback(address: Word<'_>) -> bool {
    address.is("localhost")
        || address
            .as_str()
            .and_then(|text| text.parse::<core::net::IpAddr>().ok())
            .is_some_and(|address| address.is_loopback())
}

/// Whether a path is in a directory where every user can write.
pub(crate) fn is_temporary(path: Word<'_>) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/"]
        .iter()
        .any(|directory| path.starts_with(directory))
}

/// Whether the name of an environment variable stands for a password or token.
pub(crate) fn names_secret(name: Word<'_>) -> bool {
    ["pass", "secret", "token"]
        .iter()
        .any(|part| name.contains_any_case(part))
}

/// Whether a header for a proxy carries a login.
pub(crate) fn header_has_login(header: Word<'_>) -> bool {
    ["proxy-authorization", "authorization", "cookie"]
        .iter()
        .any(|name| header.starts_with_any_case(name))
}

/// The side that the certificate of the peer must belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Peer {
    Server,
    Client,
    /// Something else, or unclear.
    Other,
}

/// The parameter of `remote-cert-tls` and `ns-cert-type`.
pub(crate) fn peer(word: Word<'_>) -> Option<Peer> {
    if word.is("server") {
        Some(Peer::Server)
    } else if word.is("client") {
        Some(Peer::Client)
    } else {
        None
    }
}

/// The parameter of `remote-cert-eku`: the name that OpenSSL gives to the usage, or its
/// number.
pub(crate) fn extended_usage(word: Word<'_>) -> Peer {
    if word.is("TLS Web Server Authentication") || word.is("1.3.6.1.5.5.7.3.1") {
        Peer::Server
    } else if word.is("TLS Web Client Authentication") || word.is("1.3.6.1.5.5.7.3.2") {
        Peer::Client
    } else {
        Peer::Other
    }
}

/// Protection of a private key in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrivateKey {
    Plain,
    Encrypted,
}

fn contains(text: &[u8], part: &str) -> bool {
    text.windows(part.len().max(1))
        .any(|window| window == part.as_bytes())
}

/// The header of a private key in this line, also behind a comment sign.
pub(crate) fn key_header(line: &[u8]) -> Option<PrivateKey> {
    // Split, so that nobody takes this file for one with keys.
    let begin = concat!("-----BEG", "IN ");
    let end = concat!("PRIVATE", " KEY-----");
    if !contains(line, begin) || !contains(line, end) {
        None
    } else if contains(line, "ENCRYPTED") {
        Some(PrivateKey::Encrypted)
    } else {
        Some(PrivateKey::Plain)
    }
}

/// The least protected private key in a block.
pub(crate) fn private_key(content: &[u8]) -> Option<PrivateKey> {
    let mut found = None;
    let mut lines = content.split(|byte| *byte == b'\n').peekable();
    while let Some(line) = lines.next() {
        let Some(mut key) = key_header(line) else {
            continue;
        };
        // The older form says it in the line after the header.
        let next = lines.peek().copied().unwrap_or(&[]);
        if next.starts_with(b"Proc-Type:") && contains(next, "ENCRYPTED") {
            key = PrivateKey::Encrypted;
        }
        if key == PrivateKey::Plain {
            return Some(key);
        }
        found = Some(key);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::word;
    use std::format;

    #[test]
    fn ciphers_and_digests() {
        for (name, expected) in [
            ("none", Cipher::Off),
            ("BF-CBC", Cipher::SmallBlocks),
            ("DES-EDE3-CBC", Cipher::SmallBlocks),
            ("cast5-cbc", Cipher::SmallBlocks),
            ("AES-256-GCM", Cipher::Sound),
            ("aes-128-cbc", Cipher::Sound),
            ("CHACHA20-POLY1305", Cipher::Sound),
            ("CHACHA20", Cipher::Unknown),
            ("", Cipher::Unknown),
        ] {
            assert_eq!(cipher(word(name)), expected, "{name}");
        }
        for (name, expected) in [
            ("none", Digest::Off),
            ("MD5", Digest::Old),
            ("RSA-MD4", Digest::Old),
            ("SHA1", Digest::Sound),
            ("sha256", Digest::Sound),
            ("crc", Digest::Unknown),
        ] {
            assert_eq!(digest(word(name)), expected, "{name}");
        }
    }

    #[test]
    fn tls() {
        assert_eq!(tls_is_old(word("1.1")), Some(true));
        assert_eq!(tls_is_old(word("1.3")), Some(false));
        assert_eq!(tls_is_old(word("1")), None);
        for list in [
            "DEFAULT:aNULL",
            "ALL",
            "ALL:!aNULL",
            "TLS-RSA-WITH-RC4-128-MD5",
            "DEFAULT:COMPLEMENTOFDEFAULT",
            "TLS_AES_256_GCM_SHA384:TLS_SHA256_SHA256",
            "x@SECLEVEL=0",
        ] {
            assert!(tls_list_is_weak(word(list)), "{list}");
        }
        for list in [
            "DEFAULT:!EXP:!LOW:-RC4",
            "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
            "TLS_AES_256_GCM_SHA384",
        ] {
            assert!(!tls_list_is_weak(word(list)), "{list}");
        }
    }

    #[test]
    fn versions() {
        for (text, expected) in [
            ("2.3.6", 20_306),
            ("2.3.6x", 20_306),
            ("2.4.0.1", 20_400),
            ("2.400.0", 60_000),
            ("0.0.0", 0),
        ] {
            assert_eq!(version(word(text)), Some(expected), "{text}");
        }
        for text in ["2.4", "2.4.x", "2..4.1", "", "4294967295.0.0"] {
            assert_eq!(version(word(text)), None, "{text}");
        }
    }

    #[test]
    fn places() {
        for text in ["127.0.0.1", "127.8.0.1", "::1", "localhost"] {
            assert!(is_loopback(word(text)), "{text}");
        }
        for text in ["0.0.0.0", "10.8.0.1", "tunnel", "127.example.net", "::", ""] {
            assert!(!is_loopback(word(text)), "{text}");
        }
        assert!(is_temporary(word("/tmp/x")));
        assert!(!is_temporary(word("/etc/tmp/x")));
    }

    #[test]
    fn peers() {
        assert_eq!(peer(word("server")), Some(Peer::Server));
        assert_eq!(peer(word("Server")), None);
        assert_eq!(extended_usage(word("1.3.6.1.5.5.7.3.2")), Peer::Client);
        assert_eq!(extended_usage(word("codeSigning")), Peer::Other);
    }

    #[test]
    fn keys() {
        let begin = concat!("-----BEG", "IN ");
        let end = concat!("PRIVATE", " KEY-----");
        let header = |kind: &str| format!("{begin}{kind}{end}\n");
        let plain = header("RSA ");
        let encrypted = header("ENCRYPTED ");
        let older = format!("{plain}Proc-Type: 4,ENCRYPTED\nx");
        let find = |text: &str| private_key(text.as_bytes());
        assert_eq!(find(&plain), Some(PrivateKey::Plain));
        assert_eq!(find(&encrypted), Some(PrivateKey::Encrypted));
        assert_eq!(find(&older), Some(PrivateKey::Encrypted));
        assert_eq!(find(&format!("{encrypted}{plain}")), Some(PrivateKey::Plain));
        assert_eq!(find(&format!("{plain}{encrypted}")), Some(PrivateKey::Plain));
        assert_eq!(find("AAAA"), None);
        assert_eq!(key_header(format!("# {plain}").as_bytes()), Some(PrivateKey::Plain));
    }
}
