//! Reduces a password field to its state.
//!
//! Formats and ratings follow the manual page `crypt(5)` of libxcrypt 4.5.2
//! unless a comment names another source. Nothing here keeps, returns or
//! compares the text of a field, a salt or a cost parameter.

use core::fmt;
use core::ops::RangeInclusive;

use crate::{AccountFile, Severity};

/// How a password was hashed. Says nothing about the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashScheme {
    /// Traditional DES, 13 characters without prefix.
    Des,
    /// bigcrypt, DES in blocks, without prefix.
    BigCrypt,
    /// BSDi extended DES, `_`.
    BsdiDes,
    /// NT hash, `$3$`.
    Nt,
    /// MD5, `$1$`.
    Md5,
    /// Sun MD5, `$md5`.
    SunMd5,
    /// HMAC-SHA-1, `$sha1$`.
    Sha1,
    /// bcrypt, `$2a$`, `$2b$` or `$2y$`.
    Bcrypt,
    /// bcrypt with the sign extension bug of old versions, `$2x$`.
    BcryptBuggy,
    /// SHA-256, `$5$`.
    Sha256,
    /// SHA-512, `$6$`.
    Sha512,
    /// SM3, `$sm3$`.
    Sm3,
    /// scrypt, `$7$`.
    Scrypt,
    /// yescrypt, `$y$`.
    Yescrypt,
    /// GOST yescrypt, `$gy$`.
    GostYescrypt,
    /// SM3 yescrypt, `$sm3y$`.
    Sm3Yescrypt,
    /// Argon2id, `$argon2id$`.
    Argon2id,
    /// Argon2i, `$argon2i$`.
    Argon2i,
    /// Argon2d, `$argon2d$`.
    Argon2d,
}

impl HashScheme {
    /// Severity of using this scheme at all, whatever its cost.
    pub(crate) const fn weakness(self) -> Option<Severity> {
        match self {
            // The manual: feasible to find any passphrase (DES), almost any (NT),
            // may be even easier than DES (bigcrypt).
            Self::Des | Self::BigCrypt | Self::Nt => Some(Severity::High),
            // The manual: should not be used for new hashes. The bug of $2x$ is
            // described in musl 1.2.6, src/crypt/crypt_blowfish.c.
            Self::BsdiDes | Self::Md5 | Self::SunMd5 | Self::Sha1 | Self::BcryptBuggy => {
                Some(Severity::Medium)
            }
            // OWASP: use the Argon2id variant.
            Self::Argon2i | Self::Argon2d => Some(Severity::Low),
            Self::Bcrypt
            | Self::Sha256
            | Self::Sha512
            | Self::Sm3
            | Self::Scrypt
            | Self::Yescrypt
            | Self::GostYescrypt
            | Self::Sm3Yescrypt
            | Self::Argon2id => None,
        }
    }

    const fn support(self) -> Support {
        match self {
            // musl 1.2.6, src/crypt/crypt_r.c.
            Self::Des
            | Self::BsdiDes
            | Self::Md5
            | Self::Bcrypt
            | Self::BcryptBuggy
            | Self::Sha256
            | Self::Sha512 => Support::Common,
            Self::BigCrypt
            | Self::Nt
            | Self::SunMd5
            | Self::Sha1
            | Self::Sm3
            | Self::Scrypt
            | Self::Yescrypt
            | Self::GostYescrypt
            | Self::Sm3Yescrypt => Support::NotMusl,
            Self::Argon2id | Self::Argon2i | Self::Argon2d => Support::Unknown,
        }
    }
}

impl fmt::Display for HashScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Des => "traditional DES",
            Self::BigCrypt => "bigcrypt",
            Self::BsdiDes => "BSDi extended DES",
            Self::Nt => "NT",
            Self::Md5 => "MD5",
            Self::SunMd5 => "Sun MD5",
            Self::Sha1 => "SHA-1",
            Self::Bcrypt => "bcrypt",
            Self::BcryptBuggy => "bcrypt 2x",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
            Self::Sm3 => "SM3",
            Self::Scrypt => "scrypt",
            Self::Yescrypt => "yescrypt",
            Self::GostYescrypt => "GOST yescrypt",
            Self::Sm3Yescrypt => "SM3 yescrypt",
            Self::Argon2id => "Argon2id",
            Self::Argon2i => "Argon2i",
            Self::Argon2d => "Argon2d",
        })
    }
}

/// Rating of the cost parameter. The parameter itself is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cost {
    /// High enough, or without importance because the scheme is weak anyway.
    NoObjection,
    TooLow(Severity),
    /// The parameters are not decoded. OWASP names a minimum for scrypt, none
    /// for the yescrypt family.
    NotEvaluated,
}

/// Which implementations of `crypt()` can verify the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Support {
    /// musl 1.2.6 and libxcrypt 4.5.2.
    Common,
    /// Not musl 1.2.6. The manual of libxcrypt 4.5.2 lists the scheme.
    NotMusl,
    /// Neither of them.
    Unknown,
}

/// What is kept of a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HashInfo {
    pub(crate) scheme: HashScheme,
    pub(crate) cost: Cost,
    pub(crate) short_salt: bool,
    pub(crate) support: Support,
}

impl HashInfo {
    fn new(scheme: HashScheme, cost: Cost, salt: &[u8]) -> Self {
        Self {
            scheme,
            cost,
            short_salt: salt.len() < MIN_SALT_CHARS,
            support: scheme.support(),
        }
    }

    /// For schemes in which every salt has the same length, or none exists.
    const fn fixed(scheme: HashScheme, cost: Cost) -> Self {
        Self {
            scheme,
            cost,
            short_salt: false,
            support: scheme.support(),
        }
    }
}

/// State of a password field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasswordState {
    /// No password is needed.
    Empty,
    /// `x`: the password is in another file.
    Elsewhere,
    /// No password matches, and nothing else is in the field.
    Closed,
    /// No password matches, but there is text behind the mark, usually the hash
    /// that was valid before.
    LockedWithRemainder,
    /// A complete hash.
    Hash(HashInfo),
    /// None of the above.
    Unrecognised,
}

/// NIST SP 800-63B-4, section 3.1.1.2: at least 32 bits. A character carries 6
/// bits, so 5 characters are not enough.
const MIN_SALT_CHARS: usize = 6;

/// `crypt(3)`: used if the hash does not name a number of rounds.
const DEFAULT_ROUNDS: u32 = 5000;

/// This crate's own limit. The manuals only say that 5000 is too low, by "orders
/// of magnitude" according to `login.defs(5)`.
const MIN_ROUNDS: u32 = 100_000;

/// musl 1.2.6, `ROUNDS_MIN` and `ROUNDS_MAX` in src/crypt/crypt_sha256.c and
/// crypt_sha512.c.
const MUSL_ROUNDS: RangeInclusive<u32> = 1000..=9_999_999;

/// OWASP Password Storage Cheat Sheet, bcrypt.
const MIN_BCRYPT_COST: u32 = 10;

/// musl 1.2.6, `BF_crypt` in src/crypt/crypt_blowfish.c: the first digit has to
/// be 0 or 1.
const MUSL_MAX_BCRYPT_COST: u32 = 19;

/// Reduces a password field to its state.
pub(crate) fn classify(field: &[u8], file: AccountFile) -> PasswordState {
    match (file, field) {
        (_, b"") => PasswordState::Empty,
        (AccountFile::Passwd | AccountFile::Group, b"x") => PasswordState::Elsewhere,
        // sshd(8) recommends NP and *NP* to close an account for passwords only.
        (_, b"NP") | (AccountFile::Shadow, b"*NP*") => PasswordState::Closed,
        // passwd(5): the entry is on an NIS+ server.
        (_, b"*NP*") => PasswordState::Unrecognised,
        (_, b"*LK*") => PasswordState::Closed,
        // Before the locked fields, because the salt may contain `!` and `*`.
        _ if is_des(field) => {
            PasswordState::Hash(HashInfo::fixed(HashScheme::Des, Cost::NoObjection))
        }
        (_, [b'!' | b'*', ..]) => classify_locked(field),
        _ => parse_hash(field).map_or(PasswordState::Unrecognised, PasswordState::Hash),
    }
}

/// Whether the field can be a traditional DES hash: 2 characters of salt and 11
/// of hash.
///
/// The manual allows only `[./0-9A-Za-z]` in the salt. musl 1.2.6 takes any two
/// characters (`ascii_is_unsafe` in src/crypt/crypt_des.c) and copies them to its
/// result, so there a field that starts with `!`, `*` or `$` can be a valid hash.
/// With `_` in front, musl computes the longer BSDi form.
fn is_des(field: &[u8]) -> bool {
    field.len() == 13
        && field.first() != Some(&b'_')
        && field.get(2..).is_some_and(is_crypt_text)
}

/// Except for DES in musl, see [`is_des`], a hash never contains `!` or `*`.
fn classify_locked(field: &[u8]) -> PasswordState {
    let mut rest = field;
    while let [b'!' | b'*', tail @ ..] = rest {
        rest = tail;
    }
    if rest.is_empty() || rest == b"x" {
        PasswordState::Closed
    } else {
        PasswordState::LockedWithRemainder
    }
}

fn parse_hash(field: &[u8]) -> Option<HashInfo> {
    let Some(rest) = field.strip_prefix(b"$") else {
        return parse_other_des(field);
    };
    let (id, body) = split_once(rest, b'$')?;
    match id {
        b"1" => {
            let salt = parse_salted(body, 8, 22..=22)?;
            Some(HashInfo::new(HashScheme::Md5, Cost::NoObjection, salt))
        }
        b"2a" | b"2b" | b"2y" => parse_bcrypt(HashScheme::Bcrypt, body),
        b"2x" => parse_bcrypt(HashScheme::BcryptBuggy, body),
        b"3" => {
            let digest = body.strip_prefix(b"$")?;
            let complete = digest.len() == 32 && digest.iter().all(u8::is_ascii_hexdigit);
            complete.then_some(HashInfo::fixed(HashScheme::Nt, Cost::NoObjection))
        }
        b"5" => parse_sha_crypt(HashScheme::Sha256, 43, body),
        b"6" => parse_sha_crypt(HashScheme::Sha512, 86, body),
        // The manual gives 86 characters for a 256-bit hash; 43 would be enough.
        b"sm3" => parse_sha_crypt(HashScheme::Sm3, 86, body)
            .or_else(|| parse_sha_crypt(HashScheme::Sm3, 43, body)),
        b"7" => parse_scrypt(body),
        b"y" => parse_yescrypt(HashScheme::Yescrypt, body),
        b"gy" => parse_yescrypt(HashScheme::GostYescrypt, body),
        b"sm3y" => parse_yescrypt(HashScheme::Sm3Yescrypt, body),
        b"sha1" => {
            let (rounds, rest) = split_once(body, b'$')?;
            parse_number(rounds)?;
            // Wider than the manual, whose shortest form is longer than 160 bits.
            let salt = parse_salted(rest, 64, 20..=96)?;
            Some(HashInfo::new(HashScheme::Sha1, Cost::NoObjection, salt))
        }
        b"argon2id" => parse_argon2(HashScheme::Argon2id, body),
        b"argon2i" => parse_argon2(HashScheme::Argon2i, body),
        b"argon2d" => parse_argon2(HashScheme::Argon2d, body),
        _ if id == b"md5" || id.starts_with(b"md5,rounds=") => {
            // One or two separators between salt and hash.
            let hash = body.rsplit(|&byte| byte == b'$').next()?;
            let complete = body.len() > hash.len() && hash.len() == 22 && is_crypt_text(hash);
            complete.then_some(HashInfo::fixed(HashScheme::SunMd5, Cost::NoObjection))
        }
        _ => None,
    }
}

/// Schemes without `$`, except traditional DES.
fn parse_other_des(field: &[u8]) -> Option<HashInfo> {
    let scheme = if let Some(rest) = field.strip_prefix(b"_") {
        (rest.len() == 19 && is_crypt_text(rest)).then_some(HashScheme::BsdiDes)
    } else if is_crypt_text(field) {
        match field.len() {
            // 2 characters of salt and 11 for each block, at most 178.
            len @ 14..=178 if len % 11 == 2 => Some(HashScheme::BigCrypt),
            _ => None,
        }
    } else {
        None
    };
    scheme.map(|scheme| HashInfo::fixed(scheme, Cost::NoObjection))
}

fn parse_sha_crypt(scheme: HashScheme, hash_len: usize, body: &[u8]) -> Option<HashInfo> {
    // According to a comment in the musl source, the reference implementation
    // takes a malformed `rounds=` as part of the salt.
    let explicit = explicit_rounds(body);
    let (rounds, rest) = explicit.unwrap_or((DEFAULT_ROUNDS, body));
    let salt = parse_salted(rest, 16, hash_len..=hash_len)?;
    let cost = if rounds < DEFAULT_ROUNDS {
        Cost::TooLow(Severity::Medium)
    } else if rounds < MIN_ROUNDS {
        Cost::TooLow(Severity::Low)
    } else {
        Cost::NoObjection
    };
    let mut info = HashInfo::new(scheme, cost, salt);

    // musl refuses a malformed number and one that is too large. One that is too
    // small or starts with 0 is written differently in the result of `crypt()`,
    // which then never equals the stored hash.
    let malformed = explicit.is_none() && body.starts_with(b"rounds=");
    let rewritten = explicit.is_some() && body.starts_with(b"rounds=0");
    if malformed || rewritten || !MUSL_ROUNDS.contains(&rounds) {
        info.support = Support::NotMusl;
    }
    Some(info)
}

fn explicit_rounds(body: &[u8]) -> Option<(u32, &[u8])> {
    let (digits, rest) = split_once(body.strip_prefix(b"rounds=")?, b'$')?;
    Some((parse_number(digits)?, rest))
}

fn parse_bcrypt(scheme: HashScheme, body: &[u8]) -> Option<HashInfo> {
    let (digits, rest) = split_once(body, b'$')?;
    if digits.len() != 2 || rest.len() != 53 || !is_crypt_text(rest) {
        return None;
    }
    let log_rounds = parse_number(digits)?;
    let cost = match log_rounds {
        4..=31 if scheme == HashScheme::BcryptBuggy => Cost::NoObjection,
        cost @ 4..=31 if cost < MIN_BCRYPT_COST => Cost::TooLow(Severity::Medium),
        4..=31 => Cost::NoObjection,
        _ => return None,
    };
    let mut info = HashInfo::fixed(scheme, cost);
    if log_rounds > MUSL_MAX_BCRYPT_COST {
        info.support = Support::NotMusl;
    }
    Some(info)
}

fn parse_scrypt(body: &[u8]) -> Option<HashInfo> {
    let (head, hash) = split_once(body, b'$')?;
    let complete = head.len() <= 97 && is_crypt_text(head) && hash.len() == 43;
    if !complete || !is_crypt_text(hash) {
        return None;
    }
    // 11 characters of parameters come first.
    let salt = head.get(11..)?;
    Some(HashInfo::new(HashScheme::Scrypt, Cost::NotEvaluated, salt))
}

fn parse_yescrypt(scheme: HashScheme, body: &[u8]) -> Option<HashInfo> {
    let (parameters, rest) = split_once(body, b'$')?;
    let salt = parse_salted(rest, 86, 43..=43)?;
    let complete = !parameters.is_empty() && is_crypt_text(parameters) && is_crypt_text(salt);
    complete.then_some(HashInfo::new(scheme, Cost::NotEvaluated, salt))
}

/// `[v=N$]m=N,t=N,p=N$salt$hash`, the PHC string format.
fn parse_argon2(scheme: HashScheme, body: &[u8]) -> Option<HashInfo> {
    let body = match body.strip_prefix(b"v=") {
        Some(rest) => {
            let (version, rest) = split_once(rest, b'$')?;
            parse_number(version)?;
            rest
        }
        None => body,
    };
    let (parameters, rest) = split_once(body, b'$')?;
    let (salt, hash) = split_once(rest, b'$')?;
    if hash.is_empty() || !is_base64(hash) || !is_base64(salt) {
        return None;
    }

    let mut parameters = parameters.split(|&byte| byte == b',');
    let memory_kib = parse_number(parameters.next()?.strip_prefix(b"m=")?)?;
    let passes = parse_number(parameters.next()?.strip_prefix(b"t=")?)?;
    parse_number(parameters.next()?.strip_prefix(b"p=")?)?;
    if parameters.next().is_some() {
        return None;
    }

    // OWASP minimum configurations. Those with one or two passes are not for
    // Argon2i.
    let sufficient = match passes {
        0 => false,
        1 | 2 if scheme == HashScheme::Argon2i => false,
        1 => memory_kib >= 47_104,
        2 => memory_kib >= 19_456,
        3 => memory_kib >= 12_288,
        4 => memory_kib >= 9_216,
        _ => memory_kib >= 7_168,
    };
    let cost = if sufficient {
        Cost::NoObjection
    } else {
        Cost::TooLow(Severity::Medium)
    };
    Some(HashInfo::new(scheme, cost, salt))
}

/// `salt$hash`. Returns the salt if both parts have an accepted length.
fn parse_salted(
    text: &[u8],
    max_salt_len: usize,
    hash_len: RangeInclusive<usize>,
) -> Option<&[u8]> {
    let (salt, hash) = split_once(text, b'$')?;
    let complete =
        salt.len() <= max_salt_len && hash_len.contains(&hash.len()) && is_crypt_text(hash);
    complete.then_some(salt)
}

fn split_once(text: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|&byte| byte == separator)?;
    Some((text.get(..at)?, text.get(at + 1..)?))
}

/// Digits only. Values above `u32::MAX` become `u32::MAX`.
fn parse_number(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(digits.iter().fold(0u32, |value, &byte| {
        value
            .saturating_mul(10)
            .saturating_add(u32::from(byte.wrapping_sub(b'0')))
    }))
}

/// Characters of `[./0-9A-Za-z]`, which `crypt()` uses instead of Base64.
fn is_crypt_text(text: &[u8]) -> bool {
    text.iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/'))
}

/// Base64 without padding.
fn is_base64(text: &[u8]) -> bool {
    text.iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// A run of one character, so never the hash of a real password.
    fn z(len: usize) -> String {
        "z".repeat(len)
    }

    fn hash(field: &str) -> Option<HashInfo> {
        match classify(field.as_bytes(), AccountFile::Shadow) {
            PasswordState::Hash(info) => Some(info),
            _ => None,
        }
    }

    fn scheme(field: &str) -> Option<HashScheme> {
        hash(field).map(|info| info.scheme)
    }

    fn cost(field: &str) -> Option<Cost> {
        hash(field).map(|info| info.cost)
    }

    #[test]
    fn states_without_hash() {
        use AccountFile::{Group, Passwd, Shadow};
        use PasswordState::{Closed, Elsewhere, Empty, LockedWithRemainder, Unrecognised};
        let cases: [(&str, [PasswordState; 2]); 17] = [
            // field, state in passwd, state in shadow
            ("", [Empty, Empty]),
            ("x", [Elsewhere, Unrecognised]),
            ("X", [Unrecognised, Unrecognised]),
            ("x ", [Unrecognised, Unrecognised]),
            ("*", [Closed, Closed]),
            ("!", [Closed, Closed]),
            ("!!", [Closed, Closed]),
            ("!*", [Closed, Closed]),
            ("!x", [Closed, Closed]),
            ("*LK*", [Closed, Closed]),
            ("NP", [Closed, Closed]),
            ("*NP*", [Unrecognised, Closed]),
            ("!old", [LockedWithRemainder, LockedWithRemainder]),
            ("*old", [LockedWithRemainder, LockedWithRemainder]),
            ("secret", [Unrecognised, Unrecognised]),
            ("$", [Unrecognised, Unrecognised]),
            ("$new$zzzz", [Unrecognised, Unrecognised]),
        ];
        for (field, [in_passwd, in_shadow]) in cases {
            assert_eq!(classify(field.as_bytes(), Passwd), in_passwd, "{field}");
            assert_eq!(classify(field.as_bytes(), Group), in_passwd, "{field}");
            assert_eq!(classify(field.as_bytes(), Shadow), in_shadow, "{field}");
        }
    }

    fn complete_hashes() -> Vec<(String, HashScheme)> {
        use HashScheme::*;
        Vec::from([
            (z(13), Des),
            (z(24), BigCrypt),
            (z(178), BigCrypt),
            (format!("_{}", z(19)), BsdiDes),
            (format!("$3$${}", "f".repeat(32)), Nt),
            (format!("$1${}${}", z(8), z(22)), Md5),
            (format!("$md5${}$${}", z(8), z(22)), SunMd5),
            (format!("$md5,rounds=904${}${}", z(8), z(22)), SunMd5),
            (format!("$sha1$40000${}${}", z(8), z(28)), Sha1),
            (format!("$2a$10${}", z(53)), Bcrypt),
            (format!("$2b$10${}", z(53)), Bcrypt),
            (format!("$2y$10${}", z(53)), Bcrypt),
            (format!("$2x$10${}", z(53)), BcryptBuggy),
            (format!("$5${}${}", z(16), z(43)), Sha256),
            (format!("$6${}${}", z(16), z(86)), Sha512),
            (format!("$sm3${}${}", z(16), z(43)), Sm3),
            (format!("$sm3${}${}", z(16), z(86)), Sm3),
            (format!("$7${}${}", z(11 + 22), z(43)), Scrypt),
            (format!("$y${}${}${}", z(3), z(22), z(43)), Yescrypt),
            (format!("$gy${}${}${}", z(3), z(22), z(43)), GostYescrypt),
            (format!("$sm3y${}${}${}", z(3), z(22), z(43)), Sm3Yescrypt),
            (format!("$argon2id$v=19$m=65536,t=3,p=4${}${}", z(22), z(43)), Argon2id),
            (format!("$argon2i$v=19$m=65536,t=3,p=4${}${}", z(22), z(43)), Argon2i),
            (format!("$argon2d$m=65536,t=3,p=4${}${}", z(22), z(43)), Argon2d),
        ])
    }

    #[test]
    fn every_scheme_is_recognised() {
        for (field, expected) in complete_hashes() {
            assert_eq!(scheme(&field), Some(expected), "{expected}");
            let info = hash(&field).unwrap();
            assert!(!info.short_salt, "{expected}");
            for mark in ["!", "!!", "*"] {
                assert_eq!(
                    classify(format!("{mark}{field}").as_bytes(), AccountFile::Shadow),
                    PasswordState::LockedWithRemainder
                );
            }
        }
    }

    #[test]
    fn damaged_hashes_are_not_recognised() {
        for (field, expected) in complete_hashes() {
            // Outside every alphabet used for the last part.
            assert_eq!(scheme(&format!("{field}-")), None, "{expected}");
            assert_eq!(scheme(&format!("{field}$")), None, "{expected}");
            // These accept more than one length.
            let has_fixed_length = !matches!(
                expected,
                HashScheme::Sha1 | HashScheme::Argon2id | HashScheme::Argon2i | HashScheme::Argon2d
            );
            if has_fixed_length {
                assert_eq!(scheme(&format!("{field}z")), None, "{expected}");
                assert_eq!(scheme(&field[..field.len() - 1]), None, "{expected}");
            }
        }
        for len in [1, 12, 14, 23, 25, 177, 179, 189] {
            assert_eq!(scheme(&z(len)), None, "{len}");
        }
    }

    #[test]
    fn rounds() {
        let field = |rounds: &str| format!("$6${rounds}{}${}", z(8), z(86));
        let medium = Some(Cost::TooLow(Severity::Medium));
        let low = Some(Cost::TooLow(Severity::Low));
        assert_eq!(cost(&field("")), low);
        assert_eq!(cost(&field("rounds=1$")), medium);
        assert_eq!(cost(&field("rounds=4999$")), medium);
        assert_eq!(cost(&field("rounds=5000$")), low);
        assert_eq!(cost(&field("rounds=99999$")), low);
        assert_eq!(cost(&field("rounds=100000$")), Some(Cost::NoObjection));
        assert_eq!(cost(&field("rounds=99999999999$")), Some(Cost::NoObjection));
        // Part of the salt, which then has 8 + 8 characters: the default applies.
        assert_eq!(cost(&field("rounds=x")), low);
        // Without a salt, the hash would be taken for it.
        assert_eq!(cost(&format!("$6$rounds=4999${}", z(86))), None);
    }

    #[test]
    fn support() {
        let sha = |rounds: &str| format!("$5${rounds}{}${}", z(8), z(43));
        let support = |field: &str| hash(field).map(|info| info.support);
        for rounds in ["", "rounds=1000$", "rounds=9999999$"] {
            assert_eq!(support(&sha(rounds)), Some(Support::Common), "{rounds}");
        }
        for rounds in [
            "rounds=999$",
            "rounds=10000000$",
            "rounds=05000$",
            // Malformed, so part of the salt.
            "rounds=x",
            "rounds=5",
        ] {
            assert_eq!(support(&sha(rounds)), Some(Support::NotMusl), "{rounds}");
        }

        let bcrypt = |cost: u32| format!("$2b${cost}${}", z(53));
        assert_eq!(support(&bcrypt(19)), Some(Support::Common));
        assert_eq!(support(&bcrypt(20)), Some(Support::NotMusl));
    }

    #[test]
    fn musl_accepts_any_two_characters_as_des_salt() {
        // The last one is one character of two bytes.
        for salt in ["!z", "!!", "*z", "**", "$z", "$1", "z!", "z_", "- ", "\u{e9}"] {
            let field = format!("{salt}{}", z(11));
            assert_eq!(scheme(&field), Some(HashScheme::Des), "{salt}");
        }
        // One character too few or too many, or a wrong one in the hash.
        for field in [
            format!("!{}", z(11)),
            format!("!{}", z(13)),
            format!("!{}-", z(11)),
        ] {
            assert_eq!(
                classify(field.as_bytes(), AccountFile::Shadow),
                PasswordState::LockedWithRemainder
            );
        }
        // The prefix selects another scheme, for which the length is wrong.
        for field in [format!("_{}", z(12)), format!("$1${}", z(10))] {
            assert_eq!(scheme(&field), None);
        }
    }

    #[test]
    fn bcrypt_cost() {
        let field = |cost: &str| format!("$2b${cost}${}", z(53));
        assert_eq!(cost(&field("03")), None);
        assert_eq!(cost(&field("04")), Some(Cost::TooLow(Severity::Medium)));
        assert_eq!(cost(&field("09")), Some(Cost::TooLow(Severity::Medium)));
        assert_eq!(cost(&field("10")), Some(Cost::NoObjection));
        assert_eq!(cost(&field("31")), Some(Cost::NoObjection));
        assert_eq!(cost(&field("32")), None);
        assert_eq!(cost(&field("9")), None);
    }

    #[test]
    fn argon2_cost() {
        let judged = |variant: &str, memory: u32, passes: u32| {
            cost(&format!(
                "${variant}$v=19$m={memory},t={passes},p=1${}${}",
                z(22),
                z(43)
            ))
        };
        let medium = Some(Cost::TooLow(Severity::Medium));
        let minimum = [(1, 47_104), (2, 19_456), (3, 12_288), (4, 9_216), (5, 7_168), (9, 7_168)];
        for (passes, memory) in minimum {
            assert_eq!(judged("argon2id", memory, passes), Some(Cost::NoObjection));
            assert_eq!(judged("argon2id", memory - 1, passes), medium);
        }
        assert_eq!(judged("argon2id", 1_000_000, 0), medium);
        assert_eq!(judged("argon2i", 1_000_000, 2), medium);
        assert_eq!(judged("argon2i", 12_288, 3), Some(Cost::NoObjection));
    }

    #[test]
    fn short_salts() {
        let short = |field: String| hash(&field).map(|info| info.short_salt);
        for (len, expected) in [(0, true), (5, true), (6, false), (8, false)] {
            assert_eq!(short(format!("$1${}${}", z(len), z(22))), Some(expected));
            assert_eq!(short(format!("$6${}${}", z(len), z(86))), Some(expected));
            assert_eq!(short(format!("$7${}${}", z(11 + len), z(43))), Some(expected));
            assert_eq!(short(format!("$y$zzz${}${}", z(len), z(43))), Some(expected));
        }
        assert_eq!(short(format!("$1${}${}", z(9), z(22))), None);
        assert_eq!(short(format!("$6${}${}", z(17), z(86))), None);
    }

    #[test]
    fn nothing_of_the_field_is_kept() {
        for (field, _) in complete_hashes() {
            let other = field.replace("zzzz", "yyyy").replace("ffff", "0000");
            let state = classify(field.as_bytes(), AccountFile::Shadow);
            assert_eq!(state, classify(other.as_bytes(), AccountFile::Shadow));
            let printed = format!("{state:?}");
            assert!(!printed.contains("zz") && !printed.contains("ffff"));
        }
    }
}
