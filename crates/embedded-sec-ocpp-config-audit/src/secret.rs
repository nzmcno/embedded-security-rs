//! Judges a password. What leaves this module is a list of flaws, never a character, a
//! length or a position.

/// Fewest bytes of a password in all versions.
const MIN_BYTES: usize = 16;

/// Most hexadecimal digits of `AuthorizationKey`.
const MAX_DIGITS: usize = 40;

/// Most characters of `BasicAuthPassword`. A station has to allow only 40 of them.
const MAX_CHARACTERS: usize = 64;

/// Longer passwords are too long in every version. Only their length is judged.
const MAX_JUDGED: usize = 128;

/// Shorter identities can be a part of a good password by chance.
const MIN_CONTAINED: usize = 6;

/// How a password is written.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Format {
    /// Hexadecimal digits, OCPP 1.6.
    Digits,
    /// Characters, OCPP 2.x.
    Text,
}

/// What is wrong with a password.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Flaws {
    pub short: bool,
    pub format: bool,
    pub simple: bool,
}

/// Bytes that hexadecimal digits stand for.
struct Decoded {
    bytes: [u8; MAX_JUDGED / 2],
    len: usize,
}

impl Decoded {
    /// `None` if the text is empty, too long, or not made of pairs of digits.
    fn new(text: &str) -> Option<Self> {
        if text.is_empty() || text.len() > MAX_JUDGED || text.len() % 2 != 0 {
            return None;
        }
        let mut decoded = Self {
            bytes: [0; MAX_JUDGED / 2],
            len: text.len() / 2,
        };
        for (slot, pair) in decoded.bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
            *slot = pair
                .iter()
                .try_fold(0_u8, |byte, digit| Some((byte << 4) | digit_value(*digit)?))?;
        }
        Some(decoded)
    }

    fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

fn digit_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Judges length, characters and simple patterns. No flaw does not mean that it is random.
pub(crate) fn flaws(password: &str, format: Format) -> Flaws {
    let decoded = match format {
        Format::Digits => Decoded::new(password),
        Format::Text => None,
    };
    let bytes = decoded.as_ref().map_or(password.len(), |decoded| decoded.len);
    let wrong_format = match format {
        Format::Digits => decoded.is_none() || password.len() > MAX_DIGITS,
        Format::Text => password.len() > MAX_CHARACTERS || !password.bytes().all(is_allowed),
    };
    Flaws {
        short: bytes < MIN_BYTES,
        format: wrong_format,
        simple: is_simple(password.as_bytes())
            || decoded.is_some_and(|decoded| is_simple(decoded.bytes())),
    }
}

/// Characters of `passwordString`.
fn is_allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"*-_=:+|@.".contains(&byte)
}

/// Few different characters, a repeated part, or mostly steps of one up or down.
fn is_simple(text: &[u8]) -> bool {
    if text.is_empty() || text.len() > MAX_JUDGED {
        return false;
    }
    let mut seen = [false; 256];
    for byte in text {
        if let Some(value) = seen.get_mut(usize::from(byte.to_ascii_lowercase())) {
            *value = true;
        }
    }
    let different = seen.iter().filter(|value| **value).count();
    let repeats = (1..=text.len() / 2).any(|period| {
        text.iter()
            .zip(text.iter().skip(period))
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    });
    let steps = text
        .iter()
        .zip(text.iter().skip(1))
        .filter(|(a, b)| a.abs_diff(**b) <= 1)
        .count();
    // At least three quarters of the pairs.
    let counts_up = text.len() > 1 && steps * 4 >= (text.len() - 1) * 3;
    different < 5 || repeats || counts_up
}

/// Whether the password is the identity, or has fewer than 16 bytes besides it.
pub(crate) fn is_identity(password: &str, format: Format, identity: &str) -> bool {
    if identity.is_empty() || password.len() > MAX_JUDGED {
        return false;
    }
    let decoded = match format {
        Format::Digits => Decoded::new(password),
        Format::Text => None,
    };
    let rest = if decoded.is_some() {
        2 * MIN_BYTES
    } else {
        MIN_BYTES
    };
    is_mostly(password.as_bytes(), identity.as_bytes(), rest)
        || decoded
            .is_some_and(|decoded| is_mostly(decoded.bytes(), identity.as_bytes(), MIN_BYTES))
}

/// Equal, or `part` is in `text` with fewer than `rest` other bytes.
fn is_mostly(text: &[u8], part: &[u8], rest: usize) -> bool {
    same(text, part)
        || (part.len() >= MIN_CONTAINED
            && text.len() < part.len().saturating_add(rest)
            && text.windows(part.len()).any(|window| same(window, part)))
}

/// Compares two secrets without regard to case.
///
/// It looks at all bytes and tells nothing about the place of a difference. The compiler
/// may still make it depend on the content, so it is not guaranteed to be constant in time.
/// That is enough here: both values come from the owner of the station, nobody else can
/// choose one and measure the audit, and a finding tells that they are equal anyway.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).fold(0_u8, |difference, (x, y)| {
            difference | (x.to_ascii_lowercase() ^ y.to_ascii_lowercase())
        }) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "7c1e94b2d05f3a886b17e4c920fd5a3176ce08b4";

    fn letters(password: &str, format: Format) -> &'static str {
        let flaws = flaws(password, format);
        match (flaws.short, flaws.format, flaws.simple) {
            (false, false, false) => "",
            (true, false, false) => "short",
            (false, true, false) => "format",
            (false, false, true) => "simple",
            (true, true, false) => "short format",
            (true, false, true) => "short simple",
            (false, true, true) => "format simple",
            (true, true, true) => "all",
        }
    }

    #[test]
    fn digits() {
        for (password, expected) in [
            (GOOD, ""),
            (&GOOD[..32], ""),
            // 15 bytes, and 16 digits, which are 8 bytes.
            (&GOOD[..30], "short"),
            (&GOOD[..16], "short"),
            // An odd number of digits is a text of 31 characters.
            (&GOOD[..31], "format"),
            ("7c1e94b2d05f3a886b17e4c920fd5a3176ce08b4aa", "format"),
            ("kX7mQ2vT9pLw4RzB", "format"),
            ("", "short format"),
            ("0000000000000000000000000000000000000000", "simple"),
            ("0123456789abcdef0123456789abcdef", "simple"),
            // "1234567890123456"
            ("31323334353637383930313233343536", "simple"),
            // "passwordpassword"
            ("70617373776f726470617373776f7264", "simple"),
        ] {
            assert_eq!(letters(password, Format::Digits), expected, "{password}");
        }
    }

    #[test]
    fn texts() {
        for (password, expected) in [
            ("kX7mQ2vT9pLw4RzB", ""),
            ("kX7mQ2vT9pLw4Rz", "short"),
            ("kX7mQ2vT9pLw4Rz ", "format"),
            ("kX7mQ2vT9pLw4Rzé", "format"),
            ("aaaaaaaaaaaaaaaa", "simple"),
            ("abcdefghABCDEFGH", "simple"),
            ("1234567890123456", "simple"),
            ("1111", "short simple"),
            ("", "short"),
        ] {
            assert_eq!(letters(password, Format::Text), expected, "{password}");
        }
        let longest = "kX7mQ2vT9pLw4RzBn5Hd8JcY3sFg6AeUkX7mQ2vT9pLw4RzBn5Hd8JcY3sFg6AeW";
        assert_eq!(longest.len(), 64);
        assert_eq!(letters(longest, Format::Text), "");
        assert_eq!(letters(&(std::string::String::from(longest) + "x"), Format::Text), "format");
    }

    #[test]
    fn identities() {
        let text = |password, identity| is_identity(password, Format::Text, identity);
        assert!(text("CP-1042", "cp-1042"));
        assert!(text("station-CP-1042", "CP-1042"));
        // 16 other characters are enough.
        assert!(!text("CP-1042kX7mQ2vT9pLw4RzB", "CP-1042"));
        assert!(text("CP-1042kX7mQ2vT9pLw4Rz", "CP-1042"));
        // Too short to say anything if it is only a part.
        assert!(!text("kX7mQ2vT9pLw4RzB", "kX7m"));
        assert!(text("kX7m", "kX7m"));
        assert!(!text("", ""));

        let digits = |password, identity| is_identity(password, Format::Digits, identity);
        // "CP-1042" and "CP-1042000000000"
        assert!(digits("43502d31303432", "CP-1042"));
        assert!(digits("43502d31303432303030303030303030", "CP-1042"));
        assert!(digits("CP-1042", "CP-1042"));
        assert!(!digits(GOOD, "CP-1042"));
        // Identity made of digits: 34 others are enough, 26 are not.
        assert!(!digits(GOOD, "7c1e94"));
        assert!(digits(&GOOD[..32], "7c1e94"));
    }

    #[test]
    fn comparison() {
        assert!(same(b"aB", b"Ab"));
        assert!(!same(b"ab", b"ac"));
        assert!(!same(b"ab", b"abc"));
        assert!(same(b"", b""));
    }
}
