//! Key files of chrony and ntpd.

use crate::finding::{Finding, FindingKind, Report, Severity, Tally};
use crate::policy::{Policy, Program};
use crate::reader;
use crate::text;

/// Below this number of bytes (80 bits), chronyd warns.
const SHORT: usize = 10;

/// Recommended number of bytes (128 bits).
const RECOMMENDED: usize = 16;

/// Longest key of ntpd that is not read as hexadecimal digits.
const LONGEST_TEXT: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Strength {
    Md5,
    Sha1,
    Good,
    Unknown,
}

/// What this crate thinks of the type of a key. A type that the documentation of the
/// program does not name is unknown: the program may refuse the key. `AES128CMAC` is the
/// name that the manual of ntpq uses.
fn strength(name: &[u8], program: Program) -> Strength {
    let is_chrony = program == Program::Chrony;
    let is_ntpsec = program == Program::Ntpsec;
    let mut upper = [0_u8; 12];
    let (is_hmac, name) = match name.split_at_checked(5) {
        Some((start, rest)) if is_ntpsec && start.eq_ignore_ascii_case(b"HMAC-") => (true, rest),
        _ => (false, name),
    };
    let Some(upper) = upper.get_mut(..name.len()) else {
        return Strength::Unknown;
    };
    upper.copy_from_slice(name);
    upper.make_ascii_uppercase();
    match &*upper {
        b"MD5" => Strength::Md5,
        // An old name in ntp.keys.
        b"M" if !is_chrony => Strength::Md5,
        b"SHA1" => Strength::Sha1,
        b"SHA" if !is_chrony => Strength::Sha1,
        b"SHA-1" if is_ntpsec => Strength::Sha1,
        b"SHA256" | b"SHA384" | b"SHA512" | b"SHA3-224" | b"SHA3-256" | b"SHA3-384"
        | b"SHA3-512" | b"WHIRLPOOL" => Strength::Good,
        b"AES128" | b"AES256" | b"TIGER" if is_chrony => Strength::Good,
        b"AES" | b"AES-128" | b"AES-192" | b"AES-256" if is_ntpsec && !is_hmac => Strength::Good,
        b"AES128CMAC" if !is_chrony && !is_ntpsec => Strength::Good,
        b"RIPEMD160" | b"RMD160" | b"SHA224" if !is_chrony => Strength::Good,
        _ => Strength::Unknown,
    }
}

/// Number of bytes that chrony requires for a key of this type, if it does.
fn exact_length(name: &[u8], program: Program) -> Option<usize> {
    if program != Program::Chrony {
        None
    } else if name.eq_ignore_ascii_case(b"AES128") {
        Some(16)
    } else if name.eq_ignore_ascii_case(b"AES256") {
        Some(32)
    } else {
        None
    }
}

/// Number of bytes of a key. `None` if it cannot be read.
fn key_length(key: &[u8], program: Program) -> Option<usize> {
    let hexadecimal = if program == Program::Chrony {
        match key.strip_prefix(b"HEX:") {
            Some(digits) => digits,
            None => return Some(key.strip_prefix(b"ASCII:").unwrap_or(key).len()),
        }
    } else if key.len() > LONGEST_TEXT {
        key
    } else {
        return Some(key.len());
    };
    let is_valid = hexadecimal.iter().all(u8::is_ascii_hexdigit) && hexadecimal.len() % 2 == 0;
    is_valid.then_some(hexadecimal.len() / 2)
}

pub(crate) fn audit(text: &[u8], policy: &Policy, report: &mut dyn Report) {
    let program = policy.program();
    let largest = match program {
        Program::Chrony => u32::MAX,
        Program::Timesyncd => {
            report.add(Finding::new(Severity::High, FindingKind::KeysForeign));
            return;
        }
        Program::Ntpd | Program::Ntpsec | Program::BusyboxNtpd => 0xFFFF,
    };
    // The file has the comments of `ntp.conf`, also for BusyBox.
    let syntax = if program == Program::Chrony {
        Program::Chrony
    } else {
        Program::Ntpd
    };
    let files = [text];
    reader::check(&files, syntax, report);
    let mut malformed = Tally::NONE;
    let mut md5 = Tally::NONE;
    let mut sha1 = Tally::NONE;
    let mut unknown = Tally::NONE;
    let mut short = Tally::NONE;
    let mut shorter_than_recommended = Tally::NONE;
    for (place, line) in reader::contents(&files, syntax) {
        let mut words = text::words(line);
        let number = words.next().and_then(text::number);
        if !number.is_some_and(|number| (1..=largest).contains(&number)) {
            malformed.add_line(place);
            continue;
        }
        let (name, key) = match (words.next(), words.next()) {
            // Without a type, chrony takes MD5.
            (Some(key), None) if program == Program::Chrony => (b"MD5".as_slice(), key),
            (Some(name), Some(key)) => (name, key),
            _ => {
                malformed.add_line(place);
                continue;
            }
        };
        // ntpd of ntp.org allows a list of addresses after the key.
        if words.next().is_some() && program != Program::Ntpd {
            malformed.add_line(place);
        }
        match strength(name, program) {
            Strength::Md5 => md5.add_line(place),
            Strength::Sha1 => sha1.add_line(place),
            Strength::Unknown => unknown.add_line(place),
            Strength::Good => {}
        }
        let length = key_length(key, program);
        let exact = exact_length(name, program);
        match length {
            None => malformed.add_line(place),
            // The key does not fit the cipher.
            Some(_) if exact.is_some() && exact != length => malformed.add_line(place),
            Some(length) if length < SHORT => short.add_line(place),
            Some(length) if length < RECOMMENDED => shorter_than_recommended.add_line(place),
            Some(_) => {}
        }
    }
    malformed.report(Severity::Medium, FindingKind::KeyMalformed, report);
    unknown.report(Severity::Medium, FindingKind::KeyTypeUnknown, report);
    md5.report(Severity::Medium, FindingKind::KeyMd5, report);
    sha1.report(Severity::Low, FindingKind::KeySha1, report);
    short.report(Severity::Medium, FindingKind::KeyShort, report);
    shorter_than_recommended.report(Severity::Low, FindingKind::KeyShort, report);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types() {
        use Strength::{Good, Md5, Sha1, Unknown};
        // For chrony, ntpd and NTPsec.
        for (name, expected) in [
            ("md5", [Md5, Md5, Md5]),
            ("HMAC-MD5", [Unknown, Unknown, Md5]),
            ("M", [Unknown, Md5, Md5]),
            ("SHA1", [Sha1, Sha1, Sha1]),
            ("SHA", [Unknown, Sha1, Sha1]),
            ("Sha-1", [Unknown, Unknown, Sha1]),
            ("AES128", [Good, Unknown, Unknown]),
            ("aes", [Unknown, Unknown, Good]),
            ("AES-128", [Unknown, Unknown, Good]),
            ("AES128CMAC", [Unknown, Good, Unknown]),
            ("SHA3-256", [Good, Good, Good]),
            ("hmac-sha256", [Unknown, Unknown, Good]),
            ("HMAC-AES-128", [Unknown, Unknown, Unknown]),
            ("RMD160", [Unknown, Good, Good]),
            ("DES", [Unknown, Unknown, Unknown]),
            ("", [Unknown, Unknown, Unknown]),
            ("a-very-long-name", [Unknown, Unknown, Unknown]),
        ] {
            let programs = [Program::Chrony, Program::Ntpd, Program::Ntpsec];
            let found = programs.map(|program| strength(name.as_bytes(), program));
            assert_eq!(found, expected, "{name}");
        }
    }

    #[test]
    fn lengths() {
        let chrony = |key: &str| key_length(key.as_bytes(), Program::Chrony);
        assert_eq!(chrony("abc"), Some(3));
        assert_eq!(chrony("ASCII:abcd"), Some(4));
        assert_eq!(chrony("HEX:0011"), Some(2));
        assert_eq!(chrony("HEX:001"), None);
        assert_eq!(chrony("HEX:0x"), None);
        let ntpd = |key: &str| key_length(key.as_bytes(), Program::Ntpd);
        assert_eq!(ntpd(&"a".repeat(20)), Some(20));
        assert_eq!(ntpd(&"a".repeat(22)), Some(11));
        assert_eq!(ntpd(&"a".repeat(21)), None);
        assert_eq!(ntpd(&"z".repeat(22)), None);
    }
}
