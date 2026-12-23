//! Keys of SNMPv3 users, and the arguments of `trapsess` and `proxy`.

use crate::text::{Word, Words};
use crate::vacm::Level;

/// Shortest passphrase that snmpd accepts.
const PASSPHRASE_LEN: usize = 8;

/// How good a protocol is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strength {
    None,
    /// MD5 or DES.
    Weak,
    Usable,
}

/// The protection that a user can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Keys {
    pub authentication: Strength,
    pub privacy: Strength,
    /// One passphrase serves both purposes.
    pub is_shared: bool,
}

/// Reads `createUser`. `None` if snmpd refuses the line.
pub(crate) fn create_user(rest: &[u8]) -> Option<Keys> {
    let mut words = Words::new(rest);
    // If no name follows, snmpd takes the last word that it read as the name. An
    // empty name is accepted too.
    let mut name = words.next()?;
    if name.is("-M") {
        name = words.next().unwrap_or(name);
    }
    if name.is("-e") {
        if !is_hex(&words.next()?) {
            return None;
        }
        words.next();
    }
    let mut keys = Keys {
        authentication: Strength::None,
        privacy: Strength::None,
        is_shared: false,
    };
    let Some(protocol) = words.next() else {
        return Some(keys);
    };
    // `NOAUTH` is a known name, but has no key length, and snmpd refuses the line.
    keys.authentication =
        authentication(&protocol).filter(|strength| *strength != Strength::None)?;
    let first = secret(&mut words)?;
    let Some(protocol) = words.next() else {
        return Some(keys);
    };
    keys.privacy = privacy(&protocol)?;
    keys.is_shared = words.is_finished() || secret(&mut words)?.same_as(&first);
    Some(keys)
}

/// A passphrase, or a key after `-m` or `-l`.
fn secret<'a>(words: &mut Words<'a>) -> Option<Word<'a>> {
    let word = words.next()?;
    if word.is("-m") || word.is("-l") {
        return words.next().filter(is_hex);
    }
    word.is_longer_than(PASSPHRASE_LEN - 1).then_some(word)
}

/// Pairs of hexadecimal digits, with or without `0x` and with blanks between them.
fn is_hex(word: &Word<'_>) -> bool {
    let has_prefix = word.starts_with("0x") || word.starts_with("0X");
    let digits = word.after(if has_prefix { 2 } else { 0 });
    let mut bytes = digits.bytes();
    while let Some(byte) = bytes.next() {
        let is_pair = byte.is_ascii_hexdigit()
            && bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit());
        if !(is_pair || byte == b' ') {
            return false;
        }
    }
    true
}

/// The first name that starts with the word counts, in any letter case.
fn first_match(names: &[(&str, Strength)], word: &Word<'_>) -> Option<Strength> {
    names
        .iter()
        .find(|(name, _)| word.is_start_of(name))
        .map(|(_, strength)| *strength)
}

fn authentication(word: &Word<'_>) -> Option<Strength> {
    if word.is_empty() || word.is("default") {
        // MD5, unless `defAuthType` or the build says something else.
        return Some(Strength::Weak);
    }
    first_match(
        &[
            ("NOAUTH", Strength::None),
            ("SHA-1", Strength::Usable),
            ("SHA1", Strength::Usable),
            ("MD5", Strength::Weak),
            ("SHA-224", Strength::Usable),
            ("SHA224", Strength::Usable),
            ("SHA-256", Strength::Usable),
            ("SHA256", Strength::Usable),
            ("SHA-384", Strength::Usable),
            ("SHA384", Strength::Usable),
            ("SHA-512", Strength::Usable),
            ("SHA512", Strength::Usable),
        ],
        word,
    )
}

fn privacy(word: &Word<'_>) -> Option<Strength> {
    if word.starts_with("default") {
        // DES, unless `defPrivType` or the build says something else.
        return Some(Strength::Weak);
    }
    first_match(
        &[
            ("NOPRIV", Strength::None),
            ("DES", Strength::Weak),
            ("AES-128", Strength::Usable),
            ("AES128", Strength::Usable),
            ("AES-192-C", Strength::Usable),
            ("AES192C", Strength::Usable),
            ("AES-256-C", Strength::Usable),
            ("AES256C", Strength::Usable),
        ],
        word,
    )
}

/// Reads `usmUser`, which the agent writes itself. `None` if a protocol is missing
/// or unknown.
pub(crate) fn stored_user(rest: &[u8]) -> Option<Keys> {
    // Status, storage type, engine, name, security name and origin come first.
    let mut words = Words::new(rest).skip(6);
    let authentication = words.next()?;
    // The key stands between the two protocols.
    let privacy = words.nth(1)?;

    let authentication = if authentication.is(".1.3.6.1.6.3.10.1.1.1") {
        Strength::None
    } else if authentication.is(".1.3.6.1.6.3.10.1.1.2") {
        Strength::Weak
    } else if authentication.starts_with(".1.3.6.1.6.3.10.1.1.") {
        Strength::Usable
    } else {
        return None;
    };
    let privacy = if privacy.is(".1.3.6.1.6.3.10.1.2.1") {
        Strength::None
    } else if privacy.is(".1.3.6.1.6.3.10.1.2.2") {
        Strength::Weak
    } else if privacy.starts_with(".1.3.6.1.") {
        Strength::Usable
    } else {
        return None;
    };
    Some(Keys {
        authentication,
        privacy,
        is_shared: false,
    })
}

/// The protocol version of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Version {
    /// 1 or 2c.
    Old,
    V3,
    /// Not stated, or not known.
    Unclear,
}

/// Arguments in the style of the net-snmp commands.
#[derive(Clone, Copy)]
pub(crate) struct Session<'a> {
    pub version: Version,
    pub community: Option<Word<'a>>,
    pub level: Option<Level>,
    /// A passphrase or key stands in the line.
    pub has_secret: bool,
    /// `-Y` or a long option, which can hold any other configuration line.
    pub has_setting: bool,
}

/// Reads the arguments of `trapsess` or `proxy`.
pub(crate) fn session(rest: &[u8]) -> Session<'_> {
    let mut session = Session {
        version: Version::Unclear,
        community: None,
        level: None,
        has_secret: false,
        has_setting: false,
    };
    let mut words = Words::new(rest);
    // `trapsess` has long options in front.
    let mut ahead = words.clone();
    while let Some(word) = ahead.next() {
        if !["-profile", "-name", "-tag"].iter().any(|name| word.starts_with(name)) {
            break;
        }
        ahead.next();
        words = ahead.clone();
    }
    while let Some(word) = words.next() {
        if word.is("--") {
            // The end of the options.
            break;
        }
        if word.starts_with("-") {
            option(&mut session, word.after(1), &mut words);
        }
    }
    session
}

/// One word with options, without the `-` at its start.
fn option<'a>(session: &mut Session<'a>, mut word: Word<'a>, words: &mut Words<'a>) {
    while let Some(letter) = word.bytes().next() {
        word = word.after(1);
        if matches!(letter, b'd' | b'h' | b'H' | b'V') {
            // Without a value. More letters can follow.
            continue;
        }
        let value = if word.is_empty() { words.next() } else { Some(word) };
        let Some(value) = value else {
            return;
        };
        match letter {
            b'v' => {
                session.version = if value.is("1") || value.is_ignoring_case("2c") {
                    Version::Old
                } else if value.is("3") {
                    Version::V3
                } else {
                    Version::Unclear
                };
            }
            b'c' => session.community = Some(value),
            b'l' => {
                let is_priv = value.is("3") || value.is_ignoring_case("ap");
                session.level = if is_priv { Some(Level::Priv) } else { Level::read(&value) };
            }
            b'A' | b'X' | b'3' => session.has_secret = true,
            b'Y' | b'-' => session.has_setting = true,
            // `proxy -Cn CONTEXT`
            b'C' if value.starts_with("n") => {
                words.next();
            }
            _ => {}
        }
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Strength::{None as Missing, Usable, Weak};

    fn keys(rest: &str) -> Option<(Strength, Strength, bool)> {
        create_user(rest.as_bytes()).map(|keys| (keys.authentication, keys.privacy, keys.is_shared))
    }

    #[test]
    fn created_users() {
        let cases = [
            ("alice", (Missing, Missing, false)),
            ("alice SHA-256 passphrase-1", (Usable, Missing, false)),
            ("alice SHA-256 passphrase-1 AES passphrase-2", (Usable, Usable, false)),
            ("alice SHA-256 passphrase-1 AES passphrase-1", (Usable, Usable, true)),
            ("alice SHA-256 passphrase-1 AES", (Usable, Usable, true)),
            ("-e 0x0102 alice md5 passphrase-1 des passphrase-2", (Weak, Weak, false)),
            ("-M -e 0x0102 alice M passphrase-1 D passphrase-2", (Weak, Weak, false)),
            ("alice default passphrase-1 default passphrase-2", (Weak, Weak, false)),
            ("alice \"\" passphrase-1", (Weak, Missing, false)),
            ("alice S \"a phrase\" A -l 0x01", (Usable, Usable, false)),
            ("alice SHA -m 0x01 aes256 passphrase-2", (Usable, Usable, false)),
            ("alice sha512 12345678 NOPRIV 87654321", (Usable, Missing, false)),
            // Users with the names `-M`, `0x01` and an empty one.
            ("-M", (Missing, Missing, false)),
            ("-e 0x01", (Missing, Missing, false)),
            ("\"\"", (Missing, Missing, false)),
        ];
        for (rest, expected) in cases {
            assert_eq!(keys(rest), Some(expected), "{rest}");
        }
        for refused in [
            "",
            "-e",
            "-e name alice",
            "-e 0x123 alice",
            "alice NOAUTH passphrase-1",
            "alice SHA -m 0x0g",
            "alice SHA",
            "alice SHA 1234567",
            "alice SHA9 passphrase-1",
            "alice MD5 passphrase-1 3DES passphrase-2",
            "alice MD5 passphrase-1 DES 1234567",
            "alice MD5 -m",
        ] {
            assert_eq!(keys(refused), None, "{refused}");
        }
    }

    #[test]
    fn stored_users() {
        let line = |auth: &str, privacy: &str| {
            std::format!("1 3 0x01 \"a b\" 0x61 NULL {auth} 0x02 {privacy} 0x03 \"\"")
        };
        let read = |auth: &str, privacy: &str| {
            stored_user(line(auth, privacy).as_bytes())
                .map(|keys| (keys.authentication, keys.privacy))
        };
        let (auth, privacy) = (".1.3.6.1.6.3.10.1.1.", ".1.3.6.1.6.3.10.1.2.");
        let read_ends = |a, p| read(&std::format!("{auth}{a}"), &std::format!("{privacy}{p}"));
        assert_eq!(read_ends(1, 1), Some((Missing, Missing)));
        assert_eq!(read_ends(2, 2), Some((Weak, Weak)));
        assert_eq!(read_ends(5, 4), Some((Usable, Usable)));
        assert_eq!(read("0x02", ".1.3.6.1.6.3.10.1.2.4"), None);
        assert_eq!(stored_user(b"1 3 0x01"), None);
    }

    #[test]
    fn sessions() {
        let old = session(b"-Ci -v 2c -c secret host");
        assert_eq!((old.version, old.has_secret), (Version::Old, false));
        assert!(old.community.is_some_and(|word| word.is("secret")));

        let attached = session(b"-name n -profile p -dv1 -csecret host");
        assert_eq!(attached.version, Version::Old);
        assert!(attached.community.is_some_and(|word| word.is("secret")));

        let user = session(b"host -v 3 -u alice -l authPriv -A passphrase-1");
        assert_eq!((user.version, user.level), (Version::V3, Some(Level::Priv)));
        assert!(user.has_secret && user.community.is_none());

        assert!(!old.has_setting && !user.has_setting);
        assert!(session(b"-v 2c -Y \"rwcommunity example\" host").has_setting);
        assert!(session(b"-dYrwcommunity\\ example host").has_setting);
        assert!(session(b"--rwcommunity=example host").has_setting);
        assert!(!session(b"-- -Yexample").has_setting);

        // The name of the context is not an option.
        let proxy = session(b"-Cn -v2c host .1.3");
        assert_eq!(proxy.version, Version::Unclear);
        assert_eq!(session(b"-v").version, Version::Unclear);
        assert_eq!(session(b"-v 2 host").version, Version::Unclear);
    }
}
