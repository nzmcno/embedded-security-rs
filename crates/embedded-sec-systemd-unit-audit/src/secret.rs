//! Text that looks like a password, key or token.
//!
//! The functions say only yes or no. They go by names, so an unusual name is
//! missed, and a harmless value with a suspicious name is reported.

use crate::command::{is_blank, Words};
use crate::syntax::parse_bool;

/// Parts of names.
const NAMES: [&[u8]; 13] = [
    b"password",
    b"passwd",
    b"passphrase",
    b"secret",
    b"token",
    b"apikey",
    b"api_key",
    b"api-key",
    b"private_key",
    b"private-key",
    b"privatekey",
    b"credential",
    b"psk",
];

/// Names with these ends say where the secret is, or something else about it.
const HARMLESS_ENDS: [&[u8]; 11] = [
    b"file",
    b"path",
    b"dir",
    b"fd",
    b"ttl",
    b"timeout",
    b"name",
    b"len",
    b"length",
    b"url",
    b"uri",
];

fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len())
        .any(|window| window.eq_ignore_ascii_case(part))
}

fn ends_with(text: &[u8], end: &[u8]) -> bool {
    text.len()
        .checked_sub(end.len())
        .and_then(|start| text.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(end))
}

fn is_secret_name(name: &[u8]) -> bool {
    if HARMLESS_ENDS.iter().any(|end| ends_with(name, end)) {
        return false;
    }
    let is = |other: &[u8]| name.eq_ignore_ascii_case(other);
    NAMES.iter().any(|part| contains(name, part))
        || (ends_with(name, b"pwd") && !is(b"pwd") && !is(b"oldpwd"))
        || (ends_with(name, b"pass") && !ends_with(name, b"bypass"))
        || ((ends_with(name, b"_key") || ends_with(name, b"-key")) && !contains(name, b"public"))
}

/// Whether the value itself is given, not a path, variable or switch.
fn is_literal(value: &[u8]) -> bool {
    let Some(first) = value.first() else {
        return false;
    };
    !b"/%@~$".contains(first)
        && parse_bool(value).is_none()
        && !value.eq_ignore_ascii_case(b"none")
        && !value.eq_ignore_ascii_case(b"null")
}

/// Whether the text contains an address of the form `scheme://user:password@host`.
fn has_login_in_url(text: &[u8]) -> bool {
    let Some(start) = text.windows(3).position(|part| part == b"://") else {
        return false;
    };
    let rest = text.get(start.saturating_add(3)..).unwrap_or_default();
    let host = rest
        .split(|&byte| byte == b'/' || is_blank(byte))
        .next()
        .unwrap_or_default();
    let Some(at) = host.iter().rposition(|&byte| byte == b'@') else {
        return false;
    };
    let mut login = host.get(..at).unwrap_or_default().splitn(2, |&b| b == b':');
    login.nth(1).is_some_and(is_literal)
}

/// Whether a word looks like `NAME=secret`, `--password secret` or similar.
pub(crate) fn in_words(text: &[u8], words: &Words) -> bool {
    let mut value_follows = false;
    for word in (0..words.len()).filter_map(|index| words.get(index)) {
        let word = word.of(text);
        if has_login_in_url(word) || contains(word, b"PRIVATE KEY") {
            return true;
        }
        // The text behind `sh -c` is a single word.
        for part in word.split(|&byte| is_blank(byte) || b"'\";,&?".contains(&byte)) {
            let is_option = part.starts_with(b"-");
            if value_follows && !is_option && is_literal(part) {
                return true;
            }
            let end = part.iter().position(|&byte| byte == b'=');
            let is_secret = is_secret_name(part.get(..end.unwrap_or(part.len())).unwrap_or(part));
            if let (true, Some(end)) = (is_secret, end) {
                if is_literal(part.get(end.saturating_add(1)..).unwrap_or_default()) {
                    return true;
                }
            }
            value_follows = is_secret && is_option && end.is_none();
        }
    }
    false
}

/// Whether the value of `SetCredential`, `name:value`, looks like a secret.
pub(crate) fn in_credential(name: &[u8], value: &[u8]) -> bool {
    (is_secret_name(name) && is_literal(value)) || contains(value, b"PRIVATE KEY")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::split_unit_words;

    fn found(text: &str) -> bool {
        let mut bytes = text.as_bytes().to_vec();
        let words = split_unit_words(&mut bytes, 0, false).words;
        in_words(&bytes, &words)
    }

    #[test]
    fn secrets() {
        for text in [
            "DB_PASSWORD=x1",
            "A=b WifiPsk=x1",
            "\"API_KEY=x 1\"",
            "MQTT_PASS=x1",
            "x --password x1",
            "x --auth-token=x1",
            "x -o user=a,password=x1",
            "sh -c 'SECRET=x1 run'",
            "x https://user:x1@example.com/a",
            concat!("KEY='-----BEGIN ", "PRIVATE KEY-----'"),
        ] {
            assert!(found(text), "{text}");
        }
    }

    #[test]
    fn harmless_words() {
        for text in [
            "",
            "PASSWORD=",
            "PASSWORD_FILE=/etc/x",
            "PASSWORD=/run/x",
            "TOKEN=${X}",
            "TOKEN=%i",
            "USE_TOKEN=yes",
            "PWD=x1",
            "BYPASS=x1",
            "PUBLIC_KEY=x1",
            "x --password",
            "x --password --verbose",
            "x --password $X",
            "x https://user@example.com/a",
            "x https://example.com:80/a@b",
            "x https://user:$P@example.com",
        ] {
            assert!(!found(text), "{text}");
        }
    }

    #[test]
    fn credentials() {
        assert!(in_credential(b"db.password", b"x1"));
        assert!(!in_credential(b"db.password", b""));
        assert!(!in_credential(b"motd", b"x1"));
    }
}
