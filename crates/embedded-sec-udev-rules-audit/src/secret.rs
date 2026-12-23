//! Text that looks like a password, key or token.
//!
//! The functions say only yes or no. They go by names, so an unusual name is missed,
//! and a harmless value with a suspicious name is reported.
//!
//! Taken from `embedded-sec-systemd-unit-audit`, see `docs/design.md`. The tables are
//! equal; changes belong in both packages.

use crate::lines::is_blank;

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

/// Values of switches.
const SWITCHES: [&[u8]; 14] = [
    b"0",
    b"1",
    b"yes",
    b"no",
    b"y",
    b"n",
    b"true",
    b"false",
    b"t",
    b"f",
    b"on",
    b"off",
    b"none",
    b"null",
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

/// Whether the value itself is given, not a path, substitution or switch.
fn is_literal(value: &[u8]) -> bool {
    let Some(first) = value.first() else {
        return false;
    };
    !b"/%@~$".contains(first)
        && !SWITCHES
            .iter()
            .any(|switch| value.eq_ignore_ascii_case(switch))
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

/// Whether a command has something like `NAME=secret` or `--password secret`.
pub(crate) fn in_command(text: &[u8]) -> bool {
    if contains(text, b"PRIVATE KEY") {
        return true;
    }
    let mut value_follows = false;
    for word in text.split(|&byte| is_blank(byte) || b"'\"".contains(&byte)) {
        if word.is_empty() {
            continue;
        }
        if has_login_in_url(word) {
            return true;
        }
        for part in word.split(|&byte| b";,&?".contains(&byte)) {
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

/// Whether the property `name` with this value looks like a secret.
pub(crate) fn in_property(name: &[u8], value: &[u8]) -> bool {
    (is_secret_name(name) && is_literal(value))
        || contains(value, b"PRIVATE KEY")
        || has_login_in_url(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets() {
        for text in [
            "x DB_PASSWORD=x1",
            "x WifiPsk=x1",
            "x --password x1",
            "x --password 'x1'",
            "x --auth-token=x1",
            "x -o user=a,password=x1",
            "sh -c 'SECRET=x1 run'",
            "x https://user:x1@example.com/a",
            concat!("x '-----BEGIN ", "PRIVATE KEY-----'"),
        ] {
            assert!(in_command(text.as_bytes()), "{text}");
        }
        assert!(in_property(b"api_key", b"x1"));
        assert!(in_property(b"A", b"ftp://a:b@example.com"));
    }

    #[test]
    fn harmless_text() {
        for text in [
            "",
            "x PASSWORD=",
            "x PASSWORD_FILE=/etc/x",
            "x PASSWORD=/run/x",
            "x TOKEN=$env{X}",
            "x USE_TOKEN=yes",
            "x BYPASS=x1",
            "x PUBLIC_KEY=x1",
            "x --password",
            "x --password --verbose",
            "x --password %k",
            "x https://user@example.com/a",
            "x https://example.com:80/a@b",
        ] {
            assert!(!in_command(text.as_bytes()), "{text}");
        }
        assert!(!in_property(b"ID_MODEL", b"x1"));
        assert!(!in_property(b"MY_TOKEN", b"1"));
    }
}
