//! Text that looks like a password, key or token.
//!
//! The functions say only yes or no. They go by names, so an unusual name is missed,
//! and a harmless value with a suspicious name is reported.

use crate::place::basename;

/// Parts of names.
const NAMES: [&[u8]; 13] = [
    b"api-key",
    b"api_key",
    b"apikey",
    b"credential",
    b"passphrase",
    b"passwd",
    b"password",
    b"private-key",
    b"private_key",
    b"privatekey",
    b"psk",
    b"secret",
    b"token",
];

/// Names with these ends say where the secret is, or something else about it.
const HARMLESS_ENDS: [&[u8]; 11] = [
    b"dir",
    b"fd",
    b"file",
    b"len",
    b"length",
    b"name",
    b"path",
    b"timeout",
    b"ttl",
    b"uri",
    b"url",
];

/// Values that switch something.
const SWITCHES: [&[u8]; 10] = [
    b"0", b"1", b"false", b"no", b"none", b"null", b"off", b"on", b"true", b"yes",
];

pub(crate) fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len().max(1))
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
}

/// Names that only count together with `=`.
fn is_key_name(name: &[u8]) -> bool {
    (ends_with(name, b"_key") || ends_with(name, b"-key")) && !contains(name, b"public")
}

/// Whether the value itself is given, not a path, variable, wildcard or switch.
fn is_literal(value: &[u8]) -> bool {
    value.first().is_some_and(|first| !b"/$~-*<{%".contains(first))
        && !SWITCHES.iter().any(|switch| value.eq_ignore_ascii_case(switch))
}

/// The part behind a colon, for `name:password`.
fn behind_colon(text: &[u8]) -> Option<&[u8]> {
    let colon = text.iter().position(|&byte| byte == b':')?;
    text.get(colon + 1..)
}

/// Whether the word has the form `scheme://user:password@host`.
fn has_login_in_address(word: &[u8]) -> bool {
    let Some(start) = word.windows(3).position(|part| part == b"://") else {
        return false;
    };
    let rest = word.get(start + 3..).unwrap_or_default();
    let host = rest.split(|&byte| byte == b'/').next().unwrap_or_default();
    // A password can contain a slash that is not encoded.
    let end = host
        .iter()
        .rposition(|&byte| byte == b'@')
        .or_else(|| rest.iter().position(|&byte| byte == b'@').filter(|_| is_login_start(host)));
    end.and_then(|end| rest.get(..end))
        .and_then(behind_colon)
        .is_some_and(is_literal)
}

/// Whether the part in front of the first slash is no host with a port.
fn is_login_start(host: &[u8]) -> bool {
    behind_colon(host).is_some_and(|rest| !rest.iter().all(u8::is_ascii_digit))
}

/// Whether the value of a setting looks like a secret.
pub(crate) fn in_setting(name: &[u8], value: &[u8]) -> bool {
    ((is_secret_name(name) || is_key_name(name)) && is_literal(value)) || in_text(value)
}

/// Whether a command contains something that looks like a secret.
pub(crate) fn in_text(text: &[u8]) -> bool {
    if contains(text, b"PRIVATE KEY") {
        return true;
    }
    let sets_passwords = contains(text, b"chpasswd");
    let mut before: &[u8] = b"";
    // Programs whose options `-p` and `-u` take a password.
    let mut is_database = false;
    let mut is_sshpass = false;
    let mut is_fetch = false;
    let words = text
        .split(|byte| byte.is_ascii_whitespace() || b"'\"();|`".contains(byte))
        .filter(|word| !word.is_empty());
    for word in words {
        if has_login_in_address(word) {
            return true;
        }
        let program = basename(word);
        is_database |= program.starts_with(b"mysql") || program.starts_with(b"mariadb");
        is_sshpass |= program == b"sshpass";
        is_fetch |= program == b"curl" || program == b"wget";

        let attached = word.strip_prefix(b"-p").unwrap_or_default();
        if (is_database || is_sshpass) && is_literal(attached) {
            return true;
        }
        if is_sshpass && before == b"-p" && is_literal(word) {
            return true;
        }
        let login = word
            .strip_prefix(b"--user=")
            .or_else(|| word.strip_prefix(b"--proxy-user="))
            .or_else(|| word.strip_prefix(b"-u"))
            .filter(|login| !login.is_empty())
            .unwrap_or(word);
        let is_login = login.len() < word.len()
            || [&b"-u"[..], b"-U", b"--user", b"--proxy-user"].contains(&before);
        if is_fetch && is_login && behind_colon(login).is_some_and(is_literal) {
            return true;
        }
        if sets_passwords && behind_colon(word).is_some_and(is_literal) {
            return true;
        }
        // `Authorization: Bearer x`
        if [&b"basic"[..], b"bearer"].iter().any(|kind| before.eq_ignore_ascii_case(kind))
            && word.len() >= 8
            && is_literal(word)
        {
            return true;
        }
        if (before.starts_with(b"-") || before.ends_with(b":"))
            && !before.contains(&b'=')
            && is_secret_name(before.strip_suffix(b":").unwrap_or(before))
            && is_literal(word)
        {
            return true;
        }
        for part in word.split(|byte| b"&?,".contains(byte)) {
            let sign = part.iter().position(|&byte| matches!(byte, b'=' | b':'));
            let Some(sign) = sign else { continue };
            let name = part.get(..sign).unwrap_or_default();
            let value = part.get(sign + 1..).unwrap_or_default();
            if (is_secret_name(name) || is_key_name(name)) && is_literal(value) {
                return true;
            }
        }
        before = word;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets() {
        for text in [
            "DB_PASSWORD=x1 run",
            "x --password x1",
            "x --auth-token=x1",
            "x -o user=a,password=x1",
            "sh -c 'SECRET=x1 run'",
            "x https://user:x1@example.com/a",
            "x https://user:x/1@example.com/a",
            "curl 'https://example.com/a?b=c&token=x1'",
            "curl -u user:x1 https://example.com",
            "curl -uuser:x1 https://example.com",
            "curl --user=user:x1 https://example.com",
            "curl -H 'X-Api-Key: x1' https://example.com",
            "curl -H 'Authorization: Bearer x1x1x1x1'",
            "/usr/bin/mysqldump -u root -px1 all",
            "sshpass -p x1 scp a b",
            "echo root:x1 | chpasswd",
            concat!("echo '-----BEGIN ", "PRIVATE KEY-----'"),
        ] {
            assert!(in_text(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn harmless_text() {
        for text in [
            "",
            "PASSWORD= run",
            "PASSWORD_FILE=x1 run",
            "PASSWORD=/run/x run",
            "TOKEN=$X run",
            "USE_TOKEN=yes run",
            "PWD=x1",
            "BYPASS=x1",
            "x --password",
            "x --password --verbose",
            "x --password $X",
            "x https://user@example.com/a",
            "x https://example.com:80/a@b",
            "x https://user:$P@example.com",
            "mkdir -p x1",
            "mysql -p all",
            "cat /etc/passwd",
            "tar czf a.tgz /b --sort-key x1",
            "docker run -u 1000:1000 x",
        ] {
            assert!(!in_text(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn settings() {
        assert!(in_setting(b"MQTT_PASS", b"x1") && in_setting(b"SSH_KEY", b"x1"));
        assert!(in_setting(b"A", b"https://user:x1@example.com"));
        assert!(!in_setting(b"SSH_KEY", b"/x1") && !in_setting(b"PATH", b"/bin"));
        assert!(!in_setting(b"PUBLIC_KEY", b"x1") && !in_setting(b"TOKEN", b""));
    }
}
