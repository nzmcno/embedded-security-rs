//! Text that looks like a password or a key.

/// Parts of names that usually stand for a secret, in small letters.
const STEMS: [&str; 9] = [
    "api-key", "api_key", "apikey", "credential", "passphrase", "passw", "pwd", "secret", "token",
];

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn contains(text: &[u8], part: &str) -> bool {
    text.windows(part.len())
        .any(|run| run.eq_ignore_ascii_case(part.as_bytes()))
}

/// A name such as `--password`, but not `--password-file`.
fn names_secret(name: &[u8]) -> bool {
    !contains(name, "file") && STEMS.iter().any(|stem| contains(name, stem))
}

/// Not a path, a wildcard or another variable.
fn is_value(value: &[u8]) -> bool {
    !matches!(value.first(), None | Some(b'/' | b'*' | b'$' | b'-'))
}

/// `scheme://name:password@host`
fn has_login(word: &[u8]) -> bool {
    let Some(start) = word.windows(3).position(|run| run == b"://") else {
        return false;
    };
    let authority = word
        .get(start + 3..)
        .and_then(|rest| rest.split(|&b| b == b'/').next())
        .unwrap_or_default();
    let mut parts = authority.splitn(2, |&b| b == b'@');
    let login = parts.next().unwrap_or_default();
    parts.next().is_some()
        && login
            .iter()
            .position(|&b| b == b':')
            .is_some_and(|colon| colon + 1 < login.len())
}

/// Whether arguments or assignments contain a secret. The answer is a guess from the
/// names in front of values.
pub(crate) fn is_likely(text: &[u8]) -> bool {
    let mut words = text
        .split(|&b| is_blank(b))
        .filter(|word| !word.is_empty())
        .peekable();
    while let Some(word) = words.next() {
        if has_login(word) {
            return true;
        }
        let sign = word.iter().position(|b| matches!(b, b'=' | b':'));
        let (name, value) = match sign {
            Some(sign) => (
                word.get(..sign).unwrap_or_default(),
                word.get(sign + 1..).unwrap_or_default(),
            ),
            None if word.starts_with(b"-") => (word, words.peek().copied().unwrap_or_default()),
            None => continue,
        };
        if names_secret(name) && is_value(value) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guesses() {
        for text in [
            "--password=abc",
            "-x --Password abc",
            "API_KEY=abc",
            "a token:abc",
            "https://bob:abc@example.org/x",
        ] {
            assert!(is_likely(text.as_bytes()), "{text}");
        }
        for text in [
            "",
            "--password",
            "--password=",
            "--password=*",
            "--password -x",
            "--password-file=abc",
            "PWD=/tmp",
            "/etc/passwd abc",
            "https://bob@example.org/a:b",
            "https://example.org/a:b@c",
        ] {
            assert!(!is_likely(text.as_bytes()), "{text}");
        }
    }
}
