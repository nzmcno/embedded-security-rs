//! What is searched in a whole file, whatever stands around it.

/// The text of a file. `Err` has the line of the first byte that is not UTF-8, or 0
/// for another format: UTF-16 or binary data.
pub(crate) fn decode(bytes: &[u8]) -> Result<&str, u32> {
    let is_utf16 = bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF");
    if is_utf16 || bytes.contains(&0) {
        return Err(0);
    }
    core::str::from_utf8(bytes).map_err(|error| {
        let valid = bytes.get(..error.valid_up_to()).unwrap_or_default();
        line_number(valid.iter().filter(|byte| **byte == b'\n').count())
    })
}

/// The number of a line, from the number of lines before it.
fn line_number(before: usize) -> u32 {
    u32::try_from(before).unwrap_or(u32::MAX).saturating_add(1)
}

/// The first line for which `test` is true, and the number of such lines.
pub(crate) fn find_lines(text: &str, test: fn(&str) -> bool) -> Option<(u32, u32)> {
    let mut found: Option<(u32, u32)> = None;
    for (index, line) in text.split('\n').enumerate() {
        if test(line) {
            let (first, count) = found.unwrap_or((line_number(index), 0));
            found = Some((first, count.saturating_add(1)));
        }
    }
    found
}

/// Whether a line may look different from what is read: control characters,
/// invisible ones, and those that change the direction of the text.
pub(crate) fn is_misleading(line: &str) -> bool {
    let line = line.strip_suffix('\r').unwrap_or(line);
    // A byte order mark is allowed at the start of a file. Elsewhere it is an
    // invisible character, and at the start of another line it is rare enough.
    let line = line.strip_prefix('\u{feff}').unwrap_or(line);
    line.chars().any(|character| {
        (character.is_control() && character != '\t')
            || matches!(
                character,
                '\u{ad}'
                    | '\u{61c}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{feff}'
            )
    })
}

/// Words behind which a password, key or token stands.
const SECRETS: [&str; 11] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "private_key",
    "private-key",
    "psk",
];

/// Whether a line seems to have a password, key or token. Goes by names, so an
/// unusual one is missed, and a harmless value is sometimes reported.
pub(crate) fn has_secret(line: &str) -> bool {
    let bytes = line.as_bytes();
    places(bytes, "PRIVATE KEY").next().is_some()
        || SECRETS.iter().any(|name| {
            places(bytes, name).any(|end| is_assignment(bytes.get(end..).unwrap_or_default()))
        })
        || places(bytes, "://").any(|end| has_login(bytes.get(end..).unwrap_or_default()))
}

/// Where `part` ends in `text`, without regard to upper and lower case.
fn places<'t>(text: &'t [u8], part: &'t str) -> impl Iterator<Item = usize> + 't {
    text.windows(part.len())
        .enumerate()
        .filter(move |(_, window)| window.eq_ignore_ascii_case(part.as_bytes()))
        .map(move |(start, _)| start.saturating_add(part.len()))
}

/// Whether `= value` or `: value` follows a name, perhaps with quotes.
fn is_assignment(rest: &[u8]) -> bool {
    let rest = rest
        .strip_prefix(b"\"")
        .or(rest.strip_prefix(b"'"))
        .unwrap_or(rest)
        .trim_ascii_start();
    let value = rest.strip_prefix(b"=").or(rest.strip_prefix(b":"));
    let value = value.unwrap_or_default().trim_ascii_start();
    let value = value
        .strip_prefix(b"\"")
        .or(value.strip_prefix(b"'"))
        .unwrap_or(value);
    // A path, a variable, an empty value or the end of the element is none.
    value
        .first()
        .is_some_and(|first| !b"\"'/$%{<>- \t\r".contains(first))
}

/// Whether `user:password@` stands at the start.
fn has_login(rest: &[u8]) -> bool {
    let end = rest
        .iter()
        .position(|byte| b"/\"'<> \t\r".contains(byte))
        .unwrap_or(rest.len());
    let host = rest.get(..end).unwrap_or_default();
    let login = host
        .iter()
        .rposition(|byte| *byte == b'@')
        .and_then(|at| host.get(..at))
        .unwrap_or_default();
    login
        .iter()
        .position(|byte| *byte == b':')
        .is_some_and(|colon| colon.saturating_add(1) < login.len())
}

/// Elements that protect something. In a comment they do nothing.
const PROTECTIONS: [&str; 4] = ["<deny", "<auth", "<limit", "<user"];

/// Whether a comment has a rule or setting that would protect the bus.
pub(crate) fn has_protection(comment: &str) -> bool {
    PROTECTIONS.iter().any(|start| comment.contains(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        assert_eq!(decode(b"a\n"), Ok("a\n"));
        assert_eq!(decode(b"\xEF\xBB\xBFa"), Ok("\u{feff}a"));
        assert_eq!(decode(b""), Ok(""));
        assert_eq!(decode(b"\xFF\xFE<"), Err(0));
        assert_eq!(decode(b"\xFE\xFF"), Err(0));
        assert_eq!(decode(b"<\0"), Err(0));
        assert_eq!(decode(b"\xE4"), Err(1));
        assert_eq!(decode(b"\n\n\xE4\n"), Err(3));
    }

    #[test]
    fn misleading() {
        for line in [
            "a\u{7}", "\u{7f}", "\u{85}", "a\rb", "\u{200b}", "\u{200f}", "\u{202e}", "\u{2066}",
            "a\u{feff}", "\u{ad}",
        ] {
            assert!(is_misleading(line), "{line:?}");
        }
        for line in ["", "a\tb", "a\r", "\u{feff}<a>", "\u{e4}\u{2010}\u{2030}\u{206a}"] {
            assert!(!is_misleading(line), "{line:?}");
        }
        assert_eq!(find_lines("a\n\u{7}\nb\n\u{7}", is_misleading), Some((2, 2)));
        assert_eq!(find_lines("a\nb", is_misleading), None);
    }

    #[test]
    fn secrets() {
        for line in [
            "password=x1",
            "Password: x1",
            "<!-- mqtt_token = 'x1' -->",
            "\"secret\": \"x1\"",
            "tcp://user:x1@example.com",
            concat!("-----BEGIN ", "PRIVATE KEY-----"),
            "token= token=x1",
        ] {
            assert!(has_secret(line), "{line}");
        }
        for line in [
            "",
            "password",
            "password=",
            "password=\"\"",
            "password=$X",
            "password_file=/etc/x",
            "own=\"org.example.Secret\"/>",
            "own=\"com.example.token\" log=\"true\"",
            "send_member=\"SetPassword\"/>",
            "https://example.com:80/a@b",
            "https://user@example.com",
            "https://user:@example.com",
        ] {
            assert!(!has_secret(line), "{line}");
        }
    }

    #[test]
    fn protections() {
        assert!(has_protection(" <deny own='a.b'/> "));
        assert!(has_protection("<user>bus</user>"));
        assert!(!has_protection("<allow own='a.b'/> deny"));
    }
}
