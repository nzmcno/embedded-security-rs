//! Reads and judges `ipsec.secrets`: lines with `selectors : TYPE secret`.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::policy::{Format, Policy, Source};
use crate::reader;
use crate::secret::{self, Purpose};
use crate::text;
use crate::totals::{unknown, Totals};

/// Kinds of secrets.
const TYPES: [(&str, Kind); 8] = [
    ("ECDSA", Kind::KeyFile),
    ("EAP", Kind::Secret(Purpose::Password)),
    ("NTLM", Kind::Secret(Purpose::Hash)),
    ("P12", Kind::KeyFile),
    ("PIN", Kind::KeyFile),
    ("PSK", Kind::Secret(Purpose::Shared)),
    ("RSA", Kind::KeyFile),
    ("XAUTH", Kind::Secret(Purpose::Password)),
];

#[derive(Clone, Copy)]
enum Kind {
    Secret(Purpose),
    /// A file or smart card, with an optional password after it.
    KeyFile,
}

pub(crate) fn audit(
    sources: &[Source<'_>],
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    for (file, source) in sources.iter().enumerate() {
        if source.format != Format::IpsecSecrets {
            continue;
        }
        for (place, raw) in reader::lines(file, source.text) {
            judge_line(raw, place, policy, totals, report);
        }
    }
}

fn judge_line(
    raw: &[u8],
    place: Place,
    policy: &Policy,
    totals: &mut Totals,
    report: &mut dyn Report,
) {
    let mut add = |severity, kind| report.add(Finding::new(severity, kind).at(place));
    let (line, is_open) = without_comment(raw);
    let line = text::trim(line);
    if line.is_empty() {
        return;
    }
    let (word, rest) = text::first_word(line);
    if word == b"include" && !rest.starts_with(b":") {
        add(policy.further_file(), FindingKind::Include);
        return;
    }
    if is_open {
        add(Severity::High, FindingKind::QuoteOpen);
    }
    let Some(parts) = split(line) else {
        add(Severity::Medium, FindingKind::LineMalformed);
        return;
    };
    if !parts.is_clean {
        // Judged as it was probably meant.
        add(Severity::Medium, FindingKind::LineMalformed);
    }
    let (kind, value) = text::first_word(parts.secret);
    let known = TYPES
        .iter()
        .find(|(name, _)| kind.eq_ignore_ascii_case(name.as_bytes()));
    let Some((_, known)) = known else {
        unknown(place, report);
        return;
    };
    match *known {
        Kind::Secret(purpose) => {
            let secret = unquote(value, place, report);
            secret::judge(secret, purpose, place, "secret", &mut totals.in_text, report);
            if purpose == Purpose::Shared {
                totals.has_shared_secret = true;
                // By the manual, a single selector is only compared with the name of
                // this device, so that the peer stays open.
                let selectors = || {
                    parts
                        .selectors
                        .split(|byte| text::is_blank(*byte))
                        .filter(|selector| !selector.is_empty())
                };
                if selectors().count() < 2 || selectors().any(text::is_any_identity) {
                    let kind = FindingKind::SecretForEverybody;
                    report.add(Finding::new(Severity::Low, kind).at(place));
                }
            }
        }
        Kind::KeyFile => {
            let (path, password) = first_value(value);
            if path.is_empty() {
                report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
            }
            reader::check_paths(path, place, "secret", Severity::Medium, report);
            if !matches!(password, b"" | b"\"\"") && !password.starts_with(b"%prompt") {
                totals.in_text.add_line(place);
            }
        }
    }
}

/// The line up to a `#` at its start or after white space, outside of quotes, and
/// whether a quote stays open. There are no escapes in this file.
fn without_comment(line: &[u8]) -> (&[u8], bool) {
    let mut is_quoted = false;
    let mut previous = b' ';
    for (index, byte) in line.iter().enumerate() {
        match byte {
            b'"' => is_quoted = !is_quoted,
            b'#' if !is_quoted && text::is_blank(previous) => {
                return (line.get(..index).unwrap_or(line), false);
            }
            _ => {}
        }
        previous = *byte;
    }
    (line, is_quoted)
}

struct Parts<'a> {
    selectors: &'a [u8],
    /// Type and secret.
    secret: &'a [u8],
    /// Whether the colon stands between white space.
    is_clean: bool,
}

/// Splits at the colon that ends the selectors. Colons inside of IPv6 addresses have
/// no white space around them. If there is no such colon, one next to a known type is
/// taken.
fn split(line: &[u8]) -> Option<Parts<'_>> {
    let is_blank = |byte: Option<&u8>| byte.map_or(true, |byte| text::is_blank(*byte));
    let mut nearly = None;
    let mut is_quoted = false;
    for (index, byte) in line.iter().enumerate() {
        is_quoted ^= *byte == b'"';
        if is_quoted || *byte != b':' {
            continue;
        }
        let before = line.get(..index).unwrap_or(&[]);
        let after = line.get(index.saturating_add(1)..).unwrap_or(&[]);
        let is_clean = is_blank(before.last()) && is_blank(after.first());
        let parts = Parts {
            selectors: text::trim(before),
            secret: text::trim(after),
            is_clean,
        };
        if is_clean {
            return Some(parts);
        }
        let (kind, _) = text::first_word(parts.secret);
        let is_type = TYPES
            .iter()
            .any(|(name, _)| kind.eq_ignore_ascii_case(name.as_bytes()));
        if is_type && nearly.is_none() {
            nearly = Some(parts);
        }
    }
    nearly
}

/// The first value of a line, without quotes, and the rest.
fn first_value(text: &[u8]) -> (&[u8], &[u8]) {
    let [b'"', quoted @ ..] = text else {
        return text::first_word(text);
    };
    let end = quoted
        .iter()
        .position(|byte| *byte == b'"')
        .unwrap_or(quoted.len());
    let rest = quoted.get(end.saturating_add(1)..).unwrap_or(&[]);
    (quoted.get(..end).unwrap_or(quoted), text::trim(rest))
}

/// The secret. The manual wants quotes, except around `0x` and `0s`.
fn unquote<'a>(value: &'a [u8], place: Place, report: &mut dyn Report) -> &'a [u8] {
    let (secret, rest) = first_value(value);
    let is_quoted = value.starts_with(b"\"");
    let is_encoded = secret.starts_with(b"0x") || secret.starts_with(b"0s");
    if !rest.is_empty() || !is_quoted && !is_encoded && !secret.is_empty() {
        report.add(Finding::new(Severity::Medium, FindingKind::LineMalformed).at(place));
    }
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colons() {
        let parts = |line: &'static str| {
            split(line.as_bytes()).map(|parts| (parts.selectors, parts.secret, parts.is_clean))
        };
        assert_eq!(
            parts("2001:db8::1 a : PSK \"b : c\""),
            Some((&b"2001:db8::1 a"[..], &b"PSK \"b : c\""[..], true))
        );
        assert_eq!(parts(": PSK \"b\""), Some((&b""[..], &b"PSK \"b\""[..], true)));
        assert_eq!(parts(":PSK \"b\""), Some((&b""[..], &b"PSK \"b\""[..], false)));
        assert_eq!(parts("a: psk \"b\""), Some((&b"a"[..], &b"psk \"b\""[..], false)));
        assert_eq!(parts("2001:db8::1 PSK \"b\""), None);
        assert_eq!(parts("a \"b : c\""), None);
    }

    #[test]
    fn comments_and_values() {
        assert_eq!(without_comment(b"# a"), (&b""[..], false));
        assert_eq!(without_comment(b"a# b # c"), (&b"a# b "[..], false));
        assert_eq!(without_comment(b"\"a # b\""), (&b"\"a # b\""[..], false));
        assert_eq!(without_comment(b"\"a # b"), (&b"\"a # b"[..], true));
        assert_eq!(first_value(b"\"a b\" c"), (&b"a b"[..], &b"c"[..]));
        assert_eq!(first_value(b"a b"), (&b"a"[..], &b"b"[..]));
        assert_eq!(first_value(b"\"a"), (&b"a"[..], &b""[..]));
    }
}
