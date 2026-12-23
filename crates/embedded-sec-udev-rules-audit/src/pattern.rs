//! Patterns of udev compared with names of usual devices.
//!
//! A sample is a name in which `#` stands for a digit, `@` for a small letter, `%` for
//! a capital letter and `*` for any text.

use core::ops::RangeInclusive;

/// The longest sample. Its places are bits of a `u32`.
const MAX_SAMPLE: usize = 30;

/// The parts of a value between `|`.
pub(crate) fn alternatives(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|byte| *byte == b'|')
}

/// Whether the pattern matches at least one name of the sample.
pub(crate) fn can_match(pattern: &[u8], sample: &str, any_case: bool) -> bool {
    compare(pattern, sample.as_bytes(), any_case, false)
}

/// Whether the pattern matches all names of the sample. `false` if in doubt.
pub(crate) fn covers(pattern: &[u8], sample: &str, any_case: bool) -> bool {
    compare(pattern, sample.as_bytes(), any_case, true)
}

/// Whether the pattern has a character that stands for itself and that is wanted.
/// Without one, as in `?*` or `[0-9]*`, it hardly picks anything.
pub(crate) fn has_literal(pattern: &[u8], is_wanted: fn(u8) -> bool) -> bool {
    let mut rest = pattern;
    while let Some((symbol, next)) = next_symbol(rest) {
        if matches!(symbol, Symbol::Byte(byte) if is_wanted(byte)) {
            return true;
        }
        rest = next;
    }
    false
}

/// Goes through the pattern and keeps the places of the sample that can be reached,
/// one bit for each. The work is the length of the pattern times that of the sample.
fn compare(pattern: &[u8], sample: &[u8], any_case: bool, all: bool) -> bool {
    if sample.len() > MAX_SAMPLE {
        return !all;
    }
    let end = 1u32 << sample.len();
    let mut places = 1u32;
    let mut rest = pattern;
    loop {
        if !all {
            // The text of a star in the sample can be empty.
            for (index, _) in stars(sample) {
                if places & (1 << index) != 0 {
                    places |= 2 << index;
                }
            }
        }
        let Some((symbol, next)) = next_symbol(rest) else {
            return places & end != 0;
        };
        let mut following = 0u32;
        for (index, wanted) in sample.iter().enumerate() {
            let place = 1u32 << index;
            if let Symbol::Star = symbol {
                if places & place != 0 {
                    places |= place << 1;
                }
            } else if places & place == 0 {
                continue;
            } else if *wanted == b'*' {
                // The star of the sample takes this character and can take more. Names
                // have no slash.
                if !all && !matches!(symbol, Symbol::Byte(b'/')) {
                    following |= place;
                }
            } else if symbol.fits(names(*wanted), any_case, all) {
                following |= place << 1;
            }
        }
        if let Symbol::Star = symbol {
            following = places;
        }
        if following == 0 {
            return false;
        }
        places = following;
        rest = next;
    }
}

fn stars(sample: &[u8]) -> impl Iterator<Item = (usize, &u8)> {
    sample.iter().enumerate().filter(|(_, byte)| **byte == b'*')
}

/// The characters for which a character of a sample stands.
const fn names(wanted: u8) -> RangeInclusive<u8> {
    match wanted {
        b'#' => b'0'..=b'9',
        b'@' => b'a'..=b'z',
        b'%' => b'A'..=b'Z',
        other => other..=other,
    }
}

/// A part of a pattern.
#[derive(Clone, Copy)]
enum Symbol<'a> {
    /// `*`
    Star,
    /// `?`
    Any,
    Byte(u8),
    /// The text in brackets, without a `!` in front.
    Class { is_negated: bool, body: &'a [u8] },
}

impl Symbol<'_> {
    /// Whether the symbol matches one of the characters, or all of them.
    fn fits(self, mut characters: RangeInclusive<u8>, any_case: bool, all: bool) -> bool {
        // What cannot be decided can match, but is not certain to match.
        if all {
            characters.all(|character| self.matches(character, any_case).unwrap_or(false))
        } else {
            characters.any(|character| self.matches(character, any_case).unwrap_or(true))
        }
    }

    /// `None` if this is not known.
    fn matches(self, character: u8, any_case: bool) -> Option<bool> {
        match self {
            Self::Star | Self::Any => Some(true),
            Self::Byte(byte) if any_case => Some(byte.eq_ignore_ascii_case(&character)),
            Self::Byte(byte) => Some(byte == character),
            Self::Class { is_negated, body } => {
                let is_unclear = body.contains(&b'\\')
                    || body
                        .windows(2)
                        .any(|pair| matches!(pair, b"[:" | b"[=" | b"[."));
                if is_unclear {
                    return None;
                }
                let is_inside = if any_case {
                    contains(body, character.to_ascii_lowercase())
                        || contains(body, character.to_ascii_uppercase())
                } else {
                    contains(body, character)
                };
                Some(is_inside != is_negated)
            }
        }
    }
}

/// Whether a character is in the text between brackets.
fn contains(mut body: &[u8], character: u8) -> bool {
    loop {
        body = match body {
            [] => return false,
            [first, b'-', last, rest @ ..] => {
                if (*first..=*last).contains(&character) {
                    return true;
                }
                rest
            }
            [first, rest @ ..] => {
                if *first == character {
                    return true;
                }
                rest
            }
        };
    }
}

fn next_symbol(pattern: &[u8]) -> Option<(Symbol<'_>, &[u8])> {
    Some(match pattern {
        [] => return None,
        [b'*', rest @ ..] => (Symbol::Star, rest),
        [b'?', rest @ ..] => (Symbol::Any, rest),
        [b'\\', byte, rest @ ..] => (Symbol::Byte(*byte), rest),
        [b'[', rest @ ..] => match read_class(rest) {
            Some(class) => class,
            None => (Symbol::Byte(b'['), rest),
        },
        [byte, rest @ ..] => (Symbol::Byte(*byte), rest),
    })
}

/// Reads what follows an opening bracket. `None` without a closing one.
fn read_class(text: &[u8]) -> Option<(Symbol<'_>, &[u8])> {
    let (is_negated, text) = match text {
        [b'!' | b'^', rest @ ..] => (true, rest),
        _ => (false, text),
    };
    // A closing bracket at the start belongs to the class.
    let mut end = usize::from(text.first() == Some(&b']'));
    loop {
        match text.get(end..)? {
            [] => return None,
            [b']', rest @ ..] => {
                let body = text.get(..end)?;
                return Some((Symbol::Class { is_negated, body }, rest));
            }
            // The next character has no special meaning.
            [b'\\', _, ..] => end = end.saturating_add(2),
            // A name such as `[:digit:]`. Without its end, the bracket is a character.
            [b'[', kind @ (b':' | b'=' | b'.'), rest @ ..] => {
                let length = rest
                    .windows(2)
                    .position(|pair| pair == [*kind, b']'].as_slice())
                    .map_or(1, |length| length.saturating_add(4));
                end = end.saturating_add(length);
            }
            _ => end = end.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn can(pattern: &str, sample: &str) -> bool {
        can_match(pattern.as_bytes(), sample, false)
    }

    fn all(pattern: &str, sample: &str) -> bool {
        covers(pattern.as_bytes(), sample, false)
    }

    #[test]
    fn possible_matches() {
        for (pattern, sample) in [
            ("mem", "mem"),
            ("*", "mem"),
            ("m*m", "mem"),
            ("?em", "mem"),
            ("[km]em", "mem"),
            ("[!a]em", "mem"),
            ("[a-z]em*", "mem"),
            ("\\mem", "mem"),
            ("sda", "sd@*"),
            ("sda1", "sd@*"),
            ("sd*", "sd@*"),
            ("*1", "sd@*"),
            ("s?[a-c][0-9]", "sd@*"),
            ("ttyUSB[0-9]*", "tty%*"),
            ("tty[[:upper:]]*", "tty%*"),
            ("1-1.2", "#*-#*"),
            ("mmcblk0rpmb", "mmcblk#rpmb"),
            ("[]m]em", "mem"),
            ("[[:alpha:]]em", "mem"),
            ("[^[:digit:]x]em", "mem"),
            // Brackets with an escape, or with a name that does not end.
            (r"[\]m]em", "mem"),
            ("[[:m]em", "mem"),
            ("[[=m=]]em", "mem"),
        ] {
            assert!(can(pattern, sample), "{pattern} {sample}");
        }
    }

    #[test]
    fn impossible_matches() {
        for (pattern, sample) in [
            ("", "mem"),
            ("me", "mem"),
            ("memo", "mem"),
            ("MEM", "mem"),
            ("[!m]em", "mem"),
            ("[^m]em", "mem"),
            ("[m", "mem"),
            ("sd", "sd@*"),
            ("sd1", "sd@*"),
            ("ttyUSB*", "tty#*"),
            ("tty[a-z]*", "tty%*"),
            ("foo*", "#:#*"),
            ("sda/x", "sd@*"),
            ("mem?", "mem"),
        ] {
            assert!(!can(pattern, sample), "{pattern} {sample}");
        }
        assert!(can_match(b"MEM", "mem", true));
        assert!(can_match(b"[M]em", "mem", true));
        assert!(!can_match(b"[!M]em", "mem", true));
    }

    #[test]
    fn complete_matches() {
        for (pattern, sample) in [
            ("mem", "mem"),
            ("*", "sd@*"),
            ("sd*", "sd@*"),
            ("sd[a-z]*", "sd@*"),
            ("sd?*", "sd@*"),
            ("tty[0-9]*", "tty#*"),
        ] {
            assert!(all(pattern, sample), "{pattern} {sample}");
        }
        for (pattern, sample) in [
            ("sda*", "sd@*"),
            ("sd[a-z]", "sd@*"),
            ("sd[a-y]*", "sd@*"),
            ("tty[0-8]*", "tty#*"),
            ("tty[[:digit:]]*", "tty#*"),
            ("me", "mem"),
        ] {
            assert!(!all(pattern, sample), "{pattern} {sample}");
        }
    }

    #[test]
    fn parts() {
        let count = |value: &str| alternatives(value.as_bytes()).count();
        assert_eq!((count(""), count("a|b"), count("a|")), (1, 2, 2));
        for (pattern, expected) in [
            ("a", true),
            ("[0-9]*x", true),
            (r"\*", true),
            ("[", true),
            ("", false),
            ("?*", false),
            ("[0-9a-f][!x]*", false),
        ] {
            assert_eq!(has_literal(pattern.as_bytes(), |_| true), expected, "{pattern}");
        }
        assert!(has_literal(b"usb1", |byte| byte.is_ascii_digit()));
        assert!(!has_literal(b"usb[0-9]*", |byte| byte.is_ascii_digit()));
    }
}
