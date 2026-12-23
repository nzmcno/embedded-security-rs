//! Names that resemble known ones, and values for yes and no.

use crate::text::unquote;

/// Longest name that is compared.
const MAX_NAME: usize = 40;
/// Shorter names resemble too many others.
const MIN_NAME: usize = 5;

/// A name in lower case without `-`, `_` and `:`.
struct Plain {
    bytes: [u8; MAX_NAME],
    len: usize,
}

impl Plain {
    fn of(name: &[u8]) -> Option<Self> {
        let mut plain = Self {
            bytes: [0; MAX_NAME],
            len: 0,
        };
        for byte in name.iter().filter(|byte| !b"-_:".contains(byte)) {
            *plain.bytes.get_mut(plain.len)? = byte.to_ascii_lowercase();
            plain.len = plain.len.saturating_add(1);
        }
        (plain.len >= MIN_NAME).then_some(plain)
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Whether the name differs from a known one only by case, `-`, `_` or `:`, or by one
/// letter: another one, one more, one less, or two exchanged.
pub(crate) fn resembles<'k>(name: &[u8], known: impl IntoIterator<Item = &'k str>) -> bool {
    let Some(name) = Plain::of(name) else {
        return false;
    };
    known
        .into_iter()
        .filter_map(|known| Plain::of(known.as_bytes()))
        .any(|known| is_near(name.as_slice(), known.as_slice()))
}

fn is_near(left: &[u8], right: &[u8]) -> bool {
    let same = left.iter().zip(right).take_while(|(l, r)| l == r).count();
    let left = left.get(same..).unwrap_or_default();
    let right = right.get(same..).unwrap_or_default();
    let is_exchanged = match (left, right) {
        ([l1, l2, l_rest @ ..], [r1, r2, r_rest @ ..]) => l1 == r2 && l2 == r1 && l_rest == r_rest,
        _ => false,
    };
    let left_rest = left.get(1..).unwrap_or_default();
    let right_rest = right.get(1..).unwrap_or_default();
    is_exchanged || left_rest == right_rest || left_rest == right || left == right_rest
}

/// What a value says about a protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// The protection is lowered.
    Weak,
    /// The protection stays.
    Safe,
    /// Cannot be judged.
    Unclear,
}

const YES: [&[u8]; 6] = [b"yes", b"true", b"with", b"on", b"enable", b"1"];
const NO: [&[u8]; 6] = [b"no", b"false", b"without", b"off", b"disable", b"0"];

/// Judges a value of apt. `weak` is the answer that lowers a protection.
///
/// In capital letters or quotation marks only the weak answer counts, because the manual
/// does not say whether these matter.
pub(crate) fn state(value: &[u8], weak: bool) -> State {
    let (weak_words, safe_words) = if weak { (YES, NO) } else { (NO, YES) };
    let plain = unquote(value);
    if weak_words.iter().any(|word| plain.eq_ignore_ascii_case(word)) {
        State::Weak
    } else if safe_words.contains(&value) {
        State::Safe
    } else {
        State::Unclear
    }
}

/// Whether the text is one of the names, in any case.
pub(crate) fn is_one_of(text: &[u8], names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| text.eq_ignore_ascii_case(name.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_names() {
        for name in [
            "signedby", "Signed_By", "sigend-by", "signed-b", "signed-byy", "singed-by",
            "signed-bi",
        ] {
            assert!(resembles(name.as_bytes(), ["signed-by"]), "{name}");
        }
        for name in ["signed", "sign-by", "arch", "", "by-signed"] {
            assert!(!resembles(name.as_bytes(), ["signed-by"]), "{name}");
        }
        // Too short, and too long.
        assert!(!resembles(b"date", ["date"]));
        assert!(!resembles(&[b'a'; 41], ["aaaaaaaa"]));
        assert!(!resembles(&[b'-'; 100], ["-----"]));
    }

    #[test]
    fn yes_and_no() {
        for (value, weak, expected) in [
            ("yes", true, State::Weak),
            ("Yes", true, State::Weak),
            ("no", true, State::Safe),
            ("No", true, State::Unclear),
            ("0", false, State::Weak),
            ("TRUE", false, State::Unclear),
            ("enable", false, State::Safe),
            ("\"yes\"", true, State::Weak),
            ("'no'", true, State::Unclear),
            ("", true, State::Unclear),
            ("ja", true, State::Unclear),
        ] {
            assert_eq!(state(value.as_bytes(), weak), expected, "{value}");
        }
    }
}
