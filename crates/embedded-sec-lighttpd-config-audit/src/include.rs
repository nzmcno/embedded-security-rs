//! Which of the supplied texts an `include` means.

use crate::policy::File;
use crate::text::{Bytes, Lexer, Str, Token};
use crate::value::Value;

/// An `include` that is being followed.
#[derive(Clone, Copy)]
pub(crate) struct Include<'a> {
    pub(crate) pattern: Value<'a>,
    /// The text read last because of it.
    pub(crate) last: Option<usize>,
}

impl Include<'_> {
    /// The next text, in the order of the names.
    pub(crate) fn next(&self, files: &[File<'_>]) -> Option<usize> {
        let elements = Elements::new(self.pattern);
        if !elements.clone().any(|element| element != Element::AnyText) {
            // Only variables: this could mean every text.
            return None;
        }
        let after = self
            .last
            .and_then(|last| files.get(last))
            .map(|file| file.name);
        files
            .iter()
            .enumerate()
            .filter(|(_, file)| after.map_or(true, |after| file.name > after))
            .filter(|(_, file)| fits(&elements, file.name.as_bytes()))
            .min_by_key(|(_, file)| file.name)
            .map(|(index, _)| index)
    }
}

/// A part of the name in an `include`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Element {
    Byte(u8),
    /// `?`
    One,
    /// `*`: everything up to a slash.
    Star,
    /// A variable. Its value is not known here.
    AnyText,
}

/// Iterator over the parts of the name.
#[derive(Clone)]
struct Elements<'a> {
    lexer: Lexer<'a>,
    bytes: Bytes<'a>,
    is_begun: bool,
}

impl<'a> Elements<'a> {
    fn new(pattern: Value<'a>) -> Self {
        Self {
            lexer: pattern.lexer(),
            bytes: Str::new(b"").bytes(),
            is_begun: false,
        }
    }
}

impl Iterator for Elements<'_> {
    type Item = Element;

    fn next(&mut self) -> Option<Element> {
        loop {
            if let Some(byte) = self.bytes.next() {
                return Some(match byte {
                    b'*' => Element::Star,
                    b'?' => Element::One,
                    _ => Element::Byte(byte),
                });
            }
            let mut ahead = self.lexer;
            if self.is_begun && !matches!(ahead.token(), Token::Plus) {
                return None;
            }
            match ahead.token() {
                Token::Text(text) => self.bytes = text.bytes(),
                Token::Key(_) => {
                    self.lexer = ahead;
                    self.is_begun = true;
                    return Some(Element::AnyText);
                }
                _ => return None,
            }
            self.lexer = ahead;
            self.is_begun = true;
        }
    }
}

/// Whether the name fits. A relative pattern may leave out the directory.
fn fits(elements: &Elements<'_>, name: &[u8]) -> bool {
    let is_absolute = matches!(
        elements.clone().next(),
        Some(Element::Byte(b'/') | Element::AnyText)
    );
    if is_absolute {
        return fits_exactly(elements.clone(), name);
    }
    fits_exactly(elements.clone(), name)
        || name
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'/')
            .any(|(slash, _)| {
                name.get(slash + 1..)
                    .is_some_and(|rest| fits_exactly(elements.clone(), rest))
            })
}

/// Goes back to the last `*` or variable if a character does not fit.
fn fits_exactly(mut elements: Elements<'_>, name: &[u8]) -> bool {
    let mut rest = name;
    let mut star: Option<(Elements<'_>, &[u8])> = None;
    let mut variable: Option<(Elements<'_>, &[u8])> = None;
    loop {
        // As in a shell, only a written dot fits the one of a hidden file.
        let is_hidden = rest.first() == Some(&b'.')
            && match name.len().checked_sub(rest.len() + 1) {
                Some(before) => name.get(before) == Some(&b'/'),
                None => true,
            };
        match (elements.next(), rest.split_first()) {
            (None, None) => return true,
            (Some(Element::Star), _) if !is_hidden => {
                star = Some((elements.clone(), rest));
                continue;
            }
            (Some(Element::AnyText), _) => {
                variable = Some((elements.clone(), rest));
                star = None;
                continue;
            }
            (Some(Element::Byte(wanted)), Some((byte, after))) if wanted == *byte => {
                rest = after;
                continue;
            }
            (Some(Element::One), Some((byte, after))) if *byte != b'/' && !is_hidden => {
                rest = after;
                continue;
            }
            _ => {}
        }
        // Let the `*` take one more character, or else the variable.
        let longer = match &mut star {
            Some((after_star, taken)) if taken.first().is_some_and(|byte| *byte != b'/') => {
                *taken = taken.get(1..).unwrap_or_default();
                Some((after_star.clone(), *taken))
            }
            _ => None,
        };
        let longer = match (longer, &mut variable) {
            (Some(longer), _) => Some(longer),
            (None, Some((after_variable, taken))) if !taken.is_empty() => {
                *taken = taken.get(1..).unwrap_or_default();
                star = None;
                Some((after_variable.clone(), *taken))
            }
            _ => None,
        };
        let Some((next_elements, next_rest)) = longer else {
            return false;
        };
        elements = next_elements;
        rest = next_rest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// All texts that an `include` with this expression means, in order.
    fn included(expression: &str, names: &[&str]) -> Vec<usize> {
        let files: Vec<File<'_>> = names.iter().map(|name| File::new(name, b"")).collect();
        let mut include = Include {
            pattern: Value::new(Lexer::new(expression.as_bytes())),
            last: None,
        };
        let mut found = Vec::new();
        while let Some(index) = include.next(&files) {
            found.push(index);
            include.last = Some(index);
        }
        found
    }

    #[test]
    fn names() {
        let names = [
            "/etc/lighttpd/lighttpd.conf",
            "/etc/lighttpd/conf.d/20-b.conf",
            "/etc/lighttpd/conf.d/10-a.conf",
            "/etc/lighttpd/conf.d/old/10-a.conf",
            "/etc/lighttpd/mime.conf",
        ];
        for (expression, expected) in [
            ("\"/etc/lighttpd/mime.conf\"", &[4][..]),
            ("\"mime.conf\"", &[4]),
            ("\"ime.conf\"", &[]),
            ("\"/etc/lighttpd/mime\"", &[]),
            // In the order of the names, not of the texts.
            ("\"/etc/lighttpd/conf.d/*.conf\"", &[2, 1]),
            ("\"conf.d/*.conf\"", &[2, 1]),
            ("\"conf.d/?0-*\"", &[2, 1]),
            ("\"/etc/*/*/*/*.conf\"", &[3]),
            ("\"/etc/lighttpd/*.c*f\"", &[0, 4]),
            ("dir + \"/mime.conf\"", &[4]),
            ("dir + \"/conf.d/*.conf\"", &[2, 1]),
            ("dir + \"/\" + name + \"0-a.conf\"", &[2, 3]),
            ("dir", &[]),
            ("\"[lm]*.conf\"", &[]),
        ] {
            assert_eq!(included(expression, &names), expected, "{expression}");
        }
    }

    #[test]
    fn hidden_names() {
        let names = ["/etc/web/.a.conf", "/etc/web/b.conf", "/etc/web/.conf"];
        for (expression, expected) in [
            ("\"*.conf\"", &[1][..]),
            ("\"/etc/web/*\"", &[1]),
            ("\"/etc/web/?a.conf\"", &[]),
            ("\"/etc/web/.*\"", &[0, 2]),
        ] {
            assert_eq!(included(expression, &names), expected, "{expression}");
        }
    }

    #[test]
    fn equal_names() {
        // Only one of them is read.
        assert_eq!(included("\"a\"", &["a", "a"]).len(), 1);
    }
}
