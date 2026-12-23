//! SPDX license expression syntax (SPDX 2.3 Annex D).

use crate::ErrorKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Open,
    Close,
    Word(&'a str),
}

struct Tokens<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Only the space separates tokens. Any other white space ends up in a
        // word and fails the identifier check.
        let text = self.rest.trim_start_matches(' ');
        let first = text.chars().next()?;
        let end = match first {
            '(' | ')' => 1,
            _ => text
                .find(|c: char| matches!(c, ' ' | '(' | ')'))
                .unwrap_or(text.len()),
        };
        let (word, rest) = text.split_at_checked(end)?;
        self.rest = rest;
        Some(match first {
            '(' => Token::Open,
            ')' => Token::Close,
            _ => Token::Word(word),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// A license or `(` must follow.
    Operand,
    /// After a single license, which may take `WITH`.
    License,
    /// After `)` or an exception.
    Complete,
    /// An exception id must follow `WITH`.
    Exception,
}

/// Checks the syntax of a license expression.
///
/// Identifiers are not looked up in the SPDX License List.
pub(crate) fn check_expression(expression: &str) -> Result<(), ErrorKind> {
    // The nesting depth cannot exceed the length of the expression.
    let mut depth = 0usize;
    let mut state = State::Operand;
    for token in (Tokens { rest: expression }) {
        state = match (state, token) {
            (State::Operand, Token::Open) => {
                depth += 1;
                State::Operand
            }
            (State::Operand, Token::Word(word)) if is_license(word) => State::License,
            (State::License | State::Complete, Token::Close) if depth > 0 => {
                depth -= 1;
                State::Complete
            }
            (State::License | State::Complete, Token::Word("AND" | "OR")) => State::Operand,
            (State::License, Token::Word("WITH")) => State::Exception,
            (State::Exception, Token::Word(word)) if is_listed_id(word) => State::Complete,
            _ => return Err(ErrorKind::InvalidLicenseExpression),
        };
    }
    if depth == 0 && matches!(state, State::License | State::Complete) {
        Ok(())
    } else {
        Err(ErrorKind::InvalidLicenseExpression)
    }
}

/// The `LicenseRef-` and `DocumentRef-` operands of a checked expression.
pub(crate) fn references(expression: &str) -> impl Iterator<Item = &str> + '_ {
    Tokens { rest: expression }.filter_map(|token| match token {
        Token::Word(word) if is_reference(word) => Some(word),
        _ => None,
    })
}

/// `LicenseRef-` followed by an SPDX `idstring`.
pub(crate) fn is_license_ref(word: &str) -> bool {
    word.strip_prefix("LicenseRef-").is_some_and(is_idstring)
}

pub(crate) fn is_document_ref(word: &str) -> bool {
    word.starts_with("DocumentRef-")
}

fn is_reference(word: &str) -> bool {
    word.starts_with("LicenseRef-") || is_document_ref(word)
}

fn is_license(word: &str) -> bool {
    if let Some(reference) = word.strip_prefix("DocumentRef-") {
        return reference
            .split_once(':')
            .is_some_and(|(document, license)| is_idstring(document) && is_license_ref(license));
    }
    is_license_ref(word) || is_listed_id(word.strip_suffix('+').unwrap_or(word))
}

/// An identifier that could be on the SPDX License List.
fn is_listed_id(word: &str) -> bool {
    is_idstring(word)
        && !is_reference(word)
        && !["AND", "OR", "WITH", "NONE", "NOASSERTION"]
            .iter()
            .any(|keyword| keyword.eq_ignore_ascii_case(word))
}

fn is_idstring(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn valid_expressions() {
        for expression in [
            "MIT",
            "CDDL-1.0+",
            "MIT OR Apache-2.0",
            "  MIT   OR Apache-2.0 ",
            "(MIT)",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
            "MIT AND(BSD-3-Clause OR ISC)",
            "((MIT))OR((ISC))",
            "GPL-2.0-or-later WITH Bison-exception-2.2 OR MIT",
            "LicenseRef-23",
            "DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2",
        ] {
            assert_eq!(check_expression(expression), Ok(()), "{expression}");
        }
    }

    #[test]
    fn invalid_expressions() {
        for expression in [
            "",
            " ",
            "()",
            "(",
            ")",
            "(MIT",
            "MIT)",
            "MIT ISC",
            "MIT(ISC)",
            "MIT OR",
            "OR MIT",
            "MIT AND OR ISC",
            "MIT or ISC",
            "MIT/ISC",
            "MIT +",
            "MIT++",
            "+",
            "MIT\nPackageName: x",
            "MIT\tOR ISC",
            "MIT WITH",
            "MIT WITH (x)",
            "MIT WITH LicenseRef-x",
            "(MIT) WITH x",
            "MIT WITH x WITH y",
            "NONE",
            "NOASSERTION",
            "MIT OR NONE",
            "LicenseRef-",
            "LicenseRef-a+",
            "LicenseRef-a_b",
            "DocumentRef-a",
            "DocumentRef-:LicenseRef-a",
            "DocumentRef-a:MIT",
            "M\u{ed}T",
        ] {
            assert_eq!(
                check_expression(expression),
                Err(ErrorKind::InvalidLicenseExpression),
                "{expression:?}"
            );
        }
    }

    #[test]
    fn references_are_listed_in_order() {
        let found: Vec<&str> =
            references("(LicenseRef-b OR MIT) AND DocumentRef-d:LicenseRef-a").collect();
        assert_eq!(found, ["LicenseRef-b", "DocumentRef-d:LicenseRef-a"]);
    }
}
