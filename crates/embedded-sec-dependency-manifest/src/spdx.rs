//! SPDX license expressions (SPDX Specification v2.3, Annex D).
//!
//! Grammar (D.1, paraphrased): `idstring = 1*(ALPHA / DIGIT / "-" / ".")`;
//! a simple expression is a license id, a license id followed directly by
//! `+`, or `["DocumentRef-" idstring ":"] "LicenseRef-" idstring`; `WITH`
//! attaches an exception id to a simple expression; `AND` and `OR` combine
//! expressions; parentheses group. Precedence (D.4.5): `+` > `WITH` > `AND` >
//! `OR`. Operators are case-sensitive, identifiers case-insensitive (D.2).
//!
//! Operator case: SPDX 2.3 D.2 says operators "should be matched in a
//! case-sensitive manner"; by default this parser recognises **only** `AND`,
//! `OR` and `WITH` in upper case. SPDX 3.0.1 (Annex B) also permits the
//! all-lowercase forms (`and`/`or`/`with`, "letters must be all upper case or
//! all lower case"); they are accepted only when
//! [`SpdxLimits::allow_lowercase_operators`] is set (default off). Mixed case
//! (`And`, `oR`) is never an operator.
//!
//! Operator-looking identifiers: `license-id` is a short identifier from the
//! SPDX License List (2.3 D.1 / Annex A.1), which contains no `AND`, `OR` or
//! `WITH`, and `+` is only valid as a suffix on a license id. A word that
//! equals `AND`/`OR`/`WITH` ignoring ASCII case but is not accepted as an
//! operator in the current mode (`and` in strict mode, `And`, `AND+`, `or+`)
//! is therefore rejected with [`SpdxError::OperatorAsIdentifier`] instead of
//! being read as a license id.
//!
//! The parser is recursive descent with a hard depth limit and emits
//! postfix (reverse Polish) [`Node`]s into a fixed-capacity buffer.

use crate::SpdxError;

/// Absolute cap on [`SpdxLimits::max_depth`] (recursion bound).
pub const MAX_DEPTH_CAP: u8 = 32;

/// Parser limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SpdxLimits {
    /// Maximum number of tokens.
    pub max_tokens: u16,
    /// Maximum parenthesis nesting (clamped to [`MAX_DEPTH_CAP`]).
    pub max_depth: u8,
    /// Treat `/` as `OR` (legacy Cargo `license = "MIT/Apache-2.0"` style).
    pub accept_slash_as_or: bool,
    /// Also accept the all-lowercase operators `and`, `or` and `with`
    /// (SPDX 3.0.1 Annex B). Default `false` (SPDX 2.3 D.2: uppercase only).
    /// Mixed-case spellings are rejected in either mode.
    pub allow_lowercase_operators: bool,
}

impl SpdxLimits {
    /// 64 tokens, depth 16, `/` rejected, uppercase operators only.
    pub const DEFAULT: Self = Self {
        max_tokens: 64,
        max_depth: 16,
        accept_slash_as_or: false,
        allow_lowercase_operators: false,
    };

    /// Returns a copy with [`SpdxLimits::accept_slash_as_or`] set.
    #[must_use]
    pub const fn with_slash_as_or(self, accept_slash_as_or: bool) -> Self {
        Self {
            accept_slash_as_or,
            ..self
        }
    }

    /// Returns a copy with [`SpdxLimits::allow_lowercase_operators`] set
    /// (SPDX 3.0.1 all-lowercase `and`/`or`/`with`).
    #[must_use]
    pub const fn with_lowercase_operators(self, allow_lowercase_operators: bool) -> Self {
        Self {
            allow_lowercase_operators,
            ..self
        }
    }

    /// Returns a copy with explicit token and depth limits.
    #[must_use]
    pub const fn with_bounds(self, max_tokens: u16, max_depth: u8) -> Self {
        Self {
            max_tokens,
            max_depth,
            ..self
        }
    }
}

impl Default for SpdxLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A simple expression: license id or reference, with optional `+` and
/// optional `WITH` exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct LicenseLeaf<'a> {
    /// License id (e.g. `MIT`) or `LicenseRef-...`.
    pub id: &'a [u8],
    /// `true` if written with a trailing `+` (or-later).
    pub or_later: bool,
    /// Exception id after `WITH`.
    pub exception: Option<&'a [u8]>,
    /// `DocumentRef-...` prefix of an external license reference.
    pub document_ref: Option<&'a [u8]>,
}

impl LicenseLeaf<'_> {
    /// `true` for `LicenseRef-...` user-defined references.
    #[must_use]
    pub fn is_license_ref(&self) -> bool {
        self.id.starts_with(b"LicenseRef-")
    }
}

/// Postfix node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Node<'a> {
    /// Operand.
    Leaf(LicenseLeaf<'a>),
    /// Conjunction of the two preceding operands.
    And,
    /// Disjunction of the two preceding operands.
    Or,
}

/// Result of evaluating an expression against a [`LicensePolicy`].
///
/// Ordered `Denied < NotAllowed < Allowed`: `AND` takes the minimum and `OR`
/// the maximum of its operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LicenseVerdict {
    /// Every choice requires a denied license.
    Denied,
    /// No choice is fully on the allow list (and none is fully allowed).
    NotAllowed,
    /// At least one choice uses only allowed licenses.
    Allowed,
}

/// Caller allow/deny policy. Id comparisons are ASCII case-insensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LicensePolicy<'p> {
    /// Allowed license ids (and `LicenseRef-...` references).
    pub allow: &'p [&'p [u8]],
    /// Denied license ids (deny wins over allow).
    pub deny: &'p [&'p [u8]],
    /// Exceptions acceptable after `WITH`.
    pub allowed_exceptions: &'p [&'p [u8]],
    /// Known license ids (e.g. from the SPDX license list); when non-empty,
    /// ids not in this list produce `LicenseUnknownId` findings.
    pub known_ids: &'p [&'p [u8]],
    /// Accept `id+` when `id` is allowed.
    pub allow_or_later: bool,
}

impl<'p> LicensePolicy<'p> {
    /// Policy with allow and deny lists; no exceptions, no known-id list,
    /// `+` not accepted.
    #[must_use]
    pub const fn new(allow: &'p [&'p [u8]], deny: &'p [&'p [u8]]) -> Self {
        Self {
            allow,
            deny,
            allowed_exceptions: &[],
            known_ids: &[],
            allow_or_later: false,
        }
    }

    /// Sets [`LicensePolicy::allowed_exceptions`].
    #[must_use]
    pub const fn with_exceptions(self, allowed_exceptions: &'p [&'p [u8]]) -> Self {
        Self {
            allowed_exceptions,
            ..self
        }
    }

    /// Sets [`LicensePolicy::known_ids`].
    #[must_use]
    pub const fn with_known_ids(self, known_ids: &'p [&'p [u8]]) -> Self {
        Self { known_ids, ..self }
    }

    /// Sets [`LicensePolicy::allow_or_later`].
    #[must_use]
    pub const fn with_or_later(self, allow_or_later: bool) -> Self {
        Self {
            allow_or_later,
            ..self
        }
    }

    /// `true` if `known_ids` is non-empty, the leaf is not a `LicenseRef-`
    /// reference, and its id is not in `known_ids` (case-insensitive).
    #[must_use]
    pub fn is_unknown_id(&self, leaf: &LicenseLeaf<'_>) -> bool {
        !self.known_ids.is_empty() && !leaf.is_license_ref() && !contains_ci(self.known_ids, leaf.id)
    }

    fn leaf_verdict(&self, leaf: &LicenseLeaf<'_>) -> LicenseVerdict {
        if contains_ci(self.deny, leaf.id) {
            return LicenseVerdict::Denied;
        }
        let base_ok = contains_ci(self.allow, leaf.id);
        let plus_ok = !leaf.or_later || self.allow_or_later;
        let exception_ok = leaf
            .exception
            .map_or(true, |e| contains_ci(self.allowed_exceptions, e));
        if base_ok && plus_ok && exception_ok {
            LicenseVerdict::Allowed
        } else {
            LicenseVerdict::NotAllowed
        }
    }
}

/// ASCII case-insensitive membership test.
pub(crate) fn contains_ci(list: &[&[u8]], id: &[u8]) -> bool {
    list.iter().any(|x| x.eq_ignore_ascii_case(id))
}

/// A parsed license expression in postfix form with capacity `N` nodes.
///
/// RAM estimate: `N * size_of::<Node>()` (≈ 28 bytes on 32-bit) + 1 word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseExpression<'a, const N: usize> {
    nodes: [Node<'a>; N],
    len: usize,
}

impl<'a, const N: usize> LicenseExpression<'a, N> {
    /// Parses `text`.
    ///
    /// # Errors
    ///
    /// See [`SpdxError`].
    pub fn parse(text: &'a [u8], limits: &SpdxLimits) -> Result<Self, SpdxError> {
        let mut parser = Parser {
            lexer: Lexer {
                src: text,
                pos: 0,
                tokens: 0,
                max_tokens: limits.max_tokens,
                slash_as_or: limits.accept_slash_as_or,
                lowercase_ops: limits.allow_lowercase_operators,
            },
            peeked: None,
            max_depth: if limits.max_depth > MAX_DEPTH_CAP {
                MAX_DEPTH_CAP
            } else {
                limits.max_depth
            },
            out: Self {
                nodes: [Node::And; N],
                len: 0,
            },
        };
        if parser.peek()?.is_none() {
            return Err(SpdxError::Empty);
        }
        parser.parse_or(0)?;
        match parser.peek()? {
            None => Ok(parser.out),
            Some(Tok::RParen) => Err(SpdxError::UnbalancedParens),
            Some(_) => Err(SpdxError::UnexpectedToken),
        }
    }

    /// Postfix nodes.
    #[must_use]
    pub fn nodes(&self) -> &[Node<'a>] {
        self.nodes.get(..self.len).unwrap_or(&[])
    }

    /// All operands in order of appearance.
    pub fn leaves(&self) -> impl Iterator<Item = LicenseLeaf<'a>> + '_ {
        self.nodes().iter().filter_map(|n| match n {
            Node::Leaf(leaf) => Some(*leaf),
            Node::And | Node::Or => None,
        })
    }

    /// Evaluates against `policy` (`AND` = min, `OR` = max over
    /// `Denied < NotAllowed < Allowed`). Uses an `N`-entry stack of
    /// one-byte verdicts.
    #[must_use]
    pub fn evaluate(&self, policy: &LicensePolicy<'_>) -> LicenseVerdict {
        let mut stack = [LicenseVerdict::Denied; N];
        let mut sp = 0usize;
        for node in self.nodes() {
            match node {
                Node::Leaf(leaf) => {
                    let Some(slot) = stack.get_mut(sp) else {
                        return LicenseVerdict::Denied;
                    };
                    *slot = policy.leaf_verdict(leaf);
                    sp += 1;
                }
                Node::And | Node::Or => {
                    let (Some(&b), Some(&a)) = (
                        sp.checked_sub(1).and_then(|i| stack.get(i)),
                        sp.checked_sub(2).and_then(|i| stack.get(i)),
                    ) else {
                        // Unreachable for parser output; fail closed.
                        return LicenseVerdict::Denied;
                    };
                    let combined = if matches!(node, Node::And) { a.min(b) } else { a.max(b) };
                    sp -= 1;
                    if let Some(slot) = stack.get_mut(sp - 1) {
                        *slot = combined;
                    }
                }
            }
        }
        match (sp, stack.first()) {
            (1, Some(&v)) => v,
            _ => LicenseVerdict::Denied,
        }
    }

    fn push(&mut self, node: Node<'a>) -> Result<(), SpdxError> {
        let slot = self.nodes.get_mut(self.len).ok_or(SpdxError::CapacityExceeded)?;
        *slot = node;
        self.len += 1;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok<'a> {
    LParen,
    RParen,
    And,
    Or,
    With,
    /// Identifier run and whether `+` followed immediately.
    Ident(&'a [u8], bool),
}

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    tokens: u16,
    max_tokens: u16,
    slash_as_or: bool,
    lowercase_ops: bool,
}

/// Operator words, compared ASCII case-insensitively to detect
/// operator-looking identifiers.
const OPERATOR_WORDS: [&[u8]; 3] = [b"AND", b"OR", b"WITH"];

/// `true` if `text` equals `AND`, `OR` or `WITH` ignoring ASCII case.
fn is_operator_word(text: &[u8]) -> bool {
    OPERATOR_WORDS.iter().any(|w| text.eq_ignore_ascii_case(w))
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b':'
}

impl<'a> Lexer<'a> {
    fn next_token(&mut self) -> Result<Option<Tok<'a>>, SpdxError> {
        while self.src.get(self.pos).is_some_and(|b| b.is_ascii_whitespace()) {
            self.pos += 1;
        }
        let Some(&b) = self.src.get(self.pos) else {
            return Ok(None);
        };
        self.tokens = self.tokens.saturating_add(1);
        if self.tokens > self.max_tokens {
            return Err(SpdxError::TooManyTokens);
        }
        let tok = match b {
            b'(' => {
                self.pos += 1;
                Tok::LParen
            }
            b')' => {
                self.pos += 1;
                Tok::RParen
            }
            b'/' if self.slash_as_or => {
                self.pos += 1;
                Tok::Or
            }
            b if is_ident_byte(b) => {
                let start = self.pos;
                while self.src.get(self.pos).is_some_and(|&c| is_ident_byte(c)) {
                    self.pos += 1;
                }
                let text = self.src.get(start..self.pos).unwrap_or(&[]);
                let plus = self.src.get(self.pos) == Some(&b'+');
                if plus {
                    self.pos += 1;
                }
                let operator = match text {
                    b"AND" => Some(Tok::And),
                    b"OR" => Some(Tok::Or),
                    b"WITH" => Some(Tok::With),
                    b"and" if self.lowercase_ops => Some(Tok::And),
                    b"or" if self.lowercase_ops => Some(Tok::Or),
                    b"with" if self.lowercase_ops => Some(Tok::With),
                    _ => None,
                };
                match operator {
                    Some(op) if !plus => op,
                    // `AND+`, `and` (strict mode), `And`, ...: never a license id.
                    _ if is_operator_word(text) => {
                        return Err(SpdxError::OperatorAsIdentifier);
                    }
                    _ => Tok::Ident(text, plus),
                }
            }
            _ => return Err(SpdxError::InvalidToken),
        };
        Ok(Some(tok))
    }
}

struct Parser<'a, const N: usize> {
    lexer: Lexer<'a>,
    peeked: Option<Option<Tok<'a>>>,
    max_depth: u8,
    out: LicenseExpression<'a, N>,
}

fn is_idstring(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn make_leaf(text: &[u8], or_later: bool) -> Result<LicenseLeaf<'_>, SpdxError> {
    if let Some(colon) = text.iter().position(|&b| b == b':') {
        let doc = text.get(..colon).unwrap_or(&[]);
        let id = text.get(colon + 1..).unwrap_or(&[]);
        let doc_ok = doc.strip_prefix(b"DocumentRef-").is_some_and(is_idstring);
        let id_ok = id.strip_prefix(b"LicenseRef-").is_some_and(is_idstring);
        if !doc_ok || !id_ok || or_later {
            return Err(SpdxError::InvalidLicenseRef);
        }
        return Ok(LicenseLeaf {
            id,
            or_later: false,
            exception: None,
            document_ref: Some(doc),
        });
    }
    if let Some(rest) = text.strip_prefix(b"LicenseRef-") {
        if !is_idstring(rest) || or_later {
            return Err(SpdxError::InvalidLicenseRef);
        }
    } else if !is_idstring(text) {
        return Err(SpdxError::InvalidToken);
    }
    Ok(LicenseLeaf {
        id: text,
        or_later,
        exception: None,
        document_ref: None,
    })
}

impl<'a, const N: usize> Parser<'a, N> {
    fn peek(&mut self) -> Result<Option<Tok<'a>>, SpdxError> {
        if let Some(tok) = self.peeked {
            return Ok(tok);
        }
        let tok = self.lexer.next_token()?;
        self.peeked = Some(tok);
        Ok(tok)
    }

    fn bump(&mut self) {
        self.peeked = None;
    }

    /// `or_expr = and_expr *("OR" and_expr)`
    fn parse_or(&mut self, depth: u8) -> Result<(), SpdxError> {
        self.parse_and(depth)?;
        // Bounded by the token limit.
        while self.peek()? == Some(Tok::Or) {
            self.bump();
            self.parse_and(depth)?;
            self.out.push(Node::Or)?;
        }
        Ok(())
    }

    /// `and_expr = atom *("AND" atom)`
    fn parse_and(&mut self, depth: u8) -> Result<(), SpdxError> {
        self.parse_atom(depth)?;
        while self.peek()? == Some(Tok::And) {
            self.bump();
            self.parse_atom(depth)?;
            self.out.push(Node::And)?;
        }
        Ok(())
    }

    /// `atom = "(" or_expr ")" / simple ["WITH" exception-id]`.
    /// Recursion depth is bounded by `max_depth` (<= [`MAX_DEPTH_CAP`]).
    fn parse_atom(&mut self, depth: u8) -> Result<(), SpdxError> {
        match self.peek()? {
            Some(Tok::LParen) => {
                if depth >= self.max_depth {
                    return Err(SpdxError::TooDeep);
                }
                self.bump();
                self.parse_or(depth + 1)?;
                if self.peek()? == Some(Tok::RParen) {
                    self.bump();
                    Ok(())
                } else {
                    Err(SpdxError::UnbalancedParens)
                }
            }
            Some(Tok::Ident(text, plus)) => {
                self.bump();
                let mut leaf = make_leaf(text, plus)?;
                if self.peek()? == Some(Tok::With) {
                    self.bump();
                    match self.peek()? {
                        Some(Tok::Ident(exception, false)) if is_idstring(exception) => {
                            self.bump();
                            leaf.exception = Some(exception);
                        }
                        _ => return Err(SpdxError::UnexpectedToken),
                    }
                }
                self.out.push(Node::Leaf(leaf))
            }
            Some(Tok::RParen) => Err(SpdxError::UnbalancedParens),
            Some(Tok::And | Tok::Or | Tok::With) | None => Err(SpdxError::UnexpectedToken),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    type Expr<'a> = LicenseExpression<'a, 32>;

    fn parse(s: &str) -> Result<Expr<'_>, SpdxError> {
        Expr::parse(s.as_bytes(), &SpdxLimits::DEFAULT)
    }

    /// Renders postfix nodes as text for compact assertions.
    fn rpn(e: &Expr<'_>) -> std::string::String {
        let mut parts: Vec<std::string::String> = Vec::new();
        for n in e.nodes() {
            parts.push(match n {
                Node::And => "AND".into(),
                Node::Or => "OR".into(),
                Node::Leaf(l) => {
                    let mut s = std::string::String::from_utf8_lossy(l.id).into_owned();
                    if l.or_later {
                        s.push('+');
                    }
                    if let Some(x) = l.exception {
                        s.push_str("/WITH:");
                        s.push_str(&std::string::String::from_utf8_lossy(x));
                    }
                    s
                }
            });
        }
        parts.join(" ")
    }

    #[test]
    fn precedence_d_4_5() {
        // "LGPL-2.1-only OR BSD-3-Clause AND MIT" = LGPL OR (BSD AND MIT).
        let e = parse("LGPL-2.1-only OR BSD-3-Clause AND MIT").unwrap();
        assert_eq!(rpn(&e), "LGPL-2.1-only BSD-3-Clause MIT AND OR");
        let e = parse("(MIT OR Apache-2.0) AND BSD-3-Clause").unwrap();
        assert_eq!(rpn(&e), "MIT Apache-2.0 OR BSD-3-Clause AND");
    }

    #[test]
    fn simple_forms() {
        assert_eq!(rpn(&parse("MIT").unwrap()), "MIT");
        assert_eq!(rpn(&parse("GPL-2.0+").unwrap()), "GPL-2.0+");
        assert_eq!(
            rpn(&parse("GPL-2.0-or-later WITH Bison-exception-2.2").unwrap()),
            "GPL-2.0-or-later/WITH:Bison-exception-2.2"
        );
        let e = parse("DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2").unwrap();
        let leaf = e.leaves().next().unwrap();
        assert_eq!(leaf.id, b"LicenseRef-MIT-Style-2");
        assert_eq!(leaf.document_ref, Some(&b"DocumentRef-spdx-tool-1.2"[..]));
        assert!(leaf.is_license_ref());
        assert_eq!(rpn(&parse("  ( ( MIT ) )  ").unwrap()), "MIT");
    }

    #[test]
    fn errors() {
        assert_eq!(parse("").err(), Some(SpdxError::Empty));
        assert_eq!(parse("   ").err(), Some(SpdxError::Empty));
        assert_eq!(parse("MIT and Apache-2.0").err(), Some(SpdxError::OperatorAsIdentifier));
        assert_eq!(parse("MIT AND").err(), Some(SpdxError::UnexpectedToken));
        assert_eq!(parse("AND MIT").err(), Some(SpdxError::UnexpectedToken));
        assert_eq!(parse("(MIT").err(), Some(SpdxError::UnbalancedParens));
        assert_eq!(parse("MIT)").err(), Some(SpdxError::UnbalancedParens));
        assert_eq!(parse(")").err(), Some(SpdxError::UnbalancedParens));
        assert_eq!(parse("()").err(), Some(SpdxError::UnbalancedParens));
        assert_eq!(parse("MIT WITH").err(), Some(SpdxError::UnexpectedToken));
        assert_eq!(parse("MIT WITH (X)").err(), Some(SpdxError::UnexpectedToken));
        assert_eq!(parse("MIT + ").err(), Some(SpdxError::InvalidToken));
        assert_eq!(parse("MIT/Apache-2.0").err(), Some(SpdxError::InvalidToken));
        assert_eq!(parse("MIT_X").err(), Some(SpdxError::InvalidToken));
        assert_eq!(parse("LicenseRef-").err(), Some(SpdxError::InvalidLicenseRef));
        assert_eq!(parse("LicenseRef-x+").err(), Some(SpdxError::InvalidLicenseRef));
        assert_eq!(parse("Doc:LicenseRef-x").err(), Some(SpdxError::InvalidLicenseRef));
        assert_eq!(parse("DocumentRef-a:MIT").err(), Some(SpdxError::InvalidLicenseRef));
        assert_eq!(parse("(MIT) (BSD)").err(), Some(SpdxError::UnexpectedToken));
    }

    #[test]
    fn operator_words_are_never_license_ids() {
        // Strict (default) mode: only uppercase operators; any other case
        // spelling, or a `+` suffix, is an error rather than an identifier.
        for text in [
            "and", "or", "with", "And", "oR", "With", "AND+", "OR+", "WITH+", "and+",
            "MIT AND and", "MIT OR Or", "(with)", "MIT WITH and", "AND+ OR MIT",
        ] {
            assert_eq!(parse(text).err(), Some(SpdxError::OperatorAsIdentifier), "{text}");
        }
        // Words that merely contain an operator are ordinary ids.
        assert_eq!(rpn(&parse("ANDROID OR Orchid-1.0").unwrap()), "ANDROID Orchid-1.0 OR");
        assert_eq!(rpn(&parse("LicenseRef-AND").unwrap()), "LicenseRef-AND");
        // A trailing uppercase operator is still a grammar error.
        assert_eq!(parse("MIT AND").err(), Some(SpdxError::UnexpectedToken));
    }

    #[test]
    fn lowercase_operator_mode_spdx_3() {
        let limits = SpdxLimits::DEFAULT.with_lowercase_operators(true);
        assert!(limits.allow_lowercase_operators);
        assert!(!SpdxLimits::DEFAULT.allow_lowercase_operators);
        let p = |s: &'static str| Expr::parse(s.as_bytes(), &limits);
        assert_eq!(rpn(&p("MIT and Apache-2.0").unwrap()), "MIT Apache-2.0 AND");
        assert_eq!(
            rpn(&p("LGPL-2.1-only or BSD-3-Clause and MIT").unwrap()),
            "LGPL-2.1-only BSD-3-Clause MIT AND OR"
        );
        assert_eq!(
            rpn(&p("Apache-2.0 with LLVM-exception").unwrap()),
            "Apache-2.0/WITH:LLVM-exception"
        );
        // Uppercase keeps working; both cases may be mixed across operators.
        assert_eq!(rpn(&p("MIT and Zlib OR ISC").unwrap()), "MIT Zlib AND ISC OR");
        // Mixed case within one operator word and `+` on an operator stay errors.
        for text in ["MIT And Zlib", "MIT oR Zlib", "and+", "MIT wITH X"] {
            assert_eq!(p(text).err(), Some(SpdxError::OperatorAsIdentifier), "{text}");
        }
        assert_eq!(p("and").err(), Some(SpdxError::UnexpectedToken));
    }

    #[test]
    fn slash_legacy_mode() {
        let limits = SpdxLimits::DEFAULT.with_slash_as_or(true);
        let e = Expr::parse(b"MIT/Apache-2.0", &limits).unwrap();
        assert_eq!(rpn(&e), "MIT Apache-2.0 OR");
    }

    #[test]
    fn depth_and_token_limits() {
        let limits = SpdxLimits::DEFAULT.with_bounds(64, 2);
        assert!(Expr::parse(b"((MIT))", &limits).is_ok());
        assert_eq!(Expr::parse(b"(((MIT)))", &limits).err(), Some(SpdxError::TooDeep));
        let limits = SpdxLimits::DEFAULT.with_bounds(3, 16);
        assert!(Expr::parse(b"A OR B", &limits).is_ok());
        assert_eq!(Expr::parse(b"A OR B OR", &limits).err(), Some(SpdxError::TooManyTokens));
        // Depth above the hard cap is clamped.
        let limits = SpdxLimits::DEFAULT.with_bounds(u16::MAX, u8::MAX);
        let deep = "(".repeat(40) + "MIT" + &")".repeat(40);
        assert_eq!(Expr::parse(deep.as_bytes(), &limits).err(), Some(SpdxError::TooDeep));
        // Node capacity.
        let r: Result<LicenseExpression<'_, 2>, SpdxError> =
            LicenseExpression::parse(b"A OR B", &SpdxLimits::DEFAULT);
        assert_eq!(r.err(), Some(SpdxError::CapacityExceeded));
    }

    #[test]
    fn evaluation() {
        let allow: &[&[u8]] = &[b"MIT", b"Apache-2.0", b"BSD-3-Clause"];
        let deny: &[&[u8]] = &[b"AGPL-3.0-only"];
        let exceptions: &[&[u8]] = &[b"LLVM-exception"];
        let policy = LicensePolicy::new(allow, deny).with_exceptions(exceptions);
        let v = |s: &str| parse(s).unwrap().evaluate(&policy);
        assert_eq!(v("MIT OR Apache-2.0"), LicenseVerdict::Allowed);
        assert_eq!(v("mit"), LicenseVerdict::Allowed); // ids are case-insensitive
        assert_eq!(v("GPL-2.0-only OR MIT"), LicenseVerdict::Allowed);
        assert_eq!(v("GPL-2.0-only AND MIT"), LicenseVerdict::NotAllowed);
        assert_eq!(v("AGPL-3.0-only"), LicenseVerdict::Denied);
        assert_eq!(v("AGPL-3.0-only OR GPL-2.0-only"), LicenseVerdict::NotAllowed);
        assert_eq!(v("AGPL-3.0-only AND MIT"), LicenseVerdict::Denied);
        assert_eq!(v("Apache-2.0 WITH LLVM-exception"), LicenseVerdict::Allowed);
        assert_eq!(v("Apache-2.0 WITH Other-exception"), LicenseVerdict::NotAllowed);
        assert_eq!(v("MIT+"), LicenseVerdict::NotAllowed);
        assert_eq!(parse("MIT+").unwrap().evaluate(&policy.with_or_later(true)), LicenseVerdict::Allowed);
    }

    #[test]
    fn unknown_ids_listing() {
        let known: &[&[u8]] = &[b"MIT", b"Apache-2.0"];
        let policy = LicensePolicy::new(&[], &[]).with_known_ids(known);
        let e = parse("MIT OR Foo-1.0 OR LicenseRef-Internal OR apache-2.0").unwrap();
        let unknown: Vec<&[u8]> = e.leaves().filter(|l| policy.is_unknown_id(l)).map(|l| l.id).collect();
        assert_eq!(unknown, [&b"Foo-1.0"[..]]);
        let no_list = LicensePolicy::new(&[], &[]);
        assert_eq!(e.leaves().filter(|l| no_list.is_unknown_id(l)).count(), 0);
    }
}
