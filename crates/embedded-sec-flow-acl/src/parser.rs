//! Line-oriented rule text parser. The grammar is documented at the crate root.

use core::fmt;

use crate::decimal;
use crate::flow::{Direction, IpProtocol};
use crate::net::Net;
use crate::ports::PortRange;
use crate::rule::{Action, Rule};
use crate::ruleset::RuleSet;
use crate::Error;

/// What is wrong at the position given by a [`ParseError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// A line does not start with `allow`, `deny` or `default`.
    UnknownStatement,
    /// Expected `dir`, `proto`, `src`, `dst`, `sport` or `dport`.
    UnknownClause,
    /// A keyword is not followed by a value.
    MissingValue,
    /// The same clause appears twice in one rule.
    DuplicateClause,
    /// A second `default` statement.
    DuplicateDefault,
    /// The value of `default` is not `allow` or `deny`.
    InvalidAction,
    /// The value of `dir` is not `in`, `out` or `any`.
    InvalidDirection,
    /// The value of `proto` is not a known name, `any` or a number 0..=255.
    InvalidProtocol,
    /// Extra text after a complete `default` statement.
    UnexpectedToken,
    /// A character that can make the text look different from what is parsed,
    /// also inside a comment: a carriage return outside CRLF, any other control
    /// character except TAB, U+2028, U+2029, or a Unicode bidirectional control.
    /// A statement after it could look active although a comment swallows it.
    MisleadingCharacter,
    /// An address, port or whole rule was rejected, or the rule set is full.
    Invalid(Error),
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::UnknownStatement => "expected allow, deny or default",
            Self::UnknownClause => "expected dir, proto, src, dst, sport or dport",
            Self::MissingValue => "keyword without a value",
            Self::DuplicateClause => "clause given twice",
            Self::DuplicateDefault => "default given twice",
            Self::InvalidAction => "expected allow or deny",
            Self::InvalidDirection => "expected in, out or any",
            Self::InvalidProtocol => "expected a protocol name, any or 0-255",
            Self::UnexpectedToken => "unexpected text after the statement",
            Self::MisleadingCharacter => "misleading control, line break or text direction character",
            Self::Invalid(error) => return fmt::Display::fmt(error, f),
        };
        f.write_str(text)
    }
}

/// Position and cause of a rule text error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ParseError {
    /// Line number, starting at 1.
    pub line: usize,
    /// Byte column within the line, starting at 1. Points at the offending
    /// word or character; at the keyword for a missing value; at the
    /// action word for errors that concern the whole rule.
    pub column: usize,
    /// Cause.
    pub kind: ParseErrorKind,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, column {}: {}", self.line, self.column, self.kind)
    }
}

impl core::error::Error for ParseError {}

/// Error position within a line (1-based byte column) and cause.
type LineError = (usize, ParseErrorKind);

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    column: usize,
}

impl Token<'_> {
    fn error(self, kind: ParseErrorKind) -> LineError {
        (self.column, kind)
    }

    fn invalid(self, error: Error) -> LineError {
        self.error(ParseErrorKind::Invalid(error))
    }
}

/// Splits a line at spaces and tabs.
struct Tokens<'a> {
    line: &'a str,
    pos: usize,
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        let rest = self.line.get(self.pos..)?;
        let start = self.pos + rest.find(|c: char| !is_blank(c))?;
        let tail = self.line.get(start..)?;
        let len = tail.find(is_blank).unwrap_or(tail.len());
        self.pos = start + len;
        Some(Token {
            text: tail.get(..len)?,
            column: start + 1,
        })
    }
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

pub(crate) fn parse_rule_set<const N: usize>(text: &str) -> Result<RuleSet<N>, ParseError> {
    let mut set = RuleSet::new(Action::Deny);
    let mut default_seen = false;
    for (index, line) in text.split('\n').enumerate() {
        parse_line(line, &mut set, &mut default_seen).map_err(|(column, kind)| ParseError {
            line: index + 1,
            column,
            kind,
        })?;
    }
    Ok(set)
}

/// Control characters except TAB: some break lines in editors, and terminals act
/// on others (ESC, U+009B and backspace can move the cursor out of a comment).
/// Also U+2028, U+2029 and the characters with the Unicode property
/// `Bidi_Control`, which break lines or reorder displayed text.
fn is_misleading(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn parse_line<const N: usize>(
    line: &str,
    set: &mut RuleSet<N>,
    default_seen: &mut bool,
) -> Result<(), LineError> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    // Checked before comments are cut off: in "# note\rdeny ..." the comment
    // would otherwise hide the deny.
    if let Some(offset) = line.find(is_misleading) {
        return Err((offset + 1, ParseErrorKind::MisleadingCharacter));
    }
    let line = line.split_once('#').map_or(line, |(before, _)| before);
    let mut tokens = Tokens { line, pos: 0 };
    let Some(head) = tokens.next() else {
        return Ok(());
    };
    if head.text == "default" {
        if *default_seen {
            return Err(head.error(ParseErrorKind::DuplicateDefault));
        }
        let value = tokens
            .next()
            .ok_or(head.error(ParseErrorKind::MissingValue))?;
        let action =
            parse_action(value.text).ok_or(value.error(ParseErrorKind::InvalidAction))?;
        if let Some(extra) = tokens.next() {
            return Err(extra.error(ParseErrorKind::UnexpectedToken));
        }
        set.set_default_action(action);
        *default_seen = true;
        return Ok(());
    }
    let action = parse_action(head.text).ok_or(head.error(ParseErrorKind::UnknownStatement))?;
    let rule = parse_clauses(action, head, tokens)?;
    set.push(rule).map_err(|e| head.invalid(e))
}

fn parse_action(text: &str) -> Option<Action> {
    match text {
        "allow" => Some(Action::Allow),
        "deny" => Some(Action::Deny),
        _ => None,
    }
}

fn parse_clauses(
    action: Action,
    head: Token<'_>,
    mut tokens: Tokens<'_>,
) -> Result<Rule, LineError> {
    let mut builder = Rule::builder(action);
    // One bit per clause keyword already used in this rule.
    let mut seen = 0u8;
    while let Some(keyword) = tokens.next() {
        let bit: u8 = match keyword.text {
            "dir" => 1,
            "proto" => 1 << 1,
            "src" => 1 << 2,
            "dst" => 1 << 3,
            "sport" => 1 << 4,
            "dport" => 1 << 5,
            _ => return Err(keyword.error(ParseErrorKind::UnknownClause)),
        };
        if seen & bit != 0 {
            return Err(keyword.error(ParseErrorKind::DuplicateClause));
        }
        seen |= bit;
        let value = tokens
            .next()
            .ok_or(keyword.error(ParseErrorKind::MissingValue))?;
        builder = match keyword.text {
            "dir" => match value.text {
                "any" => builder,
                "in" => builder.direction(Direction::In),
                "out" => builder.direction(Direction::Out),
                _ => return Err(value.error(ParseErrorKind::InvalidDirection)),
            },
            "proto" if value.text == "any" => builder,
            "proto" => builder.protocol(
                parse_protocol(value.text).ok_or(value.error(ParseErrorKind::InvalidProtocol))?,
            ),
            "src" => builder.src(Net::parse(value.text).map_err(|e| value.invalid(e))?),
            "dst" => builder.dst(Net::parse(value.text).map_err(|e| value.invalid(e))?),
            "sport" => builder.src_ports(parse_ports(value)?),
            // "dport": every other keyword was rejected above.
            _ => builder.dst_ports(parse_ports(value)?),
        };
    }
    builder.build().map_err(|e| head.invalid(e))
}

fn parse_ports(value: Token<'_>) -> Result<PortRange, LineError> {
    PortRange::parse(value.text).map_err(|e| value.invalid(e))
}

fn parse_protocol(text: &str) -> Option<IpProtocol> {
    match text {
        "tcp" => Some(IpProtocol::TCP),
        "udp" => Some(IpProtocol::UDP),
        "icmp" => Some(IpProtocol::ICMP),
        "icmpv6" => Some(IpProtocol::ICMPV6),
        _ => decimal::parse_u16(text)
            .and_then(|n| u8::try_from(n).ok())
            .map(IpProtocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_carry_byte_columns() {
        let mut tokens = Tokens {
            line: " \tallow  dir\tin ",
            pos: 0,
        };
        // Columns: ' '=1, TAB=2, "allow"=3..=7, two spaces 8..=9, "dir"=10..=12,
        // TAB=13, "in"=14..=15.
        for (text, column) in [("allow", 3), ("dir", 10), ("in", 14)] {
            let token = tokens.next().unwrap();
            assert_eq!((token.text, token.column), (text, column));
        }
        assert!(tokens.next().is_none());
        assert!(tokens.next().is_none());
    }

    #[test]
    fn protocol_names_and_numbers() {
        assert_eq!(parse_protocol("tcp"), Some(IpProtocol::TCP));
        assert_eq!(parse_protocol("6"), Some(IpProtocol::TCP));
        assert_eq!(parse_protocol("0"), Some(IpProtocol(0)));
        assert_eq!(parse_protocol("255"), Some(IpProtocol(255)));
        assert_eq!(parse_protocol("256"), None);
        assert_eq!(parse_protocol("TCP"), None);
        assert_eq!(parse_protocol("06"), None);
    }
}
