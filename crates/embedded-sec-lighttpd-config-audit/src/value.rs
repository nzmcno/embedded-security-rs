//! Values of options, read from the text each time they are needed.

use crate::text::{Lexer, Str, Token};

/// An expression: strings, numbers, lists and names of variables, joined with `+`.
#[derive(Clone, Copy)]
pub(crate) struct Value<'a> {
    start: Lexer<'a>,
}

impl<'a> Value<'a> {
    /// The expression that begins with the next token of `start`.
    pub(crate) const fn new(start: Lexer<'a>) -> Self {
        Self { start }
    }

    /// Where the expression begins.
    pub(crate) const fn lexer(self) -> Lexer<'a> {
        self.start
    }

    pub(crate) fn line(self) -> u32 {
        self.start.line()
    }

    /// The token, if the expression is a single string or number.
    fn single(self) -> Option<Token<'a>> {
        let mut lexer = self.start;
        let token = lexer.token();
        let is_joined = matches!(lexer.token(), Token::Plus);
        (!is_joined && matches!(token, Token::Text(_) | Token::Integer(_))).then_some(token)
    }

    /// The string, if the value is a single one.
    pub(crate) fn text(self) -> Option<Str<'a>> {
        match self.single()? {
            Token::Text(text) => Some(text),
            _ => None,
        }
    }

    /// A number, also one in quotes.
    pub(crate) fn number(self) -> Option<u64> {
        match self.single()? {
            Token::Text(text) => text.number(),
            Token::Integer(number) => number,
            _ => None,
        }
    }

    /// The position of a switch.
    pub(crate) fn flag(self) -> Option<bool> {
        match self.single()? {
            Token::Text(text) => {
                let is_any = |words: [&str; 4]| {
                    words.into_iter().any(|word| text.is_ignoring_case(word))
                };
                if is_any(["enable", "enabled", "true", "1"]) {
                    Some(true)
                } else if is_any(["disable", "disabled", "false", "0"]) {
                    Some(false)
                } else {
                    None
                }
            }
            Token::Integer(number) => number.map(|number| number != 0),
            _ => None,
        }
    }

    pub(crate) fn is_list(self) -> bool {
        let mut lexer = self.start;
        matches!(lexer.token(), Token::OpenList)
    }

    /// The entries of a list, or of several joined ones.
    pub(crate) const fn entries(self) -> Entries<'a> {
        Entries {
            lexer: self.start,
            state: State::Before,
        }
    }

    /// The value of a key in a list. A key is there once at most, otherwise
    /// lighttpd does not start.
    pub(crate) fn get(self, key: &str) -> Option<Value<'a>> {
        self.entries()
            .find(|entry| entry.key().is_some_and(|name| name.is_ignoring_case(key)))
            .map(|entry| entry.value)
    }

    /// Whether the value has a variable somewhere, or strings joined with `+`.
    pub(crate) fn needs_evaluation(self) -> bool {
        let mut end = self.start;
        if !skip(&mut end) {
            return true;
        }
        let end = end.position();
        let mut lexer = self.start;
        let mut was_list = false;
        while lexer.position() < end {
            match lexer.token() {
                Token::Key(_) => return true,
                Token::Plus if !was_list => return true,
                Token::CloseList => was_list = true,
                _ => was_list = false,
            }
        }
        false
    }
}

/// One entry of a list.
#[derive(Clone, Copy)]
pub(crate) struct Entry<'a> {
    key: Option<Value<'a>>,
    pub(crate) value: Value<'a>,
}

impl<'a> Entry<'a> {
    /// The key, if there is one and it is a single string.
    pub(crate) fn key(self) -> Option<Str<'a>> {
        self.key?.text()
    }

    pub(crate) const fn has_key(self) -> bool {
        self.key.is_some()
    }

    pub(crate) fn line(self) -> u32 {
        self.key.unwrap_or(self.value).line()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before the first list.
    Before,
    Inside,
    /// After a list, where a `+` can follow.
    After,
}

/// Iterator over [`Entry`]. Parts of the value that are not lists are left out;
/// [`Value::needs_evaluation`] finds them.
#[derive(Clone)]
pub(crate) struct Entries<'a> {
    lexer: Lexer<'a>,
    state: State,
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        loop {
            let before = self.lexer;
            let token = self.lexer.token();
            match (self.state, token) {
                (State::Before, Token::OpenList) => self.state = State::Inside,
                (State::Before, Token::Text(_) | Token::Integer(_) | Token::Key(_)) => {
                    self.state = State::After;
                }
                (State::After, Token::Plus) => self.state = State::Before,
                (State::Inside, Token::CloseList) => self.state = State::After,
                (State::Inside, Token::Comma) => {}
                (State::Inside, _) => {
                    self.lexer = before;
                    let first = Value::new(before);
                    if !skip(&mut self.lexer) {
                        self.stop(before);
                        return None;
                    }
                    let mut ahead = self.lexer;
                    if !matches!(ahead.token(), Token::Arrow) {
                        return Some(Entry {
                            key: None,
                            value: first,
                        });
                    }
                    self.lexer = ahead;
                    if !skip(&mut self.lexer) {
                        self.stop(before);
                        return None;
                    }
                    return Some(Entry {
                        key: Some(first),
                        value: Value::new(ahead),
                    });
                }
                _ => {
                    self.stop(before);
                    return None;
                }
            }
        }
    }
}

impl<'a> Entries<'a> {
    /// Stays at a token that gives `None` again.
    fn stop(&mut self, at: Lexer<'a>) {
        self.lexer = at;
        self.state = State::After;
    }
}

/// Steps over an expression. `false` if there is none, or if it is malformed.
pub(crate) fn skip(lexer: &mut Lexer<'_>) -> bool {
    loop {
        match lexer.token() {
            Token::Text(_) | Token::Integer(_) | Token::Key(_) => {}
            Token::OpenList => {
                if !skip_list(lexer) {
                    return false;
                }
            }
            _ => return false,
        }
        let mut ahead = *lexer;
        if !matches!(ahead.token(), Token::Plus) {
            return true;
        }
        *lexer = ahead;
    }
}

/// Steps over a list, after its opening parenthesis.
fn skip_list(lexer: &mut Lexer<'_>) -> bool {
    let mut open = 1_usize;
    let mut expects_value = true;
    while open > 0 {
        match lexer.token() {
            Token::OpenList if expects_value => open = open.saturating_add(1),
            Token::Text(_) | Token::Integer(_) | Token::Key(_) if expects_value => {
                expects_value = false;
            }
            Token::CloseList => {
                open -= 1;
                expects_value = false;
            }
            Token::Comma => expects_value = true,
            Token::Arrow | Token::Plus if !expects_value => expects_value = true,
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    fn value(text: &str) -> Value<'_> {
        Value::new(Lexer::new(text.as_bytes()))
    }

    #[test]
    fn single_values() {
        assert_eq!(value("80 ").number(), Some(80));
        assert_eq!(value("\"80\"").number(), Some(80));
        assert_eq!(value("80 + 1").number(), None);
        assert_eq!(value("port").number(), None);
        for (text, flag) in [
            ("\"enable\"", Some(true)),
            ("\"Enabled\"", Some(true)),
            ("\"TRUE\"", Some(true)),
            ("1", Some(true)),
            ("7", Some(true)),
            ("\"disable\"", Some(false)),
            ("0", Some(false)),
            ("\"yes\"", None),
            ("\"\"", None),
            ("(1)", None),
            ("x", None),
            ("\"en\" + \"able\"", None),
        ] {
            assert_eq!(value(text).flag(), flag, "{text}");
        }
        assert!(value("\"a\"").text().is_some_and(|text| text.is("a")));
        assert!(value("\"a\" + b").text().is_none() && value("8").text().is_none());
    }

    /// Keys, or `-`, and the lines of the entries.
    fn entries(text: &str) -> Vec<String> {
        value(text)
            .entries()
            .map(|entry| {
                let key = match entry.key() {
                    Some(key) => String::from_utf8_lossy(key.raw()).into_owned(),
                    None => String::from("-"),
                };
                format!("{key} {}", entry.line())
            })
            .collect()
    }

    #[test]
    fn lists() {
        assert_eq!(entries("( \"a\" => 1,\n (2, (3)), \"b\" => ( \"c\" => 4 ),)"), [
            "a 1", "- 2", "b 2"
        ]);
        assert_eq!(entries("(1) + x + (\n2)"), ["- 1", "- 2"]);
        assert_eq!(entries("()"), [""; 0]);
        assert_eq!(entries("\"a\""), [""; 0]);
        // Malformed: ends without an entry, again and again.
        let mut list = value("(1, => 2)").entries();
        assert!(list.next().is_some() && list.next().is_none() && list.next().is_none());

        let nested = value("(\"x\" => (\"Host\" => \"h\", \"port\" => 9))").get("x");
        let port = nested.and_then(|list| list.get("port"));
        assert_eq!(port.and_then(Value::number), Some(9));
        assert!(nested.is_some_and(|list| list.get("host").is_some() && list.is_list()));
    }

    #[test]
    fn variables() {
        for (text, needs) in [
            ("\"a\"", false),
            ("(\"a\", (1, 2))\nx = 1", false),
            ("(1) + (2)", false),
            ("a", true),
            ("(\"a\" => b)", true),
            ("\"a\" + \"b\"", true),
            ("(\"a\" + \"b\")", true),
            ("(1) + b", true),
        ] {
            assert_eq!(value(text).needs_evaluation(), needs, "{text}");
        }
    }

    #[test]
    fn end_of_an_expression() {
        for (text, is_valid) in [
            ("\"a\" b", true),
            ("(1 2)", false),
            ("(1", false),
            ("()", true),
            ("(,)", true),
            ("+ 1", false),
            ("1 +", false),
            ("", false),
        ] {
            let mut lexer = Lexer::new(text.as_bytes());
            assert_eq!(skip(&mut lexer), is_valid, "{text}");
        }
    }
}
