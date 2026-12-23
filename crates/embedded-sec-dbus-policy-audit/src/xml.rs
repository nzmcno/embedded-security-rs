//! Elements, comments and errors of one file.
//!
//! `xmlparser` splits the text. It does not compare tags, does not notice a repeated
//! attribute or a missing end, and leaves references as they are. That is done here.

use xmlparser::{ElementEnd, Token, Tokenizer};

use crate::item::{Item, ATTRIBUTES};
use crate::value::{is_blank, Value};

/// Elements inside of each other whose tags are compared.
pub(crate) const MAX_DEPTH: usize = 16;

/// The start of an element with its attributes.
#[derive(Clone, Copy)]
pub(crate) struct Tag<'a> {
    pub(crate) name: &'a str,
    pub(crate) line: u32,
    /// Attributes whose names are not known.
    pub(crate) unknown: u32,
    values: [Option<&'a str>; ATTRIBUTES],
}

impl<'a> Tag<'a> {
    pub(crate) fn get(&self, attribute: Item) -> Option<Value<'a>> {
        let value = self.values.get(attribute as usize)?;
        value.map(Value::attribute)
    }

    pub(crate) fn has(&self, attribute: Item) -> bool {
        self.get(attribute).is_some()
    }

    pub(crate) fn has_one_of(&self, attributes: &[Item]) -> bool {
        attributes.iter().any(|attribute| self.has(*attribute))
    }

    /// `false` also if the attribute is missing.
    pub(crate) fn is(&self, attribute: Item, text: &str) -> bool {
        self.get(attribute).is_some_and(|value| value.is(text))
    }
}

/// What a file does wrong. All of it is about the text, not about its meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// No valid XML. Nothing follows.
    Syntax,
    /// `&name;` with a name that XML does not define.
    Entity,
    /// Declarations inside of the `DOCTYPE`.
    Declarations,
    /// The file says that it is not in UTF-8.
    Encoding,
    TooDeep,
}

/// The number is always the line.
// There is no heap to put the tag on, and only one event exists at a time.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Event<'a> {
    Start(Tag<'a>),
    /// The end of the element that started last, with all that stood in it.
    End(Value<'a>),
    /// Text that is not only blank.
    Text(u32),
    Comment(&'a str, u32),
    Problem(Problem, u32),
}

#[derive(Clone, Copy)]
struct Open<'a> {
    name: &'a str,
    line: u32,
    /// Where its content starts.
    start: usize,
}

pub(crate) struct Reader<'a> {
    text: &'a str,
    tokens: Tokenizer<'a>,
    lines: Lines<'a>,
    open: [Open<'a>; MAX_DEPTH],
    depth: usize,
    /// An element whose attributes are being read.
    tag: Option<Tag<'a>>,
    /// The element that started last has no content. It ends here.
    empty_at: Option<usize>,
    problem: Option<(Problem, u32)>,
    has_root: bool,
    was_too_deep: bool,
    is_done: bool,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        let nothing = Open {
            name: "",
            line: 0,
            start: 0,
        };
        Self {
            text,
            tokens: Tokenizer::from(text),
            lines: Lines::new(text),
            open: [nothing; MAX_DEPTH],
            depth: 0,
            tag: None,
            empty_at: None,
            problem: None,
            has_root: false,
            was_too_deep: false,
            is_done: false,
        }
    }

    pub(crate) fn next(&mut self) -> Option<Event<'a>> {
        loop {
            if let Some((problem, line)) = self.problem.take() {
                return Some(Event::Problem(problem, line));
            }
            if let Some(end) = self.empty_at.take() {
                return Some(self.close(end));
            }
            if self.is_done {
                return None;
            }
            match self.tokens.next() {
                Some(Ok(token)) => {
                    if let Some(event) = self.read(token) {
                        return Some(event);
                    }
                }
                Some(Err(error)) => self.fail(error.pos().row),
                None => self.finish(),
            }
        }
    }

    fn fail(&mut self, line: u32) {
        self.is_done = true;
        self.problem = Some((Problem::Syntax, line));
    }

    /// The end of the text must not come too early.
    fn finish(&mut self) {
        self.is_done = true;
        let last = self.depth.min(MAX_DEPTH).checked_sub(1);
        if let Some(tag) = self.tag.take() {
            self.fail(tag.line);
        } else if let Some(open) = last.and_then(|index| self.open.get(index)) {
            self.fail(open.line);
        } else if !self.has_root {
            let line = self.lines.at(self.text.len());
            self.fail(line);
        }
    }

    fn read(&mut self, token: Token<'a>) -> Option<Event<'a>> {
        let span = token.span();
        let line = self.lines.at(span.start());
        match token {
            Token::Declaration { encoding, .. } => {
                if encoding.is_some_and(|name| !self.is_readable(name.as_str())) {
                    self.problem = Some((Problem::Encoding, line));
                }
            }
            Token::ProcessingInstruction {
                target, content, ..
            } => {
                if target.as_str().eq_ignore_ascii_case("xml") {
                    // The declaration, with a line end or tab behind `<?xml`. It must
                    // be the first thing in the file, behind a byte order mark at most.
                    let content = content.map_or("", |content| content.as_str());
                    if target.as_str() != "xml" || span.start() > 3 {
                        self.fail(line);
                    } else if content.contains("encoding")
                        && !content.contains("UTF-8")
                        && !content.contains("utf-8")
                    {
                        self.problem = Some((Problem::Encoding, line));
                    }
                }
            }
            Token::Comment { text, .. } => return Some(Event::Comment(text.as_str(), line)),
            Token::DtdStart { .. } => self.problem = Some((Problem::Declarations, line)),
            Token::EmptyDtd { .. } | Token::EntityDeclaration { .. } | Token::DtdEnd { .. } => {}
            Token::ElementStart { .. } => {
                self.has_root = true;
                self.tag = Some(Tag {
                    // With a prefix, so that `a:deny` is not taken for `deny`.
                    name: span.as_str().get(1..).unwrap_or_default(),
                    line,
                    unknown: 0,
                    values: [None; ATTRIBUTES],
                });
            }
            Token::Attribute { local, value, .. } => {
                let has_prefix = local.start() != span.start();
                self.attribute(local.as_str(), has_prefix, value.as_str(), line);
            }
            Token::ElementEnd { end, .. } => match end {
                ElementEnd::Open => return self.open(span.end()),
                ElementEnd::Empty => {
                    self.empty_at = Some(span.end());
                    return self.open(span.end());
                }
                ElementEnd::Close(..) => {
                    let name = span
                        .as_str()
                        .trim_start_matches("</")
                        .trim_end_matches(|c: char| c == '>' || is_blank(c));
                    let expected = self
                        .depth
                        .checked_sub(1)
                        .and_then(|index| self.open.get(index));
                    if expected.is_some_and(|open| open.name != name) {
                        self.fail(line);
                    } else {
                        return Some(self.close(span.start()));
                    }
                }
            },
            Token::Text { text } => {
                if !Value::attribute(text.as_str()).has_only_known_references() {
                    self.problem = Some((Problem::Entity, line));
                }
                return self.text(text.as_str(), text.start());
            }
            Token::Cdata { text, .. } => return self.text(text.as_str(), text.start()),
        }
        None
    }

    /// Whether a text in this encoding has the same characters when it is read as
    /// UTF-8. Expat, which the buses use, knows no others without help but UTF-16.
    fn is_readable(&self, encoding: &str) -> bool {
        let is_one_of = |names: &[&str]| {
            names.iter().any(|name| encoding.eq_ignore_ascii_case(name))
        };
        is_one_of(&["utf-8"]) || (is_one_of(&["us-ascii", "iso-8859-1"]) && self.text.is_ascii())
    }

    fn attribute(&mut self, name: &str, has_prefix: bool, value: &'a str, line: u32) {
        if !Value::attribute(value).has_only_known_references() {
            self.problem = Some((Problem::Entity, line));
        }
        let Some(tag) = &mut self.tag else {
            return;
        };
        let known = if has_prefix {
            None
        } else {
            Item::attribute(name)
        };
        let Some(place) = known.and_then(|item| tag.values.get_mut(item as usize)) else {
            tag.unknown = tag.unknown.saturating_add(1);
            return;
        };
        if place.is_some() {
            // XML does not allow the same attribute twice.
            self.fail(line);
        } else {
            *place = Some(value);
        }
    }

    fn text(&mut self, text: &str, start: usize) -> Option<Event<'a>> {
        let first = text.find(|c: char| !is_blank(c))?;
        Some(Event::Text(self.lines.at(start.saturating_add(first))))
    }

    fn open(&mut self, start: usize) -> Option<Event<'a>> {
        let tag = self.tag.take()?;
        if let Some(place) = self.open.get_mut(self.depth) {
            *place = Open {
                name: tag.name,
                line: tag.line,
                start,
            };
        } else if !self.was_too_deep {
            self.was_too_deep = true;
            self.problem = Some((Problem::TooDeep, tag.line));
        }
        self.depth = self.depth.saturating_add(1);
        Some(Event::Start(tag))
    }

    fn close(&mut self, end: usize) -> Event<'a> {
        self.depth = self.depth.saturating_sub(1);
        let content = self
            .open
            .get(self.depth)
            .and_then(|open| self.text.get(open.start..end));
        Event::End(Value::content(content.unwrap_or_default()))
    }
}

/// Counts lines from 1. Asked for rising places, it goes through the text once.
struct Lines<'a> {
    text: &'a [u8],
    offset: usize,
    line: u32,
}

impl<'a> Lines<'a> {
    const fn new(text: &'a str) -> Self {
        Self {
            text: text.as_bytes(),
            offset: 0,
            line: 1,
        }
    }

    fn at(&mut self, offset: usize) -> u32 {
        if offset < self.offset {
            self.offset = 0;
            self.line = 1;
        }
        let passed = self.text.get(self.offset..offset).unwrap_or_default();
        let ends = passed.iter().filter(|byte| **byte == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(ends).unwrap_or(u32::MAX));
        self.offset = offset;
        self.line
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;

    /// One short word for each event.
    fn events(text: &str) -> String {
        let mut reader = Reader::new(text);
        let mut result = String::new();
        while let Some(event) = reader.next() {
            result += &match event {
                Event::Start(tag) => {
                    let known = tag.values.iter().flatten().count();
                    format!("<{}@{}+{known}?{} ", tag.name, tag.line, tag.unknown)
                }
                Event::End(content) => format!("{:?}> ", content.raw()),
                Event::Text(line) => format!("text@{line} "),
                Event::Comment(text, line) => format!("!{text}@{line} "),
                Event::Problem(problem, line) => format!("{problem:?}@{line} "),
            };
        }
        result.truncate(result.trim_end().len());
        result
    }

    #[test]
    fn elements() {
        assert_eq!(
            events("<?xml version='1.0'?>\n<!DOCTYPE a>\n<a>\n <b user=\"x\" zz='1'/>\n t<!--c--></a>\n"),
            "<a@3+0?0 <b@4+1?1 \"\"> text@5 !c@5 \"\\n <b user=\\\"x\\\" zz='1'/>\\n t<!--c-->\">"
        );
        assert_eq!(events("<a></a >"), "<a@1+0?0 \"\">");
        assert_eq!(events("\u{feff}<a/>"), "<a@1+0?0 \"\">");
        assert_eq!(events("<a><![CDATA[ x]]></a>"), "<a@1+0?0 text@1 \"<![CDATA[ x]]>\">");
    }

    #[test]
    fn prefixes_are_part_of_the_name() {
        assert_eq!(events("<x:deny x:user=''/>"), "<x:deny@1+0?1 \"\">");
        assert_eq!(events("<:deny :user=''/>"), "<:deny@1+0?1 \"\">");
    }

    #[test]
    fn errors() {
        for (text, expected) in [
            ("", "Syntax@1"),
            ("\n<!-- a -->\n", "! a @2 Syntax@3"),
            ("\n<a", "Syntax@2"),
            ("\n<a user='1'", "Syntax@2"),
            ("<a>\n<b>", "<a@1+0?0 <b@2+0?0 Syntax@2"),
            ("<a>\n</b>", "<a@1+0?0 Syntax@2"),
            ("<a/>\n<b/>", "<a@1+0?0 \"\"> Syntax@2"),
            ("<a\nuser='1' user='2'/>", "Syntax@2"),
            ("<?xml version='1.0' encoding='UTF-16'?><a/>", "Encoding@1 <a@1+0?0 \"\">"),
            ("<?xml\nversion='1.0' encoding='x'?><a/>", "Encoding@1 <a@1+0?0 \"\">"),
            ("<?XML a?><a/>", "Syntax@1"),
            ("<!DOCTYPE a [\n<!ENTITY b 'c'>\n]><a/>", "Declarations@1 <a@3+0?0 \"\">"),
            ("<a user='&b;'/>", "Entity@1 <a@1+1?0 \"\">"),
            ("<a>&b;</a>", "<a@1+0?0 Entity@1 \"&b;\">"),
        ] {
            // The entity is text as well. That event is left out here.
            assert_eq!(events(text).replace("text@1 ", ""), expected, "{text}");
        }
    }

    #[test]
    fn encodings() {
        for name in ["UTF-8", "utf-8", "US-ASCII", "ISO-8859-1"] {
            let text = format!("<?xml version=\"1.0\" encoding=\"{name}\"?><a/>");
            assert_eq!(events(&text), "<a@1+0?0 \"\">", "{name}");
        }
        for name in ["ISO-8859-1", "US-ASCII"] {
            let text = format!("<?xml version='1.0' encoding='{name}'?><a user='\u{e4}'/>");
            assert_eq!(events(&text), "Encoding@1 <a@1+1?0 \"\">", "{name}");
        }
        // The bus does not know this one, whatever characters follow.
        assert_eq!(
            events("<?xml version='1.0' encoding='ISO-8859-15'?><a/>"),
            "Encoding@1 <a@1+0?0 \"\">"
        );
    }

    #[test]
    fn depth() {
        let text = |count: usize| "<a>".repeat(count) + &"</a>".repeat(count);
        assert!(!events(&text(MAX_DEPTH)).contains("TooDeep"));
        let result = events(&text(MAX_DEPTH + 2));
        assert_eq!(result.matches("TooDeep").count(), 1);
        assert!(!result.contains("Syntax"));
        // The tags below are not compared, those above still are.
        let mixed = "<a>".repeat(MAX_DEPTH) + "<b></c>" + &"</a>".repeat(MAX_DEPTH);
        assert!(!events(&mixed).contains("Syntax"));
    }
}
