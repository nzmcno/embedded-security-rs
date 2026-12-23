//! `name=value` entries, from the binary block or from printed text.

use core::fmt;

use crate::bytes::{contains_ignore_case, split_once, starts_with_ignore_case};
use crate::image::is_blank;

/// Longest part of a name that is printed.
pub const MAX_NAME_DISPLAY: usize = 64;

/// Name of a variable.
///
/// `Display` and `Debug` print at most [`MAX_NAME_DISPLAY`] characters and replace everything
/// except printable ASCII with `?`. A name that may be part of a value is withheld.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    bytes: &'a [u8],
    withheld: bool,
}

impl<'a> Name<'a> {
    /// The name, unless it is withheld.
    #[must_use]
    pub const fn as_bytes(&self) -> Option<&'a [u8]> {
        if self.withheld {
            None
        } else {
            Some(self.bytes)
        }
    }

    /// `true` if the name is withheld because it may be part of a value.
    ///
    /// This happens in the text form for an entry whose first line has nothing but `=` and blanks
    /// behind the name: the last line of a Base64 text looks like that.
    #[must_use]
    pub const fn is_withheld(&self) -> bool {
        self.withheld
    }

    pub(crate) const fn raw(&self) -> &'a [u8] {
        self.bytes
    }
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write;
        if self.withheld {
            return write!(f, "<name withheld, {} bytes>", self.bytes.len());
        }
        for &byte in self.bytes.iter().take(MAX_NAME_DISPLAY) {
            f.write_char(if byte.is_ascii_graphic() {
                char::from(byte)
            } else {
                '?'
            })?;
        }
        if self.bytes.len() > MAX_NAME_DISPLAY {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

/// One variable. The value is not available and not shown, only its length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Variable<'a> {
    name: Name<'a>,
    value: &'a [u8],
    continued: bool,
}

impl<'a> Variable<'a> {
    /// Name.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.name
    }

    /// Length of the value in bytes.
    #[must_use]
    pub const fn value_len(&self) -> usize {
        self.value.len()
    }

    /// `true` if the value was put together from several lines of text, which is a guess.
    #[must_use]
    pub const fn is_continued(&self) -> bool {
        self.continued
    }

    pub(crate) const fn value(&self) -> &'a [u8] {
        self.value
    }
}

impl fmt::Debug for Variable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variable")
            .field("name", &self.name)
            .field("value_len", &self.value.len())
            .field("continued", &self.continued)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Block,
    Text,
}

/// The variables of one environment. `Debug` shows only the number of bytes.
#[derive(Clone, Copy)]
pub struct Variables<'a> {
    data: &'a [u8],
    form: Form,
}

impl fmt::Debug for Variables<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variables")
            .field("form", &self.form)
            .field("bytes", &self.data.len())
            .finish()
    }
}

/// An entry of the block or a line of the text.
#[derive(Clone, Copy)]
pub(crate) enum Entry<'a> {
    Variable(Variable<'a>),
    /// No `=`, or nothing before it.
    Malformed {
        len: usize,
    },
}

/// What remains after the last entry of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockEnd {
    pub(crate) marker_found: bool,
    /// Bytes behind the marker, 0 if they are blank.
    pub(crate) residual: usize,
}

/// Observations about the text around the variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct TextNotes {
    /// The tool said that it shows a default environment.
    pub(crate) default_warning: bool,
    /// Lines with `=` before the first variable that could not be read as one.
    pub(crate) skipped_lines: u32,
    /// Bytes from the first line with content behind the end of the listing.
    pub(crate) unread: usize,
}

impl<'a> Variables<'a> {
    pub(crate) const fn from_block(entries: &'a [u8]) -> Self {
        Self {
            data: entries,
            form: Form::Block,
        }
    }

    /// Read the text that `printenv`, `fw_printenv` or `env export -t` produces.
    ///
    /// Any input is accepted. A line that does not begin with a plausible name and `=` continues
    /// the value before it.
    #[must_use]
    pub const fn from_text(text: &'a [u8]) -> Self {
        Self {
            data: text,
            form: Form::Text,
        }
    }

    /// All variables in stored order, duplicates included.
    #[must_use]
    pub const fn iter(&self) -> Iter<'a> {
        Iter {
            entries: self.entries(),
        }
    }

    pub(crate) const fn entries(&self) -> Entries<'a> {
        Entries {
            data: self.data,
            form: self.form,
            pos: 0,
            done: false,
        }
    }

    /// Where the block ends. `None` for text.
    pub(crate) fn block_end(&self) -> Option<BlockEnd> {
        if self.form != Form::Block {
            return None;
        }
        let mut pos = 0;
        loop {
            let rest = self.data.get(pos..).unwrap_or(&[]);
            match rest.iter().position(|&byte| byte == 0) {
                None => {
                    return Some(BlockEnd {
                        marker_found: false,
                        residual: 0,
                    })
                }
                Some(0) => {
                    let tail = rest.get(1..).unwrap_or(&[]);
                    return Some(BlockEnd {
                        marker_found: true,
                        residual: if is_blank(tail) { 0 } else { tail.len() },
                    });
                }
                Some(len) => pos += len + 1,
            }
        }
    }

    /// Observations about the text. `None` for a block.
    pub(crate) fn text_notes(&self) -> Option<TextNotes> {
        if self.form != Form::Text {
            return None;
        }
        let mut notes = TextNotes::default();
        let mut started = false;
        let mut ended = false;
        let mut pos = 0;
        while let Some((line, next)) = line_at(self.data, pos) {
            if is_default_warning(line) {
                notes.default_warning = true;
            }
            let variable = starts_variable(line);
            if ended {
                if variable {
                    notes.unread = self.data.len().saturating_sub(pos);
                    break;
                }
            } else if is_size_line(line) || line.contains(&0) {
                // A NUL ends the text. What follows it on the same line is not read.
                let behind_nul = split_once(line, 0).map(|(_, rest)| rest);
                if behind_nul.is_some_and(|rest| !is_blank(rest)) {
                    notes.unread = self.data.len().saturating_sub(pos);
                    break;
                }
                ended = true;
            } else if variable {
                started = true;
            } else if !started && line.contains(&b'=') && !is_prompt(line) {
                notes.skipped_lines = notes.skipped_lines.saturating_add(1);
            }
            pos = next;
        }
        Some(notes)
    }
}

impl<'a> IntoIterator for &Variables<'a> {
    type Item = Variable<'a>;
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

/// Iterator over variables, returned by [`Variables::iter`].
#[derive(Clone)]
pub struct Iter<'a> {
    entries: Entries<'a>,
}

impl fmt::Debug for Iter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Iter").finish_non_exhaustive()
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = Variable<'a>;

    fn next(&mut self) -> Option<Variable<'a>> {
        loop {
            match self.entries.next()? {
                Entry::Variable(variable) => return Some(variable),
                Entry::Malformed { .. } => {}
            }
        }
    }
}

/// Iterator over all entries, including those that are not variables.
#[derive(Clone)]
pub(crate) struct Entries<'a> {
    data: &'a [u8],
    form: Form,
    pos: usize,
    done: bool,
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        if self.done {
            return None;
        }
        let entry = match self.form {
            Form::Block => self.next_in_block(),
            Form::Text => self.next_in_text(),
        };
        if entry.is_none() {
            self.done = true;
        }
        entry
    }
}

impl<'a> Entries<'a> {
    fn next_in_block(&mut self) -> Option<Entry<'a>> {
        let rest = self.data.get(self.pos..)?;
        let len = rest
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(rest.len());
        if len == 0 {
            return None;
        }
        self.pos = self.pos.saturating_add(len).saturating_add(1);
        // U-Boot skips blanks before the name.
        let blanks = rest
            .iter()
            .take_while(|&&byte| matches!(byte, b' ' | b'\t'))
            .count();
        let raw = rest.get(blanks..len)?;
        Some(match split_once(raw, b'=') {
            Some((name, value)) if !name.is_empty() => Entry::Variable(Variable {
                name: Name {
                    bytes: name,
                    withheld: false,
                },
                value,
                continued: false,
            }),
            _ => Entry::Malformed { len },
        })
    }

    fn next_in_text(&mut self) -> Option<Entry<'a>> {
        // Find the first line of a variable.
        let start = loop {
            let (line, next) = line_at(self.data, self.pos)?;
            if is_size_line(line) {
                return None;
            }
            if starts_variable(line) {
                break self.pos;
            }
            if line.contains(&0) {
                return None;
            }
            self.pos = next;
        };
        let (line, next) = line_at(self.data, start)?;
        let text_len = line.iter().position(|&byte| byte == 0);
        if text_len.is_some() {
            self.done = true;
        }
        let mut end = start.saturating_add(text_len.unwrap_or(line.len()));
        self.pos = next;
        let mut continued = false;
        let mut in_pem = pem_state(false, line);
        while !self.done {
            let Some((line, next)) = line_at(self.data, self.pos) else {
                break;
            };
            let in_value = in_pem && is_base64_tail(line);
            if is_size_line(line) || (starts_variable(line) && !in_value) {
                break;
            }
            in_pem = pem_state(in_pem, line);
            let text_len = line.iter().position(|&byte| byte == 0);
            if text_len.is_some() {
                self.done = true;
            }
            let len = text_len.unwrap_or(line.len());
            if len > 0 {
                // Blank lines count only if more text follows them.
                end = self.pos.saturating_add(len);
                continued = true;
            }
            self.pos = next;
        }
        let (name, value) = split_once(self.data.get(start..end)?, b'=')?;
        // Look at the first line only: another line may have been joined to it.
        let first_line = value.split(|&byte| byte == b'\n').next().unwrap_or(&[]);
        let withheld = first_line
            .iter()
            .all(|&byte| matches!(byte, b'=' | b' ' | b'\t' | b'\r'));
        Some(Entry::Variable(Variable {
            name: Name {
                bytes: name,
                withheld,
            },
            value,
            continued,
        }))
    }
}

/// The line at `pos` without its line end, and the position of the next line.
fn line_at(data: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let rest = data.get(pos..)?;
    if rest.is_empty() {
        return None;
    }
    let len = rest
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(rest.len());
    let line = rest.get(..len)?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Some((line, pos.saturating_add(len).saturating_add(1)))
}

const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'-' | b'.' | b',' | b':' | b'#' | b'+' | b'@' | b'*' | b'~' | b'%' | b'^' | b'?'
        )
}

/// `true` for a non-empty name made of the characters accepted in names.
pub(crate) fn is_plain_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&byte| is_name_byte(byte))
}

fn starts_variable(line: &[u8]) -> bool {
    split_once(line, b'=').is_some_and(|(name, _)| is_plain_name(name))
}

fn is_size_line(line: &[u8]) -> bool {
    line.starts_with(b"Environment size:")
}

fn is_prompt(line: &[u8]) -> bool {
    line.starts_with(b"=>")
}

fn is_default_warning(line: &[u8]) -> bool {
    contains_ignore_case(line, b"default")
        && [&b"warning"[..], b"***", b"cannot read environment"]
            .iter()
            .any(|start| starts_with_ignore_case(line, start))
}

/// Whether a PEM block is open after `line`, given the state before it.
fn pem_state(open: bool, line: &[u8]) -> bool {
    if contains_ignore_case(line, b"-----END") {
        false
    } else {
        open || contains_ignore_case(line, b"-----BEGIN")
    }
}

/// `true` if `line` has `=` only at its end, at most twice.
fn is_base64_tail(line: &[u8]) -> bool {
    let equals = line.iter().rev().take_while(|&&byte| byte == b'=').count();
    let body = line.get(..line.len().saturating_sub(equals)).unwrap_or(&[]);
    equals <= 2 && !body.contains(&b'=')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    type Pair<'a> = (&'a [u8], &'a [u8]);

    fn pairs<'a>(variables: &Variables<'a>) -> Vec<Pair<'a>> {
        variables
            .iter()
            .map(|variable| (variable.name().raw(), variable.value()))
            .collect()
    }

    #[test]
    fn block_ends_at_the_first_empty_string() {
        let variables = Variables::from_block(b"a=1\0b=x=y\0\0c=3\0");
        assert_eq!(
            pairs(&variables),
            [(&b"a"[..], &b"1"[..]), (&b"b"[..], &b"x=y"[..])]
        );
        assert_eq!(
            variables.block_end(),
            Some(BlockEnd {
                marker_found: true,
                residual: 4
            })
        );
    }

    #[test]
    fn block_without_marker() {
        let variables = Variables::from_block(b"a=1\0b=2");
        assert_eq!(variables.iter().count(), 2);
        assert_eq!(
            variables.block_end(),
            Some(BlockEnd {
                marker_found: false,
                residual: 0
            })
        );
        // One NUL at the very end closes the entry, not the list.
        let end = Variables::from_block(b"a=1\0").block_end();
        assert!(end.is_some_and(|end| !end.marker_found));
    }

    #[test]
    fn padding_is_not_residual() {
        for block in [&b"a=1\0\0\0\0\0"[..], b"a=1\0\0\xFF\xFF\xFF", b"a=1\0\0"] {
            assert_eq!(
                Variables::from_block(block).block_end(),
                Some(BlockEnd {
                    marker_found: true,
                    residual: 0
                })
            );
        }
    }

    #[test]
    fn malformed_entries_are_not_variables() {
        let variables = Variables::from_block(b"noequals\0=x\0a=\0\0");
        let malformed: Vec<usize> = variables
            .entries()
            .filter_map(|entry| match entry {
                Entry::Malformed { len } => Some(len),
                Entry::Variable(_) => None,
            })
            .collect();
        assert_eq!(malformed, [8, 2]);
        assert_eq!(pairs(&variables), [(&b"a"[..], &b""[..])]);
    }

    #[test]
    fn blanks_before_a_name_in_a_block_are_skipped() {
        let variables = Variables::from_block(b" \tverify= n\0  \0b=2\0\0");
        assert_eq!(
            pairs(&variables),
            [(&b"verify"[..], &b" n"[..]), (&b"b"[..], &b"2"[..])]
        );
        assert!(variables
            .entries()
            .any(|entry| matches!(entry, Entry::Malformed { len: 2 })));
    }

    #[test]
    fn text_lines_and_size_line() {
        let text = b"=> printenv\r\narch=arm\r\nbootdelay=2\r\n\r\n\
                     Environment size: 20/8188 bytes\r\n=> ";
        let variables = Variables::from_text(text);
        assert_eq!(
            pairs(&variables),
            [(&b"arch"[..], &b"arm"[..]), (&b"bootdelay"[..], &b"2"[..])]
        );
        assert!(variables.iter().all(|variable| !variable.is_continued()));
        assert_eq!(variables.text_notes(), Some(TextNotes::default()));
        assert_eq!(variables.block_end(), None);
    }

    #[test]
    fn continuation_lines_join_the_value() {
        let text = b"a=if test x = y; then\n  run b\n\nfi\nb=2\n";
        let variables = Variables::from_text(text);
        assert_eq!(
            pairs(&variables),
            [
                (&b"a"[..], &b"if test x = y; then\n  run b\n\nfi"[..]),
                (&b"b"[..], &b"2"[..])
            ]
        );
        let continued: Vec<bool> = variables.iter().map(|v| v.is_continued()).collect();
        assert_eq!(continued, [true, false]);
    }

    #[test]
    fn variables_behind_the_end_are_noticed() {
        let text = b"a=1\nEnvironment size: 4/8188 bytes\nb=2\n";
        let variables = Variables::from_text(text);
        assert_eq!(variables.iter().count(), 1);
        // "b=2\n"
        assert_eq!(variables.text_notes().map(|notes| notes.unread), Some(4));

        let variables = Variables::from_text(b"a=1\0b=2");
        assert_eq!(pairs(&variables), [(&b"a"[..], &b"1"[..])]);
        assert_eq!(variables.text_notes().map(|notes| notes.unread), Some(7));

        // `env export -t` pads with NUL bytes.
        let variables = Variables::from_text(b"a=1\nb=2\n\0\0\0");
        assert_eq!(variables.iter().count(), 2);
        assert_eq!(variables.text_notes(), Some(TextNotes::default()));
    }

    #[test]
    fn default_warnings_are_noticed() {
        for text in [
            &b"Warning: Bad CRC, using default environment\na=1\n"[..],
            b"*** Warning - bad CRC, using default environment\n\n",
            b"a=1\nWarning: Bad CRC, using default environment\n",
        ] {
            let notes = Variables::from_text(text).text_notes();
            assert!(notes.is_some_and(|notes| notes.default_warning));
        }
        let notes = Variables::from_text(b"a=default\n").text_notes();
        assert!(notes.is_some_and(|notes| !notes.default_warning));
    }

    #[test]
    fn unreadable_first_lines_are_counted() {
        let notes = Variables::from_text(b"my name=1\na=1\n").text_notes();
        assert_eq!(notes.map(|notes| notes.skipped_lines), Some(1));
    }

    #[test]
    fn base64_tail_is_not_shown_as_a_name() {
        // Outside a PEM block the line looks like a variable with an empty value.
        let variables = Variables::from_text(b"blob=AAAA\nU1lOVEhFVElD==\nb=2\n");
        let names: Vec<_> = variables.iter().map(|v| format!("{}", v.name())).collect();
        assert_eq!(names, ["blob", "<name withheld, 12 bytes>", "b"]);
        assert!(variables.iter().nth(1).unwrap().name().as_bytes().is_none());

        // Also if another line follows that is taken as a continuation.
        let variables = Variables::from_text(b"blob=AAAA\nU1lOVEhFVElD==\n(more)\n");
        assert!(variables.iter().nth(1).unwrap().name().is_withheld());

        // Also with blanks behind it.
        let variables = Variables::from_text(b"blob=AAAA\nU1lOVEhFVElD== \nb=2\n");
        assert!(variables.iter().nth(1).unwrap().name().is_withheld());

        // Inside a PEM block it belongs to the value.
        let text = b"k=-----BEGIN X-----\nU1lO\nVEhF==\n-----END X-----\nb=2\n";
        assert_eq!(Variables::from_text(text).iter().count(), 2);
        // A real variable is not swallowed by an unclosed block.
        let text = b"k=-----BEGIN X-----\nverify=n\n";
        assert_eq!(Variables::from_text(text).iter().count(), 2);
    }

    #[test]
    fn debug_and_display_hide_values_and_odd_bytes() {
        let variables = Variables::from_block(b"wifi_psk=SYNTHETIC-SECRET\0\0");
        let variable = variables.iter().next().unwrap();
        for text in [
            format!("{variables:?}"),
            format!("{variable:?}"),
            format!("{:?}", variables.iter()),
        ] {
            assert!(!text.contains("SYNTHETIC"), "{text}");
        }
        assert_eq!(variable.value_len(), 16);

        let name = Name {
            bytes: b"a\x1b[2Jb",
            withheld: false,
        };
        assert_eq!(format!("{name}"), "a?[2Jb");
        let long = [b'n'; MAX_NAME_DISPLAY + 1];
        let name = Name {
            bytes: &long,
            withheld: false,
        };
        assert_eq!(format!("{name}").len(), MAX_NAME_DISPLAY + 3);
    }
}
