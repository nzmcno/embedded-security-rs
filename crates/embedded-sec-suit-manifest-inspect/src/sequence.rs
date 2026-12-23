//! Walk over a command sequence (§8.4.6), nested sequences included.

use core::fmt;

use crate::cbor::{open, Blob, EncodingNotes, Items, Value};
use crate::error::{Error, ErrorKind, Part};
use crate::names::{Command, Parameter};
use crate::sets::ComponentSet;

/// Deepest nesting of command sequences. The outermost sequence is level 1;
/// every try-each list and every sequence inside it count as a level each.
pub const MAX_SEQUENCE_DEPTH: usize = 8;

#[derive(Clone, Copy)]
struct Level<'a> {
    items: Items<'a>,
    /// The list of a try-each, not a sequence.
    branches: bool,
    conditional: bool,
    sequence: u32,
}

/// Commands of one sequence in encoding order. A nested sequence follows
/// directly after the try-each or run-sequence that contains it. Nothing is
/// executed: commands of every branch are listed.
#[derive(Clone)]
pub struct Commands<'a> {
    levels: [Option<Level<'a>>; MAX_SEQUENCE_DEPTH],
    depth: usize,
    next_sequence: u32,
    part: Part,
}

impl<'a> Commands<'a> {
    /// Opens the outermost sequence.
    pub(crate) fn open(
        blob: Blob<'a>,
        part: Part,
        notes: &mut EncodingNotes,
    ) -> Result<Self, Error> {
        let mut this =
            Self { levels: [None; MAX_SEQUENCE_DEPTH], depth: 0, next_sequence: 0, part };
        this.push_sequence(blob, false, notes)?;
        Ok(this)
    }

    fn push(&mut self, level: Level<'a>, offset: usize) -> Result<(), Error> {
        let slot = self
            .levels
            .get_mut(self.depth)
            .ok_or(Error::new(ErrorKind::SequenceDepthLimit, self.part, offset))?;
        *slot = Some(level);
        self.depth = self.depth.saturating_add(1);
        Ok(())
    }

    fn push_sequence(
        &mut self,
        blob: Blob<'a>,
        conditional: bool,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        let value = open(blob.content, blob.content_offset, self.part, notes)?;
        let items = value.array().ok_or(value.unexpected("command sequence array"))?;
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.push(Level { items, branches: false, conditional, sequence }, value.offset())
    }

    /// Next command. `notes` receives the encoding notes of nested sequences.
    pub(crate) fn next_step(
        &mut self,
        notes: &mut EncodingNotes,
    ) -> Result<Option<Step<'a>>, Error> {
        loop {
            let Some(level) = self
                .depth
                .checked_sub(1)
                .and_then(|index| self.levels.get_mut(index))
                .and_then(Option::as_mut)
            else {
                return Ok(None);
            };
            let Some(item) = level.items.next() else {
                self.depth = self.depth.saturating_sub(1);
                continue;
            };
            if level.branches {
                // Anything that is not a byte string or nil is reported as a
                // bad argument of the try-each.
                if let Some(blob) = item.blob() {
                    self.push_sequence(blob, true, notes)?;
                }
                continue;
            }
            let argument =
                level.items.next().ok_or(item.fail(ErrorKind::MissingArgument))?;
            let code = item.int().ok_or(item.unexpected("command code"))?;
            let step = Step {
                command: Command::from_code(code),
                argument,
                offset: item.offset(),
                sequence: level.sequence,
                conditional: level.conditional,
                level: self.depth,
            };
            match step.command {
                Command::TryEach => {
                    if let Some(items) = argument.array() {
                        let sequence = step.sequence;
                        let level = Level { items, branches: true, conditional: true, sequence };
                        self.push(level, argument.offset())?;
                    }
                }
                Command::RunSequence => {
                    if let Some(blob) = argument.blob() {
                        self.push_sequence(blob, step.conditional, notes)?;
                    }
                }
                _ => {}
            }
            return Ok(Some(step));
        }
    }
}

impl<'a> Iterator for Commands<'a> {
    type Item = Step<'a>;

    fn next(&mut self) -> Option<Step<'a>> {
        // `parse` has walked the same bytes without an error.
        self.next_step(&mut EncodingNotes::default()).ok().flatten()
    }
}

impl fmt::Debug for Commands<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Commands").field("part", &self.part).finish_non_exhaustive()
    }
}

/// One command with its argument.
#[derive(Clone, Copy)]
pub struct Step<'a> {
    command: Command,
    argument: Value<'a>,
    offset: usize,
    sequence: u32,
    conditional: bool,
    level: usize,
}

impl<'a> Step<'a> {
    /// The command.
    #[must_use]
    pub const fn command(&self) -> Command {
        self.command
    }

    /// Offset of the command code from the start of the input.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Nesting level: 1 for the outermost sequence. A sequence inside a
    /// try-each is two levels below it, one inside run-sequence one level.
    #[must_use]
    pub const fn level(&self) -> usize {
        self.level
    }

    /// The command is inside a try-each, so it may be skipped.
    #[must_use]
    pub const fn is_conditional(&self) -> bool {
        self.conditional
    }

    /// Number of the sequence that holds this command; 0 is the outermost.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The argument as encoded CBOR.
    #[must_use]
    pub const fn argument_encoded(&self) -> &'a [u8] {
        self.argument.raw()
    }

    /// The argument as an unsigned integer: a reporting policy for conditions
    /// and most directives, an index for set-component-index.
    #[must_use]
    pub fn argument_uint(&self) -> Option<u64> {
        self.argument.uint()
    }

    /// Entries of set-parameters and override-parameters, `None` for every
    /// other command. The per-component maps of override-multiple are not
    /// listed.
    #[must_use]
    pub fn parameters(&self) -> Option<Parameters<'a>> {
        match self.command {
            Command::SetParameters | Command::OverrideParameters => {
                self.argument.map().map(|items| Parameters { items })
            }
            _ => None,
        }
    }

    pub(crate) const fn argument(&self) -> Value<'a> {
        self.argument
    }

    /// Components selected by set-component-index (§6.5), out of `count`.
    /// `None` if the argument is not an index, a list of indices or true.
    pub(crate) fn selection(&self, count: u8) -> Option<Selected> {
        if let Some(index) = self.argument.uint() {
            return Some(Selected::one(index, count));
        }
        if self.argument.boolean() == Some(true) {
            return Some(Selected { set: ComponentSet::first(count), out_of_range: false });
        }
        let mut result = Selected { set: ComponentSet::EMPTY, out_of_range: false };
        let mut any = false;
        for item in self.argument.array()? {
            let one = Selected::one(item.uint()?, count);
            result.set = result.set.union(one.set);
            result.out_of_range |= one.out_of_range;
            any = true;
        }
        any.then_some(result)
    }
}

impl fmt::Debug for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step")
            .field("command", &self.command)
            .field("offset", &self.offset)
            .field("level", &self.level)
            .field("conditional", &self.conditional)
            .field("argument_len", &self.argument.raw().len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Selected {
    pub set: ComponentSet,
    pub out_of_range: bool,
}

impl Selected {
    pub(crate) fn one(index: u64, count: u8) -> Self {
        match u8::try_from(index) {
            Ok(index) if index < count => {
                Self { set: ComponentSet::single(index), out_of_range: false }
            }
            _ => Self { set: ComponentSet::EMPTY, out_of_range: true },
        }
    }
}

/// Entries of a parameter map in encoding order, repeated keys included.
#[derive(Clone)]
pub struct Parameters<'a> {
    items: Items<'a>,
}

impl<'a> Iterator for Parameters<'a> {
    type Item = ParameterEntry<'a>;

    fn next(&mut self) -> Option<ParameterEntry<'a>> {
        let (key, value) = self.items.next_entry()?;
        Some(ParameterEntry {
            parameter: key.int().map(Parameter::from_code),
            value: ParameterValue::read(value),
            offset: key.offset(),
        })
    }
}

impl fmt::Debug for Parameters<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// One entry of a parameter map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParameterEntry<'a> {
    /// The parameter, `None` if the key is not an integer.
    pub parameter: Option<Parameter>,
    /// The value, not evaluated.
    pub value: ParameterValue<'a>,
    /// Offset of the key from the start of the input.
    pub offset: usize,
}

/// A parameter value. `Debug` prints lengths instead of strings, because URIs,
/// content and arguments can hold secrets.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterValue<'a> {
    /// Unsigned integer.
    Unsigned(u64),
    /// Negative integer, clamped to `i64`.
    Negative(i64),
    /// Boolean.
    Boolean(bool),
    /// Byte string content.
    Bytes(&'a [u8]),
    /// Text.
    Text(&'a str),
    /// Any other item, as encoded CBOR.
    Other(&'a [u8]),
}

impl<'a> ParameterValue<'a> {
    fn read(value: Value<'a>) -> Self {
        if let Some(n) = value.uint() {
            Self::Unsigned(n)
        } else if let Some(n) = value.int() {
            Self::Negative(n)
        } else if let Some(b) = value.boolean() {
            Self::Boolean(b)
        } else if let Some(blob) = value.blob() {
            Self::Bytes(blob.content)
        } else if let Some(text) = value.text() {
            Self::Text(text)
        } else {
            Self::Other(value.raw())
        }
    }
}

impl fmt::Debug for ParameterValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned(n) => write!(f, "{n}"),
            Self::Negative(n) => write!(f, "{n}"),
            Self::Boolean(b) => write!(f, "{b}"),
            Self::Bytes(b) => write!(f, "<{} bytes>", b.len()),
            Self::Text(t) => write!(f, "<text, {} bytes>", t.len()),
            Self::Other(raw) => write!(f, "<cbor, {} bytes>", raw.len()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::Section;
    use std::format;
    use std::vec;
    use std::vec::Vec;

    const PART: Part = Part::Section(Section::Install);

    fn walk(content: &[u8]) -> Result<Vec<Step<'_>>, ErrorKind> {
        let mut notes = EncodingNotes::default();
        let blob = Blob { encoded: content, content, content_offset: 0 };
        let mut commands = Commands::open(blob, PART, &mut notes).map_err(|e| e.kind())?;
        let mut steps = Vec::new();
        while let Some(step) = commands.next_step(&mut notes).map_err(|e| e.kind())? {
            steps.push(step);
        }
        Ok(steps)
    }

    #[test]
    fn nested_sequences_are_listed_in_place() {
        // [15, [<<[21, 2]>>, <<[3, 15]>>, nil], 32, <<[14, 0]>>, 23, 2]
        let data = [
            0x86, 0x0F, 0x83, 0x43, 0x82, 0x15, 0x02, 0x43, 0x82, 0x03, 0x0F, 0xF6, 0x18, 0x20,
            0x43, 0x82, 0x0E, 0x00, 0x17, 0x02,
        ];
        let steps = walk(&data).unwrap();
        let got: Vec<_> = steps
            .iter()
            .map(|s| (s.command().code(), s.level(), s.sequence(), s.is_conditional(), s.offset()))
            .collect();
        assert_eq!(
            got,
            [
                (15, 1, 0, false, 1),
                (21, 3, 1, true, 5),
                (3, 3, 2, true, 9),
                (32, 1, 0, false, 12),
                (14, 2, 3, false, 16),
                (23, 1, 0, false, 18),
            ]
        );
    }

    #[test]
    fn structural_errors() {
        assert_eq!(walk(&[0x81, 0x03]).err(), Some(ErrorKind::MissingArgument));
        assert_eq!(
            walk(&[0x82, 0x40, 0x00]).err(),
            Some(ErrorKind::UnexpectedType { expected: "command code" })
        );
        assert_eq!(
            walk(&[0xA0]).err(),
            Some(ErrorKind::UnexpectedType { expected: "command sequence array" })
        );
    }

    #[test]
    fn depth_limit() {
        // Wraps [32, <<inner>>] around an empty sequence.
        let nested = |levels: usize| {
            let mut data = vec![0x80_u8];
            for _ in 1..levels {
                let len = u8::try_from(data.len()).unwrap();
                let mut outer = vec![0x82, 0x18, 0x20, 0x58, len];
                outer.append(&mut data);
                data = outer;
            }
            data
        };
        assert_eq!(walk(&nested(MAX_SEQUENCE_DEPTH)).unwrap().len(), MAX_SEQUENCE_DEPTH - 1);
        assert_eq!(
            walk(&nested(MAX_SEQUENCE_DEPTH + 1)).err(),
            Some(ErrorKind::SequenceDepthLimit)
        );
    }

    #[test]
    fn component_selection() {
        let select = |argument: &[u8], count| {
            let mut data = vec![0x82, 0x0C];
            data.extend(argument);
            let steps = walk(&data).unwrap();
            steps[0].selection(count).map(|s| (s.set, s.out_of_range))
        };
        assert_eq!(select(&[0x01], 2), Some((ComponentSet::single(1), false)));
        assert_eq!(select(&[0x02], 2), Some((ComponentSet::EMPTY, true)));
        assert_eq!(select(&[0xF5], 3), Some((ComponentSet::first(3), false)));
        assert_eq!(select(&[0x82, 0x00, 0x01], 2), Some((ComponentSet::first(2), false)));
        assert_eq!(select(&[0x82, 0x00, 0x05], 2), Some((ComponentSet::single(0), true)));
        assert_eq!(select(&[0xF4], 2), None); // false
        assert_eq!(select(&[0x80], 2), None); // empty list
        assert_eq!(select(&[0x81, 0x20], 2), None); // negative index
    }

    #[test]
    fn debug_does_not_print_strings() {
        // [20, {21: "a://b", 18: h'53', 14: 7}], keys out of order on purpose
        let data = [
            0x82, 0x14, 0xA3, 0x15, 0x65, b'a', b':', b'/', b'/', b'b', 0x12, 0x41, 0x53, 0x0E,
            0x07,
        ];
        let steps = walk(&data).unwrap();
        let parameters = steps[0].parameters().unwrap();
        let text = format!("{parameters:?} {:?}", steps[0]);
        assert!(text.contains("<text, 5 bytes>") && text.contains("<1 bytes>"));
        assert!(!text.contains("a://b") && !text.contains("83"));
        assert_eq!(parameters.clone().count(), 3);
        assert_eq!(parameters.map(|p| p.offset).collect::<Vec<_>>(), [3, 10, 13]);
    }
}
