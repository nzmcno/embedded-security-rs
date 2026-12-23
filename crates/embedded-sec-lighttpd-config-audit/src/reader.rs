//! Reads the statements of all texts into a [`Config`].

use crate::condition::{simplify, Context, Field};
use crate::config::{finding, Config, Operation, Setting, GLOBAL, MAX_BLOCKS};
use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::include::Include;
use crate::options::{self, Form, Module, Named, Opt, Scope};
use crate::policy::{File, Policy};
use crate::text::{self, Lexer, Operator, Token};
use crate::value::{self, Value};

const MAX_FILES: usize = 64;
/// Includes in all texts together.
const MAX_INCLUDES: usize = 64;
/// The main text and the includes inside each other.
const MAX_FRAMES: usize = 9;

/// Reads all texts. The first one is the main one.
pub(crate) fn read<'a>(
    files: &[File<'a>],
    policy: &Policy<'_>,
    config: &mut Config<'a>,
    report: &mut dyn Report,
) {
    let mut reader = Reader {
        files,
        policy,
        config,
        report,
        is_read: [false; MAX_FILES],
        includes: 0,
        frames: [None; MAX_FRAMES],
        frame_count: 0,
        blocks: [Block::NONE; MAX_BLOCKS],
        block_count: 0,
        limit: Tally::NONE,
        syntax: Tally::NONE,
        block: Tally::NONE,
        misleading: Tally::NONE,
        new: Tally::NONE,
    };
    reader.run(0);
    for index in 1..files.len().min(MAX_FILES) {
        if !reader.is_read.get(index).copied().unwrap_or(true) {
            let place = Place {
                file: index,
                line: 1,
            };
            // Protections in this text count in the other findings.
            let kind = FindingKind::FileNotIncluded;
            reader
                .report
                .add(Finding::new(Severity::Medium, kind).at(place));
            reader.run(index);
        }
    }
    if files.len() > MAX_FILES {
        reader.limit.add(Place {
            file: MAX_FILES,
            line: 1,
        });
    }
    reader.finish();
}

/// A text that is being read.
#[derive(Clone, Copy)]
struct Frame<'a> {
    file: usize,
    lexer: Lexer<'a>,
    /// Blocks that were open before this text.
    floor: usize,
    /// An `include` whose texts are not all read.
    include: Option<(Include<'a>, Place)>,
    /// The condition before, for an `else`.
    last: Option<Context<'a>>,
    has_statements: bool,
}

/// An open block.
#[derive(Clone, Copy)]
struct Block {
    context: u8,
    is_condition: bool,
    place: Place,
}

impl Block {
    const NONE: Self = Self {
        context: GLOBAL,
        is_condition: false,
        place: Place { file: 0, line: 1 },
    };
}

struct Reader<'a, 'r> {
    files: &'r [File<'a>],
    policy: &'r Policy<'r>,
    config: &'r mut Config<'a>,
    report: &'r mut dyn Report,
    is_read: [bool; MAX_FILES],
    includes: usize,
    frames: [Option<Frame<'a>>; MAX_FRAMES],
    frame_count: usize,
    blocks: [Block; MAX_BLOCKS],
    block_count: usize,
    limit: Tally,
    syntax: Tally,
    block: Tally,
    misleading: Tally,
    new: Tally,
}

impl<'a> Reader<'a, '_> {
    /// Reads a text and everything that it includes.
    fn run(&mut self, index: usize) {
        self.enter(
            index,
            Place {
                file: index,
                line: 1,
            },
        );
        while let Some(top) = self.frame_count.checked_sub(1) {
            let Some(mut frame) = self.frames.get(top).copied().flatten() else {
                return;
            };
            let next = match &mut frame.include {
                Some((include, place)) => {
                    let next = include.next(self.files);
                    if next.is_none() && include.last.is_none() {
                        self.not_seen(*place);
                    }
                    include.last = next;
                    next.map(|next| (next, *place))
                }
                None => None,
            };
            if next.is_none() {
                frame.include = None;
            }
            let is_done = next.is_none() && !self.statement(&mut frame);
            if let Some(slot) = self.frames.get_mut(top) {
                *slot = Some(frame);
            }
            if let Some((next, place)) = next {
                self.enter(next, place);
            } else if is_done {
                self.leave(&frame);
            }
        }
    }

    /// Starts to read a text. `place` is the `include`.
    fn enter(&mut self, index: usize, place: Place) {
        let Some(file) = self.files.get(index) else {
            return;
        };
        let is_first = match self.is_read.get_mut(index) {
            Some(is_read) => !core::mem::replace(is_read, true),
            None => false,
        };
        let has_room = self.includes <= MAX_INCLUDES;
        self.includes = self.includes.saturating_add(1);
        if text::is_utf16(file.text) {
            if is_first {
                self.unreadable(Severity::High, FindingKind::Utf16, index, 1);
            }
            return;
        }
        if is_first {
            self.check_characters(index, file.text);
        }
        let frame = Frame {
            file: index,
            lexer: Lexer::new(file.text),
            floor: self.block_count,
            include: None,
            last: None,
            has_statements: false,
        };
        match self.frames.get_mut(self.frame_count) {
            Some(slot) if has_room => {
                *slot = Some(frame);
                self.frame_count += 1;
            }
            _ => self.limit.add(place),
        }
    }

    fn leave(&mut self, frame: &Frame<'a>) {
        while self.block_count > frame.floor {
            self.block_count -= 1;
            if let Some(block) = self.blocks.get(self.block_count) {
                self.block.add(block.place);
            }
        }
        if !frame.has_statements {
            let place = Place {
                file: frame.file,
                line: 1,
            };
            self.report
                .add(Finding::new(Severity::Low, FindingKind::NoSettings).at(place));
        }
        self.frame_count = self.frame_count.saturating_sub(1);
    }

    fn unreadable(&mut self, severity: Severity, kind: FindingKind, file: usize, line: u32) {
        self.config.is_incomplete = true;
        self.report
            .add(Finding::new(severity, kind).at(Place { file, line }));
    }

    fn not_seen(&mut self, place: Place) {
        let severity = if self.policy.has_all_files() {
            Severity::Info
        } else {
            self.config.is_incomplete = true;
            Severity::High
        };
        self.report
            .add(Finding::new(severity, FindingKind::IncludeNotSeen).at(place));
    }

    fn check_characters(&mut self, file: usize, text: &[u8]) {
        let mut rest = text;
        if let Some(after) = text.strip_prefix(text::UTF8_MARK) {
            let place = Place { file, line: 1 };
            let kind = FindingKind::ByteOrderMark;
            self.report
                .add(Finding::new(Severity::Medium, kind).at(place));
            rest = after;
        }
        let mut line = 1_u32;
        while let Some((first, after)) = rest.split_first() {
            let len = text::misleading(rest);
            if len.is_some() {
                self.misleading.add(Place { file, line });
            }
            // `\r\n` is one line end.
            if *first == b'\n' || (*first == b'\r' && after.first() != Some(&b'\n')) {
                line = line.saturating_add(1);
            }
            rest = rest.get(len.unwrap_or(1)..).unwrap_or_default();
        }
    }

    /// The context of the statement.
    fn context(&self) -> u8 {
        self.block_count
            .checked_sub(1)
            .and_then(|top| self.blocks.get(top))
            .map_or(GLOBAL, |block| block.context)
    }

    /// Reads one statement. `false` at the end of the text.
    fn statement(&mut self, frame: &mut Frame<'a>) -> bool {
        let start = frame.lexer;
        let place = Place {
            file: frame.file,
            line: start.line(),
        };
        let token = frame.lexer.token();
        let last = match token {
            Token::EndOfLine => return true,
            Token::End => return false,
            Token::OpenString => {
                self.unreadable(Severity::High, FindingKind::QuoteOpen, place.file, place.line);
                return false;
            }
            Token::Nul => {
                self.unreadable(Severity::High, FindingKind::NulByte, place.file, place.line);
                return false;
            }
            _ => frame.last.take(),
        };
        frame.has_statements = true;
        let is_valid = match token {
            Token::CloseBrace => {
                self.close(frame, place);
                true
            }
            Token::Global => {
                matches!(frame.lexer.token(), Token::OpenBrace) && {
                    self.open(frame, GLOBAL, false, place);
                    true
                }
            }
            Token::Dollar => self.condition(frame, false, place),
            Token::Else => match (last, frame.lexer.token()) {
                (Some(_), Token::Dollar) => self.condition(frame, true, place),
                (Some(last), Token::OpenBrace) => {
                    self.open_condition(frame, last.opposite(), place);
                    true
                }
                _ => false,
            },
            Token::Include => {
                let pattern = Value::new(frame.lexer);
                let is_valid = value::skip(&mut frame.lexer);
                if is_valid {
                    let include = Include {
                        pattern,
                        last: None,
                    };
                    frame.include = Some((include, place));
                }
                is_valid
            }
            Token::IncludeShell => {
                let severity = if self.policy.has_all_files() {
                    Severity::Low
                } else {
                    Severity::High
                };
                self.unreadable(severity, FindingKind::IncludeCommand, place.file, place.line);
                value::skip(&mut frame.lexer)
            }
            Token::Key(name) => self.assignment(frame, name, place),
            _ => false,
        };
        if !is_valid {
            self.syntax.add(place);
            self.config.is_incomplete = true;
            frame.lexer = start;
            self.recover(frame);
        }
        true
    }

    /// Goes to the end of the line and keeps count of the braces.
    fn recover(&mut self, frame: &mut Frame<'a>) {
        loop {
            // An open parenthesis would hide the end of the line.
            frame.lexer.reset();
            let before = frame.lexer;
            match frame.lexer.token() {
                Token::EndOfLine => return,
                Token::End | Token::OpenString | Token::Nul => {
                    // Read again, as a statement of its own.
                    frame.lexer = before;
                    return;
                }
                Token::OpenBrace => {
                    let place = Place {
                        file: frame.file,
                        line: before.line(),
                    };
                    let unknown = Context {
                        parent: self.context(),
                        field: Field::Unknown,
                        place,
                        ..Context::GLOBAL
                    };
                    self.open_condition(frame, unknown, place);
                }
                Token::CloseBrace => {
                    let place = Place {
                        file: frame.file,
                        line: before.line(),
                    };
                    self.close(frame, place);
                }
                _ => {}
            }
        }
    }

    fn open_condition(&mut self, frame: &mut Frame<'a>, context: Context<'a>, place: Place) {
        match self.config.add_context(context) {
            Some(context) => self.open(frame, context, true, place),
            None => self.skip_block(frame, place),
        }
    }

    fn open(&mut self, frame: &mut Frame<'a>, context: u8, is_condition: bool, place: Place) {
        match self.blocks.get_mut(self.block_count) {
            Some(slot) => {
                *slot = Block {
                    context,
                    is_condition,
                    place,
                };
                self.block_count += 1;
            }
            None => self.skip_block(frame, place),
        }
    }

    /// Leaves out a block for which there is no room.
    fn skip_block(&mut self, frame: &mut Frame<'a>, place: Place) {
        self.limit.add(place);
        let mut open = 1_usize;
        while open > 0 {
            let before = frame.lexer;
            match frame.lexer.token() {
                Token::OpenBrace => open += 1,
                Token::CloseBrace => open -= 1,
                Token::End | Token::OpenString | Token::Nul => {
                    frame.lexer = before;
                    return;
                }
                _ => {}
            }
        }
    }

    fn close(&mut self, frame: &mut Frame<'a>, place: Place) {
        if self.block_count <= frame.floor {
            self.block.add(place);
            return;
        }
        self.block_count -= 1;
        if let Some(block) = self.blocks.get(self.block_count) {
            frame.last = block
                .is_condition
                .then(|| *self.config.context(block.context));
        }
    }

    /// Reads a condition after its `$`, with the brace.
    fn condition(&mut self, frame: &mut Frame<'a>, is_chained: bool, place: Place) -> bool {
        let lexer = &mut frame.lexer;
        let Token::Object(object) = lexer.token() else {
            return false;
        };
        if !matches!(lexer.token(), Token::OpenBracket) {
            return false;
        }
        let Token::Text(name) = lexer.token() else {
            return false;
        };
        if !matches!(lexer.token(), Token::CloseBracket) {
            return false;
        }
        let Token::Compare(operator) = lexer.token() else {
            return false;
        };
        let value = Value::new(*lexer);
        if !value::skip(lexer) || !matches!(lexer.token(), Token::OpenBrace) {
            return false;
        }

        let field = Field::new(object, name);
        let is_part = matches!(operator, Operator::StartsWith | Operator::EndsWith);
        if is_part && self.policy.may_be_before(65) {
            self.is_new(None, place);
        }
        if field == Field::Socket && operator != Operator::Equal {
            let kind = FindingKind::SocketNotOpened;
            self.report
                .add(Finding::new(Severity::Medium, kind).at(place));
        }
        let text = value.text();
        if field == Field::Unknown || text.is_none() {
            let kind = FindingKind::ConditionNotFollowed;
            self.report
                .add(Finding::new(Severity::Medium, kind).at(place));
        }
        let (operator, text) = match text {
            Some(text) if field != Field::Socket => {
                let (operator, text) = simplify(operator, text);
                (operator, Some(text))
            }
            _ => (operator, text),
        };
        let context = Context {
            parent: self.context(),
            field,
            name,
            operator,
            value: text,
            is_chained,
            place,
        };
        self.open_condition(frame, context, place);
        true
    }

    /// Reports something that older versions do not know. `false` if the version is
    /// known to be older.
    fn is_new(&mut self, option: Option<&'static str>, place: Place) -> bool {
        if !self.policy.knows_version() {
            self.new.add(place);
            return true;
        }
        let mut finding = Finding::new(Severity::Medium, FindingKind::OptionNew).at(place);
        finding.option = option;
        self.report.add(finding);
        false
    }

    /// Reads `name = value` after the name.
    fn assignment(&mut self, frame: &mut Frame<'a>, name: &'a [u8], place: Place) -> bool {
        let operation = match frame.lexer.token() {
            Token::Assign => Operation::Set,
            Token::Replace => Operation::Replace,
            Token::Append => Operation::Append,
            _ => return false,
        };
        let value = Value::new(frame.lexer);
        if !value::skip(&mut frame.lexer) {
            return false;
        }
        let is_variable = !name.contains(&b'.')
            || name
                .get(..4)
                .is_some_and(|start| start.eq_ignore_ascii_case(b"var."));
        if is_variable {
            return true;
        }

        let (module, scope, known, judged) = match options::option(name) {
            Named::Judged(option) => {
                (option.module(), option.scope(), option.name(), Some(option))
            }
            Named::Known(module, scope, known) => (module, scope, known, None),
            Named::Removed(patch, is_protection) => {
                if self.policy.may_be_since(patch) {
                    let severity = if is_protection {
                        Severity::Medium
                    } else {
                        Severity::Low
                    };
                    let kind = FindingKind::OptionRemoved;
                    self.report.add(Finding::new(severity, kind).at(place));
                }
                return true;
            }
            Named::Unknown => {
                let kind = FindingKind::OptionUnknown;
                self.report
                    .add(Finding::new(Severity::Medium, kind).at(place));
                return true;
            }
        };
        let context = self.context();
        let has_effect = match scope {
            Scope::Server => context == GLOBAL,
            Scope::Socket => context == GLOBAL || self.config.context(context).is_socket(),
            Scope::Request => true,
        };
        if !has_effect {
            let kind = FindingKind::OptionScope;
            self.report
                .add(Finding::new(Severity::Medium, kind).at(place).option(known));
            return true;
        }
        let since = options::NEW
            .iter()
            .find(|(option, _)| *option == known)
            .map(|(_, patch)| *patch);
        if since.is_some_and(|patch| self.policy.may_be_before(patch))
            && !self.is_new(Some(known), place)
        {
            return true;
        }
        let is_old_ssl = matches!(judged, Some(Opt::SslV2 | Opt::SslV3));
        if is_old_ssl && !self.policy.may_be_before(68) {
            let kind = FindingKind::OptionRemoved;
            self.report
                .add(Finding::new(Severity::Low, kind).at(place).option(known));
            return true;
        }
        if module != Module::Core && value.flag() != Some(false) {
            self.config.add_use(module, known, place);
        }
        if let Some(option) = judged {
            let setting = Setting {
                option,
                context,
                operation,
                value,
                place,
            };
            self.check_value(&setting);
            if !self.config.add_setting(setting) {
                self.limit.add(place);
            }
        }
        true
    }

    /// Reports a value that cannot be judged, and an option that is set again.
    fn check_value(&mut self, setting: &Setting<'a>) {
        let Setting {
            option,
            value,
            place,
            ..
        } = *setting;
        let earlier = self
            .config
            .own(option, setting.context)
            .map(|earlier| earlier.place);
        if setting.operation == Operation::Set && earlier.is_some() {
            let kind = FindingKind::OptionRepeated;
            self.report
                .add(finding(Severity::Medium, kind, option, place).related(earlier));
        }

        let is_added = setting.operation == Operation::Append && option.form() != Form::List;
        if is_added || value.needs_evaluation() {
            // The start of a path is often a variable.
            let is_path = option.form() == Form::Path || option == Opt::AliasUrl;
            let severity = if is_path {
                Severity::Low
            } else {
                Severity::Medium
            };
            if option == Opt::Modules {
                self.config.is_incomplete = true;
            }
            let kind = FindingKind::ValueNotFollowed;
            self.report.add(finding(severity, kind, option, place));
            return;
        }
        let is_valid = match option.form() {
            Form::Flag => value.flag().is_some(),
            Form::Number => value.number().is_some(),
            Form::Text | Form::Path => value.text().is_some(),
            Form::List => value.is_list(),
        };
        if !is_valid {
            let kind = FindingKind::ValueMalformed;
            self.report
                .add(finding(Severity::Medium, kind, option, place));
        }
    }

    /// Reports what is counted over all texts.
    fn finish(self) {
        if self.limit.is_some() {
            self.config.is_incomplete = true;
        }
        for (tally, severity, kind) in [
            (self.syntax, Severity::High, FindingKind::Syntax),
            (self.block, Severity::High, FindingKind::BlockOpen),
            (self.limit, Severity::High, FindingKind::LimitReached),
            (
                self.misleading,
                Severity::Medium,
                FindingKind::MisleadingCharacter,
            ),
            (self.new, Severity::Info, FindingKind::OptionNew),
        ] {
            tally.report(severity, kind, self.report);
        }
    }
}
