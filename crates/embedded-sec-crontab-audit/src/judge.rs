//! Judges the command of a job.
//!
//! The command, its words and texts inside it, such as that behind `sh -c`, share one
//! buffer. Texts that are still to be read are on a stack of fixed size.

use crate::download;
use crate::finding::{FindingKind, LineFindings, Severity};
use crate::input::Account;
use crate::place::{basename, is_top, is_writable, leads_up, Directory};
use crate::program::{self, Change, Downloader, Interpreter, Program, Wrapper};
use crate::secret::contains;
use crate::setting::{home, judge_variable, path_marks, Settings};
use crate::shell::{self, Command, End, Role, Word};

/// Room for a command, its words and the texts inside it.
pub(crate) const BUFFER: usize = 3072;
/// Most texts that wait at the same time.
const MAX_FRAMES: usize = 8;
/// Most commands of a line.
const MAX_COMMANDS: usize = 128;
/// Most downloaded files of a line that are remembered.
const MAX_FILES: usize = 4;

/// A text with commands that is still to be read.
#[derive(Clone, Copy)]
struct Frame {
    at: usize,
    end: usize,
    account: Account,
    /// Groups that are open.
    open: u32,
    /// What is in front of the next command.
    before: End,
    /// The line itself, not a text inside it.
    is_line: bool,
}

/// What is reported once for the whole file.
#[derive(Clone, Copy, Default)]
pub(crate) struct Outcome {
    /// Starts something that is not known.
    pub(crate) unknown: bool,
    /// Throws error messages away.
    pub(crate) errors_off: bool,
    /// Reads or removes files in a writable place.
    pub(crate) touches: bool,
}

struct Judge<'b> {
    buffer: &'b mut [u8],
    found: &'b mut LineFindings,
    settings: Settings,
    /// Working directory.
    directory: Directory,
    frames: [Frame; MAX_FRAMES],
    depth: usize,
    /// The command is `find`, and whether it searches a writable place.
    find: Option<bool>,
    /// Something in front goes into a pipe, or cron gives an input.
    piped: bool,
    /// The account that runs text from an input or a substitution.
    reads: Option<Account>,
    /// A download is printed, and whether it is without protection.
    printed: Option<bool>,
    /// Hash of the name of a downloaded file, and the same.
    files: [Option<(u32, bool)>; MAX_FILES],
    outcome: Outcome,
}

/// Judges the command in the first `length` bytes of the buffer. `has_input` says
/// whether cron gives it an input.
pub(crate) fn judge(
    buffer: &mut [u8],
    length: usize,
    has_input: bool,
    account: Account,
    settings: Settings,
    found: &mut LineFindings,
) -> Outcome {
    let first = Frame {
        at: 0,
        end: length,
        account,
        open: 0,
        before: End::Plain,
        is_line: true,
    };
    let mut judge = Judge {
        buffer,
        found,
        settings,
        directory: settings.home,
        frames: [first; MAX_FRAMES],
        depth: 1,
        find: None,
        piped: has_input,
        reads: None,
        printed: None,
        files: [None; MAX_FILES],
        outcome: Outcome::default(),
    };
    judge.run();
    judge.outcome
}

/// FNV-1a. Two names with the same hash give a finding too many, never one too few.
fn hash(name: &[u8]) -> u32 {
    name.iter().fold(0x811C_9DC5, |hash: u32, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// The part of a path behind `~`, `$HOME` or `${HOME}`.
fn behind_home(text: &[u8]) -> Option<&[u8]> {
    [&b"~"[..], b"$HOME", b"${HOME}"]
        .iter()
        .find_map(|start| text.strip_prefix(*start))
        .filter(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// Divides `name=value`.
fn divide(text: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut parts = text.splitn(2, |&byte| byte == b'=');
    (parts.next().unwrap_or_default(), parts.next())
}

/// Whether a word switches off the check of a certificate or host key.
fn turns_check_off(text: &[u8]) -> bool {
    const OPTIONS: [&[u8]; 7] = [
        b"--check-certificate=false",
        b"--insecure",
        b"--no-check-certificate",
        b"--no-verify-hostname",
        b"--no-verify-peer",
        b"--no-verify-ssl",
        b"--proxy-insecure",
    ];
    const PARTS: [&[u8]; 4] = [
        b"ssl_verify=false",
        b"sslverify=0",
        b"sslverify=false",
        b"stricthostkeychecking=no",
    ];
    OPTIONS.contains(&text) || PARTS.iter().any(|part| contains(text, part))
}

/// Whether a mode for `chmod` lets everybody write or sets the bits for the owner or
/// group. A directory with the sticky bit, such as `1777`, is usual.
fn opens_rights(mode: &[u8]) -> bool {
    if !mode.is_empty() && mode.iter().all(|byte| matches!(byte, b'0'..=b'7')) {
        let digit = |from_end: usize| mode.iter().rev().nth(from_end).map_or(0, |byte| byte - b'0');
        let others_write = digit(0) & 2 != 0 && digit(3) & 1 == 0;
        return others_write || digit(3) & 6 != 0;
    }
    mode.split(|&byte| byte == b',').any(|part| {
        let sign = part.iter().position(|byte| matches!(byte, b'+' | b'='));
        let Some(sign) = sign else { return false };
        let who = part.get(..sign).unwrap_or_default();
        let what = part.get(sign + 1..).unwrap_or_default();
        let others = who.iter().any(|byte| matches!(byte, b'a' | b'o'));
        what.contains(&b's') || (others && what.contains(&b'w'))
    })
}

/// The index behind the next `-exec` or similar of `find` at or behind `from`.
fn exec_after(buffer: &[u8], command: &Command, from: usize) -> Option<usize> {
    command
        .words_from(from)
        .position(|word| {
            matches!(
                word.of(buffer),
                b"-exec" | b"-execdir" | b"-ok" | b"-okdir"
            )
        })
        .map(|index| from + index + 1)
}

impl Judge<'_> {
    fn run(&mut self) {
        for _ in 0..MAX_COMMANDS {
            let Some(top) = self.depth.checked_sub(1) else {
                break;
            };
            let Some(frame) = self.frames.get(top).copied() else {
                break;
            };
            let base = self
                .frames
                .iter()
                .take(self.depth)
                .map(|frame| frame.end)
                .max()
                .unwrap_or_default();
            let command = shell::read(self.buffer, frame.at, frame.end, base);
            if command.next >= frame.end {
                self.depth = top;
            } else if let Some(slot) = self.frames.get_mut(top) {
                slot.at = command.next;
                slot.before = command.end;
                slot.open = match command.end {
                    End::Open => frame.open.saturating_add(1),
                    End::Close => frame.open.saturating_sub(1),
                    _ => frame.open,
                };
            }
            // `b)` in `case x in a) ...;; b) ...`. A path or a variable can also be the
            // last command of a group.
            let is_pattern = command.end == End::Close
                && frame.open == 0
                && command.word(1).is_none()
                && command
                    .word(0)
                    .is_some_and(|word| !word.expands && !word.of(self.buffer).contains(&b'/'));
            // Whether `cd` certainly holds for the commands behind it.
            let stays = frame.is_line
                && frame.open == 0
                && frame.before != End::Or
                && !matches!(command.end, End::Pipe | End::Background);
            self.command(&command, &frame.account, is_pattern, stays);
        }
        if let Some(frame) = self.depth.checked_sub(1).and_then(|top| self.frames.get(top)) {
            let account = frame.account;
            self.unclear(&account);
        }
        if let Some(account) = self.reads {
            match self.printed {
                Some(is_open) => self.runs_download(is_open, &account),
                // The text can come from the writable place.
                None if self.outcome.touches => self.found.add(account.grave(), FindingKind::Unclear),
                None => self.unclear(&account),
            }
        }
    }

    fn unclear(&mut self, account: &Account) {
        self.found.add(account.medium(), FindingKind::Unclear);
    }

    fn runs_download(&mut self, is_open: bool, account: &Account) {
        if is_open {
            self.found.add(account.grave(), FindingKind::DownloadRunOpen);
        } else {
            self.found.add(account.medium(), FindingKind::DownloadRun);
        }
    }

    /// Text from an input or a substitution is run.
    fn reads(&mut self, account: &Account) {
        if self.reads.is_none() || account.is_root() {
            self.reads = Some(*account);
        }
    }

    /// Puts a text with commands on the stack.
    fn push(&mut self, (at, end): (usize, usize), account: &Account) {
        if at >= end {
            return;
        }
        match self.frames.get_mut(self.depth) {
            Some(slot) => {
                *slot = Frame {
                    at,
                    end,
                    account: *account,
                    open: 0,
                    before: End::Plain,
                    is_line: false,
                };
                self.depth += 1;
            }
            None => self.unclear(account),
        }
    }

    /// Where a path leads.
    fn locate(&self, word: Word, account: &Account) -> Directory {
        let text = word.of(self.buffer);
        let is_open = word.expands || word.wildcard;
        if text.windows(2).any(|part| part == b"{}") {
            return if self.find == Some(true) {
                Directory::Writable
            } else {
                Directory::Unknown
            };
        }
        if let Some(rest) = behind_home(text) {
            let from_top = is_writable(rest, account);
            return match self.settings.home {
                Directory::Top if from_top => Directory::Writable,
                Directory::Safe if from_top && leads_up(rest) => Directory::Writable,
                Directory::Safe | Directory::Top if rest.contains(&b'$') || word.wildcard => {
                    Directory::Unknown
                }
                home => home,
            };
        }
        if let Some(rest) = text.strip_prefix(b"~") {
            let name = rest.split(|&byte| byte == b'/').next().unwrap_or_default();
            let is_safe = name == b"root" || account.is_named(name);
            return if is_safe && is_open {
                Directory::Unknown
            } else if is_safe && !leads_up(rest) {
                Directory::Safe
            } else {
                Directory::Writable
            };
        }
        if text.starts_with(b"/") {
            return if is_writable(text, account) {
                Directory::Writable
            } else if is_open {
                Directory::Unknown
            } else if is_top(text) {
                Directory::Top
            } else {
                Directory::Safe
            };
        }
        if text.starts_with(b"$") {
            return Directory::Unknown;
        }
        match self.directory {
            Directory::Writable => Directory::Writable,
            _ if is_open => Directory::Unknown,
            Directory::Unknown => Directory::Unknown,
            Directory::Top if is_writable(text, account) => Directory::Writable,
            Directory::Safe if leads_up(text) && is_writable(text, account) => Directory::Writable,
            _ => Directory::Safe,
        }
    }

    /// Whether an argument names a file in a writable place, also as `--file=/x`.
    fn mentions(&self, word: Word, account: &Account) -> bool {
        let text = word.of(self.buffer);
        if text.windows(3).any(|part| part == b"://") {
            return false;
        }
        let attached = text
            .iter()
            .position(|&byte| byte == b'/')
            .filter(|_| text.starts_with(b"-"))
            .and_then(|slash| text.get(slash..))
            .unwrap_or_default();
        text.split(|byte| b"=,".contains(byte))
            .chain([attached])
            .any(|part| part.starts_with(b"/") && is_writable(part, account))
    }

    fn mention_from(&self, command: &Command, index: usize, account: &Account) -> bool {
        command
            .words_from(index)
            .any(|word| self.mentions(word, account))
    }

    fn command(&mut self, command: &Command, account: &Account, is_pattern: bool, stays: bool) {
        if command.incomplete {
            self.unclear(account);
        }
        self.redirects(command, account);
        if command
            .words_from(0)
            .any(|word| turns_check_off(word.of(self.buffer)))
        {
            self.found.add(account.medium(), FindingKind::CheckOff);
        }
        if !is_pattern {
            self.find = None;
            let mut next = Some(0);
            while let Some(index) = next {
                self.start(command, index, *account, stays);
                next = if self.find.is_some() {
                    exec_after(self.buffer, command, index)
                } else {
                    None
                };
            }
        }
        self.piped |= command.end == End::Pipe;
        for text in command.inner() {
            self.push(text, account);
        }
    }

    fn redirects(&mut self, command: &Command, account: &Account) {
        let mut output_off = false;
        let mut errors_off = false;
        for word in command.redirects() {
            let text = word.of(self.buffer);
            if text.starts_with(b"/dev/tcp/") || text.starts_with(b"/dev/udp/") {
                self.found.add(account.grave(), FindingKind::NetworkTool);
            } else if matches!(word.role, Role::Input | Role::Inline) {
                // Matters only for programs that run it.
            } else if text == b"/dev/null" {
                output_off |= word.role != Role::Errors;
                errors_off |= word.role != Role::Output;
            } else if self.locate(word, account) == Directory::Writable {
                self.found.add(account.medium(), FindingKind::OutputWritable);
            }
        }
        // A command without words comes from `&>/dev/null`.
        let is_joined = command.errors_follow || command.word(0).is_none();
        self.outcome.errors_off |= errors_off || (output_off && is_joined);
    }

    /// Judges the program at this index, and those that it starts.
    fn start(&mut self, command: &Command, first: usize, account: Account, stays: bool) {
        let mut account = account;
        let mut index = first;
        while let Some(word) = command.word(index) {
            index += 1;
            let text = word.of(self.buffer);
            if let Some((name, value)) = program::assignment(text) {
                assign(name, value, &account, &mut self.settings, self.found);
                continue;
            }
            if text.starts_with(b"$()") {
                self.reads(&account);
                return;
            }
            let Some(program) = self.program(word, &account) else {
                return;
            };
            match program {
                Program::Keyword | Program::BusyBox => continue,
                Program::Wrapper(wrapper) => {
                    let Some((next, changed)) = self.skip(command, index, wrapper, &account)
                    else {
                        return;
                    };
                    index = next;
                    account = changed;
                    let is_text = wrapper.text
                        && command.word(index).is_some_and(|word| {
                            matches!(word.of(self.buffer), b"-c" | b"--command")
                        });
                    if is_text {
                        if let Some(text) = command.word(index + 1) {
                            self.push(text.range(), &account);
                        }
                        return;
                    }
                    continue;
                }
                Program::Su => {
                    let Some((next, changed)) = self.su(command, index, &account) else {
                        return;
                    };
                    index = next;
                    account = changed;
                    continue;
                }
                _ => {}
            }
            self.wildcards(command, word, index, program, &account);
            self.finish(command, index, program, &account, stays);
            return;
        }
    }

    /// Judges the place of a program. `None` if it is not known which one it is.
    fn program(&mut self, word: Word, account: &Account) -> Option<Program> {
        let text = word.of(self.buffer);
        let has_path = text.contains(&b'/') || text == b"{}";
        let program = match Program::of(basename(text)) {
            // `/x/if` is not a word of the shell.
            Program::Keyword if has_path => Program::Other,
            program => program,
        };
        let download = self.downloaded(text);
        // `{a,b}` becomes several words in some shells.
        let is_list = text.starts_with(b"{") && text.contains(&b',');
        if is_list {
            self.unclear(account);
            return None;
        }
        if has_path {
            match self.locate(word, account) {
                Directory::Writable => {
                    self.found.add(account.grave(), FindingKind::ProgramWritable);
                }
                Directory::Unknown => {
                    self.unclear(account);
                    return None;
                }
                Directory::Safe | Directory::Top => {}
            }
        } else if program.is_builtin() {
            return Some(program);
        } else if word.expands || word.wildcard {
            self.unclear(account);
            return None;
        } else if self.directory == Directory::Writable && self.settings.relative_path {
            self.found.add(account.grave(), FindingKind::ProgramWritable);
        }
        if let Some(is_open) = download {
            self.runs_download(is_open, account);
        }
        Some(program)
    }

    /// Skips the options and arguments of a wrapper. Returns the index of the program
    /// and the account it runs as, or `None` if there is no program or it is unclear.
    fn skip(
        &mut self,
        command: &Command,
        first: usize,
        wrapper: &Wrapper,
        account: &Account,
    ) -> Option<(usize, Account)> {
        let has_user = matches!(wrapper.change, Change::Option | Change::OptionOrRoot);
        let mut user: Option<Word> = None;
        let mut index = first;
        while let Some(word) = command.word(index) {
            let text = word.of(self.buffer);
            if text == b"--" {
                index += 1;
                break;
            }
            if let Some(long) = text.strip_prefix(b"--") {
                let (name, value) = divide(long);
                let is = |list: &[&str]| list.iter().any(|known| known.as_bytes() == name);
                let is_user = has_user && name == b"user";
                if is_user || is(wrapper.long_values) {
                    if is_user {
                        user = match value {
                            Some(value) => Some(word.tail(value.len())),
                            None => command.word(index + 1),
                        };
                    }
                    index += if value.is_some() { 1 } else { 2 };
                } else if is(wrapper.long_flags) {
                    index += 1;
                } else {
                    self.unclear(account);
                    return None;
                }
                continue;
            }
            let Some(mut letters) = text.strip_prefix(b"-") else {
                break;
            };
            index += 1;
            // A single `-` is a short form of `env -i`.
            while let Some((letter, rest)) = letters.split_first() {
                if wrapper.stops.contains(letter) {
                    return None;
                }
                let is_user = has_user && *letter == b'u';
                if is_user || wrapper.values.contains(letter) {
                    let value = if rest.is_empty() {
                        index += 1;
                        command.word(index - 1)
                    } else {
                        Some(word.tail(rest.len()))
                    };
                    if is_user {
                        user = value;
                    }
                    break;
                }
                if !wrapper.flags.contains(letter) {
                    self.unclear(account);
                    return None;
                }
                letters = rest;
            }
        }
        if wrapper.change == Change::Operand {
            user = command.word(index);
        }
        index += wrapper.operands;
        command.word(index)?;
        let account = match user {
            Some(user) => self.account(user),
            None if wrapper.change == Change::OptionOrRoot => Account::ROOT,
            None => *account,
        };
        Some((index, account))
    }

    /// The account a word names, also as `name:group`. A variable counts as root.
    fn account(&self, word: Word) -> Account {
        let text = word.of(self.buffer);
        if word.expands {
            return Account::ROOT;
        }
        Account::of(text.split(|&byte| byte == b':').next().unwrap_or_default())
    }

    /// Reads `su` and `runuser`. Returns the index of a program behind `runuser -u`.
    fn su(&mut self, command: &Command, first: usize, account: &Account) -> Option<(usize, Account)> {
        let mut index = first;
        let mut user: Option<Word> = None;
        // `runuser -u name program`
        let mut has_program = false;
        let mut text: Option<Word> = None;
        let mut script: Option<Word> = None;
        let mut shell: Option<Word> = None;
        while let Some(word) = command.word(index) {
            index += 1;
            let bytes = word.of(self.buffer);
            let (letter, value) = if bytes == b"--" {
                if has_program {
                    break;
                }
                continue;
            } else if let Some(long) = bytes.strip_prefix(b"--") {
                let (name, value) = divide(long);
                let letter = match name {
                    b"command" | b"session-command" => b'c',
                    b"shell" => b's',
                    b"user" => b'u',
                    b"group" | b"supp-group" | b"whitelist-environment" => b'g',
                    b"fast" | b"login" | b"preserve-environment" | b"pty" => continue,
                    _ => {
                        self.unclear(account);
                        return None;
                    }
                };
                (letter, value.map(|value| word.tail(value.len())))
            } else if let Some(letters) = bytes.strip_prefix(b"-") {
                // Also a single `-`.
                let end = letters.iter().position(|letter| b"Gcgsuw".contains(letter));
                let flags = letters.get(..end.unwrap_or(letters.len())).unwrap_or_default();
                if !flags.iter().all(|flag| b"Pflmp".contains(flag)) {
                    self.unclear(account);
                    return None;
                }
                let Some(end) = end else { continue };
                let letter = letters.get(end).copied().unwrap_or_default();
                let rest = letters.len() - end - 1;
                (letter, (rest > 0).then(|| word.tail(rest)))
            } else {
                if has_program {
                    index -= 1;
                    break;
                }
                if user.is_none() {
                    user = Some(word);
                } else {
                    script = script.or(Some(word));
                }
                continue;
            };
            let value = value.or_else(|| {
                index += 1;
                command.word(index - 1)
            });
            match letter {
                b'c' => text = value,
                b's' => shell = value,
                b'u' => {
                    user = value;
                    has_program = true;
                }
                _ => {}
            }
        }
        let changed = user.map_or(Account::ROOT, |user| self.account(user));
        if shell.is_some_and(|shell| self.locate(shell, &changed) == Directory::Writable) {
            self.found.add(changed.grave(), FindingKind::ProgramWritable);
        }
        if has_program {
            command.word(index)?;
            return Some((index, changed));
        }
        if let Some(text) = text {
            self.push(text.range(), &changed);
        } else if let Some(script) = script {
            self.script(script, &changed);
        }
        None
    }

    /// Arguments that begin with a wildcard. `word` is the program.
    fn wildcards(
        &mut self,
        command: &Command,
        word: Word,
        index: usize,
        program: Program,
        account: &Account,
    ) {
        if program.is_builtin() {
            return;
        }
        let has_wildcard = command
            .words_from(index)
            .take_while(|word| word.of(self.buffer) != b"--")
            .any(|word| word.leads);
        if !has_wildcard {
            return;
        }
        let is_open = self.directory == Directory::Writable;
        let severity = if program::takes_options(basename(word.of(self.buffer))) {
            if is_open {
                account.grave()
            } else {
                account.medium()
            }
        } else if is_open && matches!(program, Program::Other | Program::Runner | Program::Copy) {
            account.medium()
        } else {
            Severity::Low
        };
        self.found.add(severity, FindingKind::Wildcard);
    }

    /// Judges a program that is not followed by another one.
    fn finish(
        &mut self,
        command: &Command,
        index: usize,
        program: Program,
        account: &Account,
        stays: bool,
    ) {
        match program {
            Program::Keyword
            | Program::BusyBox
            | Program::Wrapper(_)
            | Program::Su
            | Program::Builtin => {}
            Program::Assigns => {
                for word in command.words_from(index) {
                    if let Some((name, value)) = program::assignment(word.of(self.buffer)) {
                        assign(name, value, account, &mut self.settings, self.found);
                    }
                }
            }
            Program::Trap => {
                if let Some(word) = command.word(index) {
                    self.push(word.range(), account);
                }
            }
            Program::Eval => match (command.word(index), command.word(index + 1)) {
                (Some(word), None) => self.push(word.range(), account),
                (Some(_), Some(_)) => self.unclear(account),
                _ => {}
            },
            Program::Cd => self.change_directory(command, index, account, stays),
            Program::Source => {
                if let Some(word) = command.word(index) {
                    self.script(word, account);
                }
            }
            Program::Shell => self.shell(command, index, account),
            Program::Interpreter(interpreter) => {
                self.interpreter(command, index, interpreter, account);
            }
            Program::Find => {
                let is_open = self.searches_writable(command, index, account);
                self.outcome.touches |= is_open;
                self.find = Some(is_open);
            }
            Program::RunParts => self.run_parts(command, index, account),
            Program::Runner => {
                if self.mention_from(command, index, account) {
                    self.found.add(account.grave(), FindingKind::ScriptWritable);
                }
                self.outcome.unknown = true;
            }
            Program::Tee => {
                let is_open = command
                    .words_from(index)
                    .filter(|word| !word.of(self.buffer).starts_with(b"-"))
                    .any(|word| self.locate(word, account) == Directory::Writable);
                if is_open {
                    self.found.add(account.medium(), FindingKind::OutputWritable);
                }
            }
            Program::Chmod => {
                let opens = command
                    .words_from(index)
                    .map(|word| word.of(self.buffer))
                    .find(|text| !text.starts_with(b"-"))
                    .is_some_and(opens_rights);
                if opens {
                    self.found.add(Severity::Medium, FindingKind::RightsOpen);
                }
                self.outcome.touches |= self.mention_from(command, index, account);
            }
            Program::Download(downloader) => self.download(command, index, downloader, account),
            Program::Launcher => {
                // The writable place can be that of the program it starts.
                let severity = if self.mention_from(command, index, account) {
                    account.grave()
                } else {
                    account.medium()
                };
                self.found.add(severity, FindingKind::Unclear);
            }
            Program::Network => {
                let runs_program = command.words_from(index).any(|word| {
                    let text = word.of(self.buffer);
                    let is_option = text.starts_with(b"-")
                        && !text.starts_with(b"--")
                        && text.iter().any(|letter| matches!(letter, b'c' | b'e'));
                    is_option
                        || contains(text, b"exec")
                        || contains(text, b"system:")
                        || program::is_shell(basename(text))
                });
                let severity = if runs_program {
                    account.grave()
                } else {
                    account.medium()
                };
                self.found.add(severity, FindingKind::NetworkTool);
            }
            Program::Copy => {
                if self.mention_from(command, index, account) {
                    self.found.add(Severity::Low, FindingKind::ArgumentWritable);
                }
            }
            Program::Tool => self.outcome.touches |= self.mention_from(command, index, account),
            Program::Other => {
                if self.mention_from(command, index, account) {
                    self.found.add(Severity::Low, FindingKind::ArgumentWritable);
                }
                self.outcome.unknown = true;
            }
        }
    }

    /// Whether `find` starts in a writable place. Without an argument it starts in the
    /// working directory.
    fn searches_writable(&self, command: &Command, index: usize, account: &Account) -> bool {
        let mut has_start = false;
        for word in command.words_from(index) {
            let text = word.of(self.buffer);
            if matches!(text, b"-H" | b"-L" | b"-P") {
                continue;
            }
            if text.starts_with(b"-") || matches!(text, b"!" | b"(") {
                break;
            }
            has_start = true;
            if self.locate(word, account) == Directory::Writable {
                return true;
            }
        }
        !has_start && self.directory == Directory::Writable
    }

    fn change_directory(
        &mut self,
        command: &Command,
        index: usize,
        account: &Account,
        stays: bool,
    ) {
        let target = command.words_from(index).find(|word| {
            let text = word.of(self.buffer);
            text == b"-" || !text.starts_with(b"-")
        });
        let new = match target {
            None => self.settings.home,
            Some(word) if word.of(self.buffer) == b"-" => Directory::Unknown,
            Some(word) => self.locate(word, account),
        };
        // Leaves a writable place only if it is certain.
        if new == Directory::Writable || stays || self.directory != Directory::Writable {
            self.directory = new;
        }
    }

    /// Judges a file with commands.
    fn script(&mut self, word: Word, account: &Account) {
        let text = word.of(self.buffer);
        if text.starts_with(b"$()") || text == b"/dev/stdin" {
            self.reads(account);
            return;
        }
        let download = self.downloaded(text);
        match self.locate(word, account) {
            Directory::Writable => self.found.add(account.grave(), FindingKind::ScriptWritable),
            Directory::Unknown => self.unclear(account),
            Directory::Safe | Directory::Top => {}
        }
        if let Some(is_open) = download {
            self.runs_download(is_open, account);
        }
        self.outcome.unknown = true;
    }

    /// Judges the input of a shell or interpreter that reads commands from it.
    fn input(&mut self, command: &Command, account: &Account) {
        let mut is_named = false;
        for word in command.redirects() {
            match word.role {
                Role::Input => {
                    is_named = true;
                    self.script(word, account);
                }
                Role::Inline => self.reads(account),
                _ => {}
            }
        }
        if !is_named && self.piped {
            self.reads(account);
        }
    }

    fn shell(&mut self, command: &Command, first: usize, account: &Account) {
        let mut index = first;
        let mut is_text = false;
        let mut is_input = false;
        while let Some(word) = command.word(index) {
            let text = word.of(self.buffer);
            if let Some(long) = text.strip_prefix(b"--") {
                index += 1;
                if long.is_empty() {
                    break;
                }
                if matches!(long, b"init-file" | b"rcfile") {
                    if let Some(file) = command.word(index) {
                        self.script(file, account);
                    }
                    index += 1;
                }
                continue;
            }
            let is_option = text.len() > 1 && (text.starts_with(b"-") || text.starts_with(b"+"));
            if !is_option {
                break;
            }
            if text.starts_with(b"-") {
                is_text |= text.contains(&b'c');
                is_input |= text.contains(&b's');
            }
            let has_value = text.iter().any(|letter| matches!(letter, b'o' | b'O'));
            index += if has_value { 2 } else { 1 };
        }
        match command.word(index) {
            Some(word) if is_text => self.push(word.range(), account),
            None if is_text => {}
            Some(word) if !is_input && word.of(self.buffer) != b"-" => self.script(word, account),
            _ => self.input(command, account),
        }
    }

    fn interpreter(
        &mut self,
        command: &Command,
        first: usize,
        interpreter: &Interpreter,
        account: &Account,
    ) {
        let mut index = first;
        let mut has_script = false;
        while let Some(word) = command.word(index) {
            let text = word.of(self.buffer);
            if !text.starts_with(b"-") || text == b"-" {
                break;
            }
            index += 1;
            if text == b"--" {
                break;
            }
            if text.starts_with(b"--") {
                continue;
            }
            let letters = text.get(1..).unwrap_or_default();
            let is_special = |letter: &u8| {
                [
                    interpreter.values,
                    interpreter.code,
                    interpreter.file,
                    interpreter.module,
                ]
                .iter()
                .any(|list| list.contains(letter))
            };
            let Some(at) = letters.iter().position(is_special) else {
                continue;
            };
            let letter = letters.get(at).copied().unwrap_or_default();
            let rest = letters.len() - at - 1;
            let value = if rest > 0 {
                Some(word.tail(rest))
            } else {
                index += 1;
                command.word(index - 1)
            };
            if interpreter.code.contains(&letter) {
                if let Some(value) = value {
                    self.foreign_code(value, account);
                }
                return;
            }
            if interpreter.module.contains(&letter) {
                self.outcome.unknown = true;
                return;
            }
            if interpreter.file.contains(&letter) {
                if let Some(value) = value {
                    self.script(value, account);
                }
                // `-r` loads something in front of the script.
                has_script |= letter != b'r';
            }
        }
        if has_script || !interpreter.takes_script {
            self.outcome.touches |= self.mention_from(command, index, account);
            return;
        }
        match command.word(index) {
            Some(word) if word.of(self.buffer) != b"-" => self.script(word, account),
            _ => self.input(command, account),
        }
    }

    /// Text in another language is not read. Paths in it are looked at.
    fn foreign_code(&mut self, word: Word, account: &Account) {
        let is_path = |byte: &u8| byte.is_ascii_alphanumeric() || b"/._-".contains(byte);
        let is_open = word
            .of(self.buffer)
            .split(|byte| !is_path(byte))
            .any(|part| part.starts_with(b"/") && is_writable(part, account));
        let severity = if is_open {
            account.medium()
        } else {
            Severity::Low
        };
        self.found.add(severity, FindingKind::Unclear);
    }

    fn run_parts(&mut self, command: &Command, first: usize, account: &Account) {
        let mut index = first;
        while let Some(word) = command.word(index) {
            index += 1;
            let text = word.of(self.buffer);
            if text.starts_with(b"-") {
                // An argument for the scripts, and the umask.
                if matches!(text, b"-a" | b"-u") {
                    index += 1;
                }
                continue;
            }
            self.script(word, account);
        }
    }

    /// Notes what is fetched, how, and where it goes.
    fn download(
        &mut self,
        command: &Command,
        first: usize,
        downloader: &Downloader,
        account: &Account,
    ) {
        let request = download::read(self.buffer, command, first, downloader);
        if request.checks_off {
            self.found.add(account.medium(), FindingKind::CheckOff);
        }
        if request.is_clear {
            self.found.add(Severity::Low, FindingKind::DownloadClear);
        }
        let is_open = request.is_open();
        // `curl address > file`
        let redirect = command
            .redirects()
            .find(|word| matches!(word.role, Role::Output | Role::Both));
        let file = match (request.file, redirect) {
            (Some(file), _) => {
                if self.locate(file, account) == Directory::Writable {
                    self.found.add(account.medium(), FindingKind::OutputWritable);
                }
                Some(file)
            }
            (None, redirect) if request.is_printed => redirect,
            // The name comes from the address.
            (None, _) => {
                if self.directory == Directory::Writable {
                    self.found.add(account.medium(), FindingKind::OutputWritable);
                }
                request.address
            }
        };
        let Some(file) = file else {
            if request.is_printed {
                self.printed = Some(is_open || self.printed == Some(true));
            }
            return;
        };
        let name = hash(basename(file.of(self.buffer)));
        match self.files.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some((name, is_open)),
            None => self.unclear(account),
        }
    }

    /// Whether a file of this name was downloaded in the same line, and whether
    /// without protection.
    fn downloaded(&self, path: &[u8]) -> Option<bool> {
        let name = hash(basename(path));
        self.files
            .iter()
            .flatten()
            .filter(|known| known.0 == name)
            .map(|known| known.1)
            .max()
    }
}

/// An assignment in the line. The shell replaces variables in it.
fn assign(
    name: &[u8],
    value: &[u8],
    account: &Account,
    settings: &mut Settings,
    found: &mut LineFindings,
) {
    match name {
        b"PATH" => {
            let marks = path_marks(value, account);
            if marks.writable {
                found.add(account.grave(), FindingKind::PathOpen);
            }
            if marks.relative {
                found.add(account.medium(), FindingKind::PathRelative);
            }
            settings.relative_path |= marks.relative;
        }
        b"HOME" => settings.home = home(value, account),
        _ => judge_variable(name, value, account, found),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights() {
        for mode in ["777", "0777", "666", "2", "4755", "2755", "6755", "4777", "a+w", "o=rw", "u+s", "g=u,o+w"] {
            assert!(opens_rights(mode.as_bytes()), "{mode}");
        }
        for mode in ["", "755", "0644", "1777", "700", "+x", "u+w", "o-w", "a+r", "8", "x"] {
            assert!(!opens_rights(mode.as_bytes()), "{mode}");
        }
    }

    #[test]
    fn checks() {
        assert!(turns_check_off(b"--insecure") && turns_check_off(b"-oStrictHostKeyChecking=no"));
        assert!(turns_check_off(b"http.sslVerify=false"));
        assert!(!turns_check_off(b"StrictHostKeyChecking=yes") && !turns_check_off(b""));
    }

    #[test]
    fn small_helpers() {
        assert_eq!(behind_home(b"~/a"), Some(&b"/a"[..]));
        assert_eq!(behind_home(b"$HOME"), Some(&b""[..]));
        assert_eq!(behind_home(b"${HOME}/a"), Some(&b"/a"[..]));
        assert_eq!(behind_home(b"~bob/a"), None);
        assert_eq!(behind_home(b"$HOMES"), None);
        assert_eq!(divide(b"a=b=c"), (&b"a"[..], Some(&b"b=c"[..])));
        assert_eq!(divide(b"a"), (&b"a"[..], None));
        // Published test values of FNV-1a.
        assert_eq!((hash(b""), hash(b"a")), (0x811C_9DC5, 0xE40C_292C));
    }
}
