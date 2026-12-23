//! Follows the boot commands through `run` and `setenv`, without running anything.

use crate::args::{is_argument_list, is_whole_list};
use crate::audit::Auditor;
use crate::bytes::split_once;
use crate::command::{lookup, lookup_env, Class, Lookup};
use crate::finding::{FindingKind, Limit, Reach, Severity, UnresolvedReason};
use crate::names::{self, Root};
use crate::shell::{trim_quotes, Lexer, Mode, Separator, Token, Word};
use crate::variables::{is_plain_name, Name};

/// Deepest nesting of `run` that is followed.
pub(crate) const MAX_RUN_DEPTH: u8 = 8;

/// Most variables and set values that are followed.
pub(crate) const MAX_VISITED: usize = 48;

/// Most variables set by scripts that are remembered.
pub(crate) const MAX_SET_NAMES: usize = 32;

/// Most lookups of a name in the environment.
pub(crate) const MAX_LOOKUPS: u16 = 512;

/// A text that was followed.
#[derive(Clone, Copy)]
pub(crate) struct Visit<'a> {
    text: &'a [u8],
    reach: Reach,
    active: bool,
}

/// A variable that a script sets. The value is as written, and missing if it was computed.
#[derive(Clone, Copy)]
pub(crate) struct SetVariable<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) value: Option<&'a [u8]>,
}

/// Place of a command.
#[derive(Clone, Copy)]
struct Here<'a> {
    holder: Name<'a>,
    reach: Reach,
    depth: u8,
    /// In a comment, where most words are not commands.
    comment: bool,
}

/// Arguments of one command.
struct Args<'a> {
    lexer: Lexer<'a>,
    done: bool,
}

impl<'a> Args<'a> {
    fn next_word(&mut self) -> Option<Word<'a>> {
        if self.done {
            return None;
        }
        let word = self.lexer.next_word();
        self.done = word.is_none();
        word
    }

    /// The next word that is not an option such as `-f`.
    fn next_operand(&mut self) -> Option<Word<'a>> {
        loop {
            let word = self.next_word()?;
            if !word.prefix().starts_with(b"-") {
                return Some(word);
            }
        }
    }
}

/// Position in the control structures of the shell.
#[derive(Default)]
struct Blocks {
    /// Open `if`, `while`, `until` and `for`.
    open: u32,
    /// Between `if` or `while` and its `then` or `do`.
    in_condition: bool,
    /// After `&&`, `||` or `|`.
    chained: bool,
    comment: bool,
}

impl Blocks {
    fn separate(&mut self, separator: Separator) {
        match separator {
            Separator::Sequence => self.chained = false,
            Separator::Newline => {
                self.chained = false;
                self.comment = false;
            }
            Separator::Conditional => self.chained = true,
            Separator::Comment => self.comment = true,
        }
    }

    fn is_conditional(&self) -> bool {
        // The condition itself runs whenever the `if` is reached.
        self.chained || self.open > u32::from(self.in_condition)
    }

    /// `true` if the word was a keyword. In a comment it does not open or close anything.
    fn keyword(&mut self, word: &[u8]) -> bool {
        let before = (self.open, self.in_condition);
        match word {
            b"if" | b"while" | b"until" => {
                self.open = self.open.saturating_add(1);
                self.in_condition = true;
            }
            b"for" => {
                self.open = self.open.saturating_add(1);
                self.in_condition = false;
            }
            b"then" | b"do" | b"else" | b"elif" => self.in_condition = false,
            b"fi" | b"done" => {
                self.open = self.open.saturating_sub(1);
                self.in_condition = false;
            }
            b"!" | b"{" | b"}" => {}
            _ => return false,
        }
        if self.comment {
            (self.open, self.in_condition) = before;
        }
        true
    }
}

/// `true` if the text begins with a known command, so that it is not a list of arguments.
pub(crate) fn starts_with_command(text: &[u8]) -> bool {
    let mut lexer = Lexer::new(text, Mode::Commands);
    let Some(word) = lexer.next_word() else {
        return false;
    };
    let Some(name) = word.text() else {
        return false;
    };
    matches!(lookup(name), Lookup::Known(known, _) if known.as_bytes() == name)
}

impl<'a> Auditor<'a, '_> {
    /// Follow every variable that U-Boot runs by itself.
    pub(crate) fn boot_commands(&mut self) {
        let mut found = false;
        // `preboot` runs first and can set variables that the others use.
        for preboot in [true, false] {
            for variable in self.variables.iter() {
                let Some(root) = names::root(variable.name().raw()) else {
                    continue;
                };
                if (root == Root::Preboot) != preboot {
                    continue;
                }
                let value = variable.value();
                let (text, reach) = match root {
                    Root::Preboot => (value, Reach::Direct),
                    Root::Bootcmd => {
                        found |= !value.is_empty();
                        (value, Reach::Direct)
                    }
                    Root::Conditional => (value, Reach::Conditional),
                    Root::MenuEntry => (without_title(value), Reach::Conditional),
                };
                self.booted = false;
                self.follow(text, variable.name(), Mode::Commands, reach, 0);
            }
        }
        if !found {
            self.report(FindingKind::BootCommandMissing, Severity::Medium, None, None);
        }
    }

    /// Walk a text once per reach.
    fn follow(&mut self, text: &'a [u8], holder: Name<'a>, mode: Mode, reach: Reach, depth: u8) {
        if text.is_empty() {
            return;
        }
        if depth > MAX_RUN_DEPTH {
            self.limit(Limit::Depth);
            return;
        }
        let known = self
            .visits
            .iter()
            .flatten()
            .position(|visit| core::ptr::eq(visit.text, text));
        let index = known.unwrap_or(self.visit_count);
        let Some(slot) = self.visits.get_mut(index) else {
            self.limit(Limit::Visited);
            return;
        };
        match slot {
            Some(visit) if visit.active => {
                self.report(FindingKind::RunCycle, Severity::Info, Some(holder), Some(reach));
                return;
            }
            Some(visit) if visit.reach >= reach => return,
            _ => {}
        }
        *slot = Some(Visit {
            text,
            reach,
            active: true,
        });
        if known.is_none() {
            self.visit_count += 1;
        }
        self.walk(text, holder, mode, reach, depth);
        if let Some(Some(visit)) = self.visits.get_mut(index) {
            visit.active = false;
        }
    }

    fn walk(&mut self, text: &'a [u8], holder: Name<'a>, mode: Mode, reach: Reach, depth: u8) {
        let mut lexer = Lexer::new(text, mode);
        let mut blocks = Blocks::default();
        let mut expect_command = true;
        while let Some(token) = lexer.next() {
            let word = match token {
                Token::Separator(separator) => {
                    blocks.separate(separator);
                    expect_command = true;
                    continue;
                }
                Token::Word(word) => word,
            };
            if !expect_command {
                continue;
            }
            let args = Args {
                lexer: lexer.clone(),
                done: false,
            };
            // Nested text has lost its quotes, so a quote there says nothing about the word.
            let plain = mode == Mode::NestedCommands || !word.is_quoted();
            if let Some(name) = word.text().filter(|_| plain) {
                if blocks.keyword(name) {
                    if name == b"for" {
                        self.loop_variable(args);
                        expect_command = false;
                    }
                    continue;
                }
            }
            if let Some((name, value)) = split_once(trim_quotes(word.raw()), b'=') {
                if is_plain_name(name) {
                    // A shell variable. Commands do not see it, but references do.
                    self.note_set(name, Some(trim_quotes(value)));
                    continue;
                }
            }
            let own = if blocks.comment {
                Reach::Possible
            } else if blocks.is_conditional() {
                Reach::Conditional
            } else if self.booted {
                Reach::Fallback
            } else {
                Reach::Direct
            };
            let here = Here {
                holder,
                reach: own.min(reach),
                depth,
                comment: blocks.comment,
            };
            // After `time` comes another command.
            expect_command = self.command(&word, args, here);
        }
    }

    fn loop_variable(&mut self, mut args: Args<'a>) {
        if let Some(name) = args.next_word().and_then(|word| word.borrowed()) {
            self.note_set(name, None);
        }
    }

    fn found_command(&mut self, here: Here<'a>, kind: FindingKind, severity: Severity) {
        self.report(kind, severity, Some(here.holder), Some(here.reach));
    }

    fn unresolved(&mut self, here: Here<'a>, reason: UnresolvedReason) {
        self.found_command(here, FindingKind::Unresolved(reason), Severity::Medium);
    }

    /// Severity for data from a source that somebody else can control.
    pub(crate) fn load_severity(&self) -> Severity {
        if self.context.signature_required() == Some(true) {
            Severity::Medium
        } else {
            Severity::High
        }
    }

    /// Returns `true` if the next word is a command again.
    fn command(&mut self, word: &Word<'a>, mut args: Args<'a>, here: Here<'a>) -> bool {
        let found = match word.text() {
            Some(name) => lookup(name),
            None => {
                self.command_from_variable(word, here);
                return false;
            }
        };
        let Some((mut name, mut class)) = self.known(found, here) else {
            return false;
        };
        if class == Class::Prefix {
            return true;
        }
        if class == Class::Env {
            let Some(sub) = args.next_word() else {
                return false;
            };
            let Some(sub) = sub.text().map(lookup_env) else {
                self.unresolved(here, UnresolvedReason::CommandFromVariable);
                return false;
            };
            let Some(known) = self.known(sub, here) else {
                return false;
            };
            (name, class) = known;
        }
        self.execute(name, class, args, here);
        false
    }

    fn known(&mut self, found: Lookup, here: Here<'a>) -> Option<(&'static str, Class)> {
        let reason = match found {
            Lookup::Known(name, class) => return Some((name, class)),
            Lookup::Ambiguous => UnresolvedReason::AmbiguousCommand,
            Lookup::Unknown => UnresolvedReason::UnknownCommand,
        };
        if !here.comment {
            self.unresolved(here, reason);
        }
        None
    }

    fn command_from_variable(&mut self, word: &Word<'a>, here: Here<'a>) {
        let Some(name) = word.sole_reference() else {
            let reason = if word.has_reference() {
                UnresolvedReason::CommandFromVariable
            } else {
                UnresolvedReason::WordTooLong
            };
            self.unresolved(here, reason);
            return;
        };
        let depth = here.depth.saturating_add(1);
        let mut found = false;
        for variable in self.named(name) {
            found = true;
            let mode = Mode::NestedCommands;
            self.follow(variable.value(), variable.name(), mode, here.reach, depth);
        }
        if self.follow_set(here, here.reach, |set| set == name) || !found {
            self.unresolved(here, UnresolvedReason::CommandFromVariable);
        }
    }

    /// Follow the values that scripts gave to matching variables. `true` if there is one.
    fn follow_set(
        &mut self,
        here: Here<'a>,
        reach: Reach,
        matches: impl Fn(&[u8]) -> bool,
    ) -> bool {
        let mut found = false;
        for index in 0..self.set_count() {
            let Some(set) = self.set_at(index).filter(|set| matches(set.name)) else {
                continue;
            };
            found = true;
            if let Some(value) = set.value {
                let depth = here.depth.saturating_add(1);
                self.follow(value, here.holder, Mode::NestedCommands, reach, depth);
            }
        }
        found
    }

    fn execute(&mut self, name: &'static str, class: Class, mut args: Args<'a>, here: Here<'a>) {
        let load = self.load_severity();
        match class {
            Class::Run => {
                while let Some(word) = args.next_word() {
                    self.run(&word, here);
                }
            }
            Class::RunBootcmd => self.run_name(b"bootcmd", here),
            Class::SetVariable => self.set_variable(args, here),
            Class::DeleteVariables => {
                while let Some(word) = args.next_operand() {
                    match word.borrowed() {
                        Some(name) => self.note_set(name, None),
                        None => self.unresolved(here, UnresolvedReason::NameFromVariable),
                    }
                }
            }
            Class::ComputeVariable => match args.next_word().map(|word| word.borrowed()) {
                Some(Some(name)) => {
                    self.note_set(name, None);
                    self.value_not_known(name, here);
                }
                Some(None) => self.unresolved(here, UnresolvedReason::NameFromVariable),
                None => {}
            },
            Class::SaveEnvironment => {
                self.found_command(here, FindingKind::EnvironmentSaved, Severity::Low);
            }
            Class::ImportEnvironment => {
                self.found_command(here, FindingKind::EnvironmentImported, Severity::High);
            }
            Class::DefaultEnvironment => {
                self.found_command(here, FindingKind::BuiltInDefaultUsed, Severity::Medium);
            }
            Class::AskUser => {
                self.found_command(here, FindingKind::UserInput(name), Severity::Medium);
            }
            Class::Network => self.found_command(here, FindingKind::NetworkLoad(name), load),
            Class::Pxe => {
                self.found_command(here, FindingKind::NetworkLoad(name), load);
                self.found_command(here, FindingKind::ExternalBootConfiguration(name), load);
                self.boots(here);
            }
            Class::Serial => self.found_command(here, FindingKind::SerialLoad(name), load),
            Class::Usb => match args.next_word() {
                Some(word) => match word.text() {
                    Some(b"read") => self.found_command(here, FindingKind::UsbLoad(name), load),
                    Some(_) => {}
                    None => self.unresolved(here, UnresolvedReason::CommandFromVariable),
                },
                None => {}
            },
            Class::UsbLoad => self.found_command(here, FindingKind::UsbLoad(name), load),
            Class::FileLoad => self.interface(name, args, here),
            Class::Extlinux => {
                self.found_command(
                    here,
                    FindingKind::ExternalBootConfiguration(name),
                    Severity::Medium,
                );
                self.interface(name, args, here);
                self.boots(here);
            }
            Class::DeviceMode => {
                self.found_command(here, FindingKind::DeviceMode(name), Severity::High);
            }
            Class::Script => {
                self.found_command(here, FindingKind::ExternalScript(name), load);
                self.boots(here);
            }
            Class::BootImage => {
                self.boot_image(args, here);
                self.boots(here);
            }
            Class::BootRaw => {
                self.found_command(here, FindingKind::UnsignedFormat(name), Severity::Medium);
                self.boots(here);
            }
            Class::BootEfi => {
                self.found_command(here, FindingKind::EfiBoot, Severity::Low);
                self.boots(here);
            }
            Class::BootStandard => {
                let word = args.next_word();
                let harmless = word.as_ref().map_or(true, |word| {
                    matches!(
                        word.text(),
                        Some(b"list" | b"info" | b"select" | b"cmdline")
                    )
                });
                if !harmless {
                    self.found_command(here, FindingKind::StandardBootScan, Severity::Medium);
                    self.boots(here);
                }
            }
            Class::Menu => {
                self.found_command(here, FindingKind::MenuShown(name), Severity::Medium);
            }
            Class::Env | Class::Prefix | Class::Other => {}
        }
    }

    /// Commands after this one are a fallback.
    fn boots(&mut self, here: Here<'a>) {
        if here.reach > Reach::Possible {
            self.booted = true;
        }
    }

    fn run(&mut self, word: &Word<'a>, here: Here<'a>) {
        if let Some(name) = word.text() {
            self.run_name(name, here);
        } else if let Some(reference) = word.sole_reference() {
            let mut found = false;
            for variable in self.named(reference) {
                found = true;
                for token in Lexer::new(variable.value(), Mode::NestedCommands) {
                    let Token::Word(word) = token else { continue };
                    match word.text() {
                        Some(name) => self.run_name(name, here),
                        None => self.unresolved(here, UnresolvedReason::RunTargetFromVariable),
                    }
                }
            }
            if !found || self.is_set(reference) {
                self.unresolved(here, UnresolvedReason::RunTargetFromVariable);
            }
        } else if word.has_reference() && !word.prefix().is_empty() {
            self.run_prefix(word.prefix(), here);
        } else if word.has_reference() {
            self.unresolved(here, UnresolvedReason::RunTargetFromVariable);
        } else {
            self.unresolved(here, UnresolvedReason::WordTooLong);
        }
    }

    fn run_name(&mut self, name: &[u8], here: Here<'a>) {
        let depth = here.depth.saturating_add(1);
        let mut found = false;
        for variable in self.named(name) {
            found = true;
            let mode = Mode::Commands;
            self.follow(variable.value(), variable.name(), mode, here.reach, depth);
        }
        if self.follow_set(here, here.reach, |set| set == name) {
            self.unresolved(here, UnresolvedReason::RunTargetRewritten);
        } else if !found {
            self.unresolved(here, UnresolvedReason::RunTargetMissing);
        }
    }

    /// `run boot_${target}`: every variable whose name begins with `boot_` is a candidate.
    fn run_prefix(&mut self, prefix: &[u8], here: Here<'a>) {
        let depth = here.depth.saturating_add(1);
        let mut found = false;
        if self.allow_lookup() {
            for variable in self.variables.iter() {
                let name = variable.name().raw();
                if !name.starts_with(prefix)
                    || names::is_judged_setting(name)
                    || is_argument_list(&variable)
                {
                    continue;
                }
                found = true;
                let mode = Mode::Commands;
                self.follow(variable.value(), variable.name(), mode, Reach::Possible, depth);
            }
        }
        found |= self.follow_set(here, Reach::Possible, |set| set.starts_with(prefix));
        if !found {
            self.unresolved(here, UnresolvedReason::RunTargetFromVariable);
        }
    }

    fn set_variable(&mut self, mut args: Args<'a>, here: Here<'a>) {
        let name = loop {
            let Some(word) = args.next_word() else { return };
            if matches!(word.text(), Some(b"-f")) {
                continue;
            }
            if word.prefix().starts_with(b"-") {
                // `-e` sets a UEFI variable, which this crate does not know.
                self.unresolved(here, UnresolvedReason::UnknownCommand);
                return;
            }
            break word;
        };
        let first = args.next_word();
        let mut end = first.as_ref().map_or(0, Word::end);
        let mut single = true;
        let mut dynamic = first.as_ref().is_some_and(Word::has_reference);
        while let Some(word) = args.next_word() {
            end = word.end();
            single = false;
            dynamic |= word.has_reference();
        }
        let start = first.as_ref().map_or(0, Word::start);
        let value = args.lexer.slice(start, end);
        let reach = Some(here.reach);

        let Some(target) = name.borrowed() else {
            self.unresolved(here, UnresolvedReason::NameFromVariable);
            if names::is_arguments(name.literal()) && !value.is_empty() {
                self.arguments(value, Mode::NestedArguments, here.holder, reach, false);
            }
            return;
        };
        if value.is_empty() {
            // Without a value the variable is deleted.
            self.note_set(target, None);
            return;
        }
        if names::is_arguments(target) {
            let whole = is_whole_list(target);
            self.arguments(value, Mode::NestedArguments, here.holder, reach, whole);
        }
        self.note_set(target, Some(value));
        if names::is_boot_command(target) {
            self.found_command(here, FindingKind::BootCommandRewritten, Severity::Low);
            let text = if names::root(target) == Some(Root::MenuEntry) {
                without_title(value)
            } else {
                value
            };
            // The new value counts in a later boot, or when a script runs the variable.
            let reach = here.reach.min(Reach::Conditional);
            let depth = here.depth.saturating_add(1);
            self.follow(text, here.holder, Mode::NestedCommands, reach, depth);
        }
        if dynamic {
            self.value_not_known(target, here);
        }
        let plain = first.as_ref().filter(|_| single).and_then(Word::text);
        self.setting(target, plain.unwrap_or(trim_quotes(value)), here.holder, reach);
    }

    fn value_not_known(&mut self, name: &[u8], here: Here<'a>) {
        if names::is_judged_setting(name) || names::is_boot_command(name) {
            self.unresolved(here, UnresolvedReason::ValueFromVariable);
        }
    }

    /// Judge where a file is loaded from.
    fn interface(&mut self, name: &'static str, mut args: Args<'a>, here: Here<'a>) {
        let Some(word) = args.next_operand() else {
            return;
        };
        let Some(interface) = word.text() else {
            self.unresolved(here, UnresolvedReason::InterfaceFromVariable);
            return;
        };
        if interface.starts_with(b"usb") {
            let severity = self.load_severity();
            self.found_command(here, FindingKind::UsbLoad(name), severity);
        } else if interface.starts_with(b"mmc") {
            self.found_command(here, FindingKind::MmcLoad(name), Severity::Info);
        }
    }

    /// `bootm`: is a signed configuration named, or could a legacy image be started?
    fn boot_image(&mut self, mut args: Args<'a>, here: Here<'a>) {
        let mut word = args.next_word();
        match word.as_ref().and_then(Word::text) {
            Some(b"start") => word = args.next_word(),
            // The later steps of a boot that `bootm start` began.
            Some(
                b"loados" | b"ramdisk" | b"fdt" | b"cmdline" | b"bdt" | b"prep" | b"fake" | b"go",
            ) => return,
            _ => {}
        }
        let has = |word: &Word<'_>, mark: u8| word.literal().contains(&mark);
        if word.as_ref().is_some_and(|word| has(word, b'#')) {
            let mut separate = false;
            while let Some(other) = args.next_word() {
                separate |= !matches!(other.text(), Some(b"-")) && !has(&other, b'#');
            }
            if separate {
                self.image_without_configuration(here);
            }
        } else if word.is_some_and(|word| has(&word, b':')) {
            self.image_without_configuration(here);
        } else {
            let accepted = self.context.legacy_images();
            let severity = match accepted {
                Some(true) => Severity::High,
                Some(false) => return,
                None => Severity::Low,
            };
            let kind = FindingKind::LegacyImagePossible { accepted };
            self.found_command(here, kind, severity);
        }
    }

    fn image_without_configuration(&mut self, here: Here<'a>) {
        let kind = FindingKind::ImageWithoutConfiguration;
        self.found_command(here, kind, Severity::Medium);
    }
}

/// The commands of a menu entry `title=commands`.
fn without_title(value: &[u8]) -> &[u8] {
    split_once(value, b'=').map_or(value, |(_, commands)| commands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lists_are_told_from_arguments() {
        assert!(starts_with_command(b"setenv bootargs console=ttyS0"));
        assert!(starts_with_command(b"  run a"));
        for text in [&b"console=ttyS0 rw"[..], b"rw root=/dev/x", b"init=/bin/sh", b"", b"r"] {
            assert!(!starts_with_command(text));
        }
    }

    #[test]
    fn titles_are_cut_off() {
        assert_eq!(without_title(b"Boot=run a"), b"run a");
        assert_eq!(without_title(b"run a"), b"run a");
    }

    #[test]
    fn conditions() {
        let mut blocks = Blocks::default();
        assert!(!blocks.is_conditional());
        assert!(blocks.keyword(b"if"));
        assert!(!blocks.is_conditional());
        assert!(blocks.keyword(b"then"));
        assert!(blocks.is_conditional());
        assert!(blocks.keyword(b"fi"));
        assert!(!blocks.is_conditional());
        blocks.separate(Separator::Conditional);
        assert!(blocks.is_conditional());
        blocks.separate(Separator::Sequence);
        assert!(!blocks.is_conditional());
        assert!(!blocks.keyword(b"bootm"));
        // More ends than beginnings.
        assert!(blocks.keyword(b"done"));
        assert!(!blocks.is_conditional());
        // `# if` opens nothing.
        blocks.separate(Separator::Comment);
        assert!(blocks.keyword(b"for"));
        blocks.separate(Separator::Newline);
        assert!(!blocks.is_conditional());
    }
}
