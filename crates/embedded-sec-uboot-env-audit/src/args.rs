//! Judges Linux kernel arguments, stored or set by a script.

use crate::audit::Auditor;
use crate::bytes::split_once;
use crate::context::DeviceStage;
use crate::finding::{FindingKind, Limit, Reach, Severity, UnresolvedReason};
use crate::kernel::{
    has_verity_options, is_for_user_space, is_shell_path, is_verity_table, judge, judge_init_word,
    same_name, weak_verity, ArgValue, Effect, Verdict,
};
use crate::names;
use crate::shell::{is_argument_blank, trim_quotes, Lexer, Mode, Token, Word};
use crate::variables::{Name, Variable};

/// Deepest nesting of variables inside kernel arguments that is followed.
const MAX_ARGUMENT_DEPTH: u8 = 4;

/// Most words of kernel arguments that are judged in one audit.
const MAX_ARGUMENT_WORDS: u16 = 4096;

/// The kernel documentation says that the limit is between 256 and 4096 characters, depending on
/// the architecture. This is a common one. A longer list gets a finding.
const SHORT_COMMAND_LINE: usize = 1024;

/// Where the arguments are, and what was seen in them.
struct Scan<'a> {
    holder: Name<'a>,
    reach: Option<Reach>,
    /// Length of the words, each with one blank.
    bytes: usize,
    /// A part of the list is not known or was not followed, so it can hold any argument.
    open: bool,
    init_words: bool,
    root: bool,
    network_root: bool,
    writable: bool,
    integrity: bool,
    /// `console=` with any value. An empty value or `null` means that no console is wanted.
    console: bool,
}

/// `true` if the stored variable is judged as kernel arguments on its own. A variable such as
/// `mmcargs` usually holds commands that set `bootargs`.
pub(crate) fn is_argument_list(variable: &Variable<'_>) -> bool {
    let name = variable.name().raw();
    names::is_arguments(name)
        && (name.starts_with(b"bootargs") || !crate::walk::starts_with_command(variable.value()))
}

/// `true` for the variable that U-Boot hands to the kernel. Others hold parts of the list.
pub(crate) fn is_whole_list(name: &[u8]) -> bool {
    name == b"bootargs"
}

impl<'a> Auditor<'a, '_> {
    /// Judge every stored list of kernel arguments.
    pub(crate) fn stored_arguments(&mut self) {
        for variable in self.variables.iter() {
            if is_argument_list(&variable) {
                let name = variable.name();
                let whole = is_whole_list(name.raw());
                self.arguments(variable.value(), Mode::Arguments, name, None, whole);
            }
        }
        if !self.arguments_seen {
            self.report(FindingKind::KernelArgumentsNotSeen, Severity::Low, None, None);
        }
    }

    /// Judge one list of kernel arguments. `whole` says that it is not only a part of the list.
    pub(crate) fn arguments(
        &mut self,
        text: &'a [u8],
        mode: Mode,
        holder: Name<'a>,
        reach: Option<Reach>,
        whole: bool,
    ) {
        let mut scan = Scan {
            holder,
            reach,
            bytes: 0,
            open: false,
            init_words: false,
            root: false,
            network_root: false,
            writable: false,
            integrity: false,
            console: false,
        };
        self.scan_arguments(text, mode, &mut scan, 0);
        // An empty list says nothing about the arguments that the kernel gets.
        self.arguments_seen |= scan.open || scan.bytes > 0;
        // The last word has no blank behind it.
        if scan.bytes > SHORT_COMMAND_LINE {
            self.argument(&scan, FindingKind::KernelArgumentsLong, Severity::Low);
        }
        // Another part can close the quote of a part. Quotes in a script belong to its shell.
        if whole && mode == Mode::Arguments && has_open_quote(text) {
            self.argument(&scan, FindingKind::KernelQuoteOpen, Severity::Medium);
        }
        if whole && scan.bytes > 0 && !scan.console && !scan.open {
            let severity = self.console_severity();
            self.argument(&scan, FindingKind::KernelConsoleDefault, severity);
        }
        if scan.network_root || scan.integrity {
            return;
        }
        if scan.writable {
            self.argument(&scan, FindingKind::RootWritable, Severity::Medium);
        } else if scan.root {
            self.argument(&scan, FindingKind::RootIntegrityNotSeen, Severity::Low);
        }
    }

    fn argument(&mut self, scan: &Scan<'a>, kind: FindingKind, severity: Severity) {
        self.report(kind, severity, Some(scan.holder), scan.reach);
    }

    fn argument_unresolved(&mut self, scan: &Scan<'a>, reason: UnresolvedReason) {
        self.argument(scan, FindingKind::Unresolved(reason), Severity::Medium);
    }

    fn scan_arguments(&mut self, text: &'a [u8], mode: Mode, scan: &mut Scan<'a>, depth: u8) {
        if depth > MAX_ARGUMENT_DEPTH {
            self.limit(Limit::KernelArguments);
            scan.open = true;
            return;
        }
        for token in Lexer::new(text, mode) {
            let Token::Word(word) = token else { continue };
            if self.argument_words >= MAX_ARGUMENT_WORDS {
                self.limit(Limit::KernelArguments);
                scan.open = true;
                return;
            }
            self.argument_words += 1;
            if let Some(name) = word.sole_reference() {
                self.referenced_arguments(name, scan, depth);
            } else {
                scan.bytes = scan.bytes.saturating_add(word.raw().len()).saturating_add(1);
                self.argument_word(&word, scan, depth);
            }
        }
    }

    /// A word that is nothing but a variable: its value can hold several arguments.
    fn referenced_arguments(&mut self, name: &[u8], scan: &mut Scan<'a>, depth: u8) {
        // Without a lookup the values set by scripts are not read either, so that the work stays
        // bounded. The limit gives a finding.
        let allowed = self.has_lookups();
        let mut found = false;
        for variable in self.named(name) {
            found = true;
            // `bootargs=${bootargs} more` as a stored value refers to itself.
            if !core::ptr::eq(variable.name().raw(), scan.holder.raw()) {
                self.scan_arguments(variable.value(), Mode::NestedArguments, scan, depth + 1);
            }
        }
        if !allowed {
            scan.open = true;
            return;
        }
        for index in 0..self.set_count() {
            let Some(set) = self.set_at(index).filter(|set| set.name == name) else {
                continue;
            };
            let Some(value) = set.value else {
                // Computed or deleted.
                scan.open = true;
                continue;
            };
            found = true;
            if names::is_arguments(set.name) {
                // A list set by a script was judged where it was set. Following it here would go
                // round in circles for `setenv bootargs ${bootargs} more`.
                scan.open = true;
            } else {
                self.scan_arguments(value, Mode::NestedArguments, scan, depth + 1);
            }
        }
        if !found {
            scan.open = true;
            self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
        }
    }

    /// Judges a word after `--` that init understands. Returns `true` if the word is to be judged
    /// like one before `--`: other programs read it all the same, or it holds a secret.
    fn init_word(&mut self, word: &Word<'a>, scan: &Scan<'a>) -> bool {
        if let Some(name) = word.text().and_then(judge_init_word) {
            self.argument(scan, FindingKind::MaintenanceShell(name), Severity::High);
            return false;
        }
        let name = split_once(word.prefix(), b'=').map(|(name, _)| name);
        match name.or_else(|| word.text()) {
            Some(name) if is_for_user_space(name) || names::is_secret(name) => true,
            Some(_) if !word.has_reference() => false,
            _ => {
                self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
                false
            }
        }
    }

    fn argument_word(&mut self, word: &Word<'a>, scan: &mut Scan<'a>, depth: u8) {
        if scan.init_words && !self.init_word(word, scan) {
            return;
        }
        if matches!(word.text(), Some(b"--")) {
            scan.init_words = true;
            return;
        }
        let Some((name, literal)) = split_once(word.prefix(), b'=') else {
            // Quotes inside a `setenv` are dropped, so an option can stand apart from its table.
            self.weak_verity(word.raw(), scan);
            match word.text() {
                Some(name) => self.parameter(name, ArgValue::Missing, &[], word, scan),
                None if word.has_reference() => {
                    scan.open = true;
                    self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
                }
                // Without `=` in the first 64 bytes this is no parameter of the table.
                None => {}
            }
            return;
        };
        let written = split_once(word.raw(), b'=').map_or(&[][..], |(_, value)| value);
        if !word.has_reference() {
            let value = if word.is_too_long() {
                ArgValue::Unknown
            } else {
                ArgValue::Known(literal)
            };
            self.parameter(name, value, written, word, scan);
            return;
        }
        // `console=${console}`: the stored value is judged. Anything more mixed is not known.
        let reference = word.final_reference().filter(|_| literal.is_empty());
        let mut resolved = false;
        if let Some(reference) = reference {
            for variable in self.named(reference) {
                // A blank in the stored value ends the argument, unless quotes protect it.
                let content = variable.value();
                let end = if word.is_quoted() {
                    content.len()
                } else {
                    first_blank(content)
                };
                let (stored, more) = content.split_at(end);
                let value = if stored.contains(&b'$') {
                    ArgValue::Unknown
                } else {
                    ArgValue::Known(trim_quotes(stored))
                };
                scan.bytes = scan.bytes.saturating_add(stored.len());
                self.parameter(name, value, stored, word, scan);
                if !more.is_empty() {
                    self.scan_arguments(more, Mode::NestedArguments, scan, depth + 1);
                }
                resolved = true;
            }
            resolved &= !self.is_set(reference);
        }
        if !resolved {
            self.parameter(name, ArgValue::Unknown, written, word, scan);
        }
    }

    /// `text` is the value as written or stored. It can have quotes, and it is complete even if
    /// `value` is not known because it is too long.
    fn parameter(
        &mut self,
        name: &[u8],
        value: ArgValue<'_>,
        text: &[u8],
        word: &Word<'a>,
        scan: &mut Scan<'a>,
    ) {
        for init in ["init", "rdinit"] {
            if same_name(name, init) {
                self.init(init, value, scan);
                return;
            }
        }
        if same_name(name, "rw") {
            // `rw` and `ro` take no value, and Linux ignores `rw=1` and `ro=1`.
            scan.writable |= value == ArgValue::Missing;
        } else if same_name(name, "ro") {
            scan.writable &= value != ArgValue::Missing;
        } else if same_name(name, "root") {
            scan.root = true;
        } else if same_name(name, "console") {
            scan.console |= value != ArgValue::Missing;
        } else if same_name(name, "roothash") {
            match value {
                ArgValue::Missing | ArgValue::Known([]) => {}
                // `roothash=${x}` is a hint only if `x` has a value.
                ArgValue::Unknown if word.has_reference() => {
                    self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
                }
                ArgValue::Known(_) | ArgValue::Unknown => scan.integrity = true,
            }
        } else if has_verity_options(name) {
            scan.integrity |= is_verity_table(name, text);
            self.weak_verity(text, scan);
            if value == ArgValue::Unknown && word.has_reference() {
                self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
            }
        }
        if names::is_secret(name) && !matches!(value, ArgValue::Missing | ArgValue::Known([])) {
            self.argument(scan, FindingKind::SecretInKernelArguments, Severity::High);
        }
        match judge(name, value) {
            Verdict::Nothing => {}
            Verdict::Match(name, effect) => self.effect(name, effect, scan),
            Verdict::ValueUnclear => {
                self.argument_unresolved(scan, UnresolvedReason::ValueUnclear);
            }
            Verdict::ValueUnknown if word.has_reference() => {
                self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
            }
            Verdict::ValueUnknown => {
                self.argument_unresolved(scan, UnresolvedReason::WordTooLong);
            }
        }
    }

    /// The check is still there, so this does not change what is said about the root file system.
    fn weak_verity(&mut self, text: &[u8], scan: &Scan<'a>) {
        for (option, severity) in weak_verity(text) {
            self.argument(scan, FindingKind::ProtectionOff(option), severity);
        }
    }

    fn init(&mut self, name: &'static str, value: ArgValue<'_>, scan: &Scan<'a>) {
        match value {
            ArgValue::Missing | ArgValue::Known([]) => {}
            ArgValue::Known(path) if is_shell_path(path) => {
                self.argument(scan, FindingKind::InitShell(name), Severity::High);
            }
            ArgValue::Known(_) => {
                self.argument(scan, FindingKind::InitReplaced(name), Severity::Low);
            }
            ArgValue::Unknown => {
                self.argument(scan, FindingKind::InitReplaced(name), Severity::Medium);
                self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
            }
        }
    }

    fn console_severity(&self) -> Severity {
        match self.context.stage() {
            DeviceStage::Production => Severity::Medium,
            DeviceStage::Development => Severity::Info,
            DeviceStage::Unknown => Severity::Low,
        }
    }

    /// For tools that are wanted in development, like a console.
    fn unless_development(&self, severity: Severity) -> Severity {
        if self.context.stage() == DeviceStage::Development {
            Severity::Info
        } else {
            severity
        }
    }

    fn effect(&mut self, name: &'static str, effect: Effect, scan: &mut Scan<'a>) {
        let (kind, severity) = match effect {
            Effect::MaintenanceShell => (FindingKind::MaintenanceShell(name), Severity::High),
            Effect::ProtectionOff(severity) => (FindingKind::ProtectionOff(name), severity),
            Effect::Debugger => {
                (FindingKind::KernelDebugger(name), self.unless_development(Severity::High))
            }
            Effect::SysRq(severity) => {
                (FindingKind::KernelSysRq(name), self.unless_development(severity))
            }
            Effect::NetworkRoot => {
                scan.network_root = true;
                (FindingKind::RootOnNetwork(name), Severity::High)
            }
            Effect::Console => (FindingKind::KernelConsole(name), self.console_severity()),
            Effect::Verbose => (FindingKind::KernelVerbose(name), Severity::Info),
            Effect::NotJudged => (FindingKind::KernelParameterNotJudged(name), Severity::Info),
        };
        self.argument(scan, kind, severity);
    }
}

/// `true` if the number of double quotes is odd. The kernel knows no other quotes.
fn has_open_quote(text: &[u8]) -> bool {
    text.iter().fold(false, |open, &byte| open ^ (byte == b'"'))
}

/// Position of the first blank outside double quotes, or the length of the text.
fn first_blank(text: &[u8]) -> usize {
    let mut protected = false;
    for (at, &byte) in text.iter().enumerate() {
        if byte == b'"' {
            protected = !protected;
        } else if !protected && is_argument_blank(byte) {
            return at;
        }
    }
    text.len()
}
