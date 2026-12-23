//! Judges Linux kernel arguments, stored or set by a script.

use crate::audit::Auditor;
use crate::bytes::split_once;
use crate::context::DeviceStage;
use crate::finding::{FindingKind, Limit, Reach, Severity, UnresolvedReason};
use crate::kernel::{
    is_integrity_hint, is_shell_path, judge, judge_init_word, same_name, ArgValue, Effect, Verdict,
};
use crate::names;
use crate::shell::{Lexer, Mode, Token, Word};
use crate::variables::{Name, Variable};

/// Deepest nesting of variables inside kernel arguments that is followed.
const MAX_ARGUMENT_DEPTH: u8 = 4;

/// Most words of kernel arguments that are judged in one audit.
const MAX_ARGUMENT_WORDS: u16 = 4096;

/// Where the arguments are, and what was seen in them.
struct Scan<'a> {
    holder: Name<'a>,
    reach: Option<Reach>,
    init_words: bool,
    root: bool,
    network_root: bool,
    writable: bool,
    integrity: bool,
}

/// `true` if the stored variable is judged as kernel arguments on its own. A variable such as
/// `mmcargs` usually holds commands that set `bootargs`.
pub(crate) fn is_argument_list(variable: &Variable<'_>) -> bool {
    let name = variable.name().raw();
    names::is_arguments(name)
        && (name.starts_with(b"bootargs") || !crate::walk::starts_with_command(variable.value()))
}

impl<'a> Auditor<'a, '_> {
    /// Judge every stored list of kernel arguments.
    pub(crate) fn stored_arguments(&mut self) {
        for variable in self.variables.iter() {
            if is_argument_list(&variable) {
                self.arguments(variable.value(), Mode::Arguments, variable.name(), None);
            }
        }
        if !self.arguments_seen {
            self.report(FindingKind::KernelArgumentsNotSeen, Severity::Low, None, None);
        }
    }

    /// Judge one list of kernel arguments.
    pub(crate) fn arguments(
        &mut self,
        text: &'a [u8],
        mode: Mode,
        holder: Name<'a>,
        reach: Option<Reach>,
    ) {
        self.arguments_seen = true;
        let mut scan = Scan {
            holder,
            reach,
            init_words: false,
            root: false,
            network_root: false,
            writable: false,
            integrity: false,
        };
        self.scan_arguments(text, mode, &mut scan, 0);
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
            return;
        }
        for token in Lexer::new(text, mode) {
            let Token::Word(word) = token else { continue };
            if self.argument_words >= MAX_ARGUMENT_WORDS {
                self.limit(Limit::KernelArguments);
                return;
            }
            self.argument_words += 1;
            if let Some(name) = word.sole_reference() {
                self.referenced_arguments(name, scan, depth);
            } else {
                self.argument_word(&word, scan);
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
            return;
        }
        for index in 0..self.set_count() {
            let Some(set) = self.set_at(index).filter(|set| set.name == name) else {
                continue;
            };
            if let Some(value) = set.value {
                found = true;
                // A list set by a script was judged where it was set. Following it here would
                // go round in circles for `setenv bootargs ${bootargs} more`.
                if !names::is_arguments(set.name) {
                    self.scan_arguments(value, Mode::NestedArguments, scan, depth + 1);
                }
            }
        }
        if !found {
            self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
        }
    }

    fn argument_word(&mut self, word: &Word<'a>, scan: &mut Scan<'a>) {
        if scan.init_words {
            match word.text().map(judge_init_word) {
                Some(Some(name)) => {
                    self.argument(scan, FindingKind::MaintenanceShell(name), Severity::High);
                }
                Some(None) => {}
                None => self.argument_unresolved(scan, UnresolvedReason::KernelArgument),
            }
            return;
        }
        if matches!(word.text(), Some(b"--")) {
            scan.init_words = true;
            return;
        }
        let Some((name, literal)) = split_once(word.prefix(), b'=') else {
            match word.text() {
                Some(name) => self.parameter(name, ArgValue::Missing, word, scan),
                None if word.has_reference() => {
                    self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
                }
                // Without `=` in the first 64 bytes this is no parameter of the table.
                None => {}
            }
            return;
        };
        if !word.has_reference() {
            let value = if word.is_too_long() {
                ArgValue::Unknown
            } else {
                ArgValue::Known(literal)
            };
            self.parameter(name, value, word, scan);
            return;
        }
        // `console=${console}`: the stored value is judged. Anything more mixed is not known.
        let reference = word.final_reference().filter(|_| literal.is_empty());
        let mut resolved = false;
        if let Some(reference) = reference {
            for variable in self.named(reference) {
                let stored = variable.value();
                let value = if stored.contains(&b'$') {
                    ArgValue::Unknown
                } else {
                    ArgValue::Known(stored)
                };
                self.parameter(name, value, word, scan);
                resolved = true;
            }
            resolved &= !self.is_set(reference);
        }
        if !resolved {
            self.parameter(name, ArgValue::Unknown, word, scan);
        }
    }

    fn parameter(
        &mut self,
        name: &[u8],
        value: ArgValue<'_>,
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
            scan.writable = true;
        } else if same_name(name, "ro") {
            scan.writable = false;
        } else if same_name(name, "root") {
            scan.root = true;
        }
        if same_name(name, "roothash") && word.has_reference() {
            // `roothash=${x}` is a hint only if `x` has a value.
            match value {
                ArgValue::Known(hash) => scan.integrity |= !hash.is_empty(),
                _ => self.argument_unresolved(scan, UnresolvedReason::KernelArgument),
            }
        } else {
            scan.integrity |= is_integrity_hint(name, word.raw());
        }
        if names::is_secret(name) && !matches!(value, ArgValue::Missing | ArgValue::Known([])) {
            self.argument(scan, FindingKind::SecretInKernelArguments, Severity::High);
        }
        match judge(name, value) {
            Verdict::Nothing => {}
            Verdict::Match(name, effect) => self.effect(name, effect, scan),
            Verdict::ValueUnknown if word.has_reference() => {
                self.argument_unresolved(scan, UnresolvedReason::KernelArgument);
            }
            Verdict::ValueUnknown => {
                self.argument_unresolved(scan, UnresolvedReason::WordTooLong);
            }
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

    fn effect(&mut self, name: &'static str, effect: Effect, scan: &mut Scan<'a>) {
        let stage = self.context.stage();
        let (kind, severity) = match effect {
            Effect::MaintenanceShell => (FindingKind::MaintenanceShell(name), Severity::High),
            Effect::ProtectionOff(severity) => (FindingKind::ProtectionOff(name), severity),
            Effect::Debugger => (FindingKind::KernelDebugger(name), Severity::High),
            Effect::NetworkRoot => {
                scan.network_root = true;
                (FindingKind::RootOnNetwork(name), Severity::High)
            }
            Effect::Console => (
                FindingKind::KernelConsole(name),
                match stage {
                    DeviceStage::Production => Severity::Medium,
                    DeviceStage::Development => Severity::Info,
                    DeviceStage::Unknown => Severity::Low,
                },
            ),
            Effect::Verbose => (FindingKind::KernelVerbose(name), Severity::Info),
            Effect::NotJudged => (FindingKind::KernelParameterNotJudged(name), Severity::Info),
        };
        self.argument(scan, kind, severity);
    }
}
