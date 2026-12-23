//! Commands: prefixes and words by the rules of systemd, then the program and
//! what it starts.
//!
//! The checks behind the prefixes follow `src/audit.rs` of
//! `embedded-sec-init-service-audit`, see `docs/design.md`. Changes belong in both
//! packages.

use crate::command::{next_command, split_words, Arg, Options, Span, Words};
use crate::finding::ClearTextService;
use crate::program::{
    basename, in_writable_place, is_assignment, is_device, is_dynamic, is_script, mentions, Program,
};
use crate::syntax::split_unit_words;
use crate::wrapper::{start_with_ip, Next};
use crate::{Finding, FindingKind, ImagePurpose, Severity};

/// How deep commands inside commands are followed, as in `sh -c "sh -c ..."`.
const MAX_DEPTH: u8 = 4;

/// From where the input of a program comes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// `/dev/null`, the default.
    Nothing,
    Console,
    /// A socket.
    Network,
    File {
        /// In a directory in which others can write.
        writable: bool,
    },
    Unclear,
}

pub(crate) struct Auditor<F> {
    purpose: ImagePurpose,
    /// Nothing starts the unit.
    not_started: bool,
    sink: F,
    pub(crate) file: Option<usize>,
    pub(crate) line: Option<u32>,
    /// The program does not see the files of the image.
    pub(crate) other_root: bool,
    /// The unit starts its programs in a directory in which others can write.
    pub(crate) writable_directory: bool,
    /// `SYSTEMD_SULOGIN_FORCE` is set.
    pub(crate) sulogin_force: bool,
}

impl<F: FnMut(Finding)> Auditor<F> {
    pub(crate) const fn new(purpose: ImagePurpose, not_started: bool, sink: F) -> Self {
        Self {
            purpose,
            not_started,
            sink,
            file: None,
            line: None,
            other_root: false,
            writable_directory: false,
            sulogin_force: false,
        }
    }

    /// Reports something about the text, whether the unit is started or not.
    pub(crate) fn report_text(&mut self, severity: Severity, kind: FindingKind) {
        (self.sink)(Finding {
            severity,
            kind,
            file: self.file,
            line: self.line,
        });
    }

    /// Reports something about what the unit does.
    pub(crate) fn report(&mut self, severity: Severity, kind: FindingKind) {
        let severity = if self.not_started {
            severity.min(Severity::Low)
        } else {
            severity
        };
        self.report_text(severity, kind);
    }

    /// Reports access at the console, which is normal during development.
    fn report_console(&mut self, kind: FindingKind) {
        let severity = match self.purpose {
            ImagePurpose::Release => Severity::High,
            ImagePurpose::Development => Severity::Info,
        };
        self.report(severity, kind);
    }

    pub(crate) fn unclear(&mut self) {
        self.report(Severity::Medium, FindingKind::CommandUnclear);
    }

    pub(crate) fn writable_place(&mut self) {
        self.report(Severity::High, FindingKind::WritablePlace);
    }

    fn shell(&mut self, origin: Origin) {
        match origin {
            Origin::Nothing => self.report(Severity::Info, FindingKind::ShellWithoutInput),
            Origin::Console => self.report_console(FindingKind::ConsoleShell),
            Origin::Network => self.report(Severity::High, FindingKind::NetworkShell),
            Origin::File { writable } => {
                if writable {
                    self.writable_place();
                }
                self.report(Severity::Info, FindingKind::Script);
            }
            Origin::Unclear => self.unclear(),
        }
    }

    /// Reports a login. Login programs find their terminal themselves, so without
    /// a socket this is the console.
    pub(crate) fn login(&mut self, origin: Origin, without_password: bool) {
        match (origin, without_password) {
            (Origin::Network, true) => self.report(Severity::High, FindingKind::NetworkShell),
            (Origin::Network, false) => self.service(ClearTextService::Login),
            (_, true) => self.report_console(FindingKind::AutoLogin),
            (_, false) => self.report(Severity::Info, FindingKind::ConsoleLogin),
        }
    }

    pub(crate) fn service(&mut self, service: ClearTextService) {
        self.report(service.severity(), FindingKind::ClearText(service));
    }

    fn script(&mut self, path: &[u8]) {
        if in_writable_place(path) {
            self.writable_place();
        }
        self.report(Severity::Info, FindingKind::Script);
    }

    /// Checks a file from which a shell reads commands.
    fn check_script(&mut self, path: &[u8], origin: Origin) {
        if is_device(path) {
            let at_terminal = names_terminal(path) && origin != Origin::Network;
            self.shell(if at_terminal { Origin::Console } else { origin });
        } else if is_dynamic(path) {
            if in_writable_place(path) {
                self.writable_place();
            }
            // The name can be empty or a terminal.
            self.unclear();
        } else {
            if self.writable_directory && !path.starts_with(b"/") {
                self.writable_place();
            }
            self.script(path);
        }
    }

    /// Reports a program that is harmless at the console, if a socket leads to it
    /// or if it works with files that are not those of the image.
    fn quiet(&mut self, origin: Origin) {
        if self.other_root || origin == Origin::Network {
            self.report(Severity::Info, FindingKind::ProgramNotJudged);
        }
    }

    /// Checks the value of `ExecStart` and similar. Returns the number of commands.
    pub(crate) fn check_exec(&mut self, value: &mut [u8], origin: Origin) -> usize {
        let other_root = self.other_root;
        let mut count = 0usize;
        let mut start = 0usize;
        while start < value.len() {
            let mut found = split_unit_words(value, start, true);
            start = found.next;
            if found.unclear {
                self.unclear();
            }
            if found.words.len() > 0 {
                count += 1;
                self.check_unit_command(value, &mut found.words, origin);
                self.other_root = other_root;
            }
        }
        count
    }

    /// Checks one command with its prefixes.
    fn check_unit_command(&mut self, text: &mut [u8], words: &mut Words, origin: Origin) {
        let Some(first) = words.get(0) else {
            return;
        };
        let length = first
            .of(text)
            .iter()
            .take_while(|&byte| b"@-:+!|".contains(byte))
            .count();
        let path = Span {
            start: first.start.saturating_add(length),
            end: first.end,
        };
        let prefixes = Span {
            start: first.start,
            end: path.start,
        };
        let has = |prefix: u8| prefixes.of(text).contains(&prefix);
        let ignores_errors = has(b'-');
        let full = has(b'+');
        let user_only = has(b'!');
        let through_shell = has(b'|');
        let named = has(b'@') && !through_shell;

        words.set(0, path);
        if ignores_errors {
            self.report(Severity::Info, FindingKind::ErrorsIgnored);
        }
        if full || user_only {
            let kind = FindingKind::PrefixLiftsLimits { user_only: !full };
            self.report(Severity::Low, kind);
        }
        if full && user_only {
            // Not allowed together.
            self.unclear();
        }
        if path.start >= path.end {
            if through_shell && words.len() == 1 {
                // The shell of the user.
                self.shell(origin);
            } else {
                self.unclear();
            }
            return;
        }
        if through_shell && has_shell_syntax(text, words) {
            self.unclear();
        }
        let mut program = 0usize;
        if named {
            if words.len() < 2 {
                self.unclear();
            } else {
                self.check_name(text, words, path);
                program = 1;
            }
        }
        if words.get(program).map(|span| span.of(text)) == Some(&b"%s"[..]) {
            // The shell of the user of the service manager.
            let arguments = program.saturating_add(1);
            self.check_shell(text, words, arguments, origin, MAX_DEPTH);
            return;
        }
        self.check_command(text, words, program, origin, MAX_DEPTH);
    }

    /// Checks `argv[0]`, the second word behind the prefix `@`, and puts the
    /// program in its place unless `argv[0]` decides what is started.
    fn check_name(&mut self, text: &[u8], words: &mut Words, path: Span) {
        let Some(name) = words.get(1) else {
            return;
        };
        let program = basename(path.of(text));
        // BusyBox selects the applet by argv[0], and tcpd starts argv[0]. For
        // others argv[0] is only a name.
        let is_busybox = matches!(Program::of(program), Program::BusyBox);
        if is_busybox || program == b"tcpd" {
            if in_writable_place(path.of(text)) {
                self.writable_place();
            }
            // A `-` in front marks a login shell.
            if is_busybox && name.of(text).starts_with(b"-") {
                let start = name.start.saturating_add(1);
                words.set(1, Span { start, end: name.end });
            }
            return;
        }
        // But the path can be a link to BusyBox.
        let shown = name.of(text);
        let shown = basename(shown.strip_prefix(b"-").unwrap_or(shown));
        if Program::of(shown).is_listed() && !Program::of(program).is_listed() {
            self.unclear();
        }
        words.set(1, path);
    }

    /// Checks the text of a shell command. `depth` is the number of levels that
    /// may still follow, this one included.
    fn check_text(&mut self, text: &mut [u8], origin: Origin, depth: u8) {
        if depth == 0 {
            self.unclear();
            return;
        }
        // A pipe or file can connect any command of the text with something else.
        let origin = if uses_network(text) {
            Origin::Network
        } else if origin != Origin::Network && names_terminal(text) {
            Origin::Console
        } else if origin == Origin::Nothing && text.iter().any(|byte| b"<|".contains(byte)) {
            Origin::Unclear
        } else {
            origin
        };
        let other_root = self.other_root;
        let mut start = 0;
        while start < text.len() {
            let piece = next_command(text, start);
            if piece.hidden {
                self.unclear();
            }
            if let Some(command) = text.get_mut(start..piece.end) {
                let mut words = split_words(command);
                self.check_command(command, &mut words, 0, origin, depth);
                self.other_root = other_root;
            }
            start = piece.next;
        }
    }

    /// Checks the command whose program is the word `first`.
    fn check_command(
        &mut self,
        text: &mut [u8],
        words: &mut Words,
        first: usize,
        mut origin: Origin,
        depth: u8,
    ) {
        if words.incomplete {
            self.unclear();
        }
        let mut at = first;
        // Every round either returns or moves `at` forward.
        while let Some(span) = words.get(at) {
            let arguments = at.saturating_add(1);
            let path = span.of(text);
            if is_assignment(path) {
                at = arguments;
                continue;
            }
            if is_dynamic(path) {
                if in_writable_place(path) {
                    self.writable_place();
                }
                self.unclear();
                return;
            }
            let program = Program::of(basename(path));
            if is_script(path) && !program.is_not_a_script() {
                self.script(path);
                match program {
                    Program::Service(service) => self.service(service),
                    Program::DebugServer => self.report(Severity::High, FindingKind::DebugServer),
                    _ => {}
                }
                return;
            }
            if in_writable_place(path) {
                self.writable_place();
            }
            match program {
                Program::Quiet => return self.quiet(origin),
                Program::Keyword => at = arguments,
                Program::BusyBox => match words.get(arguments).map(|span| span.of(text)) {
                    // It prints its help, lists applets or installs links.
                    None | Some([b'-', b'-', _, ..]) => return self.quiet(origin),
                    // `busybox -sh` is not documented.
                    Some([b'-', ..]) => return self.unclear(),
                    Some(_) => at = arguments,
                },
                Program::Ip | Program::Wrapper(_) => {
                    let (start, network) = match program {
                        Program::Wrapper(wrapper) => {
                            if wrapper.terminal && origin != Origin::Network {
                                origin = Origin::Console;
                            }
                            (wrapper.start(text, words, arguments), wrapper.network)
                        }
                        _ => (start_with_ip(text, words, arguments), false),
                    };
                    self.other_root |= start.other_root;
                    let known_shell = match start.shell {
                        Some(shell) => self.check_named_shell(shell.of(text)),
                        None => true,
                    };
                    match start.next {
                        Next::Program(index) => {
                            if network {
                                origin = Origin::Network;
                            }
                            at = index;
                        }
                        Next::Text(span) => {
                            if let Some(inner) = text.get_mut(span.start..span.end) {
                                self.check_text(inner, origin, depth.saturating_sub(1));
                            }
                            return;
                        }
                        // Already reported.
                        _ if !known_shell => return,
                        Next::Shell(index) => {
                            if index >= words.len() {
                                // No program is named, but a variable can contain one.
                                self.check_variables(text, words, arguments);
                            }
                            return self.check_shell(text, words, index, origin, depth);
                        }
                        // A variable can contain any argument for `ip`.
                        Next::Nothing if matches!(program, Program::Ip) => {
                            if has_variable(text, words, arguments) {
                                self.unclear();
                            } else {
                                self.quiet(origin);
                            }
                            return;
                        }
                        Next::Nothing => return self.quiet(origin),
                        Next::Unclear => return self.unclear(),
                    }
                }
                Program::Launcher => return self.unclear(),
                Program::StartStop => match self.start_stop(text, words, arguments) {
                    Some(index) => at = index,
                    None => return,
                },
                Program::Shell => {
                    return self.check_shell(text, words, arguments, origin, depth);
                }
                Program::ShellOrCommand(with_value) => {
                    let options = Options::new(words, arguments, with_value);
                    return self.check_shell_or_command(text, options, origin, depth);
                }
                Program::Eval => {
                    return self.check_eval(text, words, arguments, origin, depth);
                }
                Program::Source => {
                    if let Some(script) = words.get(arguments) {
                        self.check_script(script.of(text), origin);
                    }
                    return;
                }
                Program::Interpreter => {
                    return self.check_interpreter(text, words, arguments, origin);
                }
                Program::Getty => {
                    self.check_variables(text, words, arguments);
                    return self.check_getty(text, words, arguments, origin);
                }
                Program::Login => {
                    self.check_variables(text, words, arguments);
                    return self.check_login(text, words, arguments, origin);
                }
                Program::Sulogin => {
                    self.check_variables(text, words, arguments);
                    return self.check_sulogin(text, words, arguments, origin);
                }
                Program::Service(service) => {
                    self.service(service);
                    if service == ClearTextService::Telnet {
                        self.check_variables(text, words, arguments);
                        self.check_telnetd(text, words, arguments);
                    }
                    return;
                }
                Program::DebugServer => {
                    return self.report(Severity::High, FindingKind::DebugServer);
                }
                Program::NetworkTool => {
                    if any_mentions(text, words, arguments, is_shell) {
                        self.report(Severity::High, FindingKind::NetworkShell);
                    } else {
                        self.report(Severity::Medium, FindingKind::NetworkTool);
                    }
                    return;
                }
                Program::Inetd => return self.check_inetd_call(text, words, arguments),
                Program::Other => {
                    if any_mentions(text, words, at, Program::is_listed) {
                        self.unclear();
                    } else {
                        self.report(Severity::Info, FindingKind::ProgramNotJudged);
                    }
                    return;
                }
            }
        }
    }

    /// Reports arguments that are taken from the environment, for programs whose
    /// options decide about access.
    fn check_variables(&mut self, text: &[u8], words: &Words, first: usize) {
        if has_variable(text, words, first) {
            self.unclear();
        }
    }

    /// Checks the shell that an option names, as in `su -s /bin/ash`. Returns
    /// whether it is one.
    fn check_named_shell(&mut self, path: &[u8]) -> bool {
        if in_writable_place(path) {
            self.writable_place();
        }
        let known = !is_dynamic(path) && is_shell(Program::of(basename(path)));
        if !known {
            self.unclear();
        }
        known
    }

    fn check_shell(
        &mut self,
        text: &mut [u8],
        words: &Words,
        first: usize,
        origin: Origin,
        depth: u8,
    ) {
        let mut at = first;
        let mut command = false;
        let mut from_input = false;
        while let Some(span) = words.get(at) {
            match span.of(text) {
                [b'-'] | [b'-', b'-'] => {
                    at += 1;
                    break;
                }
                [b'-', b'-', name @ ..] => {
                    if name.starts_with(b"command") {
                        self.unclear();
                        return;
                    }
                    let has_value = name == b"rcfile" || name == b"init-file";
                    at += if has_value { 2 } else { 1 };
                }
                [sign @ (b'-' | b'+'), letters @ ..] if !letters.is_empty() => {
                    if *sign == b'-' {
                        command |= letters.contains(&b'c');
                        from_input |= letters.contains(&b's');
                    }
                    let values = letters.iter().filter(|&&l| l == b'o' || l == b'O').count();
                    at = at.saturating_add(1).saturating_add(values);
                }
                _ => break,
            }
        }
        let operand = words.get(at);
        if command {
            match operand.and_then(|span| text.get_mut(span.start..span.end)) {
                Some(inner) => self.check_text(inner, origin, depth.saturating_sub(1)),
                None => self.unclear(),
            }
            return;
        }
        match operand {
            Some(span) if !from_input => self.check_script(span.of(text), origin),
            _ => self.shell(origin),
        }
    }

    fn check_shell_or_command(
        &mut self,
        text: &mut [u8],
        mut options: Options<'_>,
        origin: Origin,
        depth: u8,
    ) {
        let mut command: Option<Span> = None;
        while let Some(arg) = options.read(text) {
            match arg {
                Arg::Short(b'c', value) => command = value,
                Arg::Long(name, value) if name.of(text).starts_with(b"c") => {
                    command = value.or_else(|| options.take_word());
                }
                _ => {}
            }
        }
        match command.and_then(|span| text.get_mut(span.start..span.end)) {
            Some(inner) => self.check_text(inner, origin, depth.saturating_sub(1)),
            None => self.shell(origin),
        }
    }

    fn check_eval(
        &mut self,
        text: &mut [u8],
        words: &Words,
        first: usize,
        origin: Origin,
        depth: u8,
    ) {
        let Some(span) = words.get(first) else {
            return;
        };
        if words.get(first.saturating_add(1)).is_some() {
            self.unclear();
        } else if let Some(inner) = text.get_mut(span.start..span.end) {
            self.check_text(inner, origin, depth.saturating_sub(1));
        }
    }

    fn check_interpreter(&mut self, text: &[u8], words: &Words, first: usize, origin: Origin) {
        let mut at = first;
        let mut has_script = false;
        // `-i` often means a prompt behind the script, and code behind `-c` can
        // start a shell.
        let mut unclear = any_mentions(text, words, first, Program::is_listed);
        while let Some(span) = words.get(at) {
            let word = span.of(text);
            has_script |= !word.starts_with(b"-") && !is_device(word);
            unclear |= word == b"-i";
            if in_writable_place(word) {
                self.writable_place();
            }
            at += 1;
        }
        if unclear {
            self.unclear();
        }
        if has_script {
            self.report(Severity::Info, FindingKind::Script);
        } else {
            self.shell(origin);
        }
    }

    fn check_getty(&mut self, text: &[u8], words: &Words, first: usize, origin: Origin) {
        // BusyBox: f, l, t, I, H. agetty also has a, o, r.
        let mut options = Options::new(words, first, b"aflortHI");
        let mut without_password = false;
        let mut program: Option<Span> = None;
        while let Some(arg) = options.read(text) {
            match arg {
                Arg::Short(b'a', _) => without_password = true,
                Arg::Short(b'l', value) => program = value,
                Arg::Short(b'o', Some(value)) => without_password |= has_force(value.of(text)),
                Arg::Long(name, value) => {
                    let name = name.of(text);
                    if name.starts_with(b"a") {
                        without_password = true;
                    } else if name.starts_with(b"login-pr") || name.starts_with(b"loginpr") {
                        program = value.or_else(|| options.take_word());
                    } else if name.starts_with(b"login-o") {
                        let value = value.or_else(|| options.take_word());
                        without_password |= value.is_some_and(|value| has_force(value.of(text)));
                    }
                }
                _ => {}
            }
        }
        if without_password {
            self.login(origin, true);
        }
        match program {
            Some(program) => {
                if self.check_login_program(program.of(text), origin) && !without_password {
                    self.login(origin, false);
                }
            }
            None if without_password => {}
            None => self.login(origin, false),
        }
    }

    /// Checks a program that is started instead of `/bin/login`. Returns whether
    /// it is a login after all.
    fn check_login_program(&mut self, path: &[u8], origin: Origin) -> bool {
        if in_writable_place(path) {
            self.writable_place();
        }
        let mut parts = path.split(|&byte| byte == b' ' || byte == b'\t');
        let program = Program::of(basename(parts.next().unwrap_or_default()));
        let is_network = origin == Origin::Network;
        match program {
            Program::Shell => {
                // A getty has a terminal, whatever its own input is.
                self.shell(if is_network { origin } else { Origin::Console });
                false
            }
            Program::Login if has_force(path) => {
                self.login(origin, true);
                false
            }
            Program::Login | Program::Sulogin if parts.next().is_none() => true,
            _ => {
                let severity = if !is_network && self.purpose == ImagePurpose::Development {
                    Severity::Info
                } else {
                    Severity::Medium
                };
                self.report(severity, FindingKind::LoginProgramUnknown);
                false
            }
        }
    }

    fn check_login(&mut self, text: &[u8], words: &Words, first: usize, origin: Origin) {
        let mut options = Options::new(words, first, b"h");
        let mut without_password = false;
        while let Some(arg) = options.read(text) {
            // In `-froot` the letters behind `f` are the name, which is harmless
            // to read as options.
            without_password |= matches!(arg, Arg::Short(b'f', _));
        }
        self.login(origin, without_password);
    }

    fn check_sulogin(&mut self, text: &[u8], words: &Words, first: usize, origin: Origin) {
        let mut options = Options::new(words, first, b"t");
        let mut force = self.sulogin_force;
        while let Some(arg) = options.read(text) {
            force |= match arg {
                Arg::Short(letter, _) => letter == b'e',
                Arg::Long(name, _) => name.of(text).starts_with(b"f"),
                _ => false,
            };
        }
        if force {
            self.report_console(FindingKind::SuloginForce);
        }
        self.login(origin, false);
    }

    fn check_telnetd(&mut self, text: &[u8], words: &Words, first: usize) {
        // `-l` in BusyBox, `-L` in netkit, `-E` in GNU inetutils.
        let mut options = Options::new(words, first, b"lLEfpbw");
        while let Some(arg) = options.read(text) {
            let program = match arg {
                Arg::Short(b'l' | b'L' | b'E', value) => value,
                Arg::Long(name, value) if name.of(text).starts_with(b"e") => {
                    value.or_else(|| options.take_word())
                }
                _ => None,
            };
            if let Some(program) = program {
                self.check_login_program(program.of(text), Origin::Network);
            }
        }
    }

    fn check_inetd_call(&mut self, text: &[u8], words: &Words, first: usize) {
        self.report(Severity::Info, FindingKind::Inetd);
        if self.other_root {
            self.report(Severity::Medium, FindingKind::OtherInetdConfig);
        }
        let mut options = Options::new(words, first, b"qRCcsap");
        while let Some(arg) = options.read(text) {
            if let Arg::Operand(index) = arg {
                let file = words.get(index).map(|span| span.of(text));
                if file != Some(&b"/etc/inetd.conf"[..]) {
                    self.report(Severity::Medium, FindingKind::OtherInetdConfig);
                }
            }
        }
    }

    /// Finds the program that `start-stop-daemon` starts and puts it in front of
    /// its arguments. Returns its new index.
    fn start_stop(&mut self, text: &[u8], words: &mut Words, first: usize) -> Option<usize> {
        let mut options = Options::new(words, first, b"unxpasNcgkdrRPI");
        let mut program: Option<Span> = None;
        let mut name: Option<Span> = None;
        let mut end: Option<usize> = None;
        while let Some(arg) = options.read(text) {
            match arg {
                Arg::Short(b'K', _) => return None,
                Arg::Short(b'x', value) => program = value,
                Arg::Short(b'a', value) => name = value,
                Arg::Short(b'r', _) => self.other_root = true,
                Arg::Long(option, value) => {
                    let option = option.of(text);
                    if option == b"stop" {
                        return None;
                    }
                    if START_STOP_FLAGS.contains(&option) {
                        continue;
                    }
                    let value = value.or_else(|| options.take_word());
                    if option.starts_with(b"ex") {
                        program = value;
                    } else if option.starts_with(b"starta") {
                        name = value;
                    } else if option.starts_with(b"chr") {
                        self.other_root = true;
                    }
                }
                Arg::End(index) => {
                    end = Some(index);
                    break;
                }
                Arg::Operand(index) => {
                    // Arguments without `--` in front. The word before them has
                    // been read and can be replaced.
                    end = index.checked_sub(1);
                    break;
                }
                _ => {}
            }
        }
        let chosen = match (program, name) {
            (Some(program), Some(name)) if program.of(text) != name.of(text) => {
                // BusyBox selects the applet by the name it is started with.
                if !matches!(Program::of(basename(program.of(text))), Program::BusyBox) {
                    self.unclear();
                    return None;
                }
                name
            }
            (Some(program), _) => program,
            (None, Some(name)) => name,
            (None, None) => {
                self.unclear();
                return None;
            }
        };
        // Without arguments the last word becomes the program.
        let index = end.or_else(|| words.len().checked_sub(1))?;
        words.set(index, chosen);
        Some(index)
    }
}

/// Long options of `start-stop-daemon` without a value.
const START_STOP_FLAGS: [&[u8]; 12] = [
    b"start",
    b"status",
    b"background",
    b"make-pidfile",
    b"remove-pidfile",
    b"no-close",
    b"notify-await",
    b"test",
    b"oknodo",
    b"quiet",
    b"verbose",
    b"help",
];

/// Whether options for `login` contain `-f`, which skips the password.
fn has_force(options: &[u8]) -> bool {
    options
        .split(|&byte| byte == b' ' || byte == b'\t')
        .any(|option| option.starts_with(b"-") && option.contains(&b'f'))
}

fn is_shell(program: Program) -> bool {
    matches!(program, Program::Shell)
}

fn is_network_tool(program: Program) -> bool {
    matches!(program, Program::NetworkTool)
}

/// Whether the text names a tool for network connections, or one of the paths
/// with which bash opens a connection.
fn uses_network(text: &[u8]) -> bool {
    mentions(text, is_network_tool)
        || text
            .windows(b"/dev/tcp/".len())
            .any(|part| part == b"/dev/tcp/" || part == b"/dev/udp/")
}

/// Whether the text contains the path of a terminal.
pub(crate) fn names_terminal(text: &[u8]) -> bool {
    let terminals: [&[u8]; 4] = [b"/dev/tty", b"/dev/console", b"/dev/hvc", b"/dev/pts"];
    terminals
        .iter()
        .any(|terminal| text.windows(terminal.len()).any(|part| part == *terminal))
}

/// Whether a shell would see more than words.
fn has_shell_syntax(text: &[u8], words: &Words) -> bool {
    (0..words.len())
        .filter_map(|index| words.get(index))
        .any(|span| {
            span.of(text)
                .iter()
                .any(|byte| b";&|<>()`$'\"\\\n".contains(byte))
        })
}

/// Whether an argument from `first` on is a variable, other than the type of the
/// terminal. It can contain any option.
fn has_variable(text: &[u8], words: &Words, first: usize) -> bool {
    (first..words.len())
        .filter_map(|index| words.get(index))
        .map(|span| span.of(text))
        .any(|word| word.starts_with(b"$") && word != b"$TERM" && word != b"${TERM}")
}

/// Whether a word from `first` on names a program for which `wanted` holds.
fn any_mentions(text: &[u8], words: &Words, first: usize, wanted: fn(Program) -> bool) -> bool {
    let mut at = first;
    while let Some(span) = words.get(at) {
        if mentions(span.of(text), wanted) {
            return true;
        }
        at += 1;
    }
    false
}
