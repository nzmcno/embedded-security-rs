//! The audit of whole files and of single commands.

use crate::command::{lines, next_command, split_words, Arg, Grammar, Options, Span, Words};
use crate::finding::ClearTextService;
use crate::program::{
    basename, in_writable_place, is_assignment, is_device, is_dynamic, is_script, mentions, Program,
};
use crate::wrapper::{start_with_ip, Next};
use crate::{
    FileInput, Finding, FindingKind, ImagePurpose, InitFile, InitFiles, Report, Severity,
    MAX_FILE_LEN, MAX_LINES,
};

/// How deep commands inside commands are followed, as in `sh -c "sh -c ..."`.
pub(crate) const MAX_DEPTH: u8 = 4;

/// Audits the files and stores up to `N` findings.
///
/// An empty report means that none of the checks found anything. It does not mean
/// that the image is safe.
#[must_use]
pub fn audit_init_files<const N: usize>(
    files: &InitFiles<'_>,
    purpose: ImagePurpose,
) -> Report<N> {
    let mut report = Report::new();
    visit_findings(files, purpose, |finding| report.push(finding));
    report
}

/// Audits the files and passes every finding to `sink`, without a limit on their
/// number.
pub fn visit_findings(files: &InitFiles<'_>, purpose: ImagePurpose, sink: impl FnMut(Finding)) {
    let mut auditor = Auditor {
        purpose,
        sink,
        file: InitFile::Inittab,
        line: None,
        named: None,
        other_root: false,
    };
    match files.inittab {
        FileInput::Supplied(bytes) => {
            if auditor.has_valid_size(bytes) {
                auditor.check_inittab(bytes);
            }
        }
        FileInput::Absent => auditor.report_console(FindingKind::BuiltinDefaults),
        FileInput::NotSupplied => auditor.report(Severity::High, FindingKind::NotSupplied),
    }

    auditor.file = InitFile::InetdConf;
    auditor.line = None;
    match files.inetd_conf {
        FileInput::Supplied(bytes) => {
            if auditor.has_valid_size(bytes) {
                auditor.check_inetd_conf(bytes);
            }
        }
        FileInput::Absent => auditor.report(Severity::Info, FindingKind::Absent),
        FileInput::NotSupplied => auditor.report(Severity::Medium, FindingKind::NotSupplied),
    }
}

/// From where the input of a program comes.
#[derive(Clone, Copy)]
pub(crate) enum Origin {
    Console { ask_first: bool },
    Network,
}

pub(crate) struct Auditor<F> {
    purpose: ImagePurpose,
    sink: F,
    file: InitFile,
    /// Line of the entry that is being checked.
    pub(crate) line: Option<u32>,
    /// Service already reported because of its name or port in `inetd.conf`.
    pub(crate) named: Option<ClearTextService>,
    /// The command runs behind `chroot` or similar, so its files are not those of
    /// the image.
    pub(crate) other_root: bool,
}

impl<F: FnMut(Finding)> Auditor<F> {
    pub(crate) fn report(&mut self, severity: Severity, kind: FindingKind) {
        (self.sink)(Finding {
            severity,
            kind,
            file: self.file,
            line: self.line,
        });
    }

    /// Reports access at the console, which is normal during development.
    fn report_console(&mut self, kind: FindingKind) {
        let severity = match self.purpose {
            ImagePurpose::Release => Severity::High,
            ImagePurpose::Development => Severity::Info,
        };
        self.report(severity, kind);
    }

    fn has_valid_size(&mut self, bytes: &[u8]) -> bool {
        let valid = bytes.len() <= MAX_FILE_LEN && lines(bytes).nth(MAX_LINES).is_none();
        if !valid {
            self.report(Severity::High, FindingKind::TooLarge);
        }
        valid
    }

    fn unclear(&mut self) {
        self.report(Severity::Medium, FindingKind::CommandUnclear);
    }

    fn shell(&mut self, origin: Origin) {
        match origin {
            Origin::Console { ask_first } => {
                self.report_console(FindingKind::ConsoleShell { ask_first });
            }
            Origin::Network => self.report(Severity::High, FindingKind::NetworkShell),
        }
    }

    fn login(&mut self, origin: Origin, without_password: bool) {
        match (origin, without_password) {
            (Origin::Console { .. }, true) => self.report_console(FindingKind::AutoLogin),
            (Origin::Console { .. }, false) => {
                self.report(Severity::Info, FindingKind::ConsoleLogin);
            }
            (Origin::Network, true) => self.report(Severity::High, FindingKind::NetworkShell),
            (Origin::Network, false) => self.service(ClearTextService::Login),
        }
    }

    pub(crate) fn service(&mut self, service: ClearTextService) {
        if self.named != Some(service) {
            self.report(service.severity(), FindingKind::ClearText(service));
        }
    }

    fn script(&mut self, path: &[u8]) {
        if in_writable_place(path) {
            self.report(Severity::High, FindingKind::WritablePlace);
        }
        self.report(Severity::Info, FindingKind::Script);
    }

    /// Checks a file from which a shell reads commands.
    fn check_script(&mut self, path: &[u8], origin: Origin) {
        if is_device(path) {
            self.shell(origin);
        } else if is_dynamic(path) {
            // The name can be empty or a terminal.
            self.unclear();
        } else {
            self.script(path);
        }
    }

    /// Reports a program that is harmless at the console, if a port leads to it or
    /// if it works with files that are not those of the image.
    fn quiet(&mut self, origin: Origin) {
        if self.other_root || matches!(origin, Origin::Network) {
            self.report(Severity::Info, FindingKind::ProgramNotJudged);
        }
    }

    /// Checks the text of a shell command. `depth` is the number of levels that
    /// may still follow, this one included.
    pub(crate) fn check_text(&mut self, text: &mut [u8], origin: Origin, depth: u8) {
        if depth == 0 {
            self.unclear();
            return;
        }
        // A pipe or file can connect the network with any command of the text.
        let origin = if uses_network(text) {
            Origin::Network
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
                let mut words = split_words(command, Grammar::Shell);
                self.check_command(command, &mut words, 0, origin, depth);
                self.other_root = other_root;
            }
            start = piece.next;
        }
    }

    /// Checks the command whose program is the word `first`.
    pub(crate) fn check_command(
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
                self.report(Severity::High, FindingKind::WritablePlace);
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
                            return self.check_shell(text, words, index, origin, depth);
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
                Program::Getty => return self.check_getty(text, words, arguments, origin),
                Program::Login => return self.check_login(text, words, arguments, origin),
                Program::Sulogin => {
                    return self.check_sulogin(text, words, arguments, origin);
                }
                Program::Service(service) => {
                    self.service(service);
                    if service == ClearTextService::Telnet {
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

    /// Checks the shell that an option names, as in `su -s /bin/ash`. Returns
    /// whether it is one.
    fn check_named_shell(&mut self, path: &[u8]) -> bool {
        if in_writable_place(path) {
            self.report(Severity::High, FindingKind::WritablePlace);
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
                self.report(Severity::High, FindingKind::WritablePlace);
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
            self.report(Severity::High, FindingKind::WritablePlace);
        }
        let mut parts = path.split(|&byte| byte == b' ' || byte == b'\t');
        let program = Program::of(basename(parts.next().unwrap_or_default()));
        match program {
            Program::Shell => {
                self.shell(origin);
                false
            }
            Program::Login if has_force(path) => {
                self.login(origin, true);
                false
            }
            Program::Login | Program::Sulogin if parts.next().is_none() => true,
            _ => {
                let severity = match (origin, self.purpose) {
                    (Origin::Console { .. }, ImagePurpose::Development) => Severity::Info,
                    _ => Severity::Medium,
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
        let mut force = false;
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
