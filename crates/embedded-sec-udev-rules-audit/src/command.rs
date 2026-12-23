//! Commands in `RUN`, `PROGRAM` and `IMPORT{program}`.
//!
//! The names of programs and the writable places agree with
//! `embedded-sec-systemd-unit-audit`, see `docs/design.md`.

use crate::device::Scope;
use crate::finding::{FindingKind, Report, Severity, TextSource};
use crate::lines::is_blank;
use crate::rule::parse_mode;
use crate::secret;
use crate::value::{has_signs, Meaning, Substitutions};

/// How many words of a command are evaluated.
const MAX_WORDS: usize = 32;

#[derive(Clone, Copy)]
enum Program {
    Shell,
    /// `.` of a shell, which runs a file.
    Source,
    /// Interpreter of another language.
    Interpreter,
    /// Gives no access by itself.
    Quiet,
    DebugServer,
    ClearText(Severity),
    NetworkTool,
    Mount,
    /// Asks a service to mount.
    MountService,
    KernelModule,
    SystemControl,
    ChangeMode,
    ChangeOwner,
    /// Starts what its arguments say.
    Wrapper(&'static Wrapper),
    /// The same, but its arguments are not read here.
    Launcher,
    Other,
}

struct Wrapper {
    name: &'static [u8],
    /// Options with a value in the next word.
    with_value: &'static [&'static [u8]],
    /// Words between the options and the program.
    operands: usize,
}

const fn wrapper(
    name: &'static [u8],
    with_value: &'static [&'static [u8]],
    operands: usize,
) -> Wrapper {
    Wrapper {
        name,
        with_value,
        operands,
    }
}

static WRAPPERS: [Wrapper; 10] = [
    wrapper(b"busybox", &[], 0),
    wrapper(b"command", &[], 0),
    wrapper(b"env", &[b"-u", b"-C"], 0),
    wrapper(b"exec", &[b"-a"], 0),
    wrapper(b"ionice", &[b"-c", b"-n"], 0),
    wrapper(b"nice", &[b"-n"], 0),
    wrapper(b"nohup", &[], 0),
    wrapper(b"setsid", &[], 0),
    wrapper(b"time", &[], 0),
    wrapper(b"timeout", &[b"-s", b"-k"], 1),
];

const LAUNCHERS: [&[u8]; 26] = [
    b"at",
    b"batch",
    b"cgexec",
    b"chroot",
    b"chrt",
    b"doas",
    b"eval",
    b"flock",
    b"nsenter",
    b"run0",
    b"runuser",
    b"screen",
    b"script",
    b"setpriv",
    b"start-stop-daemon",
    b"stdbuf",
    b"strace",
    b"su",
    b"sudo",
    b"systemd-cat",
    b"systemd-run",
    b"taskset",
    b"tmux",
    b"unshare",
    b"watch",
    b"xargs",
];

/// How a shell or an interpreter gets its script.
struct ScriptOptions {
    /// Letters of the options with the text of a script in the next word.
    text: &'static [u8],
    /// Letters of the options with another value in the next word.
    with_value: &'static [u8],
    long_text: &'static [&'static [u8]],
    long_with_value: &'static [&'static [u8]],
    /// The text can also follow in the same word, as in `-e'text'`.
    can_be_attached: bool,
}

const fn letters(text: &'static [u8], with_value: &'static [u8]) -> ScriptOptions {
    ScriptOptions {
        text,
        with_value,
        long_text: &[],
        long_with_value: &[],
        can_be_attached: true,
    }
}

static OF_SHELL: ScriptOptions = ScriptOptions {
    long_with_value: &[b"--rcfile", b"--init-file"],
    can_be_attached: false,
    ..letters(b"c", b"oO")
};

/// By the beginning of the name.
static OF_INTERPRETERS: [(&[u8], ScriptOptions); 5] = [
    (b"perl", letters(b"eE", b"IMm")),
    (b"ruby", letters(b"e", b"CEIr")),
    (b"lua", letters(b"e", b"l")),
    (b"php", letters(b"BERr", b"cdtz")),
    (
        b"node",
        ScriptOptions {
            long_text: &[b"--eval", b"--print"],
            long_with_value: &[b"--require", b"--import"],
            ..letters(b"ep", b"r")
        },
    ),
];

/// Python, and others that have at most `-c`.
static OF_OTHERS: ScriptOptions = letters(b"c", b"WX");

impl ScriptOptions {
    fn of_interpreter(name: &[u8]) -> &'static Self {
        OF_INTERPRETERS
            .iter()
            .find(|(known, _)| name.starts_with(known))
            .map_or(&OF_OTHERS, |(_, options)| options)
    }
}

/// What a shell or an interpreter runs.
#[derive(Clone, Copy)]
enum Script<'t> {
    Text(&'t [u8]),
    File,
    /// Neither. It reads its input, or an option has no text.
    Missing,
}

const SHELLS: [&[u8]; 24] = [
    b"sh",
    b"ash",
    b"bash",
    b"dash",
    b"hush",
    b"lash",
    b"msh",
    b"sash",
    b"ksh",
    b"ksh93",
    b"mksh",
    b"lksh",
    b"oksh",
    b"pdksh",
    b"yash",
    b"zsh",
    b"csh",
    b"tcsh",
    b"fish",
    b"rbash",
    b"rksh",
    b"static-sh",
    b"bash-static",
    b"toysh",
];

/// Words of the shell language in front of a command.
const KEYWORDS: [&[u8]; 9] = [
    b"if", b"then", b"elif", b"else", b"while", b"until", b"do", b"!", b"{",
];

const DEBUG_SERVERS: [&[u8]; 8] = [
    b"gdbserver",
    b"lldb-server",
    b"adbd",
    b"tcf-agent",
    b"frida-server",
    b"openocd",
    b"iperf",
    b"iperf3",
];

const NETWORK_TOOLS: [&[u8]; 6] = [
    b"nc",
    b"ncat",
    b"netcat",
    b"nc.traditional",
    b"nc.openbsd",
    b"socat",
];

const INTERPRETERS: [&[u8]; 10] = [
    b"python",
    b"micropython",
    b"perl",
    b"lua",
    b"php",
    b"node",
    b"ruby",
    b"tclsh",
    b"expect",
    b"wish",
];

/// Parts of names. A more specific name comes first.
const SERVICES: [(&[u8], Severity); 7] = [
    (b"telnetd", Severity::High),
    (b"tftpd", Severity::Medium),
    (b"ftpd", Severity::Medium),
    (b"rshd", Severity::High),
    (b"rlogind", Severity::High),
    (b"rexecd", Severity::High),
    (b"fingerd", Severity::Low),
];

/// Programs that udev brings with it, or runs itself, in its own directory.
const HELPERS: [&[u8]; 21] = [
    b"ata_id",
    b"blkid",
    b"btrfs",
    b"cdrom_id",
    b"dissect_image",
    b"dmi_memory_id",
    b"fido_id",
    b"hwdb",
    b"input_id",
    b"iocost",
    b"keyboard",
    b"kmod",
    b"mtd_probe",
    b"net_driver",
    b"net_id",
    b"net_setup_link",
    b"path_id",
    b"scsi_id",
    b"uaccess",
    b"usb_id",
    b"v4l_id",
];

/// Programs and shell commands without a finding.
const QUIET: [&[u8]; 42] = [
    b":",
    b"[",
    b"basename",
    b"case",
    b"cat",
    b"cd",
    b"cp",
    b"cut",
    b"date",
    b"dirname",
    b"done",
    b"echo",
    b"esac",
    b"exit",
    b"export",
    b"false",
    b"fi",
    b"for",
    b"grep",
    b"head",
    b"ln",
    b"logger",
    b"ls",
    b"mkdir",
    b"mkfifo",
    b"mv",
    b"printf",
    b"readlink",
    b"rm",
    b"rmdir",
    b"sed",
    b"set",
    b"sleep",
    b"sync",
    b"tail",
    b"test",
    b"touch",
    b"tr",
    b"true",
    b"umount",
    b"wait",
    b"}",
];

impl Program {
    /// Finds the program for a name without a path.
    fn of(name: &[u8]) -> Self {
        let is = |list: &[&[u8]]| list.contains(&name);
        if is(&SHELLS) {
            return Self::Shell;
        }
        match name {
            b"." | b"source" => return Self::Source,
            b"mount" | b"mount.ntfs" | b"ntfs-3g" | b"systemd-mount" => return Self::Mount,
            b"udisksctl" | b"udisks" | b"udevil" | b"pmount" | b"devmon" | b"udiskie-mount" => {
                return Self::MountService
            }
            b"modprobe" | b"insmod" | b"kmod" => return Self::KernelModule,
            b"systemctl" => return Self::SystemControl,
            b"chmod" => return Self::ChangeMode,
            b"chown" | b"chgrp" | b"setfacl" => return Self::ChangeOwner,
            _ => {}
        }
        if is(&HELPERS) || is(&QUIET) {
            return Self::Quiet;
        }
        if is(&DEBUG_SERVERS) {
            return Self::DebugServer;
        }
        if is(&NETWORK_TOOLS) {
            return Self::NetworkTool;
        }
        if is(&LAUNCHERS) {
            return Self::Launcher;
        }
        if name.starts_with(b"busybox") {
            return WRAPPERS.first().map_or(Self::Other, Self::Wrapper);
        }
        if let Some(wrapper) = WRAPPERS.iter().find(|wrapper| wrapper.name == name) {
            return Self::Wrapper(wrapper);
        }
        if let Some(severity) = clear_text_service(name) {
            return Self::ClearText(severity);
        }
        // With a version, such as `python3.11`.
        let end = name
            .iter()
            .position(|byte| byte.is_ascii_digit())
            .unwrap_or(name.len());
        if INTERPRETERS.iter().any(|known| name.get(..end) == Some(*known)) {
            return Self::Interpreter;
        }
        Self::Other
    }
}

fn clear_text_service(name: &[u8]) -> Option<Severity> {
    SERVICES
        .iter()
        .find(|(part, _)| contains(name, part))
        .map(|(_, severity)| *severity)
}

fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len())
        .any(|window| window.eq_ignore_ascii_case(part))
}

/// The words of a command. Quotes at the start and end of a word are removed.
struct Words<'a> {
    list: [&'a [u8]; MAX_WORDS],
    len: usize,
    /// There are more words.
    is_cut: bool,
    /// A closing quote is missing.
    is_open: bool,
}

impl<'a> Words<'a> {
    fn of(text: &'a [u8]) -> Self {
        let mut words = Self {
            list: [b""; MAX_WORDS],
            len: 0,
            is_cut: false,
            is_open: false,
        };
        let mut rest = text;
        loop {
            while let [first, tail @ ..] = rest {
                if !is_separator(*first) {
                    break;
                }
                rest = tail;
            }
            if rest.is_empty() {
                return words;
            }
            let (word, tail) = words.next(rest);
            match words.list.get_mut(words.len) {
                Some(place) => {
                    *place = word;
                    words.len = words.len.saturating_add(1);
                }
                None => {
                    words.is_cut = true;
                    return words;
                }
            }
            rest = tail;
        }
    }

    /// Divides the text behind its first word.
    fn next(&mut self, text: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        if let [quote @ (b'\'' | b'"'), tail @ ..] = text {
            if let Some(end) = tail.iter().position(|byte| byte == quote) {
                let word = tail.get(..end).unwrap_or_default();
                let behind = tail.get(end.saturating_add(1)..).unwrap_or_default();
                if behind.first().map_or(true, |byte| is_separator(*byte)) {
                    return (word, behind);
                }
            }
        }
        let mut quote: Option<u8> = None;
        let end = text.iter().position(|byte| {
            match quote {
                Some(open) => {
                    if *byte == open {
                        quote = None;
                    }
                }
                None if matches!(byte, b'\'' | b'"') => quote = Some(*byte),
                None => return is_separator(*byte),
            }
            false
        });
        if quote.is_some() {
            self.is_open = true;
        }
        text.split_at_checked(end.unwrap_or(text.len()))
            .unwrap_or_default()
    }

    fn get(&self, index: usize) -> Option<&'a [u8]> {
        if index < self.len {
            self.list.get(index).copied()
        } else {
            None
        }
    }

    /// The words from this one on.
    fn from(&self, index: usize) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.list.iter().copied().take(self.len).skip(index)
    }
}

const fn is_separator(byte: u8) -> bool {
    is_blank(byte) || matches!(byte, b'\n' | b'\r')
}

/// Judges the command of a program that udev starts. `scope` is for `chmod` on the
/// device file.
pub(crate) fn judge(text: &[u8], scope: Scope, report: &mut Report<'_>) {
    if secret::in_command(text) {
        report.add(Severity::Medium, FindingKind::Secret);
    }
    report_invalid(text, report);
    let Some(script) = judge_simple(text, false, scope, report) else {
        return;
    };
    for source in sources(script) {
        report.add(in_shell(source), FindingKind::TextInShell(source));
    }
    for part in script.split(|byte| b";&|()`\n".contains(byte)) {
        let _ = judge_simple(part, true, scope, report);
    }
}

/// Judges what a program inside of udev does.
pub(crate) fn judge_builtin(text: &[u8], report: &mut Report<'_>) {
    report_invalid(text, report);
    let words = Words::of(text);
    if words.get(0).is_some_and(|name| name == b"kmod") {
        report.add(Severity::Info, FindingKind::KernelModule);
        judge_arguments(words.from(1), report);
    }
}

/// A substitution that udev does not know ends the value.
pub(crate) fn report_invalid(text: &[u8], report: &mut Report<'_>) {
    if Substitutions::new(text).any(|part| part.meaning == Meaning::Invalid) {
        report.add(Severity::Medium, FindingKind::ValueUnclear);
    }
}

/// Who chooses the inserted texts.
fn sources(text: &[u8]) -> impl Iterator<Item = TextSource> + '_ {
    Substitutions::new(text).filter_map(|part| match part.meaning {
        Meaning::Text(source) => Some(source),
        _ => None,
    })
}

const fn in_shell(source: TextSource) -> Severity {
    match source {
        TextSource::Device => Severity::High,
        TextSource::Unknown => Severity::Medium,
        TextSource::Cleaned => Severity::Low,
    }
}

/// Judges one program with its arguments. Returns the text that a shell gets behind
/// `-c`. In a shell it only says that there is another one.
fn judge_simple<'t>(
    text: &'t [u8],
    is_in_shell: bool,
    scope: Scope,
    report: &mut Report<'_>,
) -> Option<&'t [u8]> {
    let words = Words::of(text);
    if words.is_cut || (words.is_open && !is_in_shell) {
        report.add(Severity::Medium, FindingKind::ValueUnclear);
    }
    let mut at = 0usize;
    if is_in_shell {
        while let Some(word) = words.get(at) {
            let length = if KEYWORDS.contains(&word) || is_assignment(word) {
                1
            } else if at == 0 && word.iter().all(u8::is_ascii_digit) {
                // The text was divided within `2>&1`.
                1
            } else {
                match redirection(word) {
                    0 => break,
                    length => length,
                }
            };
            at = at.saturating_add(length);
        }
    }
    let mut is_searched = is_in_shell;
    let (program, path) = loop {
        let path = words.get(at)?;
        at = at.saturating_add(1);
        // `/bin/s'h'`: how the quotes are removed depends on the release.
        let has_quotes = path.iter().any(|byte| matches!(byte, b'\'' | b'"'));
        if has_quotes && !is_in_shell {
            report.add(Severity::Medium, FindingKind::ProgramUnclear);
        }
        if !judge_program_word(path, is_searched, report) || (has_quotes && !is_in_shell) {
            // The name is not known.
            if !is_in_shell {
                judge_arguments(words.from(at), report);
            }
            return None;
        }
        let program = Program::of(basename(path));
        let Program::Wrapper(wrapper) = program else {
            break (program, path);
        };
        is_searched = true;
        at = behind_wrapper(wrapper, &words, at);
    };
    let mut script = None;
    match program {
        Program::Shell => {
            report.add(Severity::Info, FindingKind::StartsShell);
            let (found, next) = judge_script(&words, at, &OF_SHELL, report);
            match found {
                Script::File => {}
                // Also a shell that reads commands from another program.
                Script::Text(_) | Script::Missing if is_in_shell => {
                    report.add(Severity::Medium, FindingKind::ProgramUnclear);
                }
                Script::Text(text) => script = Some(text),
                Script::Missing => {}
            }
            at = next;
        }
        Program::Source => {
            let (_, next) = judge_script(&words, at, &OF_SHELL, report);
            at = next;
        }
        Program::Interpreter => {
            report.add(Severity::Info, FindingKind::ProgramNotJudged);
            let options = ScriptOptions::of_interpreter(basename(path));
            let (found, next) = judge_script(&words, at, options, report);
            if let Script::Text(text) = found {
                for source in sources(text) {
                    report.add(in_shell(source), FindingKind::TextInShell(source));
                }
            }
            at = next;
        }
        Program::Quiet | Program::Wrapper(_) => {}
        Program::DebugServer => report.add(Severity::High, FindingKind::DebugServer),
        Program::ClearText(severity) => report.add(severity, FindingKind::ClearTextService),
        Program::NetworkTool => report.add(Severity::Medium, FindingKind::NetworkTool),
        Program::Mount => judge_mount(&words, at, report),
        Program::MountService => report.add(Severity::Low, FindingKind::AutomaticMount),
        Program::KernelModule => {
            report.add(Severity::Info, FindingKind::KernelModule);
            for word in words.from(at).filter(|word| word.contains(&b'/')) {
                judge_place(word, report);
            }
        }
        Program::SystemControl => {
            const STARTING: [&[u8]; 6] = [
                b"start",
                b"restart",
                b"reload-or-restart",
                b"isolate",
                b"enable",
                b"reenable",
            ];
            if words.from(at).any(|word| STARTING.contains(&word)) {
                words.from(at).for_each(|word| judge_unit(word, report));
            }
        }
        Program::ChangeMode => judge_chmod(&words, at, scope, report),
        Program::ChangeOwner => report.add(Severity::Info, FindingKind::PermissionsByProgram),
        Program::Launcher => report.add(Severity::Medium, FindingKind::ProgramUnclear),
        Program::Other
            if basename(path) == b"ip" && words.from(at).any(|word| word == b"exec") =>
        {
            report.add(Severity::Medium, FindingKind::ProgramUnclear);
        }
        Program::Other if is_script(path) => {
            report.add(Severity::Info, FindingKind::StartsScript);
        }
        Program::Other => report.add(Severity::Info, FindingKind::ProgramNotJudged),
    }
    // In a shell, texts were reported for the whole command.
    if !is_in_shell {
        judge_arguments(words.from(at), report);
    }
    script
}

/// Reports inserted text in the name of a program or script. Returns whether there is any.
fn judge_program_texts(path: &[u8], report: &mut Report<'_>) -> bool {
    let mut is_text = false;
    for source in sources(path) {
        is_text = true;
        let severity = match source {
            TextSource::Device => Severity::High,
            TextSource::Unknown | TextSource::Cleaned => Severity::Medium,
        };
        report.add(severity, FindingKind::TextInProgram(source));
    }
    is_text
}

/// How many words a redirection such as `2>/dev/null` or `< file` has. 0 if the word is
/// none.
fn redirection(word: &[u8]) -> usize {
    let is_sign = |byte: &u8| matches!(byte, b'<' | b'>');
    let signs = word
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .and_then(|start| word.get(start..))
        .unwrap_or_default();
    if !signs.first().is_some_and(is_sign) {
        0
    } else if signs.iter().all(is_sign) {
        2
    } else {
        1
    }
}

/// Judges the word that names the program. Returns whether the name is known.
fn judge_program_word(path: &[u8], is_searched: bool, report: &mut Report<'_>) -> bool {
    judge_place(path, report);
    if has_signs(path) {
        if !judge_program_texts(path, report) {
            report.add(Severity::Medium, FindingKind::ProgramUnclear);
        }
        return false;
    }
    let is_relative = if path.contains(&b'/') {
        !path.starts_with(b"/")
    } else {
        !is_searched && !HELPERS.contains(&path)
    };
    if is_relative {
        report.add(Severity::Low, FindingKind::ProgramRelative);
    }
    true
}

fn behind_wrapper(wrapper: &Wrapper, words: &Words<'_>, mut at: usize) -> usize {
    let mut operands = wrapper.operands;
    while let Some(word) = words.get(at) {
        let mut length = 1usize;
        if wrapper.with_value.contains(&word) {
            length = 2;
        } else if word.starts_with(b"-") || (wrapper.name == b"env" && is_assignment(word)) {
            // An option, or a variable.
        } else if operands > 0 {
            operands = operands.saturating_sub(1);
        } else {
            break;
        }
        at = at.saturating_add(length);
    }
    at
}

/// Finds the script of a shell or interpreter. Also returns where the arguments of the
/// script begin.
fn judge_script<'t>(
    words: &Words<'t>,
    mut at: usize,
    options: &ScriptOptions,
    report: &mut Report<'_>,
) -> (Script<'t>, usize) {
    let mut is_text = false;
    while let Some(word) = words.get(at) {
        at = at.saturating_add(1);
        let is_minus = word.starts_with(b"-");
        if word.len() < 2 || !(is_minus || word.starts_with(b"+")) {
            if is_text {
                return (Script::Text(word), at);
            }
            if word == b"-" {
                continue;
            }
            judge_place(word, report);
            judge_program_texts(word, report);
            report.add(Severity::Info, FindingKind::StartsScript);
            return (Script::File, at);
        }
        if word.starts_with(b"--") {
            is_text |= options.long_text.contains(&word);
            if options.long_with_value.contains(&word) {
                // A file that runs in front of the script.
                judge_place(words.get(at).unwrap_or_default(), report);
                at = at.saturating_add(1);
            }
            continue;
        }
        let mut rest = word.get(1..).unwrap_or_default();
        while let [letter, tail @ ..] = rest {
            if is_minus && options.text.contains(letter) {
                if options.can_be_attached && !tail.is_empty() {
                    return (Script::Text(tail), at);
                }
                is_text = true;
            } else if options.with_value.contains(letter) {
                if tail.is_empty() {
                    at = at.saturating_add(1);
                }
                if options.can_be_attached {
                    // The rest of the word is the value.
                    break;
                }
            }
            rest = tail;
        }
    }
    if is_text {
        report.add(Severity::Medium, FindingKind::ValueUnclear);
    }
    (Script::Missing, at)
}

/// Looks for device text in arguments.
pub(crate) fn judge_arguments<'t>(
    words: impl Iterator<Item = &'t [u8]>,
    report: &mut Report<'_>,
) {
    for word in words {
        for part in Substitutions::new(word) {
            let Meaning::Text(source) = part.meaning else {
                continue;
            };
            let is_path = word
                .get(..part.place.start)
                .is_some_and(|front| front.contains(&b'/'));
            judge_text(source, is_path, report);
        }
    }
}

/// Reports text in a path or an argument.
pub(crate) fn judge_text(source: TextSource, is_path: bool, report: &mut Report<'_>) {
    let is_device = source == TextSource::Device;
    let (severity, kind) = match (is_path, is_device) {
        (true, true) => (Severity::Medium, FindingKind::TextInPath(source)),
        (true, false) => (Severity::Low, FindingKind::TextInPath(source)),
        (false, true) => (Severity::Low, FindingKind::TextInArgument(source)),
        (false, false) => (Severity::Info, FindingKind::TextInArgument(source)),
    };
    report.add(severity, kind);
}

fn judge_mount(words: &Words<'_>, at: usize, report: &mut Report<'_>) {
    let has = |option: &[u8]| words.from(at).any(|word| contains(word, option));
    // With `-a` the options are in `/etc/fstab`.
    let is_restricted = has(b"nosuid") && has(b"nodev") || words.from(at).any(|word| word == b"-a");
    let severity = if is_restricted {
        Severity::Low
    } else {
        Severity::Medium
    };
    report.add(severity, FindingKind::Mounts);
}

/// Judges the names of units that are started.
pub(crate) fn judge_unit(name: &[u8], report: &mut Report<'_>) {
    const CLEAR_TEXT: [&[u8]; 4] = [b"telnet", b"rsh.", b"rlogin", b"rexec"];
    if contains(name, b"debug-shell") {
        report.add(Severity::High, FindingKind::DebugServer);
    } else if CLEAR_TEXT.iter().any(|part| contains(name, part)) {
        report.add(Severity::High, FindingKind::ClearTextService);
    }
    report.add(Severity::Info, FindingKind::StartsUnit);
}

fn judge_chmod(words: &Words<'_>, at: usize, scope: Scope, report: &mut Report<'_>) {
    let mut arguments = words.from(at).filter(|word| {
        // `-rwx` takes rights away and is no option, but opens nothing either.
        !word.starts_with(b"-")
    });
    let Some(mode) = arguments.next() else {
        report.add(Severity::Info, FindingKind::PermissionsByProgram);
        return;
    };
    let is_odd = match parse_mode(mode) {
        Some(mode) => mode & 0o7000 != 0,
        None => mode.split(|byte| *byte == b',').any(gives_special_rights),
    };
    if is_odd {
        report.add(Severity::Low, FindingKind::ModeOdd);
    }
    let Some(access) = access_of_others(mode) else {
        report.add(Severity::Medium, FindingKind::ValueUnclear);
        return;
    };
    let mut is_open = false;
    for path in arguments {
        let scope = scope_of_path(path, scope);
        if let Some(severity) = scope.kind().severity(access, scope.is_specific()) {
            is_open = true;
            report.add(severity, open_to_all(access, scope));
        }
    }
    if !is_open {
        report.add(Severity::Info, FindingKind::PermissionsByProgram);
    }
}

/// The finding for a device that everybody may write, or only read.
pub(crate) fn open_to_all(access: u16, scope: Scope) -> FindingKind {
    if access & 2 != 0 {
        FindingKind::WritableByAll(scope.kind())
    } else {
        FindingKind::ReadableByAll(scope.kind())
    }
}

/// What a path is about. `scope` holds if the path depends on the device.
fn scope_of_path(path: &[u8], scope: Scope) -> Scope {
    if has_signs(path) {
        return scope;
    }
    let ([first, ..], depth) = resolve(path);
    if first != b"dev" || depth == 0 {
        return Scope::of_directories(path);
    }
    if depth == 1 {
        return Scope::EVERYTHING;
    }
    // The path can have double slashes in front.
    let start = path.windows(5).position(|part| part == b"/dev/");
    Scope::of_name(start.and_then(|start| path.get(start..)).unwrap_or(path))
}

/// Whether a part of a symbolic mode, such as `u+s`, sets setuid, setgid or sticky.
fn gives_special_rights(clause: &[u8]) -> bool {
    clause
        .iter()
        .position(|byte| matches!(byte, b'+' | b'='))
        .and_then(|sign| clause.get(sign..))
        .is_some_and(|rights| rights.iter().any(|byte| matches!(byte, b's' | b't')))
}

/// What a mode of `chmod` gives to others: 2 for writing and 4 for reading. `None` if
/// this is not clear.
fn access_of_others(mode: &[u8]) -> Option<u16> {
    if let Some(mode) = parse_mode(mode) {
        return Some(mode & 6);
    }
    let mut access = 0u16;
    for clause in mode.split(|byte| *byte == b',') {
        let end = clause
            .iter()
            .position(|byte| matches!(byte, b'+' | b'-' | b'='))?;
        let who = clause.get(..end)?;
        if !who.iter().all(|byte| b"ugoa".contains(byte)) {
            return None;
        }
        let [sign, rights @ ..] = clause.get(end..)? else {
            return None;
        };
        let is_for_others = who.is_empty() || who.iter().any(|byte| b"oa".contains(byte));
        for right in rights {
            let bits = match right {
                b'r' => 4,
                b'w' => 2,
                b'x' | b'X' | b's' | b't' => 0,
                _ => return None,
            };
            if is_for_others && *sign != b'-' {
                access |= bits;
            }
        }
    }
    Some(access)
}

/// Whether the word is `NAME=value`.
fn is_assignment(word: &[u8]) -> bool {
    let Some(length) = word.iter().position(|&byte| byte == b'=') else {
        return false;
    };
    match word.get(..length) {
        Some([first, rest @ ..]) => {
            (first.is_ascii_alphabetic() || *first == b'_')
                && rest
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        }
        _ => false,
    }
}

/// The part behind the last slash.
fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|&byte| byte == b'/').next().unwrap_or_default()
}

/// Whether name or place say that the file is a script.
fn is_script(path: &[u8]) -> bool {
    let ([first, ..], depth) = resolve(path);
    path.ends_with(b".sh") || path.ends_with(b".py") || (depth > 1 && first == b"etc")
}

/// Reports files that others than root can change.
pub(crate) fn judge_place(path: &[u8], report: &mut Report<'_>) {
    if is_writable(path) {
        report.add(Severity::High, FindingKind::WritablePlace);
    } else if is_of_user(path) {
        report.add(Severity::Medium, FindingKind::UserPlace);
    }
}

/// The first three directories or names of a path without `.`, `..` and double
/// slashes, and the number of all. A path without a slash at the start counts from
/// the directory of udev.
fn resolve(path: &[u8]) -> ([&[u8]; 3], usize) {
    let base: &[u8] = if path.starts_with(b"/") {
        b""
    } else {
        b"usr/lib/udev"
    };
    let is_slash = |byte: &u8| *byte == b'/';
    let mut parts: [&[u8]; 3] = [b"", b"", b""];
    let mut depth = 0usize;
    for part in base.split(is_slash).chain(path.split(is_slash)) {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            depth = depth.saturating_sub(1);
            continue;
        }
        if let Some(slot) = parts.get_mut(depth) {
            *slot = part;
        }
        depth = depth.saturating_add(1);
    }
    (parts, depth)
}

/// Whether the path is below a directory in which usually every user can write.
fn is_writable(path: &[u8]) -> bool {
    /// Directories below `/run`. In `/run/user` each user has one of their own.
    const BELOW_RUN: [&[u8]; 3] = [b"shm", b"lock", b"user"];
    let ([first, second, third], depth) = resolve(path);
    let is = |directory: &[u8], names: &[&[u8]]| first == directory && names.contains(&second);
    let directory = if first == b"tmp" {
        1usize
    } else if is(b"var", &[b"tmp", b"lock"])
        || is(b"usr", &[b"tmp"])
        || is(b"dev", &[b"shm", b"mqueue"])
        || is(b"run", &BELOW_RUN)
    {
        2
    } else if is(b"var", &[b"run"]) && BELOW_RUN.contains(&third) {
        3
    } else {
        return false;
    };
    depth > directory
}

/// Whether the path is in a home directory or where media are mounted.
fn is_of_user(path: &[u8]) -> bool {
    let ([first, second, _], depth) = resolve(path);
    let is_known = [&b"home"[..], b"media", b"mnt"].contains(&first)
        || (first == b"run" && second == b"media");
    is_known && depth > 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn words_of_commands() {
        let split = |text: &'static str| {
            let words = Words::of(text.as_bytes());
            let list: Vec<&str> = words
                .from(0)
                .map(|word| core::str::from_utf8(word).unwrap())
                .collect();
            (list, words.is_open)
        };
        assert_eq!(split(" a  b\tc "), (["a", "b", "c"].to_vec(), false));
        assert_eq!(split("sh -c 'a  b' x"), (["sh", "-c", "a  b", "x"].to_vec(), false));
        assert_eq!(split("a=\"b c\" d"), (["a=\"b c\"", "d"].to_vec(), false));
        assert_eq!(split("'a'b"), (["'a'b"].to_vec(), false));
        assert_eq!(split("a 'b c"), (["a", "'b c"].to_vec(), true));
        assert_eq!(split(""), (Vec::new(), false));
        let long = "a ".repeat(MAX_WORDS + 1);
        let words = Words::of(long.as_bytes());
        assert!(words.is_cut && words.len == MAX_WORDS && words.get(MAX_WORDS).is_none());
    }

    #[test]
    fn names_of_programs() {
        assert!(matches!(Program::of(b"ash"), Program::Shell));
        assert!(matches!(Program::of(b"busybox.nosuid"), Program::Wrapper(_)));
        assert!(matches!(Program::of(b"python3.11"), Program::Interpreter));
        assert!(matches!(Program::of(b"pythonic"), Program::Other));
        assert!(matches!(Program::of(b"sshd"), Program::Other));
        assert!(matches!(Program::of(b""), Program::Other));
        for (name, expected) in [
            ("in.telnetd", Severity::High),
            ("in.tftpd", Severity::Medium),
            ("vsftpd", Severity::Medium),
            ("in.fingerd", Severity::Low),
        ] {
            let program = Program::of(name.as_bytes());
            assert!(matches!(program, Program::ClearText(found) if found == expected));
        }
    }

    #[test]
    fn places() {
        for path in [
            "/tmp/x",
            "//tmp/./x",
            "/etc/../tmp/x",
            "../../../tmp/x",
            "/var/tmp/x",
            "/dev/shm/a/b",
            "/run/user/1000/x",
            "/var/run/lock/x",
        ] {
            assert!(is_writable(path.as_bytes()), "{path}");
        }
        for path in [
            "/tmp",
            "tmp/x",
            "x",
            "/usr/bin/x",
            "/var/x",
            "/tmp/../bin/x",
            "/opt/tmp/x",
            "/run/x",
        ] {
            assert!(!is_writable(path.as_bytes()), "{path}");
        }
        for path in ["/home/a/x", "/media/x", "/run/media/a/x"] {
            assert!(is_of_user(path.as_bytes()), "{path}");
        }
        for path in ["/home", "/root/x", "home/x", "/run/x"] {
            assert!(!is_of_user(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn redirections() {
        for (word, length) in [
            (">x", 1),
            ("2>/dev/null", 1),
            ("<", 2),
            (">>", 2),
            ("2>", 2),
            ("x>y", 0),
            ("12", 0),
            ("", 0),
        ] {
            assert_eq!(redirection(word.as_bytes()), length, "{word}");
        }
    }

    #[test]
    fn modes_of_chmod() {
        for (mode, is_special) in [("u+s", true), ("=rwt", true), ("u-s", false), ("a+rw", false)] {
            assert_eq!(gives_special_rights(mode.as_bytes()), is_special, "{mode}");
        }
        for (mode, access) in [
            ("666", Some(6)),
            ("0660", Some(0)),
            ("a+rw", Some(6)),
            ("+w", Some(2)),
            ("o=r", Some(4)),
            ("ug+rw,o-w", Some(0)),
            ("g+w,o+w", Some(2)),
            ("a+X", Some(0)),
            ("o=u", None),
            ("rw", None),
            ("999", None),
            ("", None),
        ] {
            assert_eq!(access_of_others(mode.as_bytes()), access, "{mode}");
        }
    }
}
