//! Programs by name, and the options of those that start others.
//!
//! The tables hold names and letters from manual pages. Lists are in alphabetical
//! order.

/// What a program means for this audit.
#[derive(Clone, Copy)]
pub(crate) enum Program {
    /// A word of the shell language in front of a command.
    Keyword,
    /// A command of the shell without a finding, or a part of a loop.
    Builtin,
    /// `export` and similar, with assignments as arguments.
    Assigns,
    Trap,
    Cd,
    /// Runs the text of its arguments.
    Eval,
    /// `.` and `source`
    Source,
    Shell,
    Interpreter(&'static Interpreter),
    /// Starts what its arguments say.
    Wrapper(&'static Wrapper),
    Su,
    BusyBox,
    Find,
    RunParts,
    /// Its files can name commands.
    Runner,
    Tee,
    Chmod,
    Download(&'static Downloader),
    /// Starts programs, but its arguments are not read here.
    Launcher,
    Network,
    /// Copies files to other places.
    Copy,
    /// Works with files and runs nothing.
    Tool,
    Other,
}

/// An interpreter with a file as script. The fields are letters of short options.
pub(crate) struct Interpreter {
    name: &'static [u8],
    /// Options with a value.
    pub(crate) values: &'static [u8],
    /// Options whose value is code.
    pub(crate) code: &'static [u8],
    /// Options whose value is a script file.
    pub(crate) file: &'static [u8],
    /// Options whose value is the name of a module.
    pub(crate) module: &'static [u8],
    /// The first other argument is a script file.
    pub(crate) takes_script: bool,
}

/// How a wrapper changes the account.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Keeps,
    /// `-u` names it, otherwise it stays.
    Option,
    /// `-u` names it, otherwise it is root.
    OptionOrRoot,
    /// The first argument names it.
    Operand,
}

/// A program that starts the program in its arguments.
pub(crate) struct Wrapper {
    pub(crate) name: &'static str,
    /// Short options without a value.
    pub(crate) flags: &'static [u8],
    /// Short options with a value.
    pub(crate) values: &'static [u8],
    pub(crate) long_flags: &'static [&'static str],
    pub(crate) long_values: &'static [&'static str],
    /// Short options with which no program is started.
    pub(crate) stops: &'static [u8],
    /// Arguments in front of the program.
    pub(crate) operands: usize,
    pub(crate) change: Change,
    /// `-c` behind the arguments is followed by a text with commands.
    pub(crate) text: bool,
    /// The shell does not search for it.
    pub(crate) builtin: bool,
}

const PLAIN: Wrapper = Wrapper {
    name: "",
    flags: b"",
    values: b"",
    long_flags: &[],
    long_values: &[],
    stops: b"",
    operands: 0,
    change: Change::Keeps,
    text: false,
    builtin: false,
};

static WRAPPERS: [Wrapper; 28] = [
    Wrapper {
        name: "builtin",
        builtin: true,
        ..PLAIN
    },
    Wrapper {
        name: "chpst",
        flags: b"vP012",
        values: b"Uben/lLmdopfcrt",
        change: Change::Option,
        ..PLAIN
    },
    Wrapper {
        name: "chronic",
        flags: b"ve",
        ..PLAIN
    },
    Wrapper {
        name: "chroot",
        long_flags: &["skip-chdir"],
        long_values: &["groups", "userspec"],
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "chrt",
        flags: b"Rabdfiorv",
        values: b"DPT",
        long_flags: &[
            "all-tasks", "batch", "deadline", "ext", "fifo", "idle", "other", "reset-on-fork", "rr", "verbose",
        ],
        long_values: &["sched-deadline", "sched-period", "sched-runtime"],
        stops: b"mp",
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "command",
        flags: b"p",
        stops: b"Vv",
        builtin: true,
        ..PLAIN
    },
    Wrapper {
        name: "cronic",
        ..PLAIN
    },
    Wrapper {
        name: "doas",
        flags: b"ns",
        stops: b"CL",
        change: Change::OptionOrRoot,
        ..PLAIN
    },
    Wrapper {
        name: "env",
        flags: b"0iv",
        values: b"u",
        long_flags: &["debug", "ignore-environment", "null"],
        long_values: &["unset"],
        ..PLAIN
    },
    Wrapper {
        name: "exec",
        flags: b"cl",
        values: b"a",
        builtin: true,
        ..PLAIN
    },
    Wrapper {
        name: "flock",
        flags: b"Fnosuxe",
        values: b"Ew",
        long_flags: &["close", "exclusive", "nb", "no-fork", "nonblock", "shared", "unlock", "verbose"],
        long_values: &["conflict-exit-code", "timeout", "wait"],
        operands: 1,
        text: true,
        ..PLAIN
    },
    Wrapper {
        name: "gosu",
        change: Change::Operand,
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "ionice",
        flags: b"t",
        values: b"cn",
        long_flags: &["ignore"],
        long_values: &["class", "classdata"],
        stops: b"Ppu",
        ..PLAIN
    },
    Wrapper {
        name: "nice",
        // Also in the old form `-10`.
        flags: b"0123456789",
        values: b"n",
        long_values: &["adjustment"],
        ..PLAIN
    },
    Wrapper {
        name: "nohup",
        ..PLAIN
    },
    Wrapper {
        name: "run-one",
        ..PLAIN
    },
    Wrapper {
        name: "s6-setuidgid",
        change: Change::Operand,
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "setpriv",
        long_flags: &["clear-groups", "init-groups", "keep-groups", "nnp", "no-new-privs", "reset-env"],
        long_values: &[
            "ambient-caps", "bounding-set", "groups", "inh-caps", "pdeathsig", "regid", "reuid", "rgid", "ruid",
            "securebits",
        ],
        ..PLAIN
    },
    Wrapper {
        name: "setsid",
        flags: b"cfw",
        long_flags: &["ctty", "fork", "wait"],
        ..PLAIN
    },
    Wrapper {
        name: "setuidgid",
        change: Change::Operand,
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "stdbuf",
        values: b"eio",
        long_values: &["error", "input", "output"],
        ..PLAIN
    },
    Wrapper {
        name: "su-exec",
        change: Change::Operand,
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "sudo",
        flags: b"ABEHNPSbikns",
        values: b"CDRTghprt",
        long_flags: &[
            "background", "login", "non-interactive", "preserve-env", "set-home", "shell", "stdin",
        ],
        long_values: &["chdir", "chroot", "group", "host", "prompt"],
        stops: b"KVelv",
        change: Change::OptionOrRoot,
        ..PLAIN
    },
    Wrapper {
        name: "systemd-cat",
        values: b"pt",
        long_values: &["identifier", "level-prefix", "priority", "stderr-priority"],
        ..PLAIN
    },
    Wrapper {
        name: "taskset",
        flags: b"ac",
        long_flags: &["all-tasks", "cpu-list"],
        stops: b"p",
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "time",
        flags: b"apqv",
        values: b"fo",
        long_flags: &["append", "portability", "quiet", "verbose"],
        long_values: &["format", "output"],
        builtin: true,
        ..PLAIN
    },
    Wrapper {
        name: "timeout",
        flags: b"fpv",
        values: b"ks",
        long_flags: &["foreground", "preserve-status", "verbose"],
        long_values: &["kill-after", "signal"],
        operands: 1,
        ..PLAIN
    },
    Wrapper {
        name: "xargs",
        flags: b"0eiloprtx",
        values: b"EILPadns",
        long_flags: &[
            "exit", "interactive", "no-run-if-empty", "null", "open-tty", "replace", "verbose",
        ],
        long_values: &["arg-file", "delimiter", "max-args", "max-chars", "max-lines", "max-procs"],
        ..PLAIN
    },
];

const SCRIPT: Interpreter = Interpreter {
    name: b"",
    values: b"",
    code: b"",
    file: b"",
    module: b"",
    takes_script: true,
};

static INTERPRETERS: [Interpreter; 14] = [
    Interpreter {
        name: b"awk",
        values: b"Fv",
        file: b"f",
        takes_script: false,
        ..SCRIPT
    },
    Interpreter {
        name: b"expect",
        code: b"c",
        file: b"f",
        ..SCRIPT
    },
    Interpreter {
        name: b"gawk",
        values: b"Fv",
        file: b"f",
        takes_script: false,
        ..SCRIPT
    },
    Interpreter {
        name: b"lua",
        values: b"l",
        code: b"e",
        ..SCRIPT
    },
    Interpreter {
        name: b"mawk",
        values: b"Fv",
        file: b"f",
        takes_script: false,
        ..SCRIPT
    },
    Interpreter {
        name: b"micropython",
        values: b"X",
        code: b"c",
        module: b"m",
        ..SCRIPT
    },
    Interpreter {
        name: b"node",
        file: b"r",
        code: b"ep",
        ..SCRIPT
    },
    Interpreter {
        name: b"perl",
        values: b"I",
        code: b"Ee",
        ..SCRIPT
    },
    Interpreter {
        name: b"php",
        values: b"Sctdz",
        code: b"BERr",
        file: b"Ff",
        ..SCRIPT
    },
    Interpreter {
        name: b"python",
        values: b"QWX",
        code: b"c",
        module: b"m",
        ..SCRIPT
    },
    Interpreter {
        name: b"ruby",
        values: b"CI",
        code: b"e",
        file: b"r",
        ..SCRIPT
    },
    Interpreter {
        name: b"sed",
        values: b"el",
        file: b"f",
        takes_script: false,
        ..SCRIPT
    },
    Interpreter {
        name: b"tclsh",
        ..SCRIPT
    },
    Interpreter {
        name: b"wish",
        ..SCRIPT
    },
];

/// A program that fetches files.
pub(crate) struct Downloader {
    name: &'static [u8],
    /// Short option for the name of the file.
    pub(crate) output: u8,
    pub(crate) long_output: &'static [u8],
    /// Other short options with a value.
    pub(crate) values: &'static [u8],
    /// Prints what it gets unless told otherwise.
    pub(crate) prints: bool,
    /// Has `-O` for the name in the address, and `-k` to check nothing.
    pub(crate) is_curl: bool,
}

const WGET: Downloader = Downloader {
    name: b"wget",
    output: b'O',
    long_output: b"output-document",
    values: b"ABDIPQRTUXaeiltow",
    prints: false,
    is_curl: false,
};

static DOWNLOADERS: [Downloader; 5] = [
    Downloader {
        name: b"aria2c",
        output: b'o',
        long_output: b"out",
        values: b"djklsx",
        ..WGET
    },
    Downloader {
        name: b"curl",
        output: b'o',
        long_output: b"output",
        values: b"ACDEFHKPQTUXYbcdemrtuwxyz",
        prints: true,
        is_curl: true,
    },
    Downloader {
        name: b"fetch",
        output: b'o',
        long_output: b"output",
        values: b"BNSTijw",
        ..WGET
    },
    Downloader {
        name: b"uclient-fetch",
        ..WGET
    },
    WGET,
];

/// Shells that read commands in the way this crate does, more or less.
const SHELLS: [&[u8]; 20] = [
    b"ash", b"bash", b"bash-static", b"dash", b"hush", b"ksh", b"ksh93", b"lash", b"lksh", b"mksh", b"msh",
    b"oksh", b"pdksh", b"rbash", b"sash", b"sh", b"static-sh", b"toysh", b"yash", b"zsh",
];

/// Shells with another language. Their options are the same as far as needed.
const OTHER_SHELLS: [&[u8]; 3] = [b"csh", b"fish", b"tcsh"];

const KEYWORDS: [&[u8]; 9] = [
    b"!", b"do", b"elif", b"else", b"if", b"then", b"until", b"while", b"{",
];

/// Also the first words of loops, whose lists are not judged.
const BUILTINS: [&[u8]; 37] = [
    b":", b"[", b"[[", b"alias", b"bg", b"break", b"case", b"continue", b"done", b"echo", b"esac", b"exit",
    b"false", b"fg", b"fi", b"for", b"function", b"getopts", b"hash", b"jobs", b"kill", b"let", b"printf",
    b"pwd", b"read", b"return", b"select", b"set", b"shift", b"test", b"true", b"type", b"ulimit",
    b"umask", b"unset", b"wait", b"}",
];

const LAUNCHERS: [&[u8]; 23] = [
    b"at", b"batch", b"capsh", b"choom", b"daemon", b"daemonize", b"firejail", b"newgrp", b"nsenter",
    b"parallel", b"prlimit", b"proot", b"run0", b"screen", b"script", b"setarch", b"sg", b"start-stop-daemon",
    b"systemd-run", b"tmux", b"uclampset", b"unshare", b"watch",
];

const RUNNERS: [&[u8]; 8] = [
    b"ansible-playbook", b"cmake", b"crontab", b"docker-compose", b"gmake", b"logrotate", b"make", b"ninja",
];

const NETWORK_TOOLS: [&[u8]; 6] = [
    b"nc", b"nc.openbsd", b"nc.traditional", b"ncat", b"netcat", b"socat",
];

const COPIERS: [&[u8]; 8] = [
    b"cp", b"cpio", b"dd", b"install", b"ln", b"mv", b"rsync", b"scp",
];

/// They read, write or remove files and run nothing that is not named elsewhere in
/// the line.
const TOOLS: [&[u8]; 66] = [
    b"7z", b"7za", b"7zr", b"apt-get", b"bsdtar", b"bunzip2", b"bzip2", b"cat", b"chgrp", b"chown", b"cut",
    b"date", b"df", b"dmesg", b"du", b"egrep", b"fgrep", b"free", b"fstrim", b"grep", b"gtar", b"gunzip",
    b"gzip", b"halt", b"head", b"hostname", b"hwclock", b"id", b"killall", b"logger", b"ls", b"mailx",
    b"md5sum", b"mkdir", b"mktemp", b"mysqldump", b"ntpdate", b"pg_dump", b"pgrep", b"pidof", b"ping",
    b"pkill", b"poweroff", b"ps", b"readlink", b"reboot", b"rm", b"rmdir", b"sha256sum", b"shutdown",
    b"sleep", b"sort", b"stat", b"sync", b"tail", b"tar", b"tmpreaper", b"tmpwatch", b"touch", b"tr",
    b"truncate", b"uniq", b"uptime", b"wc", b"zcat", b"zip",
];

/// Programs with options that change which commands run or who owns a file. Names of
/// files that begin with `-` matter most for them.
const TAKES_OPTIONS: [&[u8]; 12] = [
    b"7z", b"7za", b"7zr", b"bsdtar", b"chgrp", b"chmod", b"chown", b"gtar", b"rsync", b"scp", b"tar", b"zip",
];

/// Programs that are also usual names of accounts.
const ALSO_ACCOUNTS: [&[u8]; 6] = [b"at", b"daemon", b"halt", b"screen", b"shutdown", b"sync"];

impl Program {
    /// Finds the program for a name without a path.
    pub(crate) fn of(name: &[u8]) -> Self {
        let is = |list: &[&[u8]]| list.contains(&name);
        if is(&KEYWORDS) {
            return Self::Keyword;
        }
        if is(&BUILTINS) {
            return Self::Builtin;
        }
        if is(&TOOLS) {
            return Self::Tool;
        }
        if is(&SHELLS) || is(&OTHER_SHELLS) {
            return Self::Shell;
        }
        if is(&LAUNCHERS) {
            return Self::Launcher;
        }
        if is(&RUNNERS) {
            return Self::Runner;
        }
        if is(&NETWORK_TOOLS) {
            return Self::Network;
        }
        if is(&COPIERS) {
            return Self::Copy;
        }
        match name {
            b"cd" | b"pushd" => return Self::Cd,
            b"." | b"source" => return Self::Source,
            b"eval" => return Self::Eval,
            b"export" | b"declare" | b"local" | b"readonly" | b"typeset" => return Self::Assigns,
            b"trap" => return Self::Trap,
            b"su" | b"runuser" => return Self::Su,
            b"busybox" | b"toybox" | b"busybox.static" => return Self::BusyBox,
            b"find" => return Self::Find,
            b"run-parts" => return Self::RunParts,
            b"tee" => return Self::Tee,
            b"chmod" => return Self::Chmod,
            _ => {}
        }
        if let Some(wrapper) = WRAPPERS.iter().find(|known| known.name.as_bytes() == name) {
            return Self::Wrapper(wrapper);
        }
        if let Some(downloader) = DOWNLOADERS.iter().find(|known| known.name == name) {
            return Self::Download(downloader);
        }
        // With a version, such as `python3.11`.
        let end = name
            .iter()
            .position(u8::is_ascii_digit)
            .unwrap_or(name.len());
        let known = INTERPRETERS
            .iter()
            .find(|known| name.get(..end) == Some(known.name));
        match known {
            Some(interpreter) => Self::Interpreter(interpreter),
            None => Self::Other,
        }
    }

    /// Whether the shell runs it without a search in `PATH`.
    pub(crate) const fn is_builtin(self) -> bool {
        match self {
            Self::Keyword
            | Self::Builtin
            | Self::Assigns
            | Self::Trap
            | Self::Cd
            | Self::Eval
            | Self::Source => true,
            Self::Wrapper(wrapper) => wrapper.builtin,
            _ => false,
        }
    }
}

/// Whether this is a shell whose language this crate reads.
pub(crate) fn is_usual_shell(name: &[u8]) -> bool {
    SHELLS.contains(&name)
}

/// Whether a program with this name is a shell of any kind.
pub(crate) fn is_shell(name: &[u8]) -> bool {
    is_usual_shell(name) || OTHER_SHELLS.contains(&name)
}

pub(crate) fn takes_options(name: &[u8]) -> bool {
    TAKES_OPTIONS.contains(&name)
}

/// Whether the word can only be a command, not the name of an account.
pub(crate) fn is_no_account(word: &[u8]) -> bool {
    let is_name = word
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_-.@\\+".contains(byte));
    !is_name
        || word.starts_with(b".")
        || (!matches!(Program::of(word), Program::Other) && !ALSO_ACCOUNTS.contains(&word))
}

/// `NAME=value`, divided.
pub(crate) fn assignment(word: &[u8]) -> Option<(&[u8], &[u8])> {
    let sign = word.iter().position(|&byte| byte == b'=')?;
    let name = word.get(..sign)?;
    // Also `PATH+=value`.
    let name = name.strip_suffix(b"+").unwrap_or(name);
    let is_name = name
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && name.first().is_some_and(|byte| !byte.is_ascii_digit());
    is_name.then_some((name, word.get(sign + 1..).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_name_is_in_two_tables() {
        let special: [&[u8]; 18] = [
            b"cd", b"pushd", b".", b"source", b"eval", b"export", b"declare", b"local", b"readonly", b"typeset",
            b"trap", b"su", b"runuser", b"busybox", b"find", b"run-parts", b"tee", b"chmod",
        ];
        let mut names: std::vec::Vec<&[u8]> = std::vec::Vec::new();
        for list in [
            &KEYWORDS[..], &BUILTINS, &TOOLS, &SHELLS, &OTHER_SHELLS, &LAUNCHERS, &RUNNERS, &NETWORK_TOOLS, &COPIERS,
            &special,
        ] {
            names.extend(list);
        }
        names.extend(WRAPPERS.iter().map(|known| known.name.as_bytes()));
        names.extend(DOWNLOADERS.iter().map(|known| known.name));
        names.extend(INTERPRETERS.iter().map(|known| known.name));
        let all = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all);
    }

    #[test]
    fn options_have_one_meaning() {
        for wrapper in &WRAPPERS {
            let mut letters = [wrapper.flags, wrapper.values, wrapper.stops].concat();
            let all = letters.len();
            letters.sort_unstable();
            letters.dedup();
            assert_eq!(letters.len(), all, "{}", wrapper.name);
        }
        for downloader in &DOWNLOADERS {
            assert!(!downloader.values.contains(&downloader.output));
        }
    }

    #[test]
    fn names() {
        assert!(matches!(Program::of(b"python3.11"), Program::Interpreter(_)));
        assert!(matches!(Program::of(b"perl"), Program::Interpreter(_)));
        assert!(matches!(Program::of(b"7z"), Program::Tool));
        assert!(matches!(Program::of(b""), Program::Other));
        assert!(matches!(Program::of(b"3"), Program::Other));
        assert!(Program::of(b"exec").is_builtin() && !Program::of(b"nice").is_builtin());
    }

    #[test]
    fn accounts() {
        for word in ["/bin/sh", "run-parts", "[", "cd", "./a", "a=b", "$X", "bash", "\"a\""] {
            assert!(is_no_account(word.as_bytes()), "{word}");
        }
        for word in ["root", "www-data", "bob", "sync", "mail", "DOM\\bob"] {
            assert!(!is_no_account(word.as_bytes()), "{word}");
        }
    }

    #[test]
    fn assignments() {
        assert_eq!(assignment(b"A_1=b=c"), Some((&b"A_1"[..], &b"b=c"[..])));
        assert_eq!(assignment(b"A+="), Some((&b"A"[..], &b""[..])));
        for word in ["", "=a", "1A=b", "a-b=c", "--a=b", "a"] {
            assert!(assignment(word.as_bytes()).is_none(), "{word}");
        }
    }
}
