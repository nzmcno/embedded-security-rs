//! Programs by name, and places by path.
//!
//! Copied from `embedded-sec-init-service-audit`, see `docs/design.md`. The tables
//! are equal; changes belong in both packages.

use crate::command::{is_blank, Arg, Options, Words};
use crate::finding::ClearTextService;

/// What a program means for this audit.
#[derive(Clone, Copy)]
pub(crate) enum Program {
    /// Gives no access by itself.
    Quiet,
    /// `ip`, quiet unless it runs a program, as in `ip netns exec`.
    Ip,
    /// A word of the shell language in front of a command.
    Keyword,
    Shell,
    /// `.` and `source`
    Source,
    Eval,
    BusyBox,
    Getty,
    Login,
    Sulogin,
    /// Runs the text behind `-c`, otherwise a shell. With the short options that
    /// take a value.
    ShellOrCommand(&'static [u8]),
    StartStop,
    Inetd,
    /// Interpreter of another language.
    Interpreter,
    NetworkTool,
    DebugServer,
    Service(ClearTextService),
    /// Starts the program named in its arguments.
    Wrapper(&'static Wrapper),
    Other,
}

/// A program that starts another one.
pub(crate) struct Wrapper {
    name: &'static [u8],
    /// Short options that take a value.
    with_value: &'static [u8],
    /// Words between the options and the program.
    operands: usize,
    /// A number may stand in front of the program.
    number: bool,
    /// Without a program it starts a shell.
    pub(crate) shell_by_default: bool,
    /// Connects the program with a port.
    pub(crate) network: bool,
    /// Starts the program in another directory tree, with other files.
    pub(crate) other_root: bool,
    /// Connects the program with a terminal.
    pub(crate) terminal: bool,
}

impl Wrapper {
    const fn new(name: &'static [u8], with_value: &'static [u8], operands: usize) -> Self {
        Self {
            name,
            with_value,
            operands,
            number: false,
            shell_by_default: false,
            network: false,
            other_root: false,
            terminal: false,
        }
    }

    const fn with_number(mut self) -> Self {
        self.number = true;
        self
    }

    const fn with_shell(mut self) -> Self {
        self.shell_by_default = true;
        self
    }

    const fn on_network(mut self) -> Self {
        self.network = true;
        self
    }

    const fn in_other_root(mut self) -> Self {
        self.other_root = true;
        self
    }

    const fn on_terminal(mut self) -> Self {
        self.terminal = true;
        self
    }

    /// Index of the program that is started. `first` is the index of the first
    /// argument.
    pub(crate) fn program(&self, text: &[u8], words: &Words, first: usize) -> Option<usize> {
        let mut options = Options::new(words, first, self.with_value);
        let mut at = loop {
            match options.read(text)? {
                // `env -` is the same as `env -i`.
                Arg::Operand(index) if words.get(index)?.of(text) != b"-" => break index,
                _ => {}
            }
        };
        at = at.saturating_add(self.operands);
        if self.number && words.get(at)?.of(text).first().is_some_and(u8::is_ascii_digit) {
            at = at.saturating_add(1);
        }
        words.get(at).map(|_| at)
    }
}

/// Options from the BusyBox command help, plus those of the GNU and util-linux
/// programs of the same name where they do not contradict.
static WRAPPERS: [Wrapper; 26] = [
    Wrapper::new(b"exec", b"a", 0),
    Wrapper::new(b"command", b"", 0),
    Wrapper::new(b"builtin", b"", 0),
    Wrapper::new(b"env", b"uC", 0),
    Wrapper::new(b"nice", b"n", 0),
    Wrapper::new(b"ionice", b"cnpPu", 0),
    Wrapper::new(b"nohup", b"", 0),
    Wrapper::new(b"setsid", b"", 0),
    Wrapper::new(b"cttyhack", b"", 0).with_shell().on_terminal(),
    Wrapper::new(b"time", b"fo", 0),
    Wrapper::new(b"timeout", b"tsk", 0).with_number(),
    Wrapper::new(b"stdbuf", b"ioe", 0),
    Wrapper::new(b"chrt", b"TPD", 0).with_number(),
    Wrapper::new(b"taskset", b"", 1),
    Wrapper::new(b"setarch", b"", 1).with_shell(),
    Wrapper::new(b"linux32", b"", 0).with_shell(),
    Wrapper::new(b"linux64", b"", 0).with_shell(),
    Wrapper::new(b"chroot", b"", 1).with_shell().in_other_root(),
    Wrapper::new(b"setuidgid", b"", 1),
    Wrapper::new(b"envuidgid", b"", 1),
    Wrapper::new(b"envdir", b"", 1),
    Wrapper::new(b"chpst", b"uUe/nmdopfcbLl", 0),
    Wrapper::new(b"softlimit", b"amdslfcropt", 0),
    Wrapper::new(b"openvt", b"c", 0).with_shell().on_terminal(),
    Wrapper::new(b"tcpsvd", b"lucCb", 2).on_network(),
    Wrapper::new(b"udpsvd", b"lucCb", 2).on_network(),
];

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

/// Programs and shell commands without a finding. They start nothing that gives
/// access. `mdev`, `ifup`, `ifdown` and `modprobe` are not here, because they can
/// run commands from their own configuration files.
const QUIET: [&[u8]; 67] = [
    b"mount",
    b"umount",
    b"swapon",
    b"swapoff",
    b"reboot",
    b"halt",
    b"poweroff",
    b"shutdown",
    b"init",
    b"telinit",
    b"sysctl",
    b"hostname",
    b"mkdir",
    b"mkfifo",
    b"mknod",
    b"ln",
    b"rm",
    b"cp",
    b"mv",
    b"touch",
    b"chmod",
    b"chown",
    b"cat",
    b"echo",
    b"printf",
    b"logger",
    b"true",
    b"false",
    b":",
    b"sleep",
    b"sync",
    b"date",
    b"hwclock",
    b"stty",
    b"dmesg",
    b"syslogd",
    b"klogd",
    b"kill",
    b"killall",
    b"pkill",
    b"insmod",
    b"depmod",
    b"ifconfig",
    b"route",
    b"loadkmap",
    b"loadfont",
    b"setconsole",
    b"test",
    b"[",
    b"[[",
    b"cd",
    b"export",
    b"set",
    b"unset",
    b"ulimit",
    b"umask",
    b"wait",
    b"exit",
    b"for",
    b"case",
    b"esac",
    b"fi",
    b"done",
    b"}",
    b"read",
    b"shift",
    b"return",
];

/// Parts of names. The more specific name comes first.
static SERVICES: [(&[u8], ClearTextService); 7] = [
    (b"telnetd", ClearTextService::Telnet),
    (b"tftpd", ClearTextService::Tftp),
    (b"ftpd", ClearTextService::Ftp),
    (b"rshd", ClearTextService::Rsh),
    (b"rlogind", ClearTextService::Rlogin),
    (b"rexecd", ClearTextService::Rexec),
    (b"fingerd", ClearTextService::Finger),
];

impl Program {
    /// Finds the program for a name without a path.
    pub(crate) fn of(name: &[u8]) -> Self {
        let is = |list: &[&[u8]]| list.contains(&name);
        if is(&SHELLS) {
            return Self::Shell;
        }
        if is(&QUIET) {
            return Self::Quiet;
        }
        if name == b"ip" {
            return Self::Ip;
        }
        if is(&KEYWORDS) {
            return Self::Keyword;
        }
        if is(&NETWORK_TOOLS) {
            return Self::NetworkTool;
        }
        if is(&DEBUG_SERVERS) {
            return Self::DebugServer;
        }
        if is(&[b"getty", b"agetty", b"mingetty"]) {
            return Self::Getty;
        }
        if is(&[b".", b"source"]) {
            return Self::Source;
        }
        if name == b"eval" {
            return Self::Eval;
        }
        if name == b"login" {
            return Self::Login;
        }
        // The second one is part of systemd and starts the first.
        if name == b"sulogin" || name == b"systemd-sulogin-shell" {
            return Self::Sulogin;
        }
        if name == b"su" {
            return Self::ShellOrCommand(b"csgGwT");
        }
        if name == b"script" {
            return Self::ShellOrCommand(b"cEIOBTmo");
        }
        if name == b"start-stop-daemon" {
            return Self::StartStop;
        }
        if name == b"inetd" || name == b"inetutils-inetd" {
            return Self::Inetd;
        }
        if name.starts_with(b"busybox") {
            return Self::BusyBox;
        }
        if let Some(wrapper) = WRAPPERS.iter().find(|wrapper| wrapper.name == name) {
            return Self::Wrapper(wrapper);
        }
        let service = SERVICES
            .iter()
            .find(|(part, _)| name.windows(part.len()).any(|w| w.eq_ignore_ascii_case(part)));
        if let Some((_, service)) = service {
            return Self::Service(*service);
        }
        // With a version, such as `python3.11`.
        let end = name
            .iter()
            .position(|byte| byte.is_ascii_digit())
            .unwrap_or(name.len());
        if INTERPRETERS.iter().any(|interpreter| name.get(..end) == Some(*interpreter)) {
            return Self::Interpreter;
        }
        Self::Other
    }

    /// Whether a program of this name is what it seems, even in a directory for
    /// scripts.
    pub(crate) const fn is_not_a_script(self) -> bool {
        matches!(
            self,
            Self::Shell | Self::BusyBox | Self::Getty | Self::Login | Self::Sulogin
        )
    }

    /// Whether the name is worth a look if an unknown program gets it.
    pub(crate) const fn is_listed(self) -> bool {
        matches!(
            self,
            Self::Shell | Self::Service(_) | Self::DebugServer | Self::NetworkTool
        )
    }
}

/// The part behind the last slash.
pub(crate) fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|&byte| byte == b'/').next().unwrap_or_default()
}

/// Whether some part of the word names a program for which `wanted` holds, as in
/// `EXEC:/bin/sh,pty` or `--command=/bin/sh`.
pub(crate) fn mentions(word: &[u8], wanted: fn(Program) -> bool) -> bool {
    word.split(|&byte| is_blank(byte) || b":,=;&|()'\"`{}[]<>".contains(&byte))
        .any(|part| wanted(Program::of(basename(part))))
}

/// The first three directories or names of a path without `.`, `..` and double
/// slashes, and the number of all. A path without a slash at the start counts
/// from `/`, where systemd starts programs unless told otherwise.
fn resolve(path: &[u8]) -> ([&[u8]; 3], usize) {
    let mut parts: [&[u8]; 3] = [b"", b"", b""];
    let mut depth = 0usize;
    for part in path.split(|&byte| byte == b'/') {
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
        depth += 1;
    }
    (parts, depth)
}

/// Directories below `/run` in which others than root can write. In `/run/user`
/// each user has a directory of their own.
const BELOW_RUN: [&[u8]; 3] = [b"shm", b"lock", b"user"];

/// Whether the path is below a directory in which usually every user can write.
pub(crate) fn in_writable_place(path: &[u8]) -> bool {
    is_writable(path, 1)
}

/// Whether the directory is one in which usually every user can write, or below
/// one.
pub(crate) fn is_writable_directory(path: &[u8]) -> bool {
    is_writable(path, 0)
}

/// `names` is how many names have to follow behind the directory.
fn is_writable(path: &[u8], names: usize) -> bool {
    // Specifiers: `%T` and `%V` are places for temporary files, `%t` is `/run`.
    if path.starts_with(b"%T") || path.starts_with(b"%V") {
        return true;
    }
    let (path, in_run) = match path.strip_prefix(b"%t") {
        Some(rest) => (rest, true),
        None => (path, false),
    };
    let ([first, second, third], depth) = resolve(path);
    let is = |directory: &[u8], names: &[&[u8]]| first == directory && names.contains(&second);
    let directory = if in_run {
        BELOW_RUN.contains(&first).then_some(1usize)
    } else if first == b"tmp" {
        Some(1)
    } else if is(b"var", &[b"tmp", b"lock"])
        || is(b"usr", &[b"tmp"])
        || is(b"dev", &[b"shm", b"mqueue"])
        || is(b"run", &BELOW_RUN)
    {
        Some(2)
    } else if is(b"var", &[b"run"]) && BELOW_RUN.contains(&third) {
        Some(3)
    } else {
        None
    };
    directory.is_some_and(|directory| depth >= directory.saturating_add(names))
}

/// Whether the path is a terminal or another open file, not a script.
pub(crate) fn is_device(path: &[u8]) -> bool {
    let ([first, ..], depth) = resolve(path);
    depth > 1
        && (first == b"dev" || first == b"proc")
        && !in_writable_place(path)
}

/// Whether name or place say that the file is a script.
pub(crate) fn is_script(path: &[u8]) -> bool {
    let ([first, ..], depth) = resolve(path);
    path.ends_with(b".sh")
        || (depth > 1 && first == b"etc")
        || path
            .split(|&byte| byte == b'/')
            .any(|part| part == b"init.d" || part == b"rc.d")
}

/// Whether the word is `NAME=value`.
pub(crate) fn is_assignment(word: &[u8]) -> bool {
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

/// Whether systemd or the shell may replace the word by something else.
pub(crate) fn is_dynamic(word: &[u8]) -> bool {
    let bracket = word.contains(&b'[') && word != b"[" && word != b"[[";
    bracket || word.iter().any(|byte| b"$`*?~%".contains(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(matches!(Program::of(b"ash"), Program::Shell));
        assert!(matches!(Program::of(b"busybox.nosuid"), Program::BusyBox));
        assert!(matches!(Program::of(b"python3.11"), Program::Interpreter));
        assert!(matches!(Program::of(b"pythonic"), Program::Other));
        assert!(matches!(Program::of(b"sshd"), Program::Other));
        assert!(matches!(Program::of(b""), Program::Other));
        assert!(matches!(Program::of(b"chrt"), Program::Wrapper(_)));
        for (name, expected) in [
            ("in.telnetd", ClearTextService::Telnet),
            ("utelnetd", ClearTextService::Telnet),
            ("in.tftpd", ClearTextService::Tftp),
            ("vsftpd", ClearTextService::Ftp),
            ("in.rshd", ClearTextService::Rsh),
        ] {
            let program = Program::of(name.as_bytes());
            assert!(matches!(program, Program::Service(found) if found == expected));
        }
    }

    #[test]
    fn mentioned_programs() {
        assert!(mentions(b"EXEC:/bin/sh,pty", Program::is_listed));
        assert!(mentions(b"--run=/usr/sbin/telnetd", Program::is_listed));
        assert!(mentions(b"/bin/sh -i", Program::is_listed));
        assert!(mentions(b"{sh,-i}", Program::is_listed));
        assert!(!mentions(b"/etc/shells", Program::is_listed));
        assert!(!mentions(b"", Program::is_listed));
    }

    #[test]
    fn writable_places() {
        for path in [
            &b"/tmp/x"[..],
            b"//tmp/./x",
            b"/etc/../tmp/x",
            b"/../tmp/x",
            b"tmp/x",
            b"/var/tmp/x",
            b"/dev/shm/a/b",
            b"/a/b/c/../../../run/lock/x",
            b"/run/user/1000/x",
            b"/var/run/user/1000/x",
            b"%T/x",
            b"%V/x",
            b"%t/user/1000/x",
        ] {
            assert!(in_writable_place(path));
        }
        for path in [&b"/tmp"[..], b"/tmp/", b"/var/tmp/x", b"%t/lock", b"%T"] {
            assert!(is_writable_directory(path));
        }
        for path in [&b"/"[..], b"/run", b"/run/x", b"%t", b"%t/x", b"/tmp/.."] {
            assert!(!is_writable_directory(path));
        }
        for path in [
            &b"/tmp"[..],
            b"x",
            b"/usr/bin/x",
            b"/var/x",
            b"/var/tmp",
            b"/tmp/../bin/x",
            b"/opt/tmp/x",
            b"/run/x",
            b"/run/user/../x",
            b"%t/x",
        ] {
            assert!(!in_writable_place(path));
        }
    }

    #[test]
    fn scripts_and_devices() {
        assert!(is_script(b"/etc/init.d/rcS"));
        assert!(is_script(b"/opt/run.sh"));
        assert!(is_script(b"/opt/init.d/x"));
        assert!(!is_script(b"/sbin/getty"));
        assert!(is_device(b"/dev/ttyS0"));
        assert!(is_device(b"/proc/self/fd/0"));
        assert!(is_device(b"dev/ttyS0"));
        assert!(!is_device(b"/dev/shm/x"));
        assert!(!is_device(b"/etc/x"));
    }

    #[test]
    fn assignments_and_dynamic_words() {
        assert!(is_assignment(b"A_1=x"));
        assert!(is_assignment(b"A="));
        assert!(!is_assignment(b"=x"));
        assert!(!is_assignment(b"1A=x"));
        assert!(!is_assignment(b"/bin/a=b"));
        assert!(!is_assignment(b"sh"));
        assert!(is_dynamic(b"$SHELL"));
        assert!(is_dynamic(b"/bin/[s]h"));
        assert!(is_dynamic(b"/opt/%i"));
        assert!(!is_dynamic(b"["));
        assert!(!is_dynamic(b"/bin/sh"));
    }
}
