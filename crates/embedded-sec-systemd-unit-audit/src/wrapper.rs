//! Programs that start another one, such as `nice`, `chroot` or `runuser`.
//!
//! Copied from `embedded-sec-init-service-audit`, see `docs/design.md`. Only the
//! mark for a terminal is added; changes belong in both packages.
//!
//! Each has a table of its options, from the BusyBox command help and the manual
//! pages of the other programs of the same name. An option that is not in the table
//! makes the command unclear, because the word behind it can be its value or the
//! program.

use crate::command::{Span, Words};
use crate::program::{basename, is_assignment, is_dynamic, mentions, Program};

/// What a program starts.
#[derive(Clone, Copy)]
pub(crate) enum Next {
    /// The program is the word with this index.
    Program(usize),
    /// A shell, whose arguments begin at this index. There may be none.
    Shell(usize),
    /// A shell that runs this text.
    Text(Span),
    /// Nothing, as with `--help` or for a process that runs already.
    Nothing,
    /// An option is not known, or something is missing.
    Unclear,
}

/// What the arguments of a program say.
pub(crate) struct Start {
    pub(crate) next: Next,
    /// The files are not, or not all, those of the image.
    pub(crate) other_root: bool,
    /// The shell that an option names, as in `su -s /bin/ash`.
    pub(crate) shell: Option<Span>,
}

/// Whether an option takes a value.
#[derive(Clone, Copy)]
enum Value {
    No,
    /// The rest of the word or the next word.
    Required,
    /// Only in the same word, as in `--mount=/run/x`. The next word is not the
    /// value.
    Attached,
}

/// What an option changes. The user, the groups and other rights are not here: they
/// do not change what is started.
#[derive(Clone, Copy)]
enum Effect {
    Plain,
    /// No program is started.
    NoProgram,
    OtherRoot,
    /// Starts a shell if no program is named.
    StartsShell,
    /// The value is text for a shell.
    Command,
    /// The value is the shell.
    ShellPath,
    /// `-u` of `runuser`: a program is started and no shell.
    ProgramAsUser,
    /// `--fd` of `flock`: no file is named.
    Descriptor,
}

#[derive(Clone, Copy)]
struct Opt {
    /// 0 if there is no letter.
    short: u8,
    /// Without the dashes. Empty if there is no name.
    long: &'static [u8],
    value: Value,
    effect: Effect,
}

impl Opt {
    const fn with(mut self, effect: Effect) -> Self {
        self.effect = effect;
        self
    }
}

const fn option(short: u8, long: &'static [u8], value: Value) -> Opt {
    Opt {
        short,
        long,
        value,
        effect: Effect::Plain,
    }
}

const fn flag(short: u8, long: &'static [u8]) -> Opt {
    option(short, long, Value::No)
}

const fn value(short: u8, long: &'static [u8]) -> Opt {
    option(short, long, Value::Required)
}

const fn attached(short: u8, long: &'static [u8]) -> Opt {
    option(short, long, Value::Attached)
}

/// An option with which no program is started. What follows is not read, so it does
/// not matter whether there is a value.
const fn stop(short: u8, long: &'static [u8]) -> Opt {
    attached(short, long).with(Effect::NoProgram)
}

const NONE: &[Opt] = &[];

const EXEC: &[Opt] = &[value(b'a', b""), flag(b'c', b""), flag(b'l', b"")];

const COMMAND: &[Opt] = &[flag(b'p', b""), stop(b'v', b""), stop(b'V', b"")];

// `-S` divides a text into words. It is left out, so that it is unclear.
const ENV: &[Opt] = &[
    flag(b'i', b"ignore-environment"),
    flag(b'0', b"null"),
    flag(b'v', b"debug"),
    flag(0, b"list-signal-handling"),
    value(b'a', b"argv0"),
    value(b'u', b"unset"),
    value(b'C', b"chdir"),
    value(0, b"env0-from"),
    attached(0, b"block-signal"),
    attached(0, b"default-signal"),
    attached(0, b"ignore-signal"),
];

const NICE: &[Opt] = &[value(b'n', b"adjustment")];

const IONICE: &[Opt] = &[
    value(b'c', b"class"),
    value(b'n', b"classdata"),
    flag(b't', b"ignore"),
    stop(b'p', b"pid"),
    stop(b'P', b"pgid"),
    stop(b'u', b"uid"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const SETSID: &[Opt] = &[
    flag(b'c', b"ctty"),
    flag(b'f', b"fork"),
    flag(b'w', b"wait"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const TIME: &[Opt] = &[
    value(b'f', b"format"),
    value(b'o', b"output"),
    flag(b'a', b"append"),
    flag(b'p', b"portability"),
    flag(b'q', b"quiet"),
    flag(b'v', b"verbose"),
    stop(b'V', b""),
];

// `-t` is from an older BusyBox.
const TIMEOUT: &[Opt] = &[
    value(b's', b"signal"),
    value(b'k', b"kill-after"),
    value(b't', b""),
    flag(b'f', b"foreground"),
    flag(b'p', b"preserve-status"),
    flag(b'v', b"verbose"),
    flag(b'i', b""),
];

const STDBUF: &[Opt] = &[
    value(b'i', b"input"),
    value(b'o', b"output"),
    value(b'e', b"error"),
];

const CHRT: &[Opt] = &[
    flag(b'o', b"other"),
    flag(b'f', b"fifo"),
    flag(b'r', b"rr"),
    flag(b'b', b"batch"),
    flag(b'i', b"idle"),
    flag(b'd', b"deadline"),
    flag(b'e', b"ext"),
    value(b'T', b"sched-runtime"),
    value(b'P', b"sched-period"),
    value(b'D', b"sched-deadline"),
    value(b'U', b"clamp-min"),
    value(b'X', b"clamp-max"),
    flag(b'G', b"reclaim-grub"),
    flag(b'O', b"deadline-overrun"),
    flag(b'R', b"reset-on-fork"),
    flag(b'a', b"all-tasks"),
    flag(b'v', b"verbose"),
    stop(b'm', b"max"),
    stop(b'p', b"pid"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const TASKSET: &[Opt] = &[
    flag(b'a', b"all-tasks"),
    flag(b'c', b"cpu-list"),
    stop(b'p', b"pid"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const UCLAMPSET: &[Opt] = &[
    value(b'm', b""),
    value(b'M', b""),
    flag(b'a', b"all-tasks"),
    flag(b'R', b"reset-on-fork"),
    flag(b'v', b"verbose"),
    stop(b'p', b"pid"),
    stop(b's', b"system"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const CHOOM: &[Opt] = &[
    value(b'n', b"adjust"),
    stop(b'p', b"pid"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const PRLIMIT: &[Opt] = &[
    attached(b'c', b"core"),
    attached(b'd', b"data"),
    attached(b'e', b"nice"),
    attached(b'f', b"fsize"),
    attached(b'i', b"sigpending"),
    attached(b'l', b"memlock"),
    attached(b'm', b"rss"),
    attached(b'n', b"nofile"),
    attached(b'q', b"msgqueue"),
    attached(b'r', b"rtprio"),
    attached(b's', b"stack"),
    attached(b't', b"cpu"),
    attached(b'u', b"nproc"),
    attached(b'v', b"as"),
    attached(b'x', b"locks"),
    attached(b'y', b"rttime"),
    value(b'o', b"output"),
    flag(0, b"noheadings"),
    flag(0, b"raw"),
    flag(0, b"verbose"),
    stop(b'p', b"pid"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const SETARCH: &[Opt] = &[
    flag(b'v', b"verbose"),
    flag(b'3', b"3gb"),
    flag(0, b"4gb"),
    flag(b'B', b"32bit"),
    flag(b'F', b"fdpic-funcptrs"),
    flag(b'I', b"short-inode"),
    flag(b'L', b"addr-compat-layout"),
    flag(b'R', b"addr-no-randomize"),
    flag(b'S', b"whole-seconds"),
    flag(b'T', b"sticky-timeouts"),
    flag(b'X', b"read-implies-exec"),
    flag(b'Z', b"mmap-page-zero"),
    flag(0, b"uname-2.6"),
    stop(0, b"list"),
    stop(0, b"show"),
    stop(b'p', b"pid"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const CHROOT: &[Opt] = &[
    value(0, b"groups"),
    value(0, b"userspec"),
    flag(0, b"skip-chdir"),
];

// `-h` prints help in util-linux. In toybox the program is started, and `-h` is
// about what happens if that fails.
const SWITCH_ROOT: &[Opt] = &[value(b'c', b""), flag(b'h', b""), stop(b'V', b"")];

const CHPST: &[Opt] = &[
    value(b'u', b""),
    value(b'U', b""),
    value(b'b', b""),
    value(b'e', b""),
    value(b'/', b"").with(Effect::OtherRoot),
    value(b'C', b""),
    value(b'n', b""),
    value(b'l', b""),
    value(b'L', b""),
    value(b'm', b""),
    value(b'd', b""),
    value(b'o', b""),
    value(b'p', b""),
    value(b'f', b""),
    value(b'c', b""),
    value(b't', b""),
    flag(b'v', b""),
    flag(b'V', b""),
    flag(b'P', b""),
    flag(b'0', b""),
    flag(b'1', b""),
    flag(b'2', b""),
];

const SOFTLIMIT: &[Opt] = &[
    value(b'a', b""),
    value(b'm', b""),
    value(b'd', b""),
    value(b's', b""),
    value(b'l', b""),
    value(b'f', b""),
    value(b'c', b""),
    value(b'r', b""),
    value(b'o', b""),
    value(b'p', b""),
    value(b't', b""),
];

// `-u` starts a login for the owner of the terminal. It is left out, so that it is
// unclear.
const OPENVT: &[Opt] = &[
    value(b'c', b"console"),
    flag(b'f', b"force"),
    flag(b'e', b"exec"),
    flag(b's', b"switch"),
    flag(b'l', b"login"),
    flag(b'v', b"verbose"),
    flag(b'w', b"wait"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const IPSVD: &[Opt] = &[
    value(b'c', b""),
    value(b'C', b""),
    value(b'b', b""),
    value(b'u', b""),
    value(b'l', b""),
    flag(b'h', b""),
    flag(b'E', b""),
    flag(b'v', b""),
];

const SU: &[Opt] = &[
    value(b'c', b"command").with(Effect::Command),
    value(0, b"session-command").with(Effect::Command),
    value(b's', b"shell").with(Effect::ShellPath),
    value(b'g', b"group"),
    value(b'G', b"supp-group"),
    value(b'w', b"whitelist-environment"),
    flag(b'f', b"fast"),
    flag(b'l', b"login"),
    flag(b'm', b"preserve-environment"),
    flag(b'p', b""),
    flag(b'P', b"pty"),
    flag(b'T', b"no-pty"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const RUNUSER: &[Opt] = &[value(b'u', b"user").with(Effect::ProgramAsUser)];

const SETPRIV: &[Opt] = &[
    flag(0, b"clear-groups"),
    flag(0, b"keep-groups"),
    flag(0, b"init-groups"),
    flag(0, b"nnp"),
    flag(0, b"no-new-privs"),
    flag(0, b"reset-env"),
    value(0, b"groups"),
    value(0, b"inh-caps"),
    value(0, b"ambient-caps"),
    value(0, b"bounding-set"),
    value(0, b"rgid"),
    value(0, b"egid"),
    value(0, b"regid"),
    value(0, b"ruid"),
    value(0, b"euid"),
    value(0, b"reuid"),
    value(0, b"securebits"),
    value(0, b"pdeathsig"),
    value(0, b"ptracer"),
    value(0, b"selinux-label"),
    value(0, b"apparmor-profile"),
    value(0, b"landlock-access"),
    value(0, b"landlock-rule"),
    value(0, b"seccomp-filter"),
    stop(b'd', b"dump"),
    stop(0, b"list-caps"),
    stop(0, b"landlock-support"),
    stop(0, b"list-landlock-access"),
    stop(0, b"list-landlock-rights"),
    stop(b'h', b""),
    stop(b'V', b""),
];

// A new mount namespace starts with the files of the old one, so it is no other
// root.
const UNSHARE: &[Opt] = &[
    attached(b'i', b"ipc"),
    attached(b'm', b"mount"),
    attached(b'n', b"net"),
    attached(b'p', b"pid"),
    attached(b'u', b"uts"),
    attached(b'U', b"user"),
    attached(b'C', b"cgroup"),
    attached(b'T', b"time"),
    attached(0, b"kill-child"),
    attached(0, b"mount-proc"),
    attached(0, b"mount-binfmt"),
    flag(b'a', b""),
    flag(b'f', b"fork"),
    flag(0, b"forward-signals"),
    flag(0, b"keep-caps"),
    flag(0, b"map-auto"),
    flag(0, b"map-subids"),
    flag(b'r', b"map-root-user"),
    flag(b'c', b"map-current-user"),
    flag(0, b"clear-env"),
    value(0, b"map-user"),
    value(0, b"map-users"),
    value(0, b"map-group"),
    value(0, b"map-groups"),
    value(0, b"owner"),
    value(0, b"propagation"),
    value(0, b"setgroups"),
    value(b'R', b"root").with(Effect::OtherRoot),
    value(b'w', b"wd"),
    value(b'S', b"setuid"),
    value(b'G', b"setgid"),
    value(b'l', b"load-interp"),
    value(0, b"monotonic"),
    value(0, b"boottime"),
    value(0, b"whitelist-env"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const NSENTER: &[Opt] = &[
    flag(b'a', b"all").with(Effect::OtherRoot),
    attached(b'm', b"mount").with(Effect::OtherRoot),
    attached(b'r', b"root").with(Effect::OtherRoot),
    attached(b'u', b"uts"),
    attached(b'i', b"ipc"),
    attached(b'n', b"net"),
    attached(b'p', b"pid"),
    attached(b'U', b"user"),
    attached(b'C', b"cgroup"),
    attached(b'T', b"time"),
    attached(b'w', b"wd"),
    attached(b'W', b"wdns"),
    value(b't', b"target"),
    value(b'N', b"net-socket"),
    value(b'G', b"setgid"),
    value(b'S', b"setuid"),
    flag(0, b"user-parent"),
    flag(0, b"keep-caps"),
    flag(0, b"preserve-credentials"),
    flag(b'e', b"env"),
    flag(b'F', b"no-fork"),
    flag(b'Z', b"follow-context"),
    flag(b'c', b"join-cgroup"),
    stop(b'h', b""),
    stop(b'V', b""),
];

// `-e` starts an editor. It is left out, so that it is unclear.
const SUDO: &[Opt] = &[
    flag(b'A', b"askpass"),
    flag(b'B', b"bell"),
    flag(b'b', b"background"),
    flag(b'E', b""),
    attached(0, b"preserve-env"),
    flag(b'H', b"set-home"),
    flag(b'k', b"reset-timestamp"),
    flag(b'N', b"no-update"),
    flag(b'n', b"non-interactive"),
    flag(b'P', b"preserve-groups"),
    flag(b'S', b"stdin"),
    flag(b'i', b"login").with(Effect::StartsShell),
    flag(b's', b"shell").with(Effect::StartsShell),
    value(b'a', b"auth-type"),
    value(b'C', b"close-from"),
    value(b'c', b"login-class"),
    value(b'D', b"chdir"),
    value(b'g', b"group"),
    value(b'h', b"host"),
    value(b'p', b"prompt"),
    value(b'R', b"chroot").with(Effect::OtherRoot),
    value(b'r', b"role"),
    value(b'T', b"command-timeout"),
    value(b't', b"type"),
    value(b'U', b"other-user"),
    value(b'u', b"user"),
    stop(b'K', b"remove-timestamp"),
    stop(b'l', b"list"),
    stop(b'v', b"validate"),
    stop(b'V', b""),
];

const DOAS: &[Opt] = &[
    value(b'a', b""),
    value(b'u', b""),
    flag(b'n', b""),
    flag(b's', b"").with(Effect::StartsShell),
    stop(b'C', b""),
    stop(b'L', b""),
];

const S6_APPLYUIDGID: &[Opt] = &[
    value(b'u', b""),
    value(b'g', b""),
    value(b'G', b""),
    flag(b'U', b""),
    flag(b'z', b""),
];

const S6_ENVUIDGID: &[Opt] = &[
    value(b'D', b""),
    flag(b'u', b""),
    flag(b'g', b""),
    flag(b'B', b""),
    flag(b'n', b""),
    flag(b'i', b""),
];

const FLOCK: &[Opt] = &[
    value(b'c', b"command").with(Effect::Command),
    value(b'E', b"conflict-exit-code"),
    value(b'w', b"wait"),
    value(0, b"timeout"),
    value(0, b"start"),
    value(0, b"length"),
    value(0, b"fd").with(Effect::Descriptor),
    flag(b'F', b"no-fork"),
    flag(b'e', b"exclusive"),
    flag(b'x', b""),
    flag(b'n', b"nonblocking"),
    flag(0, b"nb"),
    flag(b'o', b"close"),
    flag(b's', b"shared"),
    flag(b'u', b"unlock"),
    flag(0, b"fcntl"),
    flag(0, b"verbose"),
    stop(b'h', b""),
    stop(b'V', b""),
];

const CAPSH: &[Opt] = &[
    attached(0, b"addamb"),
    attached(0, b"cap-uid"),
    attached(0, b"caps"),
    attached(0, b"chroot").with(Effect::OtherRoot),
    flag(0, b"current"),
    attached(0, b"decode"),
    attached(0, b"delamb"),
    attached(0, b"drop"),
    attached(0, b"explain"),
    attached(0, b"forkfor"),
    attached(0, b"gid"),
    attached(0, b"groups"),
    attached(0, b"has-a"),
    flag(0, b"has-ambient"),
    attached(0, b"has-b"),
    attached(0, b"has-p"),
    attached(0, b"iab"),
    attached(0, b"inh"),
    attached(0, b"inmode"),
    attached(0, b"is-gid"),
    attached(0, b"is-uid"),
    attached(0, b"keep"),
    attached(0, b"killit"),
    attached(0, b"mode"),
    flag(0, b"modes"),
    flag(0, b"noamb"),
    flag(0, b"noenv"),
    flag(0, b"print"),
    flag(0, b"quiet"),
    attached(0, b"secbits"),
    attached(0, b"shell").with(Effect::ShellPath),
    flag(0, b"strict"),
    attached(0, b"suggest"),
    attached(0, b"supports"),
    attached(0, b"uid"),
    attached(0, b"user"),
];

/// How the arguments are arranged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Options, a fixed number of operands, the program.
    Plain,
    /// `nice`: also a number as an option, as in `-5`.
    Nice,
    /// `setarch`: the name of an architecture may stand in front of the options.
    Setarch,
    /// `sudo`: assignments may stand between the options.
    Sudo,
    /// `su` and `runuser`: options may also stand behind the user, and what follows
    /// the user are the arguments of a shell, or in toybox a program.
    SwitchUser,
    /// `flock`: a file, then `-c` with a text, or the program.
    Flock,
    /// `capsh`: `--` starts a shell, and `==` starts `capsh` again.
    Capsh,
}

/// A program that starts another one.
pub(crate) struct Wrapper {
    pub(crate) name: &'static [u8],
    options: &'static [Opt],
    more_options: &'static [Opt],
    form: Form,
    /// Words between the options and the program.
    operands: usize,
    /// A number may stand in front of the program.
    number: bool,
    /// Without a program it starts a shell.
    shell_by_default: bool,
    /// Connects the program with a port.
    pub(crate) network: bool,
    /// Connects the program with a terminal.
    pub(crate) terminal: bool,
    /// Always starts the program in another directory tree, with other files.
    other_root: bool,
}

impl Wrapper {
    const fn new(name: &'static [u8], options: &'static [Opt], operands: usize) -> Self {
        Self {
            name,
            options,
            more_options: NONE,
            form: Form::Plain,
            operands,
            number: false,
            shell_by_default: false,
            network: false,
            terminal: false,
            other_root: false,
        }
    }

    const fn with_more(mut self, options: &'static [Opt]) -> Self {
        self.more_options = options;
        self
    }

    const fn like(mut self, form: Form) -> Self {
        self.form = form;
        self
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

    const fn on_terminal(mut self) -> Self {
        self.terminal = true;
        self
    }

    const fn in_other_root(mut self) -> Self {
        self.other_root = true;
        self
    }
}

pub(crate) static WRAPPERS: &[Wrapper] = &[
    Wrapper::new(b"exec", EXEC, 0),
    Wrapper::new(b"command", COMMAND, 0),
    Wrapper::new(b"builtin", NONE, 0),
    Wrapper::new(b"env", ENV, 0),
    Wrapper::new(b"nice", NICE, 0).like(Form::Nice),
    Wrapper::new(b"ionice", IONICE, 0),
    Wrapper::new(b"nohup", NONE, 0),
    Wrapper::new(b"setsid", SETSID, 0),
    Wrapper::new(b"cttyhack", NONE, 0)
        .with_shell()
        .on_terminal(),
    Wrapper::new(b"time", TIME, 0),
    Wrapper::new(b"timeout", TIMEOUT, 0).with_number(),
    Wrapper::new(b"stdbuf", STDBUF, 0),
    Wrapper::new(b"chrt", CHRT, 0).with_number(),
    Wrapper::new(b"taskset", TASKSET, 1),
    Wrapper::new(b"uclampset", UCLAMPSET, 0),
    Wrapper::new(b"choom", CHOOM, 0),
    Wrapper::new(b"prlimit", PRLIMIT, 0),
    Wrapper::new(b"setarch", SETARCH, 0)
        .like(Form::Setarch)
        .with_shell(),
    Wrapper::new(b"linux32", SETARCH, 0).with_shell(),
    Wrapper::new(b"linux64", SETARCH, 0).with_shell(),
    Wrapper::new(b"chroot", CHROOT, 1)
        .with_shell()
        .in_other_root(),
    Wrapper::new(b"switch_root", SWITCH_ROOT, 1).in_other_root(),
    Wrapper::new(b"setuidgid", NONE, 1),
    Wrapper::new(b"envuidgid", NONE, 1),
    Wrapper::new(b"envdir", NONE, 1),
    Wrapper::new(b"chpst", CHPST, 0),
    Wrapper::new(b"softlimit", SOFTLIMIT, 0),
    Wrapper::new(b"s6-setuidgid", NONE, 1),
    Wrapper::new(b"s6-envuidgid", S6_ENVUIDGID, 1),
    Wrapper::new(b"s6-applyuidgid", S6_APPLYUIDGID, 0),
    Wrapper::new(b"su-exec", NONE, 1),
    Wrapper::new(b"gosu", NONE, 1),
    Wrapper::new(b"su", SU, 0).like(Form::SwitchUser),
    Wrapper::new(b"runuser", SU, 0)
        .with_more(RUNUSER)
        .like(Form::SwitchUser),
    Wrapper::new(b"sudo", SUDO, 0).like(Form::Sudo),
    Wrapper::new(b"doas", DOAS, 0),
    Wrapper::new(b"setpriv", SETPRIV, 0),
    Wrapper::new(b"capsh", CAPSH, 0).like(Form::Capsh),
    Wrapper::new(b"unshare", UNSHARE, 0).with_shell(),
    Wrapper::new(b"nsenter", NSENTER, 0).with_shell(),
    Wrapper::new(b"flock", FLOCK, 0).like(Form::Flock),
    Wrapper::new(b"openvt", OPENVT, 0)
        .with_shell()
        .on_terminal(),
    Wrapper::new(b"tcpsvd", IPSVD, 2).on_network(),
    Wrapper::new(b"udpsvd", IPSVD, 2).on_network(),
];

/// What the options said.
#[derive(Default)]
struct Found {
    no_program: bool,
    other_root: bool,
    starts_shell: bool,
    program_as_user: bool,
    descriptor: bool,
    command: Option<Span>,
    shell: Option<Span>,
}

impl Found {
    fn apply(&mut self, effect: Effect, value: Option<Span>) {
        match effect {
            Effect::Plain => {}
            Effect::NoProgram => self.no_program = true,
            Effect::OtherRoot => self.other_root = true,
            Effect::StartsShell => self.starts_shell = true,
            Effect::Command => self.command = value,
            Effect::ShellPath => self.shell = value,
            Effect::ProgramAsUser => self.program_as_user = true,
            Effect::Descriptor => self.descriptor = true,
        }
    }
}

impl Wrapper {
    /// Finds out what is started. `first` is the index of the first argument. Every
    /// index in the result is `first` or larger.
    pub(crate) fn start(&self, text: &[u8], words: &Words, first: usize) -> Start {
        let mut found = Found::default();
        let next = if self.form == Form::SwitchUser {
            self.switch_user(text, words, first, &mut found)
        } else {
            self.next(text, words, first, &mut found)
        };
        Start {
            next: next.unwrap_or(Next::Unclear),
            other_root: self.other_root || found.other_root,
            shell: found.shell,
        }
    }

    /// `None` means unclear.
    fn next(&self, text: &[u8], words: &Words, first: usize, found: &mut Found) -> Option<Next> {
        let mut at = first;
        match words.get(at).map(|span| span.of(text)) {
            // It prints how it is used, or its state.
            None if !self.shell_by_default => return Some(Next::Nothing),
            Some(word) if self.form == Form::Setarch => {
                if !word.starts_with(b"-") && !word.contains(&b'/') {
                    at = at.saturating_add(1);
                }
            }
            _ => {}
        }
        // Every round either leaves the loop or moves `at` forward.
        while let Some(span) = words.get(at) {
            let word = span.of(text);
            let following = at.saturating_add(1);
            if self.form == Form::Capsh {
                if word == b"--" || word == b"-+" {
                    return Some(Next::Shell(following));
                }
                if word == b"==" || word == b"=+" {
                    found.shell = None;
                    at = following;
                    continue;
                }
            }
            if word == b"--" {
                at = following;
                break;
            }
            // `env -` is the same as `env -i`.
            if word == b"-"
                || (self.form == Form::Nice && is_number_option(word))
                || (self.form == Form::Sudo && is_assignment(word))
            {
                at = following;
                continue;
            }
            if !word.starts_with(b"-") {
                break;
            }
            at = self.read_option(text, words, at, found)?;
            if found.no_program {
                return Some(Next::Nothing);
            }
        }
        if let Some(command) = found.command {
            return Some(Next::Text(command));
        }
        match self.form {
            Form::Capsh => {
                // Only the arguments above start something.
                return words.get(at).is_none().then_some(Next::Nothing);
            }
            Form::Flock if found.descriptor && words.get(at).is_none() => {
                return Some(Next::Nothing);
            }
            Form::Flock if !found.descriptor => {
                let file = words.get(at)?.of(text);
                at = at.saturating_add(1);
                match words.get(at).map(|span| span.of(text)) {
                    // The number of an open file.
                    None if file.iter().all(u8::is_ascii_digit) => return Some(Next::Nothing),
                    Some(b"-c" | b"--command") => {
                        return words.get(at.saturating_add(1)).map(Next::Text);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        at = at.saturating_add(self.operands);
        let is_number = |span: Span| span.of(text).first().is_some_and(u8::is_ascii_digit);
        if self.number && words.get(at).is_some_and(is_number) {
            at = at.saturating_add(1);
        }
        if words.get(at).is_none() && (self.shell_by_default || found.starts_shell) {
            return Some(Next::Shell(words.len()));
        }
        program_at(text, words, at)
    }

    /// Reads the arguments of `su` and `runuser`. `None` means unclear.
    fn switch_user(
        &self,
        text: &[u8],
        words: &Words,
        first: usize,
        found: &mut Found,
    ) -> Option<Next> {
        let mut at = first;
        let mut ended = false;
        // The user, or with `-u` the program.
        let mut operand: Option<usize> = None;
        // The first argument of the shell.
        let mut argument: Option<usize> = None;
        // Every round either returns or moves `at` forward.
        while let Some(span) = words.get(at) {
            let word = span.of(text);
            let following = at.saturating_add(1);
            // The `-` for a login may also stand behind `--`, but only in front of
            // the user.
            if (word == b"-" && (!ended || operand.is_none())) || (word == b"--" && !ended) {
                ended |= word == b"--";
                at = following;
                continue;
            }
            if ended || !word.starts_with(b"-") {
                if found.program_as_user {
                    // The rest belongs to the program.
                    operand = operand.or(Some(at));
                    break;
                }
                if operand.is_none() {
                    operand = Some(at);
                } else {
                    argument = argument.or(Some(at));
                }
                at = following;
                continue;
            }
            match self.read_option(text, words, at, found) {
                Some(index) => at = index,
                // It can be an option of a script.
                None if argument.is_some() => at = following,
                None => return None,
            }
            if found.no_program && argument.is_none() {
                return Some(Next::Nothing);
            }
        }
        if found.program_as_user {
            if found.command.is_some() || found.shell.is_some() {
                // Not allowed together.
                return None;
            }
            return program_at(text, words, operand?);
        }
        if let Some(command) = found.command {
            return Some(Next::Text(command));
        }
        let Some(argument) = argument else {
            return Some(Next::Shell(words.len()));
        };
        let word = words.get(argument)?.of(text);
        if word.starts_with(b"-") {
            return Some(Next::Shell(argument));
        }
        // In toybox this word is the program, in the others a script for the shell.
        if Program::of(basename(word)).is_listed() {
            return Some(Next::Program(argument));
        }
        let is_listed = |span: Span| mentions(span.of(text), Program::is_listed);
        let unclear = (argument..words.len()).any(|index| words.get(index).is_some_and(is_listed));
        (!unclear).then_some(Next::Shell(argument))
    }

    /// Reads the options in the word `at`, which starts with a dash and is longer.
    /// Returns the index behind them and their value, or `None` if one is not known.
    fn read_option(
        &self,
        text: &[u8],
        words: &Words,
        at: usize,
        found: &mut Found,
    ) -> Option<usize> {
        let span = words.get(at)?;
        let following = at.saturating_add(1);
        if let Some(name) = span.of(text).strip_prefix(b"--") {
            return self.read_long(name, span, words, following, found);
        }
        let mut position = span.start.saturating_add(1);
        // The letters may also be the value of the option in front of them.
        let mut in_value = false;
        while position < span.end {
            let letter = *text.get(position)?;
            position = position.saturating_add(1);
            let rest = (position < span.end).then_some(Span {
                start: position,
                end: span.end,
            });
            let Some(option) = self.short(letter) else {
                return in_value.then_some(following);
            };
            if in_value && !matches!(option.effect, Effect::Plain | Effect::OtherRoot) {
                return None;
            }
            if matches!(option.effect, Effect::NoProgram) {
                found.no_program = true;
                return Some(following);
            }
            match (option.value, rest) {
                (Value::No, _) => found.apply(option.effect, None),
                (Value::Attached, _) => {
                    found.apply(option.effect, None);
                    in_value = true;
                }
                (Value::Required, Some(value)) => {
                    found.apply(option.effect, Some(value));
                    return Some(following);
                }
                // Whether the next word is a value depends on how `in_value` ends.
                (Value::Required, None) if in_value => return None,
                (Value::Required, None) => {
                    found.apply(option.effect, Some(words.get(following)?));
                    return Some(following.saturating_add(1));
                }
            }
        }
        Some(following)
    }

    /// Reads `--name` or `--name=value`. `name` is the word `span` without dashes.
    fn read_long(
        &self,
        name: &[u8],
        span: Span,
        words: &Words,
        following: usize,
        found: &mut Found,
    ) -> Option<usize> {
        let length = name.iter().position(|&byte| byte == b'=');
        let value = length.map(|length| Span {
            start: span.start.saturating_add(length).saturating_add(3),
            end: span.end,
        });
        let name = name.get(..length.unwrap_or(name.len()))?;
        if name == b"help" || name == b"version" {
            found.no_program = true;
            return Some(following);
        }
        let option = self.long(name)?;
        match (option.value, value) {
            (Value::No, Some(_)) => None,
            (Value::Required, None) => {
                found.apply(option.effect, Some(words.get(following)?));
                Some(following.saturating_add(1))
            }
            (_, value) => {
                found.apply(option.effect, value);
                Some(following)
            }
        }
    }

    fn options(&self) -> impl Iterator<Item = &'static Opt> {
        self.options.iter().chain(self.more_options)
    }

    fn short(&self, letter: u8) -> Option<&'static Opt> {
        self.options()
            .find(|option| option.short == letter && letter != 0)
    }

    /// Finds an option by its name, or by the start of only one name.
    fn long(&self, name: &[u8]) -> Option<&'static Opt> {
        if name.is_empty() {
            return None;
        }
        if let Some(option) = self.options().find(|option| option.long == name) {
            return Some(option);
        }
        let mut similar = self
            .options()
            .filter(|option| option.long.starts_with(name));
        let option = similar.next()?;
        similar.next().is_none().then_some(option)
    }
}

/// The word `at` as a program. A word with a dash in front is none.
fn program_at(text: &[u8], words: &Words, at: usize) -> Option<Next> {
    let word = words.get(at)?.of(text);
    (!word.starts_with(b"-")).then_some(Next::Program(at))
}

/// Whether the word is `-5` or `--5`, an old spelling for `nice`.
fn is_number_option(word: &[u8]) -> bool {
    let number = word.strip_prefix(b"-").unwrap_or_default();
    let number = number.strip_prefix(b"-").unwrap_or(number);
    !number.is_empty() && number.iter().all(u8::is_ascii_digit)
}

/// Options of `ip` without a value.
const IP_FLAGS: [&[u8]; 22] = [
    b"0",
    b"4",
    b"6",
    b"B",
    b"M",
    b"Numeric",
    b"Version",
    b"brief",
    b"color",
    b"details",
    b"echo",
    b"force",
    b"human-readable",
    b"iec",
    b"json",
    b"oneline",
    b"pretty",
    b"resolve",
    b"statistics",
    b"stats",
    b"timestamp",
    b"tshort",
];

/// Finds out what `ip` starts: a program with `netns exec` and `vrf exec`, unknown
/// commands with `-batch`, otherwise nothing. It accepts shortened words.
pub(crate) fn start_with_ip(text: &[u8], words: &Words, first: usize) -> Start {
    let mut other_root = false;
    let next = next_of_ip(text, words, first, &mut other_root);
    Start {
        next: next.unwrap_or(Next::Unclear),
        other_root,
        shell: None,
    }
}

/// `None` means unclear.
fn next_of_ip(text: &[u8], words: &Words, first: usize, other_root: &mut bool) -> Option<Next> {
    let word = |index: usize| {
        words
            .get(index)
            .map(|span| span.of(text))
            .unwrap_or_default()
    };
    let is_exec = |word: &[u8]| !word.is_empty() && b"exec".starts_with(word);
    let mut at = first;
    let mut all = false;
    let mut known = true;
    while let Some(option) = word(at).strip_prefix(b"-") {
        at = at.saturating_add(1);
        let option = option.strip_prefix(b"-").unwrap_or(option);
        let option = option.split(|&byte| byte == b'=').next().unwrap_or_default();
        let is = |name: &[u8]| !option.is_empty() && name.starts_with(option);
        if is(b"batch") {
            return None;
        }
        if is(b"family") || is(b"loops") || is(b"netns") || (is(b"rcvbuf") && option != b"r") {
            at = at.saturating_add(1);
        } else if is(b"all") {
            all = true;
        } else {
            known &= IP_FLAGS.iter().any(|name| is(name));
        }
    }
    let object = word(at);
    let is_netns = object.len() > 2 && b"netns".starts_with(object);
    let is_vrf = !object.is_empty() && b"vrf".starts_with(object);
    let command = word(at.saturating_add(1));
    if is_dynamic(object) || ((is_netns || is_vrf) && is_dynamic(command)) {
        // It can be or contain `exec`.
        return None;
    }
    if !known {
        // The words may be shifted.
        let may_run = |word: &[u8]| is_exec(word) || is_dynamic(word);
        let runs = (first..words.len()).any(|index| may_run(word(index)));
        return (!runs).then_some(Next::Nothing);
    }
    if !((is_netns || is_vrf) && is_exec(command)) {
        return Some(Next::Nothing);
    }
    // Each network namespace can have its own files for `/etc`.
    *other_root = is_netns;
    let distance = if is_netns && all { 2 } else { 3 };
    program_at(text, words, at.saturating_add(distance))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::split_words;
    use std::format;
    use std::string::String;

    /// What the first word of the text starts, with ` in other root` behind it.
    fn started(text: &str) -> String {
        let mut bytes = text.as_bytes().to_vec();
        let words = split_words(&mut bytes);
        let show = |span: Span| String::from_utf8_lossy(span.of(&bytes)).into_owned();
        let word = |index: usize| words.get(index).map(show).unwrap_or_default();
        let name = word(0);
        let wrapper = WRAPPERS
            .iter()
            .find(|wrapper| wrapper.name == name.as_bytes());
        let start = match wrapper {
            Some(wrapper) => wrapper.start(&bytes, &words, 1),
            None => start_with_ip(&bytes, &words, 1),
        };
        let next = match start.next {
            Next::Program(index) => format!("program {}", word(index)),
            Next::Shell(index) => format!("shell {}", word(index)),
            Next::Text(span) => format!("text {}", show(span)),
            Next::Nothing => String::from("nothing"),
            Next::Unclear => String::from("unclear"),
        };
        let root = if start.other_root { " in other root" } else { "" };
        let shell = start.shell.map(|span| format!(" of {}", show(span)));
        format!("{next}{}{root}", shell.unwrap_or_default())
    }

    fn assert_started(expected: &str, texts: &[&str]) {
        for text in texts {
            assert_eq!(started(text), expected, "{text}");
        }
    }

    #[test]
    fn tables_have_no_double_entries() {
        for (index, wrapper) in WRAPPERS.iter().enumerate() {
            for other in WRAPPERS.iter().skip(index + 1) {
                assert!(other.name != wrapper.name);
            }
            for (index, option) in wrapper.options().enumerate() {
                assert!(option.short != 0 || !option.long.is_empty());
                for other in wrapper.options().skip(index + 1) {
                    assert!(option.short == 0 || option.short != other.short);
                    assert!(option.long.is_empty() || option.long != other.long);
                }
            }
        }
    }

    #[test]
    fn values_of_options() {
        assert_started("program x", &[
            "nice -n 5 x",
            "nice -n5 x",
            "nice --adjustment 5 x",
            "nice --adjustment=5 x",
            "nice --adj 5 x",
            "nice -10 x",
            "nice --10 x",
            "timeout --signal KILL 5 x",
            "timeout -fk 5 9 x",
            "chrt -U 5 -f 9 x",
            "stdbuf --output L x",
            "env --argv0=y -C / -i - x",
            "exec -cla y x",
        ]);
        assert_started("unclear", &[
            "nice -n",
            "nice -n 5",
            "nice -z x",
            "nice -5z x",
            "nice --other x",
            "nice --adjustment",
            "env -S 'x y'",
            "env --s x",
            "setsid --fork=1 x",
            "taskset 1",
            "taskset 1 -x",
        ]);
    }

    #[test]
    fn values_only_in_the_same_word() {
        assert_started("program x", &[
            "unshare --mount x",
            "unshare --mount=/run/a x",
            "unshare -m/run/a x",
            "unshare -muinpf --mount-proc x",
            "unshare -S 0 -G0 x",
            "prlimit -n x",
            "prlimit -n1024:2048 --core=0 --nofile x",
        ]);
        // `S` can be the file of `-m`, or an option with a value.
        assert_started("unclear", &["unshare -mS 0 x", "unshare -mh x"]);
        assert_started("program x in other root", &["unshare -mR/a x", "unshare --root /a x"]);
    }

    #[test]
    fn other_directory_trees() {
        assert_started("program x in other root", &[
            "chroot --userspec 1:1 /a x",
            "switch_root -c /dev/console /a x",
            "switch_root -h /a x",
            "chpst -u a -/ /a x",
            "nsenter -t 1 -m x",
            "nsenter --target 1 --all x",
            "sudo -R /a x",
            "ip netns exec a x",
        ]);
        assert_started("shell  in other root", &[
            "chroot /a",
            "nsenter -t 1 -r",
            "capsh --chroot=/a --",
            "sudo --chroot=/a -s",
        ]);
        assert_started("program x", &["nsenter -t 1 -n x", "chpst -C /a -t 5 x"]);
    }

    #[test]
    fn default_shells() {
        assert_started("shell ", &[
            "setarch",
            "setarch i386",
            "linux32 -R",
            "unshare -n",
            "nsenter -t 1 -n",
            "sudo -i",
            "sudo -u a A=b -s",
            "doas -s",
            "su",
            "su - a",
            "su -- - a",
            "runuser -l",
        ]);
        assert_started("nothing", &["sudo", "doas", "setpriv", "prlimit", "su-exec", "capsh"]);
        assert_started("unclear", &["sudo -n", "sudo A=b", "doas -u a", "setpriv --nnp"]);
    }

    #[test]
    fn no_program() {
        assert_started("nothing", &[
            "sudo -l x",
            "sudo --validate",
            "doas -C /a x",
            "setpriv --dump",
            "ionice -c 3 -p 9",
            "taskset -pc 1 9",
            "chrt -m",
            "prlimit --pid=9 -n5",
            "unshare --help",
            "runuser --version",
            "command -v x",
        ]);
    }

    #[test]
    fn arguments_of_su_and_runuser() {
        assert_started("text x y", &[
            "su -c 'x y'",
            "su - a -c 'x y'",
            "su -T -c 'x y' a",
            "runuser -l a --command='x y'",
            "runuser a --session-command 'x y'",
        ]);
        assert_started("shell x", &["su a x", "su a -- x -c", "runuser - a x --other"]);
        assert_started("shell -c", &["su a -- -c x", "su -- a -c x"]);
        assert_started("shell -", &["su a -- - x"]);
        assert_started("program sh", &["su a sh", "su - a -- sh -i"]);
        assert_started("unclear", &["su a x sh", "su a x --run=/bin/sh"]);
        assert_started("program x", &[
            "runuser -u a x -c y",
            "runuser -u a -- x -c y",
            "runuser -ua -g b x",
            "runuser x --user a",
        ]);
        assert_started("unclear", &[
            "runuser -u a",
            "runuser -u",
            "runuser -u a -c x",
            "runuser -u a -- -x",
            "runuser --other a",
            "su -u a x",
            "su -c",
        ]);
        assert_started("shell  of /a", &["su -s /a b", "su --shell=/a"]);
        assert_started("text x of /a", &["su -s /a -c x"]);
    }

    #[test]
    fn arguments_of_sudo() {
        assert_started("program x", &[
            "sudo x",
            "sudo -nu a x",
            "sudo -u a -- x",
            "sudo --user a --preserve-env=B x",
            "sudo --preserve-env x",
            "sudo -E A=b -s x",
            "sudo -t a --role b -c - x",
        ]);
        assert_started("unclear", &["sudo -z x", "sudo -Ez x", "sudo -e /a", "sudo --ch /a x"]);
    }

    #[test]
    fn arguments_of_flock() {
        assert_started("program x", &[
            "flock /a x",
            "flock -xn -w 5 /a x",
            "flock --timeout 5 /a x -c y",
            "flock --fd 9 x",
        ]);
        assert_started("text x y", &[
            "flock /a -c 'x y'",
            "flock -n /a --command 'x y'",
            "flock --fd 9 -c 'x y'",
            "flock -c 'x y' /a",
        ]);
        assert_started("nothing", &["flock 9", "flock -u 9", "flock --fd=9", "flock"]);
        assert_started("unclear", &["flock /a", "flock /a -c", "flock -z /a x", "flock -n"]);
    }

    #[test]
    fn arguments_of_capsh() {
        assert_started("shell -c", &[
            "capsh -- -c x",
            "capsh --drop=a --user=b -- -c x",
            "capsh -+ -c x",
            "capsh --print == --uid=1 -- -c x",
        ]);
        assert_started("shell x of /a", &["capsh --shell=/a -- x"]);
        assert_started("shell x", &["capsh --shell=/a == -- x"]);
        assert_started("nothing", &["capsh --print", "capsh --help -- x"]);
        assert_started("unclear", &["capsh --other -- x", "capsh x", "capsh -x -- x"]);
    }

    #[test]
    fn arguments_of_ip() {
        assert_started("program x in other root", &[
            "ip netns exec a x",
            "ip net e a x",
            "ip -all netns exec x",
            "ip -n b -4 -family inet netns exec a x",
        ]);
        assert_started("program x", &["ip vrf exec a x"]);
        assert_started("nothing", &[
            "ip",
            "ip link set e up",
            "ip -br -c=auto addr",
            "ip netns add exec",
            "ip --other link",
        ]);
        assert_started("unclear", &[
            "ip -batch /a",
            "ip -b /a",
            "ip --other netns exec a x",
            "ip $A netns exec a x",
            "ip $A",
            "ip netns $A a x",
            "ip --other a $A",
        ]);
        assert_started("unclear in other root", &["ip netns exec a", "ip netns exec a -x"]);
    }
}
