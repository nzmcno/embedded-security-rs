//! Which programs lead to full rights when they run as root.
//!
//! The table is this crate's own, from general knowledge of what these programs are
//! for. It says that a program leads to more rights, not how.

use crate::path::{has_wildcard, is_indirect, is_secret, is_sensitive, is_writable, matches, split};
use crate::policy::{Program, Version};
use crate::text::{Buffer, Shape};

/// Why a program is in the table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Category {
    /// Changes accounts, passwords or groups. Without arguments, `passwd` changes the
    /// password of root.
    Account,
    /// Changes the kernel, mounts, or what starts at boot.
    Boot,
    /// Reads commands from the user, among them ones that start other programs.
    Console,
    /// Starts containers, which see the files of the host if asked to.
    Container,
    /// Edits any file and starts other programs.
    Editor,
    /// Gives no rights.
    Harmless,
    /// Runs programs in its own language.
    Interpreter,
    /// Installs files, runs their scripts, or replaces programs.
    Packages,
    /// Shows text and starts other programs on request.
    Pager,
    /// Shows any file.
    Reader,
    /// Starts, stops or changes services and planned jobs.
    Services,
    Shell,
    /// Starts the program that its arguments name.
    Starter,
    /// Continues as another user, root unless told otherwise.
    Switcher,
    /// Copies files over the network, runs scripts or opens connections.
    Transfer,
    /// Writes, moves, unpacks or removes any file, or changes its rights.
    Writer,
}

struct Entry {
    name: &'static str,
    category: Category,
}

macro_rules! table {
    ($($name:literal $category:ident,)*) => {
        /// In alphabetical order.
        const TABLE: &[Entry] = &[$(Entry { name: $name, category: Category::$category },)*];
    };
}

table! {
    "7z" Writer,
    "addgroup" Account,
    "adduser" Account,
    "apk" Packages,
    "apt" Packages,
    "apt-get" Packages,
    "ar" Writer,
    "ash" Shell,
    "at" Services,
    "awk" Writer,
    "base64" Reader,
    "bash" Shell,
    "busybox" Starter,
    "bzip2" Writer,
    "cat" Reader,
    "chgrp" Writer,
    "chmod" Writer,
    "chown" Writer,
    "chpasswd" Account,
    "chroot" Starter,
    "chrt" Starter,
    "chsh" Account,
    "cp" Writer,
    "cpio" Writer,
    "crontab" Services,
    "csh" Shell,
    "ctr" Container,
    "curl" Transfer,
    "cut" Reader,
    "dash" Shell,
    "dd" Writer,
    "debugfs" Boot,
    "deluser" Account,
    "diff" Reader,
    "dmesg" Reader,
    "dnf" Packages,
    "dnsmasq" Services,
    "doas" Switcher,
    "docker" Container,
    "dpkg" Packages,
    "ed" Editor,
    "emacs" Editor,
    "env" Starter,
    "ex" Editor,
    "expect" Interpreter,
    "false" Harmless,
    "find" Writer,
    "fish" Shell,
    "flash_erase" Boot,
    "flashcp" Boot,
    "flock" Starter,
    "ftp" Console,
    "fw_setenv" Boot,
    "gawk" Writer,
    "gcc" Writer,
    "gdb" Console,
    "gdbserver" Starter,
    "git" Transfer,
    "gpasswd" Account,
    "grep" Reader,
    "groupadd" Account,
    "groupmod" Account,
    "gunzip" Writer,
    "gzip" Writer,
    "halt" Harmless,
    "head" Reader,
    "hexdump" Reader,
    "id" Harmless,
    "insmod" Boot,
    "install" Writer,
    "ionice" Starter,
    "ip" Starter,
    "ipkg" Packages,
    "journalctl" Pager,
    "kexec" Boot,
    "ksh" Shell,
    "less" Pager,
    "ln" Writer,
    "login" Switcher,
    "logrotate" Services,
    "lua" Interpreter,
    "lxc" Container,
    "mail" Console,
    "make" Interpreter,
    "man" Pager,
    "mawk" Writer,
    "mc" Editor,
    "micropython" Interpreter,
    "mknod" Writer,
    "mksh" Shell,
    "modprobe" Boot,
    "more" Pager,
    "most" Pager,
    "mount" Boot,
    "mtd" Boot,
    "mutt" Console,
    "mv" Writer,
    "mysql" Console,
    "nandwrite" Boot,
    "nano" Editor,
    "nc" Transfer,
    "ncat" Transfer,
    "netcat" Transfer,
    "newgrp" Switcher,
    "nice" Starter,
    "nmap" Transfer,
    "node" Interpreter,
    "nohup" Starter,
    "nsenter" Starter,
    "nvim" Editor,
    "od" Reader,
    "openocd" Boot,
    "openssl" Writer,
    "openvpn" Services,
    "opkg" Packages,
    "pacman" Packages,
    "passwd" Account,
    "perl" Interpreter,
    "pg" Pager,
    "php" Interpreter,
    "pico" Editor,
    "pip" Packages,
    "pkexec" Switcher,
    "pkg" Packages,
    "podman" Container,
    "poweroff" Harmless,
    "psql" Console,
    "python" Interpreter,
    "rc-service" Services,
    "rc-update" Services,
    "reboot" Harmless,
    "rm" Writer,
    "rpm" Packages,
    "rsync" Transfer,
    "ruby" Interpreter,
    "run-parts" Services,
    "runuser" Switcher,
    "scp" Transfer,
    "screen" Console,
    "script" Console,
    "sed" Writer,
    "service" Services,
    "setarch" Starter,
    "setcap" Writer,
    "setfacl" Writer,
    "setpriv" Starter,
    "setsid" Starter,
    "sftp" Transfer,
    "sh" Shell,
    "shutdown" Harmless,
    "snap" Packages,
    "socat" Transfer,
    "sort" Writer,
    "sqlite3" Console,
    "ssh" Transfer,
    "stdbuf" Starter,
    "strace" Starter,
    "strings" Reader,
    "su" Switcher,
    "sudo" Switcher,
    "sync" Harmless,
    "sysctl" Boot,
    "systemctl" Services,
    "systemd-run" Starter,
    "sysupgrade" Boot,
    "tac" Reader,
    "tail" Reader,
    "tar" Writer,
    "taskset" Starter,
    "tclsh" Interpreter,
    "tcpdump" Transfer,
    "tcsh" Shell,
    "tee" Writer,
    "telnet" Console,
    "tftp" Transfer,
    "time" Starter,
    "timeout" Starter,
    "tmux" Console,
    "toybox" Starter,
    "true" Harmless,
    "ubiupdatevol" Boot,
    "uniq" Reader,
    "unshare" Starter,
    "unzip" Writer,
    "update-alternatives" Packages,
    "uptime" Harmless,
    "useradd" Account,
    "userdel" Account,
    "usermod" Account,
    "vi" Editor,
    "view" Editor,
    "vigr" Editor,
    "vim" Editor,
    "vipw" Editor,
    "visudo" Editor,
    "watch" Starter,
    "wget" Transfer,
    "whoami" Harmless,
    "wish" Interpreter,
    "xargs" Starter,
    "xxd" Writer,
    "xz" Writer,
    "yum" Packages,
    "zip" Writer,
    "zsh" Shell,
    "zypper" Packages,
}

/// What a command gives to the person who may run it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Right {
    /// Nothing that matters.
    Nothing,
    /// Not in the table.
    Unknown,
    /// Depends on the fixed arguments.
    Review(&'static str),
    /// Any file, or one that holds secrets, can be read.
    Reads(&'static str),
    NotJudged,
    /// All of the following are full rights.
    Directory,
    Writable,
    Edit,
    EditVersion,
    Program(&'static str),
    Everything,
}

impl Right {
    pub(crate) const fn is_full(self) -> bool {
        matches!(
            self,
            Self::Directory
                | Self::Writable
                | Self::Edit
                | Self::EditVersion
                | Self::Program(_)
                | Self::Everything
        )
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Nothing => 0,
            Self::Unknown => 1,
            Self::Review(_) => 2,
            Self::Reads(_) => 3,
            Self::NotJudged => 4,
            _ => 5,
        }
    }

    /// The more serious one of two, the first one if they are equal.
    pub(crate) const fn worse(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// A command with its arguments, separated by blanks. Both can contain wildcards.
pub(crate) struct Invocation {
    pub(crate) path: Buffer,
    pub(crate) args: Buffer,
    pub(crate) shape: Shape,
}

impl Invocation {
    fn words(&self) -> impl Iterator<Item = &[u8]> + Clone + '_ {
        self.args
            .text()
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|word| !word.is_empty())
    }

    /// Arguments that do not fit into the buffer count as free ones.
    fn shape(&self) -> Shape {
        if self.args.is_cut() {
            Shape::Open
        } else {
            self.shape
        }
    }
}

pub(crate) fn assess(command: &Invocation) -> Right {
    let path = command.path.text();
    if command.path.is_cut() || is_indirect(path) {
        return Right::NotJudged;
    }
    if is_writable(path) {
        return Right::Writable;
    }
    let (_, name) = split(path);
    if name.iter().all(|&b| b == b'*') {
        // Also for a path that ends in a slash.
        return Right::Directory;
    }
    if !has_wildcard(name) {
        return find(name).map_or(Right::Unknown, |entry| judge(entry, command));
    }
    TABLE
        .iter()
        .filter(|entry| matches(name, entry.name.as_bytes()))
        .map(|entry| judge(entry, command))
        .fold(Right::Unknown, Right::worse)
}

/// `sudoedit` with these files.
pub(crate) fn assess_edit(command: &Invocation, program: Program) -> Right {
    match command.shape() {
        Shape::Nothing => Right::Nothing,
        Shape::Any | Shape::Regex => Right::Edit,
        Shape::Fixed | Shape::Open => {
            if command
                .words()
                .any(|file| !file.starts_with(b"/") || is_sensitive(file) || is_writable(file))
                || command.args.is_cut()
            {
                Right::Edit
            } else if program
                .may_be_within(Version::new(1, 8, 0, 0), Version::new(1, 9, 12, 1))
            {
                Right::EditVersion
            } else {
                Right::Review("sudoedit")
            }
        }
    }
}

/// The entry for a name, also for one with a version such as `python3.11`.
fn find(name: &[u8]) -> Option<&'static Entry> {
    let exact = |name: &[u8]| TABLE.iter().find(|entry| entry.name.as_bytes() == name);
    exact(name).or_else(|| {
        let is_version = |b: u8| b.is_ascii_digit() || matches!(b, b'.' | b'-');
        let end = name.iter().rposition(|&b| !is_version(b))?;
        exact(name.get(..=end)?)
    })
}

/// Whether the word only changes how a shell or `su` starts.
fn is_option(word: &[u8]) -> bool {
    word.starts_with(b"-") || word == b"root"
}

fn judge(entry: &'static Entry, command: &Invocation) -> Right {
    let full = Right::Program(entry.name);
    let review = Right::Review(entry.name);
    let shape = command.shape();
    match entry.category {
        Category::Harmless => Right::Nothing,
        Category::Console | Category::Editor | Category::Pager => full,
        Category::Reader => match shape {
            Shape::Nothing => Right::Nothing,
            Shape::Fixed if !command.words().any(is_secret) => Right::Nothing,
            _ => Right::Reads(entry.name),
        },
        Category::Boot
        | Category::Container
        | Category::Packages
        | Category::Services
        | Category::Transfer
        | Category::Writer => match shape {
            Shape::Nothing => Right::Nothing,
            Shape::Fixed => review,
            _ => full,
        },
        Category::Account | Category::Switcher => match shape {
            Shape::Fixed if !command.words().all(is_option) => review,
            _ => full,
        },
        Category::Interpreter | Category::Shell => {
            // The first word is a script unless it is an option. What stands behind
            // it goes to the script.
            let has_script = command
                .words()
                .next()
                .is_some_and(|word| !is_option(word) && !has_wildcard(word));
            match shape {
                Shape::Any | Shape::Nothing | Shape::Regex => full,
                Shape::Open if !has_script => full,
                Shape::Fixed if command.words().all(is_option) => full,
                _ if command.words().any(is_writable) => Right::Writable,
                _ => review,
            }
        }
        Category::Starter => match shape {
            Shape::Nothing => Right::Nothing,
            Shape::Fixed => started(entry, command),
            _ => full,
        },
    }
}

/// Looks for a shell or an editor among the arguments of a program that starts others.
fn started(entry: &'static Entry, command: &Invocation) -> Right {
    let mut words = command.words();
    // The first name behind `flock` is that of a lock file.
    let mut is_lock = entry.name == "flock";
    while let Some(word) = words.next() {
        if word.starts_with(b"-") {
            continue;
        }
        if is_lock {
            is_lock = false;
            continue;
        }
        if is_writable(word) {
            return Right::Writable;
        }
        let (_, name) = split(word);
        let Some(inner) = find(name) else {
            continue;
        };
        let is_full = match inner.category {
            Category::Console | Category::Editor | Category::Pager => true,
            Category::Account | Category::Switcher | Category::Interpreter | Category::Shell => {
                words.clone().all(is_option)
            }
            _ => false,
        };
        if is_full {
            return Right::Program(inner.name);
        }
    }
    Right::Review(entry.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(path: &str, args: &str) -> Invocation {
        let shape = match args {
            "" => Shape::Any,
            "\"\"" => Shape::Nothing,
            _ if has_wildcard(args.as_bytes()) => Shape::Open,
            _ => Shape::Fixed,
        };
        Invocation {
            path: Buffer::command(path.as_bytes()),
            args: Buffer::command(args.as_bytes()),
            shape,
        }
    }

    #[test]
    fn table_is_sorted() {
        assert!(TABLE.windows(2).all(|pair| pair[0].name < pair[1].name));
    }

    #[test]
    fn rights() {
        for (path, args, right) in [
            ("/usr/bin/vi", "/etc/motd", Right::Program("vi")),
            ("/usr/bin/python3.11", "", Right::Program("python")),
            ("/usr/bin/python3", "/opt/a.py", Right::Review("python")),
            ("/usr/bin/python3", "/opt/a.py *", Right::Review("python")),
            ("/usr/bin/python3", "-m *", Right::Program("python")),
            ("/bin/sh", "/tmp/a.sh", Right::Writable),
            ("/bin/su", "-", Right::Program("su")),
            ("/bin/su", "bob", Right::Review("su")),
            ("/bin/cp", "", Right::Program("cp")),
            ("/bin/cp", "\"\"", Right::Nothing),
            ("/bin/cp", "/a /b", Right::Review("cp")),
            ("/bin/cat", "", Right::Reads("cat")),
            ("/bin/cat", "/etc/shadow", Right::Reads("cat")),
            ("/bin/cat", "/var/log/a", Right::Nothing),
            ("/usr/bin/env", "A=1 bash", Right::Program("bash")),
            ("/bin/busybox", "sh /opt/a", Right::Review("busybox")),
            ("/usr/bin/flock", "/run/lock/a vi /b", Right::Program("vi")),
            ("/usr/bin/timeout", "5 /tmp/a", Right::Writable),
            ("/sbin/reboot", "", Right::Nothing),
            ("/opt/tool", "", Right::Unknown),
            ("/opt/tools/", "", Right::Directory),
            ("/usr/bin/*", "", Right::Directory),
            ("/usr/bin/v*", "", Right::Program("vi")),
            ("/usr/bin/re*", "", Right::Unknown),
            ("/home/bob/a", "", Right::Writable),
            ("/usr/../tmp/a", "", Right::NotJudged),
        ] {
            assert!(assess(&command(path, args)) == right, "{path} {args}");
        }
    }

    #[test]
    fn files_to_edit() {
        let new = Program::Sudo(Version::new(1, 9, 12, 2));
        let old = Program::Sudo(Version::new(1, 9, 12, 1));
        assert!(assess_edit(&command("", ""), new) == Right::Edit);
        assert!(assess_edit(&command("", "/etc/motd"), new) == Right::Review("sudoedit"));
        assert!(assess_edit(&command("", "/etc/motd"), old) == Right::EditVersion);
        assert!(assess_edit(&command("", "/etc/pass*"), new) == Right::Edit);
        assert!(assess_edit(&command("", "\"\""), old) == Right::Nothing);
    }

    #[test]
    fn long_arguments_count_as_free() {
        let mut long = command("/bin/cp", "/a");
        for _ in 0..crate::text::BUFFER {
            long.args.push(b'a');
        }
        assert!(assess(&long) == Right::Program("cp"));
    }
}
