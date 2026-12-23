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
    /// Changes the kernel, mounts, disks, firmware, or what starts at boot.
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
    /// Starts, stops or changes services, the network and planned jobs.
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
    "alternatives" Packages,
    "ansible" Interpreter,
    "ansible-playbook" Interpreter,
    "apk" Packages,
    "apt" Packages,
    "apt-get" Packages,
    "aptitude" Packages,
    "ar" Writer,
    "ash" Shell,
    "at" Services,
    "augtool" Console,
    "awk" Writer,
    "base32" Reader,
    "base64" Reader,
    "bash" Shell,
    "batch" Services,
    "bpftrace" Interpreter,
    "buildah" Container,
    "bunzip2" Writer,
    "busybox" Starter,
    "bwrap" Starter,
    "byobu" Console,
    "bzcat" Reader,
    "bzip2" Writer,
    "capsh" Starter,
    "cat" Reader,
    "cc" Writer,
    "cgexec" Starter,
    "chage" Account,
    "chattr" Writer,
    "chgrp" Writer,
    "chmod" Writer,
    "chown" Writer,
    "chpasswd" Account,
    "chroot" Starter,
    "chrt" Starter,
    "chsh" Account,
    "clang" Writer,
    "cmake" Interpreter,
    "cmp" Reader,
    "comm" Reader,
    "conda" Packages,
    "coredumpctl" Pager,
    "cp" Writer,
    "cpio" Writer,
    "crontab" Services,
    "cryptsetup" Boot,
    "csh" Shell,
    "ctr" Container,
    "curl" Transfer,
    "cut" Reader,
    "dash" Shell,
    "dbclient" Transfer,
    "dbus-run-session" Starter,
    "dc" Console,
    "dd" Writer,
    "debugfs" Boot,
    "delgroup" Account,
    "deluser" Account,
    "devmem" Boot,
    "dfu-util" Boot,
    "dhclient" Services,
    "diff" Reader,
    "dmesg" Reader,
    "dmsetup" Boot,
    "dnf" Packages,
    "dnsmasq" Services,
    "doas" Switcher,
    "docker" Container,
    "docker-compose" Container,
    "dpkg" Packages,
    "dpkg-reconfigure" Packages,
    "dropbear" Services,
    "ed" Editor,
    "efibootmgr" Boot,
    "egrep" Reader,
    "emacs" Editor,
    "emerge" Packages,
    "env" Starter,
    "ex" Editor,
    "expect" Interpreter,
    "false" Harmless,
    "fdisk" Boot,
    "fgrep" Reader,
    "file" Reader,
    "find" Starter,
    "firejail" Starter,
    "firewall-cmd" Services,
    "fish" Shell,
    "flash_erase" Boot,
    "flash_eraseall" Boot,
    "flashcp" Boot,
    "flashrom" Boot,
    "flatpak" Packages,
    "flock" Starter,
    "fold" Reader,
    "ftp" Console,
    "fw_setenv" Boot,
    "fwupdmgr" Boot,
    "g++" Writer,
    "gawk" Writer,
    "gcc" Writer,
    "gdb" Console,
    "gdbserver" Starter,
    "gem" Packages,
    "git" Transfer,
    "gosu" Starter,
    "gpasswd" Account,
    "grep" Reader,
    "groupadd" Account,
    "groupdel" Account,
    "groupmod" Account,
    "grub-install" Boot,
    "guile" Interpreter,
    "gunzip" Writer,
    "gzip" Writer,
    "halt" Harmless,
    "hd" Reader,
    "head" Reader,
    "hexdump" Reader,
    "hostapd" Services,
    "hush" Shell,
    "id" Harmless,
    "ifdown" Services,
    "ifup" Services,
    "incus" Container,
    "initctl" Services,
    "insmod" Boot,
    "install" Writer,
    "invoke-rc.d" Services,
    "ionice" Starter,
    "ip" Starter,
    "ip6tables" Services,
    "ipkg" Packages,
    "iptables" Services,
    "iptables-restore" Services,
    "ipython" Interpreter,
    "irb" Interpreter,
    "java" Interpreter,
    "jed" Editor,
    "joe" Editor,
    "join" Reader,
    "journalctl" Pager,
    "jq" Reader,
    "k3s" Container,
    "kexec" Boot,
    "kmod" Boot,
    "ksh" Shell,
    "kubectl" Container,
    "ld" Writer,
    "less" Pager,
    "lftp" Console,
    "linux32" Starter,
    "linux64" Starter,
    "lldb" Console,
    "ln" Writer,
    "login" Switcher,
    "loginctl" Pager,
    "logrotate" Services,
    "losetup" Boot,
    "ltrace" Starter,
    "lua" Interpreter,
    "luajit" Interpreter,
    "lvm" Console,
    "lxc" Container,
    "lxc-attach" Container,
    "lxc-start" Container,
    "lxd" Container,
    "lynx" Console,
    "machinectl" Console,
    "mail" Console,
    "make" Interpreter,
    "man" Pager,
    "mariadb" Console,
    "mawk" Writer,
    "mc" Editor,
    "mcedit" Editor,
    "mdadm" Boot,
    "mender" Boot,
    "mg" Editor,
    "micro" Editor,
    "micropython" Interpreter,
    "minicom" Console,
    "mkdir" Writer,
    "mke2fs" Boot,
    "mkfs" Boot,
    "mknod" Writer,
    "mksh" Shell,
    "mmc" Boot,
    "modprobe" Boot,
    "monit" Services,
    "more" Pager,
    "most" Pager,
    "mount" Boot,
    "mtd" Boot,
    "mutt" Console,
    "mv" Writer,
    "mysql" Console,
    "nanddump" Reader,
    "nandwrite" Boot,
    "nano" Editor,
    "nawk" Writer,
    "nc" Transfer,
    "ncat" Transfer,
    "nerdctl" Container,
    "netcat" Transfer,
    "networkctl" Pager,
    "newgrp" Switcher,
    "newusers" Account,
    "nft" Services,
    "nginx" Services,
    "nice" Starter,
    "nix" Packages,
    "nl" Reader,
    "nmap" Transfer,
    "nmcli" Services,
    "node" Interpreter,
    "nodejs" Interpreter,
    "nohup" Starter,
    "npm" Packages,
    "npx" Starter,
    "nsenter" Starter,
    "numactl" Starter,
    "nvim" Editor,
    "nvme" Boot,
    "objcopy" Writer,
    "objdump" Reader,
    "od" Reader,
    "openocd" Boot,
    "openrc" Services,
    "openssl" Writer,
    "openvpn" Services,
    "opkg" Packages,
    "pacman" Packages,
    "pager" Pager,
    "parallel" Starter,
    "parted" Boot,
    "passwd" Account,
    "paste" Reader,
    "patch" Writer,
    "perf" Starter,
    "perl" Interpreter,
    "pg" Pager,
    "php" Interpreter,
    "pico" Editor,
    "picocom" Console,
    "pip" Packages,
    "pkexec" Switcher,
    "pkg" Packages,
    "podman" Container,
    "poweroff" Harmless,
    "pppd" Services,
    "prlimit" Starter,
    "psql" Console,
    "pwsh" Shell,
    "pypy" Interpreter,
    "python" Interpreter,
    "rauc" Boot,
    "rbash" Shell,
    "rc-service" Services,
    "rc-update" Services,
    "reboot" Harmless,
    "rlwrap" Starter,
    "rm" Writer,
    "rmmod" Boot,
    "rnano" Editor,
    "rpm" Packages,
    "rsync" Transfer,
    "ruby" Interpreter,
    "run-parts" Services,
    "runc" Container,
    "runcon" Starter,
    "runuser" Switcher,
    "rview" Editor,
    "rvim" Editor,
    "scp" Transfer,
    "screen" Console,
    "script" Console,
    "sed" Writer,
    "sensible-editor" Editor,
    "sensible-pager" Pager,
    "service" Services,
    "setarch" Starter,
    "setcap" Writer,
    "setfacl" Writer,
    "setfattr" Writer,
    "setpriv" Starter,
    "setsid" Starter,
    "sfdisk" Boot,
    "sftp" Transfer,
    "sg" Switcher,
    "sgdisk" Boot,
    "sh" Shell,
    "shutdown" Harmless,
    "snap" Packages,
    "socat" Transfer,
    "sort" Writer,
    "split" Writer,
    "sponge" Writer,
    "sqlite3" Console,
    "ssh" Transfer,
    "sshd" Services,
    "start-stop-daemon" Starter,
    "stdbuf" Starter,
    "strace" Starter,
    "strings" Reader,
    "su" Switcher,
    "su-exec" Starter,
    "su-rs" Switcher,
    "sudo" Switcher,
    "sudo-rs" Switcher,
    "sulogin" Switcher,
    "supervisorctl" Console,
    "sv" Services,
    "svc" Services,
    "swupdate" Boot,
    "sync" Harmless,
    "sysctl" Boot,
    "systemctl" Services,
    "systemd-nspawn" Container,
    "systemd-run" Starter,
    "sysupgrade" Boot,
    "tac" Reader,
    "tail" Reader,
    "tar" Writer,
    "taskset" Starter,
    "tc" Services,
    "tclsh" Interpreter,
    "tcpdump" Transfer,
    "tcsh" Shell,
    "tee" Writer,
    "telnet" Console,
    "telnetd" Services,
    "tftp" Transfer,
    "tig" Console,
    "time" Starter,
    "timeout" Starter,
    "tmux" Console,
    "touch" Writer,
    "toybox" Starter,
    "true" Harmless,
    "truncate" Writer,
    "tshark" Transfer,
    "ubiattach" Boot,
    "ubiformat" Boot,
    "ubimkvol" Boot,
    "ubiupdatevol" Boot,
    "ubus" Services,
    "uci" Services,
    "ucode" Interpreter,
    "udhcpc" Services,
    "ufw" Services,
    "uhttpd" Services,
    "umount" Boot,
    "uniq" Reader,
    "unshare" Starter,
    "unxz" Writer,
    "unzip" Writer,
    "update-alternatives" Packages,
    "update-rc.d" Services,
    "uptime" Harmless,
    "useradd" Account,
    "userdel" Account,
    "usermod" Account,
    "vi" Editor,
    "view" Editor,
    "vigr" Editor,
    "vim" Editor,
    "vimdiff" Editor,
    "vipw" Editor,
    "virsh" Console,
    "visudo" Editor,
    "w3m" Console,
    "watch" Starter,
    "wc" Reader,
    "wg" Services,
    "wg-quick" Services,
    "wget" Transfer,
    "whoami" Harmless,
    "wish" Interpreter,
    "wpa_cli" Services,
    "wpa_supplicant" Services,
    "xargs" Starter,
    "xbps-install" Packages,
    "xxd" Writer,
    "xz" Writer,
    "xzcat" Reader,
    "yash" Shell,
    "yum" Packages,
    "zcat" Reader,
    "zgrep" Reader,
    "zile" Editor,
    "zip" Writer,
    "zless" Pager,
    "zsh" Shell,
    "zstd" Writer,
    "zypper" Packages,
}

/// Programs that lead to full rights even if the rule allows no arguments: they start a
/// shell or a pager then, or read what to do from the user.
const ALONE: [&str; 9] = [
    "batch", "crontab", "linux32", "linux64", "nsenter", "openssl", "setarch", "systemctl",
    "unshare",
];

/// Directories in which a name means the program of the table. In another one it can be
/// a script of the maker. Names without a directory occur in `doas.conf`.
const USUAL: [&str; 5] = ["", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/"];

/// Endings that say the language of a script. Other ones, as in `vim.tiny` or
/// `mkfs.ext4`, name a variant of the program.
const SCRIPTS: [&str; 13] = [
    "awk", "bash", "cgi", "js", "ksh", "lua", "php", "pl", "py", "rb", "sh", "tcl", "zsh",
];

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

    fn has_word(&self, names: &[&str]) -> bool {
        self.words()
            .any(|word| names.iter().any(|name| name.as_bytes() == word))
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
    let (directory, name) = split(path);
    if name.iter().all(|&b| b == b'*') {
        // Also for a path that ends in a slash.
        return Right::Directory;
    }
    if !has_wildcard(name) {
        let right = find(name).map_or(Right::Unknown, |entry| judge(entry, command));
        return if USUAL.iter().any(|usual| usual.as_bytes() == directory) {
            right
        } else {
            Right::Unknown.worse(right)
        };
    }
    // `python3*` fits no name of the table, but what stands in front of the wildcard
    // is one.
    let start = name
        .split(|b| matches!(b, b'*' | b'?' | b'['))
        .next()
        .and_then(find);
    TABLE
        .iter()
        .filter(|entry| matches(name, entry.name.as_bytes()))
        .chain(start)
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

/// The entry for a name, also for one with a version such as `python3.11` or with a
/// variant such as `vim.tiny`.
fn find(name: &[u8]) -> Option<&'static Entry> {
    let exact = |name: &[u8]| TABLE.iter().find(|entry| entry.name.as_bytes() == name);
    let without_version = || {
        let is_version = |b: u8| b.is_ascii_digit() || matches!(b, b'.' | b'-');
        let end = name.iter().rposition(|&b| !is_version(b))?;
        exact(name.get(..=end)?)
    };
    let without_variant = || {
        let mut parts = name.splitn(2, |&b| b == b'.');
        let start = parts.next()?;
        let ending = parts.next()?;
        if SCRIPTS.iter().any(|script| script.as_bytes() == ending) {
            return None;
        }
        exact(start)
    };
    exact(name).or_else(|| {
        without_version()
            .or_else(without_variant)
            // Nothing is known about `sync2`.
            .filter(|entry| entry.category != Category::Harmless)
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
        Category::Pager if shape == Shape::Fixed && command.has_word(&["--no-pager"]) => review,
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
            Shape::Nothing if !ALONE.contains(&entry.name) => Right::Nothing,
            Shape::Fixed => fixed(entry, command),
            _ => full,
        },
        Category::Account => match shape {
            Shape::Fixed if !command.words().all(is_option) => review,
            _ => full,
        },
        Category::Switcher => match shape {
            Shape::Fixed if command.words().all(is_option) => full,
            // These take the name of a program without an option in front of it.
            Shape::Fixed if matches!(entry.name, "doas" | "pkexec" | "sudo" | "sudo-rs") => {
                started(entry, command)
            }
            Shape::Fixed => review,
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
                // The program can stand behind an option.
                _ if !has_script && entry.category == Category::Shell => started(entry, command),
                _ => review,
            }
        }
        Category::Starter => match shape {
            Shape::Nothing if !ALONE.contains(&entry.name) => Right::Nothing,
            Shape::Fixed => started(entry, command),
            _ => full,
        },
    }
}

/// Whether these arguments open an editor or a pager.
fn opens_editor(name: &str, command: &Invocation) -> bool {
    let has_pager = !command.has_word(&["--no-pager"]);
    match name {
        "crontab" => command.has_word(&["-e"]),
        "git" => has_pager && command.has_word(&["diff", "help", "log", "show"]),
        "systemctl" => {
            let is_shown = command.has_word(&["cat", "help", "show", "status"])
                || command.words().any(|word| word.starts_with(b"list-"))
                // A list of all units.
                || command.words().all(|word| word.starts_with(b"-"));
            has_pager && is_shown || command.has_word(&["edit"])
        }
        _ => false,
    }
}

/// A program that changes the system, with fixed arguments.
fn fixed(entry: &'static Entry, command: &Invocation) -> Right {
    let decides = |word: &[u8]| word.starts_with(b"/") && is_sensitive(word);
    let has_sensitive = command.words().any(decides);
    let is_input_written = matches!(entry.name, "sponge" | "tee") && has_sensitive;
    if is_input_written || opens_editor(entry.name, command) {
        return Right::Program(entry.name);
    }
    // What users have prepared gets into the system.
    let is_taken_over = match entry.category {
        Category::Transfer | Category::Writer => has_sensitive,
        // Devices are often mounted in such a directory.
        _ => !matches!(entry.name, "mount" | "umount"),
    };
    if is_taken_over && command.words().any(is_writable) {
        Right::Writable
    } else {
        Right::Review(entry.name)
    }
}

/// Looks for a shell or an editor among the arguments of a program that starts others.
fn started(entry: &'static Entry, command: &Invocation) -> Right {
    let mut words = command.words();
    // The first name behind these is that of a lock file or a user.
    let mut is_other = matches!(entry.name, "flock" | "gosu" | "su-exec");
    // `find` starts only what stands behind such an option.
    let mut is_searching = entry.name == "find";
    while let Some(word) = words.next() {
        if word.starts_with(b"-") {
            let starts = [&b"-exec"[..], b"-execdir", b"-ok", b"-okdir"];
            is_searching &= !starts.contains(&word);
            continue;
        }
        if is_searching {
            continue;
        }
        if is_other {
            is_other = false;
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
    if starts_shell(entry.name, command) {
        Right::Program(entry.name)
    } else {
        Right::Review(entry.name)
    }
}

/// Whether the arguments name no program, and a shell starts instead.
fn starts_shell(name: &str, command: &Invocation) -> bool {
    let mut names = command.words().filter(|word| !word.starts_with(b"-"));
    match name {
        "capsh" => command.has_word(&["--"]),
        // The first name is that of a directory or a processor.
        "chroot" | "setarch" => names.nth(1).is_none(),
        "linux32" | "linux64" | "nsenter" | "unshare" => {
            names.all(|word| word.iter().all(u8::is_ascii_digit))
        }
        _ => false,
    }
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
        assert!(ALONE.iter().all(|name| find(name.as_bytes()).is_some()));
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
    fn names() {
        for (path, args, right) in [
            // The name alone does not make a program harmless.
            ("/opt/bin/sync", "", Right::Unknown),
            ("/opt/bin/cat", "/var/log/a", Right::Unknown),
            ("/opt/bin/vi", "", Right::Program("vi")),
            ("/usr/bin/sync2", "", Right::Unknown),
            ("reboot", "", Right::Nothing),
            ("/usr/bin/vim.tiny", "", Right::Program("vim")),
            ("/usr/bin/su.sh", "", Right::Unknown),
            ("/sbin/mkfs.ext4", "/dev/sda1", Right::Review("mkfs")),
            ("/usr/bin/python3*", "", Right::Program("python")),
            ("/usr/bin/vim.*", "", Right::Program("vim")),
        ] {
            assert!(assess(&command(path, args)) == right, "{path} {args}");
        }
    }

    #[test]
    fn fixed_arguments() {
        for (name, args, right) in [
            ("find", "/tmp -delete", Right::Review("find")),
            ("find", "/srv -exec vi", Right::Program("vi")),
            ("find", "/srv -exec /tmp/a", Right::Writable),
            ("systemctl", "status web", Right::Program("systemctl")),
            ("systemctl", "--no-pager status web", Right::Review("systemctl")),
            ("systemctl", "--no-pager edit web", Right::Program("systemctl")),
            ("systemctl", "--failed", Right::Program("systemctl")),
            ("systemctl", "restart web", Right::Review("systemctl")),
            ("systemctl", "\"\"", Right::Program("systemctl")),
            ("journalctl", "-u web", Right::Program("journalctl")),
            ("journalctl", "--no-pager -u web", Right::Review("journalctl")),
            ("crontab", "-e", Right::Program("crontab")),
            ("crontab", "-l", Right::Review("crontab")),
            ("git", "log", Right::Program("git")),
            ("git", "pull", Right::Review("git")),
            ("chroot", "/srv/x", Right::Program("chroot")),
            ("chroot", "/srv/x /opt/tool", Right::Review("chroot")),
            ("nsenter", "-t 1 -m", Right::Program("nsenter")),
            ("nsenter", "-t 1 -m /opt/tool", Right::Review("nsenter")),
            ("unshare", "\"\"", Right::Program("unshare")),
            ("sh", "-c vi", Right::Program("vi")),
            ("sh", "-c /opt/tool", Right::Review("sh")),
            ("tee", "/etc/passwd", Right::Program("tee")),
            ("tee", "-a /etc/motd", Right::Review("tee")),
            ("cp", "/tmp/a /etc/passwd", Right::Writable),
            ("cp", "/etc/motd /tmp/a", Right::Review("cp")),
            ("dpkg", "-i /tmp/a.deb", Right::Writable),
            ("mount", "/dev/sda1 /media/usb", Right::Review("mount")),
            ("sudo", "vi /a", Right::Program("vi")),
            ("gosu", "mysql /opt/tool", Right::Review("gosu")),
        ] {
            let path = std::format!("/usr/bin/{name}");
            assert!(assess(&command(&path, args)) == right, "{name} {args}");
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
