# embedded-sec-systemd-unit-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks a systemd service or socket unit of your own embedded Linux image, together with its drop-in files, before you release it. It reports shells at the console without a login, automatic logins, telnet and other clear text services, who can reach a socket, programs in places where others can write, protections that a later line cancels, and text that looks like a password. You supply the content of the files as bytes. The crate opens no files, starts nothing and makes no network connections.

It is the companion of [`embedded-sec-init-service-audit`](../embedded-sec-init-service-audit), which does the same for BusyBox init and inetd, and of [`embedded-sec-account-file-audit`](../embedded-sec-account-file-audit), which checks the accounts behind a login.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## No text in findings

Unit files can contain passwords and names. A finding has a kind, a severity, the position of the file and a line number, and **no text from the files**. `Debug` of the input shows only sizes. The input itself still contains everything, so do not log it or attach it to a report.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_systemd_unit_audit::{
    audit_unit, Activation, ImagePurpose, Protection, ProtectionState, Severity, Unit, UnitKind,
};

let files: [&[u8]; 2] = [
    b"[Service]\nExecStart=/usr/bin/gateway\nNoNewPrivileges=yes\n",
    b"[Service]\nExecStart=\nExecStart=/bin/sh\nStandardInput=tty\nNoNewPrivileges=no\n",
];
let unit = Unit::new(UnitKind::Service, &files, Activation::Started);
let report = audit_unit::<64>(&unit, ImagePurpose::Release);
for finding in report.iter() {
    println!("{finding}");
}
assert_eq!(report.highest_severity(), Some(Severity::High));
assert_eq!(
    report.protections().state(Protection::NoNewPrivileges),
    ProtectionState::Cancelled
);
```

- **`files`**: the unit file first, then its drop-in files in the order in which systemd applies them. The order decides the result, and the crate cannot check it. In short: all `*.conf` files from the `.d` directories of the unit, sorted by file name. Of files with the same name only one counts: `/etc` goes before `/run`, and `/run` before `/usr/lib`. An empty drop-in file therefore switches off the files with the same name in the other directories: do not supply those. The complete rules, also for aliases, templates (`foo@.service.d`), name prefixes (`foo-.service.d`) and whole types (`service.d`, whose files count less than those of the unit), are in systemd.unit(5). `systemctl cat` shows the files in this order on a running device.
- **`Activation`**: a unit file does not say whether it is started. Links in `.wants` directories, other units, timers, sockets and generators decide. `NotStarted` limits findings about what the unit does to Low, because the unit is still in the image: root or the kernel command line can start it. `Unknown` is judged like `Started`.
- **`ImagePurpose`** is your statement too. `Development` turns findings about access at the console into Info.
- `Report<N>` stores the first `N` findings. Look at `dropped()`. `highest_severity()` and `count()` include dropped ones. `visit_findings` passes on all findings without storing them.
- `protections()` gives the state of 30 settings: not set, off, cancelled, on, implied by another setting, or unclear. This is no rating.

An empty report means that none of these checks found anything. It does not mean that the unit is safe.

## Findings

Severities are this crate's own judgement. Sources and reading rules, with **the rule for repeated keys**, are in [`specifications/systemd-unit-audit.md`](../../specifications/systemd-unit-audit.md).

### Console and logins

High findings of this table are Info for `ImagePurpose::Development`; `SUA-LOGIN-PROGRAM` is too.

| Code | Severity | Meaning |
|---|---|---|
| `SUA-CONSOLE-SHELL` | High | A shell without a login: with `StandardInput=tty` or similar, with the name of a terminal in its command text, or instead of the login program of a getty |
| `SUA-AUTOLOGIN` | High | getty or login logs a user in without a password, by an option or by the credentials `agetty.autologin` and `login.noauth` in `SetCredential` |
| `SUA-SULOGIN-FORCE` | High | `sulogin --force` or `SYSTEMD_SULOGIN_FORCE=1`: a root shell without a password if the root account is locked |
| `SUA-LOGIN-PROGRAM` | Medium | getty or telnetd starts something else than `login`. For telnetd it is Medium in every image |
| `SUA-CONSOLE-LOGIN` | Info | A login at a terminal. It is as good as the accounts |
| `SUA-NO-INPUT` | Info | A shell without a command whose input is `/dev/null`, the default. It ends at once |

### Network and sockets

| Code | Severity | Meaning |
|---|---|---|
| `SUA-NET-SHELL` | High | A shell without a login on a socket (`StandardInput=socket` or `fd`), or in the same command text as `nc`, `socat` or `/dev/tcp/` |
| `SUA-CLEAR-TEXT` | High: telnet, rsh, rlogin, rexec, login on a socket. Medium: FTP, TFTP. Low: finger | Found by the program in a service, and by the usual port in a socket unit, also on loopback |
| `SUA-DEBUG` | High | `gdbserver`, `lldb-server`, `adbd`, `tcf-agent`, `frida-server`, `openocd`, `iperf` |
| `SUA-NET-TOOL` | Medium | `nc`, `socat` and similar, without a shell in the arguments |
| `SUA-SMALL-SERVICE` | Medium over UDP, Low over TCP | Port of echo, discard, chargen, daytime or time |
| `SUA-INETD` | Info | `inetd` is started. Audit `/etc/inetd.conf` with `init-service-audit` |
| `SUA-INETD-CONFIG` | Medium | inetd is started with another file, or with files that are not those of the image (`RootDirectory`, `chroot`, `nsenter -m` and similar) |
| `SUA-LISTEN-ALL` | Low | All addresses. The finding says over which versions of IP. A port alone means IPv6 and usually IPv4 too, unless `BindIPv6Only` or the kernel setting `bindv6only` says otherwise |
| `SUA-LISTEN-ADDRESS` | Low | One network address |
| `SUA-LISTEN-LOOPBACK` | Info | Programs on the device only |
| `SUA-LISTEN-VSOCK` | Low | Virtual machines or their host |
| `SUA-LISTEN-LOCAL` | Low, or Info if `SocketMode` keeps others out | A socket, FIFO or message queue with a path. The default mode 0666 lets every user connect. The rights of the directory were not looked at |
| `SUA-LISTEN-ABSTRACT` | Low | A local socket without a path. It has no file permissions |
| `SUA-SOCKET-PLACE` | Low | The path is in a directory in which others can write |
| `SUA-LISTEN-OTHER` | Info | Netlink, a special file or USB |
| `SUA-ADDRESS` | Medium | The address was not understood. It may be open to the network |
| `SUA-FREE-BIND` | Info | `FreeBind` is on |
| `SUA-NO-ADDRESS` | Medium | A socket unit without an address |
| `SUA-STARTS-SERVICE` | Info | Audit the service too. With `Accept=yes` it is the template `name@.service` |

### What is started

| Code | Severity | Meaning |
|---|---|---|
| `SUA-WRITABLE` | High | A program, script, library path, environment file or root directory below `/tmp`, `/var/tmp`, `/usr/tmp`, `/dev/shm`, `/dev/mqueue`, `/run/shm`, `/run/lock`, `/run/user` or `/var/lock` |
| `SUA-SCRIPT` | Info | A script is started. **What it does was not checked** |
| `SUA-PROGRAM` | Info | A program that was not judged, or an otherwise harmless one that runs behind a socket or with files that are not those of the image |
| `SUA-UNCLEAR` | Medium | The command could not be followed: a variable or specifier as the program or script, quotes that systemd may read differently, too much nesting, variables among the options of a getty, an unknown option or a missing program behind `nice`, `sudo` and similar, another program than a shell behind `su -s`, any use of `firejail`, `systemd-run`, `run0`, `sg` or `newgrp`. Also a credential from elsewhere that may switch off the password of a login: `ImportCredential=agetty.*` in usual getty units gives this finding |
| `SUA-PREFIX` | Low | `+` runs a command with full privileges, `!` and `!!` leave the change of user to the program |
| `SUA-ERRORS` | Info | `-` hides that the command failed |
| `SUA-NO-COMMAND`, `SUA-SEVERAL` | Medium | No `ExecStart` and no `ExecStop`; several start commands without `Type=oneshot` |
| `SUA-ENV-FILE` | Info | Variables from a file that was not evaluated |
| `SUA-OTHER-ROOT` | Info | `RootDirectory` or similar: the programs are not those of the image |

### Protections and secrets

| Code | Severity | Meaning |
|---|---|---|
| `SUA-CANCELLED` | Medium | A protection was on, and this line switches it off |
| `SUA-WIDENED` | Low | A later line adds to an allowed list in another file, removes from a denied one, or sets a weaker level |
| `SUA-PROTECTION-UNCLEAR` | Medium | The value was not understood, or another setting contradicts it |
| `SUA-OFF` | Info | The value without protection is stated |
| `SUA-NO-PROTECTION` | Info | None of the known protections is used, apart from the user |
| `SUA-ROOT` | Info, Medium with `StandardInput=socket` | The service is started as root. Its command may change the user afterwards, for example with `su-exec`; that is not taken into account |
| `SUA-CAPABILITIES` | Low, Medium for a list with `~` | `AmbientCapabilities` gives the program additional rights |
| `SUA-EXCEPTION` | Low: `PermissionsStartOnly`, `RootDirectoryStartOnly`. Info: `ReadWritePaths`, `ExecPaths`, `BindPaths`, `DeviceAllow`, `Delegate`, `DelegateNamespaces`, `OpenFile` | Protections apply to `ExecStart` only, or the setting gives more access than they leave. It was not judged. Every such line is reported, also if a later one removes it |
| `SUA-FILTER` | Info | `IPAddressDeny` and similar are used. They were not judged |
| `SUA-SECRET` | Medium | Something looks like a password, key or token, also in a line that a later one removes. The manual says that `Environment=` is not suited for secrets |

### Files and lines

| Code | Severity | Meaning |
|---|---|---|
| `SUA-NOT-SUPPLIED`, `SUA-TOO-MANY-FILES` | High | No file, or more than 32. Nothing was checked |
| `SUA-TOO-LARGE` | High | Over 65,536 bytes or 2048 lines; the file was not evaluated |
| `SUA-LONG-LINE` | High | Over 2048 bytes, continuation lines included; not evaluated |
| `SUA-NUL` | High | A line ends at a NUL byte. What follows was evaluated as another line |
| `SUA-CR` | Medium | Carriage return at the end of a line; first one of a file |
| `SUA-LINE-UNCLEAR` | Medium | The manual does not say where the line ends: whether it continues, or whether a single carriage return divides it. Also a byte order mark in front of a later line |
| `SUA-TEXT` | Medium | Not UTF-8. systemd probably ignores the line; it was evaluated |
| `SUA-NO-SECTION`, `SUA-SECTION`, `SUA-LINE` | Medium | A setting in front of the first section, an unknown section, or no setting at all. Not applied. After a broken section such as `[Service` systemd may ignore the rest of the file |
| `SUA-KEY` | Medium | A setting that this crate knows has another letter case or is in the wrong section. systemd does not apply it |
| `SUA-VALUE` | Medium | A value that was not understood |
| `SUA-RESET` | Info | An empty value removes earlier lines. Those were not judged |
| `SUA-MASKED` | Info | The unit file is empty, so the unit cannot be started |
| `SUA-ACTIVATION`, `SUA-CONDITION` | Info | You do not know whether the unit is started; the unit has conditions that were not evaluated |

From a line on that systemd may read in another way (NUL byte, single carriage return, later byte order mark, broken section, line that is too long), and for a setting on a line that is not UTF-8, the crate is careful: commands are evaluated, but an empty value removes nothing, `protections()` gives "unclear" for everything, and there is no finding about a missing user, protection or command.

## Difference to `systemd-analyze security`

`systemd-analyze security` rates how much a service is restricted, with a value from 0 to 10, and can read unit files with `--offline=yes`. It knows more settings than this crate and is the better choice for hardening. It needs a program of systemd on a Linux computer.

This crate gives no value. It looks at what the other tool does not judge: shells, logins, clear text services, sockets, writable places, secrets, and protections that were on and are cancelled. It names the file and line. Use both, and `systemd-analyze verify` for spelling mistakes: **a misspelt setting is only "not set" here**.

## What to do about it

1. **Decide first how you will get into the device**, and test that way on a test device. If you remove the only shell or the telnet service first, you can lock yourself out of every device that gets the update.
2. **Then remove the shell at the console**, or put a getty with a login in its place. A getty lets nobody in if every account is locked, so set up an account first. For `debug-shell.service`, disable or mask it. The kernel command line can still start units, so protect the boot loader as well.
3. **`SYSTEMD_SULOGIN_FORCE` and a locked root account do not go together.** Without it, a locked root account means that nobody can use the emergency login. Decide which one you want.
4. **Replace telnet, FTP and rsh** by SSH or another encrypted protocol. If you install updates through one of them, move that first. Remove the socket unit as well as the service.
5. **If a protection is cancelled, find out why** before you remove the line. Someone may have needed it.
6. **Add protections one at a time and test each one**, updates, factory reset and logging included. Examples of what breaks: `ProtectSystem=strict` makes nearly all directories read-only unless `ReadWritePaths` names them, `NoNewPrivileges` stops `sudo` and setuid programs, another `User` cannot read files that belong to root. Do not try this first on the service that installs updates: if it fails, the repair cannot be installed.
7. **Secrets:** a password in the image is the same on every device and readable for everyone who has the image. Change it, then give each device its own, in a file that only root can read or with `LoadCredential`.

## Limitations

- **One unit at a time.** Units that this one starts, `.wants` links, aliases, instances of templates, timers, paths and mounts are not seen. Neither are generators: `systemd-getty-generator` starts a login on the serial console by itself, `systemd-debug-generator` starts a shell if the kernel command line says so. System credentials can add whole units.
- Defaults from `system.conf` are not known. Units of the user manager (`--user`) are not covered; there `%u`, `%t` and the default user mean something else.
- **The systemd source code was not read**, because of its licence (LGPL-2.1-or-later). What the manual does not say, and what this crate then assumes, is in the specification.
- The rules are those of version 263. Older versions do not know some values, and ignore settings that they do not know.
- Settings of protections are read, but not weighed. `CapabilityBoundingSet=CAP_SYS_ADMIN` is "on". A kernel without the needed functions ignores some.
- **"On" can mean "no effect" on your processor.** By the manual `RestrictNamespaces` works on x86, MIPS, 64-bit PowerPC and s390 only, so **not on ARM or RISC-V**. `RestrictAddressFamilies` has no effect on 32-bit x86, MIPS, PowerPC and s390.
- A service with enough rights can undo protections of the file system. The manual recommends to combine them with `CapabilityBoundingSet=~CAP_SYS_ADMIN` or `SystemCallFilter=~@mount`. The crate does not check this.
- `JoinsNamespaceOf` in `[Unit]` shares `/tmp`, network and IPC with another unit. `PrivateTmp`, `PrivateNetwork` and `PrivateIPC` are "on" all the same.
- `DevicePolicy=auto` counts as "off", although `DeviceAllow` restricts the devices then.
- Programs are recognised by name. A renamed or linked program gives only `SUA-PROGRAM`.
- Variables are not looked up in `Environment=`. A name in place of a program is unclear, not harmless. Arguments that come from a variable are only reported for logins, telnetd, `ip`, and programs such as `su` that start a shell if no program is named.
- `PrivateTmp` gives a service its own `/tmp`. A program there is reported all the same.
- Relative paths are only checked for scripts of a shell, with `WorkingDirectory`. `cd /tmp && ./x` gives `SUA-PROGRAM`.
- Accounts other than `root` with UID 0 are not recognised.
- Secrets are found by name. `-p VALUE`, unusual names, and values that start with `/`, `%`, `$`, `@` or `~` are missed. Comments are not evaluated; they can contain passwords.
- **What a command does with user and rights is not judged.** `protections()` and `SUA-ROOT` only know the settings of the unit. A service with `User=app` that starts `sudo` can get root rights again, and `setpriv` or `unshare` can restrict a program without a trace here. A shell behind them is reported like any other. What the configuration of `sudo` and `doas` allows was not checked.
- Programs that start others are followed if they are in a table: 44 of them, such as `nice`, `timeout`, `su`, `runuser`, `sudo`, `doas`, `su-exec`, `setpriv`, `capsh`, `unshare`, `nsenter`, `chroot` and `flock`, and also `ip netns exec`. Others (`xargs`, `watch`, `strace`, `systemd-cat`, `systemd-inhibit`) are not. They give `SUA-UNCLEAR` if a shell or listed service is named, otherwise `SUA-PROGRAM`.
- The options in the table are those of the current manual pages. An older or changed program can read them in another way. An option that is not in the table gives `SUA-UNCLEAR`.
- **Most settings are not known and give no finding.** Among them are some that restrict (`UMask`, `KeyringMode`, `NoExecPaths`, `ReadOnlyPaths`, `InaccessiblePaths`, `TemporaryFileSystem`, `RestrictFileSystems`, `IOUringFilter`, `PrivateBPF`, labels of SELinux, AppArmor and Smack) and some that give access (`Group`, `SupplementaryGroups`, `PAMName`, `SecureBits`, `MountImages`, `ExtensionImages`, `RootImagePolicy`, `StateDirectory` and similar). `systemd-analyze security` looks at more of them.

## Resource estimates (not measured)

No heap. On a 32-bit target a stored finding takes about 20 bytes, so `Report<64>` about 1.3 KiB. The audit uses a buffer of 2048 bytes for a line, about 1 KiB for the state of the settings, and up to 48 words per level of nesting (about 400 bytes, at most 4 levels). Allow about 6 KiB of stack. The files are read twice; work grows with their length.

## Reused and new

No runtime dependencies. Taken from `embedded-sec-init-service-audit` of this repository and changed: words of the shell, tables of programs and the checks of commands. See [`docs/design.md`](docs/design.md) for what has to be kept in step. New: reading of units and drop-in files, sockets, protections, secrets. Compared with `systemd-lsp`, `systemd-linter`, `pledgeshield`, `systemdlint` and others; see the specification.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
