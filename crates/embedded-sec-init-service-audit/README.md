# embedded-sec-init-service-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks `/etc/inittab` (BusyBox init) and `/etc/inetd.conf` of your own embedded Linux image before you release it. It reports shells at the console without a login, automatic logins, telnet and other clear text services, shells on network ports, debug servers and services that run as root. You supply the content of the files as bytes. The crate opens no files, starts nothing and makes no network connections.

It is the companion of [`embedded-sec-account-file-audit`](../embedded-sec-account-file-audit), which checks the accounts behind a login.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## No text in findings

Command lines can contain passwords and names. A finding has a kind, a severity, a file and a line number, and **no text from the files**. `Debug` of the input shows only its length. The input itself still contains everything, so do not log it or attach it to a report.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_init_service_audit::{
    audit_init_files, FileInput, ImagePurpose, InitFiles, Severity,
};

let files = InitFiles::new(
    FileInput::Supplied(b"::sysinit:/etc/init.d/rcS\nttyS0::askfirst:-/bin/sh\n"),
    FileInput::Absent,
);
let report = audit_init_files::<64>(&files, ImagePurpose::Release);
for finding in report.iter() {
    println!("{finding}");
}
assert_eq!(report.highest_severity(), Some(Severity::High));
```

- `ImagePurpose` is your statement: the files do not say what the image is for. A shell at the console is normal during development and a problem in a release. `Development` turns findings about the console into Info. Network findings stay as they are.
- `FileInput::Absent` means that the image does not have the file, `NotSupplied` that you do not know its content.
- `Report<N>` stores the first `N` findings. Look at `dropped()`. `highest_severity()` and `count()` include dropped ones. `visit_findings` passes on all findings without storing them.

An empty report means that none of these checks found anything. It does not mean that the image is safe.

## Findings

Severities are this crate's own judgement. Sources are in [`specifications/init-service-audit.md`](../../specifications/init-service-audit.md).

### Console

High findings of this table are Info for `ImagePurpose::Development`; `ISA-LOGIN-PROGRAM` is too.

| Code | Severity | Meaning |
|---|---|---|
| `ISA-CONSOLE-SHELL` | High | A shell without a login. `askfirst` only waits for Enter; it asks for no password |
| `ISA-DEFAULTS` | High | No `inittab`. By its documentation BusyBox init then starts shells on the console and other terminals. Ignore this if your image uses another init |
| `ISA-AUTOLOGIN` | High | getty or login logs a user in without a password |
| `ISA-SULOGIN-FORCE` | High | `sulogin --force` (util-linux) opens a root shell without a password if the root account is locked |
| `ISA-LOGIN-PROGRAM` | Medium | getty or telnetd starts something else than `login`. For telnetd it is Medium in every image |
| `ISA-CONSOLE-LOGIN` | Info | A login at the console. It is as good as the accounts: check them with `account-file-audit` |

### Network

| Code | Severity | Meaning |
|---|---|---|
| `ISA-NET-SHELL` | High | A shell on a port without a login. Also a shell in the same command line as `nc`, `socat` or `/dev/tcp/` |
| `ISA-CLEAR-TEXT` | High: telnet, rsh, rlogin, rexec, login on a port. Medium: FTP, TFTP. Low: finger | Everything is transmitted in clear text. Whether an FTP server uses TLS cannot be seen here |
| `ISA-DEBUG` | High | `gdbserver`, `lldb-server`, `adbd`, `tcf-agent`, `frida-server`, `openocd`, `iperf` |
| `ISA-NET-TOOL` | Medium | `nc`, `socat` and similar, without a shell in the arguments |
| `ISA-ROOT` | Medium | A service in `inetd.conf` starts as root (name `root` or UID 0). Its command may change the user afterwards, for example with `su-exec`; that is not taken into account |
| `ISA-SMALL-SERVICE` | Medium over UDP, Low over TCP | echo, discard, chargen, daytime, time |
| `ISA-INTERNAL` | Low | Another service built into inetd |

### What is started

| Code | Severity | Meaning |
|---|---|---|
| `ISA-WRITABLE` | High | Program or script below `/tmp`, `/var/tmp`, `/usr/tmp`, `/dev/shm`, `/dev/mqueue`, `/run/shm`, `/run/lock` or `/var/lock` |
| `ISA-SCRIPT` | Info | A script is started. **What it does was not checked.** Read it yourself |
| `ISA-PROGRAM` | Info | A program that was not judged: this crate does not know it, it runs commands from its own configuration (`mdev`, `ifup`, `ifdown`, `modprobe`), or an otherwise harmless program runs behind a port or with files that are not those of the image (`chroot`, `switch_root`, `nsenter -m`, `sudo -R`, `ip netns exec` and similar) |
| `ISA-UNCLEAR` | Medium | The command could not be followed: a variable or pattern as the program or script, an open quote, `$'...'`, a substitution in double quotes, too much nesting, an interpreter with `-i`, an unknown option or a missing program behind `nice`, `sudo` and similar, another program than a shell behind `su -s`, any use of `firejail`, `systemd-run`, `run0`, `sg` or `newgrp`, or a program that gets the name of a shell or listed service, also as `argv[0]` in `inetd.conf` |
| `ISA-HASH` | Medium | A `#` inside a word of an inittab command. BusyBox init may end the line there |
| `ISA-INETD-CONFIG` | Medium | inetd is started with another file than `/etc/inetd.conf`, or with files that are not those of the image, as behind `chroot`. Audit that file too |

### Files and lines

| Code | Severity | Meaning |
|---|---|---|
| `ISA-NOT-SUPPLIED` | inittab High, inetd.conf Medium | Nothing was checked |
| `ISA-ABSENT` | Info | No `inetd.conf` in the image |
| `ISA-TOO-LARGE` | High | Over 65,536 bytes or 512 lines; not evaluated |
| `ISA-LONG-LINE` | High | Over 1024 bytes, continuation lines included; not evaluated |
| `ISA-NO-ENTRIES` | Medium | `inittab` without an entry. Whether BusyBox init then uses its defaults is not documented |
| `ISA-SYSV` | Medium | The SysV form of `inittab`, recognised by an action such as `initdefault`. It looks alike but means other things. **It was not judged as a BusyBox file**; only the commands were checked |
| `ISA-PROCD` | Medium | An action of OpenWrt's procd. Only the commands were checked |
| `ISA-RUNLEVELS` | Low | Runlevels are given. BusyBox init ignores them, so the entry always applies |
| `ISA-ACTION-MISSING`, `ISA-ACTION-UNKNOWN` | Medium | BusyBox init has no such action, or not in this spelling. The command was checked all the same |
| `ISA-PROCESS-MISSING` | Medium | No command |
| `ISA-FIELDS` | Medium | Too few fields. In `inittab` the line was not evaluated |
| `ISA-FIELD-VALUE` | Medium | Unknown socket type, protocol or wait field in `inetd.conf` |
| `ISA-CONTINUED` | Medium | The line may be joined with another one |
| `ISA-NUL` | High | NUL byte; evaluated up to it |
| `ISA-CR` | Medium | Carriage return at the end of a line; first one of a file |
| `ISA-ADDRESS-LINE` | Info | An address for the lines that follow |
| `ISA-DIRECTIVE` | Medium | `.include` or another directive; not evaluated |
| `ISA-KEY-VALUE` | High | Key-values form of NetBSD; only the name of the service was evaluated |

## What to do about it

1. **Decide first how you will get into the device**, and test that way on a test device. For example SSH with keys, or a login at the console with a password that is different on each device. If you remove the only shell or the telnet service first, you can lock yourself out of every device that gets the update.
2. **Then replace the shell at the console** by a getty with a login, or remove the entry. A getty lets nobody in if every account is locked or root may not log in at this terminal (`/etc/securetty`), so set up an account first and try it. Do not delete the whole `inittab`: BusyBox init then starts shells by itself.
3. **Check the accounts.** A login does not help if root has no password or the same password on every device.
4. **`sulogin --force` and a locked root account do not go together.** Without `--force`, a locked root account can mean that nobody can use the rescue login. Decide which one you want.
5. **Replace telnet, FTP and rsh** by SSH or another encrypted protocol. If you install updates or read logs through one of them, move that first. Remove the small services if nothing uses them.
6. **Run services as their own user.** Test it: ports below 1024 are opened by inetd, but the service may need files that only root can read.

ETSI EN 303 645 V3.1.3 asks for encryption that follows best practice (5.5-1), disabled unused interfaces (5.6-1), disabled or protected debug interfaces (5.6-4A) and, as a recommendation, only the services that are needed (5.6-5) and least privilege (5.6-7). Whether your product meets them cannot be seen in these two files.

## Limitations

- **Not covered:** systemd, procd, runit, OpenRC, s6, scripts under `init.d` and `rc.local`, xinetd, `inetd.d`, included files, cron, the kernel command line (`init=`) and the boot loader. A telnet server that starts in `rcS` is not found.
- **Programs are recognised by name.** A renamed or linked program gives only `ISA-PROGRAM` or, below `/etc` or with the ending `.sh`, `ISA-SCRIPT`.
- **The BusyBox source code was not read**, because of its licence (GPL-2.0). The form of `inittab`, the actions and the built-in defaults come from the comments in its example file. How it treats `#` inside a line, a backslash at the end, blanks, letter case and missing fields is not documented. The findings on lines tell you where to look. How BusyBox inetd reads its file is not documented either; the rules for lines and addresses are those of the NetBSD, OpenBSD and FreeBSD programs. Quotes are resolved as in NetBSD; FreeBSD sees them only at the start of a word, OpenBSD not at all.
- Commands in `inittab` start as root. That is not a finding.
- **Another user or fewer rights do not lower a severity.** A shell behind `runuser`, `setpriv` or `unshare` is reported like any other. Whether that user can do harm, and what the configuration of `sudo` and `doas` allows, was not checked.
- If two entries name the same terminal, both are evaluated.
- Comments are not evaluated. They can contain old commands and passwords.
- Addresses are not judged. A service on `127.0.0.1` has the same severity as on all addresses.
- `tcp` means IPv4 only in the BSD programs, but can include IPv6 in GNU inetutils. Check that your firewall covers both.
- Accounts other than `root` with UID 0 are not recognised in the user field. `account-file-audit` finds them.
- Settings of SSH and web servers are not checked. `dropbear -B`, which allows empty passwords, gives only `ISA-PROGRAM`.
- Programs that start others are followed if they are in a table: 44 of them, such as `nice`, `timeout`, `su`, `runuser`, `sudo`, `doas`, `su-exec`, `setpriv`, `capsh`, `unshare`, `nsenter`, `chroot` and `flock`, and also `ip netns exec`. Others (`xargs`, `watch`, `strace`, `systemd-cat`, `tini`) are not. They give `ISA-UNCLEAR` if a shell or listed service is named, otherwise `ISA-PROGRAM`.
- The options in the table are those of the current manual pages. An older or changed program can read them in another way. An option that is not in the table gives `ISA-UNCLEAR`.
- `cd /tmp && ./x` gives `ISA-PROGRAM`, not `ISA-WRITABLE`.
- False alarms are preferred to silence: an entry with a misspelt action is evaluated although init probably ignores it.

## Resource estimates (not measured)

No heap. On a 32-bit target a stored finding takes about 12 bytes, so `Report<64>` about 800 bytes. The audit copies one line into a buffer of 1024 bytes and keeps up to 48 words per level of nesting (about 400 bytes, at most 4 levels). Allow about 4 KiB of stack. Work grows with the length of the files.

## Reused and new

No runtime dependencies. New: the analysis, the findings and the redaction by design. Compared with `unbidden`, `sootmark-persistence`, `yinetd` and others; see the specification. `unbidden` lists far more places where programs start, and is the better choice for an inventory of a complete file system on a PC.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
