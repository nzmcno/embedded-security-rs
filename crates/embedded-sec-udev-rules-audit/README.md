# embedded-sec-udev-rules-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the udev rules (`*.rules`) of your own embedded Linux device. Give it the text of one file or of all files. It reports which rules open device files to every user, which programs they start as root and with which text from a connected device, and which rules do not work. Every finding has a stable code, a severity, the file and the line. It opens no files, does not read `/sys` and talks to no daemon.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

Facts are from the manuals of systemd 183 to 262 and of eudev. No source code of either was read.

## Use `udevadm verify` too

`udevadm verify` (systemd 254 and later, also in eudev) knows the grammar of the installed version and the accounts of the system. It finds things that this crate does not report: contradicting and repeated conditions, unused labels, accounts that do not exist, bad style. It does not say who gets access or what is started. For an image, run it with `--root=` and `--resolve-names=never`.

This crate also reports broken lines, wrong operators and missing labels, because a protection can depend on them.

## What to know about rules

- **One mistake switches a whole rule off.** An unknown key, `MODE=="0600"` with two `=`, or a value without quotes: udev writes a log line and ignores the rule. A forgotten comma does no harm.
- **`GOTO` without its label skips nothing.** The rules behind it then apply to every device.
- **`ATTR{idVendor}!="1209", GOTO="end"` does not skip a device without this attribute.** The condition is false then, although it says `!=`. Put `SUBSYSTEM!="usb", GOTO="end"` in front.
- **`OPTIONS+="static_node=NAME"` does not wait for the conditions.** The device file gets the mode, group and tags of the rule when udev starts, and at that time there may be no device to compare. The manual does not say so in these words.
- **A later file can open what an earlier one closed.** All directories are sorted together by file name. A file in `/etc/udev/rules.d` replaces the one with the same name in `/usr/lib/udev/rules.d`.
- **Without `MODE`, a device file is closed (0600)**, or 0660 if the rule sets a `GROUP`. The kernel or other rules can choose another mode.
- **Programs run as root.** `$attr{serial}`, `$attr{product}` and the like are chosen by whoever built the device. Do not put them into the text of a shell. Not every `$env{ID_...}` is safer: rules of systemd copy `ID_SERIAL` and `ID_MODEL` of some disks from the device as they are. A script can read the same values from its environment: write `$$ID_FS_LABEL` in the rule, and quote the variable in the script.
- **Programs from rules have to end quickly.** What still runs after the event is killed. With systemd, mounting and network access do not work there. Start a unit instead: `TAG+="systemd", ENV{SYSTEMD_WANTS}="name.service"`.
- **`TAG+="uaccess"`** gives access to the user who is logged in at the device. On a device without a screen there is usually no such user. The tag has to be set in a file whose name sorts before `73-seat-late.rules`.
- **`TAG+="systemd"`** only makes a device visible to systemd. It gives no finding.

## Repair

| Instead of | Write |
|---|---|
| `KERNEL=="ttyUSB*", MODE="0666"` | a group for the service: `GROUP="sensor", MODE="0660"`, and add only its account |
| `SUBSYSTEM=="usb", MODE="0666"` | the same, with `ATTR{idVendor}` and `ATTR{idProduct}` of your device. These numbers can be imitated, so they select a device but do not prove what it is |
| `RUN+="/bin/sh -c '... $attr{serial} ...'"` | `RUN+="/usr/lib/udev/own-script"`, which reads its environment and checks what it finds |
| `RUN+="/bin/mount ..."` | a mount unit with `nosuid,nodev,noexec` |
| `:=` to protect a rule | a file name that sorts late, such as `99-` |

Change one thing at a time and keep a second way into the device. `udevadm test` shows what the rules do with one device, `ls -l /dev` shows the result.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_udev_rules_audit::{audit_files, DeviceKind, FindingKind, Findings, RulesFile};

let files = [
    RulesFile::new("/usr/lib/udev/rules.d/50-device.rules", b"KERNEL==\"mem\", MODE=\"0640\"\n"),
    RulesFile::new("/etc/udev/rules.d/90-local.rules", b"SUBSYSTEM==\"mem\", MODE=\"0666\"\n"),
];
let findings: Findings<64> = audit_files(&files);
let open = FindingKind::WritableByAll(DeviceKind::Memory);
assert_eq!(findings.contains(open), Some(true));
```

`examples/audit_rules.rs` has a longer version. Its output, worked out by hand:

```text
[high] UDEV-WRITABLE-BY-ALL: file 1, line 2: memory: every user may write (see file 0, line 1)
[info] UDEV-SHELL: file 1, line 3: starts a shell
[high] UDEV-TEXT-IN-SHELL: file 1, line 3: text from the device in a command that a shell reads
review before use
```

## API

- `audit::<N>(text)` judges one text and `audit_files::<N>(files)` several. Both store up to `N` findings.
- `RulesFile::new(name, text)`: `name` is a path or file name. The directory decides which of two files with the same name counts. A path may begin with the root directory of an image.
- `Finding`: `severity`, `kind`, `place` (`file` is the position in your slice, `line` the first line of the rule), `related` (another place that belongs to it).
- `FindingKind::code` is the stable code, `device` the `DeviceKind`, `text_source` who chooses an inserted text.
- `Findings::highest_severity` includes dropped findings. `contains` returns `None` if the kind is not stored but may be among the dropped ones.

Findings, `Debug` and `Display` contain no text from the input, also not from file names.

## Findings

The severities are this crate's own. High: every user or a connected device can take over a part of the system, or rules were not evaluated. Medium: clearly weaker than necessary, or not effective as written. Low: a little weaker, check that it is intended. Info: worth knowing.

### Access

| Kind of device | Every user may write | Every user may read |
|---|---|---|
| all devices, memory, storage | High | High |
| input, raw input (`hidraw`, `usbmon`) | High; Medium if the rule names certain devices | the same |
| virtual input (`uinput`), direct access (`uio`, `msr`, groups of `vfio`) | High | Medium |
| USB | High; Medium if the rule names certain devices | Info |
| console (`tty1`, `console`, `vcs`, `kmsg`) | Medium | High |
| serial, watchdog, I2C, SPI, security chip, video, sound, display | Medium | Medium |
| GPIO, unknown | Medium | Low |
| clock | Medium | Info |
| radio switch (`rfkill`) | Low | Info |
| usually open (`null`, `tty`, `fuse`, `kvm`, joysticks and others) | Info | Info |

| Code | Severity | When |
|---|---|---|
| `UDEV-WRITABLE-BY-ALL`, `UDEV-READABLE-BY-ALL` | by the table; with both, the higher one | `MODE` or `chmod` gives rights to others |
| `UDEV-BROAD-GROUP` | one step below the table; none if that is Info | group `users`, `100`, `plugdev`, `staff`, `guest`, `guests`, `everyone`, `all` |
| `UDEV-SHARED-ACCOUNT` | one step below the table, at least Low | `nobody`, `nogroup`, `65534` |
| `UDEV-UNUSUAL-ACCOUNT` | Medium for memory and all devices; Low for storage, virtual input, direct access | an owner other than root, or a group other than the usual one |
| `UDEV-NON-SYSTEM-ACCOUNT` | Low | a number from 1000 to 65533. systemd 258 and 259 ignore such accounts, 260 warns |
| `UDEV-OPEN-FINAL` | Low | `MODE:=` with a mode that is Medium or High |
| `UDEV-MODE-ODD` | Low | bits to execute, setuid, setgid or sticky; with `chmod` only the last three, also as `u+s` |
| `UDEV-USER-ACCESS` | Low if writing is High in the table, else Info | tag `uaccess` or `xaccess...` |
| `UDEV-PERMISSIONS-BY-PROGRAM` | Info | `chown`, `setfacl`, or a `chmod` that opens nothing to others |

### Programs

| Code | Severity | When |
|---|---|---|
| `UDEV-TEXT-IN-SHELL` | High from the device; Medium if the origin is unknown; Low if characters were replaced | inserted text in a command for a shell or an interpreter |
| `UDEV-TEXT-IN-PROGRAM` | High from the device, else Medium | inserted text in the name of the program, or of a script behind `sh` and the like |
| `UDEV-TEXT-IN-PATH` | Medium from the device, else Low | inserted text behind a slash in an argument, or in `IMPORT{file}` |
| `UDEV-TEXT-IN-ARGUMENT` | Low from the device, else Info | other arguments, names of units |
| `UDEV-TEXT-IN-LINK` | Low; Info if characters were replaced; one step more with `string_escape=none` | `SYMLINK`, `NAME` |
| `UDEV-WRITABLE-PLACE` | High | a program, script, module or imported file below `/tmp`, `/var/tmp`, `/usr/tmp`, `/dev/shm`, `/dev/mqueue`, `/run/shm`, `/run/lock`, `/run/user`, `/var/lock` |
| `UDEV-USER-PLACE` | Medium | the same below `/home`, `/media`, `/mnt`, `/run/media` |
| `UDEV-DEBUG` | High | `gdbserver`, `adbd`, `openocd` and similar, or the unit `debug-shell` |
| `UDEV-CLEAR-TEXT-SERVICE` | High: Telnet, rsh, rlogin, rexec. Medium: FTP, TFTP. Low: finger | a server, or a unit with such a name |
| `UDEV-NET-TOOL` | Medium | `nc`, `socat` and similar |
| `UDEV-MOUNT` | Medium; Low with `nosuid` and `nodev`, or `-a` | `mount`, `systemd-mount`, `ntfs-3g` |
| `UDEV-AUTOMATIC-MOUNT` | Low | `udisksctl` and similar, `ENV{UDISKS_AUTO}="1"` |
| `UDEV-PROGRAM-UNCLEAR` | Medium | started through `sudo`, `systemd-run`, `at`, `taskset`, `ip netns exec` and similar, a shell in a shell, `eval`, quotes within the name, or a variable as the name |
| `UDEV-PROGRAM-RELATIVE` | Low | no absolute path, and not a program that udev brings |
| `UDEV-RUN-LIST-REPLACED` | Low | `RUN=` or `RUN:=` |
| `UDEV-SHELL`, `UDEV-SCRIPT`, `UDEV-PROGRAM` | Info | a shell, a script, another program. **What scripts and programs do was not checked** |
| `UDEV-KERNEL-MODULE` | Info | `modprobe`, `insmod`, `kmod` |
| `UDEV-UNIT` | Info | `systemctl start` and similar, `ENV{SYSTEMD_WANTS}`. The unit was not judged |

### Other settings

| Code | Severity | When |
|---|---|---|
| `UDEV-USB-AUTHORIZED` | Low; Info if the rule names certain devices | `authorized`, `authorized_default` or `interface_authorized_default` is set to 1 |
| `UDEV-SECRET` | Medium | something looks like a password, key or token |
| `UDEV-KERNEL-PARAMETER`, `UDEV-SECURITY-LABEL` | Info | `SYSCTL{}`, `SECLABEL{}`; not judged |
| `UDEV-WATCH-OFF` | Info | `nowatch` |
| `UDEV-LOG-LOWERED` | Low | `log_level` `err` or less |

### Rules that do not do what they seem to do

udev ignores rules with the first four codes. They are reported and judged as if they worked, since somebody will repair them.

| Code | Severity | When |
|---|---|---|
| `UDEV-RULE-BROKEN` | Medium | an expression cannot be read; what stands in front of it was judged |
| `UDEV-KEY-UNKNOWN` | Medium | also keys that were removed, such as `SYSFS`, `BUS`, `ID` |
| `UDEV-OPERATOR-WRONG` | Medium | such as `MODE==` or `KERNEL=` |
| `UDEV-ATTRIBUTE-WRONG` | Medium | the part in braces is missing, unknown or not possible |
| `UDEV-CONTINUED-AT-END` | Medium | a backslash at the end of the file. udev ignores the rule |
| `UDEV-VALUE-WRONG` | Medium | a `MODE` that is not octal, an account that is empty or has blanks, `..` in a link |
| `UDEV-VALUE-UNCLEAR` | Medium | an unknown substitution or escape, an open quote, or a value that only the running system knows |
| `UDEV-NEVER-MATCHES` | Medium | an unknown `ACTION`; a substitution in a condition such as `KERNEL=="%k"`; an empty `KERNEL`, `SUBSYSTEM` or `DEVPATH`; a path such as `KERNEL=="/dev/sda"` or `DEVPATH=="/sys/..."` |
| `UDEV-LABEL-MISSING` | Medium | no `LABEL` of this name behind the `GOTO` |
| `UDEV-OPTION-REMOVED` | Medium | `last_rule`, `ignore_device`, `ignore_remove` |
| `UDEV-OPTION-UNKNOWN` | Low | another option that is not in the manual |
| `UDEV-RULE-SKIPPED` | Low | the first rule behind a `GOTO` without a condition |
| `UDEV-NO-EFFECT-ON-REMOVE` | Low | names or permissions for `ACTION=="remove"`; permissions not if there is a `static_node`, which is judged |
| `UDEV-COMMENT-IN-RULE` | Low | a comment between continued lines |
| `UDEV-NEEDS-RELEASE` | Info | `e"..."` needs systemd 247, `i"..."` 257, `CONST{}` 244, `CONST{cvm}` 254 |

### Files and limits

| Code | Severity | When |
|---|---|---|
| `UDEV-NO-FILES`, `UDEV-TOO-MANY-FILES` | High | none, or more than 128; nothing was judged |
| `UDEV-FILE-TOO-LARGE` | High | more than 256 KiB; not judged |
| `UDEV-RULE-TOO-LONG` | High | more than 4096 bytes with its continued lines; not judged |
| `UDEV-TOO-MANY-EXPRESSIONS` | High | more than 64 in a rule; the rest was not judged |
| `UDEV-TOO-MANY-LABELS` | Medium | more than 64 labels or 32 open jumps in a file; judged as if nothing is skipped |
| `UDEV-UTF16` | High | not judged |
| `UDEV-NUL` | High | what follows was judged as a new line |
| `UDEV-CR` | Medium | the first carriage return |
| `UDEV-MISLEADING-CHAR` | Medium | control, invisible or text direction characters, unusual blanks, or no valid UTF-8, also in comments |
| `UDEV-FILE-NOT-READ` | Medium | the name does not end in `.rules`; not judged |
| `UDEV-FILE-REPEATED` | Medium | the same name twice, and it is not known which one counts; both were judged |
| `UDEV-FILE-REPLACED` | Info | a file in a directory of higher rank replaces it; not judged |
| `UDEV-NO-RULES` | Info | only comments and empty lines, or nothing |

Typical files, from `tests/typical.rs`:

| File | Findings |
|---|---|
| Sensor device with a group of its own | none |
| The same with 0666 everywhere | 2 High, 2 Medium |
| Mounts media and puts the label into a shell | 1 Medium, 2 Low, 2 Info |
| Written for protection, no rule works | 4 Medium |

## How the kind of device is found

A table has 101 usual names and subsystems of device files. The conditions of a rule, and those of `GOTO` in front of it, are compared with all of them. Patterns are followed, so `KERNEL=="s?a"` counts as storage. If several kinds are possible, the most serious one is reported: `SUBSYSTEM=="tty"` is a console, not a serial port. `KERNEL=="ttyUSB*"` is a serial port. If the table does not have a name, a subsystem with only one kind of device decides, such as `block`.

A rule names **certain devices** if a condition picks a product or a place: `ATTRS{idVendor}`, `ATTRS{name}`, `ENV{ID_SERIAL}` with a text, `KERNELS=="1-1.2"`, or a property of your own. `DRIVERS`, `TAGS`, `PROGRAM`, `ATTRS{bInterfaceClass}` and patterns such as `?*` do not.

## Resource use (estimates, not measurements)

About 17 KB of stack besides the result, mostly for one rule of 4096 bytes and the open jumps. That is much for a microcontroller task; give it a stack of its own size. About 40 bytes per finding. About 30 KB of code and tables in flash on a 32-bit target. No heap, no recursion. Each text is read four times.

## Limitations

**It judges the text, not the device.** Not visible to it:

- Which devices exist, which rules match them, and the rights they have in the end. Rules that other packages install count too: supply all files.
- What the kernel, `devtmpfs`, `mdev`, `systemd-tmpfiles`, containers or programs do with device files. `mdev.conf` has another format and is not supported.
- Who is in a group.
- What scripts, programs, units, modules and hwdb files do.
- The release of udev. A finding about a form that is too new for it is Info.

**It can report too much:**

- Rules that udev ignores are judged as if they worked.
- `MODE="0600"` in a later file does not take back a finding about an earlier rule.
- Unusual names of devices are unknown, so 0666 is Medium although they may be harmless. The same goes for conditions such as `TAGS` or `PROGRAM`.
- Two different `GOTO` that meet can cancel a restriction that holds in fact. The rule then counts for more devices.
- `$name`, `%k` and the numbers of a device count as harmless. `ID_*` counts as text with replaced characters, apart from `ID_MODEL`, `ID_NAME`, `ID_REVISION`, `ID_SERIAL`, `ID_SERIAL_SHORT` and `ID_WWN` (text from the device) and `ID_V4L_*` (unknown). A rule can give such a property another value, and for USB devices these characters may be replaced in fact.

**It can miss:**

- An unusual name of a device with much power, such as a vendor's memory driver: Medium as unknown, not High.
- A property that a rule fills with `$attr{...}` and another one uses: unknown origin, so Medium instead of High in a shell.
- What a shell does behind redirections, functions, `$(...)` within quotes and variables. The text is only divided at `;`, `&`, `|`, brackets and backticks. Files that a shell writes are not judged.
- `SUBSYSTEMS=="usb"` or `ATTRS{idVendor}` alone also fit disks and keyboards behind USB. They count as USB, so `MODE="0644"` is only Info.
- `ENV{LD_PRELOAD}`, `ENV{PATH}` and similar, which reach the programs of the rule.
- Devices that are named only by their numbers, as in `ENV{MAJOR}=="1"`: unknown.
- Code of `awk`, `sed` and `find -exec`.
- Programs under another name. They give `UDEV-PROGRAM`.
- Places that only your system makes writable.
- `ATTR{}` other than USB authorisation, `SYSCTL{}`, `SECLABEL{}`, `TEST` and the names of builtins: accepted without a judgement of the value.
- Quotes: systemd documents only `'` around arguments, eudev also `"`. Both count here.
- Whether an account exists, and accounts of people below 1000.

An empty result does not mean that devices are protected.

## Reused crates vs. new code

No runtime dependencies. The closest project, `Celine1337/udev-rules`, is a linter that needs `std`, is not on crates.io and does not judge access or programs. `sootmark-persistence` marks some commands in rules of a collected system. `reforge-lintian-udev` and `aur-scanner-core` check packages and are GPL. See `../../specifications/udev-rules-audit.md`. Parts taken from sibling packages are listed in `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with systemd, eudev or BusyBox.
