# Specification: embedded-sec-udev-rules-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-83 |

## Problem

udev rules decide who may open device files and which programs start as root when a
device appears. The owner of an embedded Linux device wants to know, before the
image is released, whether these rules open more than intended, whether text that a
plugged-in device chooses reaches a root shell, and whether a rule that should
protect has any effect at all.

Input: the bytes of one rules file, or a slice of named files. Output: typed findings
with stable codes, severities, the position of the file and a line number.

## Non-goals

- Opening files, reading `/sys`, talking to a daemon.
- Which devices exist, and what rights a device file has in the end.
- `mdev.conf` of BusyBox. It has another format (`[-]DEVNAME UID:GID PERM [>|=PATH]
  [@|$|*PROG]`, one line for each device, first match counts by default) and needs its
  own reader. It is **out of scope**. Its lines give `UDEV-RULE-BROKEN` here.
- hwdb files, `udev.conf`, `.link` files, tmpfiles.d.
- Style, and expressions that contradict each other. `udevadm verify` does that.
- Descriptions of attacks.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `udev`, `udev-rules`, `udev rules lint`,
`udev audit`, `udev parser`, `udev verify`, `mdev`, `libudev`, `hwdb`, `device
permissions audit`, first 50 results each. GitHub repository searches: `udev rules lint`,
`udev rules audit`, `udev rules parser`, `udev-hid-bpf`. Three web searches for linters.
Negative search results are not proof of absence.

| Candidate | Licence | What it does | Missing here |
|---|---|---|---|
| [`udevadm verify`](https://www.freedesktop.org/software/systemd/man/latest/udevadm.html), systemd 254 and later; eudev has it too | LGPL-2.1-or-later | syntax, unknown keys, operators, labels, unknown accounts, contradicting and repeated expressions, style | no judgement about who gets access or what is started; needs a Linux computer. Read: manual, issue 26606, pull requests 26698, 26801, 26980, issue 43405 |
| [`Celine1337/udev-rules`](https://github.com/Celine1337/udev-rules) 0.1.0 (Rust, not on crates.io) | MIT | reader and linter: keys, operators, labels, octal `MODE`, options | needs `std` (`String`, `Vec`, `HashMap`); no judgement of access, accounts or programs. Read: README, `Cargo.toml`, `src/lib.rs`, start of `src/lint.rs` |
| [`sootmark-persistence`](https://crates.io/crates/sootmark-persistence) 0.4.1 | MIT OR Apache-2.0 | lists persistence on a collected host, also commands in udev rules; marks some, such as programs in `/tmp`, or `curl` into a shell | needs `std`; nothing about `MODE`, `OWNER`, `GROUP`, values from devices, labels. Read: README, `src/udev.rs` |
| [`reforge-lintian-udev`](https://crates.io/crates/reforge-lintian-udev) 0.1.0 | GPL-2.0-or-later | three Lintian checks for Debian packages: place, missing `uaccess`, missing subsystem | other purpose, licence. Read: README, `Cargo.toml` |
| [`aur-scanner-core`](https://crates.io/crates/aur-scanner-core) 3.0.0 | GPL-3.0-or-later | build scripts of Arch Linux; reports rules that run a shell or a download | other purpose, licence. Judged by its README |
| `test/rule-syntax-check.py` of systemd | LGPL-2.1-or-later | syntax by regular expressions | judged by the description in issue 26606 |
| [`tree-sitter-udev`](https://github.com/tree-sitter-grammars/tree-sitter-udev) | not checked | grammar for editors | judged by its description |
| [udev-hid-bpf](https://libevdev.pages.freedesktop.org/udev-hid-bpf/) | GPL-2.0-only | loads HID programs | does not check rules, by its front page |
| `udever` 0.2.4, `gnome-egpu`, `udev`, `udevrs`, `mdev-parser` 0.1.1 | not all checked | write rules, install them, talk to udev, read `mdev.conf` | judged by their descriptions |

The coordinator found no crate that judges rules. That is not quite so: the second to
fifth rows each judge a part. None fits: REUSE would leave out permissions, WRAP would
bring allocation and a dependency that is not published.

Decision: **CREATE**. The gap is a library without `std` that says which rules open
devices, by kind of device, what they start as root with which text from the device, and
which rules do not work.

### What `udevadm verify` finds, and what this crate adds

Use both. `udevadm verify` knows the grammar of the installed version and the accounts of
the system, and it finds contradictions, unused labels and style problems, which this crate
does not report. This crate also reports broken lines, wrong operators and missing labels,
but only because a protection can depend on them, and because it runs without Linux. New
here: access for all users by kind of device, shared and broad accounts, programs and their
places, text from devices in commands, mounting, USB authorisation, options that no longer
exist, and rules that a `GOTO` skips.

## Sources

Read on 2026-12-23, as documentation for facts. No source code of systemd, eudev or
BusyBox was opened.

- udev(7) of systemd 183, 197, 217, 232, 239, 240, 243, 245 to 262, and of the main branch
  (263 in development): `man/udev.xml` at <https://github.com/systemd/systemd>. The newest
  was read completely, the others were compared with it.
- `man/udevadm.xml`, `man/systemd-udevd.service.xml`, `NEWS` (all paragraphs that name udev).
- `NEWS` of udev before it joined systemd:
  <https://kernel.googlesource.com/pub/scm/linux/hotplug/udev/+/master/NEWS>.
- `man/udev.xml` of eudev, main branch: <https://github.com/eudev-project/eudev>. It
  describes many rules that it shares with systemd in more detail than systemd's own page.
- Published rules `50-udev-default.rules.in`, `60-persistent-storage.rules.in`,
  `70-uaccess.rules.in`, `80-drivers.rules` and the unit `systemd-udevd.service.in` of
  systemd, for usual groups, modes and properties. Not copied.
- BusyBox command help: <https://busybox.net/downloads/BusyBox.html>.
- USB authorisation: <https://docs.kernel.org/usb/authorization.html>.

## Facts

**Files.** Names end in `.rules`. All directories are sorted together by file name. A file
replaces one with the same name in a directory of lower rank: `/etc/udev/rules.d`, then
`/run/udev/rules.d`, then `/usr/local/lib/udev/rules.d`, then `/usr/lib/udev/rules.d` or
`/lib/udev/rules.d`. A link to `/dev/null` or an empty file switches a file off. The order
of the last two is from eudev's manual; systemd's names only `/etc`, `/run`, `/usr`.

**Lines.** One rule for each line. A backslash at the end joins the next line, whose leading
blanks are dropped (eudev). A line that begins with `#` is a comment, also between the lines
of a continued rule; systemd's manual says that only since 263. An empty line ends a
continued rule. A continued rule at the end of the file is ignored (pull request 26698).
eudev ignores a rule of more than 16383 characters.

**Expressions.** `key[{attribute}] operator [prefix]"value"`, separated by commas. Only `\"`
is unescaped. A missing comma is a style warning of `udevadm verify`, so the rule works.
eudev's manual: a line with an expression that cannot be read, an unknown key, or an
operator or attribute that the key does not take, is ignored **as a whole**.
`e"..."` is in the manual since 247, `i"..."` since 257, `CONST{}` since 244 and its `cvm`
since 254. eudev has no `CONST{}`.

**Order inside a rule.** Match keys come first, whatever the order in the text. Of several
values for `MODE` the last counts; `:=` forbids later changes.

**Values.** `PROGRAM` and `IMPORT` take `=`, `:=` and `+=` with the meaning of `==`. Match
values are patterns (`*`, `?`, `[]`, `|`) and are not substituted, so `KERNEL=="%k"` is
literal. `$` and `%` begin a substitution, `$$` and `%%` stand for the character. If an
attribute cannot be read, `ATTR` and `ATTRS` are false, also with `!=`. An unset property
counts as empty. In values for `ENV{}` nothing is replaced unless `string_escape=replace` is
set; published rules of systemd fill `ID_SERIAL`, `ID_MODEL` and similar from `$attr{...}`
for NVMe, virtio and MMC disks.

**GOTO** jumps forward to a `LABEL` in the same file. Without such a label it is ignored,
and the rules behind it apply to every device.

**Permissions.** 0600 by default, 0660 if there is a `GROUP` and no `MODE` (`NEWS` of
udev 155). Usual groups in the published rules: `disk`, `cdrom`, `tape`, `kmem`, `tty`,
`dialout`, `input`, `video`, `render`, `audio`, `kvm`, `lp`, `clock`, `sgx`. Usually open for
all: `ptmx`, `tty`, `fuse`, `net/tun`, `vsock`, `vfio/vfio` (0666), USB devices, joysticks,
`rfkill` and `ptp` for reading (0664), and by default of the build `kvm` and `renderD*`.
eudev: an invalid `MODE`, or an account that does not exist, is ignored alone; systemd
ignores the whole line for an unknown account. 258 and 259 ignored accounts that are not
system accounts; 260 accepts them again with a warning.

**Programs.** They run after the rules, as children of the daemon, which runs as root. Their
environment holds the properties of the device. Without an absolute path the program is
looked up in `/usr/lib/udev` or `/lib/udev`. Blanks divide arguments; single quotes group
them, in eudev double quotes too. Processes that remain are killed after the event. The unit
of systemd forbids network addresses and has its own mounts, so mounting and network access
do not work there; eudev has no such unit.

**Symbolic links.** Characters other than `0-9A-Za-z#+-.:=@_/` are replaced unless
`string_escape=none` is set. Since 263 the path must be normalised.

**Options.** `last_rule` was removed in udev 147, `ignore_device` in 148, `ignore_remove` in
152. An unknown option is ignored alone (eudev). The keys `BUS`, `SYSFS` and `ID` were removed
in udev 174, `WAIT_FOR_SYSFS` in systemd 222.

**USB.** All devices are authorised by default. The kernel's documentation warns that
descriptors can be imitated.

## How a rule is read here

| Case | udev | This crate |
|---|---|---|
| UTF-16 | nothing can be read | High; nothing evaluated |
| NUL, single carriage return | not documented | ends the line, so that a comment cannot hide a rule; finding |
| Carriage return before the line break | not documented | dropped; finding |
| Byte order mark | not documented | part of the first key, so the rule is broken; finding |
| Line that udev ignores | ignored | finding, **and what was read of it is judged like a working rule**. It will be repaired, and versions differ |
| Rule at the end of the file with a backslash | ignored | the same |
| More than 4096 bytes in a rule | eudev: up to 16383 | High; not evaluated |
| More than 64 expressions | not documented | High; the rest is not evaluated |
| Unquoted remainder, missing quote | line ignored | `UDEV-RULE-BROKEN`; what stands before it is judged |
| Unknown escape in `e"..."` | not documented | `UDEV-VALUE-UNCLEAR` |

## Kind of device

A table holds the usual names and subsystems of device files with a kind. Every match on
`KERNEL`, `SUBSYSTEM`, `ENV{DEVNAME}` or `ENV{SUBSYSTEM}` is compared with all entries. The
comparison asks whether the pattern *can* match a name of the entry, so `s?a`, `[s]d*` and
`*` are seen. For `!=` only entries that the pattern covers completely are taken out. What
is left is the set of possible kinds, and the most serious one is reported.

- `ENV{DEVNAME}` is compared with the whole path, such as `/dev/input/event0`.
- A name that the table does not have: the kind of the subsystem if that has only one kind,
  else unknown.
- No restriction left: all devices. Conditions that are true for every device, such as
  `KERNELS=="?*"`, or that are about another one, such as `TEST=="/etc/own"` and
  `ATTR{[dmi/id]board_name}`, are no restriction.
- Only restrictions that the text does not explain, such as `ENV{X}=="1"`: kind unknown.
- `SUBSYSTEMS`, `ATTRS{idVendor}`, `ENV{ID_INPUT}`, `ENV{ID_FS_USAGE}`, `DEVPATH` and similar
  are hints that are used if the first two say nothing.
- Only a condition that picks a product or a place makes the devices "certain" and lowers the
  severity for USB and input devices. A driver, a tag, a class of interfaces, the result of a
  program or a pattern such as `?*` does not.
- `ACTION`, `CONST`, `SYSCTL` and `IMPORT` do not restrict devices.
- `GOTO` with one condition restricts the rules up to its label to the opposite. A condition on
  `ATTR` or `ATTRS` restricts nothing, since devices without the attribute stay. With several
  conditions only devices that match all of them for certain are taken out. A jump that lands
  behind another `GOTO` cancels the restriction of that one. If that one has no condition, only
  the devices that jumped are left.
- `OPTIONS="static_node=NAME"` counts as a further device of that name, whatever the
  conditions say, also in a rule for `ACTION=="remove"`.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(text: &[u8]) -> Findings<N>;
pub fn audit_files<const N: usize>(files: &[RulesFile<'_>]) -> Findings<N>;

struct RulesFile<'a> { /* new(name: &'a str, text: &'a [u8]) */ }
struct Finding { severity, kind, place: Place, related: Option<Place> }
struct Place { file: Option<usize>, line: Option<u32> }
enum DeviceKind { Memory, Storage, Input, ..., AllDevices, Unknown }
enum TextSource { Device, Unknown, Cleaned }
```

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input, no recursion, no allocation.
- No output contains text from the input, also not from file names.
- A line that is not understood gives a finding.
- `len + dropped` is the number of findings.
- An open `MODE` gives a finding whatever other rules say.
- Each file is read four times. Work grows with the length of the text; the number of
  files enters squared, for sorting, and is limited to 128.

## Resource limits

128 files, 256 KiB each, 4096 bytes and 64 expressions for a rule, 64 labels and 32 pending
jumps in a file, 32 words in a command. Each limit has a finding.

## Error model

No error type. What cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change nothing.
Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code from documentation. Names of keys, options, devices, groups and properties are
facts. No rules file was copied; fixtures are synthetic. The code of
`sootmark-persistence` (`src/udev.rs`) and a part of `udev-rules` was seen; both have
permissive licences and nothing was taken from them. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- A wrong "fine": gaps are listed in the README. An empty result does not mean that devices
  are protected.
- Labels are compared by a hash of 64 bits that is not made against deliberate collisions.
  Whoever can write rules files is root anyway.

## Synthetic examples

`tests/typical.rs` and the README.

## Acceptance cases

Every finding present, and absent for the good spelling; every kind of device; patterns in
other spellings; guards with `GOTO`, missing labels, jumps past a guard; every row of the
table above; order and replacement of files; output searched for text of the input; no
panic on arbitrary bytes.

## Validation status

NOT_RUN.
