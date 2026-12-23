# Specification: embedded-sec-dbus-policy-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE, with a known overlap: see "Evidence of gap" |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-82 |

## Problem

Embedded Linux devices often have services of their own that run as root and
listen on the D-Bus system bus. The configuration files of the bus decide which
local programs may talk to them. The language of these files has traps: a rule
without a destination holds for all services, the last matching rule wins, and
files of one directory are read in no defined order. The maintainers of D-Bus say
so themselves ("not straightforward", `SECURITY.md`).

Input: the texts of `system.conf` or `session.conf` and of the files that they
include, from the caller's own device. Output: typed findings with stable codes,
severities, file and line.

## Non-goals

- Judging services, polkit, activation files, rules of SELinux and AppArmor.
- File access, connections to a bus, sending or receiving messages.
- Answering whether a certain user may send a certain message. That needs the
  groups of the user and the names that are on the bus.

## Evidence of gap

Checked 2026-12-23 with the crates.io API, queries `dbus policy`, `dbus config`,
`dbus audit`, `dbus security`, `dbus-daemon`, `busconfig`, `dbus lint`, `polkit`,
`polkit rules`, `lamco-dbus`, `dbus-launch`. Nothing was built. Negative search
results are not proof of absence.

**One tool overlaps.** The claim in the registry, that nothing judges these files,
is not right.

| Candidate | Version, licence | What it does | Missing here |
|---|---|---|---|
| [`lamco-dbus-tools`](https://crates.io/crates/lamco-dbus-tools) | 0.4.3 (2026-12-16), MIT OR Apache-2.0, Rust 1.89 | `dbussee audit collect` reads the policy of a machine, or of a copy with `--root`; `dbustell audit` reports `POL-001` to `POL-007` (no destination, any destination, own for everybody, differences between dbus-daemon and dbus-broker, unknown accounts, `at_console`, broken files) and `AUD-001` to `AUD-007` (units, polkit). Its evaluator was compared with real daemons | It is a set of programs: the library exposes only `run_cli`, needs `std`, tokio and zbus. Its list of findings has nothing about `listen`, `auth`, `allow_anonymous`, `user`, `limit`, eavesdropping, replies nobody asked for, denies that a later allow lifts, secrets or misleading characters |
| [`busd`](https://crates.io/crates/busd) | 0.9.0, MIT | a bus; reads the same files to apply them | does not judge them; `std` |
| [`abusd`](https://crates.io/crates/abusd) | 0.0.4, EUPL-1.2 | a bus, "not yet functional" | the same |
| `dbus-launch`, `dbus-router`, `polkit*`, `zbus_polkit`, `usbguard-gui`, `wayward`, `apparmor-policy` | - | clients, agents and other formats | do not read these files |

Read for this: README, manifest, `src/lib.rs`, the lists of source files, the list
of findings, the description of the evaluation and a manual page of
`lamco-dbus-tools`; the README and lists of source files of `busd`; the README of
`abusd`. The last row was judged by descriptions only.

Outside of Rust, `lintian` (Debian) checks such files in packages. Descriptions of
three of its checks were read, no source.

**Why not REUSE or WRAP.** For a person who has the whole root directory on a Linux
machine, `lamco-dbus-tools` is the better choice, since it also looks at units and
polkit. The README says so. It cannot be called with a text, does not run without
an operating system, and needs a newer compiler than this repository's 1.81, so
there is nothing to wrap. It also leaves out the settings of the bus itself. The
coordinator can still decide for REUSE; then this package should not be published.

### XML reader

| Candidate | Version | Result |
|---|---|---|
| [`xmlparser`](https://crates.io/crates/xmlparser) | 0.13.6 (2023-09-30), MIT OR Apache-2.0 | **used.** `no_std`, no allocation, no dependencies, forbids `unsafe`, Rust 1.31 according to its README. The last release is three years old; no entry was found in the list of RustSec |
| [`xmltok`](https://crates.io/crates/xmltok) | 0.14.0 | fork of it, needs Rust 1.85 |
| [`roxml`](https://crates.io/crates/roxml) | 0.4.2 | needs Rust 1.95 |

`xmlparser` does not check that tags match, that an attribute occurs only once, or
that the input is complete, and it does not replace entities. This crate does.

## Sources

Read on 2026-12-23:

| Text | Used for |
|---|---|
| [dbus-daemon(1)](https://dbus.freedesktop.org/doc/dbus-daemon.1.html) | elements, attributes, order, defaults |
| [busconfig.dtd](https://dbus.freedesktop.org/doc/busconfig.dtd) | attributes of `include`. It is older than the manual in other places |
| [D-Bus specification](https://dbus.freedesktop.org/doc/dbus-specification.html) | addresses, names, largest message, monitoring |
| `SECURITY.md`, `NEWS`, `NEWS.pre-1-12`, `-14`, `-16` of dbus | advice, history. Texts for readers, no program code |
| [CVE-2014-8156](https://www.openwall.com/lists/oss-security/2015/01/27/25), [bug 18961](https://bugs.freedesktop.org/show_bug.cgi?id=18961) | advice on rules without a destination |
| lintian: `dbus-policy-without-send-destination`, `dbus-policy-excessively-broad`, `dbus-policy-at-console` | the same |
| dbus-broker **v37**, `src/launch/{config,policy}.c`, `src/bus/policy.c`, manual, wiki page "Deviations" | what it does differently |
| `docs/reference/policy-evaluation.md` of `lamco-dbus-tools` | statements about dbus-daemon, marked below |
| Expat, [reference manual](https://github.com/libexpat/libexpat/blob/master/expat/doc/reference.html) | the encodings that it knows by itself: UTF-8, UTF-16, ISO-8859-1, US-ASCII |

The source of the reference implementation (AFL-2.1 OR GPL-2.0-or-later) was not
opened. Its maintainers call it the only authoritative reference for the policy
language, so some behaviour stays unknown.

**dbus-broker is no longer Apache-2.0.** Its main branch, the coming version 38, is
GPL-3.0-or-later. Release v37 is Apache-2.0 according to `LICENSE`, `README.md` and
`AUTHORS`. Everything about dbus-broker here comes from v37. By mistake, one file of
the main branch (`src/launch/policy.c`) was read before its header was noticed; see
`reports/agent-82.md`. Nothing was copied from either.

## Facts

### Order

Default context, then groups in undefined order, then the user, then
`at_console="true"`, then `at_console="false"`, then mandatory. Within one of these,
the order of the file counts, and the last matching rule wins. Files of an
`<includedir>` are read in undefined order (dbus-daemon); dbus-broker sorts them,
according to `lamco-dbus-tools`.

### Rules

- Attributes in one rule must all match. Several rules are alternatives.
- `*` alone matches everything, also a missing field. `foo.*` is not a pattern.
- A rule without a destination holds for every service. A deny by interface also
  hits messages without an interface.
- `send_destination` means the owner of a name, under any of its names.
- `eavesdrop="true"` in an allow includes messages for others. In a deny it limits
  the rule to them.
- `*_requested_reply="false"` in an allow includes replies that nobody asked for.
- Not together: `send_*` with `receive_*`; `user` or `group` with anything else;
  `send_destination` with `send_destination_prefix`.
- Without rules: only the user of the bus may connect. What no rule allows is
  denied, also names and messages. The manual does not say this; dbus-broker v37
  does it, and dbus-daemon according to `lamco-dbus-tools`. The standard system bus
  denies method calls and names once more, and allows signals and expected replies.
- According to `lamco-dbus-tools`, not to the manual: dbus-daemon refuses a rule
  with a member but no interface and no path, and a message without a member, path
  or error name matches a rule that names one.

### History

| Change | Version |
|---|---|
| `send_broadcast`, `min_fds`, `max_fds` | 1.11.18. The release notes call them `min_unix_fds` and `max_unix_fds`; the manual and dbus-broker do not |
| `/var/run/console` no longer used for `at_console` by default; support for the old modules removed | 1.11.18; 1.15.0 |
| eavesdropping deprecated in favour of monitors | 1.11.14 |
| `send_destination_prefix` | 1.13.12, so 1.14 is the first stable version. What older ones do with it is not documented |
| `unix:tmpdir=` creates a socket with a path, like `unix:dir=`. Before, it was abstract on Linux | 1.15.2 |

`at_console` is still in the manual. Lintian and dbus-broker call it deprecated.

### dbus-broker, v37

| Case | What it does |
|---|---|
| Unknown element | ignored with all that is in it |
| Unknown attribute or value | dropped, **and the rest of the rule holds** |
| `send_destination_prefix` | unknown, so a rule with other attributes holds for all services |
| `send_*` with `receive_*`, either with `own`, `own` with `own_prefix`, `user` with `group`, `user` or `group` in a policy for one user or group | the rule is ignored |
| `eavesdrop`, `min_fds`, `max_fds` or `log` next to `own`, `user` or `group` | not checked, **the rule holds** |
| `send_error`, `receive_error`, `log` | read, but without effect |
| Rules about replies and errors | ignored; only expected replies are passed |
| Eavesdropping | not supported |
| `own="a.b"` | also covers `a.b.c` |
| A deny with an interface | does not hit a message without an interface |
| `at_console` | every user above the range of system users, and some listed ones |
| `listen`, `auth`, `allow_anonymous` | no effect; the socket comes from systemd |

## Public API (sketch)

```rust,ignore
pub fn audit_text<const N: usize>(text: &[u8], bus: Bus) -> Findings<N>;
pub fn audit_files<const N: usize>(files: &[ConfigFile<'_>], bus: Bus) -> Findings<N>;

ConfigFile::new("/etc/dbus-1/system.d/com.example.Updater.conf", text)
enum Bus { System, Session }
struct Finding { severity, kind, place: Option<Place>, related: Option<Place>, count }
struct Place { file: usize, line: Option<u32> }
```

There is no public parsed configuration.

## Format

| Case | This crate |
|---|---|
| Entities | the five of XML and numbers; any other gives a finding |
| DTD | the name of an external one is skipped; declarations inside of the file give a finding, since they can add attributes and entities |
| UTF-8, with or without byte order mark | read |
| US-ASCII or ISO-8859-1 declared | read; finding if a character is not ASCII |
| Another declared encoding | read as UTF-8, finding |
| UTF-16, other bytes | not evaluated, finding |
| First error in the XML | finding; what follows is not evaluated, as in the bus |
| Element in a wrong place, unknown element | finding, not evaluated |
| White space around a text such as `<user> bus </user>` | left out. What the bus does is not documented |

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input. No recursion, no allocation.
- No finding contains text from the input. Findings name elements, attributes and
  limits by enums.
- Every element that is not evaluated has a finding, as long as findings are not
  dropped; `len + dropped` is their number.
- Rules in an unclear policy are judged as if they held for everybody.

## Resource limits

| Limit | Value | When reached |
|---|---|---|
| Files | 128 | High, the rest is not evaluated |
| Nesting | 16 levels | High, tags below are not compared |
| Denies compared with allows | the first 32, with at most 6 attributes | Medium |
| Text of an element | 512 bytes | Medium, not judged |

Each text is read twice. Each allow is compared with at most 32 denies, each
include with at most 128 names. So work grows linearly with the input.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

`xmlparser = "0.13.6"` without default features. `alloc` and `std` exist per
repository skeleton and change nothing. Dev: `proptest = "1"`. Fuzz:
`libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code, written from documentation and from the behaviour of dbus-broker v37.
Names of elements and attributes are facts. Fixtures are synthetic; no
configuration file of D-Bus was copied. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- Leakage: names, paths, addresses, accounts. What remains visible: which rules are
  weak, on which lines.
- A wrong "fine": known gaps are listed in the README.

## Acceptance cases

Every finding present and absent, order within a file and between files, all
contexts, references in values, comments inside of values, limits at and above their
values, output searched for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
