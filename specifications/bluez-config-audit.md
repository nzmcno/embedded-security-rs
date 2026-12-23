# Specification: embedded-sec-bluez-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-80 |

## Problem

The owner of an embedded Linux device wants to know whether the configuration
files of BlueZ make the device easier to pair with, to find or to control than
intended. The files are easy to misread. A missing line means a default, and
defaults changed between releases. A value with a comment behind it is refused
without any effect on the start of the service. One malformed line makes BlueZ
ignore the whole file.

Input: the bytes of `main.conf`, `input.conf` or `network.conf`, which of them it
is, and the BlueZ version if known. Output: typed findings with stable codes,
severities and line numbers.

## Non-goals

- Radio, D-Bus, opening files, asking a running service.
- The stored state in `/var/lib/bluetooth`, `bluetooth.conf` of D-Bus, unit files,
  mesh and OBEX configuration.
- Audio, power use, reconnection and radio timing.
- Descriptions of attacks.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `bluetoothd`, `bluez config`, `bluetooth
hardening`, `bluetooth security`, `bluetooth audit`, `bluetooth settings`,
`main.conf`, `gkeyfile`, `glib key file`, `linux hardening audit`, `ini no_std`,
`desktop entry no_std ini`, and those of the coordinator (`bluez`, `bluez main.conf`,
`bluetooth config audit`). GitHub repository searches: `bluez config audit`,
`bluetoothd hardening`, `bluez main.conf`, `bluetooth hardening linux`, `bluetooth
config audit`, `bluez security check`, `ClassicBondedOnly`, `bluez` in Rust. Only the
first page of each result was read. Negative search results are not proof of absence.

| Candidate | Licence | What it does | Missing |
|---|---|---|---|
| [`bluer`](https://crates.io/crates/bluer) 0.17.4, [`bluebus`](https://crates.io/crates/bluebus) 0.1.12, bluez-async and others | not checked | clients of the running service | do not read the files (judged by their descriptions) |
| [`pledgeshield`](https://crates.io/crates/pledgeshield) 0.0.2 | not checked | audits a personal computer, also Bluetooth | a text search in its `src/harden/bluetooth.rs` shows calls of `bluetoothctl`, no configuration file |
| [`ble-doctor`](https://crates.io/crates/ble-doctor) 0.3.3 | not checked | judges a BLE device or a recording | does not look at the host configuration (judged by its README) |
| [`bulwark-core`](https://crates.io/crates/bulwark-core) 0.1.1, [`hardhat-core`](https://crates.io/crates/hardhat-core) 0.1.0 | not checked | audit of a Linux host or kernel | their READMEs do not mention Bluetooth |
| [`gerbil-ini`](https://crates.io/crates/gerbil-ini) 0.1.4 and other INI readers | not checked | read INI text, some without `std` | none states that it follows GLib's rules; no judgement |
| [bluetooth-hardening-toolkit](https://github.com/pdubbbbbs/bluetooth-hardening-toolkit) | MIT by its README | shell scripts that change a system | not a library; judged by the first part of its README |

Decision: **CREATE**. The gap is a library without `std` that knows the defaults of
these files for each release, says which lines have no effect, and judges the rest.

## Sources

Read on 2026-12-23. BlueZ is GPL-2.0-or-later with parts under LGPL-2.1-or-later.

Documentation and published files, for facts only:

- `src/main.conf`, `profiles/input/input.conf`, `profiles/network/network.conf` at
  all tags from 5.0 to 5.88 and on the master branch, compared by key and default.
  <https://github.com/bluez/bluez>, a mirror of the repository on kernel.org.
- `ChangeLog` (newest entry 5.88), messages of 27 commits, dates of tags.
- `doc/bluetoothd.rst.in`, `doc/org.bluez.Adapter.rst`, `doc/mgmt-protocol.rst`,
  `doc/settings-storage.txt`.
- GLib: <https://docs.gtk.org/glib/struct.KeyFile.html> and the pages of
  `get_boolean`, `get_integer`, `get_string`, `load_from_file`.
- CVE-2023-45866 and CVE-2020-0556 at NVD;
  <https://security-tracker.debian.org/tracker/CVE-2023-45866>;
  <https://ubuntu.com/security/CVE-2023-45866>.
- BlueZ issues 673, 688, 1165 and 2034 about devices that need `ClassicBondedOnly=false`.

**Source code read.** The documents do not say what happens to a value that is not
accepted, how numbers are read, or what a malformed file leads to. For that, these
places were read:

| File | What for | Tags |
|---|---|---|
| `src/main.c` | loading the file, key tables, reading of numbers, booleans and words, defaults | read at 5.88, 5.60; searched at 5.22 to 5.88 |
| `profiles/input/manager.c` | loading, keys | 5.54, 5.70, 5.72, 5.88 |
| `profiles/input/device.c`, `profiles/input/hog.c` | defaults of `ClassicBondedOnly` and `LEAutoSecurity`, what the latter does | excerpts, 5.54 to 5.88 |
| `profiles/network/manager.c` | loading, `DisableSecurity` | 5.88 |
| `plugins/policy.c` | `AutoEnable` | 5.60, 5.65, 5.88 |

The author took the finer rules of GLib (escapes, brackets in names, `1` and `0` as
booleans, bytes behind a number) from `specifications/rauc-config-audit.md` and its
review (`reports/reviewer-69.md`), which read `gkeyfile.c`.

The reviewer (reviewer-81) compared `src/main.c` and the three published files by key,
default and way of reading at all tags from 5.22 to 5.88, partly with text searches, read
the other files above at some tags, and also:

| File | What for | Versions |
|---|---|---|
| `src/adapter.c`, `src/agent.c` | pairing without an agent, stored timeouts | excerpts, among others 5.22, 5.50, 5.51 |
| `profiles/audio/csip.c`, `src/shared/csip.c` | when the key of a device set is published | excerpts, 5.67 to 5.88 |
| GLib `gkeyfile.c` | rules for lines, `Encoding` | 2.56.4, 2.74.6, 2.84.0, 2.86.0 |
| Linux `net/bluetooth/smp.c`, `hci_core.c`, `hci_event.c` (GPL-2.0) | what happens without input and output | excerpts, 4.14; `hci_event.c` also 6.6 |

**Licence review: DONE** on 2026-12-23, as a technical reading, not as legal advice.
`src/value.rs`, `src/judge.rs`, `src/settings.rs` and `src/text.rs` have their own
structure, order and wording. In `src/key.rs` the lists of names followed the order of
the source, in `[GATT]` also where the published file has another one. The reviewer put
sections and names into alphabetical order. A search for equal runs of five words in
the crate and the files read found only names of licences and one UUID.

## How the files are read

| Case | BlueZ | This crate |
|---|---|---|
| File missing | defaults | caller passes an empty text |
| Malformed line: no `=`, text behind `]`, `;` comment, a setting before the first section | GLib refuses the file, BlueZ writes a log line and uses all defaults | High finding for the first such line; only defaults are judged |
| `Encoding=` in the first section with another value than `UTF-8` in any letter case | GLib refuses the file | the same as for a malformed line |
| UTF-8 byte order mark, UTF-16 | becomes part of the first line, which is then malformed; UTF-16 big endian without a mark reads as empty lines | the same rule, no special case |
| `#` at the start of a line, also after blanks | comment | the same |
| `#` behind a value | part of the value | the same; most such values are then refused |
| Letter case of sections, keys and values | matters. `KernelExperimental` ignores it in values | the same |
| Section or key that BlueZ does not know | log line, ignored | finding |
| Key in another section | ignored | finding |
| Section repeated | merged | the same |
| Key repeated | the last one counts, also if it is refused | the same, and a finding |
| `Key[de]=` | a translation, ignored. `[C]` means the key itself since GLib 2.84 | Medium finding, not judged |
| Booleans | `true`, `false`, `1`, `0`; blanks at the end are allowed | the same. `yes` and `on` are refused |
| Words | exact, blanks at the end count | the same |
| Numbers up to 5.66 | decimal; what follows behind a blank is ignored | the same |
| Numbers since 5.67 | decimal, `0x`, or octal with a leading `0`; nothing may follow; an empty value is 0 | the same |
| Timeouts in 5.69 | every value is refused, by an error in the check of the range | the same. Without a version, an Info finding for a limited `PairableTimeout` |
| `KeySize` in 5.67 and 5.68 | 7 to 15 are refused, by a comparison the wrong way round; above 16 is accepted | 7 to 15 the same; above 16 is reported as refused |
| Negative or very large numbers | depend on the release and on the size of `long` | judged as "no limit" for timeouts |
| Refused value | the default stays | finding; the default is judged |
| NUL byte | ends the line | the same, and a finding |
| Escapes (`\s`, `\t`, ...) | resolved in words and numbers. Since 5.67 blanks before a number are skipped, so `\s0` is 0 | not resolved; a value with a backslash is reported as refused |

A timeout such as `0 # forever` is 0 up to 5.66 and refused since 5.67.

## Settings that are judged

"Since" and defaults are from the published files of each release, checked against
the source. The source counts where the two differ.

| File, section | Key | Since | Default | Accepted |
|---|---|---|---|---|
| main, General | `DiscoverableTimeout` | before 5.22 | 180 | seconds, 0 = no limit |
| | `AlwaysPairable` | 5.51 | false; before, BlueZ behaves as with true | boolean |
| | `PairableTimeout` | before 5.22 | 0 | seconds, 0 = no limit |
| | `DebugKeys` | before 5.22 | false | boolean |
| | `ControllerMode` | 5.25 | dual | dual, bredr, le |
| | `Privacy` | 5.43 | off | off, device; since 5.63 also network, on, limited-network, limited-device |
| | `JustWorksRepairing` | 5.54 | never | never, confirm, always |
| | `Experimental` | 5.59 | false | boolean; 5.62 to 5.64 a list, in which everything but `false` and `off` switches the interfaces on |
| | `KernelExperimental` | 5.65 | false | true, on, false, off, `*`, list of UUIDs |
| | `SecureConnections` | 5.67 | on | off, on, only |
| | `Testing` | 5.76 | false | boolean |
| main, GATT | `KeySize` | 5.51 (`MinEncKeySize` in 5.50) | 0 | 0, 7 to 16 |
| | `ExportClaimedServices` | 5.80 | read-only | no, false, off, read-only, read-write |
| | `Security` | 5.87 | auto | auto, low, medium, high, fips, 1 to 4; only with `Testing` |
| main, CSIS | `Encryption` | 5.67 | false; true since 5.71 | boolean |
| main, Policy | `AutoEnable` | 5.35 | false; true since 5.65 | boolean |
| input, General | `ClassicBondedOnly` | 5.54 | false; true since 5.71 | boolean |
| | `LEAutoSecurity` | 5.55 | true | boolean |
| network, General | `DisableSecurity` | before 5.22 | false | boolean |

Notes:

- `CSIS.Encryption` was documented as on from the start, but the source sets this default
  only since 5.71. 5.67 to 5.69 documented `yes`, which is refused. The key is published
  only if `SIRK` is set, so the crate reports the default only then.
- 5.22 to 5.46 have the name `AlwaysPairable` in the table of known keys, but never read
  it. 5.47 to 5.50 do not have the name.
- Up to 5.85 the table of known keys has `ScanIntervalAdvMonitoring` and
  `ScanWindowAdvMonitoring`. Only the names with `Monitor` have an effect.
- 5.43 to 5.62 documented `network` for `Privacy`, but the reader refused it and
  privacy stayed off.
- `network/on` in the documentation means two spellings. Written like that it is
  refused.
- 5.74 to 5.84 showed `Client` under `[CSIS]`, where it has no effect. It belongs to
  `[GATT]`.
- Up to 5.43 the line `[Policy]` was itself a comment. Whoever enabled only
  `AutoEnable` below it put the key into `[General]`, where it has no effect.
- 5.71 was tagged on 2023-12-13. The change of the default of `ClassicBondedOnly` is of
  2023-10-10, after 5.70. CVE-2023-45866 is the reason given by NVD and distributions;
  the commit itself names the HID specification.

Known, without a judgement: the other keys of these files up to 5.88. Their values
are not checked. Examples are `Name` (its default contains the BlueZ version),
`DeviceID`, `ReverseServiceDiscovery`, `FilterDiscoverable`, `FastConnectable`,
`Cache`, `Client`, `SIRK`, `IdleTimeout`, `UserspaceHID`.

Keys on the master branch after 5.88 (`[HDT]`, `[Input] LongReportMap`, `[CSIS]
AutoAcceptMembers`) are unknown to the crate.

## Versions

- Compared: 5.22 to 5.88. An older or newer version is judged like the nearest one, with
  a finding.
- **Pairing depends on a registered agent only since 5.51.** Up to 5.50, BlueZ allows
  pairing at each start and, without an agent, tells the kernel that the device has no
  input and no output. The kernel then accepts others without a question. A
  `PairableTimeout` ends this after its time.
- Without a version, defaults are the worst of all releases, and a value that not
  every release reads in the same way gives a finding. A setting that protects and
  that older releases do not know gives a finding as well.
- **Distributions change defaults without changing the version.** Debian fixed
  CVE-2023-45866 in packages of 5.50, 5.55 and 5.66, Ubuntu in packages of 5.37 to
  5.70. The crate cannot see that. A missing `ClassicBondedOnly` before 5.71 is reported
  as High, and the message says that the distribution may have changed it. Writing
  `ClassicBondedOnly=true` ends the doubt from 5.54 on.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(
    file: ConfigFile,
    text: &[u8],
    version: Option<BluezVersion>,
) -> Findings<N>;

enum ConfigFile { Main, Input, Network }
struct BluezVersion { /* new(major, minor) */ }
struct Finding { severity, kind, line, related }
```

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input, no recursion, no allocation.
- At most two walks over the text. The second starts only if the first found no
  malformed line.
- No output contains text from the input. Names of keys come from the crate.
- `len + dropped` is the number of findings.
- A judged setting that is refused, misplaced, misspelled in letter case, repeated or
  not known to the stated release has a finding.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change nothing.
Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code. Names of sections, keys and values, defaults and releases are facts.
MIT OR Apache-2.0. Review DONE, see "Source code read".

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed. `SIRK` is a key, and
  `Name` and `DeviceID` identify a product.
- A wrong "fine": known gaps are listed in the README. An empty result does not mean
  that nobody can pair.

## Synthetic examples

`tests/typical.rs` and the README.

## Acceptance cases

Every finding present and absent, each default before and after its change, every row
of "How the files are read", refused spellings for each kind of value, unknown and
extreme versions, output searched for values of the input, no panic on arbitrary bytes.

## Validation status

NOT_RUN.
