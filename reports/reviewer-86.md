# reviewer-86 — udev-rules-audit, package of agent-83

Date: 2026-12-23. First independent review of `crates/embedded-sec-udev-rules-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate) |
|---|---|---|
| 0 found | several would have failed because of the entry `*:*` (first row below) | about 85 %, after many changes in `device.rs` and `command.rs` |

| Tests now (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 38 | 49 | 5 | 1 | 1 |
| now | 40 | 52 | 5 | 1 | 1 |

Sources: udev(7) of systemd (main branch) and of eudev, published rules files of systemd, the kernel's ABI text for Thunderbolt.
No C source of systemd, udev or eudev was opened.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-udev-rules-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/device.rs:258` | the entry `*:*` (bsg) matched every pattern with a star at its end: `KERNEL=="event*"`, `"ttyUSB*"`, `"js*"` were storage, High | `#*:#*`; the star of a name takes no slash (`src/pattern.rs:70`) |
| `src/device.rs:582` | **too mild:** `DRIVERS`, `TAGS`, `PROGRAM`, `SUBSYSTEMS`, `ATTRS{bInterfaceClass}` and patterns such as `?*` counted as "certain devices", so 0666 on `hidraw` was Medium | "restricted" and "certain" are two fields |
| `src/device.rs:799` | **too mild:** `ATTR{idVendor}!="1209", GOTO` restricted to USB. udev(7): the condition is false if the attribute cannot be read | nothing is restricted; Medium only if the devices are USB for another reason |
| `src/device.rs:702` | **too mild:** `KERNELS=="?*"`, `DEVPATH=="/devices/*"`, `TEST=="/etc/own"`, `ATTR{[dmi/id]...}` made "all devices" unknown (Medium) | no restriction |
| `src/device.rs:553` | **too mild:** `KERNEL=="null\|own"` was usually open; `SUBSYSTEM=="block", KERNEL=="own0"` was unknown | a name that is not known counts; a subsystem with one kind decides |
| `src/device.rs:723` | **too mild:** `ENV{DEVNAME}=="/dev/input/event0"` matched nothing | compared with the whole path |
| `src/device.rs:200` | usual devices were missing: `nst`, `scd`, `pmem`, `ng`, `dax`, `bcache`, `dasd`, `drbd`, `rbd`, `zd`, `ublkb`, `msblk`, `mspblk`, `psaux`, `msr` | 101 entries instead of 86 |
| `src/device.rs:837`, `src/command.rs:876` | **too mild:** `chmod -R a+r /dev/input`, `chmod 666 /dev`, `//dev/mem` were unknown | directories are known |
| `src/device.rs:357` | `SUBSYSTEMS=="scsi"`, `"mmc"`, `"hid"` were unknown; `SUBSYSTEMS=="usb\|pci"` counted as USB only | table of parents; USB only if nothing else is named |
| `src/judge.rs:153` | **nearly silent:** `ACTION=="remove"` with `static_node=mem` and 0666 gave one Low | static nodes are judged |
| `src/judge.rs:236`, `:305` | a static node of the same kind was left out although it is more serious; `uaccess` ignored static nodes | both are judged |
| `src/judge.rs:175` | `KERNEL==""`, `KERNEL=="/dev/sda"`, `DEVPATH=="/sys/..."` can never be true, no finding | `UDEV-NEVER-MATCHES` |
| `src/value.rs:259` | **too mild:** `ID_SERIAL`, `ID_MODEL` and four others were "cleaned" (Low in a shell). Rules of systemd copy them from the device | text from the device, High in a shell; `ID_V4L_*` unknown |
| `src/value.rs:185` | `device_name`, `vendor_name`, `firmware_rev` were unknown | text from the device |
| `src/command.rs:724` | **nearly silent:** `sh /opt/$attr{serial}`; the script behind `bash -o pipefail -c`, `--rcfile F -c`, `python3 -W ignore -c`, `php -r`, `node --eval`, `perl -e'...'` | options of each language; `UDEV-TEXT-IN-PROGRAM`, `UDEV-TEXT-IN-SHELL` |
| `src/command.rs:592`, `:668` | in a shell: `. /tmp/x`, `eval`, `... \| sh`, `</dev/null telnetd` were not recognised | script, unclear, unclear, redirections are skipped |
| `src/command.rs:75`, `:558` | `taskset`, `chrt`, `stdbuf`, `strace`, `cgexec`, `watch`, `ip netns exec`, `/bin/s'h'` were just programs (Info) | `UDEV-PROGRAM-UNCLEAR` |
| `src/command.rs:893` | `chmod u+s` gave no `UDEV-MODE-ODD` | Low |
| `src/pattern.rs:189` | brackets with a backslash, `[=`, `[.` or `[:` without an end were read wrongly | not known, or an ordinary character |

New tests: `kinds_by_path`, `redirections`, `a_jump_by_attribute`, `programs_that_start_others`, `text_behind_options`; more cases in
`tests/permissions.rs`, `tests/programs.rs`, `tests/other_keys.rs` and the unit tests of `device`, `pattern`, `value` and `command`.
One expected value was changed because the behaviour changed: `SUBSYSTEMS=="own"` names no certain devices.

Documents: README (table size, certain devices, `ID_*`, `static_node`, `!=` on attributes, limitations, stack about 17 KB), design,
validation, and in the specification the facts about attributes, `ENV{}`, `static_node` and the kind of device.

## Checked, no error

- `src/jumps.rs`: sections, nested and crossing jumps, a label in the rule of the `GOTO`, repeated labels, full tables.
- `src/lines.rs`, `src/rule.rs`: comments and blanks in continued rules, escapes, prefixes, operators.
- Only the first `GOTO` of a rule counts, as eudev's manual says.
- Published rules of systemd: nothing above Low, except `RUN+="$env{REMOVE_CMD}"` (Medium, intended).
- Redaction: the changes add no text of the input to the output.

## Open

1. That `static_node` ignores the conditions is not said directly in a manual.
2. `DRIVER!=...` for a device without a driver: not documented.
3. `SUBSYSTEMS=="usb", MODE="0644"` is Info, although disks and keyboards behind USB fit as well.
4. `ENV{LD_PRELOAD}`, `ENV{PATH}`, devices named by number, `awk`, `sed`, `find -exec`, `env -S`, and files that a shell writes are not judged.
5. Which `ID_*` properties are cleaned is an assumption. For USB devices the new High can be too strict.
6. Vendor nodes, `ipmi`, `mei`, `iio`, `firewire` are unknown (Medium).
7. A digit in `KERNELS` or `DEVPATH` counts as a certain place, also in a broad pattern.
8. Words beyond the 32nd of a command are not judged; there is a finding for that.
9. `tasks/udev-rules-audit.md` was not in my assignment and may still have the old counts.
10. Nothing was compared with a running udev. The steps are in `docs/validation.md`.
