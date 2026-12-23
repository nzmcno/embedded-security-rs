# Report agent-83 — udev-rules-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| udev-rules-audit (P2) | CREATE `embedded-sec-udev-rules-audit` | crate, `specifications/udev-rules-audit.md`, `tasks/udev-rules-audit.md` |

The registry said that no crate judges udev rules. That is only partly right: `udev-rules` (MIT, not on crates.io) checks
the grammar, `sootmark-persistence` marks some commands, and two GPL crates check packages. None judges `MODE` by kind of
device, and all need `std`. `udevadm verify` checks the grammar better than this crate; the README recommends using both.

## Licence review

Manual pages, release notes, published rules files and kernel documentation were read as documentation. No C source of
systemd, udev, eudev or BusyBox was opened, and no rules file was copied. Parts of two crates with permissive licences
were read for the comparison; nothing was taken from them. Parts of `embedded-sec-systemd-unit-audit` were taken over
and are named in `docs/design.md`.

## Facts that differ from what one may expect

- One unknown key or wrong operator switches the whole rule off, but a missing comma does not.
- A `GOTO` without its label skips nothing, so the rules behind it apply to every device.
- `PROGRAM=` and `IMPORT{}=` mean the same as `==`.
- `last_rule`, `ignore_device` and `ignore_remove` were removed long ago. Rules that rely on them no longer restrict.
- systemd 258 and 259 ignore accounts that are not system accounts, 260 accepts them again with a warning.
- With systemd, a rule cannot mount or use the network itself, because of the unit of the daemon.

## Decisions the task left open

- Rules that udev ignores are judged as if they worked, since somebody will repair them.
- The conditions of a rule are compared with a table of 86 usual device files. The most serious kind that is left counts.
- Memory, storage, input and "all devices" are High, an unknown kind is Medium.
- `TAG+="systemd"` gives no finding. `uaccess` is Low for devices that are as good as root, else Info.
- `mdev.conf` is out of scope: other format, other keys.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. All source files were read again for
type and borrow errors, and the expected results in `tests/` were traced by hand. Text searches showed that all 65 codes
are in the README and in the expected results, that the README names no other code, and that both licence files equal
the root copies.

Changed on the way:

1. When a `GOTO` arrived at its label, jumps that began later were forgotten, so a section behind them was judged for the
   wrong devices. They now stay on their way without restricting. `tests/jumps.rs` has the case.
2. `[[:alpha:]]` at the start of brackets was read wrongly.
3. `SUBSYSTEM!=` with a pattern took out devices that the pattern only might match.
4. A field was read only by tests, which would have been a warning; a `const fn` and three type inferences were made
   safer for older compilers.
5. The test for "no rules" used a second buffer of 4096 bytes on the stack; it now looks at the lines alone.

## Unresolved issues and assumptions

- From general knowledge, not from a source that was read: that `ID_*` properties have unusual characters replaced, how
  `^`, backslash and `[:class:]` work in patterns, and that Thunderbolt has an attribute `authorized`.
- Not documented: NUL bytes, carriage returns and byte order marks in rules files.
- eudev documents double quotes around arguments, systemd only single ones. Both count here.
- A device with an unusual name gets the kind "unknown", so an open vendor driver for memory is Medium, not High.
- What scripts and units do, and files that a shell writes, are not judged.
- `src/secret.rs` and the lists in `src/command.rs` have to be kept equal to `embedded-sec-systemd-unit-audit` by hand.
- Licences of proptest and libfuzzer-sys are taken from `tasks/AGENT_BRIEF.md`.
- Resource numbers are estimates; about 16 KB of stack is a lot for a microcontroller task. Formatting was not checked
  with rustfmt.
- Nothing was compared with a real udev. `docs/validation.md` lists the steps.
