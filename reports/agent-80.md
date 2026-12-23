# Report agent-80 — bluez-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| bluez-config-audit (P2) | CREATE `embedded-sec-bluez-config-audit` | crate, `specifications/bluez-config-audit.md`, `tasks/bluez-config-audit.md` |

The BlueZ crates found are clients of the running service. `pledgeshield` audits Bluetooth by calling `bluetoothctl`.
Only the first page of each search was read.

## Licence review: PENDING

The documents do not say what BlueZ does with a value that it does not accept, how it reads numbers, or what a malformed
file leads to. For that, parts of `src/main.c`, `plugins/policy.c`, `profiles/input/{manager,device,hog}.c` and
`profiles/network/manager.c` were read (GPL-2.0-or-later, LGPL-2.1-or-later). The specification lists tags and reasons.
Nothing was copied. Somebody else should compare `src/value.rs`, `src/key.rs` and `src/judge.rs` with these files.

## Facts that differ from what one may expect

- One malformed line, such as a comment with `;`, makes BlueZ ignore the whole file and use its defaults.
- `ClassicBondedOnly=true # comment` is refused, so before 5.71 the device stays open.
- The default of `ClassicBondedOnly` changed after 5.70, but distributions changed it in packages of older versions.
- `Privacy=network` was documented from 5.43 and refused up to 5.62.
- `DiscoverableTimeout=0 # forever` is 0 up to 5.66 and refused since 5.67.
- Up to 5.43 the published file had `[Policy]` as a comment, so `AutoEnable` alone ended up in the wrong section.

## Decisions the task left open

- Defaults are reported too, mostly as Info. An empty text stands for a missing file.
- `BLUEZ-UNBONDED-INPUT-BY-DEFAULT` is a kind of its own, since a distribution may have changed the default.
- Without a version, defaults are the worst of all releases, and protections that older releases ignore give a finding.
- Each file is judged alone, so `ControllerMode=le` does not soften a finding in `input.conf`.
- More than an hour of visibility is Low, no limit or a day and longer Medium.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. All source files were read again for
type and borrow errors, and the expected results in `tests/` were traced by hand. Text searches showed that all 38 codes
are in the README and in the expected results, that the README names no other code, and that both licence files equal
the root copies.

Changed on the way:

1. U+202F was not reported as a misleading character, although U+00A0 was.
2. `AlwaysPairable` was missing from 5.47 to 5.50; the first version of the table did not know that.
3. A comment and the design said that values are read in three ways. The three probed releases only cover every change
   of a single key together. A release that changes a key may need another one.

`Cargo.toml`, `src/version.rs` and the first `src/text.rs` were written with shell heredocs instead of the write tool,
against the task. They were read again afterwards.

## Unresolved issues and assumptions

- Finer rules of GLib come from the specification and review of `rauc-config-audit`. GLib's source was not opened.
- A negative or very large timeout counts as no limit; a 64-bit build since 5.67 refuses it.
- Escapes are not resolved, so a value with a backslash is reported as refused.
- Values of about 70 known keys without a judgement are not checked, nor whether the release knows them.
- Which devices each setting excludes comes from the published files and a few issues. That LE Secure Connections came
  with Bluetooth 4.2 is general knowledge.
- That stored settings of an adapter win over `main.conf` is from `settings-storage.txt`, not from a test.
- Resource numbers are estimates. Formatting was not checked with rustfmt.
- Nothing was compared with a real `bluetoothd`. `docs/validation.md` lists the steps.
