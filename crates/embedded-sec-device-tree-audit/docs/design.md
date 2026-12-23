# Design

## Problem

Say, offline and without trusting the file, whether a U-Boot control tree insists on signed images, and what a Linux
device tree opens, switches off or gives away.

## Non-goals

No signature verification, no statement that a boot chain is secure, no editing, no overlays, no binding checks.

## Evidence of gap

Checked 2026-12-23. The tables are in `../../specifications/device-tree-audit.md`. In short: sound parsers exist
(`dtoolkit`, `device_tree_blob`), but need Rust 1.88 and refuse unusual trees. `kawal` checks a few Android kernel arguments
and reserved memory with external programs. Nothing was found for the control tree of U-Boot.

## Modules

| Module | Content |
|---|---|
| `tree`, `text`, `error` | Header, one linear check of the structure block, lazy iterators, libfdt lookup, escaped names |
| `locate` | Device trees inside a larger file |
| `context` | Purpose, stage, keyed autoboot, work budget |
| `finding` | Table of kinds, places, bounded list |
| `audit` | Entry point, report, budget, shared look-ups |
| `key`, `control` | Keys, pre-load signature, `/config` |
| `kernel` | Splitting of kernel arguments, table of parameters |
| `linux`, `memory` | `/chosen`, devices, `/reserved-memory` |

## Invariants

- No panic, `unsafe`, recursion or allocation on any input.
- `Tree::parse` walks the structure block once and cuts it at the first defect. For each property it looks at up to
  256 bytes of its name.
- Every token moves the offset forward, so each walk ends.
- The unit of payment is the weight of the whole tree: its tokens plus a sixteenth of the bytes of its structure block. Each
  part of the audit pays for its walks in advance, rounded up. Two things are paid for separately: the bytes of
  `bootargs`, and the comparison of all pairs of reserved regions, which counts the length of the values too.
- A part that cannot pay is left out and gives `DTA-009`. The other parts still run.

## Report size (estimates, 64-bit / 32-bit)

| Part | Bytes |
|---|---|
| `Place` | 72 / 52 |
| `Finding` | 96 / 68 |
| 48 findings | 4608 / 3264 |
| `Tree` and the rest | about 180 / 120 |

The layout was estimated by hand; the compiler may choose another one.

## Decisions

- **Own reader.** The findings depend on what libfdt sees: first match, unit addresses, hidden properties.
- **Purpose as an argument without a default.** A guess would either hide `DTA-011` or report it for every Linux tree.
- **`DTA-020` always appears next to a required key.** The good result must not look like a proof.
- **Findings per kind and subject.** `nokaslr` and `selinux=0` are two findings. A full list keeps the severe ones and
  `is_complete` becomes `false`.
- **No `NoKeys` for a damaged tree.** The key can be behind the defect. `DTA-002` is High already.
- **A `kaslr-seed` of zeros is Info.** U-Boot replaces it, so it is a common placeholder, and Linux does not use it. U-Boot
  keeps another value, and then every device starts with the same one. Linux takes an `rng-seed` of zeros like any
  other, so that is Medium.
- **No console named gives `DTA-053`,** because Linux then uses the first console that registers. Only with kernel
  arguments: without them (`DTA-032`) the loader decides.
- **`config@0` gives `DTA-026` and `DTA-030`,** because U-Boot with a live tree does not find it.
- **An unterminated `status` counts as enabled,** and an undefined value as disabled with a finding. Kernels
  differ on the first; for the second, the kernel read does not use the device.
- **`console=null` hides `stdout-path`,** because Linux takes the console from the tree only without a `console=`
  parameter.
- **Two key nodes with the same name give no finding.** U-Boot goes through all subnodes to find the required keys, so
  both count.
- **Regions with several `reg` entries give `DTA-051`,** because Linux v7.3 reserves only the first one.
- **`selinux=`, `enforcing=` and `apparmor=` take a number.** The kernel documents 0 and 1 only. Another number, or a word
  such as `no` or `on`, is not judged as off or on; it gives `DTA-055`. The kernel may keep its default, which is permissive
  for `enforcing`. `embedded-sec-avb-vbmeta-inspect` does the same for the first two.
- **`--` ends only what the kernel reads.** systemd, dracut and the scripts of initramfs-tools go through all of
  `/proc/cmdline`. So `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot` and `rw` are judged there too, and so are names
  that look like a secret. `ro` and `roothash=` do not count there: they would hide a finding, and without an initramfs
  nothing reads them.
- **SysRq is Medium at most and has its own code.** It needs a keyboard or a serial console and gives dumps, signals and
  a restart, but no shell and no files. A debugger can change memory, so it is High (`DTA-042`). In development both are
  Info, like a console. For masks: 1, or a mask with 8 (dumps) or 64 (signals), is Medium; only 16, 32 and 128 (sync,
  read-only, restart) is Info; anything else is Low. `embedded-sec-sysctl-config-audit` has the same scale.
- **A small table for `sysctl.*=`.** It has six settings that one number decides, with the severities of
  `embedded-sec-sysctl-config-audit`. The crates have no path dependencies on each other, so the table is repeated. All
  other settings stay "not judged", which is a finding. A value without a documented meaning is Medium like every unclear
  argument; that crate has High for `suid_dumpable`, its worst value. A hyphen in the name of a setting is not an
  underscore, because the name is that of a file.
- **A weak dm-verity is still an integrity check.** `DTA-038` and `DTA-039` say that no check is visible, which would be
  wrong. `DTA-041` names the option.

## Compared with `embedded-sec-uboot-env-audit`

Both crates judge kernel arguments. The table of parameters, the severities, the shells, the blanks, `ro` and `rw` with a value,
`selinux=`, `sysctl.*=`, the weak options of dm-verity and the words after `--` are the same. If you change one of them
here, change it there too. The remaining differences have a reason:

| Point | Here | There | Reason |
|---|---|---|---|
| Value that is not known | does not occur | Unresolved, Medium; `init=` Medium | Only an environment has references, and words are cut at 64 bytes |
| Quotes | read as the kernel does | in a `setenv` all quotes are dropped, single quotes too; elsewhere double quotes are removed everywhere in a word | The shell of U-Boot takes a level of quotes away first |
| Weak options of dm-verity | only in the value of the parameter | also in words without `=` | Without its quotes, a table falls apart into words |
| Length from which the list may be cut | bytes of the property | sum of the words with one blank each | The list there is put together from several variables |
| No console named | also looks at `stdout-path` | only for `bootargs` with every part known | `stdout-path` is in the device tree |
| Secret in a URL | `DTA-034` on the argument list | on the variable | The value of every variable is searched there |
| `bootstopkey...`, `bootdelaykey...` | a secret by name | not a secret by name, they have their own findings | They are variables of U-Boot, not kernel parameters |

Neither crate reports a quote that is never closed. The README says so.

`embedded-sec-kernel-config-audit` has the same table for the built-in command line. Its design notes list what differs
there.

`clearcpuid=` and `dm_verity.keyring_unsealed=` are "not judged" in all three crates. The first depends on the CPU feature
that it names, the second on what user space does before it closes the keyring.

## Error model

`Error` only for a header, block or root node that cannot be read. Every later defect is a finding.

## Dependencies and features

None. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 in a separate crate.

## Threat model

The blob is attacker-controlled. Considered: offsets and lengths outside the blocks, overlapping blocks, missing
terminators, unknown tokens, deep nesting, duplicates, unit addresses, hidden properties, very many nodes and regions
(budget), control characters in names (escaped), a flood of findings. Not covered: a control tree that is replaced after
the audit.

## Open questions

- Should the memory reservation block be compared with `/reserved-memory`?
- Should the debug module of RISC-V be added? Its `compatible` was not checked in a source.
- Should overlays be judged? They can add `bootargs` or enable a node.
