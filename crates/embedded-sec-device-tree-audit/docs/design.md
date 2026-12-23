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
