# Design

## Problem

Find out what the `sysctl.conf` and `sysctl.d` files of one's own Linux image set, and which of it weakens the device or has no effect. Specification with sources, reading rules and severities: `../../../specifications/sysctl-config-audit.md`.

## Structure

| Module | Role |
|---|---|
| `input` | Files, tool, role, limits; which files a tool reads in which order |
| `lines` | Encoding, lines, name and value of a line |
| `name` | Names: separators, interfaces, patterns, likely mistakes. Private, without `Debug` |
| `setting` | The table of settings, the rule for `all` and an interface, sets of settings |
| `value` | Numbers and paths |
| `judge` | What one value means for a role |
| `audit` | Table of lines, lines that count, combination, order of findings |
| `finding` | Findings, severities, report |

## Decisions

- **Two passes.** The first reads all files into a table of the lines that name a known setting. The second judges only lines that count. So a weak line that a later one replaces is not reported as weak, only as overridden.
- **The caller names the tool.** Without it, or with BusyBox, whose behaviour is not documented, every line is a candidate and the worst one is reported.
- **The crate sorts the files** for tools that read directories, so a wrong order of the caller cannot hide anything. For `sysctl -p` the order of the caller is the order of the command line.
- **No defaults.** A missing setting is unknown and reported once. For interface settings, unknown is a possible value: `all = 0` with a rule that needs both gives `SCA-NOT-SETTLED`.
- **An unknown result with a weak line is weak.** Somebody wrote the weak value on purpose, so it is reported at that line. The exception is a weak `all` next to a good line for a named interface: `all = 0` is needed there to use different values.
- **Weak, strong and unknown are combined, not numbers.** For `rp_filter` the maximum rule becomes "weak only if both are 0". Loose mode (2) is a note at its line, because it wins against 1.
- **An unclear value counts like the worst value** of its setting. Otherwise `"1"` with quotation marks would be milder than `1`.
- **A finding about uncertainty is never worse than the weakness it may hide.**
- **Names close to a known one** are reported, others only counted. Without the count, a wrong name would be silent; with a finding for each, every file would be full of them.
- **A leading zero** is accepted when octal and decimal agree, because then the base does not matter.
- **Severities follow `embedded-sec-uboot-env-audit`** where the kernel command line has the same switch.
- **`sysrq` is Medium at most.** It needs a keyboard or a serial console and gives dumps, signals and a restart, but no shell and no files. Dumps and signals (8, 64) reach processes, so they weigh as much as every function. 16, 32 and 128 only end a system that hangs. The scale is repeated in `uboot-env-audit` and `device-tree-audit`, where the setting can stand on the kernel command line.

## Invariants

- No panic on any input: no indexing with values from input, checked or saturating arithmetic on lengths.
- `len + dropped` is the number of findings.
- `Setting::ALL` is in the order of the declaration (tested), so that the bit of a setting is unique.
- If a limit is exceeded, no setting is judged and all are missing.

## Error model

There are no errors. What cannot be read is a finding.

## Threat model

- Hostile file: bounded work, checked access, fuzz target.
- Leak through reports or logs: excluded by the types, tested with a marker at every position.
- Somebody who writes the files so that a finding does not appear: see "Threat model" in the specification.
- Out of scope: process memory, and the caller's handling of the input.

## Open questions

- Undocumented behaviour of BusyBox `sysctl -p`, and what `ip_forward` resets. Tests on a running system could answer both without reading the source (`validation.md`).
- What IPv6 `all` does for `accept_redirects` and `accept_ra`.
- Severities and the limit of 4096 for `mmap_min_addr` are judgement.
