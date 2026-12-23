# Design

The full specification, with evidence, format facts and the table of findings, is
`../../../specifications/uboot-env-audit.md`. This file records the design choices.

## Problem

Judge a stored or printed U-Boot environment without running it, without showing its values, and without
passing over what cannot be judged.

## Non-goals

Searching flash dumps, writing environments, a full shell, evaluating conditions, checking images.

## Structure

| Module | Role |
|---|---|
| `layout`, `context` | What the caller knows about the block and the device |
| `crc`, `image` | Header, CRC, detection of the layout, choice between two copies |
| `variables` | Entries of a block or lines of a text, redacted `Name` |
| `names` | What a variable is for, judged by its name |
| `shell` | Splits command text and kernel arguments into words |
| `command` | Table of U-Boot commands |
| `kernel` | Table of kernel parameters |
| `audit` | `Report`, framing and settings, state of the audit |
| `walk` | Follows boot commands |
| `args` | Judges lists of kernel arguments |
| `finding` | Findings, codes, bounded list |

## Decisions

1. **A copy with a wrong CRC is not audited.** The loader ignores it. Judging it would describe a boot that does
   not happen.
2. **Undocumented behaviour is not guessed.** If the flags do not decide, both copies are audited. If a name occurs
   twice, every occurrence is judged and followed.
3. **Conditions are not evaluated; reach is stated instead.** A tftp command in an `else` branch is still
   a way to boot, but not the same as one that always runs.
4. **One pass over text per reach.** A variable is walked again only if it is reached in a stronger way. This and the
   depth limit bound the work. Texts are identified by their address in the input, not by name, so duplicates
   and values set by scripts need no special case.
5. **Nested text drops quotes.** `setenv x 'a; b'` stores commands. Inside, every separator counts, whatever the
   quoting, because the two shells differ there. Outside, text is split as hush does; what only the simple shell
   would run can be missed.
6. **Values set by scripts are remembered** (name and place in the input), so `setenv x dhcp; run x` is seen. Since order
   and conditions are not known, running such a variable also gives an unresolved finding.
7. **Unknown commands give a finding.** The table therefore lists harmless commands too.
8. **Findings hold only names from tables, numbers, and variable names.** The payload type is `&'static str`, so
   the compiler prevents a value from entering a finding. Only `bootdelay` is a number from the input.
9. **Base64 tails.** In text, the last line of a Base64 value looks like `name=`. Such names are withheld.

## Left out on purpose

- Resolving a load interface or a FIT configuration that comes from a variable: reported as unresolved, or as a
  possible legacy image.
- Joining text and variables in kernel arguments.
- A public function for a caller's own list of variables.

## Invariants

- No panic and no allocation for any input. Every lexer step moves forward.
- At most 64 findings, no two equal.
- Input without a variable gives a finding.

## Error model

`Error` only for input that contradicts the stated layout. Text cannot fail.

## Threat model

Hostile bytes are in scope. Settings written to avoid a finding are handled for quotes, backslashes, abbreviations,
comments, duplicates, references and nested `setenv`; the README lists the gaps that remain.

## Open questions

- Should a value with backslashes be judged as U-Boot loads it? Now it is judged as written, with `UEA-078`.

Answered by the reviewer from the source of U-Boot v2025.10, read for facts only: the last of two equal names counts
(the first before relocation); NOR flash uses 1 and 0; `verify=n` skips the signature check even if a key is
required; `bootm` accepts a separate device tree next to a signed configuration.
