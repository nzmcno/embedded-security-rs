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
10. **A weak dm-verity is still an integrity check.** `ignore_corruption` and `check_at_most_once` give `UEA-069`
    next to the check that they weaken. `UEA-066` and `UEA-067` say that no check is visible, which would be wrong.
11. **`selinux=`, `enforcing=` and `apparmor=` take a number.** The kernel documents 0 and 1 only. Another number, or a
    word such as `no` or `on`, is not judged as off or on; it is unresolved. The kernel may keep its default, which is
    permissive for `enforcing`. `embedded-sec-avb-vbmeta-inspect` does the same for the first two.
12. **A list without `console=` gives `UEA-079`,** because Linux then chooses a console by itself. Only for `bootargs`,
    since other variables hold parts of the list, and only if every part of the list is known.
13. **`init=/init` counts as a replaced init (Low).** `embedded-sec-avb-vbmeta-inspect` has Info there, because Android
    documents it as the normal value.
14. **SysRq is Medium at most and has its own code.** It needs a keyboard or a serial console and gives dumps, signals
    and a restart, but no shell and no files. A debugger can change memory, so it is High (`UEA-070`). In development
    both are Info, like a console. For masks: 1, or a mask with 8 (dumps) or 64 (signals), is Medium; only 16, 32 and 128
    (sync, read-only, restart) is Info; anything else is Low. `embedded-sec-sysctl-config-audit` has the same scale.
15. **A small table for `sysctl.*=`.** It has six settings that one number decides, with the severities of
    `embedded-sec-sysctl-config-audit`. The crates have no path dependencies on each other, so the table is repeated.
    All other settings stay "not judged", which is a finding. A value without a documented meaning is Medium like every
    unresolved argument; that crate has High for `suid_dumpable`, its worst value. A hyphen in the name of a setting is
    not an underscore, because the name is that of a file.
16. **`--` ends only what the kernel reads.** systemd, dracut and the scripts of initramfs-tools go through all of
    `/proc/cmdline`. So `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot` and `rw` are judged there too, and so are
    names that look like a secret. `ro` and `roothash=` do not count there: they would hide a finding, and without an
    initramfs nothing reads them.

## Compared with `embedded-sec-device-tree-audit`

Both crates judge kernel arguments. The table of parameters, the severities, the shells, the blanks, `ro` and `rw` with a value,
`selinux=`, `sysctl.*=`, the weak options of dm-verity and the words after `--` are the same. If you change one of them
here, change it there too. The remaining differences have a reason:

| Point | Here | There | Reason |
|---|---|---|---|
| Value that is not known | Unresolved, Medium; `init=` Medium | does not occur | Only an environment has references, and words are cut at 64 bytes |
| Quotes | in a `setenv` all quotes are dropped, single quotes too; elsewhere double quotes are removed everywhere in a word | read as the kernel does | The shell of U-Boot takes a level of quotes away first |
| Weak options of dm-verity | also in words without `=` | only in the value of the parameter | Without its quotes, a table falls apart into words |
| Length from which the list may be cut | sum of the words with one blank each | bytes of the property | The list here is put together from several variables |
| No console named | only for `bootargs` with every part known | also looks at `stdout-path` | `stdout-path` is in the device tree |
| Secret in a URL | `UEA-061` on the variable | on the argument | The value of every variable is searched here |
| `bootstopkey...`, `bootdelaykey...` | not a secret by name, they have their own findings | a secret by name | They are variables of U-Boot, not kernel parameters |

Neither crate reports a quote that is never closed. The README says so.

`embedded-sec-kernel-config-audit` has the same table for the built-in command line. Its design notes list what differs
there.

`clearcpuid=` and `dm_verity.keyring_unsealed=` are "not judged" in all three crates. The first depends on the CPU feature
that it names, the second on what user space does before it closes the keyring.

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
