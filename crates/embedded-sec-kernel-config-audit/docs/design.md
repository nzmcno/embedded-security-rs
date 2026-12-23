# Design

## Problem

Find settings that weaken a device in the `.config` of one's own embedded Linux kernel, and be honest about options that are not in the text. Specification with sources, versions and reading rules: `../../../specifications/kernel-config-audit.md`.

## Structure

| Module | Role |
|---|---|
| `context` | What the caller knows, and what the audit assumed |
| `symbol` | Table of options: name, type, versions, architectures, dependencies |
| `scan` | One pass over the text. Private; types with parts of the text have no `Debug` |
| `audit` | Entry points, reasons for missing options, judgement |
| `arguments` | Built-in command line |
| `finding` | Findings, severities, report |

## Decisions

- **Missing has a reason.** The order is fixed: dependency, architecture, version, then the kind of the text. The first ones hold for a fragment too.
- **Complete needs proof:** heading, end, a line "is not set", and a line for four options that the build always writes. The caller can replace only the heading. Otherwise a truncated file would turn unknown options into "probably off".
- **Missing without a reason counts as off** in a complete text of a known version and architecture. Kconfig writes a line for every option that can be chosen, so a missing one is not active. `DependencyOff` counts as off too, and the effect is the same. With an unknown version or architecture the option can have another name, so it is one step less.
- **Contradictions make a fact unknown.** The crate does not decide who is right.
- **The configuration of another project is refused**, because its missing options would look like weaknesses of a kernel.
- **Several names of one protection:** a name that is off counts more than another one that is on. A name that this version no longer has counts nothing and is reported.
- **Options from later versions count if they are written**, because stable and vendor kernels take them over.
- **Lockdown lowers findings only if it surely starts:** `SECURITY`, the module, `..._EARLY` and a forced mode are all written as on. It does not lower `KEXEC_FILE` without `KEXEC_SIG`, because the kernel does not ask it there. Otherwise its start depends on a list that is not judged.
- **`KEXEC_SIG` is not enough** for `KEXEC_FILE`: without `..._FORCE` an image without a signature still loads.
- **The command line is judged word by word**, like the boot arguments in `uboot-env-audit`, so that a later argument cannot hide an earlier one.
- **The numeric value of `MAGIC_SYSRQ_DEFAULT_ENABLE` is returned.** It is a bit mask and cannot hold a secret in practice. Other values are not returned.
- **A full report keeps severe findings**, because notes about missing options can be many.
- **`selinux=`, `enforcing=` and `apparmor=` take a number.** The kernel documents 0 and 1 only. Anything else, such as `no`, `on` or `2`, is `ValueUnclear`. The kernel may keep its default, which is permissive for `enforcing`.
- **SysRq is Medium at most.** It needs a keyboard or a serial console and gives dumps, signals and a restart, but no shell and no files. A debugger can change memory, so it is High. In development both are Info. One scale for the default mask and for `sysctl.kernel.sysrq=`: 1, or a mask with 8 or 64, is Medium; only 16, 32 and 128 is Info; other documented masks are Low.
- **A small table for `sysctl.*=`**, with the severities of `embedded-sec-sysctl-config-audit`. The crates have no path dependencies on each other, so it is repeated. A hyphen in the name of a setting is not an underscore, because the name is that of a file.
- **`--` ends only what the kernel reads.** systemd, dracut and the scripts of initramfs-tools go through all of `/proc/cmdline`. So `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot` and `rw` are judged there too, and so are secrets. `ro` and `roothash=` do not count there: they would hide a finding, and without an initramfs nothing reads them.

## Compared with `embedded-sec-uboot-env-audit` and `embedded-sec-device-tree-audit`

The table of kernel arguments, `selinux=`, `sysctl.*=`, the weak options of dm-verity, `ro` and `rw` with a value, the shells and the words after `--` are the same in all three. If you change one of them here, change it there too. The remaining differences have a reason:

| Point | Here | There | Reason |
|---|---|---|---|
| `dm-mod.create=`, `dm=` | also "not judged" | only an integrity hint and its weak options | The table is not read any further, and a finding here says so |
| Length | an argument of more than 512 bytes | the whole list from 1024 bytes, and in the environment words of more than 64 bytes | A fixed buffer for a word; the limit of the whole line is not known |
| No console named | only if the built-in text is the only one | also in other cases | The boot loader can name one |

## Invariants

- No panic on any input: no indexing, no unchecked arithmetic on input.
- One pass over the text, one walk over the command line. Each line is compared with 92 names at most.
- `len + dropped` is the number of findings.
- `DeviceStage` changes severities, never which findings there are.
- A finding that says "not judged" has `is_unknown() == true`.

## Error model

There are no errors. A text that cannot be judged gives a finding.

## Threat model

- Hostile file: bounded work, checked access, fuzz target.
- Leak through reports or logs: excluded by the types, tested with a marker at every position.
- A file that is false: contradictions are reported, but a well-made false file is believed.
- Out of scope: process memory, and the caller's handling of the input.

## Open questions

- Severities are judgement.
- For architectures other than the five covered ones, only the first version on any architecture is known.
