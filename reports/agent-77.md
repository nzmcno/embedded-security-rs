# Report agent-77 — SysRq, settings of /proc/sys and kernel arguments in four packages

Date: 2026-12-23. Phase: maintenance, authoring only. **Nothing was compiled, run or tested.** No state-changing git commands.
Starting points: `reports/agent-74.md`, `reviewer-67.md`, `reviewer-71.md`, `reviewer-73.md`, and the decision of the coordinator on
SysRq. `embedded-sec-kernel-config-audit` was added to the task while it was running, for the alignment only.

## One scale for SysRq

| Value | Severity |
|---|---|
| 0 | no finding (`KCA-SYSRQ`: Info, because the option is on) |
| `sysrq_always_enabled`, 1, or a mask with 8 or 64 (also 510, 511) | Medium |
| mask with other bits | Low |
| mask of only 16, 32, 128 (176 and its parts) | Info |
| not a number, above 511, or a leading 0 whose octal and decimal readings differ | Medium, "unclear" |

uboot-env-audit, device-tree-audit and kernel-config-audit know the stage; SysRq is Info there in development.
sysctl-config-audit has no stage. A real debugger stays High, except in kernel-config-audit in development (see "Open").

## Changes per package

**sysctl-config-audit:** the scale. No new code.

**uboot-env-audit:** new code `UEA-081` (`KernelSysRq`). `UEA-070` now means a debugger only.

**device-tree-audit:** new codes `DTA-054` (`KernelSysRq`) and `DTA-055` (`KernelValueUnclear`). `DTA-042` now means a debugger
only. `selinux=` and `enforcing=`: the number 0 is off, 1 is on, all else is unclear.

**kernel-config-audit:** new `ArgumentEffect::SysRq` and `ArgumentEffect::ValueUnclear`, no new code. `selinux=no` is unclear and no
longer "off". `sysctl.*=` as below. Weak options of dm-verity are named by the option, both if both are there. A long
option list of systemd is reported as too long. Secrets also by value (PEM, URL as an argument of its own) and behind `--`.
`KCA-SYSRQ` is Medium for masks above 0x1ff. `Word::read`, `Word::parts` and `without_last_quote` were not touched.

**In all three packages that judge kernel arguments:**

- `sysctl.*=` for six settings: `kernel.sysrq`, `kernel.randomize_va_space`, `kernel.unprivileged_bpf_disabled`,
  `fs.suid_dumpable`, `fs.protected_symlinks`, `fs.protected_hardlinks`. `.` and `/` are equal. Other settings stay "not judged".
- New parameters, with the source `kernel-parameters`:

| Parameter | Judgement | Documented in |
|---|---|---|
| `debugfs=on` | Medium | 5.10 to 7.4 |
| `riscv_nousercfi=all`, `bcfi`, `fcfi` | Medium | 7.0, 7.4 |
| `tpm.disable_pcr_integrity` | Medium unless "off". The format of the value is not documented | 6.12, 7.0, 7.4 |
| `dm_verity.keyring_unsealed` | not judged, Info: depends on what user space does before it closes the keyring | 7.0, 7.4 |
| `clearcpuid` | not judged, Info: depends on the CPU feature that is named, for example `smap` | up to 7.0, not in 7.4 |

`bpf.keyring_unsealed` is in the documentation of 7.4 too. It was not asked for and is not in the tables.

## Comparison, rule by rule

The three tables were compared with each other after the last change. device-tree-audit and uboot-env-audit are equal.
kernel-config-audit has `dm` and `dm_mod.create` in addition; units of systemd stand in the table there and in code here,
with the same result.

Removed between device-tree-audit and uboot-env-audit: words in `selinux=`; name, number and spelling of weak dm-verity options;
password in a URL and PEM; `menukey` and `hotkey`; the separator `/` after `sysctl`; `rw=1`. The last one was found late:
both packages counted `rw=1` as writable, only kernel-config-audit was right (item 3 of the coordinator). `ro=1` agreed.

Already equal: severities, shells, `init=`, blanks, words behind `--`.

Kept, with the reason in the design documents:

| Point | device-tree-audit | uboot-env-audit |
|---|---|---|
| Unknown values, words over 64 bytes | does not occur | unresolved, Medium |
| Quotes in `setenv` | does not occur | one level is taken away first |
| Weak dm-verity options | value of the parameter | also words without `=` |
| Length | bytes of the property | sum over the variables |
| No console named | looks at `stdout-path` too | only with every part known |
| Password in a URL | on the argument list | on the variable |
| `bootstopkey`, `bootdelaykey` | secret by name | own findings |

An open quote gives no finding in these three packages (README). avb-vbmeta-inspect reports it as Medium.

kernel-config-audit against both: debugger Info in development; `dm=` and `dm-mod.create=` also "not judged"; length per argument
(512 bytes); no console named only if the built-in text is the only one.

## Existing tests whose expected result changed

- sysctl-config-audit: unit `sysrq_masks`, `unclear_values_count_like_the_worst`; `tests/files.rs` `spellings_of_a_line`,
  `unclear_values`, `limits`, `dropped_findings_are_counted`.
- uboot-env-audit: `kernel_numbers`; `units_and_sysctl`, now `units`.
- device-tree-audit: `off_has_many_spellings`; `consoles_units_and_sysctl`, now `consoles_and_units`; `weak_options_of_dm_verity`;
  `codes_follow_the_order_of_the_kinds` (55).
- kernel-config-audit: `weak_options_of_dm_verity`.

## Tests, counted by `#[test]`

| Package | Unit | Integration | of these properties | Fuzz targets |
|---|---|---|---|---|
| sysctl-config-audit | 37 | 35 (was 34) | 4 | 1 |
| uboot-env-audit | 74 (was 70) | 66 (was 64) | 4 | 1 |
| device-tree-audit | 54 (was 47) | 57 (was 53) | 5 | 1 |
| kernel-config-audit | 40 (was 34) | 47 (was 46) | 4 | 1 |

## Open

1. **Debugger in development:** Info in kernel-config-audit (argument and `KCA-KGDB`), High in the other two. Left as it was; one
   decision for all would be better.
2. `embedded-sec-avb-vbmeta-inspect` (not owned, not changed): `src/cmdline.rs` line 89 and following takes any number but 0 in
   `selinux=` and `enforcing=` as "on"; the other packages accept only 1. It has no rules for SysRq, debuggers or `sysctl.*=`.
3. The kernel documentation names only 0 and 1 for `selinux=`. What a kernel does with `selinux=2` or `no` was not looked up.

## Sources

docs.kernel.org, v7.4.0: `admin-guide/kernel-parameters`, `sysrq`, `sysctl/kernel`, `sysctl/fs`, `device-mapper/verity`,
`serial-console`; `kernel-parameters` also of v5.10, v6.1, v6.12, v6.18, v7.0. sysctl.d(5). No C source of Linux or U-Boot was
opened. That `rw=1` has no effect is taken from reviewer-71.

## Self-review

- Found and fixed: lists in two tests mixed byte strings of different lengths and would not have compiled.
- The new rules and expected results were traced by hand.
- A few edits were made with `sed` instead of the edit tool: one argument type in `src/kernel.rs` of device-tree-audit, and
  wording on `rw` and `ro` in design documents, changelogs and one specification.

Not checked: compiling, tests, format, lints; behaviour of a real kernel; vendor kernels; settings outside the small table;
whether a later argument or file overrides an earlier one. An independent review of the four packages is needed.
