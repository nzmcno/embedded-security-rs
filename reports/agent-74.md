# Report agent-74 — kernel arguments in uboot-env-audit and avb-vbmeta-inspect

Date: 2026-12-23. Phase: maintenance, authoring only. **Nothing was compiled, run or tested.** No state-changing git commands.
Only owned paths were written; downloads went to the session scratchpad. Starting point: `reports/reviewer-67.md`.

## embedded-sec-uboot-env-audit

1. dm-verity: `ignore_corruption` (High) and `check_at_most_once` (Medium) are now reported as `ProtectionOff`, in any case, with
   hyphens, in `dm-mod.create=`, `dm=` and the options of systemd. The check still counts as present for the findings
   about the root file system, but no longer without a finding of its own.
2. `ro=1` after `rw` no longer counts as read-only.
3. New `UEA-079`: arguments name no console. Severity by stage. `console=null` counts as a console.
4. New `UEA-080` (Low): 1024 bytes or more. The kernel cuts at 256 to 4096 characters, depending on the architecture.
5. An empty argument list counts as "not seen" (`UEA-074`).
6. `selinux=` and `enforcing=`: only a number that is 0 is "off". Words such as `no` are "value unclear", because the
   kernel documents only 0 and 1.
7. Stored values: a blank outside quotes in `name=${x}` ends the argument, and the rest is judged as further arguments.
   All blanks of the kernel separate arguments, not only space, tab and line ends.
8. Work limits: a lookup was already bounded by count. The repeated search of the same text for many equal names was not;
   it is now done once.

**Splitter.** `src/shell.rs` was not rewritten. It is one lexer for commands and arguments, works on tokens with references
and a cleaned prefix, and looks for `=` later in another place. That is not the sequence of steps of `next_arg`. This is
a judgement from general knowledge of `next_arg`; the kernel source was not opened for it.

## embedded-sec-avb-vbmeta-inspect

| Case | Decision | Reason |
|---|---|---|
| `selinux=no` | stays "value unclear", Medium | the kernel documents 0 and 1; uboot-env-audit was changed instead |
| `init=` other than a shell | new `AVB-CMDLINE-INIT-REPLACED`, Low | was Info; same as the other two packages |
| `init=/init`, `rdinit=/init` | stays Info | Android documents `init=/init` for system-as-root; intended difference, `docs/design.md` 10 |
| `toolbox` | removed from the shells, now Low | AOSP lists only single tools in it; the shell is mksh |
| `hush`, `sulogin` | added to the shells | AVB is also used outside Android |
| quote without an end | new `AVB-CMDLINE-QUOTE-OPEN`, Medium | `Finding` is `#[non_exhaustive]`, so a new variant fits the interface |

The place of `QUOTE-OPEN` is the last double quote. If the descriptor does not apply, it becomes `CMDLINE-INACTIVE` like other
findings. The number of codes is now 82.

## sysrq: comparison and recommendation (nothing changed)

| Package | Input | Severity |
|---|---|---|
| uboot-env-audit, device-tree-audit | `sysrq_always_enabled` | High at every stage in uboot-env-audit |
| kernel-config-audit | `sysrq_always_enabled` in `CONFIG_CMDLINE` | High, Info in development |
| kernel-config-audit | default mask 1, or with 0x8 or 0x40 | Medium, Info in development |
| uboot-env-audit, device-tree-audit | `sysctl.kernel.sysrq=1` | Info, "not judged" |
| sysctl-config-audit | `kernel.sysrq=1` | High |

There is no kernel parameter `sysrq=`; as written it is not judged.

- Keep `sysrq_always_enabled` at High: it overrides a later `kernel.sysrq`. Keep the default mask at Medium: user space can
  still lower it.
- Judge `sysctl.kernel.sysrq=` by the scale of sysctl-config-audit. Info for the same value is too low.
- Use one rule for development devices. Only kernel-config-audit lowers the debugger findings there.

## Sources

Documentation only, read as text: Linux v7.0 `kernel-parameters`, `serial-console`, `device-mapper/verity`; the pages of Android
on system-as-root and the boot flow; AOSP `system/core/shell_and_utilities/README.md`. No source file of Linux, U-Boot or
AOSP was opened. Nothing was copied.

## Tests (counted with grep, not run)

| Package | Unit | Integration | Property |
|---|---|---|---|
| uboot-env-audit | 70 | 60 | 4 |
| avb-vbmeta-inspect | 20 | 55 | 7 |

Changed expectations: `selinux` with words in the table test of uboot-env-audit; hardened arguments there now name a
console; in avb-vbmeta-inspect a test word with a single quote, and `init=/bin/sh/`.

## Open

1. Not owned: device-tree-audit and kernel-config-audit still read `selinux=no` and `enforcing=no` as "off".
2. Not owned: kernel-config-audit counts `ro` with a value as read-only and does not report weak dm-verity options. A
   comment there says its splitter works like `next_arg` in `lib/cmdline.c`. Its origin should be checked.
3. uboot-env-audit: an unclosed quote gives no finding; a verity table inside `setenv` falls apart at its blanks, which can give
   a false `UEA-065`; `UEA-079` is judged for each list, so a list completed later can give a false finding; the length for
   `UEA-080` is counted before variables are replaced. All in the README.
4. avb-vbmeta-inspect: each descriptor is judged by itself. A quote in the next command line can close an open one.
5. The registry was not touched. It may name the old numbers of codes and tests.
6. No independent review of these changes.

Compile confidence (estimate, by reading only): uboot-env-audit about 88 %, avb-vbmeta-inspect about 96 %.
