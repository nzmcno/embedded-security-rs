# reviewer-71 — kernel-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits, comparisons of the option table with Kconfig files and the text comparison
were made with own Python snippets that ran no repository code. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-kernel-config-audit | all, and `specifications/kernel-config-audit.md` | 0 found | 11 | medium to high |

## Provenance

**Compared:** all sources, tests and documents with Kconfig files (v7.4, v6.12, v5.4, v4.16, v4.9, v3.18), `confdata.c`,
`symbol.c`, `lib/cmdline.c`, `lockdown.c`, `lsm_init.c`, `kexec_file.c`, `kernel-parameters.txt`, `sysrq.rst` and the page of the
Kernel Self Protection Project. By reading, and by a search for equal runs of six and of five words.

**Result of the search:** runs of six words or more are only the headings of Linux and ESP-IDF files, which the crate must
recognize. Runs of five words are also licence and path names, chance phrases such as "the built-in command line", and
two neighbouring option names in a test.

**Result of the reading:** names, versions, accepted values and rules are facts. `src/scan.rs` follows the rules of
`confdata.c`, but not its structure. One part was too close: `Word::read` and `Word::parts` in `src/arguments.rs` went through
the text in the steps of `next_arg`, with the same two flags. Written anew from the rules. I had read the Linux function
too, so this is not a clean-room rewrite.

**Conclusion:** I see no code or text derived from GPL sources in the crate now. This is a technical reading, not legal
advice. kernel-hardening-checker and hardhat were not opened.

## Fixed

1. `src/audit.rs`, `kexec`: lockdown lowered `KEXEC_FILE` to Low also without `KEXEC_SIG`. `kexec_file.c` asks lockdown only in
   code that `KEXEC_SIG` builds in (v5.4, v6.12, v7.4). Stays High now.
2. `src/audit.rs`, `lockdown`: assumed active if `SECURITY` or `SECURITY_LOCKDOWN_LSM` was only missing. Now all parts must be
   written as on, and `LOCK_DOWN_KERNEL_FORCE_NONE` must not be on.
3. `src/symbol.rs`, `starts`: first releases on x86, ARM, arm64, RISC-V and MIPS for all options that differ. Before, a too
   early release made `STRICT_DEVMEM` on RISC-V before 5.11 or arm64 before 3.15 "not shown", Medium instead of High.
4. `src/audit.rs`, `unexplained`: a protection that is missing in a complete text counts as off. Kconfig writes every option that
   can be chosen, and `DependencyOff` had full severity already. One step less only if version or architecture is not known.
   The same for `STRICT_DEVMEM` and `KEXEC_SIG_FORCE`.
5. `src/audit.rs`, `facts`: completeness was too weak. A text that lost lines in the middle passed. Now `MODULES`, `NET`,
   `DEBUG_KERNEL` and the option of the architecture must have a line. New: `IncompleteReason::OptionsMissing`.
6. `src/arguments.rs`: dm-verity with `ignore_corruption` (High) or `check_at_most_once` (Medium) gave no finding of its own.
   Words were cut at 128 bytes, before the options of a usual dm-verity table. Now 512.
7. `src/arguments.rs`: `rw` and `ro` count only without a value.
8. `src/arguments.rs`: no finding if the built-in text is the only one and names no console. New:
   `ArgumentEffect::ConsoleByDefault`.
9. `src/arguments.rs`, `src/audit.rs`: `debugfs=on` undoes `DEBUG_FS_ALLOW_NONE`, for which the crate is quiet. Now Medium.
   `DEBUG_FS_ALLOW_ALL` next to `..._ALLOW_NONE` is a contradiction and no longer quiet.
10. `src/symbol.rs`: `ARM_PAN` (6.10) added, else a false alarm with large page tables. Page table isolation needs the common
    option for mitigations. `RANDOMIZE_BASE` needs `RELOCATABLE` on RISC-V since 7.2.
11. `CPU_MITIGATIONS` was "not on this architecture" outside x86. It exists there since 6.9 without a prompt, always on.
12. README, `src/lib.rs`, `src/finding.rs`, design, specification: signatures through `module.sig_enforce=1` or IMA, and lockdown
    through `CONFIG_LSM`, `lsm=` or `lockdown=`, are named as not seen where a user reads about the finding. What
    `is_incomplete() == false` means. The number of options is 92.

Tests: 9 functions added, 14 extended or changed. Changed expectations: severities of missing protections.

## Checked without a finding

- Compile points: the macro, struct update in `const` tables, promoted references, closures over `self`, `impl Iterator`
  parameters, returned borrows, public API in the tests.
- Name, type, first and last release of all options in all 76 releases from v3.10 to v7.4; `NET` only at both ends. `UNMAP_KERNEL_AT_EL0`,
  `KEXEC_SIG_FORCE`, `DEVMEM`, `BPF_UNPRIV_DEFAULT_OFF`, `INIT_ON_ALLOC_DEFAULT_ON`, `LEGACY_TIOCSTI`, `DEBUG_FS_*`,
  `HARDENED_USERCOPY_DEFAULT_ON` and `SECURITY_SELINUX_DISABLE` were right.
- Headings of U-Boot, BusyBox, ESP-IDF and Linux 2.6.32: right, now with sources.
- Reading rules against `confdata.c` v4.9, v5.4, v6.1, v6.8, v6.12 and v7.4.
- No panic, overflow or endless loop found. No text of the file in findings.

## Open

1. `embedded-sec-uboot-env-audit` does not have `debugfs=on`. Both tables also lack `riscv_nousercfi`, `clearcpuid`,
   `tpm.disable_pcr_integrity` and `dm_verity.keyring_unsealed`.
2. A single line that somebody removed from a complete text is not noticed. The missing protection counts as off then.
3. `DEVKMEM` cannot be chosen on arm64 since 4.13, `KPROBES` needs `MODULES` before 6.10, `LDISC_AUTOLOAD` and `LEGACY_TIOCSTI` need
   `TTY`. The crate does not know this; the result is an Info finding too many, or `KCA-RISK-ALWAYS` without `TTY`.
4. A risky option that mainline has removed is only `KCA-STALE`, Low, although a vendor kernel can have kept it.
5. Of other choice groups, such as the stack protector before 4.18, contradictory members are not compared.
6. `NULL_TTY_DEFAULT_CONSOLE` is not read, so item 8 can be a false alarm.
7. x86 is not divided into 32 and 64 bits. Stable branches, vendor kernels and other architectures were not checked.
8. Nothing was compiled or run, and no file of a real kernel build was used.
