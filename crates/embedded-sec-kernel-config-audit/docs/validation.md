# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_config
cd fuzz && cargo +nightly fuzz run config_text -- -max_total_time=300
```

## Checks against the kernel build

No hardware is needed. With a kernel source tree:

1. `make defconfig` for x86, arm, arm64, riscv and mips at several versions. The text must count as complete, and no option of the table may be `Invalid`.
2. Compare each `NotYetInVersion`, `NoLongerInVersion` and `NotOnArchitecture` with the Kconfig files of that tree.
3. `make savedefconfig`: the result must count as a fragment.
4. Read a file with duplicates, `=Y`, blanks and CRLF with `make olddefconfig`, and compare which values count.
5. Measure the stack of `audit_config::<64>`.

## Authored tests

- `src/context.rs`: versions and architectures from text. `src/symbol.rs`: consistency of the table, first releases per architecture.
- `src/scan.rs`: values of each type, duplicates, comments, line ends, headings, end of the file.
- `src/arguments.rs`: division into words, protections, numbers, SysRq, settings of `/proc/sys`, debuggers, root and init, weak dm-verity, unnamed console, secrets, long words, limit at the boundary.
- `src/audit.rs`: numbers, order of the reasons, choice between old and new names. `src/finding.rs`: full report, capacity 0, message format.
- `tests/options.rs`: each protection off, `=n` and missing; risks; states; reasons; old names; stack protector, `/dev/mem`, kexec, modules, SysRq, debug interfaces, lockdown, no MMU, SELinux, x86 mitigations, differences between architectures.
- `tests/text.rs`: complete or not, other projects, unknown and contradictory facts, duplicates, values without effect, ignored lines, CRLF, size limit, full report.
- `tests/command_line.rs`: use of the text, arguments, escaped quotes, unnamed console, weak dm-verity, SysRq and settings, unclear values, limit.
- `tests/robustness.rs`: a marker at every position never appears in output; arbitrary bytes, configurations and command lines; a weak last line is always found.
- `fuzz/fuzz_targets/config_text.rs`: report and visitor agree.

52 unit tests, 49 integration tests (4 of them property tests), 1 fuzz target. Counted by `#[test]`, not run.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-66.md`.

## Static review (independent)

Reviewer: reviewer-71. Date: 2026-12-23. Method: reading and tracing by hand. Nothing was compiled or run.

Checked: every file of the crate and the specification; expected values of the tests; name, type, first and last release,
architectures and main dependencies of each option except `NET` against the Kconfig files of all 76 releases from v3.10 to
v7.4 (`NET` only at v3.10 and v7.4); headings of U-Boot, BusyBox, ESP-IDF and Linux 2.6.32 in their sources; provenance against
the GPL files named in the notices.

No compile error was found. Fixed:

1. `audit.rs`: lockdown lowered `KEXEC_FILE` without `KEXEC_SIG` to Low. The kernel does not ask lockdown there.
2. `audit.rs`: lockdown was assumed although `SECURITY` or the module was missing, or a second mode was written.
3. `symbol.rs`: first releases per architecture for all options that differ. `/dev/mem` on RISC-V before 5.11 and on arm64
   before 3.15 was Medium "not shown" instead of High.
4. `audit.rs`: a missing protection in a complete text counts as off. It was one step less, also less than `DependencyOff`.
5. `audit.rs`: a text without `MODULES`, `NET`, `DEBUG_KERNEL` or the option of its architecture is not complete.
6. `arguments.rs`: weak options of dm-verity, `ro=1` after `rw`, no named console, `debugfs=on`. Words are kept up to 512 bytes;
   with 128, the options of a dm-verity table were always cut off.
7. `arguments.rs`: the splitting of arguments followed the steps of `next_arg` in Linux. Written anew from the rules.
8. `symbol.rs`: `ARM_PAN`, dependency of page table isolation on the common option, `RELOCATABLE` on RISC-V since 7.2,
   `CPU_MITIGATIONS` on other architectures than x86.
9. Documentation: what is not seen, and what `is_incomplete() == false` means.

Tests were added or changed for items 1 to 8. Open: see `reports/reviewer-71.md` in the repository.

Second review, of the rules for kernel arguments and SysRq only. Reviewer: reviewer-77. Date: 2026-12-23. Reading and
tracing by hand; nothing was compiled or run.

Checked: the table against the kernel documentation of v5.10, v6.12, v7.0 and v7.4 and, row by row, against
`embedded-sec-uboot-env-audit` and `embedded-sec-device-tree-audit`; the scale of SysRq in all four packages; `rw`, `ro`, `--`;
secrets in findings; the changes of agent-77 for compile errors. None was found in them. Fixed, all in `arguments.rs`:

1. Parameters after `--` that systemd, dracut and initramfs-tools read gave no finding (`-- init=/bin/sh`,
   `-- systemd.unit=rescue.target`, `-- rw`). A word there that was cut off is reported.
2. `cfi=warn` and `cfi=kcfi,off` gave nothing. `apparmor=no` counted as off and `apparmor=2` as on.
3. `noexec=off`, `arm64.nogcs` and `ipe.enforce=0` were missing.

Two unit tests and three cases added. Changed on purpose: `selinux_and_apparmor_take_a_number` (renamed),
`severity_depends_on_the_stage` (more stages). `Word::read`, `Word::parts` and `without_last_quote` were not touched.
Open: see `reports/reviewer-77.md`.

Third review, of the change of agent-84 only. Reviewer: reviewer-83. Date: 2026-12-23. Reading and tracing by hand; nothing was
compiled or run.

Checked: the 31 new rows and the six partial values against the kernel documentation of v5.10 to v7.4; `module.sig_enforce`;
words for "off"; long names; open quotes; the list "Left out"; the tables and severities of the three crates against each other;
tests; compile errors; provenance. No compile error and no wrong expected result was found in the change.

Fixed in `arguments.rs`: `xmon=nobt` and `=disable` gave no finding. New: `arm-smmu.disable_bypass=0`, `intremap=`, `nointremap`,
`pci=disable_acs_redir=`, `efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`,
`intel_iommu=nobounce`. Three wrong reasons in the design notes corrected.

Three unit tests added; `debuggers` and `parameters_that_weaken_a_part` have more cases. Open: see `reports/reviewer-83.md`.

## Maintenance after the review

- agent-77, 2026-12-23. Kernel arguments aligned with the related packages. Seven tests added. Expected results that changed, on
  purpose: `weak_options_of_dm_verity` (the finding names the option). `secrets` and `sysrq_masks` have more cases.
  `Word::read`, `Word::parts` and `without_last_quote` were not touched. **Not compiled or run**; reviewed by
  reviewer-77. See `../../../reports/agent-77.md`.
- agent-84, 2026-12-23. Gaps that reviewer-77 listed: 31 rows in the table of arguments, values that keep a part of a
  protection, new effect `QuoteOpen`. Seven unit tests and two integration tests added. Changed on purpose: `protections`
  (`module.sig-enforce=0` is "not judged", it was High); the test of the debuggers has more cases. `Word::read`,
  `Word::parts` and `without_last_quote` were not touched. **Not compiled or run**; reviewed by reviewer-83. See
  `../../../reports/agent-84.md`.
