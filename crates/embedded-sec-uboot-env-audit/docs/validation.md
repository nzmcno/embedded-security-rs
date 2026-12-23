# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo doc --no-deps
cargo +1.81 check
cargo build --target thumbv7em-none-eabihf
cargo build --target riscv32imc-unknown-none-elf
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_environment
cd fuzz && cargo +nightly fuzz run audit_environment -- -max_total_time=600
```

## Checks against a real tool

In a separate environment, with synthetic values only:

- Build blocks with `mkenvimage`, with and without the redundant flag, in both byte orders, and compare size, CRC
  and variables.
- With U-Boot's sandbox build: compare `printenv -a` text with the block; store a duplicate name and see which
  one counts; run the quoting cases of `tests/commands.rs` in both shells.
- Measure the stack at eight levels of `run`.

## Authored tests

85 unit tests, 69 integration tests (4 of them property tests), 1 fuzz target. Counted by reading, not by running.

- Unit (`src/`): CRC check value and split updates; flag schemes; size search; entries, end marker, text rules;
  name redaction; lexer; tables without duplicates; kernel parameter values; list capacity.
- `tests/image.rs`: stated, detected and wrong layouts; both byte orders; every selection row; truncation at every
  length; copies with different layouts; end marker; old data; odd entries; empty environment; a single copy that cannot
  be audited; blanks before a name.
- `tests/settings.rs`: boot delay with each context; image checks; every setting on; harmless settings; text that is
  no listing; limit of the duplicate check; backslashes in values.
- `tests/commands.rs`: each command class; commands without a finding; reach; roots; `run`; values set by scripts;
  cycles; depth, visit, set and lookup limits at the limit and one above; escaped line ends; parentheses.
- `tests/arguments.rs`: each kind of argument; hardened arguments; stages; SysRq and settings of `/proc/sys`; arguments after `--`; references; circles; word limit;
  parentheses; root hash from a variable; `systemd.verity`; lookup limit; weak dm-verity options, also from
  variables; blanks in stored values; lists without a console, empty lists, long lists; many equal names; values that
  weaken a part of a protection; quotes that are not closed.
- `tests/disclosure.rs`: a marker in every value never appears in `Debug` or `Display`.
- `tests/robustness.rs` (proptest): arbitrary text, command-like text, arbitrary images, valid blocks with arbitrary
  content.
- `fuzz/fuzz_targets/audit_environment.rs`.

## Static review (independent)

- Reviewer: reviewer-58. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains
  **NOT_RUN**.
- Checked: every file of the crate and the specification; format, shell, `verify` and boot behaviour against the source
  of U-Boot v2025.10, which was read for facts only. Nothing was copied, and the crate's code does not follow the
  structure of that source.
- Definite compile errors found: none.
- Fixed (something was missed without a finding):
  - Parentheses split commands. `mtdparts=x:1M(boot),- init=/bin/sh` in a `setenv` lost everything behind `(`.
  - A backslash before a line end joined two commands into one word.
  - Blanks before a name in a raw block hid the variable. U-Boot skips them.
  - `verify=on`, `verify=abc` and the like were "unclear". U-Boot reads them as "no", so they are now `UEA-033`.
  - `failbootcmd`, `localcmd`, `fastboot_bootcmd` and `fdt_fixup` were not followed.
  - `roothash=${x}` counted as an integrity check even if `x` was empty or unknown.
  - `systemd.verity=0` was not judged.
  - A single erased or damaged copy without stated redundancy could leave the report "complete".
- Fixed (other): new finding `UEA-078` for values with backslashes; more Base64 ends withheld; two places where the work
  was not bounded as documented; wrong statements in README, specification and design notes.
- Tests added: 12. Two existing tests changed (`image_checks`, `other_roots`) and one expectation in the lexer tests.
- Open: see `../../../reports/reviewer-58.md`.

Second review, of the rules for kernel arguments and SysRq only:

- Reviewer: reviewer-77. Date: 2026-12-23. Reading and tracing by hand; nothing was compiled or executed.
- Checked: the table against the kernel documentation of v5.10, v6.12, v7.0 and v7.4 and, row by row, against
  `embedded-sec-device-tree-audit` and `embedded-sec-kernel-config-audit`; the scale of SysRq in all four packages; `rw`, `ro`,
  quotes, `--`; secrets in findings; the changes of agent-74 and agent-77 for compile errors.
- No compile error was found in the changed files.
- Fixed: parameters after `--` that systemd, dracut and initramfs-tools read gave no finding (`-- init=/bin/sh`,
  `-- systemd.unit=rescue.target`); `cfi=warn` and `cfi=kcfi,off`; `apparmor=no` counted as off and `apparmor=2` as on;
  `noexec=off`, `arm64.nogcs` and `ipe.enforce=0` were missing.
- Decision of the coordinator applied: a debugger is Info in development.
- Tests: three added. Changed on purpose: `sysrq_and_debuggers_are_wanted_in_development` (renamed),
  `off_has_many_spellings`, `selinux_and_apparmor_take_a_number` (renamed).
- Open: see `../../../reports/reviewer-77.md`.

Third review, of the change of agent-84 only:

- Reviewer: reviewer-83. Date: 2026-12-23. Reading and tracing by hand; nothing was compiled or executed.
- Checked: the 31 new rows and the six partial values against the kernel documentation of v5.10 to v7.4;
  `module.sig_enforce`; words for "off"; long names; open quotes; the list "Left out"; the tables and severities of the three
  crates against each other; tests; compile errors; provenance.
- No compile error and no wrong expected result was found in the change.
- Fixed: `xmon=nobt` and `=disable` gave no finding. New: `arm-smmu.disable_bypass=0`, `intremap=`, `nointremap`,
  `pci=disable_acs_redir=`, `efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`,
  `intel_iommu=nobounce`. Three wrong reasons in the design notes corrected.
- Tests: two unit tests added; `off_has_many_spellings`, the test of the debuggers and `parameters_that_weaken_a_part` have
  more cases.
- Open: see `../../../reports/reviewer-83.md`.

## Maintenance after the review

- agent-74, 2026-12-23. Rules for kernel arguments corrected after the review of `embedded-sec-device-tree-audit`. New
  codes `UEA-079` and `UEA-080`. **Not compiled or run**; reviewed by reviewer-77. See `../../../reports/agent-74.md`.
- agent-77, 2026-12-23. SysRq, `sysctl.*=`, numbers in `selinux=`, more parameters, comparison with
  `embedded-sec-device-tree-audit` and `embedded-sec-kernel-config-audit`. New code `UEA-081`. Expected results that
  changed, on purpose: `kernel_numbers` (the function returns the number now) and `units_and_sysctl`
  (renamed to `units`; `sysctl.kernel.sysrq=1` is judged). **Not compiled or run**; reviewed by reviewer-77. See
  `../../../reports/agent-77.md`.
- agent-84, 2026-12-23. Gaps that reviewer-77 listed: 31 rows in the table of parameters, values that keep a part of a
  protection, `module.sig_enforce=0` from High to Info, new code `UEA-082`. Seven unit tests and two integration tests added;
  `newest_numbers` and `hardened_arguments_have_no_finding` have more cases. **Not compiled or run**; reviewed by
  reviewer-83. See `../../../reports/agent-84.md`.
