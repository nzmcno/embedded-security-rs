# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --target thumbv7em-none-eabihf
cargo build --target riscv32imc-unknown-none-elf
cargo +esp build --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_tree -- control path/to/u-boot.dtb production
cargo run --example audit_tree -- linux path/to/board.dtb production
cd fuzz && cargo +nightly fuzz run audit_tree -- -max_total_time=600
```

## Cross-checks (host, own images only)

1. Build U-Boot for sandbox, sign a FIT with a throw-away key (`mkimage -k`, `-K u-boot.dtb`, `-r`). Expect `DTA-020`
   and no `DTA-011` to `DTA-014`. Leave out `-r`; expect `DTA-012`, and see U-Boot boot an unsigned image.
2. Put `signature@0` in front of `/signature`. Compare `DTA-006` and `DTA-011` with what U-Boot does.
3. Set `/config/bootdelay` to -2, -1, 0 and 3, and `/config/bootsecure`, and watch the console.
4. Compare the look-ups with `fdtget` for duplicate nodes, unit addresses and properties after subnodes.
5. Run the example on the trees that the kernel builds for a few boards, and read the findings for false alarms.
   `DTA-047` to `DTA-051` need this most.
6. Boot Linux in QEMU with quoted arguments, and compare with `/proc/cmdline` and the values in effect.

## Hardware validation plan

Optional. The crate has no hardware dependency. On an ESP32-S3, audit a small tree embedded with `include_bytes!` and
measure stack use, which is the main risk (two copies of about 3.4 KiB).

## Authored tests

- Unit tests (`src/`): header limits, versions, truncation, tokens, every kind of structure defect, first match, hidden
  properties, overlapping blocks; texts; key rules; context; findings and places; splitting of arguments and table of
  parameters; `status`; names of devices; regions; trees in a larger file.
- `tests/control.rs`: one change to a good control tree and the exact list of findings.
- `tests/linux.rs`: the same for a good Linux tree.
- `tests/robustness.rs`: every truncation, every shorter structure block, container findings, version 16, budgets, a flood
  of findings, 50,000 nested nodes, hostile names, trees in an image; five properties with random input.
- `fuzz/fuzz_targets/audit_tree.rs`.

66 unit tests and 60 integration tests (control 20, linux 24, robustness 16; 5 of them are properties), one fuzz target.
Counted by `#[test]`, not run. Every finding code occurs in the integration tests.

## Static review (independent)

Reviewer: reviewer-67. Date: 2026-12-23. Method: reading and tracing by hand. Nothing was compiled or run.

Checked: every file of the crate and the specification; expected values of the tests; U-Boot v2020.10 to v2027.01-rc5 (not
every tag) and Linux v7.3 for the facts used; provenance against the GPL files named in the notices; the table of kernel
parameters against `embedded-sec-uboot-env-audit` and `embedded-sec-avb-vbmeta-inspect`; the work budget; the advice.

No compile error was found. Fixed:

1. `memory.rs`, `tree.rs`: the budget for comparing regions did not count the length of values. A long `status` was read
   again for every pair.
2. `linux.rs`: an `rng-seed` of zeros was Info. Linux uses it like any other, so it is Medium.
3. `linux.rs`: `bootargs` without NUL kept its last byte, which Linux drops. `init=/bin/shX` was missed.
4. `kernel.rs`, `linux.rs`: dm-verity with `ignore_corruption` or `check_at_most_once` passed as a good integrity check.
5. `linux.rs`: `rw ro=1` counted as read-only.
6. `linux.rs`: kernel arguments without any named console gave no finding. New: `DTA-053`.
7. `control.rs`: `required` without NUL gave `Enforcement::Nothing`, although U-Boot can read it. Now `Unknown`.
8. `control.rs`: `config@0` was trusted, although U-Boot with a live tree does not find it.
9. `kernel.rs`: the splitting of arguments followed the steps of the Linux function closely. Written anew from the rules.
10. Documentation: conditions of `Enforcement::Configurations` and `DTA-021`, what is not judged, and a warning that a
    change can stop a device from booting.

Tests were added or changed for items 1 to 9. Open: see `reports/reviewer-67.md` in the repository.

Second review, of the rules for kernel arguments and SysRq only. Reviewer: reviewer-77. Date: 2026-12-23. Reading and
tracing by hand; nothing was compiled or run.

Checked: the table against the kernel documentation of v5.10, v6.12, v7.0 and v7.4 and, row by row, against
`embedded-sec-uboot-env-audit` and `embedded-sec-kernel-config-audit`; the scale of SysRq in all four packages; splitting,
`rw`, `ro`, `--`; secrets in findings; the changes of agent-77 for compile errors. None was found in them. Fixed:

1. `linux.rs`: parameters after `--` that systemd, dracut and initramfs-tools read gave no finding (`-- init=/bin/sh`,
   `-- systemd.unit=rescue.target`, `-- rw`), nor did `-- wifi_psk=...`.
2. `kernel.rs`: `cfi=warn` and `cfi=kcfi,off` gave nothing. `apparmor=no` counted as off and `apparmor=2` as on.
3. `kernel.rs`: `noexec=off`, `arm64.nogcs` and `ipe.enforce=0` were missing.
4. Decision of the coordinator: a debugger is Info in development. `unless_development` moved from `control.rs` to `audit.rs`.

Three tests added. Changed on purpose: `off_has_many_spellings`, `selinux_and_apparmor_take_a_number` (renamed),
`shells_and_rescue_modes` (`-- init=/bin/sh` was expected to give nothing), `sysrq_is_not_a_debugger`. Open: see
`reports/reviewer-77.md`.

Third review, of the change of agent-84 only. Reviewer: reviewer-83. Date: 2026-12-23. Reading and tracing by hand; nothing
was compiled or run.

Checked: the 31 new rows and the six partial values against the kernel documentation of v5.10 to v7.4; `module.sig_enforce`;
words for "off"; long names; open quotes; the list "Left out"; the tables and severities of the three crates against each
other; tests; compile errors; provenance. No compile error and no wrong expected result was found in the change.

Fixed in `kernel.rs`: `xmon=nobt` and `=disable` gave no finding. New: `arm-smmu.disable_bypass=0`, `intremap=`,
`nointremap`, `pci=disable_acs_redir=`, `efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`,
`nopku`, `intel_iommu=nobounce`. Three wrong reasons in the design notes corrected.

Two unit tests added; `off_has_many_spellings`, `debuggers` and `parameters_that_weaken_a_part` have more cases. Open: see
`reports/reviewer-83.md`.

## Maintenance after the review

- agent-77, 2026-12-23. SysRq, `sysctl.*=`, numbers in `selinux=`, more parameters, comparison with
  `embedded-sec-uboot-env-audit` and `embedded-sec-kernel-config-audit`. New codes `DTA-054` and `DTA-055`. Eleven tests
  added. Expected results that changed, on purpose:
  - `off_has_many_spellings`: `selinux` was replaced by `apparmor`, because `selinux=no` is unclear now.
  - `consoles_units_and_sysctl`: renamed to `consoles_and_units`; `sysctl.kernel.sysrq=1` is judged now.
  - `weak_options_of_dm_verity`: the function returns each option by its name.
  - `codes_follow_the_order_of_the_kinds`: 55 kinds instead of 53.

  **Not compiled or run**; reviewed by reviewer-77. See `../../../reports/agent-77.md`.
- agent-84, 2026-12-23. Gaps that reviewer-77 listed: 31 rows in the table of parameters, values that keep a part of a
  protection, `module.sig_enforce=0` from High to Info, new code `DTA-056`. Eight unit tests and two integration tests added;
  `codes_follow_the_order_of_the_kinds` expects 56 kinds instead of 55, on purpose. **Not compiled or run**; reviewed
  by reviewer-83. See `../../../reports/agent-84.md`.
