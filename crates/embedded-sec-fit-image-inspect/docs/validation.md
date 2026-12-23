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
cargo run --example inspect_fit -- path/to/fitImage path/to/u-boot.dtb
cd fuzz && cargo +nightly fuzz run inspect_fit -- -max_total_time=600
```

## Cross-checks (host, own images only)

1. Build a FIT with `mkimage -f`, sign it with a throw-away key (`-k`, `-K u-boot.dtb`, `-r`) and compare the output of
   the example with `mkimage -l` and `fdtdump`. Expect `FITI-061` and no High finding.
2. Leave out `-r`; expect `FITI-052`.
3. Add a ramdisk to the configuration. With `mkimage` up to 2026.10 and without `sign-images`, expect `FITI-041`. This
   checks the reading of `tools/image-host.c`.
4. Build with external data (`-E`, and `-E -p`); expect `FITI-015`, and `FITI-012` after cutting the file.
5. Compare lookups with `fdtget` for trees with duplicate nodes, unit addresses and properties after subnodes.
6. Run `fit_check_sign` on the same files. This crate must never be more optimistic about structure.

## Hardware validation plan

Optional. The crate has no hardware dependency. On an ESP32-S3, inspect a small FIT embedded with `include_bytes!`
and measure stack use, which is the main risk (two copies of about 2.7 KB of findings).

## Authored tests

- Unit (`src/`), 23: header limits, truncation, tokens, every kind of structure defect, first match, hidden properties,
  unit addresses, work units; texts and lists; algorithm names; paths; finding codes and output.
- `tests/findings.rs`, 44: one change to a good FIT or control tree and the exact list of findings. Every kind occurs.
- `tests/api.rs`, 7: typed views.
- `tests/robustness.rs`, 3 tests and 4 properties: every truncation, every shorter structure block, 50,000 nested
  nodes, random bytes, changed bytes, random trees, random budgets.
- `fuzz/fuzz_targets/inspect_fit.rs`.

## Static review (independent)

- Reviewer: reviewer-54. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains
  **NOT_RUN**.
- Checked: every file of the crate and the specification. The walker against libfdt (`fdt.c`, `fdt_ro.c`,
  `fdt_check.c`); the rules against U-Boot at v2025.10, v2026.01, v2026.04, v2026.07 (in part), v2026.10 and
  v2027.01-rc5; the three CVE entries in NVD and the three commits; the expected findings of every test by hand. NIST
  SP 800-131A and RFC 6151 were not opened again.
- Definite compile errors found: none. No panic path found.
- Fixed (behaviour): two walks per signature or reference were not paid for from the work budget; `FITI-028` was Medium,
  although U-Boot can boot an image from such a list that no signature covers.
- Fixed (documentation): `fit_check_sign` needs `-k` and one run per configuration; `bootm` with an image name and
  `verify=no` go around the configuration signature; SPL has its own option; more differences from U-Boot.
- Tests added: `every_look_at_a_long_signature_node_is_paid_for`, `a_reference_list_with_a_damaged_end_is_serious`.
- Open: see `../../../reports/reviewer-54.md`.
