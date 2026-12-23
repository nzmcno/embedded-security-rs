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

- `src/context.rs`: versions and architectures from text. `src/symbol.rs`: consistency of the table.
- `src/scan.rs`: values of each type, duplicates, comments, line ends, headings, end of the file.
- `src/arguments.rs`: division into words, protections, root and init, secrets, long words, limit at the boundary.
- `src/audit.rs`: numbers, order of the reasons, choice between old and new names. `src/finding.rs`: full report, capacity 0, message format.
- `tests/options.rs`: each protection off, `=n` and missing; risks; states; reasons; old names; stack protector, `/dev/mem`, kexec, modules, SysRq, debug interfaces, lockdown, no MMU, SELinux, x86 mitigations.
- `tests/text.rs`: complete or not, other projects, unknown and contradictory facts, duplicates, values without effect, ignored lines, CRLF, size limit, full report.
- `tests/command_line.rs`: use of the text, arguments, escaped quotes, limit.
- `tests/robustness.rs`: a marker at every position never appears in output; arbitrary bytes, configurations and command lines; a weak last line is always found.
- `fuzz/fuzz_targets/config_text.rs`: report and visitor agree.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-66.md`.
