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
cargo run --example audit_image
cd fuzz && cargo +nightly fuzz run sysctl_files -- -max_total_time=300
```

## Checks against running software

No hardware is needed. In a disposable virtual machine with synthetic files:

1. BusyBox `sysctl -p`: `;` comments, a dash, `/` as separator, `eth0/100`, the same setting twice, a pattern, a comment behind a value.
2. procps `sysctl --system` and `systemd-sysctl`: the order of the specification, a value in hexadecimal and with a leading zero.
3. Interface settings before and after `ip_forward = 1`: which ones change.
4. IPv6 `all.accept_redirects` and `all.accept_ra`: whether existing interfaces change.
5. Measure the stack of `audit_sysctl` with 256 lines.

## Authored tests

- `src/setting.rs`: order, names, rules, sets. `src/input.rs`: files and order for each tool, `Debug` output.
- `src/name.rs`: every name in both forms, interfaces, patterns, unusual names, likely mistakes and names that are none.
- `src/value.rs`: numbers, bases, paths. `src/lines.rs`: parts of a line, encodings, misleading characters.
- `src/judge.rs`: roles, forwarding, ranges, masks of `sysrq`, `core_pattern`, helper programs, unclear values.
- `src/audit.rs`: table of the rules for `all` and an interface. `src/finding.rs`: capacity 0 and 1, message format.
- `tests/files.rs`: which line counts for each tool, values that cannot be taken back, replaced files, spellings, lines that are not evaluated, unclear values, limits at the boundary, dropped findings.
- `tests/network.rs`: each rule with `all`, `default`, named interfaces and patterns; roles; router advertisements; `ip_forward` after other settings; a usual gateway without findings.
- `tests/robustness.rs`: a marker at every position never appears in output; arbitrary bytes and text; any number and any spelling for one setting.
- `fuzz/fuzz_targets/sysctl_files.rs`: report and visitor agree.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-71.md`. An independent review is still needed.
