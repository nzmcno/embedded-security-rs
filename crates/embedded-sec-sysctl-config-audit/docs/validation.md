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

37 unit tests, 35 integration tests (4 of them property tests), 1 fuzz target. Counted by reading, not by running.

- `src/setting.rs`: order, names, rules, sets. `src/input.rs`: files and order for each tool, `Debug` output.
- `src/name.rs`: every name in both forms, interfaces, patterns, unusual names, likely mistakes and names that are none.
- `src/value.rs`: numbers, bases, paths. `src/lines.rs`: parts of a line, encodings, misleading characters.
- `src/judge.rs`: roles, forwarding, ranges, masks of `sysrq`, `core_pattern`, helper programs, unclear values.
- `src/audit.rs`: table of the rules for `all` and an interface. `src/finding.rs`: capacity 0 and 1, message format.
- `tests/files.rs`: which line counts for each tool, values that cannot be taken back, replaced files, spellings, lines that are not evaluated, masks of `sysrq`, unclear values, limits at the boundary, dropped findings.
- `tests/network.rs`: each rule with `all`, `default`, named interfaces and patterns; roles; router advertisements; `ip_forward` after other settings; a usual gateway without findings.
- `tests/robustness.rs`: a marker at every position never appears in output; arbitrary bytes and text; any number and any spelling for one setting.
- `fuzz/fuzz_targets/sysctl_files.rs`: report and visitor agree.

## Static review

By the author on 2026-12-23, reading only; see `../../../reports/agent-71.md`.

## Static review (independent)

Reviewer: reviewer-73. Date: 2026-12-23. By reading and by tracing expected results by hand. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** all source, test, example and fuzz files for compile errors under Rust 1.81; the rules for `all` and an interface, value ranges and values that cannot be taken back against the kernel documentation 7.4.0; directories, order, dashes, patterns and exclusions against the manual pages and NEWS of procps-ng and the manual pages of systemd; severities against `kernel-config-audit` and `uboot-env-audit`; output without input text; wording against the sources (runs of six equal words: only names, paths and one general phrase).

**Fixed:**

- `all.rp_filter = 0` with `default.rp_filter = 1` was only `SCA-DEFAULT-ONLY` (Low), although existing interfaces do not get the value of `default`. Now `SCA-WEAK`, unless a named interface has a good line.
- An interface that is excluded from a pattern counted as covered by it.
- An exclusion behind a line that sets the same name was only `SCA-EXCLUDED`. Now also `SCA-ORDER`.
- With procps, `ip_forward = 1`, settings, `ip_forward = 0` gave no `SCA-RESET`.
- `sysrq` 510 and 511 allow every function like 1, but were Medium. Now High.
- `secure_redirects = 1` was silent, although `shared_media` overrides it. Now a note.
- `core_pattern` with `@` (socket) was judged as a file.
- Numbers of more than 32 bits counted as good for `perf_event_paranoid`, `panic` and IPv6 `accept_source_route`.
- One test was built like an example of `sysctl.d(5)`. It has its own content now.
- README and specification: procps before 3.3.17, names with a dot in front, `conf.all.forwarding`, short names, what `sysrq` does not limit.

**Open:**

- Whether a later exclusion takes back an earlier line, and whether `net.ipv4.conf.all.forwarding` resets settings like `ip_forward`: not documented, test on a running system.
- `accept_redirects` switched off for `all` and `default`, but on for one interface: that line is reported, a weak `secure_redirects` is not.
- `SCA-RESET` names only the first change of `ip_forward`.
- The refusal of numbers over 32 bits is assumed, not documented in the sources read.

## Later changes

2026-12-23, agent-77: the scale of `sysrq` (see `CHANGELOG.md`), which this review had left open. Expected results that changed, on purpose: `sysrq_masks` and `unclear_values_count_like_the_worst` in `src/judge.rs`; `spellings_of_a_line`, `unclear_values`, `limits` and `dropped_findings_are_counted` in `tests/files.rs`; the example in the README. Traced by hand, nothing was run. Reviewed by reviewer-77, see below.

## Second review (independent), SysRq and shared settings only

Reviewer: reviewer-77. Date: 2026-12-23. Reading and tracing by hand; nothing was compiled or run.

Checked: the change of agent-77; the scale of `sysrq` and the values of the six settings that also stand on kernel command
lines against the documentation of v5.10, v6.12 and v7.4, and against the tables in `embedded-sec-uboot-env-audit`,
`embedded-sec-device-tree-audit` and `embedded-sec-kernel-config-audit`; the changed tests. They agree. An unclear `suid_dumpable` is
High here and Medium there, on purpose. No error was found and no code was changed. Open: see `reports/reviewer-77.md`.
