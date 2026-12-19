# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example datagram_audit
cd fuzz && cargo +nightly fuzz run parse_message -- -max_total_time=600
```

## Hardware validation plan

Pure data crate. On an ESP32-S3 board, measure code size and stack use of
`CoapMonitor::inspect` with `Findings<16>` on synthetic datagrams stored in flash
and confirm no panics.

## Authored tests

- Unit: `header` (code class/detail, display, kinds), `option` (C/U/N derivation
  for all 20 registered options against the RFC tables, distinct indices, uint and
  block decoding, extended delta/length 13/14, reserved nibbles, overflow,
  truncation, redacted Debug), `message` (hand-encoded GET and piggybacked
  response, header errors, marker rule, 8-byte token), `finding`, `validate`
  (ping, Empty/RST/ACK/NON semantics, reserved class), `policy`, `monitor`
  (Observe limit once and re-armed, saturation, malformed).
- Integration: `tests/messages.rs` (hand-encoded datagrams with byte comments,
  builder round trip, every format error, every violation class, Debug
  redaction), `tests/policy.rs` (every policy finding with negative cases, monitor
  counters, findings overflow), `tests/robustness.rs` (proptest never-panic,
  option encoding round trip, every prefix of a full message).
- Fuzz: `fuzz/fuzz_targets/parse_message.rs`.

## Static review (independent)

Reviewer: reviewer-14. Date: 2026-12-19. Reading only; nothing was compiled or
run. Validation remains **NOT_RUN**.

Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`,
`README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`.

- Compile-level: imports, MSRV 1.81 APIs, let-else patterns, closure borrows,
  derives, `[None; N]` in a `const fn`, non_exhaustive types used legally from
  integration tests.
- RFC 7252 §3.1: nibble 13 → 1 extra byte (+13), 14 → 2 extra bytes big-endian
  (+269), 15 → `ReservedOptionDelta` / `ReservedOptionLength` unless the whole
  byte is the 0xFF payload marker; accumulated number checked against 65 535.
- §5.4.6 derivations (critical = odd, unsafe = bit 1, NoCacheKey =
  `(n & 0x1E) == 0x1C`) re-derived for all 20 registered options against RFC 7252
  Table 4, RFC 7641, RFC 7959 and RFC 8613. OSCORE (9) re-checked against
  RFC 8613 §2 (fetched 2026-12-19; the table there is labelled Figure 3):
  critical, safe to forward, part of the cache key, not repeatable, length 0–255.
  The code and test table already match; no change.
- Every hand-encoded datagram and test derivation recomputed (Block values 0x16,
  0x1E, 0x0434 → 17 408, 0xF4 → 4 096; overflow 65 260 + 525; extended
  numbers 270, 2048, 65 001; Proxy-Uri 1034/1035).

Fixes made: `src/option.rs` test `extended_delta_and_length_encodings` — the
derivation comment described header byte `0x0D` (delta 0) while the bytes are
`0x3D` (delta 3, Uri-Host); comment corrected (assertions were already right).

Open issues: none blocking. Compile confidence (estimate, not a result): high.

## Follow-up (followup-03)

Date: 2026-12-19. Authoring only; nothing was compiled or run.
**Validation: NOT_RUN.**

Change (reviewer-14 open item): repeated non-repeatable or wrong-length
elective options now follow RFC 7252 §5.4.5/§5.4.3/§5.4.1 by default (Info-level
`FindingKind::IgnoredElectiveOption`, not a violation);
`CoapPolicy::strict_elective_options = true` keeps the previous strict
reporting. New tests to run later with the commands above:

- `src/validate.rs`: `repeated_elective_ignored_by_default`,
  `repeated_elective_is_violation_when_strict`,
  `elective_length_out_of_range_depends_on_policy`,
  `critical_rules_are_violations_in_both_modes`.
- `src/monitor.rs`: `ignored_elective_options_are_counted`.
- `src/finding.rs`: `severities` (Info for `IgnoredElectiveOption`).
- `src/policy.rs`: `defaults_and_builders` (new field and builder).
- `tests/messages.rs`: `repeated_elective_option_follows_policy` (new);
  `repeated_non_repeatable` and `option_length_ranges` updated (ETag and Observe
  now expect the Info note by default and a violation in strict mode).
- Fuzz target now also exercises `validate_message_with_policy` in strict mode.
