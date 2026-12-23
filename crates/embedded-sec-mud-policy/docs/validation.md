# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example check_light_bulb
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
```

There is no fuzz target: the crate parses no bytes. Its small text checks (prefixes, URLs, timestamps) are covered by
unit and property tests.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the size of `Ace` and `MudFile`, and the worst-case time and stack
use of `evaluate` with 64 lists of 256 entries.

## Authored tests

- `src/`: prefixes at /0, /1, /31, /32, /127, /128 and invalid text; URLs and timestamps, valid and invalid; port operators
  at their boundaries; YANG names; family and protocol conflicts; list lookup; every limit at max and max + 1; address
  checks and `Debug` redaction of flows; class equivalence and tables; the conjunction table; open questions.
- `tests/evaluation.rs`: a file with the structure of RFC 8520 section 9; `direction-initiated` in both directions and
  unknown; every abstraction and DNS names as member, non-member and unknown, for accept and drop entries; networks and
  ports by direction; hidden ports, protocol and ICMP type; first match; the DNS and NTP defaults; unusable and unsupported
  entries; missing and ambiguous lists; version; limits; the signature caveat.
- `tests/analysis.rs`: every finding, and files without findings.
- `tests/properties.rs`: agreement with an independent two-valued reference model if all facts are known; definite outcomes
  checked against the model for every completion of the hidden facts; arbitrary text and numbers; URL authorities; prefix
  containment.

`Debug` of `Flow` omits addresses; reproduce a failing property case from the persisted proptest seed.

## Static review (independent)

Reviewer-42, 2026-12-23. Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**.

Checked: every file of the package and the specification; RFC 8520 and RFC 8519 with their errata, compared rule by rule
without relying on the reference model in `tests/properties.rs`; the example files of RFC 8520 section 9 and Appendix B and
the default entries of Appendix A, evaluated by hand; the reasoning behind "definite"; const functions against the Rust
1.81 documentation; expected values of the tests.

Fixed:

- `src/text.rs`: malformed authorities were accepted (`[b1.example.com`, `b1.example.com:x`, port 65536), and so were
  percent-encoded hosts, which browsers read as another host than other parsers do.
- `src/analysis.rs`: MUD-029 could be avoided with ports 1 to 65535, `neq`, `gte 1`, two /1 prefixes or 2000::/3.
- `src/analysis.rs`: MUD-027 could be avoided by writing the address in a DNS name or `manufacturer` node.
- `docs/design.md`: a caller who followed the JSON table could still build a wrong entry: empty containers, two containers
  of one choice, incomplete port ranges, values other than `[null]`, unprefixed names, extensions of an entry outside
  `matches`, missing `forwarding`.
- Wording of MUD-010, MUD-017, MUD-027, MUD-029 and MUD-030. Tests added for the changes in the code.

Open:

- Three readings of unclear RFC text are now marked as such in the specification: typed lists with empty entries,
  `direction-initiated` as a match and not as a final drop, and empty containers. The tests and the reference model share
  these readings and cannot confirm them.
- `Undetermined` can appear although every completion gives the same result. MUD-029 still misses entries split into many
  smaller ones. MUD-014 misses lists without entries.
- An empty `mud-url` together with `my-controller` gives the reason `EmptyName`, which points at the entry and not at the
  URL. The outcome is right.

## Change after the review (coordinator, 2026-12-23)

`MUD-014` was reported only for a policy without access lists. It now also covers a policy that refers only to lists
without entries, because both allow the same. A missing or ambiguous list does not count as empty; it has its own finding.
Tests in `tests/analysis.rs` (`policy_findings`). Not independently reviewed, not compiled, not run.

## Static review of the change to MUD-014 (independent)

Reviewer: reviewer-47. Date: 2026-12-23. By reading only; nothing was compiled or run. Scope: commit c7dff39d.

Checked: types and lifetimes in `check_policy`, the new test by hand, other tests with empty lists, README, specification
and RFC 8520 sections 3.3 and 5. The condition is right, also for repeated, missing and ambiguous lists.

Fixed: the comment on `EmptyPolicy` named section 3.3 for the defaults; they are in section 5. The specification names both.

Open: a policy with one empty and one missing list gives only `MUD-015`. A policy whose entries can never apply gives
`MUD-021`, not `MUD-014`.
