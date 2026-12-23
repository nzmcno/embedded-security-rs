# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example classify_flows
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_rules -- -max_total_time=300
```

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure `size_of::<RuleSet<32>>()`, the worst-case time of
`evaluate` (128-bit masks on a 32-bit core) and the stack use of `parse` and `analyze`.

## Authored tests

- `src/`: prefix masks, relations, strict parsing; containment at /0, /1, /31, /32 and /0, /1, /127, /128;
  port edges 0, 1, 65534, 65535; inverted ranges; relation algebra; rule construction and three-valued
  matching; flow canonicalisation; `Debug` redaction; capacity 0 and N; tokenizer columns.
- `tests/evaluation.rs`: first match, default, direction, protocols, hidden ports and protocol,
  IPv4-mapped bypass and both remedies.
- `tests/analysis.rs`: every finding with hand-derived rule pairs, the union blind spot, and the policy of
  Al-Shaer et al. 2005, figure 1, with substituted addresses.
- `tests/parser.rs`: every error kind with its position, comments, CRLF, capacity, printed rules parse back.
- `tests/properties.rs`: coverage implies matching; relation symmetry; evaluation against a reference model;
  certain verdicts hold for every sampled hidden value; shadowed rules never decide; redundant rules can be
  removed; print/parse round trip; the parser never panics; prefix containment against a reference.
- `fuzz/fuzz_targets/parse_rules.rs`: rule text parser, round trip, analysis indices.

`Debug` of `Flow` omits addresses, so failing property cases do not show them; reproduce from the persisted
proptest seed and print `flow.src()` and `flow.dst()`.

## Static review (independent)

- Reviewer: reviewer-33. Date: 2026-12-23. Static reading only; nothing compiled or run. Validation remains
  **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`,
  THIRD_PARTY_NOTICES, CHANGELOG and the specification.
- Definite compile errors found: none. `const fn` use of `core::net` checked in the Rust 1.81.0 documentation;
  `prop_oneof!` and `prop_assert!` read in the proptest 1.12.0 source.
- Prefix masks: shift amounts are 0..=31 and 0..=127; /0 is handled apart. No overflow.
- Redundancy: no counterexample found. The argument was worked through by hand for removal of all or any
  subset of the reported rules, including flows with hidden ports or protocol (see `reports/reviewer-33.md`).
- Paper: sections III-A and IV-A and figures 1 and 2 read. Shadowing, correlation, generalization and
  redundancy match, with the deviations listed in `docs/design.md`.
- Expected findings (all of `tests/analysis.rs`), verdicts and error columns were recomputed by hand.
- Fixed: a carriage return inside a comment hid the rest of the visible line, so `# note<CR>deny ...` lost
  the deny without an error. Now an error (`ParseErrorKind::MisleadingCharacter`); test added.
- Documented: truncated rule text can be valid and wider than intended.
- Open:
  - `is_certain()` can be `false` although the deny is in fact certain, for example if an earlier deny covers
    the undetermined allow. This errs on the safe side.

## Change after the review (coordinator, 2026-12-23)

The reviewer listed as open that U+000B, U+000C, U+0085, U+2028 and U+2029 were still accepted in comments.
They are now rejected like a lone carriage return, and so are the bidirectional controls U+202A to U+202E and
U+2066 to U+2069. The reviewer's variant `StrayCarriageReturn` became `MisleadingCharacter`. Independently
reviewed afterwards, see below; nothing was compiled or executed.

## Review of the change after the review (reviewer-38, 2026-12-23)

Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**.

- Checked: the character set against the Unicode property `Bidi_Control` (`PropList.txt`), the order of the
  check and comment removal, error columns, CRLF, all matches on `ParseErrorKind`, tests, fuzz target and
  documentation.
- Fixed: the documentation said that Unicode bidirectional controls are errors, but U+061C, U+200E and U+200F
  were accepted in comments.
- Fixed: control characters such as ESC, U+009B, backspace and NUL were accepted in comments. In a terminal,
  `# note<ESC>[Edeny ...` shows the deny on a line of its own, which is the attack the check is meant to stop.
  All control characters except TAB are now errors. Test cases added for both.
- Correct as written: CRLF and a CR at the very end of the text are accepted; columns are byte offsets of the
  offending character plus 1. Invalid UTF-8 cannot reach the parser, which takes `&str`.
- Open: letters of right-to-left scripts are allowed in comments and can reorder the text next to them on the
  same line. Other invisible characters (U+200B, U+FEFF) are also allowed there; they do not move text.
