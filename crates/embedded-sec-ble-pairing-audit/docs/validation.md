# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example assess_exchange
cd fuzz && cargo +nightly fuzz run smp_session -- -max_total_time=300
```

## Hardware validation plan

No hardware is needed for correctness (pure analysis). Later, with the
operator's own devices only:

1. Pair two own test devices (e.g. an ESP32-S3 peripheral built with a known
   IO capability configuration and a host central) for each IO capability
   combination the stacks allow, capture SMP with an authorized sniffer or
   the host's HCI log, export the L2CAP CID 0x0006 payloads with direction,
   and compare `PairingSummary` against the stacks' own reported pairing
   method and security level.
2. Measure `size_of::<PairingSession>()`, `size_of::<PairingSummary>()`,
   `size_of::<Finding>()` and stack use of `assess` on
   `xtensa-esp32s3-none-elf`; update README estimates.
3. Do not commit captures (they contain identifiers and key material); derive
   synthetic fixtures from them by hand if needed.

## Authored tests

- `src/pdu.rs`: code/field round trips for all 256 values, withheld set, AuthReq and Key Distribution bits, Pairing Request decode, short PDUs, errors, withheld/reserved, accessors for all codes, Display names.
- `src/model.rs`: method negotiation, key size validity (0, 6, 7, 16, 17, 255), level classification, reserved IO capability, Table 2.6 and Table 2.7 (all 16 OOB/MITM combinations each), reserved OOB flag, OOB authentication resolution.
- `src/session.rs`: empty session, SC Numeric Comparison Level 4 with CTKD, min key size, failure + restart, direction anomalies, withheld key kinds, SC PDU in legacy / before exchange, Security Request tracking and rejection, keypress, malformed bytes, anomaly bits.
- `src/assess.rs`: strong pairing no findings, legacy Just Works codes, Just Works allowed, MITM not achievable, key size findings, capacity 0, Display.
- `src/policy.rs`, `src/error.rs`: defaults/builders, Display.
- `tests/association_tables.rs`: all 25 IO capability pairs × {legacy, SC} against a cell-by-cell transcription of Table 2.8, directly and end-to-end via PDUs (levels, key authentication, MITM-not-achievable); no-MITM → Just Works for all pairs; one-sided OOB legacy vs SC; reserved IO capability.
- `tests/parse_pdu.rs`: truncation at every length for every defined code, trailing data, exact lengths, reserved codes, key-bearing PDUs expose kind + length only (exhaustive destructuring, Debug check, size bound), Pairing Response fields, reserved field values, all failure reasons, keypress types, Security Request, error Display.
- `tests/public_api.rs`: full SC exchange with withheld phases, key sizes 6/7/15/16/17/17+17, policy-dependent severities, legacy Passkey Entry, OOB legacy/SC with and without assumption, no bonding, every failure reason 0x00–0x11, failure after exchange, Security Request ignored/not met, CTKD with/without CT2 and legacy, key distribution exceeding request / undeclared / LTK in SC, keypress negotiated/unnegotiated, reserved bits per field, anomalies, capacity 1, incomplete exchange, Display.
- `tests/proptest_never_panics.rs`: arbitrary bytes, arbitrary directional PDU sequences with arbitrary policies, structured exchanges with spec invariants.
- `fuzz/fuzz_targets/smp_session.rs`: length-prefixed directional records → session → assess.

## Static review (independent)

Reviewer: reviewer-23. Date: 2026-12-19. Static reading only. Nothing was compiled or executed, so Validation stays **NOT_RUN**.

What was checked:

- Every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/`, `CHANGELOG.md` and `THIRD_PARTY_NOTICES.md`.
- Compile issues: imports, including private `use` items reached through `use super::*` in unit tests. A glob import of the parent module brings those items in, and every test module resolves. Also checked: the const fns (`self as u16` on the fieldless `#[non_exhaustive]` `Anomaly` inside its own crate, `[Finding::PLACEHOLDER; N]`, `match` on `&self`), and `first_chunk::<6>` (stable since 1.77). Match exhaustiveness in `map_io_capabilities`, `feed`, `summary` and `assess` was checked arm by arm. The `&[u8; N]` → `&[u8]` coercion inside the tuple array literals passed to `run(&[(Direction, &[u8])])` works because the expected element type propagates into each tuple field. Also checked: the let-else destructuring of `SmpPdu::Withheld` from outside the crate, which is allowed because `#[non_exhaustive]` is on the enum and not on the variant, and no API newer than MSRV 1.81.
- Specification, against Core v5.4 Vol 3 Part H: command codes 0x01–0x0E, reserved 0x00 and 0x0F–0xFF. Exact PDU lengths: 7 / 17 / 2 / 11 / 8 / 65. IO capability 0x00–0x04. AuthReq bits (Bonding_Flags 1..0, MITM 2, SC 3, Keypress 4, CT2 5). Key distribution bits (Enc 0, Id 1, Sign 2, Link 3). Key size 7..=16. Pairing Failed reasons 0x01–0x0F. Keypress types 0–4. LE security mode 1 levels (Vol 3 Part C §10.2.1).
- Table orientation: the published HTML confirms that Tables 2.6, 2.7 and 2.8 have Initiator columns and Responder rows. All 16 cells of Tables 2.6 and 2.7, and the Table 2.8 row for Responder DisplayOnly, were compared with the HTML. The other Table 2.8 rows were rederived by hand from recollection of the spec text. All 25 × 2 cells of `LEGACY` and `SECURE_CONNECTIONS` in `tests/association_tables.rs` agree with `map_io_capabilities`.
- Expected values in every unit and integration test were recomputed by hand: PDU counts, key-distribution masks, CTKD, levels, finding order and the capacity-1 drop counts.
- Key-material isolation: PDUs 0x03, 0x04, 0x06–0x0A, 0x0C and 0x0D become `Withheld { command, len }` without their data being read. `Error` carries only the code and lengths. The session stores only key *kinds*. There is no serde. No public, `Debug` or `Display` path carries their bytes.
- Panics on input: none found. Parsing does no input-derived indexing, counters saturate and `Findings::push` is bounded.

Fixes made:

- `tests/proptest_never_panics.rs` `parse_never_panics`: replaced `match … { Ok(pdu) => {…} Err(_) => {} }` with `if let Ok(pdu) = …`. This fixes the `clippy::single_match` warning, which fails `cargo clippy --all-targets -- -D warnings`. It was not a compile error.

Open issues:

- A one-sided invalid Maximum Encryption Key Size, such as 17 against 16, still yields a level computed from the minimum, Level 4 in this example, and is reported separately as `SMP-KEY-SIZE-INVALID`. This is a design choice already listed under open questions in `docs/design.md`.
- Only the Table 2.8 row for Responder DisplayOnly was compared with the published HTML text. The fetched page text did not preserve the cell positions of the other rows, so those rows rest on the reviewer's own reading of the table. Before relying on the table tests, confirm them against the rendered table.
- Compile confidence: high. This is an estimate, not a compilation result.
