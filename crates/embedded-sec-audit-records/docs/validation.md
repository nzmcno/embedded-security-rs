# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo test --features hash-chain
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_trail --features hash-chain
cargo build --no-default-features --features hash-chain --target thumbv7em-none-eabihf
cargo build --no-default-features --features hash-chain --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --features hash-chain --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run decode -- -max_total_time=300
```

## Hardware validation plan

Measure `size_of::<Record>()`, `RecordLog<32>` static footprint and SHA-256 append latency on
ESP32-S3 (software SHA from `sha2`; the ESP32-S3 SHA accelerator is not used by this crate).
Verify that `sha2` 0.10.x builds for `xtensa-esp32s3-none-elf` with default features off.

## Authored tests

- `src/record.rs`: key charset/length boundaries (0, 1, 16, 17), ident/text boundaries (0, 32, 33),
  field capacity, duplicate keys, redacting `Debug`, code round trips.
- `src/binary.rs`: hand-derived 24-byte minimal frame, maximum frame (332 bytes) for a record at every
  limit, round trip of every value tag (u64::MAX, i64::MIN, bool, empty text), buffer too small at every
  length, truncation at every offset, version/reserved flags/outcome/field count/body too long/trailing
  bytes, invalid bool/tag/sensitivity/key, duplicate keys, invalid UTF-8, frame iteration stop-on-error.
- `src/log.rs`: overwrite order, reject policy, N = 0 and N = 1, sequence exhaustion, caller seq
  overwritten, clear keeps sequence/anchor, 1000-step wraparound.
- `src/json.rs`: escaping vectors, exact expected line, policies, unknown kind, chain hex, JSON Lines.
- `src/chain.rs` (feature): SHA-256("abc") FIPS vector, verify after append and after eviction (anchor),
  bit-flip tamper, reorder, gap, missing hash, binary round trip, resume.
- `tests/formats.rs`: public-API end to end; proptest decode never panics, decoded frames re-encode
  identically, arbitrary records round-trip and produce valid JSON.
- `fuzz/fuzz_targets/decode.rs`: no panic + canonical re-encoding.

## Static review (independent)

- Reviewer: reviewer-12. Date: 2026-12-19. Method: reading only; nothing in this package was compiled, formatted, tested or executed (Validation remains NOT_RUN). Confidence statements are estimates, not compilation results.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`.
  - sha2 0.10 usage was checked against local `sha2-0.10.9` and `digest-0.10.7` (`src/digest.rs`). It uses `Digest::new`, `Digest::update(impl AsRef<[u8]>)`, `Digest::finalize -> Output<Self>`, `Digest::digest`, and `GenericArray::as_slice`/`iter`. Only `Digest` is imported, so method resolution is unambiguous. sha2's `default = ["std"]` is disabled. Neither manifest declares a `rust-version`. SHA-256("abc") matches FIPS 180-2 B.1.
  - Binary format v1: HEADER_LEN 21, MAX_IDENT_ENC 34, MAX_FIELD_ENC 52, MAX_BODY_LEN 330, MAX_FRAME_LEN 332. These were derived again, and `full_record()` hits exactly 332 (four 16-byte keys and 32-byte texts were checked).
  - All byte offsets in `strictness_rules` and `field_strictness` were checked: outcome at 22, field_count at 23, first field at 24..29. So were the minimal 24-byte frame, the duplicate-key and invalid-UTF-8 hand-built frames, truncation/too-small loops and `Frames` stop-on-error/`remaining()`. Strict decode re-encodes canonically (fuzz/proptest invariant holds).
  - MSRV APIs: `split_at_mut_checked` 1.80, inline `const { None }` 1.79, let-else, `core::error::Error` 1.81. `TryFrom` is from the 2021 core prelude.
  - Ring math (`physical`, head advance, anchor update on eviction, `SequenceExhausted` before `u64::MAX` is assigned) and every log test expectation were checked. Hash-chain tests were checked too: eviction anchor, tamper at frame offset 12, swap → `SequenceGap` at index 1, gap, missing hash, `iter::empty()` inference, resume.
  - JSON line expected string, escaping vectors, `{v:#04x}` → `0x08`. The proptest `prop_compose!` 6-strategy form and `\PC{0,8}` produce ≤ 32 bytes.
  - FNV-1a is not used in this crate.
- Fixes made: none to code (no definite errors found). `THIRD_PARTY_NOTICES.md`: the serde_json row was updated (local copies and license checked).
- Open issues (not changed):
  - `chain::ChainError` is a plain struct with public fields and is not `#[non_exhaustive]` (its kind enum is). This is an API evolution choice.
  - Transitive sha2 dependencies (block-buffer, crypto-common, generic-array, typenum, cpufeatures) remain UNVERIFIED at exact versions, as already stated.

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- Resolved the reviewer-12 open item: `chain::ChainError` (`src/chain.rs`) is
  now `#[non_exhaustive]`. Struct literals of `ChainError` exist only in
  `src/chain.rs` (in `verify_chain` and its unit tests), where the attribute
  has no effect. `tests/formats.rs` only reads `err.kind`, which remains
  allowed; the example propagates the error with `?`. No test needed changing.
- Run later: the commands listed above.
