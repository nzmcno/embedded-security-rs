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
cargo run --example follow
cd fuzz && cargo +nightly fuzz run classify_and_follow -- -max_total_time=600
```

## Hardware validation plan

- Feed HCI LE (Extended) Advertising Report `Data` and address fields from an
  ESP32-S3 receive-only observer into `classify` / `CorrelationKey::derive`
  using **own** test trackers only (with the owner's consent), comparing the
  reported format and state against the vendor app's state.
- Walk/drive tests with own trackers in separated state across ≥ 3 coarse
  buckets over ≥ 60 min; record detection latency vs. scan duty cycle.
- Measure `size_of::<FollowDetector<32>>()`, `size_of::<TrackerCandidate>()`
  and stack high-water mark of `classify` on `xtensa-esp32s3-none-elf`.

## Authored tests

- `src/ad.rs`: empty, two structures, zero length, overrun, Length at end, length 1, item bound.
- `src/rules.rs`: `ValueSet`, `Prefix` exact/masked/clamped, selector byte order and AD type, `StateRule::Field` incl. shift ≥ 8, fragment extraction bounds, format tag distinctness, built-in table sanity, `Display`.
- `src/classify.rs`: Find My full, tiny inputs, empty tables, caller table extension and custom unknown-registered, `Debug` redaction.
- `src/fingerprint.rs`: FNV-1a-32 known answers ("", "a" with hand derivation, "foobar"), incremental hashing, address basis, salt change, salt `Debug` redaction, key formatting.
- `src/follow.rs`: presets vs. cited values, policy validation boundaries (K = 0, 8, 9; zero expiry; empty filter), `StateFilter`, bucket distinctness/bound, near-owner not counted, (key, format) identity, `Debug` redaction, severity mapping.
- `tests/classify_formats.rs`: per-format synthetic fixtures (DULT separated/near-owner/reserved bits/no payload/length 0, 1, 24, 25/UUID byte order; Find My full/short/undocumented/truncated; SmartTag all 8 state values, version, adv-type bit, length; Tile; FMDN UTP/normal × 20/32-octet EID × flags, undocumented lengths), negatives (iBeacon, other Apple types, Eddystone UID/TLM, company 0xFFFF, name only), precedence, framing, zero-length terminator, `Debug` redaction, key behaviour across address/EID/aging-counter changes.
- `tests/follow_rule.rs`: K−1/K buckets, T−1 min / T−1 s / T, default K∧T, presets, hold-off boundary, near-owner never alerts, not-indicated counting vs. `SEPARATED_ONLY`, info once per entry, rotation handling (Tile per address, Find My fragment, FMDN UTP address), salt independence, idle expiry boundary, fresh entry after expiry, eviction order and tie-breaks, flood resistance, time regression, N = 0 and N = 1, `u64::MAX` times, `clear`, redaction.
- `tests/proptest_never_panics.rs`: arbitrary AD bytes, FMDN UTP with arbitrary EID, DULT bit-0 property, detector invariants under arbitrary sequences and policies, arbitrary (non-monotonic) times.
- `fuzz/fuzz_targets/classify_and_follow.rs`: classification, key derivation and detector driving on arbitrary input.
- Doc tests: crate root, `TrackerRule` builder.

Expected values come from the cited layouts (see the specification) or are
hand-derived in comments; FNV-1a vectors are the published reference values.
Inequality assertions on 32-bit keys (salt/address/fragment changes) are
deterministic for the fixed inputs but rest on a 2⁻³² non-collision
assumption that has not been verified by execution.
