# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo run --example redact_frame
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features pseudonymize --target riscv32imc-unknown-none-elf
cargo +esp build --features pseudonymize --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features
cd fuzz && cargo +nightly fuzz run redact_frames -- -max_total_time=600
```

Cross-check (host, later): run the redactor over synthetic pcaps and compare
masked fields against an independent dissector; confirm recomputed IPv4
checksums are reported valid.

## Hardware validation plan

- ESP32-S3: redact promiscuous-mode 802.11 frames (radiotap-less) in the receive
  callback's copy buffer; measure cycles per frame for strict and keyed
  policies, stack high-water mark with `pseudonymize`, and binary size impact of
  `sha2` (soft implementation on Xtensa).

## Authored tests

- Unit: `checksum` (hand-derived known answer 0x8E90, self-check to 0, odd
  length, large input, invalid headers), `mask` (flag bits, KeepOui, broadcast,
  wrong lengths, prefix bit math /0 /1 /20 /23 /24 /31 /32 /33 /255, IPv6 /48,
  keyless fallback, keyed flag bits), `pseudonym` (determinism, key and domain
  separation, digest length bound, key length, redacted Debug), `policy`
  (presets), `walk` (finish semantics, VLAN and IPv6 extension limits).
- Integration: `tests/ethernet.rs` (strict IPv4/UDP with hand-derived checksum
  0x7ACD, prefixes, payload zero/keep, flag bits, broadcast, VLAN, QinQ,
  truncated tag, TCP options and bad data offset, IPv4 options, IHL overflow,
  ICMP, fragments, IPv6 UDP/prefix/HbH+Fragment/routing/non-first fragment,
  ARP, unknown EtherType with all fallbacks, 802.3 length, every truncation,
  raw IP), `tests/ieee80211.rs` (LLC/IPv4/UDP data, 4-address QoS, LLC/IPv6,
  A-MSDU, HT Control, protected, null, ACK/RTS, unsupported control, beacon
  truncate/zero, mgmt +HTC, extension type, protocol version, every truncation,
  radiotap ok/errors), `tests/pseudonymize.rs` (feature-gated),
  `tests/properties.rs` (proptest: never panics for all entry points and random
  policies, mutated valid frames, strict idempotence).
- Fuzz: `redact_frames` (all entry points × 3 policies incl. keyed).

## Static review (independent)

- Reviewer: reviewer-07. Date: 2026-12-19. Method: static reading only; nothing
  was compiled, run, tested or fuzzed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/` (incl. `tests/common`), `examples/`,
  `fuzz/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES. Feature on/off
  paths of `pseudonym.rs` (uninhabited stand-in, cfg'd `pub use` /
  `pub(crate) use`), fn-pointer `Walker` type and walker signatures, reborrows
  of `&mut [u8]` and `&mut Ctx`, match-on-policy while passing `ctx` mutably,
  `Ctx` shadowing in unit tests (no drop glue, NLL-compatible), slice-vs-array
  comparisons, `#[non_exhaustive]` struct field assignment from integration
  tests (allowed), proptest strategy types, panic freedom (only constant
  indexing on fixed arrays; all frame access via `get`/`get_mut`/`has`),
  overflow bounds, MSRV 1.81 APIs, and every hand-derived expected value in
  `tests/ethernet.rs`, `tests/ieee80211.rs`, `checksum.rs` (0x8E90, 0x7ACD)
  and `mask.rs` (prefix bit math).
- RustCrypto API: `hmac` 0.12.1 source (docs.rs) re-exports `digest::Mac` and
  `Hmac`; local `digest-0.10.7/src/mac.rs` has `Mac::new_from_slice(&[u8]) ->
  Result<Self, InvalidLength> where Self: KeyInit`, `update(&mut self, &[u8])`,
  `finalize(self) -> CtOutput<Self>`; `CoreWrapper<T>` implements `KeyInit` and
  `MacMarker` when `T` does. The code imports only `Mac` (not `KeyInit`) and
  calls `<Hmac<Sha256> as Mac>::new_from_slice`, so there is no method
  ambiguity. `CtOutput::into_bytes` yields a `GenericArray`, sliced via `Deref`.
- The "heterogeneous `&[u8; N]` in tuple arrays" risk noted by the author does
  not occur in this crate (the only tuple array, in `mask.rs`, uses `[_; 4]`
  throughout); it lives in `embedded-sec-capture-records` and was judged fine.
- Fixes: none needed; no definite errors found.
- Open (not changed): `Unparsed` is a public struct without
  `#[non_exhaustive]` (adding a field later is breaking); `different_keys_differ`
  and `source_and_destination_get_distinct_pseudonyms` rely on HMAC outputs
  differing (overwhelmingly likely, not derivable by hand); sha2 0.10 soft
  backend on Xtensa unverified.

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- `src/report.rs`: `#[non_exhaustive]` on `Unparsed`. Checked by reading that no test, example,
  fuzz target or doc builds `Unparsed` with a struct literal outside `src/`.
- `tests/ethernet.rs::truncated_vlan_tag`: added `..` destructuring and `Display` check.
- Resolves the open item "`Unparsed` is a public struct without `#[non_exhaustive]`" above.
