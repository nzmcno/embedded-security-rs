# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cd crates/embedded-sec-wifi-security-profile
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features   # MSRV check
cargo run --example assess_beacon
cd fuzz && cargo +nightly fuzz run parse_rsne -- -max_total_time=300
cd fuzz && cargo +nightly fuzz run assess_ies -- -max_total_time=300
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record code size and `size_of::<Assessment<8>>()`, `size_of::<Rsne>()`.
2. On an ESP32-S3 in an authorized lab, feed Beacon IE regions from lab APs configured (by the operator) as Open, OWE, WPA2-PSK with/without PMF, WPA3-SAE, WPA3 transition and WPA2/WPA mixed; compare profiles and findings with the AP configuration.
3. Measure worst-case cycles of `assess` on a 2304-octet IE region and stack high-water mark.
4. Cross-check hand-derived vectors against an independent decoder on synthetic captures only.

## Authored tests

- `src/suite.rs`: RSN/WPA cipher and AKM selector mapping for all 256 types, family exclusivity, set predicates vs. per-suite predicates, selector byte round trip and Display, `SuiteList` capacity overflow.
- `src/wire.rs`: little-endian reads, truncation without consumption, list count checks incl. 0xFFFF fast failure.
- `src/rsn.rs`: hand-derived WPA2-PSK vector (byte-by-byte comment), truncation at every offset with expected fields, version-only defaults, versions 0/2/256, full element with PMKID list and trailing octets, more suites than capacity (TKIP beyond capacity still detected), zero-count lists.
- `src/wpa.rs`: hand-derived WPA TKIP/PSK vector, non-WPA vendor bodies, truncation at every offset, unsupported version, capabilities and trailing octets.
- `src/profile.rs`: every profile rule incl. boundary combinations (AKM 5 without MFPR, 1+5 without MFPC, SAE-EXT-KEY, unknown AKM, empty AKM list, absent AKM list default).
- `src/assess.rs`: bounded locate (truncation, budget at limit and limit-1, duplicates, OWE transition), suppression, capacity 0, Display.
- `tests/vectors.rs`: hand-derived RSNE vectors (WPA2-PSK, WPA3-SAE, WPA3 transition, WPA3-Enterprise 192-bit, OWE, WPA/WPA2 mixed, enterprise transition, unknown AKM, overflow, empty lists) and WPA vector through `assess`, with exact finding sets; Privacy-only, open, OWE transition, MFPR-without-MFPC, WEP cipher, malformed RSN/WPA, duplicate RSN, truncated region, element budget, policy suppression/override.
- `tests/properties.rs` (proptest): parsers and `assess` never panic, finding counters consistent, RSNE encode→parse round trip incl. capacity overflow and set completeness, SAE-only always `Wpa3Personal`.
- `fuzz/fuzz_targets/parse_rsne.rs`, `fuzz/fuzz_targets/assess_ies.rs`: no panic plus cheap invariants.
