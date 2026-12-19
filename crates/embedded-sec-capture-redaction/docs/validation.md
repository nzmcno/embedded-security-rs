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
