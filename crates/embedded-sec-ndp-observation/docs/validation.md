# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example watch_segment
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features
cd fuzz && cargo +nightly fuzz run observe_ndp -- -max_total_time=600
```

## Assumptions to confirm

- MSRV 1.81 APIs only: `core::net` (1.77), `first_chunk` (1.77), `split_at_checked` (1.80), `Option::is_some_and` (1.70), `core::error::Error` (1.81), let-else. `Ipv6Addr::is_unicast_link_local` (1.84) deliberately avoided.
- Constants of type `Ipv6Addr` / `MacAddr` used as patterns in tests (`matches!`) rely on derived `PartialEq`/`Eq` (structural match).
- Intra-doc links `fn@crate::validate` resolve despite the private `validate` module.
- RAM estimates in the README.
- Hand-derived checksum known answers (0x7d35, 0x7a2b) in `src/checksum.rs`.

## Hardware validation plan

On ESP32-S3 (Wi-Fi STA or Ethernet PHY) on an authorized test LAN, feed received
ICMPv6 messages plus IPv6 metadata (receive path only) into `NdpMonitor<64, 4, 16, 8>`
in a `static`; measure `.bss` and per-message latency; exercise router failover,
renumbering, DAD and a lab-controlled second router with devices the operator owns.

## Authored tests

- Unit: `checksum.rs` (two hand-derived known answers, corruption, short inputs, odd length), `message.rs` (preference bits, type mapping, option framing errors, defensive iterator), `option.rs` (link-layer options, zero length, labels/dotted output), `addr.rs` (classification, solicited-node, prefixes), `state.rs` (slot choice, elapsed boundaries, prefix expiry), `validate.rs`, `finding.rs` (buffer, severities), `monitor.rs` (fingerprint, RDNSS summary capacity, zero-capacity monitor), `error.rs`, `mac.rs`.
- Integration `tests/parse.rs`: byte-commented fixtures for RS, RA with all ten option kinds, NS, DAD NS, NA, Redirect; every truncation prefix of every fixture; zero-length option; per-option rules (PIO, MTU, RIO length/prefix/preference, RDNSS lengths, DNSSL labels/compression/termination/padding/255 limit, captive portal, PREF64 codes and max lifetime); Debug redaction; checksum known answer; every validation rule on and off; rule order.
- Integration `tests/monitor.rs`: every finding kind on and off, allowlist variants, config changes per field, prefix lifecycle and expiry boundary, flip-flop window boundary, stale boundary, DAD window boundary, eviction of neighbours/routers/prefixes/DAD probes, router TTL boundary, output overflow, time going backwards.
- Integration `tests/properties.rs` (proptest): parsers, decoders, validation and monitor never panic; framing sums to the input; checksum round trip; table bounds and key uniqueness.
- Fuzz: `fuzz/fuzz_targets/observe_ndp.rs`.
