# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo doc --no-deps
cargo run --example watch
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features
cd fuzz && cargo +nightly fuzz run parse_arp -- -max_total_time=600
```

## Assumptions to confirm

- `slice::first_chunk` / `split_first_chunk` (stable 1.77) and `NonZeroU16::new` in a `const` item compile at MSRV 1.81.
- RAM estimates in the README.

## Hardware validation plan

On ESP32-S3 with an Ethernet PHY or Wi-Fi STA on an authorized test LAN, feed received ARP frames (receive path only) into `ArpMonitor<64, 16>` in a `static`; measure `.bss` and per-frame latency; exercise address-conflict scenarios with lab devices the operator controls.

## Authored tests

- Unit: `packet.rs` (byte-level request fixture, round trip, length boundaries 0/7/27/28/padded, header field errors in order, unknown operations), `mac.rs` (address classes, formatting), `finding.rs` (buffer bounds/drops), `monitor.rs` (zero capacity, pending request refresh/expiry/eviction), `error.rs` (Display).
- Integration `tests/arp.rs`: padded request frame, reply frame, 802.1Q frame, non-ARP EtherType (outer and inner), every truncation prefix, probe/gratuitous helpers, request/reply exchange without findings, mapping change evidence, stale replacement at exactly TTL, MAC-claims-many-IPs threshold and no re-report, disabled threshold, gratuitous, probe not learned, unsolicited reply window boundary, Ethernet mismatch, group/zero sender MACs, unknown operation, binding eviction, findings overflow; proptest parsers never panic, round trip, monitor bounds and unique bindings.
- Fuzz: `fuzz/fuzz_targets/parse_arp.rs` (no panic, round-trip invariant, monitor capacity).

## Static review (independent)

- Reviewer: reviewer-03. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES; MSRV APIs (`first_chunk`/`split_first_chunk` stable since 1.77, `NonZeroU16::new` const, let-else, `is_some_and`), constant indices into fixed arrays only, borrows in `learn` / `remember_request` (NLL ends `get_mut` borrows before `check_many_ips`), `[None; N]` / `[None; R]` Copy requirements, functional record update with `ArpMonitorConfig::DEFAULT` from other crates (struct is not `#[non_exhaustive]`, all fields pub), fixture byte offsets (frame lengths 60/42/46, tpa at frame offset 38, inner EtherType at 16), every truncation prefix, request-window boundary (500 ms inclusive), stale boundary (TTL inclusive), eviction order, proptest and fuzz invariants.
- Fixes: README `Findings<M>` size estimate corrected to `48 × M + 16` (largest `Finding` variant has 40 bytes of fields plus a tag, 8-byte aligned).
- Open: tests call `.get(..)` directly on `const` arrays and keep the returned borrow (relies on constant promotion of the autoref; expected to compile).

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- `tests/arp.rs` (`every_truncation_of_a_frame_is_an_error`): `FRAME_REQUEST` and
  `FRAME_VLAN_REQUEST` are copied into locals before `.get(..)`. Resolves the open item above.
  No library change.
