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

## Static review (independent)

- Reviewer: reviewer-29. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES, CHANGELOG.
- Wire format against rfc-editor.org texts: RFC 4861 §4.1-§4.6 offsets (RA flags M 0x80, O 0x40, H 0x20, Prf 0x18, P 0x04; NA R/S/O 0x80/0x40/0x20; Redirect target @8, destination @24; PIO prefix @16 of the option; MTU @4), RFC 4191 §2.3 (length 1/2/3 by prefix length, Prf bits, reserved `10` ignored), RFC 8106 §5.1/§5.2 (RDNSS length ≥ 3 and odd, DNSSL ≥ 2, no compression, zero padding), RFC 8910 §2.3 (NUL padding), RFC 8781 §4 (13-bit scaled lifetime × 8, PLC 0..5 → /96,/64,/56,/48,/40,/32, length 2), RFC 4861 §6.1/§7.1/§8.1 validation rules, RFC 6980.
- Re-derived both checksum known answers by hand including the pseudo-header (src, dst, u32 length, 3 zero octets, next header 58): RS 8 octets → sum 0x82ca → 0x7d35; RS+SLLA 16 octets → sum 0x85d4 → 0x7a2b. Both correct.
- Compile risks: `Some(&array)` in struct-literal fields of type `Option<&[T]>` (expected type propagates through the `Some` constructor; compiles); `Ipv6Addr` constants as patterns (core 1.81 source derives `PartialEq, Eq` on `Ipv6Addr`, checked; `MacAddr` derives them too); const fn `Finding::severity` calling const `ConfigChange::severity` through a reference (fine); `Option::and_then(|i| self.x.get_mut(i))` (closure kind deduced as `FnOnce` from the bound).
- Recomputed fixture offsets/lengths (`RA_FULL` 176 octets and all option boundaries), DNSSL 255-octet boundary (255 valid, 256/257 invalid), PREF64 600 s / 65 528 s, RIO cases, every truncation prefix, prefix-expiry, flip-flop, stale, DAD and router-TTL boundaries.
- Fixes:
  - `tests/parse.rs` (`neighbor_solicitation_and_advertisement_fields`): `parse_ndp(&na(..))` borrowed a temporary `Vec` that was dropped at the end of the `let` (E0716) while `m` was used afterwards; the vector is now bound to a local first.
  - `src/monitor.rs` (`observe_message`): Router Advertisement SLLA options were never learned as neighbour bindings although README, design and `LearnSource::RouterAdvertisement` say so and `tests/monitor.rs` (`first_full_ra_learns_state_and_reports_new_router_only`) asserts it; the RA branch now calls `learn(.., LearnSource::RouterAdvertisement, None, ..)` after `observe_ra`. Other tests re-checked against this change (router TTL / expiry counts unaffected because the default neighbour TTL is 0).
  - `src/validate.rs`: `Violation` (returned as the `Err` of `validate`) now implements `core::error::Error` (standards/api.md).
- Open:
  - Identifiers (IPv6, MAC, RDNSS addresses) are printed in `Debug` as-is (consistent with the ARP package); standards/security.md asks to offer truncation or pseudonymisation before export — no helper is provided.
  - `libfuzzer-sys` license expression remains UNVERIFIED in THIRD_PARTY_NOTICES (fuzz package only).
  - A DNSSL option containing only padding (zero names) is accepted (`Ok(0)`); RFC 8106 implies at least one name. Lenient by design, documented by a test.
