# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features      # MSRV (const fn builders, split_at_checked, core::error::Error)
cargo run --example wids_replay
cd fuzz && cargo +nightly fuzz run observe_frames -- -max_total_time=300
```

Note: the dev-dependency `proptest 1.12` declares rust-version 1.88, so tests
need a newer host toolchain than the library MSRV.

## Hardware validation plan

- ESP32-S3 in promiscuous mode on the operator's own lab network, management
  filter only (`WIFI_PROMIS_FILTER_MASK_MGMT` / esp-radio sniffer). Feed
  frames (FCS stripped; ESP-IDF `sig_len` includes it) with an extended
  millisecond clock into `DefaultDetector` from a queue, not inside the
  callback.
- Measure `size_of::<DefaultDetector>()`, stack use of `observe`, and
  per-frame time at beacon rates of a busy channel.
- Measure adjacent-channel reception (DS channel ≠ reception channel) to pick
  a `ds_channel_tolerance` default.
- Benign-event baseline: AP reboot, client roaming, PMF client key loss —
  record which findings appear and tune thresholds. No deauthentication or
  other frames are transmitted for testing; use naturally occurring events
  or recorded synthetic fixtures only.
- Confirm no full MAC address or SSID reaches logs via `Debug`/`Display`.

## Authored tests

- Unit tests: `error.rs` (Display, field names), `mac.rs` (slice length,
  I/G/U-L bits, broadcast, redaction, ordering), `reason.rs` (all 65 536
  values round trip, named values, state-mismatch helper, Display),
  `frame.rs` (every header offset of a byte-commented deauth fixture,
  truncation at every length 0..24 with the expected field, HT Control
  present/truncated, version/type rejection, FCS stripping, subtype round
  trip incl. reserved 7/15, all flag bits), `body.rs` (beacon fixed fields
  and every element, fixed-field truncation, element truncation at every
  length, probe response, open/privacy classes, protected beacon, invalid
  element lengths, first occurrence wins, walk limit (exactly 256 vs 300 elements), RSN parsed at
  every boundary 0..20, huge suite count, MFPC/MFPR bits, Debug hides SSID),
  `policy.rs` (ChannelSet membership incl. 0/63/64/255, lookup, PMF sources,
  Debug redaction, default), `config.rs` (validation boundaries, builders),
  `finding.rs` (unique codes, distinct suppression bits, redacted
  Display/Debug for every kind, report capacity 8 + dropped), `stats.rs`
  (sorted buckets, overflow, capacity 0, saturation), `detector.rs` (ring
  half-open window, W = 0, LRU tie-break, alert timing).
- Integration tests: `tests/parse.rs` (every subtype fixture, every
  truncation, MMIE, protected, unknown reason, reserved subtypes, FCS);
  `tests/flood.rs` (threshold − 1 / = / +1, window rollover, disassoc mix,
  re-alert, group flood, BSSID vs transmitter key with eviction, reorder
  clamp, clock reset, 32-bit wrap, `u64::MAX`, W cap, protected frames);
  `tests/pmf.rs` (configured / known-network / advertised sources, protected
  unicast, unicast + MMIE, group with/without MMIE, MFPC-only, non-PMF BSS,
  suppression, reason triage); `tests/evil_twin.rs` (clean, rogue BSSID, open
  twin, privacy-without-RSN, channel set, reception-channel fallback, PMF not
  advertised, empty BSSID list, hidden/unknown SSID, suppression, probe
  responses); `tests/beacon_anomaly.rs` (first sighting, normal TSF,
  regression, tolerance boundary ±1, saturation, interleaved spoofing, DS
  mismatch tolerance, interval change, security change, multiple anomalies,
  re-alert); `tests/tables.rs` (LRU eviction and tie-break, baseline loss,
  expiry boundaries, zero-capacity tables, reason statistics, counters,
  `observe_frame` equivalence, Debug redaction).
- `tests/properties.rs` (proptest): arbitrary bytes and mutated/truncated
  fixtures never panic; random observation sequences with forward, backward
  and huge time jumps keep tables within capacity, keep reason buckets sorted,
  and `expire` empties the tables.
- Fuzz: `fuzz/fuzz_targets/observe_frames.rs`.
- Expected values are derived by hand from the fixtures' byte comments and the
  documented rules; no values were produced by running code.

## Static review (independent)

Reviewer: reviewer-28. Date: 2026-12-19. Method: reading only; nothing was
compiled or executed (Validation stays **NOT_RUN**).

Checked:

- Scope: no API in `src/`, `examples/`, `fuzz/` or docs constructs,
  serializes, injects or transmits frames; the only byte-patching helpers
  (`patched`, `with_addr`, `with_tsf`) live in `tests/common/mod.rs`.
- Parser vs IEEE 802.11 (public summaries): Frame Control LE bit layout
  (version 0–1, type 2–3, subtype 4–7, flags 8–15), 24-octet header plus
  4-octet HT Control when +HTC/Order is set, subtype table (7/15 reserved),
  Reason Code LE, Beacon/Probe Response fixed fields (8 + 2 + 2), SSID (0),
  DS Parameter Set (3, 1 octet), RSN (48: version, group, pairwise and AKM
  lists skipped by count, then RSN Capabilities; MFPR 0x0040, MFPC 0x0080),
  MMIE (76). Every byte-commented fixture offset in `src/frame.rs`,
  `src/body.rs`, `tests/common/mod.rs` and the example re-derived by hand.
- Detection logic: half-open window, threshold `>=`, re-alert `>=`, reorder
  clamp `<=` tolerance vs reset, rebase on reset, LRU `(last_seen, address)`
  eviction, expiry `>=`, BSS suppression periods, PMF sources, evil-twin
  rules, TSF tolerance (saturating). All boundary tests in `tests/*.rs`
  recomputed by hand.
- Compile risks: const fn builders (`mut self` field assignment, array index
  writes, no trait calls, no `&mut`) used in `static` allowlists (all fields
  `Sync`); statics referencing statics; `[None; N]` needs `Copy`
  (`BssSlot`, `FloodEntry<W>`, `FindingKind`, `Finding` all `Copy`); disjoint
  field borrows in `on_teardown` / `on_beacon`; `prop_oneof!` with a `move`
  `prop_map` closure (`Fn`, same `Vec<u8>` value type); `impl Iterator + '_`
  returns; MSRV 1.81 APIs (`split_first_chunk` 1.77, `split_at_checked` 1.80,
  `core::error::Error` 1.81, let-else, `abs_diff`).
- No panics in library paths; Debug/Display redaction of addresses and SSIDs.

Fixes made:

- `src/policy.rs`: `Policy::network_for_ssid` matched an over-long
  (> 32 octet, invalid) frame SSID against an identical over-long allowlist
  entry, contradicting the `KnownNetwork::ssid` doc ("Longer values never
  match a frame"). It now rejects SSIDs longer than `SSID_MAX_LEN`; unit test
  added; `docs/design.md` and `CHANGELOG.md` updated.

Open issues (not errors):

- `tests/tables.rs` `assert_eq!(*d.stats(), Default::default())` relies on
  single-impl inference of `PartialEq`; expected to compile, low risk.
- Unprotected-teardown suppression is per flood key: with
  `FloodKey::Transmitter` and randomized transmitters every frame allocates a
  new entry, so WMA-003 is not suppressed and the flood table churns
  (by design; consider documenting in README limitations).
- `proptest 1.12` needs a host toolchain ≥ 1.88 (already noted above).
