# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo fmt --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo run --example watch_links
cargo +1.81 check --no-default-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run observe_frames -- -max_total_time=600
```

## To confirm

- `split_at_checked` (stable since 1.80), `split_first_chunk` (1.77), `core::error::Error` (1.81) and the `const fn`
  matches at Rust 1.81.
- `impl Iterator<Item = &'a ExpectedLink>` in `baseline.rs` captures only `'a` under edition 2021.
- Size estimates with `size_of`.

## Hardware plan

Only with devices and networks of the operator:

1. Two ESP32 devices with ESP-NOW, first without, then with a key on both sides; a third device with a receive-only
   sniffer callback on the same channel.
2. Compare Address 3, key ID, version octet and "more data" bit with the assumptions in the specification, for
   ESP-IDF v5.x and v6.x, both protocol versions, and an ESP8266 if available.
3. Restart and deep sleep: do packet number and sequence number start again?
4. Switch the receiver off and compare the number of retries with the limit of ENO-012.
5. Measure memory and time per frame.

## Authored tests

- Unit tests in `src/`: address classes and shortened output, error texts, issue bits and names, baseline lookups and
  duplicate entries, version set, CCMP header layout, finding text and severity, output buffer, counting window,
  suppression, link state.
- `tests/parse.rs`: one frame written out octet by octet, every truncation, FCS, other frame types, each deviation, HT
  control, Address 3, other vendors and categories, length limits, version 2.0 with several elements, bound of the
  element walk, guesses for protected frames, output without body and full address.
- `tests/tracker.rs`: every finding, thresholds and window ends with one step below, retry against repeat, history
  length, packet numbers, restart, sleep and wrap-around, baseline combinations, full table with and without baseline,
  capacity 0, suppression, clock running backwards.
- `tests/properties.rs`: three proptest properties (parser, tracker bounds, body has no influence).
- `fuzz/fuzz_targets/observe_frames.rs`: parser and tracker with sequences of frames.

Counted in the source after the review: 19 unit tests, 19 in `tests/parse.rs`, 36 in `tests/tracker.rs`, 3 proptest
properties, together 77. None was executed.

## Static review (independent)

Reviewer: reviewer-53. Date: 2026-12-23. By reading and calculation only; nothing was compiled or run.

Checked: all source files, tests, example, fuzz target, manifests and texts; header, CCMP and element offsets; expected
values of the tests from the frame builders; size estimates; findings in an ordinary home network. Sources: ESP-IDF v6.1.1
documentation, `esp_now.h` and `ccmp.c`; ESP-FAQ; Nozomi paper, figures 10 and 12.

Compile errors found: none.

Fixed:

- A finding that did not fit into `Findings` counted as given and was held back for the rest of the period.
- With a baseline, a group address as sender gave no ENO-005 and could give ENO-007.
- The text of ENO-007 said that both devices are listed, also for a broadcast receiver.
- The text of ENO-003 did not say when the earlier frames matched less well (`Possible`).
- README: harmless causes of ENO-003, ENO-008, ENO-009 and ENO-011; `LinkState::Protected` proves no key; ENO-003 can be
  lost if the table is filled.
- Three integration tests added, four unit tests extended.

Open:

- Value 2 for version 2.0, meaning of "more data", protected frames of an ESP8266, protected version 2.0 frames: no
  public primary source found.
- Key ID 3 and the restart of the packet number rest on one capture.
- The key ID is not part of the comparison of packet numbers.
- ENO-013 and ENO-016 share one period for the whole tracker, so ENO-016 of a second device can be held back.
- After a clock that runs backwards, old links keep their later time and stay in the table longer than new ones.
- The thresholds were never measured.
