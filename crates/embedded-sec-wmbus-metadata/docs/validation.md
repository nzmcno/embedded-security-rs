# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example check_meter
cd fuzz && cargo +nightly fuzz run analyze -- -max_total_time=600
```

## Comparison with published telegrams

The OMS Group publishes example telegrams with their decoding in Annex N of OMS Vol. 2
(https://oms-group.org/en/specification/). They carry a copyright notice and no permission to redistribute,
so they are not in this repository. A person can compare by hand:

1. Type the bytes of an example into a local file that is not committed.
2. Run `analyze` with `Framing::FormatA`.
3. Compare security mode, number of encrypted bytes, message counter and length of the code with the text.

This has not been done. Only two values were compared by hand: the total length of one frame (55 bytes for
L = 46) and one manufacturer code.

## Hardware validation plan

- One's own meter, or a meter whose operator agreed, with an 868 MHz receiver.
- Compare with the data sheet of the meter: security profile, one-way or two-way.
- Let the tracker run for a day. Count false `NumberStandsStill`, `AccessNumberReused` and
  `PlaintextMarkerVisible` findings.
- Measure `size_of::<Report>()`, `size_of::<Tracker<16>>()` and the stack on `xtensa-esp32s3-none-elf`.

## Authored tests

| Place | Tests | Content |
|---|---|---|
| `src/` | 36 | CRC values, formats A and B at block borders, every byte damaged, cursor, addresses, C and CI fields, modes, status bits, session number, authentication layer, finding list, fingerprint, tokens |
| `tests/frames.rs` | 33 | all judged and not judged modes, partial encryption, contradictions, fragments, adapter, status, directions, framings, cut frames, redaction |
| `tests/over_time.rs` | 14 | weaker protection, changed mode, known and unknown meters, full tracker, counters, repeater copies, standing numbers, ignored frames |
| `tests/pseudonymize.rs` | 1 | tokens, directly and through an adapter |
| `tests/never_panics.rs` | 4 properties | any bytes, any upper layers, one flipped bit, bounded tracker |
| crate documentation | 1 | example |
| `fuzz/` | 1 target | all framings and the tracker |

Expected values come from the cited layouts or are derived in comments. The CRCs of test frames are made
with this crate's own `crc16`, which has one published and three hand-derived values as an anchor. The test
helper that adds CRCs repeats the block rules of the parser, so an error in the understanding of format B
would not be noticed.

Tests that read frames without CRCs assume that the last two bytes are not a valid CRC of format B by
chance (1 in 65536 per frame). This was not calculated for the fixed frames.
