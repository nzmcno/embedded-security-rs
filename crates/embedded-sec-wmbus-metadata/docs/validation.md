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

This has not been run. A reviewer traced nine of the telegrams through the code by reading; see the last
section.

## Hardware validation plan

- One's own meter, or a meter whose operator agreed, with an 868 MHz receiver.
- Compare with the data sheet of the meter: security profile, one-way or two-way.
- Let the tracker run for a day. Count false `NumberStandsStill`, `AccessNumberReused` and
  `PlaintextMarkerVisible` findings.
- Measure `size_of::<Report>()`, `size_of::<Tracker<16>>()` and the stack on `xtensa-esp32s3-none-elf`.

## Authored tests

| Place | Tests | Content |
|---|---|---|
| `src/` | 37 | CRC values, formats A and B at block borders, one format B frame written out, every byte damaged, cursor, addresses, C and CI fields, modes, status bits, session number, authentication layer, finding list, fingerprint, tokens |
| `tests/frames.rs` | 34 | all judged and not judged modes, partial encryption, contradictions, fragments, adapter, status, directions, framings, cut frames, redaction |
| `tests/over_time.rs` | 15 | weaker protection, changed mode, known and unknown meters, full tracker, counters, two keys, repeater copies, standing numbers, ignored frames |
| `tests/pseudonymize.rs` | 1 | tokens, directly and through an adapter |
| `tests/never_panics.rs` | 4 properties | any bytes, any upper layers, one flipped bit, bounded tracker |
| crate documentation | 1 | example |
| `fuzz/` | 1 target | all framings and the tracker |

Expected values come from the cited layouts or are derived in comments. The CRCs of test frames are made
with this crate's own `crc16`, which has one published and three hand-derived values as an anchor. The test
helper that adds CRCs repeats the block rules of the parser. One short format B frame is written out with a CRC
calculated by hand. The second CRC of format B is tested only with the helper; its position was compared with
ST AN4772.

Tests that read frames without CRCs assume that the last two bytes are not a valid CRC of format B by
chance (1 in 65536 per frame). This was not calculated for the fixed frames.

## Static review (independent)

Reviewer: reviewer-56. Date: 2026-12-23. By reading only; nothing was compiled or executed. Validation remains
**NOT_RUN**.

Checked: every file of the package and the specification, with and without `pseudonymize`; types, borrows,
matches, MSRV 1.81, panics on input, test expectations; the CI table, C fields and configuration fields against
OMS Vol. 2 issue 5.0.1 and Annex F; formats A and B against ST AN4772; the CRC parameters against the CRC
catalogue.

Telegrams of OMS Vol. 2 Annex N release E, traced by hand (no bytes copied):

| Example | Expected from the headers | Result by reading the code |
|---|---|---|
| N.2.1 profile A | mode 5, 2 blocks, 32 bytes of data | `EncryptedOnly`, `NoMessageAuthentication` |
| N.2.3 profile B | mode 7, 2 blocks, counter, 8-byte code | `EncryptedWithAuthentication`, no finding |
| N.2.6 profile D | mode 10, 17 bytes, counter, 8-byte tag | `EncryptedWithAuthentication`, no finding |
| N.3.3 first fragment, profile B | mode 7, code announced | `EncryptedAuthenticationNotVisible` |
| N.3.5 last fragment, profile B | code of 8 bytes, no mode | `Unknown(Fragment)`, `CodePresent` |
| N.5.5 last fragment, profile D | tag at the end, no code in the layer | was `Absent`, now `NotVisible` |
| N.6.3 heat cost allocator | mode 5, 16 bytes encrypted, 7 clear, adapter, low power | `Partial` and the matching findings |
| N.7 installation | mode 5, 4 blocks, 64 bytes | `EncryptedOnly`, `NoMessageAuthentication` |
| N.13 electricity | mode 7, 11 blocks, 176 bytes | `EncryptedWithAuthentication`, no finding |

The first CRC of N.2.1 was calculated by hand with the parameters of `crc16`, and it matches the telegram,
including the byte order. The total lengths of N.2.1 and N.2.6 match format A.

Fixed:

- A last fragment without a code reported `Authentication::Absent`, although mode 10 has its tag there.
- Mode 13 was called authenticated if one byte was 23. Now protocol type, version and record lengths must fit.
- Modes 5 and 7 with a length that is not a whole number of blocks were called encrypted. Now
  `Unknown(Contradiction)`.
- Message counters of different keys were compared with each other, which gave false findings.
- Texts: when service data may be clear, own meters only, what an ordinary home gives, tokens as personal data,
  transitive licences, size of a tracker entry.

Open:

- Clear selections and time settings give only an Info finding, although OMS wants them encrypted.
- Modes 2 and 3: the encrypted part is unknown, but the level "obsolete" ranks above "partial".
- With a third key, the tracker loses the counter of the first one without a finding.
- Frames of a wired meter without a long header count for its adapter.
- CI 69 to 6B, 73, 78, 79, 7B, 8D, 8F and A0 to B7 are still second-hand. A wrong direction would make the
  tracker ignore the frame with `DirectionConflict`; a wrong header kind would read data as a security mode.
- Mode 13 examples of Annex F were not traced. Formats without CRC depend on the length byte of the receiver.
