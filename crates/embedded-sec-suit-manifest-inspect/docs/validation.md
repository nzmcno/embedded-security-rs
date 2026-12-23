# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo tree -e normal --features sha2
cargo +1.81 check
cargo +1.81 check --features sha2
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_and_assess -- -max_total_time=600
```

Run the tests with and without `sha2`: some expected lists differ.

Also check:

- `size_of::<Envelope>()` and `size_of::<Findings>()` against the README.
- The examples of draft-ietf-suit-manifest-38, read from the draft and not
  added to the repository. All of them should parse.
- An envelope written by another tool, for example `taylor`.
- Every key and algorithm number again when the RFC is published.

## Hardware validation plan

Pure data crate; no peripherals. On an ESP32-S3 board, parse a synthetic
envelope held in flash and record the stack high-water mark and the time of
`parse` and `assess`, with and without `sha2`.

## Authored tests

- 34 unit tests in `cbor`, `digest`, `error`, `finding`, `flow`, `names`,
  `sequence` and `sets`; one of them needs the feature `sha2`.
- `tests/parse.rs` (12): a 258-byte envelope written by hand with byte comments,
  and a builder that must reproduce it; every truncation; structure errors with
  their part; limits at the boundary and one above; severed sections; COSE_Sign.
- `tests/assess.rs` (37): every finding. Most tests compare the complete list, so
  an unexpected finding fails too.
- `tests/redaction.rs` (3): a marker in every string field and in the digests, intact
  and with each byte damaged.
- `tests/never_panics.rs`: one test and 5 properties with arbitrary, mutated,
  truncated and spliced input; the listing and the findings must see the same
  commands, and a missing signature must always be reported.
- `fuzz/fuzz_targets/parse_and_assess.rs`: the same basic invariants.
- One documentation test in `src/lib.rs`.

Expected values are derived by hand from the drafts. The digest in the
hand-written envelope was computed with `shasum -a 256`. Nothing was compared with
another SUIT implementation.

## Static review (independent)

2026-12-23, reviewer-57, reading only. Nothing was compiled or run. Full list: `../../reports/reviewer-57.md`.

Compared with the drafts manifest-38, trust-domains-12, update-management-17 and
firmware-encryption-26, the IANA COSE registry, RFC 9052, 9053, 9864, 9964, 8230 and 8812:
key numbers, command and parameter codes, required parameters, CDDL types, the bytes
a digest covers and the algorithm table agree. The digest of the hand-written
envelope was computed again with `shasum`. No compile error was found.

Fixed, each with a test:

- A signature or MAC that is empty or cannot fit its algorithm gave no finding:
  `SUIT-AUTH-LENGTH`.
- An envelope with only unknown blocks was Medium: `SUIT-AUTH-NO-KNOWN-BLOCK` (High).
- An invoke that nothing checks at boot gave no finding: `SUIT-INVOKE-UNVERIFIED`.
  A check after the invoke cleared a missing fetch check.
- The shared sequence was walked once. A fetch in it was "checked" by a check that
  runs before the next repetition; an image match in it was not counted.
- An unchecked fetch in uninstall was dropped.
- copy-params could copy soft failure or strict order unnoticed; its unknown
  parameters were not reported.
- `SUIT-NO-VALIDATE` was not given for a validate sequence without an integrity check.
- The source of a copy was not compared with the component list. A parameter set for
  no component was not reported if the target was unknown.
- Manifest key 6 accepted any type.
- A digest with extension elements avoids the comparison: now Medium.
- `Debug` of `SuitDigest` and `Authentication` printed bytes of the input.

Open:

- A parameter that is set twice with different values, and a parameter that is set
  only in an update sequence but needed at boot, give no finding. In the README.
- `SUIT-INVOKE-UNVERIFIED` does not look at the component or at bypasses.
- The size estimates in the README were not computed again. `Authenticator`, the flow
  state and `Findings` grew a little, and `parse` holds a second copy of the flow state.
