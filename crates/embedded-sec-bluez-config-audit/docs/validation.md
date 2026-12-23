# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_main_conf
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with BlueZ

On a test device of your own, without a real network or real paired devices. Start `bluetoothd --nodetach --debug --configfile=FILE`; it logs accepted and refused values. `input.conf` and `network.conf` have to be in the configuration directory.

1. A malformed line, a byte order mark, UTF-16, a setting before the first section: is the whole file ignored?
2. Values with a comment, a blank at the end, other letter case, empty, with an escape, for a word, a boolean and a number.
3. Numbers `010`, `0x10`, `-1` and `99999999999999999999` with a release up to 5.66 and one since 5.67, on 32 and 64 bits.
4. `ClassicBondedOnly` missing: 5.70 and 5.71 from upstream, and the packages of your distribution.
5. `Privacy=network` with 5.62 and 5.63. `AutoEnable` missing with 5.64 and 5.65.
6. A repeated key and a repeated section.
7. Which of `main.conf` and the stored settings of the adapter wins for the timeouts.
8. Pairing with no agent registered, with 5.50 and 5.51, for LE and Classic, and with `PairableTimeout=60`.
9. `PairableTimeout=60` with 5.69, `KeySize=7` with 5.67, `Experimental=0` with 5.63, `Encoding=x` as the first setting.
10. Measure type sizes, stack and flash use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/version.rs`: nearest release.
- `src/text.rs`: line breaks, kinds of lines, malformed files, `Encoding`, misleading characters.
- `src/key.rs`: order of the keys, order of the other names, sections, first releases, names.
- `src/value.rs`: booleans, numbers in both ways, timeouts, key sizes, words, privacy by release, lists of features.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: malformed files, sections, keys without effect, repeated keys, unusual bytes, line ends, capacity 0.
- `tests/main_conf.rs`: every judgement of `main.conf`, with refused spellings and limits.
- `tests/other_files.rs`: `input.conf` before and after 5.71, `network.conf`.
- `tests/versions.rs`: first release of each key, changed defaults, pairing without an agent, numbers that 5.67 to 5.69 refuse, the key of a device set, values that releases read differently, no version, versions out of range.
- `tests/typical.rs`: the typical files of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, a last `ClassicBondedOnly=false` is always reported.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts, nothing judged in a refused file.

Every finding code occurs in the expected results.

## Static review (independent)

Reviewer: reviewer-81. Date: 2026-12-23. By reading only; nothing was compiled or run. Details: `../../../reports/reviewer-81.md`.

Checked: all files of the package for compile errors, panics and text that could leak; expected results in the tests by hand; the judged keys, defaults and ways of reading against BlueZ 5.22 to 5.88; the rules for lines against GLib 2.56.4 to 2.86.0; the licence question by comparison with the source.

Licence review: DONE, as a technical reading, not as legal advice. The lists of names in `src/key.rs` followed the order of the source and are now alphabetical.

Fixed:

- Up to 5.50, BlueZ allows pairing without an agent. This gave no finding and is now High. `AlwaysPairable` has an effect only since 5.51.
- 5.69 refuses every timeout, 5.67 and 5.68 refuse `KeySize` 7 to 15.
- `Experimental` from 5.62 to 5.64: `0` and other values switch the interfaces on.
- `Encryption` in `[CSIS]` is off by default from 5.67 to 5.70. Reported if `SIRK` is set.
- `Encoding` in the first section with another value than UTF-8 makes GLib refuse the file.
- README, specification, `docs/design.md`: the statements about these points, and more limits.

Open:

- Escapes: since 5.67, `DiscoverableTimeout=\s0` means no limit, but is reported as refused.
- `KeySize` above 16 in 5.67 and 5.68 is accepted by BlueZ and reported as refused.
- Rare malformed lines that GLib refuses and the crate accepts, see the README.
- Up to 5.50 the High finding stays although `PairableTimeout` limits the time.
- `AutoEnable` in 5.65 to 5.76 without a usable `main.conf` is off; the crate reports it as on (Info).
- The list of fixed Ubuntu packages could not be checked again.
