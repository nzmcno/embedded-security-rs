# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_and_lookup -- -max_total_time=600
```

Also check:

- `size_of::<Crl>()` and `size_of::<Findings>()` against the README estimates.
- Output for a locally generated test CRL against `openssl crl -inform DER -text`,
  including one delta and one indirect CRL.

## Hardware validation plan

Pure data crate; no peripherals. On an ESP32-S3 board, parse a synthetic CRL
held in flash and record the stack high-water mark and the time per entry for
`parse_crl`, `lookup` and `assess` with sorted and unsorted entries.

## Authored tests

- Unit tests in `der`, `error`, `integer`, `oid`, `time`, `name`, `extension`,
  `crl`, `lookup` and `finding`.
- `tests/parse.rs`: a 184-octet CRL written by hand with byte comments, and a
  builder that must reproduce it; versions; the 2049/2050 boundary; truncation
  at every offset of the CRL, the TBS content, an entry, an extension and four
  extension values; trailing data; long-form, non-minimal, indefinite and
  oversized lengths; non-minimal and empty integers; duplicates; limits.
- `tests/lookup.rs`: every caveat; canonical serials; forgotten sign octets in
  both directions; indirect CRL attribution
  and inheritance; names in another string type; entry selection.
- `tests/assess.rs`: every finding present, and all absent for a clean CRL;
  time boundaries with and without skew; duplicate check budget.
- `tests/never_panics.rs`: arbitrary, mutated, truncated and spliced input;
  listed serials are always found.
- `fuzz/fuzz_targets/parse_and_lookup.rs`: no panic, and an unverified CRL never
  yields `NotListed`.

Expected values are derived by hand from RFC 5280 and X.690 in comments. They
have not been cross-checked against another implementation.

## Static review (independent)

- Reviewer: reviewer-37. Date: 2026-12-23. Static reading only; nothing was
  compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/` and `fuzz/`, the package
  documents and the specification; RFC 5280 §4.1.2.2 (note), §5 to §5.3.3 and
  §6.3.3, and RFC 10007, from the RFC Editor text.
- Definite compile errors found: none.
- Recomputed by hand: all lengths and offsets of the 184-octet CRL, the legal
  truncation points, the lengths in the entry, extension, IDP, AKI and name
  fixtures, and the 1950, 2026 and 2050 time constants. No difference found.
- RFC 10007 exists (June 2026, updates RFC 5280) and its §4 changes step (f) of
  §6.3.3 as the documentation says.
- Fixed:
  - A serial that lost its leading `00` in only the certificate or only the CRL
    gave `NotListed`. It now gives `Inconclusive` with `SerialSignMismatch`.
  - `lookup` compared long inherited issuer names again for every entry with
    the queried serial, which was not linear. Attribution is now evaluated once
    per certificateIssuer extension.
  - The duplicate check did not charge its budget for redundant serial octets
    or for issuers without a directoryName. It now charges for the size of each
    decoded entry and for all names.
  - A v1 CRL was blamed for lacking extensions it cannot carry. It now gets
    `CRL-VERSION-1` (Low) instead.
- Open:
  - A minus sign that a caller drops from a tool's output cannot be detected.
  - Not reported: empty revokedCertificates, empty IDP, freshestCRL in a delta
    CRL, CRL Number above 20 octets, SHA-1 inside RSASSA-PSS (README,
    limitations).
  - No cross-check against another CRL parser.

## Change after the review (coordinator, 2026-12-23)

`assess` gave no finding for an RSASSA-PSS or unknown signature algorithm, so a
CRL signed with SHA-1 inside RSASSA-PSS looked clean. It now gives
`CRL-SIGNATURE-HASH-UNKNOWN` (Info). One test was added in `tests/assess.rs`.
Not compiled, not run.

Reviewed by reviewer-46 on 2026-12-23, by reading only: condition, severity,
test and the citation of RFC 4055 §3.1 are right. No change needed. If the two
algorithm fields differ, only the outer one is judged, as for weak hashes;
`CRL-SIGALG-MISMATCH` (High) is reported then.
