# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo fmt --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_session
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run observe -- -max_total_time=300
```

`proptest` 1.12.0 declares `rust-version = 1.88`, so running the tests needs a newer toolchain than the library's
floor of 1.81, or an older `proptest` in the lock file.

By hand, the example should print `EAP-METHOD-BELOW-POLICY` (High, MD5-Challenge), `EAP-DOWNGRADE` (High) and
`EAP-IDENTITY-EXPOSED` (Low), in this order.

## Comparison with real implementations

Not done. With authorization, connect a test client to a test server of your own (for example hostapd with its internal EAP
server and wpa_supplicant on a wired test link), for each method in the table, with TLS 1.2 and 1.3 and small fragments.
Compare the result with the logs of both. Do not commit captures.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the flash size, `size_of::<Exchange>()`, and the time of
`observe_eapol` for a full-size frame.

## Authored tests

- `src/`: error texts; reader bounds; method names, ratings, sets and their overflow; identity classes; TLS versions of
  both sides, GREASE, contradictions, truncation at every byte, extension behind the first record.
- `tests/parsing.rs`: headers, padding, truncation, unknown codes, expanded types, both Nak formats (with the example of RFC
  3748), TLS framing, start packets, TEAP outer data, SIM and EAP-pwd identities, malformed content of each.
- `tests/exchange.rs`: a PEAP session, downgrade in both spellings, retransmissions, Success with, without and before a
  method, gaps in the input, late copies, two sessions, fragments, LEAP, every anomaly, storage limits.
- `tests/assessment.rs`: ratings, stages, allowed list, TLS versions, identities, texts.
- `tests/redaction.rs`: results stay equal when only secret bytes change, also for cut packets and wrong EAP lengths.
- `tests/properties.rs`: no panics, no unreported method, repetition, padding.
- `fuzz/fuzz_targets/observe.rs`: parsers, observer and assessment.

All fixtures are synthetic.

## Static review (independent)

Reviewer: reviewer-51. Date: 2026-12-23. By reading and calculation only; nothing was compiled or run.

Checked: every file of the package and the specification; types, borrows, trait bounds and MSRV 1.81; method numbers against
the IANA registry of 2026-12-03; framing against RFC 3748, 4851, 5216, 5281, 5931, 9846 and 9930; SIM and AKA attributes;
the cited source of every rating except CVE-2019-9495; the state machine with sequences worked through by hand.

Fixed, with tests unless noted:

- A capture that begins within a TLS session, or lacks the ServerHello, gave `EAP-SUCCESS-EARLY` (Medium).
- A Success after a method Response whose Request was missing, or one round after the last packet, gave
  `EAP-SUCCESS-WITHOUT-METHOD` (High).
- Late copies of a Response gave `EAP-PROTOCOL` and `EAP-TLS-UNKNOWN`.
- A second TLS handshake separated only by a start packet was not read.
- An Identity Request with the identifier of an earlier, cut-off session gave `EAP-PROTOCOL`.
- A `supported_versions` list of nothing but GREASE left the version unknown without a finding.
- A fragment acknowledgement of EAP-pwd counted as malformed.
- Texts only: source of the MSCHAPv2 rating, extent of the leak with misaligned input, meaning of a Success without a
  method, findings of a good session.

Open:

- Everything missing between EAPOL-Start and Success still leads to a wrong High finding.
- A server that does not count its identifiers up by one gets the Low instead of the High or Medium Success finding.
- A later fragment of an EAP-pwd identity is read as if it were the first one.
- `EAP-CLIENT-CERT-READABLE` can come from the TLS version of another method in the same `Exchange`.
- MKA, announcements and ASF alerts are skipped without a finding.
- `EAP-SUCCESS-*` was compared with hostapd and wpa_supplicant only, not with a recorded session.
