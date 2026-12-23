# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo fmt --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_offer
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_stream -- -max_total_time=300
```

`proptest` 1.12.0 declares `rust-version = 1.88`, so running the tests needs a newer toolchain than the library's
floor of 1.81, or an older `proptest` in the lock file.

## Comparison with real implementations

Not done. With authorization, record the first packets of a local test client and server (for example OpenSSH and
Dropbear in a container) and compare `negotiate` with what `ssh -vv` prints. Do not commit captures.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the flash size of the tables, `size_of::<KexInit>()`, and
the time of `assess_offer` and `negotiate` for a typical offer and for lists of 256 names.

## Authored tests

- `src/`: error texts; escaping; protocol versions and line splitting; name-list rules and limits (64/65 bytes,
  256/257 names); table consistency (valid unique names, modes agree with names); finding texts and severities.
- `tests/parsing.rs`: identification fields, preceding lines, SSH-1 versions, limits (255/256, 8192/8193);
  packet and padding rules; a KEXINIT packet spelled out byte by byte; truncation at every byte; field order;
  name rules in each of the ten lists; lists of maximum size.
- `tests/classification.rs`: ratings against RFC 9142 table 12, RFC 8332, RFC 8758 and the strict KEX draft;
  unknown names; markers.
- `tests/assessment.rs`: every finding, starting from an offer without findings; policy options; repeated names;
  differing directions.
- `tests/negotiation.rs`: client preference, same first guess, host key dependency, `ecmqv-sha2`, `gss-*` with
  `null`, implicit MAC, RFC 5647 mismatch, markers, strict KEX pairs, unknown names.
- `tests/properties.rs`: no panics on arbitrary and altered input; round trip; no host key name passed over;
  choices come from both lists; bounded printable output.
- `fuzz/fuzz_targets/parse_stream.rs`: all parsers, assessment and negotiation.

All fixtures are synthetic.

## Static review (independent)

- Reviewer: reviewer-44. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains
  **NOT_RUN**.
- Checked: every file of the crate and the specification. Every table name was looked up in the IANA registry, the
  cited documents, or the sources of OpenSSH, Dropbear, libssh2 or Go `x/crypto/ssh`. Ratings were compared with
  RFC 9142 table 12 and the cited sections and release notes; negotiation with RFC 4253 section 7, the strict KEX
  draft, OpenSSH `kex.c` and `match.c`, and Dropbear.
- Definite compile errors found: none. No panic path found.
- By hand: framing limits, the KEXINIT packet spelled out in `tests/parsing.rs`, the list of maximum size, the
  largest number of findings, and the expected results in `tests/negotiation.rs`.
- Fixed (behaviour):
  - `gss-*` names with `@` were rated like the registered family. They are now unknown, as the IANA note demands.
  - `ssh-rsa-cert-v00@openssh.com` and `ssh-dss-cert-v00@openssh.com` were unknown (Low). OpenSSH offered them by
    default up to 6.9. They are now weak with a SHA-1 signature.
- Fixed (documentation):
  - UMAC-128 cited OpenSSH `PROTOCOL` section 1.1, which describes UMAC-64 only. Now the 6.2 release notes.
  - Differences from OpenSSH and Dropbear that were not stated: limits of 40 and 50 names, strict KEX markers, and
    the two wordings of a wrong guess in RFC 4253.
  - `is_terrapin_exposed` is false for CBC with an unknown MAC, and `relies_on_unknown_names` does not show it.
- Tests added: names with `@`, the two certificate names, the documented limit of `is_terrapin_exposed`.
- Open: see `../../../reports/reviewer-44.md`.

## Change after the review (coordinator, 2026-12-23)

`Negotiation::is_terrapin_exposed` returned `false` if a choice failed or a name was unknown. The review documented
that. It now returns `Option<bool>`, with `None` for these cases, so that "not known" does not read like "protected".
Strict KEX on both sides still gives `Some(false)`. Tests in `tests/negotiation.rs` were changed and extended. Not
compiled, not run.

Reviewed by reviewer-46 on 2026-12-23, by reading only: no code error found. The description of `None` was corrected (a
missing MAC matters only next to CBC), and a test for a missing MAC was added. Not compiled, not run.
