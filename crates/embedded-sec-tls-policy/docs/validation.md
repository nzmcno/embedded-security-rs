# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check
```

Also: re-download the three IANA CSVs and diff against `src/cipher.rs`, `src/group.rs`, `src/sigscheme.rs`; measure `size_of::<Finding>()` (estimate ≈ 32 bytes).

## Hardware validation plan

Pure data crate. On ESP32-S3: run `evaluate_session`/`evaluate_certificate` on synthetic inputs with `Findings<16>` on the stack; record stack use and timing.

## Authored tests

- Unit: protocol wire round trip/rank; cipher table sorted + name/component consistency + known/unknown codes; group and signature-scheme tables; hostname matching (case, trailing dot, wildcard rules, non-ASCII, 253/254 lengths) and reference validation (labels 63/64, total 254, IP literals); findings capacity 0/1, severities, Display; evaluate internals (TLS 1.3 mismatch, FFDHE minimum, weak vs. discouraged group).
- `tests/session.rs`: clean TLS 1.3 and 1.2 sessions; SSL3/TLS1.0/1.1/DTLS1.0; policy minimum; unknown protocol; RC4, EXPORT, NULL, anon, DES, 3DES; CBC-SHA1 and FS advisories on/off; IANA not-recommended opt-in; mismatch both directions; unknown/SCSV suites; weak/unknown groups and schemes; hybrid PQ group; ALPN 0/255/256 and SNI; capacity exhaustion.
- `tests/certificate.rs`: clean leaf; hostname mismatch variants; invalid/IP reference; inconclusive when names truncated; CN fallback rules; validity bounds ± skew; i64 extremes; inverted validity; 398/399-day leaf vs. intermediate; RSA 1024/2047, EC 224, Ed25519, unknown key; SHA-1/MD5 signatures and self-issued root exemption; CA-as-leaf; self-issued leaf; SAN present without DNS names.
- `tests/never_panics.rs`: proptest over all session inputs, certificate inputs with arbitrary times/skew/strings, hostname functions (plus symmetry property).
