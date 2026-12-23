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

## Static review (independent)

Reviewer: reviewer-17. Date: 2026-12-19. Method: reading only; nothing was compiled or executed (Validation stays NOT_RUN).

Checked:
- Every file in `src/`, `tests/`, `examples/`, plus `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md` (no `fuzz/`: no byte parser).
- IANA tables re-checked on 2026-12-19 against the live registry CSVs (tls-parameters-4, -8, tls-signaturescheme): cipher suite code points and Recommended values spot-checked for 0x0000 (N), 0x0001/0x0005/0x000A/0x002F/0x009C/0x009E/0xC09C/0xCCAA (D), 0x008C/0x00A8/0x00FF/0x1305/0x5600/0xC008/0xC009/0xC013/0xC023/0xC0AC/0xC0AE (N), 0x1301/0x1304/0xC02B/0xC02F/0xCCA8 (Y); all match. Supported Groups 1–33, 256–260, 512–514, 4587–4589, 65281–65282 (names and Y/N/D) all match. SignatureScheme rows and the "Reserved for backward compatibility" pairs match.
- Tables are strictly sorted (required for `binary_search_by_key`), unknown codes return `Unknown`/`"UNKNOWN"`.
- Hostname rules (RFC 6125 §6.4.3 tightened per RFC 9525 §6.3): wildcard only as complete left-most label, ≥ 2 further labels, never spans dots, partial/non-left-most wildcards match nothing, ASCII-only, ≤ 253 octets; reference validation (labels 1..=63, LDH, IP literal detection).
- Exhaustive `match` in `FindingKind::severity`/`description` (41 variants), const-fn bodies, `[None; N]` repeat (Copy), MSRV APIs (`is_some_and`, let-else, `core::error::Error`).
- Expected values in `tests/session.rs` and `tests/certificate.rs` traced through `evaluate_session`/`evaluate_certificate` (for example capacity test: SSL3 + 0x0003 → 5 findings, 1 stored, 4 dropped; 398-day boundary; i64 extremes via `saturating_*` and `i128`).

Fixes made: none (no definite error found).

Open issues (non-blocking):
- The IANA "Recommended" column is a moving target; re-diff before release (already listed above).

Compile confidence (estimate, not a compilation result): high.

## Change after the review (coordinator, 2026-12-23)

`evaluate_certificate` gave no finding for a certificate signed with RSASSA-PSS, although the hash may be SHA-1. It now gives `SignatureHashNotEvaluated` (Info), except for a self-issued root. `tests/certificate.rs` (`weak_signature_hash`) covers it. Not compiled, not run.

Reviewed by reviewer-46 on 2026-12-23, by reading only: condition, severity and the citation of RFC 4055 §3.1 are right. The exemption of a self-issued root was tested for SHA-1 only; an assertion for RSASSA-PSS was added. Not compiled, not run.
