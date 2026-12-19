# Design

## Problem

Produce a small, fixed-size, explainable summary of one DER X.509 certificate
on a `no_std` target without a heap, without panicking on hostile input.

## Non-goals

Signature verification, chain building, revocation, trust decisions, PEM, full
ASN.1/BER, decoding of every extension, RFC 5280 §7.1 name normalisation.

## Evidence of gap (links, date checked)

See `../../../specifications/certificate-summary.md` (checked 2026-12-19). In
short: `x509-cert` 0.3.2 (rust-version 1.87) and `der` 0.8.3 (1.85) exceed the
1.81 MSRV floor; `x509-cert` 0.2.5 needs `alloc`; `x509-parser` 0.18.1 pulls
std-oriented dependencies; `rustls-webpki` validates but does not expose a
reporting summary.

## Public API

- `parse_certificate(&[u8]) -> Result<CertificateSummary, Error>`
- `sha256_fingerprint(&[u8]) -> [u8; 32]` (feature `fingerprint`)
- Value types: `CertificateSummary`, `NameSummary`, `Validity`,
  `PublicKeySummary`, `BasicConstraints`, `KeyUsage`, `ExtendedKeyUsage`,
  `SubjectAltNames`, `BoundedBytes<N>`, `CertificateVersion`,
  `SignatureAlgorithm`, `PublicKeyAlgorithm`, `NamedCurve`.
- Capacity constants `MAX_*`.

All structs are `#[non_exhaustive]`; callers read fields, they do not build
summaries.

## Input/output formats

Input: exactly one DER `Certificate`. Output: owned summary; times are Unix
seconds (`i64`, UTC); OIDs are raw content octets; names are raw DER.

## Module layout

- `der.rs` — TLV reader (`Reader`, `Tlv`), length decoding, INTEGER/BOOLEAN/
  BIT STRING helpers. The only code that slices by decoded lengths.
- `oid.rs` — hand-derived OID constants and classification enums.
- `time.rs` — UTCTime/GeneralizedTime → Unix seconds.
- `bounded.rs` — `BoundedBytes<N>` with redacting `Debug`.
- `summary.rs` — public summary types and limits.
- `parse.rs` — RFC 5280 walk and extension decoders.

## Invariants

- Every slice access is `get`/`split_at_checked`/`split_first`; arithmetic on
  lengths is checked; counters saturate.
- No recursion: nested structures are walked with explicit nested readers.
- Each loop iteration consumes ≥ 2 input bytes and is capped by a constant.
- `self_issued` compares the untruncated input slices, never the truncated
  copies.
- Exactly one instance of each decoded extension (RFC 5280 §4.2).

## Resource limits (estimates)

`size_of::<CertificateSummary>()` ≈ 1.9 KiB; parser locals ≈ a few hundred
bytes. Limits: see `MAX_*` constants and README.

## Error model

`Error` is `#[non_exhaustive]`, `Copy`, `Eq`, `Hash`, implements `Display`
(lowercase) and `core::error::Error`. The first structural problem aborts the
parse; there is no partial summary (keeps the contract simple: a summary is
either fully derived from well-formed DER or absent).

## Dependencies and features

`fingerprint` → `sha2` 0.10.9 without default features (no `std`). No other
runtime dependencies. No dependency on other packages in this repository;
`embedded-sec-tls-policy` defines its own input struct, and integration code
maps fields (documented there).

## Threat model

Hostile DER may attempt length overflows, deep nesting, huge counts, odd
encodings, or confusing duplicates. Mitigations listed under Invariants.
Identifier-bearing buffers use redacting `Debug` so logging a summary does not
leak serials, names or host names. A summary is **not** a trust decision; the
README and crate docs say so.

## Open questions

- Add an `x509-cert` bridge feature once the MSRV floor reaches 1.87?
- Should BER leniencies (non-0xFF TRUE, redundant INTEGER sign octet) be
  configurable / reported?
- Decode RSASSA-PSS parameters to report the hash?
- Store iPAddress SAN values (bounded) for IP identity checks?
