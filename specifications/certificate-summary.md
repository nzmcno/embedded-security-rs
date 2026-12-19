# Specification: embedded-sec-certificate-summary

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (bounded, allocation-free DER walker for a fixed set of RFC 5280 fields; SHA-256 via RustCrypto `sha2`) |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-07 |
| Date | 2026-12-19 |

## Problem

Embedded assessment tools (for example a device that inspects the certificate a
local service presents, or an offline analyser of exported certificates) need a
small, fixed-size summary of an X.509 v3 certificate: version, serial, signature
algorithm, issuer/subject, validity, public-key algorithm and size, the most
policy-relevant extensions, SAN DNS names, a self-issued indication and a
SHA-256 fingerprint. The extraction must run without a heap, with bounded work,
and never panic on adversarial DER.

## Non-goals

- Signature verification, chain building, path validation, revocation (CRL/OCSP),
  trust anchors. Use `rustls-webpki` or another validator for those.
- Full ASN.1/BER support. Only DER as profiled by RFC 5280 is accepted
  (definite lengths, single-byte tags).
- PEM decoding (callers pass DER bytes).
- Interpreting every extension. Only basicConstraints, keyUsage,
  extendedKeyUsage and subjectAltName are decoded; others are counted.
- Name normalisation / RFC 5280 §7.1 name comparison. Self-issued detection is a
  raw DER byte comparison of issuer and subject.

## Evidence of gap

Checked 2026-12-19 (crates.io API `https://crates.io/api/v1/crates/<name>` and
version metadata; docs.rs pages not needed after MSRV findings). Negative
search results are not proof of absence.

| Crate | Version | URL | What it does | Why not used directly | License |
|---|---|---|---|---|---|
| `x509-cert` (RustCrypto) | 0.3.2 (2026-12-16) | https://crates.io/crates/x509-cert | Full typed X.509 model over `der` | crates.io metadata: `rust_version = 1.87`, edition 2024 — incompatible with this repository's MSRV 1.81 floor. 0.2.5 (MSRV 1.65) models extensions as `Vec<Extension>` and needs `alloc`. The 0.2 → 0.3 accessor change (public fields vs. methods) could not be compiled/verified in this phase. | Apache-2.0 OR MIT |
| `der` (RustCrypto) | 0.8.3 | https://crates.io/crates/der | DER encoder/decoder | `rust_version = 1.85`, edition 2024 (MSRV mismatch); 0.7.10 is MSRV 1.65 but its API could not be verified locally (not in `~/.cargo/registry`). | Apache-2.0 OR MIT |
| `x509-parser` | 0.18.1 | https://crates.io/crates/x509-parser | nom-based full parser | Normal dependencies include `lazy_static`, `thiserror 2`, `time`, `nom 7`, `asn1-rs`, `der-parser`, `oid-registry` → effectively std/alloc; not a no-alloc fit. | MIT OR Apache-2.0 |
| `rustls-webpki` | 0.103.17 | https://crates.io/crates/rustls-webpki | Path validation, no_std-capable | Exposes validation, not a general metadata summary (no SAN list, validity, key size accessors suitable for reporting). | ISC |
| `x509-certificate` | 0.25.0 | https://crates.io/crates/x509-certificate | X.509 utilities | MPL-2.0 (copyleft → would need license review); std. | MPL-2.0 |
| `littlecore-der` | 0.1.0 (created 2026-12-14) | https://crates.io/crates/littlecore-der | Bounded DER reader | `rust_version = 1.99`; 6 downloads; too new to rely on. | MIT OR Apache-2.0 |
| `torajs-x509` | 0.1.1 | https://crates.io/crates/torajs-x509 | no_std path validation | `rust_version = 1.88`; validation-focused. | MIT OR Apache-2.0 |

Decision: **CREATE** a minimal bounded DER walker in-crate for exactly the
fields listed below (DER TLV decoding is small and well specified by ITU-T
X.690 §8.1 and §10; structure from RFC 5280 §4.1). The brief's fallback rule
applies: `x509-cert`'s current API cannot be used at MSRV 1.81 and could not be
verified. A future `x509-cert` bridge feature can be added when the MSRV floor
moves. SHA-256 fingerprints reuse RustCrypto `sha2` 0.10.9 (the 0.11 line has
`rust_version = 1.88`).

## Public API (sketch)

```rust,ignore
pub fn parse_certificate(der: &[u8]) -> Result<CertificateSummary, Error>;
#[cfg(feature = "fingerprint")]
pub fn sha256_fingerprint(der: &[u8]) -> [u8; 32];

pub struct CertificateSummary {
    pub version: CertificateVersion,
    pub serial: BoundedBytes<MAX_SERIAL_LEN>,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature_algorithm_oid: BoundedBytes<MAX_OID_LEN>,
    pub signature_algorithms_match: bool,
    pub issuer: NameSummary,
    pub subject: NameSummary,
    pub validity: Validity,              // unix seconds (i64)
    pub public_key: PublicKeySummary,    // algorithm, OID, curve, key_bits
    pub basic_constraints: Option<BasicConstraints>,
    pub key_usage: Option<KeyUsage>,
    pub extended_key_usage: Option<ExtendedKeyUsage>,
    pub subject_alt_names: Option<SubjectAltNames>,
    pub self_issued: bool,
    pub extension_count: u16,
    pub uninterpreted_critical_extensions: u16,
    pub fingerprint_sha256: Option<[u8; 32]>,
}
```

## Input/output formats

Input: one DER-encoded `Certificate` (RFC 5280 §4.1) and nothing else
(trailing bytes are an error). Output: an owned, fixed-size summary.

## Invariants

- No panics, no `unsafe`, no recursion, no allocation.
- Every loop consumes at least two bytes of input per iteration and is also
  capped by an explicit constant (`MAX_EXTENSIONS`, `MAX_NAME_ATTRIBUTES`,
  `MAX_SAN_ENTRIES`).
- Lengths: definite form only; long form ≤ 4 length octets; minimal encoding
  enforced; length must fit the remaining input.
- Times: UTCTime `YYMMDDHHMMSSZ` (YY ≥ 50 → 19YY, else 20YY, RFC 5280
  §4.1.2.5.1) and GeneralizedTime `YYYYMMDDHHMMSSZ` (§4.1.2.5.2), converted to
  Unix seconds with a civil-from-days algorithm.
- Bounded copies record a `truncated` flag instead of failing.

## Resource limits

`MAX_SERIAL_LEN = 32`, `MAX_OID_LEN = 32`, `MAX_NAME_LEN = 128`,
`MAX_CN_LEN = 64`, `MAX_DNS_NAMES = 8`, `MAX_DNS_NAME_LEN = 128`,
`MAX_EXTENSIONS = 64`, `MAX_NAME_ATTRIBUTES = 64`, `MAX_SAN_ENTRIES = 1024`.
Estimated `size_of::<CertificateSummary>()` ≈ 1.9 KiB (estimate, not measured).
Stack use beyond the summary is a few hundred bytes (no recursion).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`Truncated`, `IndefiniteLength`, `NonMinimalLength`, `LengthTooLarge`,
`UnsupportedTag`, `UnexpectedTag { expected, found }`, `TrailingData`,
`InvalidInteger`, `InvalidBoolean`, `InvalidBitString`, `InvalidTime`,
`InvalidVersion`, `DuplicateExtension`, `LimitExceeded`.

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `fingerprint` | no | adds optional `sha2 = 0.10.9` (`default-features = false`) and fills `fingerprint_sha256` |
| `alloc` / `std` | no | reserved; no allocating API today |

## Licensing rationale

Independently authored from RFC 5280 and ITU-T X.690 (paraphrased, clause
numbers cited). `sha2` is MIT OR Apache-2.0.

## Threat model

Input is attacker-controlled DER. Risks: out-of-bounds reads, integer overflow
in lengths, excessive iteration, panics, misleading summaries (e.g. truncated
names compared for equality). Mitigations: checked slicing, explicit caps,
self-issued comparison over the full (untruncated) input slices, redacting
`Debug` for identifier buffers (serial, names, DNS names).

## Synthetic examples

Tests build certificates with a test-only DER writer (`tests/common/mod.rs`):
synthetic names (`CN=example.test`), synthetic serials, dummy signature bytes.
No real certificates are included.

## Acceptance cases

1. Minimal v3 certificate with RSA key, SAN, basicConstraints → all fields.
2. EC P-256 key → curve and 256 bits.
3. v1 certificate (no `[0]` version) → `CertificateVersion::V1`.
4. Truncated at every prefix length → `Err`, no panic.
5. Indefinite length, non-minimal length, high-tag-number → specific errors.
6. Duplicate SAN extension → `DuplicateExtension`.
7. Trailing data → `TrailingData`.
8. UTCTime 1950/2049 boundary and GeneralizedTime → correct Unix seconds.
9. More than `MAX_DNS_NAMES` DNS names → counted, stored list truncated.
10. Property test: arbitrary bytes never panic.

## Validation status

NOT_RUN.
