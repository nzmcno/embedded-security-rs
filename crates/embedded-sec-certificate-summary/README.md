# embedded-sec-certificate-summary

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free extraction of X.509 certificate metadata for
authorized, defensive inspection on embedded targets and offline tools. One
call turns a DER certificate into a fixed-size `CertificateSummary` (version,
serial, signature algorithm, issuer/subject with commonName, validity as Unix
seconds, public-key algorithm and size, basicConstraints, keyUsage,
extendedKeyUsage, SAN counts and DNS names, self-issued flag, optional SHA-256
fingerprint) that policy code such as `embedded-sec-tls-policy` can evaluate.
It does **not** verify signatures or build chains.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (library; dev-dependency `proptest` 1.12 needs newer) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `fingerprint` | no | Adds optional `sha2` 0.10.9 (`default-features = false`); fills `fingerprint_sha256` and exposes `sha256_fingerprint` |
| `alloc` | no | Reserved; no allocating API today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust,ignore
use embedded_sec_certificate_summary::{parse_certificate, PublicKeyAlgorithm};

let summary = parse_certificate(der)?;            // der: &[u8], one certificate
if summary.public_key.algorithm == PublicKeyAlgorithm::Rsa
    && summary.public_key.key_bits.unwrap_or(0) < 2048
{
    // report a short key
}
if let Some(san) = &summary.subject_alt_names {
    for dns in san.dns_names() {
        let _ = dns.as_str();                     // Option<&str>
    }
}
```

`examples/summarize.rs` prints a summary of a DER file on a host.

## Resource use (estimates, not measurements)

- `CertificateSummary`: ≈ 1.9 KiB (8 × 128-byte DNS names, 2 × 128-byte raw
  names, 2 × 64-byte CNs, serial/OIDs). Returned by value; place it in a
  `static` or caller-owned slot on small stacks.
- Parser stack: a few hundred bytes beyond the summary; no recursion, no heap.
- Work: linear in input length; additionally capped by `MAX_EXTENSIONS` (64),
  `MAX_NAME_ATTRIBUTES` (64), `MAX_SAN_ENTRIES` (1024), `MAX_EKU_ENTRIES` (64).

## Limitations and unsupported cases

- No signature verification, path validation, revocation, CT or trust anchors.
- DER only: indefinite lengths, non-minimal lengths and high tag numbers are
  rejected. Some BER leniency: BOOLEAN TRUE accepted as any non-zero octet;
  INTEGERs with a redundant leading zero are accepted.
- Only basicConstraints, keyUsage, extendedKeyUsage and subjectAltName are
  decoded. Other critical extensions are counted in
  `uninterpreted_critical_extensions`.
- `self_issued` is a raw DER comparison of issuer and subject, not RFC 5280
  §7.1 name matching and not proof of a self-signature.
- commonName: the last CN attribute, copied for UTF8/Printable/Teletex/IA5/
  Visible strings only (BMPString/UniversalString are not converted).
- RSASSA-PSS hash parameters are not decoded (`SignatureAlgorithm::RsaPss`).
- Times use the RFC 5280 profile only (`Z`, seconds present, no fractions).
- Stored strings are truncated to fixed capacities; truncation is flagged.
- PEM input is not accepted.

## Reused crates vs. new code

- Reused: RustCrypto `sha2` 0.10.9 for SHA-256 (feature `fingerprint`).
- New: the bounded DER walker and summary types. `x509-cert` 0.3.x / `der`
  0.8.x were evaluated but declare `rust-version` 1.87 / 1.85 (edition 2024),
  above this repository's 1.81 floor; `x509-cert` 0.2 needs `alloc`. See
  `../../specifications/certificate-summary.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
