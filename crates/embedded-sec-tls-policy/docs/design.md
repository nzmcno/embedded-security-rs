# Design

## Problem

Turn observed TLS parameters and certificate metadata into explainable,
typed findings under an explicit policy, on `no_std` targets without heap.

## Non-goals

Handshakes, probing/scanning, certificate parsing, signature/chain
validation, revocation, IDNA, IP identity matching.

## Evidence of gap (links, date checked)

See `../../../specifications/tls-policy.md` (2026-12-19): `check-tls-suites`
(std CLI), `testls-data` (data only, rust-version 1.97), `rustls-webpki`
(validation, not findings). SSLyze (AGPL, Python) is the reference tool
family; not used or ported.

## Public API

- `evaluate_session(&NegotiatedParams, &TlsPolicy, &mut Findings<N>)`
- `evaluate_certificate(&CertificateFacts, &CertificateContext, &TlsPolicy, &mut Findings<N>)`
- `evaluate_cipher_suite(&CipherSuiteInfo, ProtocolVersion, &TlsPolicy, &mut Findings<N>)`
- `classify_cipher_suite`, `classify_named_group`, `classify_signature_scheme`
- `hostname_matches`, `validate_reference_hostname`
- Types: `TlsPolicy`, `NegotiatedParams`, `CertificateFacts`,
  `CertificateContext`, `ChainPosition`, `PublicKeyInfo`,
  `SignatureAlgorithm`, `ProtocolVersion`, `Finding`, `FindingKind`,
  `Severity`, `Findings<N>`, info structs and enums.

## Input/output formats

IANA `u16` code points, Unix-second `i64` times, borrowed `&str` names.
Findings carry code points, sizes and times only (no names), so they can be
exported without leaking hostnames.

## Invariants

- Evaluation is total: no `Result`, no panics; unknown values → Info findings.
- No recursion; loops bounded by caller slices and `MAX_DNS_NAMES_CHECKED`.
- Saturating `i64` time arithmetic; validity length computed in `i128`.
- Hostname matching rules documented in `src/hostname.rs`; conservative
  (refuses partial wildcards, wildcard over < 2 labels, non-ASCII).
- Double reporting avoided where one finding subsumes another (deprecated vs.
  below-minimum protocol; weak vs. discouraged group).

## Resource limits (estimates)

`Findings<N>` ≈ 32·N bytes. Static tables ≈ 6 KiB flash.

## Error model

Only `validate_reference_hostname` returns `Result<_, Error>`; `Error` is
`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`. Capacity
exhaustion is reported via `Findings::dropped()`.

## Dependencies and features

None. Independent of `embedded-sec-certificate-summary` by design; the
field mapping lives in `src/facts.rs` docs. Integration code (outside this
crate) converts one into the other.

## Threat model

Hostile peers control code points and certificate names. Risks: panics on
unexpected values, unbounded work, over-permissive wildcard matching (false
"match"), findings that leak names. Mitigations above. Findings are
observations of configuration, not exploitation guidance.

## Open questions

- Should severities be policy-overridable per kind?
- Add IP-ID matching once certificate-summary exposes bounded iPAddress SANs?
- Track the CA/B Forum validity schedule as a dated policy preset?
