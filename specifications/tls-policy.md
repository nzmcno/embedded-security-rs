# Specification: embedded-sec-tls-policy

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (policy/analysis layer; no TLS implementation, no crypto) |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-07 |
| Date | 2026-12-19 |

## Problem

An authorized assessment device or offline analyser that has already observed a
TLS session (negotiated protocol version, cipher suite, key-exchange group,
signature scheme, ALPN, SNI) and extracted certificate metadata needs typed,
explainable findings against an explicit caller policy: deprecated protocols,
weak suites, short keys, weak signature hashes, validity problems, hostname
mismatch, self-issued leaf, CA flag on a leaf. This must be `no_std`,
allocation-free and deterministic (time supplied by the caller).

## Non-goals

- Performing handshakes, scanning hosts or enumerating supported suites
  (that would require active probing; out of scope).
- Certificate parsing (see `embedded-sec-certificate-summary`; this crate
  defines its own input struct to stay independent).
- Signature/chain validation, revocation, CT, public-suffix handling, IDNA
  (U-label) conversion, IP-address identity matching.

## Evidence of gap

Checked 2026-12-19 via crates.io API. Negative results are not proof of absence.

| Crate | Version | URL | What it does | Missing | License |
|---|---|---|---|---|---|
| `check-tls-suites` | 0.3.2 | https://crates.io/crates/check-tls-suites | CLI printing IANA suite names/recommendation | binary, depends on `reqwest`, `clap`, `csv` (std); no policy findings | MIT OR Apache-2.0 |
| `testls-data` | 0.6.3 | https://crates.io/crates/testls-data | IANA registry data | `rust_version = 1.97`; data only, no policy | MIT OR Apache-2.0 |
| `iana-gen-shared` | 0.1.0 | https://crates.io/crates/iana-gen-shared | generated IANA bindings | unverified no_std; no policy layer | not checked |
| `rustls` / `rustls-webpki` | 0.103.17 (webpki) | https://crates.io/crates/rustls-webpki | TLS stack / validation | validates, but does not report findings on an observed foreign session | ISC |

SSLyze (Python, AGPL-3.0) is the reference tool family; it is not used or
ported (copyleft and std/network-bound).

Decision: **CREATE** a small policy crate. Code-point tables are transcribed
from the IANA TLS registries (CSV downloaded 2026-12-19:
`tls-parameters-4.csv`, `tls-parameters-8.csv`, `tls-signaturescheme.csv`)
for the subset listed in `src/cipher.rs`, `src/group.rs`, `src/sigscheme.rs`.

## Public API (sketch)

```rust,ignore
pub struct TlsPolicy { min_protocol, min_rsa_bits, min_ec_bits, min_dh_bits,
    clock_skew_secs, max_leaf_validity_secs, allow_self_issued_leaf,
    require_san, allow_common_name_fallback, require_sni, require_alpn,
    flag_cbc_sha1, flag_no_forward_secrecy, flag_not_recommended }
pub struct NegotiatedParams<'a> { protocol_version: u16, cipher_suite: u16,
    named_group: Option<u16>, signature_scheme: Option<u16>,
    alpn: Option<&'a [u8]>, sni_present: bool }
pub struct CertificateFacts<'a> { not_before, not_after, signature_algorithm,
    public_key, is_ca, self_issued, dns_names: &'a [&'a str],
    common_name: Option<&'a str>, san_present }
pub struct CertificateContext<'a> { now_unix: i64, expected_hostname: Option<&'a str>,
    position: ChainPosition }
pub fn evaluate_session<const N: usize>(&NegotiatedParams, &TlsPolicy, &mut Findings<N>);
pub fn evaluate_certificate<const N: usize>(&CertificateFacts, &CertificateContext, &TlsPolicy, &mut Findings<N>);
pub fn classify_cipher_suite(u16) -> CipherSuiteInfo;
pub fn hostname_matches(pattern: &str, reference: &str) -> bool;
```

## Input/output formats

Wire values: protocol version as the `u16` from the handshake (0x0303 TLS 1.2,
0x0304 TLS 1.3, DTLS 0xFEFF/0xFEFD/0xFEFC), cipher suite as the IANA `u16`,
named group and signature scheme as IANA `u16`. Output: `Findings<N>`, a
fixed-capacity list of `Finding { kind, severity }` with a dropped counter.

## Invariants

- No panics, no allocation, no recursion, no clock access.
- Hostname matching: ASCII only, case-insensitive, ≤ 253 octets, labels 1..=63,
  wildcard only as the complete left-most label `*` and only when at least two
  further labels follow; wildcard matches exactly one non-empty label
  (RFC 6125 §6.4.3; RFC 9525 §6.3 forbids partial-label wildcards).
- Time arithmetic is saturating on `i64`.

## Resource limits

`Findings<N>`: `N * size_of::<Option<Finding>>()` (≈ 32 bytes each, estimate)
plus 16 bytes. No other state. Hostname loops bounded by the caller's
`dns_names` slice length and by `MAX_DNS_NAMES_CHECKED = 256`.

## Error model

Evaluation never fails; problems become findings. `Error` exists for the
stand-alone `validate_reference_hostname` helper (`InvalidHostname`).
Capacity exhaustion increments `Findings::dropped()`.

## Dependencies / features

None. Features `alloc`/`std` reserved.

## Licensing rationale

Independently authored from RFC 8996, RFC 7568, RFC 6176, RFC 7465, RFC 9325,
RFC 9155, RFC 8422, RFC 6125/9525, RFC 5280, RFC 8446, RFC 7301 and the IANA
registries (facts, not expression). MIT OR Apache-2.0.

## Threat model

Inputs come from a possibly hostile peer (code points, names). Risks: panics on
unexpected values, unbounded loops over names, wrong wildcard semantics leading
to false "match", misleading severities. Mitigations: `Unknown(x)` fallbacks,
bounded loops, conservative wildcard rules, explicit policy.

## Synthetic examples

`example.test`, `*.example.test`, `device.local.test`; synthetic times.

## Acceptance cases

1. TLS 1.0 → `DeprecatedProtocol` (High).
2. `0x0005` RC4 → `Rc4Cipher` (Critical, RFC 7465).
3. `0x000A` 3DES → `TripleDesCipher`; `0x002F` → CBC-SHA1 advisory + no FS.
4. TLS 1.3 suite with TLS 1.2 version → `ProtocolCipherMismatch`.
5. RSA 1024 → `ShortRsaKey`.
6. SHA-1 signature on a leaf → `WeakSignatureHash`; RSASSA-PSS →
   `SignatureHashNotEvaluated` (Info), because its hash is not an input.
   Neither is reported for a self-issued root.
7. now > notAfter + skew → `Expired`; within skew → nothing.
8. `*.example.test` matches `a.example.test`, not `a.b.example.test`,
   not `example.test`; `*.test` never matches.
9. Leaf with CA=true → `CaCertificateAsLeaf`.
10. Findings capacity 1 with 3 findings → len 1, dropped 2.

## Validation status

NOT_RUN.
