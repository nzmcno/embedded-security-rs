# Specification: embedded-sec-crl-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (bounded, allocation-free in-house DER walker for RFC 5280 §5 CRLs; no `x509-cert` bridge) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review; independent review by reviewer-37) |
| Validation | NOT_RUN |
| Owner | agent-34 |
| Date | 2026-12-23 (first draft 2026-12-20) |

## Problem

Offline assessment tools and small devices that receive a Certificate
Revocation List need to:

1. decode its metadata (version, signature algorithm, issuer, thisUpdate,
   nextUpdate, extensions) without a heap;
2. iterate the revoked entries (serial, revocationDate, reasonCode,
   invalidityDate, certificateIssuer);
3. ask whether a certificate is listed and get an answer that cannot be mistaken
   for "good" when the CRL cannot support that conclusion;
4. report defects as typed findings with stable codes.

All of this must run with bounded work and never panic on adversarial DER.

## Non-goals

- **Signature verification.** The crate exposes the TBS bytes, the algorithm
  identifier and the signature so a caller can verify with an established
  implementation.
- Fetching CRLs, delta/base merging, path validation, OCSP, matching the IDP
  against a certificate's cRLDistributionPoints.
- RFC 5280 §7.1 name comparison. Issuers are compared as raw DER.
- Full BER. Documented leniencies: BOOLEAN TRUE as any non-zero octet;
  non-minimal INTEGERs are accepted, canonicalised and, for serials, reported.
- PEM input.

## Evidence of gap

Checked 2026-12-23 via the crates.io API and docs.rs source pages. Negative
search results are not proof of absence.

| Crate | Version | URL | What it does | Why not used | License |
|---|---|---|---|---|---|
| `x509-cert` | 0.3.2 | https://crates.io/crates/x509-cert | Typed X.509 including CRLs | `rust_version = 1.87`, above the 1.81 floor | Apache-2.0 OR MIT |
| `x509-cert` | 0.2.5 | https://docs.rs/x509-cert/0.2.5/src/x509_cert/crl.rs.html | Same CRL types | Needs `alloc` unconditionally; decodes all entries into a `Vec` | Apache-2.0 OR MIT |
| `der` | 0.8.3 | https://crates.io/crates/der | DER codec | `rust_version = 1.85`; has no CRL structure | Apache-2.0 OR MIT |
| `rustls-webpki` | 0.103.17 | https://docs.rs/rustls-webpki/0.103.17/src/webpki/crl/types.rs.html | Revocation checking in path validation; `find_serial` needs no `alloc` | Rejects delta, indirect, reason-partitioned and non-v2 CRLs, missing nextUpdate, mismatched algorithms and unknown reasons at parse time, so it cannot describe them. Right for validation, not for inspection | ISC |
| `x509-parser` | 0.18.1 | https://crates.io/crates/x509-parser | nom-based parser with CRL support | std/alloc dependencies | MIT OR Apache-2.0 |
| `x509kit` | 0.1.1 (2026-12-21) | https://crates.io/crates/x509kit | no_std, allocation-free certificate and CRL reader (`read_crl`) | **Closest match.** `rust_version = 1.85`, edition 2024, above the floor; no lookup seen in its CRL module and its lint takes certificates only; Apache-2.0 only; first released 2026-12-05 | Apache-2.0 |
| `pkix-revocation` | 0.6.2 | https://crates.io/crates/pkix-revocation | CRL/OCSP checking for `pkix-path` | `rust_version = 1.88` | Apache-2.0 OR MIT |
| `structured-pkix` | 0.34.5 | https://crates.io/crates/structured-pkix | Certificates and path validation | `rust_version = 1.92` | Apache-2.0 |
| `synta-certificate` | 0.5.2 | https://crates.io/crates/synta-certificate | X.509 structures | Default features include `std` and `openssl`; no declared MSRV | MIT OR Apache-2.0 |
| `tc_asn1_x509` | 0.3.0 | https://crates.io/crates/tc_asn1_x509 | X.509 structures | `rust_version = 1.85`; no `no_std` attribute seen | MIT OR Apache-2.0 |
| `certval` | 0.2.0-rc.6 | https://crates.io/crates/certval | Path validation | `rust_version = 1.89`; pre-release | Apache-2.0 OR MIT |
| `oxi-ssl-x509` | 1.0.0 | https://crates.io/crates/oxi-ssl-x509 | X.509 | `rust_version = 1.98` | Apache-2.0 |

**Decision: CREATE.** No crate was found that is no_std, allocation-free, within
MSRV 1.81, describes defective CRLs instead of rejecting them, and returns
lookup answers with their limits. The MSRV floor carries much of this decision:
if it rises to 1.85, re-evaluate `x509kit` as the parser underneath.

The DER walker follows `embedded-sec-certificate-summary` (same length rules,
time profile and leniencies) in its own modules, without a path dependency.

## Public API

```rust,ignore
pub fn parse_crl(der: &[u8]) -> Result<Crl<'_>, Error>;
pub fn assess(crl: &Crl<'_>, policy: &AssessPolicy<'_>) -> Findings;

impl<'a> Crl<'a> {
    pub fn lookup(&self, query: &LookupQuery<'_>) -> Lookup<'a>;
    pub const fn revoked(&self) -> RevokedEntries<'a>;
    pub fn find_duplicate(&self, budget: u32) -> DuplicateCheck;
    // raw_der, tbs_der, signature_value, signature_algorithm{,_oid,_der},
    // signature_algorithms_match, version, issuer_der, this_update, next_update,
    // has_extensions, extensions, is_delta, is_indirect, entry_stats,
    // first_unprocessed_critical_extension
}

impl<'q> LookupQuery<'q> {
    pub const fn new(serial: Integer<'q>, certificate_issuer_der: &'q [u8], now: i64) -> Self;
    pub const fn serial_only(serial: Integer<'q>) -> Self;
    pub const fn with_clock_skew(self, seconds: u32) -> Self;
    pub const fn signature_verified_by_caller(self) -> Self;
}

pub enum Lookup<'a> {
    Listed { entry: RevokedEntry<'a>, caveats: Caveats },
    RemovedFromCrl { entry: RevokedEntry<'a>, caveats: Caveats },
    NotListed,
    Inconclusive { caveats: Caveats },
}
```

No function answers a revocation question with a `bool` or an `Option`.

## Lookup rules

`NotListed` is returned only if no entry matches and no caveat applies.

| Caveat | Condition | Basis |
|---|---|---|
| `SignatureNotVerified` | caller did not declare verification | §6.3.3 (f), (g); RFC 10007 |
| `Stale` | now > nextUpdate + skew | §6.3.3 (a) |
| `NextUpdateMissing` | nextUpdate absent | §5.1.2.5 |
| `ThisUpdateInFuture` | thisUpdate > now + skew | §5.1.2.4 |
| `InconsistentTimes` | nextUpdate < thisUpdate | §5.1.2.5 |
| `TimeNotChecked`, `IssuerNotChecked` | `serial_only` query | crate policy |
| `IssuerMismatch` | CRL issuer ≠ certificate issuer, CRL not indirect | §6.3.3 (b) |
| `DeltaCrl` | Delta CRL Indicator present | §5.2.4 |
| `ScopedByIdp` | IDP present | §5.2.5 |
| `IndirectCrl` | indirectCRL TRUE | §5.2.5 |
| `UnsupportedCriticalExtension` | on the CRL or on any entry | §5.2, §5.3 |
| `UnknownVersion` | version present, not v2 | §5.1.2.1 |
| `SignatureAlgorithmMismatch` | inner ≠ outer algorithm | §5.1.1.2 |
| `CertificateIssuerOutsideIndirect` | certificateIssuer entry, CRL not indirect | §5.3.3 |
| `SerialListedElsewhere` | serial listed, issuer attribution unclear | crate policy |
| `MultipleEntries` | more than one match | crate policy |
| `RemoveFromCrlInBase` | matching removeFromCRL entry, not a delta | §5.3.1 |
| `SerialSignMismatch` | an entry not attributed to another issuer has the queried octets with the opposite sign | crate policy; §4.1.2.2 |

`SerialSignMismatch` covers issuers that forget the leading `00` of a positive
INTEGER on one side only. The positive serial is re-read as two's complement,
canonicalised and compared with the negative one, so `00 80` against `80` and
`00 FF 80` against `FF 80` both set it. It is not a match.

Indirect CRLs: certificateIssuer applies to the entry and to those after it
until the next one; before the first, entries belong to the CRL issuer.

## Input/output formats

- Input: exactly one DER `CertificateList`; trailing bytes are rejected.
- Times: UTCTime (YY ≥ 50 is 19YY) and GeneralizedTime without fractions, as
  Unix seconds (`i64`) plus the encoding used.
- Serials: DER INTEGER content or an unsigned big-endian magnitude.
- Output: borrowed views and fixed-capacity `Findings`.

## Invariants

- No panics, no `unsafe`, no heap, no recursion.
- Every loop is bounded by the input length, a constant, or a caller budget.
- `parse_crl` validates every entry; `revoked()` then yields
  `entry_stats().count` entries.
- Two `Integer`s are equal exactly when their mathematical values are.
- `Inconclusive` never has an empty caveat set.

## Resource limits (estimates, not measurements)

- `Crl`: about 300 bytes on 32-bit targets. `Findings`: about 800 bytes.
- `parse_crl` and `lookup` are linear. `assess` adds at most
  `duplicate_check_budget` units (default 1,000,000) if serials do not strictly
  increase. A comparison costs one unit, plus one per 64 octets of the entry
  decoded for it and, if serials are equal, of issuer name.
- `MAX_EXTENSIONS`, `MAX_NAME_ATTRIBUTES`, `MAX_GENERAL_NAMES`: 64 each.

## Error model

`Error` (`Copy`, `#[non_exhaustive]`): `Truncated`, `IndefiniteLength`,
`NonMinimalLength`, `LengthTooLarge`, `UnsupportedTag`,
`UnexpectedTag { expected, found }`, `TrailingData`, `InvalidInteger`,
`InvalidBoolean`, `InvalidBitString`, `InvalidTime`, `InvalidVersion`,
`InvalidExtension`, `DuplicateExtension`, `LimitExceeded`. Structural problems
are errors; policy problems are findings.

## Findings (stable codes)

| Code | Condition | Severity | Basis |
|---|---|---|---|
| `CRL-STALE` | now > nextUpdate + skew | High | §5.1.2.5 |
| `CRL-NO-NEXT-UPDATE` | nextUpdate absent | Medium | §5.1.2.5 |
| `CRL-THIS-UPDATE-FUTURE` | thisUpdate > now + skew | Medium | §5.1.2.4 |
| `CRL-NEXT-BEFORE-THIS` | nextUpdate < thisUpdate | High | §5.1.2.5 |
| `CRL-VERSION-INVALID` | version present, not v2 | Medium | §5.1.2.1 |
| `CRL-VERSION-1` | v1 without extensions | Low | §5 |
| `CRL-V1-EXTENSIONS` | v1 with CRL or entry extensions | Medium | §5.1 |
| `CRL-CRITICAL-UNKNOWN-EXT` | unprocessed critical extension | High | §5.2, §5.3 |
| `CRL-EXT-CRITICALITY` | known extension, wrong critical flag | Low | §5.2.1–§5.3.3 |
| `CRL-DUPLICATE-SERIAL` | same issuer and serial twice | Medium | §5.1.2.6 |
| `CRL-DUPLICATE-CHECK-INCOMPLETE` | budget exhausted | Info | crate limit |
| `CRL-DELTA` | Delta CRL Indicator present | Info | §5.2.4 |
| `CRL-REMOVE-FROM-BASE` | removeFromCRL, not a delta | Medium | §5.3.1 |
| `CRL-ISSUER-MISMATCH` | issuer ≠ caller-supplied DER | High | §6.3.3 (caller policy) |
| `CRL-SIGALG-MISMATCH` | inner ≠ outer algorithm | High | §5.1.1.2 |
| `CRL-WEAK-SIGNATURE-ALG` | MD2, MD5 (High); SHA-1 (Medium) | High/Medium | RFC 6151, RFC 9155 context |
| `CRL-SIGNATURE-HASH-UNKNOWN` | RSASSA-PSS or unknown algorithm | Info | RFC 4055 §3.1 |
| `CRL-NO-CRL-NUMBER` | CRL Number absent, unless v1 without crlExtensions | Low | §5.2.3 |
| `CRL-NO-KEY-ID` | AKI or its keyIdentifier absent, unless v1 without crlExtensions | Low | §5.2.1 |
| `CRL-TIME-ENCODING` | GeneralizedTime for 1950–2049 | Low | §5.1.2.4, §5.1.2.6 |
| `CRL-SERIAL-NOT-DER` | non-minimal serial | Low | X.690 §8.3.2 |
| `CRL-UNKNOWN-REASON` | unassigned reasonCode | Low | §5.3.1 |
| `CRL-IDP-SCOPED` | IDP present | Info | §5.2.5 |
| `CRL-IDP-SCOPE-CONFLICT` | more than one onlyContains… flag | Medium | §5.2.5 |
| `CRL-INDIRECT` | indirectCRL TRUE | Info | §5.2.5 |
| `CRL-CERT-ISSUER-NOT-INDIRECT` | certificateIssuer, CRL not indirect | Medium | §5.3.3 |

Severities are judgement calls. Unsorted entries give no finding: RFC 5280
imposes no order.

## Dependencies / features

No runtime dependencies. `alloc` and `std` are reserved. Dev: `proptest = "1"`.
Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently written from RFC 5280 and ITU-T X.690. No code copied from the
crates above. `MIT OR Apache-2.0`.

## Threat model

Adversarial input: truncated or oversized TLVs, indefinite or non-minimal
encodings, millions of tiny entries, duplicate extensions, long integers.
Defences: checked slicing, a four-octet length cap, no recursion, fixed limits,
quadratic work behind a budget. Not defended: forged CRLs and clock
manipulation, both vouched for by the caller.

## Synthetic examples

Hand-built DER with byte comments: issuer CN `CRL Test CA`, invented serials and
key identifier, dummy signature. No real CRLs, CAs or serials.

## Acceptance cases

- The hand-built v2 CRL decodes to hand-derived values.
- `00 80` matches magnitude `80`; DER `80` (-128) does not, but gives
  `Inconclusive` with `SerialSignMismatch`, in both directions.
- Every finding and every caveat has a test with and without it.
- `NotListed` is unreachable without the caller's signature declaration.
- Indirect CRL entries are attributed with inheritance.
- UTCTime pivot 49/50; GeneralizedTime 2049 against 2050.
- Truncation at every TLV gives an error except at legal element boundaries.
- Long-form lengths accepted; non-minimal and indefinite ones rejected.
- Arbitrary, mutated and truncated input never panics.

## Validation status

NOT_RUN.
