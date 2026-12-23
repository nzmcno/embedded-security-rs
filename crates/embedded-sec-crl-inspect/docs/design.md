# Design

## Problem

Decode one supplied DER CRL without a heap, report its defects, and answer
"does this CRL list this certificate?" in a way that is hard to misread.

## Non-goals

Signature verification, fetching, path validation, delta/base merging, scope
evaluation against a certificate, OCSP, PEM, RFC 5280 §7.1 name matching.

## Evidence of gap

See `../../../specifications/crl-inspect.md` (checked 2026-12-23).

## Public API

- `parse_crl(&[u8]) -> Result<Crl<'_>, Error>`
- `Crl`: accessors, `revoked()`, `entry_stats()`, `find_duplicate(budget)`,
  `lookup(&LookupQuery) -> Lookup`
- `assess(&Crl, &AssessPolicy) -> Findings`
- Value types: `Integer`, `Oid`, `CrlTime`, `CrlExtensions`, `RevokedEntry`,
  `EntryIssuer`, `Caveats`, `Finding`

## Module layout

- `der.rs`: TLV reader, the only code that slices by decoded lengths.
- `integer.rs`: canonical INTEGER; `oid.rs`: OIDs; `time.rs`: times to Unix
  seconds; `name.rs`: Name and GeneralNames structure.
- `extension.rs`: CRL and entry extensions; `entry.rs`: entry iterator and
  counters; `crl.rs`: CertificateList walk and duplicate check.
- `lookup.rs`: query, caveats, answer; `finding.rs`, `assess.rs`: findings.

## Decisions

1. **The answer carries its caveats.** RFC 5280 makes "not listed" worthless in
   many cases: unprocessed critical extension (§5.2, §5.3), unsupported IDP
   (§5.2.5), stale or delta CRL (§6.3.3). A `bool` or `Option` would lose that.
   `NotListed` has no payload and is only built from an empty caveat set.
2. **The unverified signature is a caveat too**, set by default. The caller must
   write `signature_verified_by_caller()`, which is easy to find in a review.
3. **A listed serial is never dropped silently.** If the entry cannot be tied to
   the queried issuer, the answer is `Inconclusive` with
   `SerialListedElsewhere`. The exception is an entry of an indirect CRL that
   names a different DN: §5.3.3 requires the certificate's own DN encoding
   there, so a different DN is a different issuer.
4. **Removal is its own answer.** Reporting a removeFromCRL entry as revoked or
   as not listed would both be wrong. If a revoking entry also matches, it wins.
5. **Eager validation, lazy iteration.** `parse_crl` decodes every entry once
   and keeps only counters. Iterators re-decode with the same code, so their
   error branch is unreachable; it ends the iteration instead of panicking.
6. **One bad entry rejects the CRL.** Skipping it could hide a revocation.
7. **Findings are aggregated** with counts, so a hostile CRL cannot push
   findings out of the fixed-capacity list.
8. **Integers are canonical.** `00 80` and the magnitude `80` are equal; DER
   content `80` is -128 and differs. RFC 5280 §4.1.2.2 asks consumers to handle
   zero and negative serials.
9. **A forgotten sign octet is a caveat, not a match.** An issuer that writes
   128 as `80` in the certificate or in the CRL, but not in both, would make a
   listed certificate look unlisted. `lookup` therefore also compares the
   positive serial as if its leading `00` were missing, after the same
   canonicalisation (`FF 80` is -128 too), and sets `SerialSignMismatch`. It
   does not answer `Listed`, because the integers do differ. A minus sign that
   the caller dropped from a tool's output cannot be detected.
10. **Issuer attribution is evaluated once per certificateIssuer extension.**
   Repeating it for every entry that inherits a long name would be quadratic.
11. **A v1 CRL gets one version finding.** RFC 5280 §5 requires v2. Reporting
   the absence of extensions that v1 cannot carry would only repeat that.

## Invariants

- Slices come from `split_at_checked`, `split_first` or `get`; counters saturate.
- No recursion. Every loop consumes input or is capped by a constant or budget.
- `revoked()` yields `entry_stats().count` entries.
- `Lookup::Inconclusive` never has an empty caveat set.

## Error model

`Error` is `#[non_exhaustive]`, `Copy`, and implements `Display` and
`core::error::Error`. Structural problems are errors; policy problems are
findings. Any malformed value of a decoded extension is `InvalidExtension`.

## Threat model

Hostile DER: truncation, huge lengths, many tiny entries, duplicate extensions,
long integers. Mitigations are listed under Invariants. Quadratic work exists
only in the duplicate check, behind a budget that also charges for long entries
and names. `Debug` output hides names and serials. Forged CRLs and a wrong
clock are not defended against; both are inputs the caller vouches for.

## Open questions

- Evaluate the IDP against a certificate's cRLDistributionPoints (§6.3.3 (b))?
- Combine a base CRL with a delta CRL?
- Offer an `x509-cert` bridge once the MSRV floor reaches 1.87?
