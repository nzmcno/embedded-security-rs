# embedded-sec-crl-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free inspection of a supplied DER X.509 CRL (RFC 5280 §5)
and lookup of a certificate in it, for authorized, defensive use on embedded
targets and in offline tools.

## Read this first: "not listed" is not "good"

**This crate does NOT verify the CRL signature.** Anyone can write a CRL that
leaves out a revoked certificate. Verify `signature_value()` over `tbs_der()`
with an established implementation before relying on any answer.

Even a genuine CRL often cannot clear a certificate. It may be stale, a delta,
limited to some certificates by an issuing distribution point (IDP), from a
different issuer, or carry a critical extension nobody processed. So there is
no function that returns a `bool`. `Crl::lookup` returns:

| Answer | Meaning |
|---|---|
| `Listed { entry, caveats }` | The CRL lists the certificate as revoked or on hold. Fail closed, even if there are caveats. |
| `RemovedFromCrl { entry, caveats }` | A `removeFromCRL` entry. Only the base CRL combined with this delta gives the status. |
| `NotListed` | No entry, **and** no caveat applies, **and** you declared the signature verified. |
| `Inconclusive { caveats }` | No entry, but that proves nothing. The caveats say why. |

`NotListed` cannot be reached without calling `signature_verified_by_caller()`.
That call is your claim; the crate cannot check it.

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
| `alloc` | no | Reserved; no allocating API today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust,ignore
use embedded_sec_crl_inspect::{assess, parse_crl, AssessPolicy, Integer, Lookup, LookupQuery};

let crl = parse_crl(crl_der)?;

for finding in assess(&crl, &AssessPolicy::new(now_unix)).iter() {
    report(finding.code(), finding.severity());
}

// Verify crl.signature_value() over crl.tbs_der() with your crypto library here.
let serial = Integer::from_der_content(certificate_serial)?;
let query = LookupQuery::new(serial, certificate_issuer_der, now_unix)
    .signature_verified_by_caller();
match crl.lookup(&query) {
    Lookup::NotListed => { /* no revocation known to this CRL */ }
    Lookup::Listed { entry, .. } => { /* revoked: entry.reason */ }
    other => { /* unknown: log other.caveats() and apply your policy */ }
}
```

`examples/inspect_crl.rs` summarises a DER file on a host.

If you have matched the certificate's cRLDistributionPoints against the CRL's
scope yourself, `caveats.without(Caveat::ScopedByIdp)` removes that one caveat.

## Serial numbers

Serials are compared as integers, so padding does not matter. Some issuers
forget the leading `00` of a positive serial: `00 80` (128) becomes `80`
(-128). If an entry and the query have the same octets but opposite signs, the
answer is not a match, but it carries the `SerialSignMismatch` caveat and can
never be `NotListed`.

Prefer `Integer::from_der_content` with the octets from the certificate. If a
tool prints a serial with a minus sign, do not drop the sign and pass the
digits to `Integer::from_unsigned_be`: that is a different number.

## Findings

`assess` reports each code at most once per CRL. A v1 CRL gets `CRL-VERSION-1`
instead of findings about the extensions it cannot carry.

| Code | Severity |
|---|---|
| `CRL-STALE`, `CRL-NEXT-BEFORE-THIS`, `CRL-CRITICAL-UNKNOWN-EXT`, `CRL-ISSUER-MISMATCH`, `CRL-SIGALG-MISMATCH` | High |
| `CRL-WEAK-SIGNATURE-ALG` | High (MD2, MD5) or Medium (SHA-1) |
| `CRL-NO-NEXT-UPDATE`, `CRL-THIS-UPDATE-FUTURE`, `CRL-VERSION-INVALID`, `CRL-V1-EXTENSIONS`, `CRL-DUPLICATE-SERIAL`, `CRL-REMOVE-FROM-BASE`, `CRL-IDP-SCOPE-CONFLICT`, `CRL-CERT-ISSUER-NOT-INDIRECT` | Medium |
| `CRL-VERSION-1`, `CRL-EXT-CRITICALITY`, `CRL-NO-CRL-NUMBER`, `CRL-NO-KEY-ID`, `CRL-TIME-ENCODING`, `CRL-SERIAL-NOT-DER`, `CRL-UNKNOWN-REASON` | Low |
| `CRL-DELTA`, `CRL-IDP-SCOPED`, `CRL-INDIRECT`, `CRL-DUPLICATE-CHECK-INCOMPLETE`, `CRL-SIGNATURE-HASH-UNKNOWN` | Info |

## Indirect CRLs

Entries are matched by issuer **and** serial. The certificateIssuer entry
extension is applied to the following entries as RFC 5280 §5.3.3 requires. An
indirect CRL always carries the `IndirectCrl` and `ScopedByIdp` caveats,
because the crate does not see the certificate's cRLDistributionPoints.

## Resource use (estimates, not measurements)

- `Crl`: about 300 bytes on 32-bit targets; it borrows the input.
- `Findings`: about 800 bytes, returned by value.
- No heap, no recursion.
- Parsing and lookup are linear in the CRL length. The duplicate check is
  immediate for CRLs sorted by serial. Otherwise it is quadratic and stops at a
  budget (default 1,000,000 units); choose a lower one on a microcontroller.
- Limits: `MAX_EXTENSIONS` (64 per block), `MAX_NAME_ATTRIBUTES` (64),
  `MAX_GENERAL_NAMES` (64).

## Limitations and unsupported cases

- No signature verification, path validation, CRL fetching, OCSP, or merging of
  delta and base CRLs.
- IDP scope is decoded but not evaluated against a certificate.
- Issuer names are compared byte by byte, not by RFC 5280 §7.1 rules. The same
  name in another string type gives `Inconclusive`, never a false `NotListed`.
- DER only. Indefinite and non-minimal lengths and high tag numbers are
  rejected. BOOLEAN TRUE is accepted as any non-zero octet. Non-minimal serials
  are accepted and reported as a finding.
- One malformed entry or known extension rejects the whole CRL.
- issuerAltName, freshestCRL and authorityInfoAccess are recognised, not decoded.
  If `has_freshest_crl` is set, a delta CRL may list newer revocations; no
  caveat says so.
- The hash of an RSASSA-PSS signature is not decoded. SHA-1 there (also its
  default) gives `CRL-SIGNATURE-HASH-UNKNOWN`, not `CRL-WEAK-SIGNATURE-ALG`.
- Not reported: an empty revokedCertificates list, an empty IDP, freshestCRL in
  a delta CRL, and a CRL Number longer than 20 octets.
- Repeated unrecognised extensions are not detected.
- PEM input is not accepted.

## Reused crates vs. new code

No runtime dependencies. `x509-cert` 0.3.x exceeds the 1.81 MSRV floor and 0.2.x
needs `alloc`; `rustls-webpki` rejects many of the CRLs an inspection tool has
to describe. If you need path validation, use `rustls-webpki` instead of this
crate. Full comparison: `../../specifications/crl-inspect.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
