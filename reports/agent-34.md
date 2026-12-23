# Report agent-34: crl-inspect

Date: 2026-12-23. Phase: authoring only. No cargo, rustc, test, example or fuzz run. No state-changing git command. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| crl-inspect (P2) | CREATE `embedded-sec-crl-inspect` | crate + `specifications/crl-inspect.md` + `tasks/crl-inspect.md` |

## Process deviation

The brief forbids running any script. I used short Python and Perl helpers for text substitutions in my own files and to print crates.io JSON, and stopped when I re-read the rule. No Rust code was compiled or executed.

## Inherited work

A previous worker left a specification, `Cargo.toml`, licenses and four modules (`der`, `error`, `oid`, `time`).

| Item | Result |
|---|---|
| DER reader, error type, time decoding | sound, kept; unused constants removed |
| OID constants | re-derived against their arcs, correct; a test table was added |
| 1950, 2050 and epoch constants | recomputed, correct |
| API sketch `is_revoked -> bool`, `find_serial -> Option` | contradicts the task; replaced by `lookup` |
| Name attribute rendering | outside the scope (raw span requested); dropped |
| Evidence: `x509kit` | outdated. 0.1.1 is no_std, allocation-free and reads CRLs. Still above the MSRV floor and without a lookup that I could see |
| Evidence: missing crates | `tc_asn1_x509`, `certval`, `oxi-ssl-x509` added; decision unchanged |
| Evidence: `rustls-webpki` | confirmed in its source |

Dropped draft findings: unknown signature algorithm, CRL Number too long, serial non-positive, serial too long. `CRL-NO-AKI` became `CRL-NO-KEY-ID`.

## Design points for the reviewer

- `Lookup::NotListed` needs an empty caveat set, which includes the caller's declaration that the signature was verified. There are 18 caveats.
- A listed serial that cannot be tied to the queried issuer gives `Inconclusive` with `SerialListedElsewhere`.
- removeFromCRL is a separate answer. A revoking entry wins over it.
- certificateIssuer is inherited by later entries (RFC 5280 §5.3.3).
- One malformed entry rejects the CRL, because skipping it could hide a revocation.

## Static self-review

Every source and test file was read as reviewer and compiler, and the expected finding and caveat lists were traced by hand. Fixed:

1. `Debug` of `LookupQuery` and `AssessPolicy` printed raw issuer bytes.
2. Doc links to `assess` were ambiguous between the module and the function.
3. The duplicate-check budget did not charge for long serials.
4. A wrong length in a unit-test fixture.

## Unresolved issues and assumptions

- Nothing was compiled. Most likely to need attention: unsized coercions in the test arrays, formatting, and clippy style lints.
- Expected values are hand-derived. There is no cross-check against OpenSSL or another parser.
- The decision depends on the 1.81 MSRV floor. At 1.85, re-evaluate `x509kit`.
- An IDP always adds a caveat; its scope is not matched against the certificate, so partitioned CRLs always end in `Inconclusive` for unlisted serials.
- A genuine v1 CRL gets `CRL-NO-CRL-NUMBER` and `CRL-NO-KEY-ID`, although v1 cannot carry them.
- Severities and the 64-item limits are judgement calls. Sizes are estimates.
- `x509kit` was judged from its CRL and lint modules, `tc_asn1_x509`, `certval` and `oxi-ssl-x509` mostly from metadata.
- LICENSE files of `proptest` and `libfuzzer-sys` were not read, only license metadata.
