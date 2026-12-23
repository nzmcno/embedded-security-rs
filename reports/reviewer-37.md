# reviewer-37 — independent static review (wave 6)

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run;
no state-changing git commands. Compile statements are **estimates**.

Assigned crate: `embedded-sec-crl-inspect` (author: agent-34).

## Errors fixed: 4 (behaviour), 0 compile errors

| File | Issue | Fix |
|---|---|---|
| `src/lookup.rs` `Crl::lookup`, `src/integer.rs` | **False `NotListed`.** If only the certificate or only the CRL lost the leading `00` of a serial (`80` against `00 80`), the integers differ and the entry was skipped without a caveat. Comparing canonical octets is not enough: `FF 80` is reduced to `80`, while `00 FF 80` keeps `FF 80`. | New `Integer::without_sign_octet` re-reads the positive serial as two's complement and canonicalises it. An entry that then equals the other side sets the new `Caveat::SerialSignMismatch`, so the answer is `Inconclusive`. It is not `Listed`, because the integers do differ. Entries of another issuer in an indirect CRL do not set it. |
| `src/lookup.rs` `Crl::lookup` | Documented as linear, but the issuer comparison ran again for every entry with the queried serial. Many such entries under one long certificateIssuer list cost entries × name length. | Attribution is evaluated once per certificateIssuer extension. |
| `src/crl.rs` `find_duplicate` | The budget charged for the canonical serial of the outer entry only. Redundant octets of the inner entry, stripped again on every comparison, and issuers without a directoryName were free. | One unit per comparison, plus one per 64 octets of the decoded entry and, for equal serials, of issuer name. The default still covers about 1400 unsorted entries of less than 64 octets. |
| `src/assess.rs`, `src/finding.rs` | A genuine v1 CRL got `CRL-NO-CRL-NUMBER` and `CRL-NO-KEY-ID`, although v1 has no field for them. | Both are skipped for v1 without crlExtensions. RFC 5280 §5 says issued CRLs MUST be v2, so the cause is reported once as the new `CRL-VERSION-1` (Low). |

Tests added or changed in `src/integer.rs`, `src/lookup.rs`, `src/crl.rs`, `src/finding.rs`,
`tests/lookup.rs`, `tests/assess.rs`, `tests/never_panics.rs` and the fuzz target. README, design,
validation, changelog and specification updated.

## Checked without a finding

- **Other routes to `NotListed`**: early end of the entry iterator (same decoder as `parse_crl`, which
  rejects the CRL on any error), indirect CRLs (always two caveats), certificateIssuer outside an indirect
  CRL, issuer names in another encoding, removeFromCRL, unprocessed critical extensions on any entry, time
  boundaries and skew. None found.
- **RFC 5280**: certificateIssuer inheritance and the identical-encoding rule (§5.3.3), criticality of every
  known extension (§5.2, §5.3), removeFromCRL only in delta CRLs (§5.3.1), the rule for unsupported IDPs
  (§5.2.5), "at most one" onlyContains flag, time encoding (§5.1.2.4 to §5.1.2.6).
- **RFC 10007**: exists (June 2026, updates RFC 5280). Its §4 changes §6.3.3 step (f): a version 3 CRL issuer
  certificate must have a key usage extension with cRLSign. The claim stays, now with that detail.
- **Panics and bounds**: no unchecked slicing; no recursion; loops consume input or have a limit.
- **Hand calculations**: all lengths and offsets of the 184-octet CRL, truncation points 54, 69, 126 and 159,
  entry 18 and 32, extension 13, IDP 17, AKI 8, GeneralNames 19; 1950, 2026 and 2050 constants; caveat and
  finding order in the expected lists. All match.

## Compile risks named in the task

- `&[u8]` constants as match patterns, and `mut self` in `const fn`: accepted at 1.81.
- Comparisons of `Integer` values with different lifetimes: the type is covariant, so both sides shorten.
- Arrays of tuples with `&[u8]` members have a type annotation, so each member is a coercion site.
- `entry` as a pattern binding in tests shadows the imported function, which is allowed.
- `Option::is_none_or` and other newer methods are not used.

## Open

- A caller who drops the minus sign of a serial printed by a tool queries a different number. This cannot be
  detected; the README and `Integer::from_unsigned_be` warn about it.
- Not reported, now listed as limitations: empty revokedCertificates (§5.1.2.6), empty IDP (§5.2.5),
  freshestCRL in a delta CRL (§5.2.6), CRL Number above 20 octets (§5.2.3), SHA-1 inside RSASSA-PSS.
- `NotListed` carries no hint when freshestCRL announces delta CRLs; documented on the variant.
- No cross-check against another CRL parser. rustfmt may reflow some lines.

Compile confidence (estimate): **high**.
